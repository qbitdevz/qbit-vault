package vault

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/qbitdevz/qbit-vault/internal/envelope"
)

const (
	grantsFile        = "grants.enc"
	grantsCounterKey  = "grants_writes"
	layerKeyGlobal    = "global"
	layerKeyProjectPf = "project:"
)

// Key is the layer's stable text form, "global" or "project:<root>". It is
// what grants and audit records store.
func (l Layer) Key() string {
	if l.Project {
		return layerKeyProjectPf + l.Root
	}
	return layerKeyGlobal
}

// GrantsEditor rewrites the decoded grants body when a record changes. The
// vault never interprets the body: internal/grants does, behind this
// interface. A nil returned body means "unchanged" (no write); n counts the
// grants dropped or rewritten. body is nil when there are no grants.
type GrantsEditor interface {
	// DropRecord removes the grants of (name, layer).
	DropRecord(body []byte, name, layer string) (newBody []byte, n int, err error)
	// DropNonOnce removes the session and project grants of one record,
	// keeping its once grants (the record became sensitive).
	DropNonOnce(body []byte, name, layer, recordID string) (newBody []byte, n int, err error)
	// DropLayer removes every grant of a layer (relink: nothing follows a
	// project layer to its new root).
	DropLayer(body []byte, layer string) (newBody []byte, n int, err error)
}

// GrantsResult reports what the grants side of an operation did.
type GrantsResult struct {
	Changed int  // grants dropped or rewritten
	Reset   bool // grants.enc was unreadable or rolled back and treated as empty
	// RecordID is the id of the record a ReplaceWithGrants stored.
	RecordID string
	// Removed and Kept are the names a RemoveManyWithGrants removed, and the
	// ones a RemoveOnlyIf left in place.
	Removed, Kept []string
	// IDs are the ids of the records a MoveManyAndPut moved and stored, by name.
	IDs map[string]string
}

// grantsCounter reads grants_writes; a missing or malformed value is 0.
func (s *state) grantsCounter() uint64 {
	var n uint64
	if raw, ok := s.extra[grantsCounterKey]; !ok || json.Unmarshal(raw, &n) != nil {
		return 0
	}
	return n
}

func (s *state) setGrantsCounter(n uint64) {
	b, _ := json.Marshal(n)
	s.extra[grantsCounterKey] = b
}

// loadGrants decrypts grants.enc and checks it against the counter in
// state.json. A missing file is an empty store. A file that cannot be
// trusted (corrupt, wrong format or key, or behind the counter) is also an
// empty store but reported through reset, so a rollback can never revive a
// revoked grant (L3). A file ahead of the counter (a crash between the two
// writes, or a missing counter) is accepted and the counter repaired. The
// returned bytes are nil for an empty store.
func (s *store) loadGrants() (body []byte, st *state, aad AAD, reset bool, err error) {
	st, err = loadState(s.home)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil, nil, AAD{}, false, corrupt("state file missing")
		}
		return nil, nil, AAD{}, false, err
	}
	data, rerr := os.ReadFile(filepath.Join(s.home, grantsFile))
	if errors.Is(rerr, os.ErrNotExist) {
		return nil, st, AAD{}, false, nil
	}
	if rerr != nil {
		return nil, nil, AAD{}, false, fmt.Errorf("vault: read grants: %w", bare(rerr))
	}
	pt, aad, oerr := envelope.Open(FormatGrants, s.key, data)
	if oerr != nil {
		if errors.Is(oerr, ErrCorrupt) {
			return nil, st, AAD{}, true, nil
		}
		return nil, nil, AAD{}, false, oerr
	}
	switch counter := st.grantsCounter(); {
	case aad.Writes < counter:
		clear(pt)
		return nil, st, AAD{}, true, nil
	case aad.Writes > counter:
		st.setGrantsCounter(aad.Writes)
		if err := s.saveState(st); err != nil {
			clear(pt)
			return nil, nil, AAD{}, false, err
		}
	}
	return pt, st, aad, false, nil
}

// saveGrants seals plaintext as the next grants write: grants.enc first, then
// the counter in state.json. There is no snapshot: losing grants loses
// permissions, never secrets (docs/STORAGE.md § Grants).
func (s *store) saveGrants(st *state, prev AAD, plaintext []byte) error {
	created := time.Now().UTC().Format(time.RFC3339)
	if prev.CreatedAt != "" {
		created = prev.CreatedAt
	}
	next := max(st.grantsCounter(), prev.Writes) + 1
	sealed, err := envelope.Seal(FormatGrants, s.key, AAD{CreatedAt: created, Writes: next}, plaintext)
	if err != nil {
		return err
	}
	if err := replaceFile(s.home, grantsFile, sealed); err != nil {
		return err
	}
	st.setGrantsCounter(next)
	return s.saveState(st)
}

// ReadGrants gives fn the decrypted grants body (nil when there are none)
// under the vault lock. reset reports that grants.enc was unreadable or
// rolled back and was treated as empty.
func (v *Vault) ReadGrants(fn func(body []byte) error) (reset bool, err error) {
	err = v.locked(false, func() error {
		body, _, _, r, err := v.st.loadGrants()
		if err != nil {
			return err
		}
		defer clear(body)
		reset = r
		return fn(body)
	})
	return reset, err
}

// MutateGrants gives fn the decrypted grants body (nil when there are none,
// with reset true when the file was unreadable or rolled back) and persists
// the body it returns. A nil result or an error writes nothing.
func (v *Vault) MutateGrants(fn func(body []byte, reset bool) ([]byte, error)) (reset bool, err error) {
	err = v.locked(true, func() error {
		r, err := v.mutateGrantsLocked(fn)
		reset = r
		return err
	})
	return reset, err
}

func (v *Vault) mutateGrantsLocked(fn func(body []byte, reset bool) ([]byte, error)) (bool, error) {
	body, st, aad, reset, err := v.st.loadGrants()
	if err != nil {
		return false, err
	}
	defer clear(body)
	out, err := fn(body, reset)
	if err != nil || out == nil {
		return reset, err
	}
	return reset, v.st.saveGrants(st, aad, out)
}

// editGrantsLocked runs ed over the grants body inside an operation that
// already holds the lock and has committed its vault change.
func (v *Vault) editGrantsLocked(ed GrantsEditor, edit func(ed GrantsEditor, body []byte) ([]byte, int, error)) (GrantsResult, error) {
	var res GrantsResult
	if ed == nil {
		return res, nil
	}
	reset, err := v.mutateGrantsLocked(func(body []byte, _ bool) ([]byte, error) {
		out, n, err := edit(ed, body)
		res.Changed = n
		return out, err
	})
	res.Reset = reset
	return res, err
}

// RemoveWithGrants is Remove plus dropping the grants of the removed record
// in the same locked operation (vault first, then grants).
func (v *Vault) RemoveWithGrants(layer Layer, name string, ed GrantsEditor) (GrantsResult, error) {
	if err := checkName(name); err != nil {
		return GrantsResult{}, err
	}
	if err := checkLayer(layer); err != nil {
		return GrantsResult{}, err
	}
	var (
		res     GrantsResult
		aliases []string
	)
	err := v.locked(true, func() error {
		if err := v.mutateLocked(func(b *body) error {
			secrets := b.secrets(layer, false)
			w, ok := secrets[name]
			if !ok {
				return withName(ErrNotFound, name)
			}
			aliases = w.Aliases
			delete(secrets, name)
			b.dropEmptyProject(layer)
			return nil
		}); err != nil {
			return err
		}
		var err error
		// The grants of its aliases go with it: a grant is stored under the name
		// it was asked with.
		res, err = v.editGrantsLocked(ed, func(ed GrantsEditor, body []byte) ([]byte, int, error) {
			return dropNames(ed, body, append([]string{name}, aliases...), layer.Key())
		})
		return err
	})
	return res, err
}

// MoveWithGrants is Move plus dropping the grants of name in both layers: the
// moved record's grants no longer apply, and an overwritten target's grants
// belonged to a value that is gone (R-LAYER-05).
func (v *Vault) MoveWithGrants(name string, from, to Layer, overwrite bool, ed GrantsEditor) (GrantsResult, error) {
	if err := checkName(name); err != nil {
		return GrantsResult{}, err
	}
	if err := checkLayer(from); err != nil {
		return GrantsResult{}, err
	}
	if err := checkLayer(to); err != nil {
		return GrantsResult{}, err
	}
	var (
		res   GrantsResult
		names = []string{name}
	)
	err := v.locked(true, func() error {
		if err := v.mutateLocked(func(b *body) error {
			if w, ok := b.secrets(from, false)[name]; ok {
				names = append(names, w.Aliases...)
			}
			return moveIn(b, name, from, to, overwrite)
		}); err != nil {
			return err
		}
		if from.same(to) {
			return nil
		}
		var err error
		res, err = v.editGrantsLocked(ed, func(ed GrantsEditor, body []byte) ([]byte, int, error) {
			return dropMoved(ed, body, []movedNames{{names, from, to}})
		})
		return err
	})
	return res, err
}

// movedNames is a record that moved from one layer to another and every name
// its grants were stored under (itself and its aliases).
type movedNames struct {
	names    []string
	from, to Layer
}

// dropMoved drops the grants of each moved record in both its layers. It
// returns a nil body when nothing was dropped.
func dropMoved(ed GrantsEditor, body []byte, moved []movedNames) ([]byte, int, error) {
	total := 0
	for _, m := range moved {
		for _, l := range []Layer{m.from, m.to} {
			out, n, err := dropNames(ed, body, m.names, l.Key())
			if err != nil {
				return nil, 0, err
			}
			if out != nil {
				body = out
			}
			total += n
		}
	}
	if total == 0 {
		return nil, 0, nil
	}
	return body, total, nil
}

// MoveItem is one record MoveManyAndPut moves: its name and the layer it is in.
type MoveItem struct {
	Name string
	From Layer
}

// MoveError is the failure of one move of MoveManyAndPut: the record's name
// and the cause (ErrNotFound, ErrPaused or ExistsError). A failure of the new
// values is not a MoveError.
type MoveError struct {
	Name string
	Err  error
}

func (e MoveError) Error() string { return "vault: move " + e.Name + ": " + e.Err.Error() }
func (e MoveError) Unwrap() error { return e.Err }

// MoveManyAndPut moves every item to the layer to (never overwriting, as Move)
// and stores the new values in putLayer (as PutMissing) in ONE locked vault
// write, then drops the grants of every moved name in both layers in one
// grants write, as MoveWithGrants does. All or nothing: the first check that
// fails (a missing record, a paused layer, a clash, a name stored since the
// caller looked) writes nothing and changes no grant. names may be empty.
//
// here is the project layer of the directory the request comes from (not
// Project: none). A move is refused inside the write when here is paused
// (ErrPaused) or holds the moved name or an alias of it, which would hide the
// moved record from here (MoveError with an Alias ExistsError). The grants edit
// is computed before the vault is written, so a damaged grants file or a
// failing editor changes nothing; when saving the grants still fails after the
// vault was written, the vault and its state are put back as they were (and
// only if that fails too is the error a GrantsStepError). The ids of the moved
// and new records, as stored, are in GrantsResult.IDs.
func (v *Vault) MoveManyAndPut(here Layer, moves []MoveItem, to, putLayer Layer, names []string, recs map[string]Record, ed GrantsEditor) (GrantsResult, error) {
	if len(names) > 0 || len(recs) > 0 {
		if err := checkPutMissing(putLayer, names, recs); err != nil {
			return GrantsResult{}, err
		}
	}
	for _, m := range moves {
		if err := checkName(m.Name); err != nil {
			return GrantsResult{}, err
		}
		if err := checkLayer(m.From); err != nil {
			return GrantsResult{}, err
		}
	}
	if err := checkLayer(to); err != nil {
		return GrantsResult{}, err
	}
	var res GrantsResult
	err := v.locked(true, func() error {
		var (
			moved   []movedNames
			st      *state
			aad     AAD
			pending []byte // the grants body to save once the vault is saved
		)
		defer func() { clear(pending) }()
		preVault, preState := v.st.readPair()
		if err := v.mutateLocked(func(b *body) error {
			if len(moves) > 0 && here.Project {
				if err := b.writable(here); err != nil {
					return err
				}
				own := b.secrets(here, false)
				for _, m := range moves {
					if nameTakenIn(own, m.Name) {
						return MoveError{Name: m.Name, Err: ExistsError{Name: m.Name, Alias: true}}
					}
				}
			}
			for _, m := range moves {
				mn := movedNames{names: []string{m.Name}, from: m.From, to: to}
				if w, ok := b.secrets(m.From, false)[m.Name]; ok {
					mn.names = append(mn.names, w.Aliases...)
				}
				if err := moveIn(b, m.Name, m.From, to, false); err != nil {
					return MoveError{Name: m.Name, Err: err}
				}
				if !m.From.same(to) {
					moved = append(moved, mn)
				}
			}
			if len(names) > 0 {
				if err := putMissingIn(b, putLayer, names, recs); err != nil {
					return err
				}
			}
			res.IDs = map[string]string{}
			for _, m := range moves {
				res.IDs[m.Name] = b.secrets(to, false)[m.Name].ID
			}
			for _, n := range names {
				res.IDs[n] = b.secrets(putLayer, false)[n].ID
			}
			if ed != nil && len(moved) > 0 {
				// Prepared here, saved below: a failure now writes nothing.
				gb, s, a, reset, err := v.st.loadGrants()
				if err != nil {
					return err
				}
				defer clear(gb)
				out, n, err := dropMoved(ed, gb, moved)
				if err != nil {
					return err
				}
				// out may share memory with gb, which is wiped when this callback
				// returns and before pending is saved: keep a copy of its own.
				st, aad, pending = s, a, bytes.Clone(out)
				res.Changed, res.Reset = n, reset
			}
			return nil
		}); err != nil {
			res = GrantsResult{}
			return err
		}
		if pending == nil {
			return nil
		}
		if err := v.st.saveGrants(st, aad, pending); err != nil {
			res = GrantsResult{}
			if rerr := v.st.restorePair(preVault, preState); rerr != nil {
				return GrantsStepError{Err: err}
			}
			return err
		}
		return nil
	})
	return res, err
}

// ReplaceWithGrants is Put for a value replacement: when the record already
// existed its grants are dropped (L7, R-API-07). Creating a record consults
// no editor. Metadata-only edits use Put and keep their grants.
func (v *Vault) ReplaceWithGrants(layer Layer, name string, rec Record, ed GrantsEditor) (GrantsResult, error) {
	if err := checkName(name); err != nil {
		return GrantsResult{}, err
	}
	if err := checkLayer(layer); err != nil {
		return GrantsResult{}, err
	}
	var res GrantsResult
	id := ""
	err := v.locked(true, func() error {
		existed := false
		var aliases []string
		if err := v.mutateLocked(func(b *body) error {
			if err := b.writable(layer); err != nil {
				return err
			}
			secrets := b.secrets(layer, true)
			old, ok := secrets[name]
			existed, aliases = ok, old.Aliases
			if err := putIn(secrets, name, rec, false); err != nil {
				b.dropEmptyProject(layer)
				return err
			}
			id = secrets[name].ID
			return nil
		}); err != nil {
			return err
		}
		if !existed {
			return nil
		}
		var err error
		res, err = v.editGrantsLocked(ed, func(ed GrantsEditor, body []byte) ([]byte, int, error) {
			return dropNames(ed, body, append([]string{name}, aliases...), layer.Key())
		})
		return err
	})
	res.RecordID = id
	return res, err
}

// EditWithGrants stores a metadata edit of an existing record, keeping its id
// (rec must carry the id it was read with). When the result is sensitive, the
// session and project grants of the record are dropped in the same locked
// operation and only its once grants stay (R-GRANT-02).
func (v *Vault) EditWithGrants(layer Layer, name string, rec Record, ed GrantsEditor) (GrantsResult, error) {
	if err := checkName(name); err != nil {
		return GrantsResult{}, err
	}
	if err := checkLayer(layer); err != nil {
		return GrantsResult{}, err
	}
	var res GrantsResult
	err := v.locked(true, func() error {
		id := ""
		var aliases []string
		if err := v.mutateLocked(func(b *body) error {
			if err := b.writable(layer); err != nil {
				return err
			}
			secrets := b.secrets(layer, false)
			if _, ok := secrets[name]; !ok {
				return withName(ErrNotFound, name)
			}
			if err := putIn(secrets, name, rec, true); err != nil {
				return err
			}
			id, aliases = secrets[name].ID, secrets[name].Aliases
			return nil
		}); err != nil {
			return err
		}
		if !rec.Sensitive {
			return nil
		}
		var err error
		res, err = v.editGrantsLocked(ed, func(ed GrantsEditor, body []byte) ([]byte, int, error) {
			return dropNonOnceNames(ed, body, append([]string{name}, aliases...), layer.Key(), id)
		})
		return err
	})
	return res, err
}

// RelinkWithGrants is Relink plus dropping every grant of the old project
// layer. Grants never follow a layer to the new root: relink can only narrow
// access, and the user grants again where they want it.
func (v *Vault) RelinkWithGrants(oldRoot, newRoot string, ed GrantsEditor) (int, GrantsResult, error) {
	to, label, err := repoRoot(newRoot)
	if err != nil {
		return 0, GrantsResult{}, err
	}
	from := looseRoot(oldRoot)
	n := 0
	var res GrantsResult
	err = v.locked(true, func() error {
		if err := v.mutateLocked(func(b *body) error {
			p := b.Projects[from]
			if p == nil {
				return ErrNotFound
			}
			if _, taken := b.Projects[to]; taken {
				return ErrExists
			}
			moved := *p // same id: the layer moves, it is not a new project
			moved.Label, moved.Origin = label, originOf(to)
			b.Projects[to] = &moved
			delete(b.Projects, from)
			n = len(p.Secrets)
			return nil
		}); err != nil {
			return err
		}
		var err error
		res, err = v.editGrantsLocked(ed, func(ed GrantsEditor, body []byte) ([]byte, int, error) {
			return ed.DropLayer(body, Layer{Project: true, Root: from}.Key())
		})
		return err
	})
	return n, res, err
}
