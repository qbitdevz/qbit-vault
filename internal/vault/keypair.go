package vault

import "errors"

type pairOptions struct {
	redescribe func(name string, old Record) (string, bool)
}

// PairOption changes how PutPairWithGrants replaces a record.
type PairOption func(*pairOptions)

// RedescribeReplaced calls fn for each record the pair replaces, with its name
// and a copy of the record it replaces (its value included, wiped when fn returns);
// when fn reports true the record gets the description it returns instead of
// keeping the old one. It is not called for a record that is new. A function
// that never reports true changes nothing.
func RedescribeReplaced(fn func(name string, old Record) (string, bool)) PairOption {
	return func(o *pairOptions) { o.redescribe = fn }
}

// PutPairWithGrants stores the two records of a generated key pair (the
// private key and its public line) in layer in one locked write, so a reader
// never sees one without the other. With replace false a name that is already
// a record or an alias of layer is ErrExists (ExistsError, Alias set for an
// alias) and nothing is written. With replace true an existing record is
// replaced like any value replacement: it keeps its description, sensitive
// flag, binaries and hosts, its aliases stay, the value it had is kept as its
// previous value (STORAGE.md § Previous value), and its grants are dropped in
// the same operation; the kind is the one the caller gives. A name that is an
// alias is never replaced: ExistsError with Alias set, whatever replace says.
// When the pair is stored but dropping the old grants fails, the error is a
// GrantsStepError (as for RenameWithGrants).
//
// RedescribeReplaced lets the caller change the description a replaced record
// keeps.
func (v *Vault) PutPairWithGrants(layer Layer, pair [2]NamedRecord, replace bool, ed GrantsEditor, opts ...PairOption) (GrantsResult, error) {
	var o pairOptions
	for _, opt := range opts {
		opt(&o)
	}
	if pair[0].Name == pair[1].Name {
		return GrantsResult{}, errors.New("vault: names and records do not match")
	}
	for _, p := range pair {
		if err := checkName(p.Name); err != nil {
			return GrantsResult{}, err
		}
	}
	if err := checkLayer(layer); err != nil {
		return GrantsResult{}, err
	}
	var (
		res     GrantsResult
		dropFor []string // the replaced names and their aliases
	)
	err := v.locked(true, func() error {
		if err := v.mutateLocked(func(b *body) error {
			dropFor = dropFor[:0]
			if err := b.writable(layer); err != nil {
				return err
			}
			recs := b.secrets(layer, true)
			// Every clash is settled before the first record is stored.
			for _, p := range pair {
				old, ok := recs[p.Name]
				switch {
				case ok && !replace:
					b.dropEmptyProject(layer)
					return ExistsError{Name: p.Name}
				case !ok && aliasClaimed(recs, p.Name):
					b.dropEmptyProject(layer)
					return ExistsError{Name: p.Name, Alias: true}
				case ok:
					dropFor = append(append(dropFor, p.Name), old.Aliases...)
				}
			}
			for _, p := range pair {
				rec := p.Record
				if old, ok := recs[p.Name]; ok {
					rec.Description, rec.Sensitive = old.Description, old.Sensitive
					rec.Binaries, rec.Hosts = old.Binaries, old.Hosts
					if o.redescribe != nil {
						oldRec := fromWire(p.Name, old)
						d, change := o.redescribe(p.Name, oldRec)
						oldRec.Value.Wipe()
						if change {
							rec.Description = d
						}
					}
				}
				if err := putIn(recs, p.Name, rec, false); err != nil {
					b.dropEmptyProject(layer)
					return err
				}
			}
			return nil
		}); err != nil {
			return err
		}
		if len(dropFor) == 0 {
			return nil
		}
		var err error
		res, err = v.editGrantsLocked(ed, func(ed GrantsEditor, body []byte) ([]byte, int, error) {
			return dropNames(ed, body, dropFor, layer.Key())
		})
		if err != nil {
			// The pair is stored; only ending the old grants failed.
			return GrantsStepError{Err: err}
		}
		return nil
	})
	return res, err
}

type removeOptions struct {
	onlyIf map[string]func(Record) bool
}

// RemoveOption changes what RemoveManyWithGrants removes.
type RemoveOption func(*removeOptions)

// RemoveOnlyIf makes name (one of the names RemoveManyWithGrants is given)
// optional: it is removed only if, once the vault is locked for the write, it
// is still there and fn, given a copy of the record (wiped when fn returns),
// says true. A name that is gone is skipped without error, and one that fn
// refuses stays with its grants (GrantsResult.Kept). It is how a caller that
// decided what to remove earlier (a dialog ago) keeps what changed since.
func RemoveOnlyIf(name string, fn func(Record) bool) RemoveOption {
	return func(o *removeOptions) {
		if o.onlyIf == nil {
			o.onlyIf = map[string]func(Record) bool{}
		}
		o.onlyIf[name] = fn
	}
}

// RemoveManyWithGrants removes names from layer in one locked write and drops
// the grants of each of them and of their aliases (a grant is stored under the
// name it was asked with). Every name must exist: otherwise ErrNotFound names
// the first that does not and nothing changes. The grants edit is computed
// before the vault is written, so an edit that fails (a damaged grants file, a
// failing editor) leaves the vault and the grants as they were; only a failure
// to save the grants after the vault was written is a GrantsStepError, and then
// the records are gone. Nothing is kept as a previous value: that exists for a
// replace, not a removal, as for RemoveWithGrants.
//
// Without RemoveOnlyIf every name must exist. The result lists what was
// removed (GrantsResult.Removed) and what a RemoveOnlyIf left (Kept); at least
// one name has to be removed or the call is ErrNotFound.
func (v *Vault) RemoveManyWithGrants(layer Layer, names []string, ed GrantsEditor, opts ...RemoveOption) (GrantsResult, error) {
	var o removeOptions
	for _, opt := range opts {
		opt(&o)
	}
	if len(names) == 0 {
		return GrantsResult{}, errors.New("vault: no names to remove")
	}
	seen := map[string]bool{}
	for _, n := range names {
		if err := checkName(n); err != nil {
			return GrantsResult{}, err
		}
		if seen[n] {
			return GrantsResult{}, errors.New("vault: a name is listed twice")
		}
		seen[n] = true
	}
	if err := checkLayer(layer); err != nil {
		return GrantsResult{}, err
	}
	var res GrantsResult
	err := v.locked(true, func() error {
		var (
			st      *state
			aad     AAD
			pending []byte // the grants body to save once the vault is saved
			removed []string
			kept    []string
		)
		defer func() { clear(pending) }()
		if err := v.mutateLocked(func(b *body) error {
			recs := b.secrets(layer, false)
			var dropFor []string
			removed, kept = nil, nil
			for _, n := range names {
				w, ok := recs[n]
				if cond := o.onlyIf[n]; cond != nil {
					if !ok {
						continue
					}
					rec := fromWire(n, w)
					stay := !cond(rec)
					rec.Value.Wipe()
					if stay {
						kept = append(kept, n)
						continue
					}
				} else if !ok {
					return withName(ErrNotFound, n)
				}
				removed = append(removed, n)
				dropFor = append(append(dropFor, n), w.Aliases...)
			}
			if len(removed) == 0 {
				return withName(ErrNotFound, names[0])
			}
			if ed != nil {
				// Prepared here, saved below: a failure now writes nothing.
				grantsBody, s, a, reset, err := v.st.loadGrants()
				if err != nil {
					return err
				}
				defer clear(grantsBody)
				out, n, err := dropNames(ed, grantsBody, dropFor, layer.Key())
				if err != nil {
					return err
				}
				st, aad, pending = s, a, out
				res = GrantsResult{Changed: n, Reset: reset}
			}
			for _, n := range removed {
				delete(recs, n)
			}
			b.dropEmptyProject(layer)
			return nil
		}); err != nil {
			res = GrantsResult{}
			return err
		}
		res.Removed, res.Kept = removed, kept
		if pending != nil {
			if err := v.st.saveGrants(st, aad, pending); err != nil {
				// The records are removed; only ending their grants failed.
				return GrantsStepError{Err: err}
			}
		}
		return nil
	})
	return res, err
}
