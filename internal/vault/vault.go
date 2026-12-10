package vault

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/qbitdevz/qbit-vault/internal/secret"
)

// now is replaceable so tests can pin timestamps.
var now = time.Now

func baseName(root string) string { return filepath.Base(root) }

// Vault is an open, key-holding handle on one vault home. Every operation
// takes the cross-process lock (see acquireLock), then loads, mutates and
// persists the whole body; nothing is cached in memory, so reads see other
// processes' writes.
type Vault struct {
	mu sync.Mutex
	st *store
}

// Init creates an empty vault and its state file. It never overwrites an
// existing vault (ErrExists) and never reads the process environment. The
// caller supplies the vault id (see NewID) so the key can be stored under it
// before the vault exists.
func Init(home, vaultID string, key secret.Secret) (*Vault, error) {
	if err := checkKey(key); err != nil {
		return nil, err
	}
	if !vaultIDRE.MatchString(vaultID) {
		return nil, errors.New("vault: vault id must be a lowercase uuid v4")
	}
	v := &Vault{st: &store{home: home, key: key, id: vaultID}}
	err := v.locked(true, func() error {
		if _, err := os.Stat(filepath.Join(home, vaultFile)); err == nil {
			return ErrExists
		} else if !errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("vault: stat vault: %w", bare(err))
		}
		return v.mutateLocked(func(*body) error { return nil })
	})
	if err != nil {
		return nil, err
	}
	return v, nil
}

// Open opens an existing vault, verifying the key, the envelope and the
// rollback counter. A missing vault wraps os.ErrNotExist.
func Open(home string, key secret.Secret) (*Vault, error) {
	if err := checkKey(key); err != nil {
		return nil, err
	}
	v := &Vault{st: &store{home: home, key: key}}
	if err := v.read(func(*body) error { return nil }); err != nil {
		return nil, err
	}
	return v, nil
}

func (v *Vault) load() (*body, error) {
	pt, hdr, err := v.st.load()
	if err != nil {
		return nil, err
	}
	defer clear(pt)
	return decodeBody(pt, hdr.Device)
}

// locked runs fn holding the in-process mutex and the vault lock file. With
// create false a missing home is reported as not-exist instead of created.
func (v *Vault) locked(create bool, fn func() error) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if create {
		if err := os.MkdirAll(v.st.home, dirMode); err != nil {
			return fmt.Errorf("vault: create home: %w", bare(err))
		}
		if err := secureDir(v.st.home, "home"); err != nil {
			return err
		}
	}
	release, err := acquireLock(v.st.home)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return fmt.Errorf("vault: read vault: %w", os.ErrNotExist)
		}
		return err
	}
	defer release()
	return fn()
}

func (v *Vault) read(fn func(*body) error) error {
	return v.locked(false, func() error {
		b, err := v.load()
		if err != nil {
			return err
		}
		return fn(b)
	})
}

func (v *Vault) mutate(fn func(*body) error) error {
	return v.locked(true, func() error { return v.mutateLocked(fn) })
}

// mutateLocked is mutate for a caller that already holds the lock.
func (v *Vault) mutateLocked(fn func(*body) error) error {
	b := newBody()
	if _, err := os.Stat(filepath.Join(v.st.home, vaultFile)); err == nil {
		if b, err = v.load(); err != nil {
			return err
		}
	} else {
		// A first save: the device id it will record names this device.
		b.device = v.st.deviceForNew()
		b.clock = newClock(b.device, b)
	}
	before := b.index()
	if err := fn(b); err != nil {
		return err
	}
	pt, err := encodeBody(b, before)
	if err != nil {
		return errors.New("vault: body encoding failed")
	}
	defer clear(pt)
	return v.st.save(pt)
}

func stamp() string { return now().UTC().Format(time.RFC3339) }

// Put stores rec under name in layer, replacing any existing record while
// keeping its CreatedAt.
func (v *Vault) Put(layer Layer, name string, rec Record) error {
	if err := checkName(name); err != nil {
		return err
	}
	if err := checkLayer(layer); err != nil {
		return err
	}
	return v.mutate(func(b *body) error {
		if err := b.writable(layer); err != nil {
			return err
		}
		return putIn(b.secrets(layer, true), name, rec, true)
	})
}

// putIn stores rec under name in secrets, keeping the CreatedAt of a record
// it replaces. The record keeps its ID only when keepID is set and rec
// carries the ID of the record being replaced (a metadata edit); a new
// record or a replaced value gets a fresh one. A record that is replaced keeps
// its aliases and rec.Aliases is ignored: a value or a metadata change never
// adds or removes a name (AddAlias and RemoveAliasWithGrants do). A new record
// cannot take a name that is an alias in the layer: ErrExists, nothing stored.
func putIn(secrets map[string]wireRecord, name string, rec Record, keepID bool) error {
	old, existed := secrets[name]
	if !existed && aliasClaimed(secrets, name) {
		return ExistsError{Name: name}
	}
	keep := keepID && existed && old.ID != "" && rec.ID == old.ID
	if !keep {
		rec.ID = newRecordID()
	}
	ts := stamp()
	rec.CreatedAt, rec.UpdatedAt = ts, ts
	if old, ok := secrets[name]; ok && old.CreatedAt != "" {
		rec.CreatedAt = old.CreatedAt
	}
	w := toWire(rec)
	w.Aliases = old.Aliases
	switch {
	case existed && keep:
		w.Previous = old.Previous // a metadata edit never touches it
	case existed:
		w.Previous = previousAfterReplace(old, w, ts)
	}
	secrets[name] = w
	return nil
}

// Remove deletes name from layer.
func (v *Vault) Remove(layer Layer, name string) error {
	_, err := v.RemoveWithGrants(layer, name, nil)
	return err
}

// Move relocates name between layers keeping value and metadata. If the
// target already holds the name, Move fails with ErrExists unless overwrite.
func (v *Vault) Move(name string, from, to Layer, overwrite bool) error {
	_, err := v.MoveWithGrants(name, from, to, overwrite, nil)
	return err
}

func moveIn(b *body, name string, from, to Layer, overwrite bool) error {
	src := b.secrets(from, false)
	w, ok := src[name]
	if !ok {
		return withName(ErrNotFound, name)
	}
	if from.same(to) {
		return nil
	}
	if err := b.writable(from); err != nil {
		return err
	}
	if err := b.writable(to); err != nil {
		return err
	}
	dst := b.secrets(to, true)
	_, exists := dst[name]
	// A clash with an alias is settled before the one with a secret of the same
	// name: overwriting that secret never resolves it, so it is refused whatever
	// the caller said about overwriting.
	if !exists && aliasClaimed(dst, name) {
		b.dropEmptyProject(to)
		return ExistsError{Name: name, Alias: true}
	}
	// The record brings its aliases: none may be a name or an alias of the
	// target layer (the record it overwrites goes, with its aliases).
	rest := make(map[string]wireRecord, len(dst))
	for n, r := range dst {
		if n != name {
			rest[n] = r
		}
	}
	for _, a := range w.Aliases {
		if a == name || nameTakenIn(rest, a) {
			b.dropEmptyProject(to)
			return ExistsError{Name: a, Alias: true}
		}
	}
	if exists && !overwrite {
		b.dropEmptyProject(to)
		return ExistsError{Name: name}
	}
	dst[name] = w
	delete(src, name)
	b.dropEmptyProject(from)
	return nil
}

// Resolve finds name for cwd: the project of cwd first, then global. In each
// layer name is a secret or an alias of one (aliases.go); the Record answered
// carries the name of the record itself in Name, whatever was asked.
func (v *Vault) Resolve(name, cwd string) (Record, Layer, error) {
	if err := checkName(name); err != nil {
		return Record{}, Layer{}, err
	}
	layer, err := ProjectLayer(cwd)
	if err != nil && !errors.Is(err, ErrNoProject) {
		return Record{}, Layer{}, err
	}
	var (
		rec   Record
		found Layer
	)
	err2 := v.read(func(b *body) error {
		if layer.Project {
			if p := b.Projects[layer.Root]; p != nil {
				own, w, n := lookupCount(p.Secrets, name)
				if n == 1 {
					if b.pausedRoot(layer.Root) {
						// Never the global value instead: it is not the one
						// this repository's project meant.
						return withName(ErrPaused, name)
					}
					rec, found = fromWire(own, w), Layer{Project: true, Root: layer.Root, Label: p.Label}
					return nil
				}
				if n > 1 {
					// An alias two records of this repository claim is
					// nobody's (STORAGE.md § Aliases): the lookup stops here,
					// never at the global secret of that name.
					return withName(ErrNotFound, name)
				}
			}
		}
		if own, w, ok := lookupIn(b.Global, name); ok {
			rec, found = fromWire(own, w), Global()
			return nil
		}
		return withName(ErrNotFound, name)
	})
	return rec, found, err2
}

// List returns what cwd can see: its project's secrets plus the global ones
// they do not override.
func (v *Vault) List(cwd string) ([]Entry, error) {
	layer, err := ProjectLayer(cwd)
	if err != nil && !errors.Is(err, ErrNoProject) {
		return nil, err
	}
	var out []Entry
	err = v.read(func(b *body) error {
		overridden := map[string]bool{}
		if layer.Project {
			if p := b.Projects[layer.Root]; p != nil {
				l := Layer{Project: true, Root: layer.Root, Label: p.Label}
				paused := b.pausedRoot(layer.Root)
				for n, w := range p.Secrets {
					_, over := b.Global[n]
					overridden[n] = true
					// A project alias answers its name here before the global
					// secret of that name does (Resolve), so it hides it as well.
					for _, a := range w.Aliases {
						overridden[a] = true
					}
					out = append(out, Entry{Name: n, Layer: l, Record: fromWire(n, w), OverridesGlobal: over, Paused: paused, LayerID: p.ID})
				}
			}
		}
		for n, w := range b.Global {
			if !overridden[n] {
				out = append(out, Entry{Name: n, Layer: Global(), Record: fromWire(n, w)})
			}
		}
		return nil
	})
	sortEntries(out)
	return out, err
}

// ListAll returns every record in every layer.
func (v *Vault) ListAll() ([]Entry, error) {
	var out []Entry
	err := v.read(func(b *body) error {
		for n, w := range b.Global {
			out = append(out, Entry{Name: n, Layer: Global(), Record: fromWire(n, w)})
		}
		for root, p := range b.Projects {
			l := Layer{Project: true, Root: root, Label: p.Label}
			paused := b.pausedRoot(root)
			for n, w := range p.Secrets {
				_, over := b.Global[n]
				out = append(out, Entry{Name: n, Layer: l, Record: fromWire(n, w), OverridesGlobal: over, Paused: paused, LayerID: p.ID})
			}
		}
		// Layers from other devices with no root here: listed, marked, and
		// never resolved (no Root, so no command can address them).
		for _, p := range b.unlinked {
			l := Layer{Project: true, Label: p.Label}
			for n, w := range p.Secrets {
				out = append(out, Entry{Name: n, Layer: l, Record: fromWire(n, w), Unlinked: true, LayerID: p.ID})
			}
		}
		return nil
	})
	sortEntries(out)
	return out, err
}

func sortEntries(es []Entry) {
	sort.Slice(es, func(i, j int) bool {
		a, b := es[i], es[j]
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.Layer.Project != b.Layer.Project {
			return !a.Layer.Project
		}
		return strings.Compare(a.Layer.Root, b.Layer.Root) < 0
	})
}
