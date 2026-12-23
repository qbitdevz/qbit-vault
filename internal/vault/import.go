package vault

import "errors"

// PutManyWithGrants stores several values in layer in one locked write (one
// snapshot), for `import`. names gives the order and must list exactly the
// keys of recs. A replaced record keeps the metadata it had (description,
// sensitive, binaries, hosts) and gets a new id, and its grants are dropped
// in the same operation, as for a single `set`. It returns the names that
// replaced an existing record. Nothing is written when any name is invalid.
func (v *Vault) PutManyWithGrants(layer Layer, names []string, recs map[string]Record, ed GrantsEditor) (GrantsResult, []string, error) {
	if len(names) == 0 || len(names) != len(recs) {
		return GrantsResult{}, nil, errors.New("vault: names and records do not match")
	}
	for _, n := range names {
		if err := checkName(n); err != nil {
			return GrantsResult{}, nil, err
		}
		if _, ok := recs[n]; !ok {
			return GrantsResult{}, nil, errors.New("vault: names and records do not match")
		}
	}
	if err := checkLayer(layer); err != nil {
		return GrantsResult{}, nil, err
	}
	var (
		res      GrantsResult
		replaced []string
		dropFor  [][]string // per replaced name: the name and its aliases
	)
	err := v.locked(true, func() error {
		if err := v.mutateLocked(func(b *body) error {
			replaced, dropFor = replaced[:0], dropFor[:0]
			if err := b.writable(layer); err != nil {
				return err
			}
			secrets := b.secrets(layer, true)
			for _, n := range names {
				rec := recs[n]
				if old, ok := secrets[n]; ok {
					replaced = append(replaced, n)
					dropFor = append(dropFor, append([]string{n}, old.Aliases...))
					rec.Kind, rec.Description, rec.Sensitive = old.Kind, old.Description, old.Sensitive
					rec.Binaries, rec.Hosts = old.Binaries, old.Hosts
				}
				if err := putIn(secrets, n, rec, false); err != nil {
					return err
				}
			}
			return nil
		}); err != nil {
			return err
		}
		if len(replaced) == 0 {
			return nil
		}
		var err error
		res, err = v.editGrantsLocked(ed, func(ed GrantsEditor, body []byte) ([]byte, int, error) {
			total := 0
			for _, names := range dropFor {
				out, k, err := dropNames(ed, body, names, layer.Key())
				if err != nil {
					return nil, 0, err
				}
				if out != nil {
					body = out
				}
				total += k
			}
			if total == 0 {
				return nil, 0, nil
			}
			return body, total, nil
		})
		return err
	})
	return res, replaced, err
}

// ExistsError is the ErrExists of PutMissing: Name is the one that was found.
// Alias is true when the clash is with an alias, not with a secret of that
// name: overwriting a secret cannot settle it (a move that would bring an alias
// into a layer that already uses the name).
type ExistsError struct {
	Name  string
	Alias bool
	// InVault is true when the clash was already in the vault's layer before
	// the change (two records claim one alias and nothing merged them), not
	// made by what the caller was writing (an import).
	InVault bool
}

func (e ExistsError) Error() string        { return ErrExists.Error() + ": " + e.Name }
func (e ExistsError) Is(target error) bool { return target == ErrExists }

// PutMissing stores several new values in layer in one locked write, for
// `request`. Unlike PutManyWithGrants it never replaces: when any name already
// exists in layer (it was stored since the caller looked) nothing is written
// and the error is ErrExists.
func (v *Vault) PutMissing(layer Layer, names []string, recs map[string]Record) error {
	if err := checkPutMissing(layer, names, recs); err != nil {
		return err
	}
	return v.mutate(func(b *body) error { return putMissingIn(b, layer, names, recs) })
}

// checkPutMissing is the validation of PutMissing, before the vault is opened.
func checkPutMissing(layer Layer, names []string, recs map[string]Record) error {
	if len(names) == 0 || len(names) != len(recs) {
		return errors.New("vault: names and records do not match")
	}
	for _, n := range names {
		if err := checkName(n); err != nil {
			return err
		}
		if _, ok := recs[n]; !ok {
			return errors.New("vault: names and records do not match")
		}
	}
	return checkLayer(layer)
}

// putMissingIn is what PutMissing writes into a body: nothing at all when a
// name is taken in layer.
func putMissingIn(b *body, layer Layer, names []string, recs map[string]Record) error {
	if err := b.writable(layer); err != nil {
		return err
	}
	secrets := b.secrets(layer, true)
	for _, n := range names {
		if nameTakenIn(secrets, n) {
			return ExistsError{Name: n}
		}
	}
	for _, n := range names {
		if err := putIn(secrets, n, recs[n], false); err != nil {
			return err
		}
	}
	return nil
}
