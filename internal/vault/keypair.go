package vault

import "errors"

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
func (v *Vault) PutPairWithGrants(layer Layer, pair [2]NamedRecord, replace bool, ed GrantsEditor) (GrantsResult, error) {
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
