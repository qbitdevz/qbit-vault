package vault

// nameTakenIn reports whether name is already used in one layer's records: by
// a secret or by an alias of any record (even one two records claim: it is
// taken, resolution answers nothing). It is the one place that decides a name
// is taken: rename, the creation of a secret, AddAlias and a move all ask it
// (odd/tasks/repeat-requests.md S11).
func nameTakenIn(secrets map[string]wireRecord, name string) bool {
	if _, ok := secrets[name]; ok {
		return true
	}
	return aliasClaimed(secrets, name)
}

// NameTaken reports whether name is used by a record in layer.
func (v *Vault) NameTaken(layer Layer, name string) (bool, error) {
	if err := checkName(name); err != nil {
		return false, err
	}
	if err := checkLayer(layer); err != nil {
		return false, err
	}
	taken := false
	err := v.read(func(b *body) error {
		taken = nameTakenIn(b.secrets(layer, false), name)
		return nil
	})
	return taken, err
}

// GrantsStepError is the error of RenameWithGrants when the vault write was
// saved and the grants step after it failed: the rename is done, only the
// cleanup of the old name's grants is not. They are inert (a grant is bound to
// the record id, and the renamed record has a new one).
type GrantsStepError struct{ Err error }

func (e GrantsStepError) Error() string { return "vault: grants step failed: " + e.Err.Error() }
func (e GrantsStepError) Unwrap() error { return e.Err }

// RenameWithGrants renames the record oldName of layer to newName in one
// locked write, then drops the grants of oldName in the same operation (vault
// first, then grants). The record keeps its value, metadata, creation time and
// previous value and its aliases (they travel in the wire record). It gets a
// new id, so no grant of the old record can apply to it even if the grants
// write is interrupted; its last-use history on this device (usage.enc, which
// is keyed by id) moves to the new id in the same locked step, because the
// value is the same. newName must not be used in
// the layer (ErrExists), which includes renaming a name to itself.
//
// Records are keyed by name in the body and in the sync merge, so a rename
// is a deletion of oldName (a tombstone) plus a new record under newName with
// a new clock, both stamped by the save like any other change.
func (v *Vault) RenameWithGrants(layer Layer, oldName, newName string, ed GrantsEditor) (GrantsResult, error) {
	if err := checkName(oldName); err != nil {
		return GrantsResult{}, err
	}
	if err := checkName(newName); err != nil {
		return GrantsResult{}, err
	}
	if err := checkLayer(layer); err != nil {
		return GrantsResult{}, err
	}
	var (
		res          GrantsResult
		aliases      []string
		oldID, newID string
	)
	err := v.locked(true, func() error {
		if err := v.mutateLocked(func(b *body) error {
			if err := b.writable(layer); err != nil {
				return err
			}
			secrets := b.secrets(layer, false)
			w, ok := secrets[oldName]
			if !ok {
				return withName(ErrNotFound, oldName)
			}
			if nameTakenIn(secrets, newName) {
				return ExistsError{Name: newName}
			}
			aliases = w.Aliases
			oldID = w.ID
			w.ID = newRecordID()
			newID = w.ID
			secrets[newName] = w
			delete(secrets, oldName)
			return nil
		}); err != nil {
			return err
		}
		// Best effort, like every write of the usage file: losing the history
		// never fails a rename that is already saved.
		v.moveUsageLocked(oldID, newID)
		var err error
		res, err = v.editGrantsLocked(ed, func(ed GrantsEditor, body []byte) ([]byte, int, error) {
			return dropNames(ed, body, append([]string{oldName}, aliases...), layer.Key())
		})
		if err != nil {
			return GrantsStepError{Err: err}
		}
		return nil
	})
	return res, err
}
