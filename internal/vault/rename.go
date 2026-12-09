package vault

// nameTakenIn reports whether name is already used in secrets, one layer's
// map. It is the one place that decides a name is taken: rename uses it, and
// the aliases of a record (odd/tasks/repeat-requests.md S11, T8) must be
// checked here too, so a name used by a secret or by an alias is refused.
func nameTakenIn(secrets map[string]wireRecord, name string) bool {
	_, ok := secrets[name]
	return ok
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

// RenameWithGrants renames the record oldName of layer to newName in one
// locked write, then drops the grants of oldName in the same operation (vault
// first, then grants). The record keeps its value, metadata, creation time and
// previous value (and, once records have them, its aliases: they travel in
// the wire record). It gets a new id, so no grant of the old record can apply
// to it even if the grants write is interrupted. newName must not be used in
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
	var res GrantsResult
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
				return withName(ErrExists, newName)
			}
			w.ID = newRecordID()
			secrets[newName] = w
			delete(secrets, oldName)
			return nil
		}); err != nil {
			return err
		}
		var err error
		res, err = v.editGrantsLocked(ed, func(ed GrantsEditor, body []byte) ([]byte, int, error) {
			return ed.DropRecord(body, oldName, layer.Key())
		})
		return err
	})
	return res, err
}
