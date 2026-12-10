package vault

import (
	"slices"
	"sort"
)

// Aliases (odd/tasks/repeat-requests.md S11, docs/STORAGE.md § Aliases): an
// alias is another name of one record in the same layer. It is stored in the
// record (`aliases`), so it travels with the record through backups, export
// and sync, and dies with it. In one layer a name is used by at most one thing:
// a secret, or an alias of one record (nameTakenIn is the one place that
// asks). A body that breaks this (two devices each gave the same alias to
// another record and nothing merged them yet) resolves that alias to nothing:
// a secret name always wins, and an alias that two records claim is nobody's,
// so a value is never injected for a name that points to two records.

// sortedAliases is the canonical form of an alias list: sorted, no repeats,
// nil when empty (so a record without aliases encodes no field).
func sortedAliases(in []string) []string {
	if len(in) == 0 {
		return nil
	}
	out := slices.Clone(in)
	sort.Strings(out)
	return slices.Compact(out)
}

// unionAliases merges two alias lists in canonical form.
func unionAliases(a, b []string) []string {
	return sortedAliases(append(slices.Clone(a), b...))
}

// lookupIn finds the record that asked stands for in one layer: the secret of
// that name, else the one record that has it as an alias. It reports false
// for a name nobody holds and for an alias two records claim.
func lookupIn(secrets map[string]wireRecord, asked string) (name string, w wireRecord, ok bool) {
	name, w, found := lookupCount(secrets, asked)
	return name, w, found == 1
}

// lookupCount is lookupIn that also says how many records answer: 1 for a
// secret name or a single alias claim, 0 for a name nobody holds, 2 or more
// for an alias several records claim. Resolve needs the difference between 0
// and 2: only a name nobody holds in the project layer may fall through to
// the global one.
func lookupCount(secrets map[string]wireRecord, asked string) (name string, w wireRecord, found int) {
	if w, ok := secrets[asked]; ok {
		return asked, w, 1
	}
	for n, r := range secrets {
		if slices.Contains(r.Aliases, asked) {
			name, w = n, r
			found++
		}
	}
	return name, w, found
}

// aliasClaimed reports whether some record of secrets has name as an alias.
func aliasClaimed(secrets map[string]wireRecord, name string) bool {
	for _, w := range secrets {
		if slices.Contains(w.Aliases, name) {
			return true
		}
	}
	return false
}

// checkAliasesIn refuses a layer in which an alias is also a secret name or
// belongs to two records. It names the alias.
func checkAliasesIn(secrets map[string]wireRecord) error {
	seen := map[string]bool{}
	for _, w := range secrets {
		for _, a := range w.Aliases {
			if _, isSecret := secrets[a]; isSecret || seen[a] {
				return ExistsError{Name: a}
			}
			seen[a] = true
		}
	}
	return nil
}

// dropNames drops the grants of every name of one record (its own and its
// aliases: a grant is stored under the name it was asked with) in layerKey.
func dropNames(ed GrantsEditor, body []byte, names []string, layerKey string) ([]byte, int, error) {
	total := 0
	for _, n := range names {
		out, k, err := ed.DropRecord(body, n, layerKey)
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
}

// dropNonOnceNames is dropNames for DropNonOnce: the session and project
// grants of the record under each of its names, once grants kept.
func dropNonOnceNames(ed GrantsEditor, body []byte, names []string, layerKey, recordID string) ([]byte, int, error) {
	total := 0
	for _, n := range names {
		out, k, err := ed.DropNonOnce(body, n, layerKey, recordID)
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
}

// AddAlias gives the record name of layer one more name, alias. The alias
// must be a valid name that no secret and no alias of the layer uses
// (ErrExists, the alias is named). The record keeps its id, value and
// metadata, so its grants stay; it is a change of the record for sync.
func (v *Vault) AddAlias(layer Layer, name, alias string) error {
	if err := checkName(name); err != nil {
		return err
	}
	if err := checkName(alias); err != nil {
		return err
	}
	if err := checkLayer(layer); err != nil {
		return err
	}
	return v.mutate(func(b *body) error {
		if err := b.writable(layer); err != nil {
			return err
		}
		secrets := b.secrets(layer, false)
		w, ok := secrets[name]
		if !ok {
			return withName(ErrNotFound, name)
		}
		if nameTakenIn(secrets, alias) {
			return ExistsError{Name: alias}
		}
		w.Aliases = unionAliases(w.Aliases, []string{alias})
		secrets[name] = w
		return nil
	})
}

// RemoveAliasWithGrants removes the alias of layer and drops the grants stored
// under that name, in the same locked operation (vault first, then grants). It
// returns the name of the record the alias belonged to. ErrNotFound when the
// layer has no such alias (a secret name is not one).
func (v *Vault) RemoveAliasWithGrants(layer Layer, alias string, ed GrantsEditor) (string, GrantsResult, error) {
	if err := checkName(alias); err != nil {
		return "", GrantsResult{}, err
	}
	if err := checkLayer(layer); err != nil {
		return "", GrantsResult{}, err
	}
	var (
		res  GrantsResult
		name string
	)
	err := v.locked(true, func() error {
		if err := v.mutateLocked(func(b *body) error {
			if err := b.writable(layer); err != nil {
				return err
			}
			secrets := b.secrets(layer, false)
			owner, w, ok := lookupIn(secrets, alias)
			if !ok || owner == alias {
				return withName(ErrNotFound, alias)
			}
			w.Aliases = sortedAliases(slices.DeleteFunc(slices.Clone(w.Aliases), func(a string) bool { return a == alias }))
			secrets[owner] = w
			name = owner
			return nil
		}); err != nil {
			return err
		}
		var err error
		res, err = v.editGrantsLocked(ed, func(ed GrantsEditor, body []byte) ([]byte, int, error) {
			return ed.DropRecord(body, alias, layer.Key())
		})
		return err
	})
	return name, res, err
}

// RecordName is the name of the record that asked stands for in layer (asked
// itself when it is a secret name), ErrNotFound when the layer has neither
// such a secret nor such an alias. A paused layer answers ErrPaused.
func (v *Vault) RecordName(layer Layer, asked string) (string, error) {
	if err := checkName(asked); err != nil {
		return "", err
	}
	if err := checkLayer(layer); err != nil {
		return "", err
	}
	var name string
	err := v.read(func(b *body) error {
		n, _, ok := lookupIn(b.secrets(layer, false), asked)
		if !ok {
			return withName(ErrNotFound, asked)
		}
		if layer.Project && b.pausedRoot(layer.Root) {
			return withName(ErrPaused, asked)
		}
		name = n
		return nil
	})
	return name, err
}
