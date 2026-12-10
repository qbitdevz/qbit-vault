package vault

import "errors"

var errBadKind = errors.New("vault: kind must be secret or text")

// KindTarget names one record whose kind SetKinds changes.
type KindTarget struct {
	Layer Layer
	Name  string
}

// SetKinds sets the kind of every target to kind ("secret" or "text") in one
// locked write, as `edit --kind` does for one record: the value, the record id,
// its grants, its previous value and the other metadata stay. A target that no
// longer exists, or is already of that kind, is skipped; the targets changed
// are returned, in order. A paused layer is ErrPaused and nothing is written.
func (v *Vault) SetKinds(kind string, targets []KindTarget) ([]KindTarget, error) {
	if kind != "secret" && kind != "text" {
		return nil, errBadKind
	}
	for _, t := range targets {
		if err := checkName(t.Name); err != nil {
			return nil, err
		}
		if err := checkLayer(t.Layer); err != nil {
			return nil, err
		}
	}
	var changed []KindTarget
	err := v.mutate(func(b *body) error {
		changed = nil
		for _, t := range targets {
			if err := b.writable(t.Layer); err != nil {
				return err
			}
			recs := b.secrets(t.Layer, false)
			w, ok := recs[t.Name]
			if !ok || kindName(w.Kind) == kind {
				continue
			}
			rec := fromWire(t.Name, w)
			rec.Kind = kind
			err := putIn(recs, t.Name, rec, true)
			rec.Value.Wipe()
			if err != nil {
				return err
			}
			changed = append(changed, t)
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	return changed, nil
}

// kindName is the kind of a stored record: an empty one is secret.
func kindName(k string) string {
	if k == "" {
		return "secret"
	}
	return k
}
