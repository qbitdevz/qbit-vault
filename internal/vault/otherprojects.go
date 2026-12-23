package vault

import (
	"errors"
	"sort"
)

// OtherProjectSecret is one entry stored in a project layer other than the
// caller's, as the agent may learn it (odd/tasks/agent-guidance.md S4): the
// name, the kind, the description and the label of the layer's repository
// (its base name, which every other listing already shows). It has no value,
// no aliases, no record id, no root and no grant: from this directory the name
// still does not resolve and nothing can use it.
type OtherProjectSecret struct {
	Name        string
	Kind        string // "secret" or "text"
	Description string
	Project     string // label of the project layer it is stored in
}

// OtherProjectRecord is an entry of another project's layer with what a
// dialog needs to offer moving it to the global layer: the layer it is stored
// in (with its root, which no response to an agent ever carries), its
// sensitive flag and its allowlist. It still has no value.
type OtherProjectRecord struct {
	OtherProjectSecret
	Layer     Layer
	Sensitive bool
	Binaries  []string
	// Aliases are the other names of the record in its layer: the moved record
	// brings them to the global layer.
	Aliases []string
}

// OtherProjects returns the entries of every project layer that is not the
// one cwd belongs to, sorted by name, then project label. A linked worktree is
// its main clone's project (ProjectLayer), so its own layer is never "other";
// outside a repository every project layer is. A paused layer of another
// repository is listed like any other. Layers a sync brought from another
// device and that have no root here are left out: they are not resolvable
// anywhere on this device and one of them may be this very repository
// (UnlinkedMatch tells the agent about that). Values are never decoded into
// the result.
func (v *Vault) OtherProjects(cwd string) ([]OtherProjectSecret, error) {
	rows, err := v.OtherProjectRecords(cwd)
	if err != nil {
		return nil, err
	}
	out := make([]OtherProjectSecret, len(rows))
	for i, r := range rows {
		out[i] = r.OtherProjectSecret
	}
	return out, nil
}

// OtherProjectRecords is OtherProjects with each entry's layer, sensitive flag
// and allowlist: for the user-facing request dialog, never for a response to
// an agent (the layer carries the repository root).
func (v *Vault) OtherProjectRecords(cwd string) ([]OtherProjectRecord, error) {
	own := ""
	layer, err := ProjectLayer(cwd)
	switch {
	case err == nil:
		own = layer.Root
	case !errors.Is(err, ErrNoProject):
		return nil, err
	}
	var rows []OtherProjectRecord
	err = v.read(func(b *body) error {
		for root, p := range b.Projects {
			if root == own {
				continue
			}
			for n, w := range p.Secrets {
				rows = append(rows, OtherProjectRecord{
					OtherProjectSecret: OtherProjectSecret{Name: n, Kind: kindName(w.Kind), Description: w.Description, Project: p.Label},
					Layer:              Layer{Project: true, Root: root, Label: p.Label},
					Sensitive:          w.Sensitive,
					Binaries:           append([]string(nil), w.Binaries...),
					Aliases:            append([]string(nil), w.Aliases...),
				})
			}
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	sort.Slice(rows, func(i, j int) bool {
		a, b := rows[i], rows[j]
		if a.Name != b.Name {
			return a.Name < b.Name
		}
		if a.Project != b.Project {
			return a.Project < b.Project
		}
		return a.Layer.Root < b.Layer.Root
	})
	return rows, nil
}

// MoveCheck reports, without writing anything, whether Move(name, from, to,
// false) would succeed: it runs the same checks (the secret exists in from, no
// paused layer, no name or alias clash in to) on a body read for this call and
// thrown away. ErrNotFound, ErrPaused and ExistsError are the answers.
func (v *Vault) MoveCheck(name string, from, to Layer) error {
	if err := checkName(name); err != nil {
		return err
	}
	if err := checkLayer(from); err != nil {
		return err
	}
	if err := checkLayer(to); err != nil {
		return err
	}
	return v.read(func(b *body) error { return moveIn(b, name, from, to, false) })
}
