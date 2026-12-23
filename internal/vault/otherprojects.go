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
	own := ""
	layer, err := ProjectLayer(cwd)
	switch {
	case err == nil:
		own = layer.Root
	case !errors.Is(err, ErrNoProject):
		return nil, err
	}
	type row struct {
		OtherProjectSecret
		root string
	}
	var rows []row
	err = v.read(func(b *body) error {
		for root, p := range b.Projects {
			if root == own {
				continue
			}
			for n, w := range p.Secrets {
				rows = append(rows, row{OtherProjectSecret{Name: n, Kind: kindName(w.Kind), Description: w.Description, Project: p.Label}, root})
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
		return a.root < b.root
	})
	out := make([]OtherProjectSecret, len(rows))
	for i, r := range rows {
		out[i] = r.OtherProjectSecret
	}
	return out, nil
}
