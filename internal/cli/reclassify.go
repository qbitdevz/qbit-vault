package cli

import (
	"errors"
	"fmt"
	"sort"
	"strings"

	"github.com/spf13/cobra"

	"github.com/qbitdevz/qbit-vault/internal/audit"
	"github.com/qbitdevz/qbit-vault/internal/prompt"
	"github.com/qbitdevz/qbit-vault/internal/redact"
	"github.com/qbitdevz/qbit-vault/internal/vault"
)

// markedEntry is one entry reclassify marked as text, as --json reports it.
type markedEntry struct {
	Name  string `json:"name"`
	Layer string `json:"layer"`
}

type reclassifyBody struct {
	OK     bool          `json:"ok"`
	Marked []markedEntry `json:"marked"`
	// Skipped counts the entries the user answered no to.
	Skipped int `json:"skipped"`
	// Remote is "synced" or "pending" when the vault syncs.
	Remote string `json:"remote,omitempty"`
}

// reclassifyCandidates are the entries of kind secret that look like
// identifiers (identifierEntry) in the layers reclassify looks at: the
// one named, else the global layer and this repository's. A paused layer is
// left alone (it cannot be written); naming it is the paused refusal. Only a
// value's length is read, never the value.
func reclassifyCandidates(s *session, lf layerFlags, cwd string) ([]vault.Entry, error) {
	var layers []vault.Layer
	if lf.explicit() {
		l, err := lf.pick(cwd)
		if err != nil {
			return nil, err
		}
		if err := pausedLayer(s.v, l, ""); err != nil {
			return nil, err
		}
		layers = []vault.Layer{l}
	} else {
		layers = []vault.Layer{vault.Global()}
		switch proj, err := vault.ProjectLayer(cwd); {
		case err == nil:
			layers = append(layers, proj)
		case !errors.Is(err, vault.ErrNoProject):
			return nil, mapErr(err, "")
		}
	}
	all, err := s.v.ListAll()
	if err != nil {
		return nil, mapErr(err, "")
	}
	defer wipeEntries(all)
	var out []vault.Entry
	for _, e := range all {
		if e.Paused || e.Unlinked || kindOf(e.Record) != "secret" || !identifierEntry(e) {
			continue
		}
		for _, l := range layers {
			if sameLayer(e.Layer, l) {
				out = append(out, e)
				break
			}
		}
	}
	// Name order (S7), whatever order the vault lists them in, so the
	// questions, the audit records and the output always match.
	sort.SliceStable(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out, nil
}

// newReclassify is `reclassify` (odd/tasks/identifier-entries.md S7): the
// entries of kind secret that look like identifiers become text entries when
// the user says so, one question each, in one locked write. The kind is the
// user's call, so only this command and `edit --kind` change it.
func newReclassify(g *globals) *cobra.Command {
	var (
		lf  layerFlags
		yes bool
	)
	cmd := &cobra.Command{
		Use:   "reclassify [--global|--project] [--yes]",
		Short: "Mark identifier-like secrets as text so they stop blocking prompts",
		Args:  noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			if err := lf.validate(); err != nil {
				return err
			}
			cwd, err := getwd()
			if err != nil {
				return err
			}
			s, err := g.openSession()
			if err != nil {
				return err
			}
			defer s.close()
			cands, err := reclassifyCandidates(s, lf, cwd)
			if err != nil {
				return err
			}
			var marked []vault.KindTarget
			skipped := 0
			if len(cands) > 0 && !yes {
				ask, err := g.backend()
				if err != nil {
					return orInstead(err, usageError{"confirmation required; pass --yes"})
				}
				loc := g.loc()
				for _, e := range cands {
					ok, err := ask.Confirm(loc.T("q.reclassify", oneLine(e.Name), layerLabel(e.Layer)))
					switch {
					case errors.Is(err, prompt.ErrUnavailable):
						return usageError{"confirmation required; pass --yes"}
					case err != nil:
						return mapErr(err, "")
					case ok:
						marked = append(marked, vault.KindTarget{Layer: e.Layer, Name: e.Name})
					default:
						skipped++
					}
				}
			} else {
				for _, e := range cands {
					marked = append(marked, vault.KindTarget{Layer: e.Layer, Name: e.Name})
				}
			}
			var changed []vault.KindTarget
			if len(marked) > 0 {
				if changed, err = s.v.SetKinds("text", marked); err != nil {
					return mapErr(err, "")
				}
				for _, t := range changed {
					g.record(cmd.ErrOrStderr(), audit.Record{Event: audit.EventEdit, Names: []string{t.Name}, Layer: auditLayer(t.Layer), Detail: "kind: secret -> text"})
				}
			}
			remoteState := ""
			if len(changed) > 0 {
				remoteState = g.pushAfterCmd(cmd, s)
			}
			if g.JSON {
				body := reclassifyBody{OK: true, Marked: []markedEntry{}, Skipped: skipped, Remote: remoteState}
				for _, t := range changed {
					body.Marked = append(body.Marked, markedEntry{Name: t.Name, Layer: layerName(t.Layer)})
				}
				return writeJSON(cmd.OutOrStdout(), body)
			}
			if len(cands) == 0 {
				_, err = fmt.Fprintln(cmd.OutOrStdout(), "nothing to reclassify")
				return err
			}
			names := make([]string, len(changed))
			for i, t := range changed {
				names[i] = t.Name
			}
			line := fmt.Sprintf("marked %d as text", len(changed))
			if len(names) > 0 {
				line += ": " + strings.Join(names, ", ")
			}
			_, err = fmt.Fprintln(cmd.OutOrStdout(), line)
			return err
		},
	}
	lf.bind(cmd)
	cmd.Flags().BoolVar(&yes, "yes", false, "mark every one without asking (for scripts)")
	return cmd
}

// identifierEntry reports whether a stored entry looks like an identifier
// (redact.IdentifierValue): its name or a short value says so, the name is not
// a credential name and the value carries no credential. The value is only
// inspected in memory and wiped.
func identifierEntry(e vault.Entry) bool {
	v := e.Record.Value.Reveal()
	defer clear(v)
	return redact.IdentifierValue(e.Name, v)
}
