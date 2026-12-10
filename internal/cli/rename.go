package cli

import (
	"errors"
	"fmt"

	"github.com/spf13/cobra"

	"github.com/qbitdevz/qbit-vault/internal/audit"
	"github.com/qbitdevz/qbit-vault/internal/prompt"
	"github.com/qbitdevz/qbit-vault/internal/vault"
)

// renameQuestion is what rename asks without --yes (S10). English only for
// now: the catalog keys are added with the other CLI questions (q.remove,
// q.overwrite). %[1]s is OLD, %[2]s is NEW, %[3]s the layer as whereText
// writes it.
const renameQuestion = "Rename %[1]s to %[2]s in %[3]s? Its permissions end."

type renameBody struct {
	OK      bool        `json:"ok"`
	Old     string      `json:"old"`
	New     string      `json:"new"`
	Layer   string      `json:"layer"`
	Project *projectRef `json:"project"`
	// GrantsDropped counts the grants of the old name the rename dropped;
	// omitted when none.
	GrantsDropped int `json:"grants_dropped,omitempty"`
	// Remote is "synced" or "pending" when the vault syncs.
	Remote string `json:"remote,omitempty"`
}

func renameArgs(_ *cobra.Command, args []string) error {
	if len(args) != 2 {
		return usageError{"usage: rename OLD NEW"}
	}
	return nil
}

func newRename(g *globals) *cobra.Command {
	var (
		lf  layerFlags
		yes bool
	)
	cmd := &cobra.Command{
		Use:   "rename OLD NEW [--global|--project] [--yes]",
		Short: "Rename a secret in its layer, keeping its value (its grants end)",
		Args:  renameArgs,
		RunE: func(cmd *cobra.Command, args []string) error {
			oldName, newName := args[0], args[1]
			if err := lf.validate(); err != nil {
				return err
			}
			// Without --yes the user is asked on the controlling terminal
			// (L4); with none, --yes is required.
			var ask prompt.Backend
			if !yes {
				var err error
				if ask, err = g.backend(); err != nil {
					return orInstead(err, usageError{"confirmation required; pass --yes"})
				}
			}
			if err := checkName(oldName); err != nil {
				return err
			}
			// NEW follows the rules of set; its name is never echoed.
			if err := checkName(newName); err != nil {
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
			e, err := findEntry(s, oldName, lf, cwd)
			if err != nil {
				return err
			}
			e.Record.Value.Wipe()
			exists := usageError{newName + " already exists in " + layerName(e.Layer)}
			// Refuse before asking; the vault checks again under its lock.
			taken, err := s.v.NameTaken(e.Layer, newName)
			if err != nil {
				return mapErr(err, newName)
			}
			if taken {
				return exists
			}
			if !yes {
				loc := g.loc()
				q := fmt.Sprintf(renameQuestion, oldName, newName, whereText(loc, e.Layer))
				if err := confirmChange(ask, q, usageError{"confirmation required; pass --yes"}); err != nil {
					return err
				}
			}
			res, err := s.v.RenameWithGrants(e.Layer, oldName, newName, newGrantsEditor())
			if errors.Is(err, vault.ErrExists) {
				return exists
			}
			if err != nil {
				return mapErr(err, oldName)
			}
			g.noteGrantsReset(cmd.ErrOrStderr(), res.Reset)
			g.record(cmd.ErrOrStderr(), audit.Record{Event: audit.EventRename, Names: []string{newName}, Layer: auditLayer(e.Layer), Detail: oldName + " -> " + newName})
			remoteState := g.pushAfterCmd(cmd, s)
			if g.JSON {
				return writeJSON(cmd.OutOrStdout(), renameBody{OK: true, Old: oldName, New: newName, Layer: layerName(e.Layer), Project: projectOf(e.Layer), GrantsDropped: res.Changed, Remote: remoteState})
			}
			_, err = fmt.Fprintf(cmd.OutOrStdout(), "renamed %s to %s (%s)\n", oldName, newName, layerText(e.Layer))
			return err
		},
	}
	lf.bind(cmd)
	cmd.Flags().BoolVar(&yes, "yes", false, "rename without asking (for scripts)")
	return cmd
}
