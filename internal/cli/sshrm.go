package cli

import (
	"errors"
	"fmt"
	"io"
	"slices"

	"github.com/spf13/cobra"

	"github.com/qbitdevz/qbit-vault/internal/audit"
	"github.com/qbitdevz/qbit-vault/internal/vault"
)

// ssh-rm (odd/tasks/ssh-keys.md S9): the SSH key NAME and its public key
// NAME_PUB leave the vault together, with all their grants, in one locked
// write. Like rm, nothing is kept as a previous value: that exists for a
// replace. The private value is read only to check that the record is an SSH
// key and is wiped at once.

type sshRmBody struct {
	OK         bool    `json:"ok"`
	Name       string  `json:"name"`
	PublicName *string `json:"public_name"`
	Layer      string  `json:"layer"`
	// Remote is "synced" or "pending" when the vault syncs.
	Remote string `json:"remote,omitempty"`
}

func newSSHRm(g *globals) *cobra.Command {
	var (
		lf  layerFlags
		yes bool
	)
	cmd := &cobra.Command{
		Use:   "ssh-rm NAME [--global|--project] [--yes]",
		Short: "Remove an SSH key and its public key from the vault (user-only)",
		Long: `Remove an SSH key from the vault (user-only).

Removes the SSH key NAME and, when it exists in the same layer with the
description "SSH public key of NAME", its public key NAME_PUB, with all their
grants, in one write, after a confirmation dialog (--yes confirms). Anything
else named NAME_PUB is left alone and the output says so. Nothing is kept as a
previous value, as for rm; servers that trust the key will stop accepting it.`,
		Args: nameArg,
		RunE: func(cmd *cobra.Command, args []string) error {
			name := args[0]
			pubName := name + sshPubSuffix
			if err := lf.validate(); err != nil {
				return err
			}
			if err := checkName(name); err != nil {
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
			g.pullBeforeCmd(cmd, s)
			e, err := findAskedToRemove(s, name, lf, cwd)
			if err != nil {
				return err
			}
			value := e.Record.Value.Reveal()
			_, raw, isKey := parseSSHKey(value)
			clear(value)
			e.Record.Value.Wipe()
			if isKey {
				wipeRawKey(raw)
			}
			if e.Name != name {
				// As for rm: removing through one of its names would be a surprise.
				return usageError{name + " is an alias of " + e.Name + "; run 'qbit-vault unalias " + name + "' to remove the alias or 'qbit-vault ssh-rm " + e.Name + "' to delete the key"}
			}
			if !isKey {
				return usageError{name + " is not an SSH key; use qbit-vault rm"}
			}

			// NAME_PUB goes with the key only when it is the one made for it.
			_, ownPub, keptPub, err := sshPairNames(s, e.Layer, name)
			if err != nil {
				return mapErr(err, "")
			}
			names := []string{name}
			if ownPub {
				names = append(names, pubName)
			}

			if !yes {
				ask, err := g.backend()
				if err != nil {
					return orInstead(err, usageError{msgConfirmNeeded})
				}
				loc := g.loc()
				q := loc.T("q.ssh_rm_alone", name, layerText(e.Layer))
				if len(names) == 2 {
					q = loc.T("q.ssh_rm", name, layerText(e.Layer), pubName)
				}
				if err := confirmChange(ask, q, usageError{msgConfirmNeeded}); err != nil {
					return err
				}
			}
			// NAME_PUB was the key's own when it was looked at, before the
			// dialog; the write looks again under the lock and keeps it if it
			// changed or went meanwhile.
			res, err := s.v.RemoveManyWithGrants(e.Layer, names, newGrantsEditor(), vault.RemoveOnlyIf(pubName, isOwnPublicRecord(name)))
			var step vault.GrantsStepError
			stepFailed := errors.As(err, &step)
			if err != nil && !stepFailed {
				return mapErr(err, name)
			}
			stderr := cmd.ErrOrStderr()
			g.noteGrantsReset(stderr, res.Reset)
			g.record(stderr, audit.Record{Event: audit.EventSSHRm, Names: res.Removed, Layer: auditLayer(e.Layer)})
			remoteState := g.pushAfterCmd(cmd, s)
			if stepFailed {
				// No cause: it may name a path.
				return fmt.Errorf("removed SSH key %s (%s), but ending its permissions failed; they are inert and cannot apply to a new key", name, layerText(e.Layer))
			}
			var removedPub *string
			if slices.Contains(res.Removed, pubName) {
				removedPub = &pubName
			}
			keptPub = keptPub || slices.Contains(res.Kept, pubName)
			if g.JSON {
				return writeJSON(cmd.OutOrStdout(), sshRmBody{OK: true, Name: name, PublicName: removedPub, Layer: layerName(e.Layer), Remote: remoteState})
			}
			line := fmt.Sprintf("removed SSH key %s (%s)", name, layerText(e.Layer))
			if removedPub != nil {
				line += " and " + pubName
			}
			line += "\n"
			if keptPub {
				line += fmt.Sprintf("kept %s: its description is not \"SSH public key of %s\"\n", pubName, name)
			}
			_, err = io.WriteString(cmd.OutOrStdout(), line)
			return err
		},
	}
	lf.bind(cmd)
	cmd.Flags().BoolVar(&yes, "yes", false, "remove without asking (for scripts)")
	return cmd
}
