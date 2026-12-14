package cli

import (
	"fmt"
	"regexp"

	"github.com/spf13/cobra"

	"github.com/qbitdevz/qbit-vault/internal/mcp"
)

// sessionHostRE is the host part of a session id (the same set sessionRE allows).
var sessionHostRE = regexp.MustCompile(`^[a-z0-9-]+$`)

type sessionIDBody struct {
	OK      bool   `json:"ok"`
	Session string `json:"session"`
}

// newSessionID is `session-id`: it mints a session id for a host with no
// qbit-vault integration (docs/AGENT_INTEGRATIONS.md "Generic hosts"). It
// opens no vault, writes nothing and is not audited: the id is a label, not a
// credential (THREAT_MODEL R20).
func newSessionID(g *globals) *cobra.Command {
	var host string
	cmd := &cobra.Command{
		Use:   "session-id",
		Short: "Print a new session id for a host with no qbit-vault integration",
		Long: `Print a new session id <host>:<16 hex digits>, for a host that has no qbit-vault
integration. Mint one per agent session and set it in the agent's shell
environment:

  export QBIT_VAULT_SESSION=$(qbit-vault session-id --host hermes)

so 'once' and 'session' grants and 'exec' work. The user grants it with
'qbit-vault --session <id> grant NAME --scope session'. The id is a label, not
a credential. It needs no vault and writes nothing.`,
		Args: noArgs,
		RunE: func(cmd *cobra.Command, _ []string) error {
			// The host decides whether the id is valid (any host of
			// sessionHostRE gives an id of sessionRE), so check it before
			// minting.
			if !sessionHostRE.MatchString(host) {
				return usageError{"invalid --host: use letters a-z, digits and '-' only, e.g. hermes"}
			}
			id := mcp.NewSessionID(host)
			if g.JSON {
				return writeJSON(cmd.OutOrStdout(), sessionIDBody{OK: true, Session: id})
			}
			_, err := fmt.Fprintln(cmd.OutOrStdout(), id)
			return err
		},
	}
	cmd.Flags().StringVar(&host, "host", "shell", "host name, letters a-z, digits and '-' (default shell)")
	return cmd
}
