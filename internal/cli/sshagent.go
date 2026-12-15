package cli

import (
	"errors"

	"github.com/qbitdevz/qbit-vault/internal/refusal"
	"github.com/qbitdevz/qbit-vault/internal/runner"
	"github.com/qbitdevz/qbit-vault/internal/secret"
)

// The per-command SSH agent of exec (odd/tasks/ssh-keys.md S5): `exec
// --ssh-agent NAME` and `as: "ssh-agent"` lend a stored SSH private key to one
// command; the runner serves it on a socket under <home>/run for the life of
// the command (internal/runner/sshagent.go).

const (
	// maxSSHAgentKeys is the most --ssh-agent flags of one exec.
	maxSSHAgentKeys = runner.MaxSSHAgentKeys

	// msgSSHAgentUnsupported is the usage error of --ssh-agent where the
	// agent is not offered (Windows).
	msgSSHAgentUnsupported = "ssh-agent is supported on Linux and macOS; use --secret-file"
	// msgSSHAgentUnsupportedBroker is the same for the contract, whose field
	// is `as`.
	msgSSHAgentUnsupportedBroker = `ssh-agent is supported on Linux and macOS; use as "file"`
	// msgSSHSocketPath is the refusal of a vault home whose agent socket path
	// would not fit a unix socket address.
	msgSSHSocketPath = "the vault home path is too long for an SSH agent socket"

	hintNotSSHKey  = "The value stored under that name is not an SSH private key. Ask the user to run 'qbit-vault ssh-keygen NAME' or 'qbit-vault ssh-import NAME --file PATH'; never ask for the key in the chat."
	hintSocketPath = "Ask the user to move the vault to a shorter path (--home or QBIT_VAULT_HOME), or use as: \"file\" with ssh -i."
)

// sshAgentOffered says whether this system offers the SSH agent; tests replace it.
var sshAgentOffered = runner.SSHAgentSupported

// checkSSHAgent runs before anything is claimed or started: the socket path
// of the vault home must fit, and every value must be an SSH private key that
// can be lent (names are the ones the caller asked for). The refusals carry
// the name or fixed text, never a value.
func checkSSHAgent(home string, keys []sshAgentKey) error {
	if len(keys) == 0 {
		return nil
	}
	if err := runner.CheckSSHSocketPath(home); err != nil {
		if errors.Is(err, runner.ErrSSHSocketPath) {
			// Named after the first key of the call: the refusal is about
			// lending that key, and it points the agent at its ssh-agent item.
			return refusal.New(refusal.Internal, keys[0].name).WithMessage(msgSSHSocketPath).WithHint(hintSocketPath)
		}
		return refusal.New(refusal.Internal, keys[0].name)
	}
	for _, k := range keys {
		if err := runner.CheckSSHKey(k.name, k.value); err != nil {
			var nk *runner.NotSSHKeyError
			if errors.As(err, &nk) {
				return refusal.New(refusal.Internal, k.name).WithMessage(nk.Error()).WithHint(hintNotSSHKey)
			}
			return refusal.New(refusal.Internal, k.name)
		}
	}
	return nil
}

// sshAgentKey is a key to lend: the name asked and its stored value.
type sshAgentKey struct {
	name  string
	value secret.Secret
}
