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
	// msgSSHAgentUnsupported is the usage error of --ssh-agent where the
	// agent is not offered (Windows).
	msgSSHAgentUnsupported = "ssh-agent is supported on Linux and macOS; use --secret-file"
	// msgSSHAgentUnsupportedBroker is the same for the contract, whose field
	// is `as`.
	msgSSHAgentUnsupportedBroker = `ssh-agent is supported on Linux and macOS; use as "file"`
	// msgSSHSocketPath is the refusal of a vault home whose agent socket path
	// would not fit a unix socket address.
	msgSSHSocketPath = "the vault home path is too long for an SSH agent socket"

	// msgSSHAgentCheck and hintSSHAgentCheck are the refusal of a check that
	// failed for a reason of its own (no path could be worked out); fixed text,
	// never the error's.
	msgSSHAgentCheck  = "the SSH agent could not be prepared"
	hintSSHAgentCheck = "Ask the user to run the command themselves with 'qbit-vault exec --ssh-agent NAME', or use as: \"file\" with ssh -i."

	// detailSSHAgentFailed is the `detail` of the finished exec record when the
	// agent stopped accepting connections before the command ended.
	detailSSHAgentFailed = "ssh-agent stopped accepting connections"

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
		// Nothing to lend; keys[0] below would not exist.
		return nil
	}
	if err := runner.CheckSSHSocketPath(home); err != nil {
		return sshAgentCheckRefusal(keys[0].name, err)
	}
	for _, k := range keys {
		if err := runner.CheckSSHKey(k.name, k.value); err != nil {
			return sshAgentCheckRefusal(k.name, err)
		}
	}
	return nil
}

// sshAgentCheckRefusal turns a failed check of the key name into its typed
// refusal. The two known failures have their own message and hint; any other
// gets a fixed message and hint, never the error's text. The socket-path
// refusal names the first key of the call: it is about lending that key, and
// it points the agent at its ssh-agent item.
func sshAgentCheckRefusal(name string, err error) error {
	var nk *runner.NotSSHKeyError
	switch {
	case errors.Is(err, runner.ErrSSHSocketPath):
		return refusal.New(refusal.Internal, name).WithMessage(msgSSHSocketPath).WithHint(hintSocketPath)
	case errors.As(err, &nk):
		return refusal.New(refusal.Internal, name).WithMessage(nk.Error()).WithHint(hintNotSSHKey)
	}
	return refusal.New(refusal.Internal, name).WithMessage(msgSSHAgentCheck).WithHint(hintSSHAgentCheck)
}

// sshAgentKey is a key to lend: the name asked and its stored value.
type sshAgentKey struct {
	name  string
	value secret.Secret
}
