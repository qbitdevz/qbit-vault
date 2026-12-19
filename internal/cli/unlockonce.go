package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/qbitdevz/qbit-vault/internal/keychain"
	"github.com/qbitdevz/qbit-vault/internal/prompt"
)

// msgDialogOpen is what a command at a terminal says when it needs the key
// while another process is already showing the unlock dialog: it opens none
// and waits for that one (odd/tasks/unlock-dialog-once.md S2).
const msgDialogOpen = "an unlock dialog is already open; answer it"

// keychainOptions are the keychain options of a command that may ask for the
// vault's passphrase through pass: one unlock dialog per vault home, however
// many processes need the key. A caller that finds one open waits for it,
// bounded by the prompt timeout and by its own call; a command at a terminal
// says so on stderr, an agent call says nothing (S1, S2).
func (g *globals) keychainOptions(pass keychain.PassphraseFunc) keychain.Options {
	opts := keychain.Options{Passphrase: pass, Context: g.ctx}
	if d, err := prompt.ResolveTimeout(g.getenv); err == nil {
		opts.DialogWait = d
	}
	if !g.broker {
		opts.OnDialogWait = func() {
			var w io.Writer = os.Stderr
			if g.stderr != nil {
				w = g.stderr
			}
			fmt.Fprintln(w, msgDialogOpen)
		}
	}
	return opts
}

// unlockFailure maps what keychain.Unlock returned for a command that opens
// the vault. A dialog another process showed that was cancelled (or never
// ended) is the refusal the agent would have got from its own dialog: the
// cooldown one (S1). A caller whose call ended while it waited is cancelled,
// not declined.
func (g *globals) unlockFailure(err error) error {
	switch {
	case errors.Is(err, keychain.ErrUnlockDeclined) && g.broker:
		g.unlock.cooling = true
		return errUnlockCooldown()
	case errors.Is(err, context.Canceled) && g.callGone():
		return errCallCancelled()
	}
	return mapErr(err, "")
}
