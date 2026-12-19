package cli

import (
	"context"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/qbitdevz/qbit-vault/internal/keychain"
	"github.com/qbitdevz/qbit-vault/internal/prompt"
	"github.com/qbitdevz/qbit-vault/internal/refusal"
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
	opts := keychain.Options{Passphrase: pass, Context: g.ctx, CanAsk: g.canAsk, Cancelled: userGaveUp}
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

// userGaveUp says an error of a passphrase dialog is the user giving up (a
// cancel or a timeout): the callers that wait for the dialog are told.
func userGaveUp(err error) bool {
	return errors.Is(err, prompt.ErrCancelled) || errors.Is(err, prompt.ErrTimeout)
}

// canAsk reports whether this process could show a dialog of its own. One that
// could not (no prompt backend, no terminal) does not wait for another
// process's dialog: it fails at once, as it did before the gate existed.
func (g *globals) canAsk() bool {
	b, err := newPrompt(g)
	if err != nil {
		return false
	}
	if a, ok := b.(interface{ Available() bool }); ok {
		return a.Available()
	}
	return true
}

// msgUnlockWaitDeclined is what an agent call answers when the unlock dialog a
// command at the terminal was showing was cancelled or timed out while it
// waited: unlike an agent's own cancel, that starts no 60-second cooldown.
const msgUnlockWaitDeclined = "the unlock dialog that was open was cancelled or not answered"

// hintUnlockWaitDeclined is its hint.
const hintUnlockWaitDeclined = "The unlock dialog that was open was cancelled or not answered. Stop and ask the user in the chat before calling a QBit Vault tool again; do not retry in a loop."

// msgUnlockWaitTimeout is what an agent call answers when the unlock dialog
// another process was showing was still open when its wait ended.
const msgUnlockWaitTimeout = "the unlock dialog that was open was not answered in time"

// hintUnlockWaitTimeout is its hint: like the cooldown's, it tells the agent to
// stop and ask the user.
const hintUnlockWaitTimeout = "The unlock dialog that was open was not answered in time. Stop and ask the user in the chat before calling a QBit Vault tool again; do not retry in a loop."

// unlockFailure maps what keychain.Unlock returned for a command that opens
// the vault. A dialog another process showed that was cancelled (or never
// ended) is the refusal the agent would have got from its own dialog: the
// cooldown one (S1). A caller whose call ended while it waited is cancelled,
// not declined.
func (g *globals) unlockFailure(err error) error {
	switch {
	case errors.Is(err, keychain.ErrUnlockDeclined) && g.broker:
		g.unlock.cooling = true
		if g.unlockHeldBack() {
			return errUnlockCooldown()
		}
		// The dialog was a terminal command's, cancelled or timed out: no
		// cooldown was started, so do not promise one.
		return refusal.New(refusal.VaultLocked, "").WithMessage(msgUnlockWaitDeclined).WithHint(hintUnlockWaitDeclined)
	case errors.Is(err, keychain.ErrUnlockTimeout) && g.broker:
		g.unlock.cooling = true
		return refusal.New(refusal.VaultLocked, "").WithMessage(msgUnlockWaitTimeout).WithHint(hintUnlockWaitTimeout)
	case errors.Is(err, context.Canceled) && g.callGone():
		return errCallCancelled()
	}
	return mapErr(err, "")
}
