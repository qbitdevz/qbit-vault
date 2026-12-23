package cli

import (
	"errors"
	"time"

	"github.com/qbitdevz/qbit-vault/internal/keychain"
	"github.com/qbitdevz/qbit-vault/internal/prompt"
	"github.com/qbitdevz/qbit-vault/internal/refusal"
	"github.com/qbitdevz/qbit-vault/internal/vault"
)

// unlockCooldownNow is the clock of the unlock cooldown; tests replace it.
var unlockCooldownNow = time.Now

// msgUnlockCooldown is what an agent call answers while the cooldown of a
// cancelled unlock dialog runs (odd/tasks/unlock-cooldown.md S1).
const msgUnlockCooldown = "the user cancelled the unlock dialog; it will not open again for 60 seconds. Ask the user before retrying."

// errUnlockCooldown is the retryable vault_locked of S1. It is a refusal, so
// it reaches the agent as it is: the keychain hands the passphrase source's
// error back unchanged and mapErr passes a refusal through.
func errUnlockCooldown() error {
	return refusal.New(refusal.VaultLocked, "").WithMessage(msgUnlockCooldown).WithHint(refusal.HintUnlockCooldown)
}

// unlockHeldBack reports whether the dialog of this agent call must not open:
// the user cancelled one in the last 60 seconds, in this or any other process
// of the same vault home (the marker is shared through the unlock cache's
// directory). Commands the user runs never ask this (S4).
func (g *globals) unlockHeldBack() bool {
	home := g.Home()
	id, err := vault.ReadID(home)
	if err != nil {
		return false
	}
	_, held := keychain.UnlockCancelled(home, id, unlockCooldownNow(), keychain.Options{})
	return held
}

// startUnlockCooldown records that the user cancelled (or let time out) the
// unlock dialog of an agent call. A client that gave up on its call is not
// the user's answer and starts nothing; a hook whose own budget ended the
// dialog is not a client giving up: nobody answered, as in a timeout.
func (g *globals) startUnlockCooldown(err error) {
	if g.callGone() && !hookBudgetEnded(g.ctx) {
		return
	}
	if !(errors.Is(err, prompt.ErrCancelled) || errors.Is(err, prompt.ErrTimeout)) {
		return
	}
	home := g.Home()
	if id, rerr := vault.ReadID(home); rerr == nil {
		keychain.MarkUnlockCancelled(home, id, unlockCooldownNow(), keychain.Options{})
	}
}
