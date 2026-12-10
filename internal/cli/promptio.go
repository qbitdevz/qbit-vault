package cli

import (
	"context"
	"errors"
	"sync"

	"github.com/qbitdevz/qbit-vault/internal/exitcode"
	"github.com/qbitdevz/qbit-vault/internal/keychain"
	"github.com/qbitdevz/qbit-vault/internal/prompt"
	"github.com/qbitdevz/qbit-vault/internal/prompt/i18n"
	"github.com/qbitdevz/qbit-vault/internal/refusal"
	"github.com/qbitdevz/qbit-vault/internal/secret"
)

// newPrompt returns the prompt backend of one command, chosen by
// QBIT_VAULT_PROMPT. It is a seam: tests replace it with a fake, so no test
// needs a terminal. The real backend reads the controlling terminal, never
// the process stdin (L3).
var newPrompt = func(g *globals) (prompt.Backend, error) { return prompt.Select(g.getenv) }

// loc is the language of the dialogs this command shows: the agent call's
// locale, then QBIT_VAULT_LOCALE, then the system locale, then English
// (docs/CLI.md § Dialog language). Anything that names no language is skipped.
func (g *globals) loc() i18n.Locale { return i18n.Resolve(g.dialogLocale, g.getenv) }

func (g *globals) backend() (prompt.Backend, error) { return g.backendIn(g.ctx) }

// backendIn is backend with its dialogs bound to ctx instead of the call's.
func (g *globals) backendIn(ctx context.Context) (prompt.Backend, error) {
	b, err := newPrompt(g)
	if err == nil && ctx != nil {
		b = prompt.Bind(ctx, b)
	}
	if err == nil {
		b = prompt.BindLocale(b, g.loc())
	}
	return b, err
}

// detacher is what a long-lived server (the MCP server) gives its backend so
// a SAVE form can outlive the call that opened it (S5): the form and the
// store that follows it run on goroutines bound to ctx, which ends with the
// server, and stop waits for them. A one-shot process has none (nil), since it
// exits with its call.
type detacher struct {
	ctx    context.Context
	cancel context.CancelFunc
	mu     sync.Mutex
	closed bool
	wg     sync.WaitGroup
}

func newDetacher(parent context.Context) *detacher {
	ctx, cancel := context.WithCancel(parent)
	return &detacher{ctx: ctx, cancel: cancel}
}

// start registers one goroutine; false once the server is stopping.
func (d *detacher) start() bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.closed {
		return false
	}
	d.wg.Add(1)
	return true
}

func (d *detacher) done() { d.wg.Done() }

// stop ends every open detached form (the host that asked is gone) and waits
// for the goroutines to leave, so the process does not exit under a store.
func (d *detacher) stop() {
	d.mu.Lock()
	d.closed = true
	d.mu.Unlock()
	d.cancel()
	d.wg.Wait()
}

// errCallCancelled is what a call answers when its client cancelled it (or
// gave up waiting for its turn at the dialog): nothing was stored, granted or
// audited as a capture or grant, and asking again is fine. It is not a
// decline, so it starts no cooldown.
func errCallCancelled() error {
	return refusal.New(refusal.Internal, "").WithMessage("the request was cancelled before the user answered; nothing was changed").WithRetryable(true).WithHint(refusal.HintCancelled)
}

// callGone reports whether the client ended the call this command serves.
func (g *globals) callGone() bool { return g.ctx != nil && g.ctx.Err() != nil }

// takeDialogTurn waits for the process-wide turn to show a dialog, so two
// tool calls never open two at once. It must be called with no vault or
// grants lock held. release is nil-safe to call on success only.
func (g *globals) takeDialogTurn() (release func(), err error) {
	ctx := g.ctx
	if ctx == nil {
		ctx = context.Background()
	}
	release, err = prompt.AcquireDialog(ctx)
	if err != nil {
		return nil, errCallCancelled()
	}
	return release, nil
}

// errCancelled is what a command reports when the user gave up at a prompt
// (Ctrl-C, end of input, or a "no" to a confirmation). Nothing was written.
var errCancelled = codedError{"cancelled", "cancelled", exitcode.Failure}

// errTimedOut is the same outcome after the prompt timeout (docs/CLI.md).
var errTimedOut = codedError{"cancelled", prompt.ErrTimeout.Error(), exitcode.Failure}

// promptFail maps a failed prompt. A backend that cannot ask becomes a usage
// error naming what to do instead (hint, when not empty).
func promptFail(err error, hint string) error {
	if errors.Is(err, prompt.ErrUnavailable) {
		if hint == "" {
			return usageError{err.Error()}
		}
		return usageError{err.Error() + "; " + hint}
	}
	return mapErr(err, "")
}

// askPassphrase reads a passphrase from the prompt backend.
func (g *globals) askPassphrase(confirm bool) (secret.Secret, error) {
	b, err := g.backend()
	if err != nil {
		return secret.Secret{}, err
	}
	req := prompt.VaultPassphrase
	req.Confirm = confirm
	return b.Passphrase(req)
}

// unlockPassphrase is the keychain's passphrase source for unlocking a vault
// in passphrase mode with no cached key (L6). Without a terminal the vault
// stays locked, as before the prompt existed.
func (g *globals) unlockPassphrase(confirm bool) (secret.Secret, error) {
	pass, err := g.askPassphrase(confirm)
	if errors.Is(err, prompt.ErrUnavailable) {
		return secret.Secret{}, keychain.ErrUnavailable
	}
	return pass, err
}

// confirmChange asks a yes/no question before a destructive change made
// without --yes. A backend that cannot ask gives noTerminal; a "no" or a
// cancel is errCancelled: nothing was changed.
func confirmChange(ask prompt.Backend, q string, noTerminal error) error {
	ok, err := ask.Confirm(q)
	switch {
	case errors.Is(err, prompt.ErrUnavailable):
		return noTerminal
	case err != nil:
		return mapErr(err, "")
	case !ok:
		return errCancelled
	}
	return nil
}

// orInstead returns instead when err says nobody can be asked, else the
// mapped err.
func orInstead(err, instead error) error {
	if errors.Is(err, prompt.ErrUnavailable) {
		return instead
	}
	return mapErr(err, "")
}
