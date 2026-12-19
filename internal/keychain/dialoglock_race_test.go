package keychain

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/qbitdevz/qbit-vault/internal/lockfile"
	"github.com/qbitdevz/qbit-vault/internal/secret"
)

// heldBy takes the unlock gate of home as another process would and returns
// the way to let it go.
func heldBy(t *testing.T, home string) (release func()) {
	t.Helper()
	dir := filepath.Join(home, "run")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	rel, ok, err := lockfile.TryFlock(filepath.Join(dir, testID+".unlocking"))
	if err != nil || !ok {
		t.Fatalf("could not play the holder: ok=%v err=%v", ok, err)
	}
	t.Cleanup(rel)
	return rel
}

// The holder can finish between a caller's first failed try and the moment it
// starts to wait; what it left must still count as the outcome of the dialog
// the caller found open.
func TestUnlockHolderCancelsBetweenTheFirstTryAndTheWait(t *testing.T) {
	home, run, _ := lockedVault(t)
	rel := heldBy(t, home)
	opts := cacheOpts(run)
	afterBusy = func() {
		MarkUnlockCancelled(home, testID, time.Now(), opts)
		rel()
	}
	t.Cleanup(func() { afterBusy = func() {} })
	var asked int
	opts.Passphrase = countingPass(fixturePass, &asked, nil)
	if _, _, err := Unlock(home, testID, opts); !errors.Is(err, ErrUnlockDeclined) || asked != 0 {
		t.Fatalf("err=%v asked=%d, want ErrUnlockDeclined and no dialog", err, asked)
	}
}

func TestRefreshHolderUnlocksBetweenTheFirstTryAndTheWait(t *testing.T) {
	home, run, master := lockedVault(t)
	rel := heldBy(t, home)
	opts := cacheOpts(run)
	afterBusy = func() {
		cachePut(opts, testID, master)
		rel()
	}
	t.Cleanup(func() { afterBusy = func() {} })
	var asked int
	opts.Passphrase = countingPass(fixturePass, &asked, nil)
	got, _, cached, exp, err := Refresh(home, testID, opts)
	if err != nil || asked != 0 || !cached || exp.IsZero() || revealStr(got) != revealStr(master) {
		t.Fatalf("err=%v asked=%d cached=%v: the waiter must take the key the holder cached", err, asked, cached)
	}
}

// A dialog a terminal command showed and the user cancelled writes no cooldown
// marker, yet the callers that waited for it get the cancel and open none.
func TestUnlockCancelByAnyHolderDeclinesTheWaiters(t *testing.T) {
	for _, name := range []string{"Unlock", "Refresh"} {
		t.Run(name, func(t *testing.T) {
			home, run, _ := lockedVault(t)
			d := newSlowDialog()
			d.answer = func() (secret.Secret, error) { return secret.Secret{}, errDialogCancelled }
			holder := cacheOpts(run)
			holder.Passphrase = d.ask
			holder.Cancelled = func(err error) bool { return errors.Is(err, errDialogCancelled) }
			hdone := make(chan error, 1)
			t.Cleanup(func() { d.answerNow() })
			go func() {
				if name == "Refresh" {
					_, _, _, _, err := Refresh(home, testID, holder)
					hdone <- err
					return
				}
				_, _, err := Unlock(home, testID, holder)
				hdone <- err
			}()
			<-d.opened
			var asked int
			w := cacheOpts(run)
			w.Passphrase = countingPass(fixturePass, &asked, nil)
			wdone := make(chan error, 1)
			go func() {
				if name == "Refresh" {
					_, _, _, _, err := Refresh(home, testID, w)
					wdone <- err
					return
				}
				_, _, err := Unlock(home, testID, w)
				wdone <- err
			}()
			waitAtGate(t, 1)
			d.answerNow()
			if err := <-hdone; !errors.Is(err, errDialogCancelled) {
				t.Fatalf("holder: %v", err)
			}
			if err := <-wdone; !errors.Is(err, ErrUnlockDeclined) || asked != 0 {
				t.Fatalf("waiter: err=%v asked=%d, want ErrUnlockDeclined and no dialog", err, asked)
			}
			if _, err := os.Stat(filepath.Join(home, "run", testID+".cancelled")); err == nil {
				t.Fatal("a terminal holder's cancel started the agent cooldown")
			}
		})
	}
}

// The outcome is only for the callers that were waiting: a later successful
// unlock removes it, and a caller that arrives afterwards just asks.
func TestUnlockOutcomeFileIsClearedByAnUnlock(t *testing.T) {
	home, run, _ := lockedVault(t)
	opts := cacheOpts(run)
	opts.Cancelled = func(err error) bool { return errors.Is(err, errDialogCancelled) }
	opts.Passphrase = func(bool) (secret.Secret, error) { return secret.Secret{}, errDialogCancelled }
	if _, _, err := Unlock(home, testID, opts); !errors.Is(err, errDialogCancelled) {
		t.Fatal(err)
	}
	if outcomeStamp(home, testID) == "" {
		t.Fatal("a cancelled dialog left no outcome")
	}
	opts.Passphrase = pass(fixturePass)
	k, _, err := Unlock(home, testID, opts)
	if err != nil {
		t.Fatalf("a caller that arrives after the cancel must ask, got %v", err)
	}
	k.Wipe()
	if outcomeStamp(home, testID) != "" {
		t.Fatal("an unlock left the outcome behind")
	}
}
