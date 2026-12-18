package keychain

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/qbitdevz/qbit-vault/internal/secret"
)

var errDialogCancelled = errors.New("cancelled")

// S1, S3: the user cancels the one dialog: every caller that waited for it
// gets ErrUnlockDeclined and opens none; the one that was asked gets its error.
func TestUnlockCancelledDialogDeclinesWaitingCallers(t *testing.T) {
	home, run, _ := lockedVault(t)
	d := newSlowDialog()
	opts := cacheOpts(run)
	// What the CLI's agent source does when the user cancels: it marks it.
	d.answer = func() (secret.Secret, error) {
		MarkUnlockCancelled(home, testID, time.Now(), opts)
		return secret.Secret{}, errDialogCancelled
	}
	opts.Passphrase = d.ask
	wait := concurrentUnlocks(t, home, 5, opts, d)
	d.answerNow()
	var cancelled, declined int
	for i, got := range wait() {
		switch {
		case errors.Is(got.err, errDialogCancelled):
			cancelled++
		case errors.Is(got.err, ErrUnlockDeclined):
			declined++
		default:
			t.Errorf("caller %d: err=%v, want the cancel or ErrUnlockDeclined", i, got.err)
		}
	}
	if cancelled != 1 || declined != 4 || d.asked.Load() != 1 {
		t.Fatalf("cancelled=%d declined=%d dialogs=%d, want 1, 4 and 1", cancelled, declined, d.asked.Load())
	}
}

// A dialog that ended with no key and no cancel (the holder crashed or was
// killed) does not decline the waiter: it asks, one at a time.
func TestUnlockWaiterAsksWhenTheHolderLeftNothing(t *testing.T) {
	home, run, master := lockedVault(t)
	d := newSlowDialog()
	var first atomic.Bool
	d.answer = func() (secret.Secret, error) {
		if first.CompareAndSwap(false, true) {
			return secret.Secret{}, errors.New("helper crashed")
		}
		return secret.New("passphrase", []byte(fixturePass)), nil
	}
	opts := cacheOpts(run)
	opts.Passphrase = d.ask
	wait := concurrentUnlocks(t, home, 2, opts, d)
	d.answerNow()
	var failed, ok int
	for _, got := range wait() {
		if got.err == nil && revealStr(got.key) == revealStr(master) {
			ok++
		} else if got.err != nil {
			failed++
		}
	}
	if failed != 1 || ok != 1 || d.asked.Load() != 2 {
		t.Fatalf("failed=%d ok=%d dialogs=%d, want 1, 1 and 2 (one after the other)", failed, ok, d.asked.Load())
	}
}

// S1: the wait is bounded; a dialog still open after it is a decline.
func TestUnlockWaitIsBounded(t *testing.T) {
	home, run, _ := lockedVault(t)
	d := newSlowDialog()
	opts := cacheOpts(run)
	opts.Passphrase = d.ask
	startHolder(t, home, opts, d)
	opts.DialogWait = 150 * time.Millisecond
	start := time.Now()
	_, _, err := Unlock(home, testID, opts)
	if !errors.Is(err, ErrUnlockDeclined) {
		t.Fatalf("err=%v, want ErrUnlockDeclined", err)
	}
	if took := time.Since(start); took < 100*time.Millisecond || took > 3*time.Second {
		t.Fatalf("waited %v, want about 150ms", took)
	}
	if d.asked.Load() != 1 {
		t.Fatalf("the waiter opened a dialog of its own")
	}
}

// A caller whose call ended stops waiting.
func TestUnlockWaitEndsWithItsContext(t *testing.T) {
	home, run, _ := lockedVault(t)
	d := newSlowDialog()
	opts := cacheOpts(run)
	opts.Passphrase = d.ask
	startHolder(t, home, opts, d)
	ctx, stop := context.WithCancel(context.Background())
	opts.Context = ctx
	time.AfterFunc(100*time.Millisecond, stop)
	if _, _, err := Unlock(home, testID, opts); !errors.Is(err, context.Canceled) {
		t.Fatalf("err=%v, want context.Canceled", err)
	}
}

// S2: a waiter is told once, the one that holds the dialog never.
func TestUnlockTellsTheWaiterOnce(t *testing.T) {
	home, run, _ := lockedVault(t)
	d := newSlowDialog()
	holder := cacheOpts(run)
	var holderTold atomic.Int32
	holder.OnDialogWait = func() { holderTold.Add(1) }
	holder.Passphrase = d.ask
	startHolder(t, home, holder, d)
	var told atomic.Int32
	opts := cacheOpts(run)
	opts.Passphrase = d.ask
	opts.OnDialogWait = func() { told.Add(1) }
	done := make(chan error, 1)
	go func() { _, _, err := Unlock(home, testID, opts); done <- err }()
	deadline := time.Now().Add(5 * time.Second)
	for told.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	time.Sleep(100 * time.Millisecond) // many polls, still one notice
	d.answerNow()
	if err := <-done; err != nil {
		t.Fatal(err)
	}
	if told.Load() != 1 || holderTold.Load() != 0 {
		t.Fatalf("waiter told %d times, holder %d; want 1 and 0", told.Load(), holderTold.Load())
	}
}

// S3: with no unlock cache a waiter cannot take the key of the dialog it
// waited for: dialogs are one at a time, never two together.
func TestUnlockWithoutCacheSerialisesDialogs(t *testing.T) {
	cheapKDF(t)
	noOS(t)
	home, run := t.TempDir(), t.TempDir()
	opts := cacheOpts(run)
	opts.Passphrase = pass(fixturePass)
	if _, _, err := Setup(home, testID, opts); err != nil {
		t.Fatal(err)
	}
	var open, most, asked atomic.Int32
	opts = cacheOpts("") // no runtime dir: no cache
	opts.Passphrase = func(bool) (secret.Secret, error) {
		asked.Add(1)
		n := open.Add(1)
		most.Store(max(most.Load(), n))
		time.Sleep(50 * time.Millisecond)
		open.Add(-1)
		return secret.New("passphrase", []byte(fixturePass)), nil
	}
	done := make(chan error, 4)
	for range 4 {
		go func() { k, _, err := Unlock(home, testID, opts); k.Wipe(); done <- err }()
	}
	for range 4 {
		if err := <-done; err != nil {
			t.Fatal(err)
		}
	}
	if asked.Load() != 4 || most.Load() != 1 {
		t.Fatalf("asked=%d, at most %d open at once; want 4 and 1", asked.Load(), most.Load())
	}
}

// S4: the OS keychain mode has no dialog and never touches the gate.
func TestUnlockKeychainModeLeavesNoLock(t *testing.T) {
	home := t.TempDir()
	opts := cacheOpts(t.TempDir())
	if _, _, err := Setup(home, testID, opts); err != nil {
		t.Fatal(err)
	}
	k, _, err := Unlock(home, testID, opts)
	if err != nil {
		t.Fatal(err)
	}
	k.Wipe()
	if _, err := os.Stat(filepath.Join(home, "run")); err == nil {
		t.Fatal("keychain mode created the run directory")
	}
}

// S1, S4: the lock file is empty and owner-only, holds no passphrase and
// outlives the unlock.
func TestUnlockLockFileHoldsNothing(t *testing.T) {
	home, run, _ := lockedVault(t)
	opts := cacheOpts(run)
	opts.Passphrase = pass(fixturePass)
	k, _, err := Unlock(home, testID, opts)
	if err != nil {
		t.Fatal(err)
	}
	k.Wipe()
	p := filepath.Join(home, "run", testID+".unlocking")
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	if len(data) != 0 || strings.Contains(string(data), fixturePass) {
		t.Fatalf("the lock file holds %q", data)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v, want 0600", fi.Mode().Perm())
		}
	}
}

// A home whose run directory cannot be made opens the dialog as before.
func TestUnlockGateFailsOpen(t *testing.T) {
	home, run, master := lockedVault(t)
	if err := os.WriteFile(filepath.Join(home, "run"), nil, 0o600); err != nil { // a file where the directory goes
		t.Fatal(err)
	}
	var asked int
	opts := cacheOpts(run)
	opts.Passphrase = countingPass(fixturePass, &asked, nil)
	got, _, err := Unlock(home, testID, opts)
	if err != nil || asked != 1 || revealStr(got) != revealStr(master) {
		t.Fatalf("err=%v asked=%d", err, asked)
	}
}

// S2: `unlock` run while a dialog is open waits for it and takes its key
// instead of asking again; with no dialog open it asks as it always did.
func TestRefreshWaitsForTheOpenDialogAndTakesItsKey(t *testing.T) {
	home, run, master := lockedVault(t)
	d := newSlowDialog()
	opts := cacheOpts(run)
	opts.Passphrase = d.ask
	startHolder(t, home, opts, d)
	var told atomic.Int32
	var refreshAsked int
	ropts := cacheOpts(run)
	ropts.Passphrase = countingPass(fixturePass, &refreshAsked, nil)
	ropts.OnDialogWait = func() { told.Add(1) }
	type out struct {
		key    secret.Secret
		cached bool
		exp    time.Time
		err    error
	}
	done := make(chan out, 1)
	go func() {
		k, _, c, e, err := Refresh(home, testID, ropts)
		done <- out{k, c, e, err}
	}()
	deadline := time.Now().Add(5 * time.Second)
	for told.Load() == 0 && time.Now().Before(deadline) {
		time.Sleep(5 * time.Millisecond)
	}
	d.answerNow()
	got := <-done
	if got.err != nil || !got.cached || got.exp.IsZero() || revealStr(got.key) != revealStr(master) {
		t.Fatalf("err=%v cached=%v exp=%v", got.err, got.cached, got.exp)
	}
	if refreshAsked != 0 || d.asked.Load() != 1 || told.Load() != 1 {
		t.Fatalf("refresh asked %d, dialogs %d, told %d; want 0, 1, 1", refreshAsked, d.asked.Load(), told.Load())
	}
}

// ... and a cancel of the dialog it waited for is its outcome too.
func TestRefreshWaiterGetsTheCancel(t *testing.T) {
	home, run, _ := lockedVault(t)
	d := newSlowDialog()
	opts := cacheOpts(run)
	d.answer = func() (secret.Secret, error) {
		MarkUnlockCancelled(home, testID, time.Now(), opts)
		return secret.Secret{}, errDialogCancelled
	}
	opts.Passphrase = d.ask
	startHolder(t, home, opts, d)
	var told atomic.Int32
	var refreshAsked int
	ropts := cacheOpts(run)
	ropts.Passphrase = countingPass(fixturePass, &refreshAsked, nil)
	ropts.OnDialogWait = func() { told.Add(1) }
	done := make(chan error, 1)
	go func() { _, _, _, _, err := Refresh(home, testID, ropts); done <- err }()
	for told.Load() == 0 {
		time.Sleep(5 * time.Millisecond)
	}
	d.answerNow()
	if err := <-done; !errors.Is(err, ErrUnlockDeclined) || refreshAsked != 0 {
		t.Fatalf("err=%v asked=%d, want ErrUnlockDeclined and no dialog", err, refreshAsked)
	}
}
