package keychain

import (
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/qbitdevz/qbit-vault/internal/secret"
)

// odd/tasks/unlock-dialog-once.md: however many callers need the key of a
// locked passphrase vault at once, one dialog opens and its answer serves all.

// slowDialog is a passphrase source that counts how often it was asked and
// keeps the "dialog" open until released.
type slowDialog struct {
	asked   atomic.Int32
	opened  chan struct{} // receives once per dialog that opened
	release chan struct{} // closed: the user answers
	once    sync.Once
	answer  func() (secret.Secret, error)
}

// answerNow ends every open dialog; it is safe to call more than once.
func (d *slowDialog) answerNow() { d.once.Do(func() { close(d.release) }) }

// startHolder runs one Unlock in the background and waits until its dialog is
// open. The test ends only after that call has: no goroutine outlives the
// test's KDF settings.
func startHolder(t *testing.T, home string, opts Options, d *slowDialog) {
	t.Helper()
	done := make(chan struct{})
	t.Cleanup(func() { d.answerNow(); <-done })
	go func() {
		defer close(done)
		k, _, _ := Unlock(home, testID, opts)
		k.Wipe()
	}()
	select {
	case <-d.opened:
	case <-time.After(5 * time.Second):
		t.Fatal("no dialog opened")
	}
}

func newSlowDialog() *slowDialog {
	return &slowDialog{
		opened:  make(chan struct{}, 64),
		release: make(chan struct{}),
		answer:  func() (secret.Secret, error) { return secret.New("passphrase", []byte(fixturePass)), nil },
	}
}

func (d *slowDialog) ask(bool) (secret.Secret, error) {
	d.asked.Add(1)
	d.opened <- struct{}{}
	<-d.release
	return d.answer()
}

// lockedVault sets a passphrase vault up with an unlock cache in a run dir and
// then locks it; it returns the master key the vault holds.
func lockedVault(t *testing.T) (home, run string, master secret.Secret) {
	t.Helper()
	cheapKDF(t)
	noOS(t)
	home, run = t.TempDir(), t.TempDir()
	opts := cacheOpts(run)
	opts.Passphrase = pass(fixturePass)
	master, _, err := Setup(home, testID, opts)
	if err != nil {
		t.Fatal(err)
	}
	if err := Lock(testID, opts); err != nil {
		t.Fatal(err)
	}
	return home, run, master
}

type unlockResult struct {
	key  secret.Secret
	mode Mode
	err  error
}

// concurrentUnlocks starts n Unlock calls with opts, waits until the first
// dialog is open and gives every other caller time to reach the gate.
func concurrentUnlocks(t *testing.T, home string, n int, opts Options, d *slowDialog) (wait func() []unlockResult) {
	t.Helper()
	res := make([]unlockResult, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			res[i].key, res[i].mode, res[i].err = Unlock(home, testID, opts)
		}()
	}
	select {
	case <-d.opened:
	case <-time.After(5 * time.Second):
		t.Fatal("no dialog opened")
	}
	deadline := time.Now().Add(5 * time.Second)
	for DialogGateWaiting() < n-1 {
		if time.Now().After(deadline) {
			t.Fatalf("%d callers at the gate, want %d", DialogGateWaiting(), n-1)
		}
		time.Sleep(2 * time.Millisecond)
	}
	return func() []unlockResult { wg.Wait(); return res }
}

// S1, S3: N concurrent callers, one dialog, one answer for all.
func TestUnlockOneDialogForConcurrentCallers(t *testing.T) {
	home, run, master := lockedVault(t)
	d := newSlowDialog()
	opts := cacheOpts(run)
	opts.Passphrase = d.ask
	wait := concurrentUnlocks(t, home, 6, opts, d)
	if got := d.asked.Load(); got != 1 {
		t.Fatalf("%d dialogs open while the first is unanswered, want 1", got)
	}
	d.answerNow()
	for i, r := range wait() {
		if r.err != nil {
			t.Fatalf("caller %d: %v", i, r.err)
		}
		if r.mode != ModePassphrase || revealStr(r.key) != revealStr(master) {
			t.Fatalf("caller %d got another key or mode %s", i, r.mode)
		}
	}
	if got := d.asked.Load(); got != 1 {
		t.Fatalf("%d dialogs opened in all, want 1", got)
	}
}

// waitAtGate waits until n callers wait at the unlock gate (bounded).
func waitAtGate(t *testing.T, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for DialogGateWaiting() < n {
		if time.Now().After(deadline) {
			t.Fatalf("%d callers at the gate after 5s, want %d", DialogGateWaiting(), n)
		}
		time.Sleep(2 * time.Millisecond)
	}
}
