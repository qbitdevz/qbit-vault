package cli

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/qbitdevz/qbit-vault/internal/exitcode"
	"github.com/qbitdevz/qbit-vault/internal/keychain"
	"github.com/qbitdevz/qbit-vault/internal/prompt"
	"github.com/qbitdevz/qbit-vault/internal/prompt/prompttest"
	"github.com/qbitdevz/qbit-vault/internal/refusal"
	"github.com/qbitdevz/qbit-vault/internal/secret"
)

// odd/tasks/unlock-dialog-once.md: however many agent calls and commands need
// the key of a locked vault at once, one unlock dialog opens and its answer
// serves all of them.

// withUnlockCache gives the test a memory-backed unlock cache (the runtime dir
// of a Linux session), which the harness switches off.
func withUnlockCache(t *testing.T) {
	t.Helper()
	if runtime.GOOS != "linux" {
		t.Skip("the unlock cache is Linux only")
	}
	dir, err := os.MkdirTemp("/dev/shm", "qbv-test-run")
	if err != nil {
		t.Skip("no /dev/shm")
	}
	t.Cleanup(func() { _ = os.RemoveAll(dir) })
	t.Setenv("XDG_RUNTIME_DIR", dir)
}

// onceDialog is a prompt backend whose passphrase dialog stays open until the
// test answers it, and which counts the dialogs. Safe for concurrent use.
type onceDialog struct {
	*prompttest.Fake
	st *onceState
}

type onceState struct {
	asked   atomic.Int32
	opened  chan struct{}
	release chan struct{}
	once    sync.Once
	err     error // what the user's answer is; nil types the passphrase
}

func newOnceDialog(err error) onceDialog {
	return onceDialog{Fake: &prompttest.Fake{}, st: &onceState{opened: make(chan struct{}, 64), release: make(chan struct{}), err: err}}
}

func (b onceDialog) answer() { b.st.once.Do(func() { close(b.st.release) }) }

func (b onceDialog) Passphrase(prompt.PassphraseRequest) (secret.Secret, error) {
	b.st.asked.Add(1)
	b.st.opened <- struct{}{}
	<-b.st.release
	if b.st.err != nil {
		return secret.Secret{}, b.st.err
	}
	return secret.New("passphrase", []byte(fxPass)), nil
}

func useOnceDialog(t *testing.T, b onceDialog) {
	t.Helper()
	old := newPrompt
	newPrompt = func(*globals) (prompt.Backend, error) { return b, nil }
	t.Cleanup(func() { newPrompt = old; b.answer() })
}

// agentCaller runs n agent calls at once that each open the vault, and returns
// once the first dialog is open and the others have had time to reach the gate.
func agentCallers(t *testing.T, w *world, n int, b onceDialog) (wait func() []error) {
	t.Helper()
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			g := &globals{getenv: envFrom(nil), home: w.home, broker: true, unlock: agentUnlock{names: []string{"A"}}}
			s, err := g.openSession()
			if err == nil {
				s.close()
			}
			errs[i] = err
		}()
	}
	select {
	case <-b.st.opened:
	case <-time.After(5 * time.Second):
		t.Fatal("no dialog opened")
	}
	waitGate(t, n-1)
	return func() []error { wg.Wait(); return errs }
}

// waitGate waits until n callers wait at the unlock gate.
func waitGate(t *testing.T, n int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for keychain.DialogGateWaiting() < n {
		if time.Now().After(deadline) {
			t.Fatalf("%d callers at the gate after 5s, want %d", keychain.DialogGateWaiting(), n)
		}
		time.Sleep(2 * time.Millisecond)
	}
}

// waitForNotice waits for the "dialog already open" line on stderr.
func waitForNotice(t *testing.T, errb *syncBuf) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for !strings.Contains(errb.String(), msgDialogOpen) {
		if time.Now().After(deadline) {
			t.Fatalf("no notice on stderr after 5s: %q", errb.String())
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// S1, S3: four agent calls (the four `qbit-vault mcp` processes of the report)
// need the key of a locked vault: one dialog, all four proceed.
func TestUnlockDialogOnceForConcurrentAgentCalls(t *testing.T) {
	w := passphraseWorld(t)
	withUnlockCache(t)
	b := newOnceDialog(nil)
	useOnceDialog(t, b)
	wait := agentCallers(t, w, 4, b)
	if got := b.st.asked.Load(); got != 1 {
		t.Fatalf("%d dialogs open together, want 1", got)
	}
	b.answer()
	for i, err := range wait() {
		if err != nil {
			t.Errorf("call %d: %v", i, err)
		}
	}
	if got := b.st.asked.Load(); got != 1 {
		t.Fatalf("%d dialogs opened in all, want 1", got)
	}
	if n := len(w.auditUnlocks()); n != 1 {
		t.Fatalf("%d unlock records, want the one of the dialog's own call", n)
	}
}

// S1, S3: the user cancels the one dialog: the calls that waited get the
// vault_locked of the cooldown, no dialog of their own.
func TestUnlockDialogOnceCancelledGivesEveryCallVaultLocked(t *testing.T) {
	cooldownClock(t)
	w := passphraseWorld(t)
	withUnlockCache(t)
	b := newOnceDialog(prompt.ErrCancelled)
	useOnceDialog(t, b)
	wait := agentCallers(t, w, 4, b)
	b.answer()
	var cooled, own int
	for i, err := range wait() {
		var rf refusal.Refusal
		switch {
		case errors.As(err, &rf) && rf.Type == refusal.VaultLocked && rf.Message == wantCooldownMessage:
			cooled++
		case errors.Is(err, errCancelled):
			own++
		default:
			t.Errorf("call %d: err=%v", i, err)
		}
	}
	if cooled != 3 || own != 1 || b.st.asked.Load() != 1 {
		t.Fatalf("cooled=%d own=%d dialogs=%d, want 3, 1 and 1", cooled, own, b.st.asked.Load())
	}
}

// S2: `unlock` run while a dialog is open says so, waits, opens no dialog and
// exits 0 with the key of the one that was answered.
func TestUnlockCommandWaitsForTheOpenDialog(t *testing.T) {
	w := passphraseWorld(t)
	withUnlockCache(t)
	b := newOnceDialog(nil)
	useOnceDialog(t, b)
	wait := agentCallers(t, w, 1, b)
	var out, errb syncBuf
	stdinOverride = strings.NewReader("")
	t.Cleanup(func() { stdinOverride = nil })
	done := make(chan int, 1)
	go func() { done <- execute([]string{"--home", w.home, "unlock"}, &out, &errb, envFrom(nil)) }()
	waitForNotice(t, &errb)
	if got := errb.String(); got != "an unlock dialog is already open; answer it\n" {
		t.Fatalf("stderr while waiting: %q", got)
	}
	select {
	case code := <-done:
		t.Fatalf("unlock returned %d before the dialog was answered", code)
	case <-time.After(200 * time.Millisecond):
	}
	b.answer()
	if code := <-done; code != exitcode.OK {
		t.Fatalf("code=%d out=%q err=%q", code, out.String(), errb.String())
	}
	if !strings.HasPrefix(out.String(), "vault unlocked until ") || errb.String() != "an unlock dialog is already open; answer it\n" {
		t.Fatalf("out=%q err=%q", out.String(), errb.String())
	}
	if err := wait()[0]; err != nil || b.st.asked.Load() != 1 {
		t.Fatalf("err=%v dialogs=%d, want none and 1", err, b.st.asked.Load())
	}
	noFixtures(t, "unlock output", out.String()+errb.String())
}

// ... and when that dialog is cancelled `unlock` ends as a cancel, exit 1.
func TestUnlockCommandWaiterGetsTheCancel(t *testing.T) {
	cooldownClock(t)
	w := passphraseWorld(t)
	withUnlockCache(t)
	b := newOnceDialog(prompt.ErrCancelled)
	useOnceDialog(t, b)
	wait := agentCallers(t, w, 1, b)
	var out, errb syncBuf
	stdinOverride = strings.NewReader("")
	t.Cleanup(func() { stdinOverride = nil })
	done := make(chan int, 1)
	go func() { done <- execute([]string{"--home", w.home, "unlock"}, &out, &errb, envFrom(nil)) }()
	waitForNotice(t, &errb)
	b.answer()
	code := <-done
	wait()
	if code != exitcode.Failure || out.String() != "" || errb.String() != msgDialogOpen+"\n"+msgCancelled || b.st.asked.Load() != 1 {
		t.Fatalf("code=%d out=%q err=%q dialogs=%d", code, out.String(), errb.String(), b.st.asked.Load())
	}
}

// S2, S3 with separate processes: four `unlock` commands, one dialog. Nothing
// here depends on timing: the dialog stays open until the test has seen every
// other process say it waits, and then the test releases it.
const (
	envOnceChild   = "QBV_CLI_ONCE_CHILD"
	envOnceHome    = "QBV_CLI_ONCE_HOME"
	envOnceLog     = "QBV_CLI_ONCE_LOG"     // one line per dialog that opened
	envOnceWaiting = "QBV_CLI_ONCE_WAITING" // one line per process that waits behind it
	envOnceRelease = "QBV_CLI_ONCE_RELEASE" // the user answers when this file exists
)

// onceChildMain is one `qbit-vault unlock` process with a fake dialog that
// counts itself in a shared file and tells the test when it waits.
func onceChildMain() {
	logPath, release := os.Getenv(envOnceLog), os.Getenv(envOnceRelease)
	newPrompt = func(*globals) (prompt.Backend, error) {
		return fileCounted{Fake: &prompttest.Fake{}, log: logPath, release: release}, nil
	}
	var out syncBuf
	errb := &noticeWriter{path: os.Getenv(envOnceWaiting)}
	code := execute([]string{"--home", os.Getenv(envOnceHome), "unlock"}, &out, errb, os.Getenv)
	fmt.Print(out.String())
	fmt.Fprint(os.Stderr, errb.String())
	os.Exit(code)
}

// noticeWriter is a stderr that also appends every write to a shared file, so
// the test sees that a process waits the moment it says so.
type noticeWriter struct {
	syncBuf
	path string
}

func (w *noticeWriter) Write(p []byte) (int, error) {
	if f, err := os.OpenFile(w.path, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600); err == nil {
		_, _ = f.Write(p)
		_ = f.Close()
	}
	return w.syncBuf.Write(p)
}

type fileCounted struct {
	*prompttest.Fake
	log, release string
}

func (f fileCounted) Passphrase(prompt.PassphraseRequest) (secret.Secret, error) {
	l, err := os.OpenFile(f.log, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o600)
	if err != nil {
		os.Exit(4)
	}
	_, _ = fmt.Fprintf(l, "%d\n", os.Getpid())
	_ = l.Close()
	for range 6000 { // the dialog is open until the test answers it
		if _, err := os.Stat(f.release); err == nil {
			return secret.New("passphrase", []byte(fxPass)), nil
		}
		time.Sleep(10 * time.Millisecond)
	}
	os.Exit(5)
	return secret.Secret{}, nil
}

// lines is how many lines the file holds (0 when it does not exist yet).
func lines(path string) int {
	b, _ := os.ReadFile(path)
	return strings.Count(string(b), "\n")
}

func TestUnlockDialogOnceAcrossProcesses(t *testing.T) {
	w := passphraseWorld(t)
	withUnlockCache(t)
	dir := t.TempDir()
	logPath, waiting, release := filepath.Join(dir, "dialogs"), filepath.Join(dir, "waiting"), filepath.Join(dir, "release")
	exe, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	const n = 4
	type result struct {
		out, err string
		code     int
	}
	res := make([]result, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Add(1)
		go func() {
			defer wg.Done()
			cmd := exec.Command(exe)
			cmd.Env = append(os.Environ(), envOnceChild+"=1", envOnceHome+"="+w.home, envOnceLog+"="+logPath,
				envOnceWaiting+"="+waiting, envOnceRelease+"="+release)
			var o, e strings.Builder
			cmd.Stdout, cmd.Stderr = &o, &e
			err := cmd.Run()
			res[i] = result{o.String(), e.String(), 0}
			var ee *exec.ExitError
			if errors.As(err, &ee) {
				res[i].code = ee.ExitCode()
			}
		}()
	}
	// One dialog is open and every other process says it waits behind it.
	deadline := time.Now().Add(60 * time.Second)
	for lines(logPath) < 1 || lines(waiting) < n-1 {
		if time.Now().After(deadline) {
			_ = os.WriteFile(release, nil, 0o600)
			wg.Wait()
			t.Fatalf("after 60s: %d dialogs open, %d processes waiting, want 1 and %d", lines(logPath), lines(waiting), n-1)
		}
		time.Sleep(5 * time.Millisecond)
	}
	if err := os.WriteFile(release, nil, 0o600); err != nil { // the user answers
		t.Fatal(err)
	}
	wg.Wait()
	var told int
	for i, r := range res {
		if r.code != 0 || !strings.HasPrefix(r.out, "vault unlocked until ") {
			t.Errorf("process %d: code=%d out=%q err=%q", i, r.code, r.out, r.err)
		}
		if r.err == msgDialogOpen+"\n" {
			told++
		} else if r.err != "" {
			t.Errorf("process %d: stderr %q", i, r.err)
		}
	}
	if opened := lines(logPath); opened != 1 || told != n-1 {
		t.Fatalf("%d dialogs opened and %d processes told to wait, want 1 and %d", opened, told, n-1)
	}
}

// A dialog a terminal command showed and the user cancelled: the agent call that
// waited for it gets the refusal and opens no dialog of its own, though the
// terminal's cancel starts no cooldown.
func TestUnlockCancelledAtTheTerminalDeclinesTheAgentThatWaited(t *testing.T) {
	cooldownClock(t)
	w := passphraseWorld(t)
	withUnlockCache(t)
	b := newOnceDialog(prompt.ErrCancelled)
	useOnceDialog(t, b)
	var out, errb syncBuf
	stdinOverride = strings.NewReader("")
	t.Cleanup(func() { stdinOverride = nil })
	done := make(chan int, 1)
	go func() { done <- execute([]string{"--home", w.home, "unlock"}, &out, &errb, envFrom(nil)) }()
	select {
	case <-b.st.opened:
	case <-time.After(5 * time.Second):
		t.Fatal("the terminal's dialog never opened")
	}
	agent := make(chan error, 1)
	go func() {
		g := &globals{getenv: envFrom(nil), home: w.home, broker: true, unlock: agentUnlock{names: []string{"A"}}}
		s, err := g.openSession()
		if err == nil {
			s.close()
		}
		agent <- err
	}()
	waitGate(t, 1)
	b.answer() // the user cancels at the terminal
	if code := <-done; code != exitcode.Failure || errb.String() != msgCancelled {
		t.Fatalf("terminal: code=%d err=%q", code, errb.String())
	}
	var rf refusal.Refusal
	if err := <-agent; !errors.As(err, &rf) || rf.Type != refusal.VaultLocked || rf.Message != msgUnlockWaitDeclined || rf.Hint != hintUnlockWaitDeclined {
		t.Fatalf("agent: %v, want the documented vault_locked with no cooldown promise", err)
	}
	if b.st.asked.Load() != 1 {
		t.Fatalf("%d dialogs opened, want 1", b.st.asked.Load())
	}
}

// A command that has no way to ask does not wait behind another process's
// dialog: it fails at once with the error it always gave.
func TestUnlockCommandWithoutBackendDoesNotWait(t *testing.T) {
	w := passphraseWorld(t)
	withUnlockCache(t)
	b := newOnceDialog(nil)
	old := newPrompt
	newPrompt = func(g *globals) (prompt.Backend, error) { // only the agent's process has a dialog
		if g.broker {
			return b, nil
		}
		return nil, prompt.ErrNoTerminal
	}
	t.Cleanup(func() { newPrompt = old; b.answer() })
	wait := agentCallers(t, w, 1, b)
	start := time.Now()
	var out, errb syncBuf
	stdinOverride = strings.NewReader("")
	t.Cleanup(func() { stdinOverride = nil })
	code := execute([]string{"--home", w.home, "unlock"}, &out, &errb, envFrom(nil))
	if code != exitcode.Usage || out.String() != "" || errb.String() != usageErr("no controlling terminal available") || time.Since(start) > 2*time.Second {
		t.Fatalf("code=%d out=%q err=%q after %v", code, out.String(), errb.String(), time.Since(start))
	}
	b.answer()
	if err := wait()[0]; err != nil {
		t.Fatal(err)
	}
}

// A call whose wait for another dialog timed out is told so, not that the user
// cancelled; a terminal command gets the prompt timeout's own outcome.
func TestUnlockWaitTimeoutIsNotACancel(t *testing.T) {
	agent := &globals{getenv: envFrom(nil), broker: true}
	err := agent.unlockFailure(keychain.ErrUnlockTimeout)
	var rf refusal.Refusal
	if !errors.As(err, &rf) || rf.Type != refusal.VaultLocked || rf.Message != "the unlock dialog that was open was not answered in time" || !strings.Contains(rf.Hint, "ask the user") {
		t.Fatalf("agent: %#v", err)
	}
	if !agent.unlock.cooling || strings.Contains(rf.Message, "cancelled") {
		t.Fatalf("cooling=%v message=%q", agent.unlock.cooling, rf.Message)
	}
	if got := (&globals{getenv: envFrom(nil)}).unlockFailure(keychain.ErrUnlockTimeout); got != errTimedOut {
		t.Fatalf("terminal: %v, want the prompt timeout's outcome", got)
	}
}
