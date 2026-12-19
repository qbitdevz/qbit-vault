package cli

import (
	"context"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/qbitdevz/qbit-vault/internal/exitcode"
	"github.com/qbitdevz/qbit-vault/internal/keychain"
	"github.com/qbitdevz/qbit-vault/internal/prompt"
	"github.com/qbitdevz/qbit-vault/internal/prompt/prompttest"
	"github.com/qbitdevz/qbit-vault/internal/secret"
	"github.com/qbitdevz/qbit-vault/internal/vault"
)

// odd/tasks/unlock-cooldown.md: after the user cancels the unlock dialog an
// agent call opened, no agent call opens it again for 60 seconds, from any
// process of the same vault home.

const wantCooldownMessage = "the user cancelled the unlock dialog; it will not open again for 60 seconds. Ask the user before retrying."

var cooldownT0 = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

// cooldownClock makes the cooldown's clock the test's and returns the way to
// move it.
func cooldownClock(t *testing.T) func(d time.Duration) {
	t.Helper()
	var mu sync.Mutex
	now := cooldownT0
	old := unlockCooldownNow
	unlockCooldownNow = func() time.Time { mu.Lock(); defer mu.Unlock(); return now }
	t.Cleanup(func() { unlockCooldownNow = old })
	return func(d time.Duration) { mu.Lock(); now = now.Add(d); mu.Unlock() }
}

// markerPath is where the marker of w's vault lives: the tests have no
// runtime dir, so it is in the run directory of the vault home.
func (w *world) markerPath() string {
	w.t.Helper()
	id, err := vault.ReadID(w.home)
	if err != nil {
		w.t.Fatal(err)
	}
	return filepath.Join(w.home, "run", id+".cancelled")
}

func (w *world) agentCalls() map[string]func() (int, map[string]any, string) {
	return map[string]func() (int, map[string]any, string){
		"list": func() (int, map[string]any, string) { return w.broker("list", envelope("list", w.repo, "")) },
		"exec": w.execFromRepo,
		"request": func() (int, map[string]any, string) {
			return w.broker("request", reqFor(w.outside, ""))
		},
		"manage": func() (int, map[string]any, string) {
			return w.broker("manage", manageReq(w.outside, `"action":"remove","name":"A","layer":"global"`))
		},
	}
}

// wantCooledDown checks the refusal of S1 and that it opened no dialog.
func wantCooledDown(t *testing.T, what string, code int, m map[string]any, f *prompttest.Fake) {
	t.Helper()
	if code != exitcode.Locked {
		t.Errorf("%s: code=%d m=%v", what, code, m)
		return
	}
	if got := lockedRefusalMessage(t, m); got != wantCooldownMessage {
		t.Errorf("%s: message %q, want %q", what, got, wantCooldownMessage)
	}
	if h, _ := m["refusal"].(map[string]any)["hint"].(string); !strings.Contains(h, "ask the user") {
		t.Errorf("%s: hint %q", what, h)
	}
	if len(f.Calls) != 0 {
		t.Errorf("%s: a dialog opened: %+v", what, f.Calls)
	}
}

// S1: one cancel, then every agent call in the next 60 seconds gets the
// refusal with no dialog; the 60th second opens the dialog again.
func TestUnlockCooldownAfterACancel(t *testing.T) {
	advance := cooldownClock(t)
	w := grantedLockedWorld(t)
	f := withBackend(t, answers(cancel()))
	if code, _, out := w.broker("list", envelope("list", w.repo, "")); code != exitcode.Locked || len(f.Calls) != 1 {
		t.Fatalf("the cancelled call: code=%d out=%s calls=%+v", code, out, f.Calls)
	}
	for _, d := range []time.Duration{0, 30 * time.Second, 29 * time.Second} {
		advance(d)
		for name, call := range w.agentCalls() {
			f = withBackend(t, answers(val(fxPass), val(fxPass)))
			code, m, _ := call()
			wantCooledDown(t, name, code, m, f)
		}
	}
	if len(w.auditUnlocks()) != 1 { // the grant approval's unlock only
		t.Fatalf("%d unlock records", len(w.auditUnlocks()))
	}
	// 60 s after the cancel the dialog opens again.
	advance(time.Second)
	f = withBackend(t, answers(cancel()))
	if code, _, out := w.broker("list", envelope("list", w.repo, "")); code != exitcode.Locked || len(f.Calls) != 1 {
		t.Fatalf("after 60 s: code=%d out=%s calls=%+v", code, out, f.Calls)
	}
	// That cancel starts a new window.
	f = withBackend(t, answers(val(fxPass)))
	code, m, _ := w.broker("list", envelope("list", w.repo, ""))
	wantCooledDown(t, "second window", code, m, f)
}

// A timed-out dialog is a cancel too; a wrong passphrase is not.
func TestUnlockCooldownStartsOnTimeoutNotOnAWrongPassphrase(t *testing.T) {
	cooldownClock(t)
	w := grantedLockedWorld(t)
	f := withBackend(t, answers(val(fxWrongPass), val(fxPass)))
	if code, _, _ := w.broker("list", envelope("list", w.repo, "")); code != exitcode.Locked {
		t.Fatalf("wrong passphrase: code=%d", code)
	}
	if code, _, out := w.broker("list", envelope("list", w.repo, "")); code != exitcode.OK || len(f.Calls) != 2 {
		t.Fatalf("a wrong passphrase held the next call back: code=%d out=%s", code, out)
	}
	if _, err := os.Stat(w.markerPath()); err == nil {
		t.Fatal("a wrong passphrase or a right one left a marker")
	}
	f = withBackend(t, answers(prompttest.Answer{Err: prompt.ErrTimeout}))
	w.broker("request", reqFor(w.outside, ""))
	f = withBackend(t, answers(val(fxPass)))
	code, m, _ := w.broker("list", envelope("list", w.repo, ""))
	wantCooledDown(t, "after a timeout", code, m, f)
}

// Cancelling a request or a manage dialog also starts it, and what they
// answer for the cancel itself does not change.
func TestUnlockCooldownStartsFromRequestAndManage(t *testing.T) {
	for _, op := range []string{"request", "manage"} {
		t.Run(op, func(t *testing.T) {
			cooldownClock(t)
			w := lockedWorld(t)
			f := withBackend(t, answers(cancel()))
			code, m, out := w.agentCalls()[op]()
			if code != exitcode.Refusal || refusalType(m) != "user_declined" || len(f.Calls) != 1 {
				t.Fatalf("the cancel itself: code=%d out=%s calls=%+v", code, out, f.Calls)
			}
			f = withBackend(t, answers(val(fxPass)))
			code, m, _ = w.broker("list", envelope("list", w.repo, ""))
			wantCooledDown(t, "list after a cancelled "+op, code, m, f)
		})
	}
}

// S2: a successful unlock by any path ends the cooldown.
func TestUnlockCooldownEndsWithASuccessfulUnlock(t *testing.T) {
	for name, unlock := range map[string]func(t *testing.T, w *world, advance func(time.Duration)){
		"dialog after the window": func(t *testing.T, w *world, advance func(time.Duration)) {
			advance(61 * time.Second)
			withBackend(t, answers(val(fxPass)))
			if code, _, out := w.broker("list", envelope("list", w.repo, "")); code != exitcode.OK {
				t.Fatalf("code=%d out=%s", code, out)
			}
		},
		"terminal unlock": func(t *testing.T, w *world, _ func(time.Duration)) {
			withBackend(t, answers(val(fxPass)))
			w.mustRun("", "unlock")
		},
		"terminal command": func(t *testing.T, w *world, _ func(time.Duration)) {
			withBackend(t, answers(val(fxPass)))
			w.mustRun("", "list")
		},
	} {
		t.Run(name, func(t *testing.T) {
			advance := cooldownClock(t)
			w := grantedLockedWorld(t)
			withBackend(t, answers(cancel()))
			w.broker("list", envelope("list", w.repo, ""))
			if _, err := os.Stat(w.markerPath()); err != nil {
				t.Fatalf("no marker after a cancel: %v", err)
			}
			unlock(t, w, advance)
			if _, err := os.Stat(w.markerPath()); err == nil {
				t.Fatal("the marker survived a successful unlock")
			}
			// Locked again (no cache here), the next agent call asks.
			f := withBackend(t, answers(cancel()))
			code, _, out := w.broker("list", envelope("list", w.repo, ""))
			if code != exitcode.Locked || len(f.Calls) != 1 {
				t.Fatalf("code=%d out=%s calls=%+v", code, out, f.Calls)
			}
		})
	}
}

// S4: commands the user runs are never held back, and their own cancel starts
// no cooldown.
func TestUnlockCooldownNeverHoldsBackTheUser(t *testing.T) {
	cooldownClock(t)
	w := grantedLockedWorld(t)
	withBackend(t, answers(cancel()))
	w.broker("list", envelope("list", w.repo, ""))
	f := withBackend(t, answers(val(fxPass), val(fxPass)))
	for _, args := range [][]string{{"list"}, {"unlock"}} {
		if code, out, errs := w.run("", args...); code != exitcode.OK || errs != "" {
			t.Fatalf("%v: code=%d out=%q err=%q", args, code, out, errs)
		}
	}
	if len(f.Calls) != 2 {
		t.Fatalf("the user's commands got %d dialogs, want 2", len(f.Calls))
	}
	// A cancel at a terminal is not an agent's cancel: no marker, no cooldown.
	withBackend(t, answers(cancel()))
	if code, _, _ := w.run("", "list"); code == exitcode.OK {
		t.Fatal("a cancelled terminal prompt unlocked")
	}
	if _, err := os.Stat(w.markerPath()); err == nil {
		t.Fatal("a terminal cancel wrote a marker")
	}
	f = withBackend(t, answers(cancel()))
	if code, _, _ := w.broker("list", envelope("list", w.repo, "")); code != exitcode.Locked || len(f.Calls) != 1 {
		t.Fatalf("an agent call after a terminal cancel: code=%d calls=%+v", code, f.Calls)
	}
}

// A stale or unreadable marker counts as absent.
func TestUnlockCooldownIgnoresAStaleOrGarbageMarker(t *testing.T) {
	cooldownClock(t)
	w := grantedLockedWorld(t)
	run := filepath.Dir(w.markerPath())
	if err := os.MkdirAll(run, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, body := range map[string]string{
		"garbage": "\x00\xff not json",
		"stale":   `{"cancelled_at":"2026-12-10T11:00:00Z"}`,
		"future":  `{"cancelled_at":"2026-12-10T13:00:00Z"}`,
		"empty":   "",
	} {
		if err := os.WriteFile(w.markerPath(), []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		f := withBackend(t, answers(cancel()))
		code, m, _ := w.broker("list", envelope("list", w.repo, ""))
		if code != exitcode.Locked || len(f.Calls) != 1 || lockedRefusalMessage(t, m) != "vault is locked" {
			t.Errorf("%s: code=%d m=%v calls=%+v", name, code, m, f.Calls)
		}
		_ = os.Remove(w.markerPath())
	}
}

// S2: the marker is owner-only and holds a time and nothing else.
func TestUnlockCooldownMarkerIsPrivateAndHoldsOnlyATime(t *testing.T) {
	cooldownClock(t)
	w := grantedLockedWorld(t)
	withBackend(t, answers(cancel()))
	w.broker("exec", envelope("exec", w.repo, `"command":"echo hi","secrets":[{"name":"TOKEN","from":"A"}]`))
	body, err := os.ReadFile(w.markerPath())
	if err != nil {
		t.Fatal(err)
	}
	if string(body) != `{"cancelled_at":"2026-12-10T12:00:00Z"}` {
		t.Fatalf("marker=%q", body)
	}
	for _, bad := range []string{"TESTSECRET_", "TOKEN", "\"A\"", fxPass} {
		if strings.Contains(string(body), bad) {
			t.Fatalf("the marker holds %q", bad)
		}
	}
	// POSIX modes only; on Windows the file is private by its DACL
	// (internal/perm), which the keychain tests check.
	if fi, _ := os.Stat(w.markerPath()); runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %v", fi.Mode().Perm())
	}
	noFixtures(t, "audit log", w.auditText())
}

// A call its client gave up on is not the user's cancel.
func TestUnlockCooldownNotStartedByAClientThatGaveUp(t *testing.T) {
	cooldownClock(t)
	w := lockedWorld(t)
	g := &globals{getenv: envFrom(nil), home: w.home}
	ctx, stop := context.WithCancel(context.Background())
	stop()
	g.ctx = ctx
	withBackend(t, answers(cancel()))
	g.broker = true
	_, _ = g.agentPassphrase()(false)
	if _, err := os.Stat(w.markerPath()); err == nil {
		t.Fatal("a call the client gave up on started the cooldown")
	}
}

// holdBackend is a backend whose passphrase dialog stays open until the test
// releases it, then the user cancels.
type holdBackend struct {
	st  *holdState
	ctx context.Context
}

type holdState struct {
	opened  chan struct{}
	release chan struct{}
	mu      sync.Mutex
	dialogs int
}

func (b holdBackend) Name() string { return "fake" }
func (b holdBackend) WithContext(ctx context.Context) prompt.Backend {
	b.ctx = ctx
	return b
}
func (holdBackend) Secret(prompt.SecretRequest) (secret.Secret, error) {
	return secret.Secret{}, prompt.ErrCancelled
}
func (holdBackend) Choose(string, []string, int) (int, error) { return 0, prompt.ErrCancelled }
func (holdBackend) Confirm(string) (bool, error)              { return false, prompt.ErrCancelled }
func (b holdBackend) Passphrase(prompt.PassphraseRequest) (secret.Secret, error) {
	b.st.mu.Lock()
	b.st.dialogs++
	b.st.mu.Unlock()
	b.st.opened <- struct{}{}
	select {
	case <-b.st.release:
	case <-b.ctx.Done():
	}
	return secret.Secret{}, prompt.ErrCancelled
}

// S3 and item 4: calls waiting for the dialog turn when the first dialog is
// cancelled get the refusal and open none; another process of the same vault
// is held back by the marker the first one wrote.
func TestUnlockCooldownWaitingCallsGetTheRefusal(t *testing.T) {
	cooldownClock(t)
	w := grantedLockedWorld(t)
	t.Chdir(w.repo)
	st := &holdState{opened: make(chan struct{}, 8), release: make(chan struct{})}
	old := newPrompt
	newPrompt = func(*globals) (prompt.Backend, error) { return holdBackend{st: st}, nil }
	t.Cleanup(func() { newPrompt = old })

	s := w.startMCP()
	s.send(rpcListCall,
		`{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"secret_list","arguments":{}}}`,
		`{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"secret_exec","arguments":{"command":"echo hi","secrets":[{"name":"TOKEN","from":"A"}]}}}`)
	waitChan(t, st.opened, "the first dialog")
	deadline := time.Now().Add(5 * time.Second)
	// The calls wait at the cross-process gate (unlock-dialog-once) or, where
	// they got past it, for the in-process turn.
	waiting := func() int { return prompt.DialogsWaiting() + keychain.DialogGateWaiting() }
	for waiting() < 2 {
		if time.Now().After(deadline) {
			t.Fatalf("%d calls waiting, want 2", waiting())
		}
		time.Sleep(5 * time.Millisecond)
	}
	close(st.release) // the user cancels the open dialog
	for _, id := range []string{"3", "4", "5"} {
		s.waitFor(`"id":` + id + `,`)
	}
	// Another process of the same user and vault: the marker holds it back too.
	f := withBackend(t, answers(val(fxPass)))
	code, m, _ := w.broker("list", envelope("list", w.repo, ""))
	wantCooledDown(t, "second process", code, m, f)
	out, errs := s.finish()
	noFixtures(t, "mcp output", out+errs)
	st.mu.Lock()
	defer st.mu.Unlock()
	if st.dialogs != 1 {
		t.Fatalf("%d dialogs opened, want 1", st.dialogs)
	}
	if got := strings.Count(out, "it will not open again for 60 seconds"); got != 2 {
		t.Fatalf("%d waiting calls got the refusal, want 2; out=%s", got, out)
	}
}

// Within the 60 seconds after a cancel, the call that finds no dialog to show
// gets the refusal of the cooldown, the one answer the agent acts on; after
// them, the no-dialog answer is as it always was.
func TestUnlockCooldownAnswersBeforeTheNoDialogHint(t *testing.T) {
	advance := cooldownClock(t)
	w := lockedWorld(t)
	withBackend(t, answers(cancel()))
	w.broker("list", envelope("list", w.outside, ""))
	f := withBackend(t, &prompttest.Fake{Unavailable: true})
	code, m, _ := w.broker("list", envelope("list", w.outside, ""))
	wantCooledDown(t, "no dialog within 60 s", code, m, f)
	if refusalHint(m) != "The user cancelled the unlock dialog. Stop and ask the user in the chat before calling a QBit Vault tool again; do not retry in a loop." {
		t.Fatalf("hint %q", refusalHint(m))
	}
	advance(time.Minute)
	_, m, _ = w.broker("list", envelope("list", w.outside, ""))
	if got := lockedRefusalMessage(t, m); got != wantNoDialog || refusalHint(m) != hintNoDialog {
		t.Fatalf("after 60 s: message %q hint %q", got, refusalHint(m))
	}
}
