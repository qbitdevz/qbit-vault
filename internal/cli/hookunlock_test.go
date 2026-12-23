package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/qbitdevz/qbit-vault/internal/exitcode"
	"github.com/qbitdevz/qbit-vault/internal/prompt"
	"github.com/qbitdevz/qbit-vault/internal/prompt/prompttest"
)

// odd/tasks/agent-guidance.md S2: a hook that needs the vault and finds a
// passphrase vault locked opens the same unlock dialog the tools open: one
// dialog per vault home, the 60 s cancel cooldown, and
// QBIT_VAULT_NO_PROMPT_UNLOCK=1 turns it off. A dialog that does not unlock
// leaves the answer the hook gave before: output withheld, edit denied, the
// prompt fails open with the locked text.

// hookCase is one hook run on lockedWorld's secret A.
type hookCase struct {
	name string
	args []string
	ev   func(t *testing.T) string
	// unlocked is the exact answer once the dialog unlocked the vault; locked
	// the exact answer while it could not be checked.
	unlocked, locked func(t *testing.T) string
	who              string
}

func hookCases() []hookCase {
	postRead := func(t *testing.T) string {
		ev, _ := json.Marshal(map[string]any{
			"hook_event_name": "PostToolUse", "tool_name": "Read",
			"tool_input":    map[string]any{"file_path": "/p/x"},
			"tool_response": map[string]any{"type": "text", "file": map[string]any{"filePath": "/p/x", "content": "1\tk=" + fxAgentValue, "numLines": 1}},
		})
		return string(ev)
	}
	write := func(t *testing.T) string {
		return preWriteEvent(t, "Write", map[string]any{"file_path": "/p/.env", "content": "KEY=" + fxAgentValue + "\n"})
	}
	denied := func(*testing.T) string { return wantDeny(fmt.Sprintf(wantWriteOne, "A")) }
	return []hookCase{
		{"post-bash claude", []string{"hook", "post-bash", "--unlock"},
			func(t *testing.T) string { return postBashEvent(t, "k="+fxAgentValue) },
			func(t *testing.T) string { return postBashWant(t, "k=[REDACTED:A]", 1) },
			func(*testing.T) string { return wantWithheldMsg(withheldLocked) }, "Claude Code"},
		{"post-bash pi", []string{"hook", "post-bash", "--host", "pi", "--unlock"},
			func(t *testing.T) string { return postBashEvent(t, "k="+fxAgentValue) },
			func(t *testing.T) string { return postBashWant(t, "k=[REDACTED:A]", 1) },
			func(*testing.T) string { return wantWithheldMsg(withheldLocked) }, "Pi"},
		{"post-bash codex", []string{"hook", "post-bash", "--host", "codex", "--unlock"},
			func(t *testing.T) string { return postBashEvent(t, "k="+fxAgentValue) },
			func(*testing.T) string {
				return `{"decision":"block","reason":"{\"interrupted\":false,\"isImage\":false,\"stderr\":\"\",\"stdout\":\"k=[REDACTED:A]\"}"}` + "\n"
			},
			func(*testing.T) string { return wantCodexBlock(withheldLocked) }, "Codex"},
		{"post-read", []string{"hook", "post-read", "--unlock"}, postRead,
			func(*testing.T) string {
				return `{"hookSpecificOutput":{"hookEventName":"PostToolUse","additionalContext":"qbit-vault redacted 1 occurrence(s) of stored secrets","updatedToolOutput":{"file":{"content":"1\tk=[REDACTED:A]","filePath":"/p/x","numLines":1},"type":"text"}}}` + "\n"
			},
			func(*testing.T) string {
				return `{"hookSpecificOutput":{"hookEventName":"PostToolUse","updatedToolOutput":{"file":{"content":"` + withheldLocked + `","filePath":"","numLines":1},"type":""}}}` + "\n"
			}, "Claude Code"},
		{"pre-write", []string{"hook", "pre-write", "--unlock"}, write, denied,
			func(*testing.T) string { return wantDeny(uncheckedLocked) }, "Claude Code"},
		{"pre-write codex", []string{"hook", "pre-write", "--host", "codex", "--unlock"}, write, denied,
			func(*testing.T) string { return wantDeny(uncheckedLocked) }, "Codex"},
		{"user-prompt", []string{"hook", "user-prompt", "--unlock"},
			func(*testing.T) string {
				ev, _ := json.Marshal(map[string]any{"hook_event_name": "UserPromptSubmit", "prompt": "my key is " + fxAgentValue})
				return string(ev)
			},
			func(*testing.T) string { return fmt.Sprintf(wantHookBlockFmt, "A") },
			func(*testing.T) string { return wantHookLockedPrompt }, "Claude Code"},
	}
}

// S2: every hook that needs the vault opens the unlock dialog of a locked
// vault, names who needs it, and goes on with the vault it unlocked.
func TestHooksOpenTheUnlockDialogOfALockedVault(t *testing.T) {
	for _, c := range hookCases() {
		t.Run(c.name, func(t *testing.T) {
			w := lockedWorld(t)
			f := withBackend(t, answers(val(fxPass)))
			code, out, errs := w.run(c.ev(t), c.args...)
			if code != 0 || errs != "" || out != c.unlocked(t) {
				t.Fatalf("code=%d out=%q\nwant=%q err=%q", code, out, c.unlocked(t), errs)
			}
			noFixtures(t, "hook output", out+errs)
			if len(f.Calls) != 1 || f.Calls[0].Kind != "passphrase" || f.Calls[0].Confirm {
				t.Fatalf("calls=%+v, want one unlock dialog", f.Calls)
			}
			p := f.Calls[0].Passphrase
			if p.Heading != "Vault passphrase" || p.Who != c.who || p.Needed != "" ||
				p.Reason != c.who+" needs the vault. Unlock it to continue." {
				t.Fatalf("dialog=%+v", p)
			}
			recs := w.auditUnlocks()
			if len(recs) != 1 || recs[0].By != "agent" || recs[0].Detail != c.who {
				t.Fatalf("unlock records=%+v", recs)
			}
			noFixtures(t, "audit log", w.auditText())
		})
	}
}

// R4 (native review): only a registration that opts in with --unlock opens the
// dialog; one written before the hook timeouts grew (no flag, 30 s) keeps the
// immediate locked answer, so the host never kills a hook that waits on a dialog.
func TestHooksWithoutUnlockOpenNoDialogAndAnswerAtOnce(t *testing.T) {
	for _, c := range hookCases() {
		t.Run(c.name, func(t *testing.T) {
			var args []string
			for _, a := range c.args {
				if a != "--unlock" {
					args = append(args, a)
				}
			}
			w := lockedWorld(t)
			f := withBackend(t, answers(val(fxPass)))
			code, out, errs := w.run(c.ev(t), args...)
			if code != 0 || errs != "" || out != c.locked(t) || len(f.Calls) != 0 || len(w.auditUnlocks()) != 0 {
				t.Fatalf("code=%d out=%q\nwant=%q err=%q calls=%+v", code, out, c.locked(t), errs, f.Calls)
			}
		})
	}
}

// Events with nothing to check still do not ask the vault, so no dialog.
func TestHooksWithNothingToCheckOpenNoDialog(t *testing.T) {
	w := lockedWorld(t)
	f := withBackend(t, answers(val(fxPass)))
	if code, out, errs := w.run(postBashEvent(t, ""), "hook", "post-bash", "--unlock"); code != 0 || out != "" || errs != "" {
		t.Fatalf("post-bash code=%d out=%q err=%q", code, out, errs)
	}
	pre := `{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"}}`
	if code, out, errs := w.run(pre, "hook", "pre-bash"); code != 0 || out != "" || errs != "" {
		t.Fatalf("pre-bash code=%d out=%q err=%q", code, out, errs)
	}
	if len(f.Calls) != 0 {
		t.Fatalf("a dialog opened: %+v", f.Calls)
	}
}

// S2: a dialog the user cancels (or a wrong passphrase, or no dialog backend)
// leaves each hook with the answer it gave for a locked vault, with nothing on
// stderr, exit 0 and no value.
func TestHooksKeepTheLockedAnswerWhenTheDialogDoesNotUnlock(t *testing.T) {
	for _, c := range hookCases() {
		for _, how := range []struct {
			name string
			ans  func() *prompttest.Fake
		}{
			{"cancelled", func() *prompttest.Fake { return answers(cancel()) }},
			{"wrong passphrase", func() *prompttest.Fake { return answers(val(fxWrongPass)) }},
			{"timed out", func() *prompttest.Fake { return answers(prompttest.Answer{Err: prompt.ErrTimeout}) }},
		} {
			t.Run(c.name+"/"+how.name, func(t *testing.T) {
				w := lockedWorld(t)
				f := withBackend(t, how.ans())
				code, out, errs := w.run(c.ev(t), c.args...)
				if code != 0 || errs != "" || out != c.locked(t) {
					t.Fatalf("code=%d out=%q\nwant=%q err=%q", code, out, c.locked(t), errs)
				}
				noFixtures(t, "hook output", out+errs)
				if len(f.Calls) != 1 || len(w.auditUnlocks()) != 0 {
					t.Fatalf("calls=%+v unlock records=%d", f.Calls, len(w.auditUnlocks()))
				}
			})
		}
	}
}

// S2: with no prompt backend the hook cannot ask and keeps the locked answer.
func TestHooksKeepTheLockedAnswerWithoutADialogBackend(t *testing.T) {
	for _, c := range hookCases() {
		t.Run(c.name, func(t *testing.T) {
			w := lockedWorld(t)
			f := withBackend(t, answers())
			f.Unavailable = true
			code, out, errs := w.run(c.ev(t), c.args...)
			if code != 0 || errs != "" || out != c.locked(t) {
				t.Fatalf("code=%d out=%q\nwant=%q err=%q", code, out, c.locked(t), errs)
			}
		})
	}
}

// S2: the user cancelled a dialog: for the next 60 seconds no hook opens
// another one (the cooldown the tools respect); the 60th second opens it again.
func TestHooksRespectTheUnlockCooldown(t *testing.T) {
	advance := cooldownClock(t)
	w := lockedWorld(t)
	cases := hookCases()
	f := withBackend(t, answers(cancel()))
	first := cases[0]
	if code, out, _ := w.run(first.ev(t), first.args...); code != 0 || out != first.locked(t) || len(f.Calls) != 1 {
		t.Fatalf("the cancelled hook: code=%d out=%q calls=%+v", code, out, f.Calls)
	}
	advance(59 * time.Second)
	for _, c := range cases {
		f = withBackend(t, answers(val(fxPass)))
		code, out, errs := w.run(c.ev(t), c.args...)
		if code != 0 || errs != "" || out != c.locked(t) || len(f.Calls) != 0 {
			t.Fatalf("%s while cooling: code=%d out=%q err=%q calls=%+v", c.name, code, out, errs, f.Calls)
		}
	}
	// A tool call is held back by the same marker.
	f = withBackend(t, answers(val(fxPass)))
	if code, m, _ := w.broker("list", envelope("list", w.repo, "")); code != exitcode.Locked || len(f.Calls) != 0 {
		t.Fatalf("list while cooling: code=%d m=%v calls=%+v", code, m, f.Calls)
	}
	advance(time.Second)
	f = withBackend(t, answers(val(fxPass)))
	if code, out, errs := w.run(first.ev(t), first.args...); code != 0 || errs != "" || out != first.unlocked(t) || len(f.Calls) != 1 {
		t.Fatalf("after 60 s: code=%d out=%q err=%q calls=%+v", code, out, errs, f.Calls)
	}
}

// A cancel of a tool's dialog holds the hooks back as well.
func TestHooksAreHeldBackByAToolsCancel(t *testing.T) {
	cooldownClock(t)
	w := lockedWorld(t)
	withBackend(t, answers(cancel()))
	if code, _, _ := w.broker("list", envelope("list", w.repo, "")); code != exitcode.Locked {
		t.Fatalf("list code=%d", code)
	}
	c := hookCases()[0]
	f := withBackend(t, answers(val(fxPass)))
	if code, out, errs := w.run(c.ev(t), c.args...); code != 0 || errs != "" || out != c.locked(t) || len(f.Calls) != 0 {
		t.Fatalf("code=%d out=%q err=%q calls=%+v", code, out, errs, f.Calls)
	}
}

// S2: QBIT_VAULT_NO_PROMPT_UNLOCK=1 turns the hook dialog off.
func TestHooksRespectNoPromptUnlock(t *testing.T) {
	for _, c := range hookCases() {
		t.Run(c.name, func(t *testing.T) {
			w := lockedWorld(t)
			f := withBackend(t, answers(val(fxPass)))
			code, out, errs := w.runEnv(map[string]string{"QBIT_VAULT_NO_PROMPT_UNLOCK": "1"}, c.ev(t), c.args...)
			if code != 0 || errs != "" || out != c.locked(t) || len(f.Calls) != 0 {
				t.Fatalf("code=%d out=%q err=%q calls=%+v", code, out, errs, f.Calls)
			}
		})
	}
}

// The hook answers by itself before the host's timeout: the dialog is bounded
// below it, whatever QBIT_VAULT_PROMPT_TIMEOUT says.
func TestHookDialogIsBoundedBelowTheHostTimeout(t *testing.T) {
	if hookUnlockBudget >= 180*time.Second || hookDialogTimeout >= hookUnlockBudget {
		t.Fatalf("budget %s and dialog %s must stay below the 180 s host timeout", hookUnlockBudget, hookDialogTimeout)
	}
	for _, c := range []struct{ env, want string }{
		{"", hookDialogTimeout.String()},
		{"1h", hookDialogTimeout.String()},
		{"30s", "30s"},
	} {
		w := lockedWorld(t)
		var seen string
		withBackend(t, answers(cancel()))
		old := newPrompt
		newPrompt = func(g *globals) (prompt.Backend, error) {
			seen = g.getenv(prompt.EnvTimeout)
			return old(g)
		}
		env := map[string]string{prompt.EnvTimeout: c.env}
		w.runEnv(env, postBashEvent(t, "k="+fxAgentValue), "hook", "post-bash", "--unlock")
		newPrompt = old
		if seen != c.want {
			t.Errorf("PROMPT_TIMEOUT=%q: the dialog backend saw %q, want %q", c.env, seen, c.want)
		}
	}
}

// A dialog nobody answers is ended by the hook's own budget: the hook still
// answers (locked) instead of waiting for the host to kill it.
func TestHookDialogEndsWithTheBudget(t *testing.T) {
	old := hookUnlockBudget
	hookUnlockBudget = 200 * time.Millisecond
	t.Cleanup(func() { hookUnlockBudget = old })
	w := lockedWorld(t)
	st := &holdState{opened: make(chan struct{}, 8), release: make(chan struct{})}
	oldPrompt := newPrompt
	newPrompt = func(*globals) (prompt.Backend, error) { return holdBackend{st: st}, nil }
	t.Cleanup(func() { newPrompt = oldPrompt })
	done := make(chan struct{})
	var code int
	var out, errs string
	go func() {
		defer close(done)
		code, out, errs = w.run(postBashEvent(t, "k="+fxAgentValue), "hook", "post-bash", "--unlock")
	}()
	ctx, cancelWait := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancelWait()
	select {
	case <-done:
	case <-ctx.Done():
		close(st.release)
		t.Fatal("the hook did not answer after its budget")
	}
	if code != 0 || errs != "" || out != wantWithheldMsg(withheldLocked) {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	if n := len(w.auditUnlocks()); n != 0 {
		t.Fatalf("%d unlock records after a dialog nobody answered", n)
	}
}

// S2 (T2b): a dialog the hook's own budget ended is a dialog the user let
// time out: the next 60 seconds no hook opens another one and each gives the
// locked answer of a timed-out dialog; the 60th second opens it again.
func TestHookBudgetEndStartsTheUnlockCooldown(t *testing.T) {
	advance := cooldownClock(t)
	w := lockedWorld(t)
	old := hookUnlockBudget
	hookUnlockBudget = 200 * time.Millisecond
	t.Cleanup(func() { hookUnlockBudget = old })
	st := &holdState{opened: make(chan struct{}, 8), release: make(chan struct{})}
	oldPrompt := newPrompt
	newPrompt = func(*globals) (prompt.Backend, error) { return holdBackend{st: st}, nil }
	first := hookCases()[0]
	code, out, errs := w.run(first.ev(t), first.args...)
	newPrompt = oldPrompt
	hookUnlockBudget = old
	if code != 0 || errs != "" || out != first.locked(t) || st.dialogs != 1 {
		t.Fatalf("the hook whose dialog the budget ended: code=%d out=%q err=%q dialogs=%d", code, out, errs, st.dialogs)
	}
	advance(59 * time.Second)
	for _, c := range hookCases() {
		f := withBackend(t, answers(val(fxPass)))
		code, out, errs := w.run(c.ev(t), c.args...)
		if code != 0 || errs != "" || out != c.locked(t) || len(f.Calls) != 0 {
			t.Fatalf("%s while cooling: code=%d out=%q err=%q calls=%+v", c.name, code, out, errs, f.Calls)
		}
	}
	advance(time.Second)
	f := withBackend(t, answers(val(fxPass)))
	if code, out, errs := w.run(first.ev(t), first.args...); code != 0 || errs != "" || out != first.unlocked(t) || len(f.Calls) != 1 {
		t.Fatalf("after 60 s: code=%d out=%q err=%q calls=%+v", code, out, errs, f.Calls)
	}
}
