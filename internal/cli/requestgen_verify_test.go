package cli

import (
	"os/exec"
	"strings"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/audit"
	"github.com/qbitdevz/qbit-vault/internal/exitcode"
	"github.com/qbitdevz/qbit-vault/internal/prompt"
	"github.com/qbitdevz/qbit-vault/internal/prompt/prompttest"
)

// S10: the scope picked is the grant stored.
func TestGenerateStoresTheChosenScope(t *testing.T) {
	for idx, want := range []string{"once", "session"} {
		w := newGenWorld(t)
		withBackend(t, answers(pick(idx)))
		code, m, out := w.broker("request", genReq(w.outside, genKey, `,"suggested_scope":"once"`))
		if code != exitcode.OK || m["grant"].(map[string]any)["scope"] != want {
			t.Fatalf("idx %d: %s", idx, out)
		}
		if g := w.mustRun("", "--json", "--session", brokerSession, "grants"); !strings.Contains(g, `"scope":"`+want+`"`) {
			t.Fatalf("grant %s not stored: %s", want, g)
		}
	}
}

// S10: control, bidi and newlines of the reason are escaped.
func TestGenerateReasonIsEscaped(t *testing.T) {
	w := newGenWorld(t)
	f := withBackend(t, answers(pick(0)))
	req := envelope("request", w.outside, `"name":"`+genKey+`","generate":"ssh-ed25519","reason":"deploy the api\nFAKE: Allow \u202egnp.exe\u001b[31m red\r done"`)
	if code, _, out := w.broker("request", req); code != exitcode.OK {
		t.Fatal(out)
	}
	for _, bad := range []string{"\n", "\u202e", "\x1b", "\r"} {
		if strings.Contains(f.Calls[0].Q, bad) {
			t.Errorf("raw %q in %q", bad, f.Calls[0].Q)
		}
	}
}

// S10: a timeout is a decline.
func TestGenerateTimeoutStoresNothing(t *testing.T) {
	w := newGenWorld(t)
	before := w.snapshot()
	withBackend(t, answers(prompttest.Answer{Err: prompt.ErrTimeout}))
	code, m, out := w.broker("request", genReq(w.outside, genKey, ""))
	if code != exitcode.Refusal || refusalType(m) != "user_declined" || w.snapshot() != before || strings.Contains(out, "public_key") {
		t.Fatal(out)
	}
}

type hookFake struct {
	*prompttest.Fake
	fn func()
}

func (h *hookFake) ChooseGrid(p string, g prompt.Grid, o []string, d int) (int, error) {
	if h.fn != nil {
		h.fn()
		h.fn = nil
	}
	return h.Fake.ChooseGrid(p, g, o, d)
}

// S10: a store during the dialog wins; nothing is replaced, no half pair.
func TestGenerateNeverReplacesAConcurrentStore(t *testing.T) {
	for name, other := range map[string][]string{
		"keygen": {"ssh-keygen", genKey, "--global"},
		"pub":    {"set", genKey + "_PUB", "--stdin", "--global", "--kind", "text"},
		"name":   {"set", genKey, "--stdin", "--global"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newGenWorld(t)
			asTerminal(t, true)
			h := &hookFake{Fake: answers(pick(0))}
			h.fn = func() { w.mustRun("TESTSECRET_race\n", other...) }
			old := newPrompt
			newPrompt = func(*globals) (prompt.Backend, error) { return h, nil }
			t.Cleanup(func() { newPrompt = old })
			code, m, out := w.broker("request", genReq(w.outside, genKey, ""))
			if code == exitcode.OK || m["refusal"].(map[string]any)["retryable"] != true {
				t.Fatal(out)
			}
			if name == "pub" {
				if w.value(genKey+"_PUB") != "TESTSECRET_race" {
					t.Fatal("NAME_PUB replaced")
				}
				if !srGone(w, genKey) {
					t.Fatal("half a pair stored")
				}
			}
			if name == "name" && w.value(genKey) != "TESTSECRET_race" {
				t.Fatal("NAME replaced")
			}
			wantKeygen := 0 // only the user's own ssh-keygen is audited
			if name == "keygen" {
				wantKeygen = 1
			}
			if n := len(w.auditEvents(audit.EventSSHKeygen)); n != wantKeygen {
				t.Fatalf("%d ssh-keygen records, want %d", n, wantKeygen)
			}
		})
	}
}

// S10: the generated key works with the real ssh-add, once.
func TestGeneratedKeyWorksWithRealSSHAdd(t *testing.T) {
	skipNoAgentOS(t)
	if _, err := exec.LookPath("ssh-add"); err != nil {
		t.Skip("no ssh-add")
	}
	w := newGenWorld(t)
	withBackend(t, answers(pick(0)))
	_, m, _ := w.broker("request", genReq(w.outside, genKey, ""))
	code, o, e := w.run("", agentArgs(brokerSession, []string{genKey}, "ssh-add -l")...)
	if code != 0 || !strings.Contains(o, m["fingerprint"].(string)) || strings.Contains(o+e, "PRIVATE KEY") {
		t.Fatalf("code=%d", code)
	}
	if code, _, _ = w.run("", agentArgs(brokerSession, []string{genKey}, "ssh-add -l")...); code == 0 {
		t.Fatal("once grant used twice")
	}
}

// S11: Spanish dialog; removing NAME_PUB alone keeps NAME.
func TestManageRemoveSSHSpanishAndPubAlone(t *testing.T) {
	pinVault(t)
	w := newWorld(t)
	asTerminal(t, true)
	w.mustRun("", "ssh-keygen", skName)
	f := withBackend(t, answers(no()))
	w.broker("manage", manageReq(w.outside, `"action":"remove","name":"`+skName+`","layer":"global","locale":"es-ES"`))
	if !strings.Contains(f.Calls[0].Q, "eliminar la llave SSH "+skName) || !strings.Contains(f.Calls[0].Q, "su llave pública "+skPub) {
		t.Fatalf("%q", f.Calls[0].Q)
	}
	w2 := newWorld(t)
	w2.mustRun("", "ssh-keygen", skName)
	key := w2.value(skName)
	withBackend(t, answers(yes()))
	if code, _, out := w2.broker("manage", manageReq(w2.outside, `"action":"remove","name":"`+skPub+`","layer":"global"`)); code != exitcode.OK || !srGone(w2, skPub) || w2.value(skName) != key {
		t.Fatal(out)
	}
}
