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

// The scope the user picks in the dialog is the grant that is stored.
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

// Control characters, bidi overrides and newlines of the reason are escaped in the dialog.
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

// A dialog that times out is a decline: nothing is stored.
func TestGenerateTimeoutStoresNothing(t *testing.T) {
	w := newGenWorld(t)
	before := w.snapshot()
	withBackend(t, answers(prompttest.Answer{Err: prompt.ErrTimeout}))
	code, m, out := w.broker("request", genReq(w.outside, genKey, ""))
	if code != exitcode.Refusal || refusalType(m) != "user_declined" || w.snapshot() != before || strings.Contains(out, "public_key") {
		t.Fatal(out)
	}
}

// A store made while the user answers wins: nothing is replaced and no half
// pair is left (a retryable refusal).
func TestGenerateNeverReplacesAConcurrentStore(t *testing.T) {
	for name, other := range map[string][]string{
		"keygen": {"ssh-keygen", genKey, "--global"},
		"pub":    {"set", genKey + "_PUB", "--stdin", "--global", "--kind", "text"},
		"name":   {"set", genKey, "--stdin", "--global"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newGenWorld(t)
			asTerminal(t, true)
			h := &dialogHook{Fake: answers(pick(0))}
			h.beforeGrid = func() { w.mustRun("TESTSECRET_race\n", other...) }
			withBackendIface(t, h)
			code, m, out := w.broker("request", genReq(w.outside, genKey, ""))
			rf, _ := m["refusal"].(map[string]any)
			if code == exitcode.OK || rf == nil || rf["retryable"] != true {
				t.Fatalf("code=%d %s", code, out)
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

// The generated key works with the real ssh-add, once.
func TestGeneratedKeyWorksWithRealSSHAdd(t *testing.T) {
	skipNoAgentOS(t)
	if _, err := exec.LookPath("ssh-add"); err != nil {
		t.Skip("no ssh-add")
	}
	w := newGenWorld(t)
	withBackend(t, answers(pick(0)))
	rcode, m, rout := w.broker("request", genReq(w.outside, genKey, ""))
	fp, _ := m["fingerprint"].(string)
	if rcode != exitcode.OK || fp == "" {
		t.Fatalf("the request failed: code=%d %s", rcode, rout)
	}
	code, o, e := w.run("", agentArgs(brokerSession, []string{genKey}, "ssh-add -l")...)
	if code != 0 || !strings.Contains(o, fp) || strings.Contains(o+e, "PRIVATE"+" KEY") {
		t.Fatalf("code=%d out=%q err=%q", code, o, e)
	}
	if code, _, _ = w.run("", agentArgs(brokerSession, []string{genKey}, "ssh-add -l")...); code == 0 {
		t.Fatal("once grant used twice")
	}
}

// The remove dialog is in Spanish when asked for, and removing NAME_PUB alone keeps NAME.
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
