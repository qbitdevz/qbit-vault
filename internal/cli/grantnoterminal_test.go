package cli

import (
	"strings"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/exitcode"
	"github.com/qbitdevz/qbit-vault/internal/prompt/prompttest"
	"github.com/qbitdevz/qbit-vault/internal/refusal"
)

// issue #118 (S9): `grant` that cannot show its question says why.

// msgNoQuestion is the exact message of S9, spelled out (not built by the code).
func msgNoQuestion(name string) string {
	return "cannot confirm the grant of " + name + ": no terminal or dialog is available here, so nothing was granted; run 'qbit-vault grant' in a terminal, or install a prompt helper (docs/PROMPT_HELPER.md)"
}

var wantNoTerminalGrant = msgNoQuestion("A_KEY")

func TestGrantWithoutATerminalSaysWhy(t *testing.T) {
	pinClock(t)
	asTerminal(t, false)
	w := newWorld(t)
	w.mustRun(fxVal, "set", "A_KEY", "--global", "--stdin")
	before := w.grantsState()
	refusalsBefore := len(w.records("--event", "refusal"))

	code, out, errs := w.run("y\n", "--session", sessA, "grant", "A_KEY", "--scope", "session")
	if code != exitcode.Refusal || out != "" || errs != "error: "+wantNoTerminalGrant+"\n" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	code, out, errs = w.run("y\n", "--json", "--session", sessA, "grant", "A_KEY", "--scope", "session")
	want := jsonOf(t, refusal.New(refusal.NotModelCallable, "A_KEY").WithMessage(wantNoTerminalGrant).Envelope())
	if code != exitcode.Refusal || out != want || errs != "" {
		t.Fatalf("json: code=%d out=%q err=%q\nwant %s", code, out, errs, want)
	}
	if !strings.Contains(out, `"type":"not_model_callable"`) || !strings.Contains(out, `"message":"cannot confirm the grant of A_KEY:`) {
		t.Fatalf("envelope: %s", out)
	}
	if w.grantsState() != before {
		t.Fatal("a refused grant created something")
	}
	got := w.records("--event", "refusal")
	if len(got) != refusalsBefore+2 || got[0].Refusal != "not_model_callable" || got[0].Names[0] != "A_KEY" {
		t.Fatalf("refusals audited: %+v", got)
	}
	if len(w.records("--event", "grant")) != 0 {
		t.Fatal("a grant event was audited")
	}
}

// The question cannot be shown at all (the backend is unavailable before any
// grid is built): same message.
func TestGrantWithAnUnavailableBackendSaysWhy(t *testing.T) {
	pinClock(t)
	w := newWorld(t)
	w.mustRun(fxVal, "set", "A_KEY", "--global", "--stdin")
	withBackend(t, &prompttest.Fake{Unavailable: true})
	code, out, errs := w.run("", "--session", sessA, "grant", "A_KEY", "--scope", "session")
	if code != exitcode.Refusal || out != "" || errs != "error: "+wantNoTerminalGrant+"\n" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
}

// A bad or missing prompt token, and the broker, keep the generic message.
func TestGrantTokenRefusalsKeepTheGenericMessage(t *testing.T) {
	pinClock(t)
	asTerminal(t, false)
	w := newWorld(t)
	w.mustRun(fxVal, "set", "A_KEY", "--global", "--stdin")
	code, out, errs := w.run("", "--session", sessA, "grant", "A_KEY", "--scope", "session", "--from-prompt-token", "forged_token_0123456789")
	if code != exitcode.Refusal || out != "" || errs != "error: "+msgNotModel+"\n" {
		t.Fatalf("forged token: code=%d out=%q err=%q", code, out, errs)
	}
	code, m, _ := w.broker("grant", envelope("grant", w.outside, `"name":"A_KEY","layer":"global","scope":"session"`))
	r, _ := m["refusal"].(map[string]any)
	if code != exitcode.Refusal || r == nil || r["type"] != "not_model_callable" || r["message"] != msgNotModel {
		t.Fatalf("broker grant without a token: code=%d m=%v", code, m)
	}
}
