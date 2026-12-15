package cli

import (
	"context"
	"encoding/base64"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/audit"
	"github.com/qbitdevz/qbit-vault/internal/broker"
	"github.com/qbitdevz/qbit-vault/internal/exitcode"
	"github.com/qbitdevz/qbit-vault/internal/grants"
	"github.com/qbitdevz/qbit-vault/internal/prompt"
	"github.com/qbitdevz/qbit-vault/internal/prompt/prompttest"
	"github.com/qbitdevz/qbit-vault/internal/refusal"
	"github.com/qbitdevz/qbit-vault/internal/vault"
)

// Review follow-ups of secret_request with generate (odd/tasks/ssh-keys.md S10).

// dialogHook runs beforeChoose before the layer question and beforeGrid before
// the permission question is answered: a way to change the world while the
// user is being asked. It is the one test double of these tests.
type dialogHook struct {
	*prompttest.Fake
	beforeChoose, beforeGrid func()
}

func (h *dialogHook) Choose(q string, o []string, d int) (int, error) {
	if h.beforeChoose != nil {
		h.beforeChoose()
		h.beforeChoose = nil
	}
	return h.Fake.Choose(q, o, d)
}

func (h *dialogHook) ChooseGrid(p string, g prompt.Grid, o []string, d int) (int, error) {
	if h.beforeGrid != nil {
		h.beforeGrid()
		h.beforeGrid = nil
	}
	return h.Fake.ChooseGrid(p, g, o, d)
}

// suggested_scope is a hint, as for a capture: whatever it says, the dialog
// preselects "once" and the first option is "once".
func TestGenerateSuggestedScopeIsOnlyAHint(t *testing.T) {
	for _, hint := range []string{"once", "session", "project", "all_projects"} {
		w := newGenWorld(t)
		f := withBackend(t, answers(pick(0)))
		code, m, out := w.broker("request", genReq(w.outside, genKey, `,"suggested_scope":"`+hint+`"`))
		if code != exitcode.OK {
			t.Fatalf("%s: %s", hint, out)
		}
		if len(f.Calls) != 1 || f.Calls[0].Default != 0 || f.Calls[0].Options[0] != "Once: only the next command" {
			t.Fatalf("%s: the default of the dialog follows the hint: %+v", hint, f.Calls)
		}
		if got := m["grant"].(map[string]any)["scope"]; got != "once" {
			t.Fatalf("%s: grant scope %v", hint, got)
		}
	}
}

// The grant is created for the record that was stored, in the layer the user
// chose, not for whatever the working directory resolves the name to: a
// project record of the same name that appeared while the user was answering
// does not get the grant.
func TestGenerateGrantIsBoundToTheStoredRecord(t *testing.T) {
	w := newGenWorld(t)
	asTerminal(t, true)
	h := &dialogHook{Fake: answers(pick(0), pick(0))} // the global layer, then once
	h.beforeGrid = func() {
		w.inRepo()
		w.mustRun("TESTSECRET_other_record\n", "set", genKey, "--project", "--stdin")
		w.outRepo()
	}
	withBackendIface(t, h)
	code, m, out := w.broker("request", genReq(w.repo, genKey, ""))
	if code != exitcode.OK || m["layer"] != "global" {
		t.Fatalf("code=%d %s", code, out)
	}
	// From outside the repository the name resolves to the generated record,
	// and the grant applies to it (check does not spend it).
	if code, m, out := w.check(w.outside, genKey); code != exitcode.OK {
		t.Fatalf("the grant does not apply to the generated record: code=%d m=%v %s", code, m, out)
	}
}

// A project layer paused while the user answers the layer question is refused
// as for any new value, before the permission question is shown, and nothing
// is stored.
func TestGenerateRefusesAProjectLayerPausedDuringTheDialog(t *testing.T) {
	w := newGenWorld(t)
	w.setOrigin(originA)
	w.inRepo()
	w.mustRun("TESTSECRET_project\n", "set", "P_KEY", "--project", "--stdin")
	w.outRepo()
	h := &dialogHook{Fake: answers(pick(1), pick(0))} // the project layer, then once
	h.beforeChoose = func() { w.setOrigin(originB) }
	withBackendIface(t, h)
	code, m, out := w.broker("request", genReq(w.repo, genKey, ""))
	if code == exitcode.OK || !strings.Contains(out, "is paused") {
		t.Fatalf("code=%d %s", code, out)
	}
	if len(h.Calls) != 1 {
		t.Fatalf("the permission question was asked for a paused layer: %+v", h.Calls)
	}
	// (The listing now flags P_KEY as paused; nothing else about it changed.)
	if got := w.snapshot(); strings.Contains(got, genKey) || !strings.Contains(got, `"P_KEY"`) || len(w.auditEvents(audit.EventSSHKeygen)) != 0 || m["public_key"] != nil {
		t.Fatalf("a refused generation changed something: %s", got)
	}
}

// breakGrantsFile replaces grants.enc with a directory, so the grant cannot be
// saved after the key pair was.
func breakGrantsFile(t *testing.T, w *world) func() {
	t.Helper()
	p := filepath.Join(w.home, "grants.enc")
	_ = os.Remove(p)
	if err := os.MkdirAll(filepath.Join(p, "x"), 0o700); err != nil {
		t.Fatal(err)
	}
	return func() {
		_ = os.Remove(filepath.Join(p, "x"))
		_ = os.Remove(p)
	}
}

// When the grant cannot be created after the pair was stored, the pair is
// rolled back in one locked write: the agent gets a retryable refusal, the
// vault holds no half result (no key the agent cannot use and was never told
// about), and a new request works once the fault is gone.
func TestGenerateRollsBackThePairWhenTheGrantCannotBeCreated(t *testing.T) {
	w := newGenWorld(t)
	before := w.snapshot()
	h := &dialogHook{Fake: answers(pick(0), pick(0))}
	var restore func()
	h.beforeGrid = func() { restore = breakGrantsFile(t, w) }
	withBackendIface(t, h)
	code, m, out := w.broker("request", genReq(w.outside, genKey, ""))
	if code == exitcode.OK || m["public_key"] != nil || m["fingerprint"] != nil {
		t.Fatalf("code=%d %s", code, out)
	}
	rf, _ := m["refusal"].(map[string]any)
	if rf["type"] != "internal" || rf["retryable"] != true || rf["message"] != "the SSH key could not be granted, so it was not kept; ask again" ||
		rf["hint"] != "Nothing was stored; call secret_request again." {
		t.Fatalf("refusal = %v", rf)
	}
	restore()
	if got := w.snapshot(); got != before {
		t.Fatalf("the vault holds a half result:\n%s", got)
	}
	// The audit says what happened, by name only.
	if n := len(w.auditEvents(audit.EventSSHKeygen)); n != 1 {
		t.Fatalf("%d ssh-keygen records", n)
	}
	rm := w.auditEvents(audit.EventSSHRm)
	if len(rm) != 1 || rm[0].By != "agent" || !strings.HasPrefix(rm[0].Detail, "rollback of a generated key; the grant could not be created; cause: ") || strings.Join(rm[0].Names, ",") != genKey+","+genKey+"_PUB" {
		t.Fatalf("rollback audit = %+v", rm)
	}
	noFixtures(t, "the audit", w.auditText())
	// The name is free again.
	withBackend(t, answers(pick(0)))
	if code, m, out := w.broker("request", genReq(w.outside, genKey, "")); code != exitcode.OK || m["public_key"] == nil {
		t.Fatalf("a new request after the fault: code=%d %s", code, out)
	}
}

// A failure of the grant step answers with the step's own refusal, type and
// retryability, after the rollback: a permanent fault is not retried in a loop
// of dialogs, a retryable one is. Nothing is left stored either way.
func TestGenerateKeepsTheGrantStepsOwnRefusal(t *testing.T) {
	for _, tc := range []struct {
		name      string
		cause     refusal.Refusal
		retryable bool
	}{
		{"permanent", refusal.New(refusal.ScopeNotAllowed, genKey), false},
		{"retryable", refusal.New(refusal.VaultLocked, ""), true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newGenWorld(t)
			before := w.snapshot()
			old := grantGeneratedStep
			grantGeneratedStep = func(*globals, broker.Envelope, *session, vault.Layer, string, grants.Scope) (grants.Grant, error) {
				return grants.Grant{}, tc.cause
			}
			t.Cleanup(func() { grantGeneratedStep = old })
			withBackend(t, answers(pick(0)))
			code, m, out := w.broker("request", genReq(w.outside, genKey, ""))
			rf, _ := m["refusal"].(map[string]any)
			if code == exitcode.OK || rf == nil || rf["type"] != string(tc.cause.Type) || rf["retryable"] != tc.retryable {
				t.Fatalf("code=%d %s", code, out)
			}
			if got := w.snapshot(); got != before {
				t.Fatalf("the vault holds a half result:\n%s", got)
			}
			rm := w.auditEvents(audit.EventSSHRm)
			if len(rm) != 1 || !strings.HasSuffix(rm[0].Detail, "; cause: "+string(tc.cause.Type)) {
				t.Fatalf("rollback audit = %+v", rm)
			}
		})
	}
}

// When the rollback fails too, the key is still stored: the refusal is not
// retryable and tells the user to run ssh-rm, the audit says so (a warning, not
// a removal), and the stored key is pushed to the other devices.
func TestGenerateRollbackFailureTellsTheUserAndIsAuditedAndPushed(t *testing.T) {
	_, _, a, b := syncPair(t)
	old := grantGeneratedStep
	grantGeneratedStep = func(g *globals, e broker.Envelope, s *session, l vault.Layer, name string, sc grants.Scope) (grants.Grant, error) {
		// The public record goes meanwhile: the removal of the pair cannot find it.
		if _, err := s.v.RemoveManyWithGrants(l, []string{name + "_PUB"}, nil); err != nil {
			t.Error(err)
		}
		return grants.Grant{}, errors.New("grant step failed")
	}
	t.Cleanup(func() { grantGeneratedStep = old })
	withBackendIface(t, keepBackend{answers(pick(0))})
	code, m, out := a.broker("request", genReq(a.outside, genKey, ""))
	rf, _ := m["refusal"].(map[string]any)
	if code == exitcode.OK || rf == nil || rf["retryable"] == true || !strings.Contains(out, "qbit-vault ssh-rm "+genKey) {
		t.Fatalf("code=%d %s", code, out)
	}
	if srGone(a, genKey) {
		t.Fatal("the key is gone although the rollback failed")
	}
	warn := a.auditEvents(audit.EventWarning)
	if len(warn) != 1 || warn[0].By != "agent" || !strings.HasPrefix(warn[0].Detail, "generated key stored but could not be granted or removed; run ssh-rm; cause: ") ||
		len(a.auditEvents(audit.EventSSHRm)) != 0 {
		t.Fatalf("audit: warnings=%+v ssh-rm=%+v", warn, a.auditEvents(audit.EventSSHRm))
	}
	// The stored key was pushed.
	b.mustRun("", "remote", "sync")
	if srGone(b, genKey) {
		t.Fatal("the stored key was not pushed to the other device")
	}
}

// A `generate` request that does not name exactly one name never reaches the
// dialog: it is a readable refusal, not a panic (the wire validation already
// refuses it; this is the guard behind it).
func TestRequestGenerateNeedsExactlyOneName(t *testing.T) {
	w := newGenWorld(t)
	f := withBackend(t, answers())
	g := &globals{getenv: envFrom(nil), home: w.home}
	b := &cliBackend{g: g}
	_, err := b.Request(context.Background(), broker.Envelope{Session: brokerSession, Cwd: w.outside},
		broker.RequestRequest{Generate: broker.GenerateSSHEd25519, Reason: genReason,
			Fields: []broker.Field{{Name: "A_KEY", Kind: "secret"}, {Name: "B_KEY", Kind: "secret"}}})
	var rf refusal.Refusal
	if !errors.As(err, &rf) || rf.Message != "invalid request: generate" || rf.Hint != refusal.HintBadRequest || len(f.Calls) != 0 {
		t.Fatalf("err=%v calls=%d", err, len(f.Calls))
	}
	_, err = b.Request(context.Background(), broker.Envelope{Session: brokerSession, Cwd: w.outside},
		broker.RequestRequest{Generate: broker.GenerateSSHEd25519, Reason: genReason})
	if !errors.As(err, &rf) || rf.Message != "invalid request: generate" {
		t.Fatalf("no fields: err=%v", err)
	}
}

// What the agent sees and what the audit keeps, on success and on a rollback,
// holds no private key text: not the PEM label, not the OpenSSH magic in clear
// or in base64. (The needles are built here, never written out whole.)
func TestGenerateAnswerAndAuditHoldNoPrivateKeyText(t *testing.T) {
	magic := "openssh-key-" + "v1"
	needles := []string{"PRIVATE" + " KEY", magic, strings.TrimRight(base64.StdEncoding.EncodeToString([]byte(magic)), "=")}
	check := func(t *testing.T, what, s string) {
		t.Helper()
		for _, n := range needles {
			if strings.Contains(s, n) {
				t.Fatalf("%s holds %q", what, n)
			}
		}
	}
	t.Run("success", func(t *testing.T) {
		w := newGenWorld(t)
		withBackend(t, answers(pick(0)))
		code, m, out := w.broker("request", genReq(w.outside, genKey, ""))
		if code != exitcode.OK || m["public_key"] == nil {
			t.Fatalf("code=%d %s", code, out)
		}
		check(t, "the answer", out)
		check(t, "the audit", w.auditText())
	})
	t.Run("rollback", func(t *testing.T) {
		w := newGenWorld(t)
		h := &dialogHook{Fake: answers(pick(0), pick(0))}
		var restore func()
		h.beforeGrid = func() { restore = breakGrantsFile(t, w) }
		withBackendIface(t, h)
		code, m, out := w.broker("request", genReq(w.outside, genKey, ""))
		rf, _ := m["refusal"].(map[string]any)
		if code == exitcode.OK || rf == nil || !strings.Contains(out, "call secret_request again") {
			t.Fatalf("code=%d %s", code, out)
		}
		restore()
		check(t, "the refusal", out)
		check(t, "the audit", w.auditText())
	})
}
