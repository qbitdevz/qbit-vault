package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/audit"
	"github.com/qbitdevz/qbit-vault/internal/exitcode"
	"github.com/qbitdevz/qbit-vault/internal/prompt"
	"github.com/qbitdevz/qbit-vault/internal/prompt/prompttest"
)

// Review follow-ups of secret_request with generate (odd/tasks/ssh-keys.md S10).

// dialogHook runs before is called for the layer question (choose) and for the
// permission question (grid): a way to change the world while the user is
// being asked.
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
	if rf["type"] != "internal" || rf["retryable"] != true || rf["message"] != "the SSH key could not be granted, so it was not kept; ask again" {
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
	if len(rm) != 1 || rm[0].By != "agent" || rm[0].Detail != "rolled back: the grant could not be created" || strings.Join(rm[0].Names, ",") != genKey+","+genKey+"_PUB" {
		t.Fatalf("rollback audit = %+v", rm)
	}
	noFixtures(t, "the audit", w.auditText())
	// The name is free again.
	withBackend(t, answers(pick(0)))
	if code, m, out := w.broker("request", genReq(w.outside, genKey, "")); code != exitcode.OK || m["public_key"] == nil {
		t.Fatalf("a new request after the fault: code=%d %s", code, out)
	}
}
