package cli

import (
	"fmt"
	"strings"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/exitcode"
)

// Issue #87: `edit NAME --kind secret|text` changes the kind of a stored
// record without touching its value, so a stored identifier that is not
// secret stops blocking the user-prompt and pre-write guards.

const editKindValue = "TESTSECRET_edit_kind_0123456789"

func editKindWorld(t *testing.T) *world {
	t.Helper()
	w := newExecWorld(t)
	w.setSecret("SSH_USER", editKindValue, "--description", "login", "--binaries", "ssh", "--hosts", "a.example")
	w.grantTo("claude:abcd1234", "SSH_USER", "session")
	return w
}

func writeEvent(w *world, content string) (int, string, string) {
	return w.run(preWriteEvent(w.t, "Write", map[string]any{"file_path": "/p/x", "content": content}), "hook", "pre-write")
}

func TestEditKindTextStopsPromptAndWriteGuardsAndKindSecretRestoresThem(t *testing.T) {
	w := editKindWorld(t)
	blockPrompt := fmt.Sprintf(wantHookBlockIdentFmt, "SSH_USER")
	if code, out, errs := userPrompt(w, "ssh "+editKindValue); code != 0 || errs != "" || out != blockPrompt {
		t.Fatalf("before: prompt code=%d out=%q err=%q", code, out, errs)
	}
	denyWrite := wantDeny(fmt.Sprintf(wantWriteOne, "SSH_USER"))
	if code, out, errs := writeEvent(w, "user="+editKindValue); code != 0 || errs != "" || out != denyWrite {
		t.Fatalf("before: write code=%d out=%q err=%q", code, out, errs)
	}

	code, out, errs := w.run("", "edit", "SSH_USER", "--kind", "text")
	if code != 0 || out != "updated SSH_USER (global)\n" || errs != "" {
		t.Fatalf("edit: code=%d out=%q err=%q", code, out, errs)
	}
	noFixtures(t, "edit output", out+errs)

	if code, out, errs := userPrompt(w, "ssh "+editKindValue); code != 0 || errs != "" || out != "" {
		t.Fatalf("text: prompt code=%d out=%q err=%q", code, out, errs)
	}
	if code, out, errs := writeEvent(w, "user="+editKindValue); code != 0 || errs != "" || out != "" {
		t.Fatalf("text: write code=%d out=%q err=%q", code, out, errs)
	}
	// Output redaction still covers it.
	code, out, errs = w.run(postBashEvent(t, "u="+editKindValue), "hook", "post-bash")
	if code != 0 || errs != "" || out != postBashWant(t, "u=[REDACTED:SSH_USER]", 1) {
		t.Fatalf("text: post-bash code=%d out=%q err=%q", code, out, errs)
	}
	noFixtures(t, "post-bash output", out+errs)
	// ... and so does exec.
	w.setSecret("RUN_USER", "TESTSECRET_edit_kind_exec")
	w.grantTo("claude:abcd1234", "RUN_USER", "session")
	w.mustRun("", "edit", "RUN_USER", "--kind", "text")
	code, out, errs = w.run("", execArgs("claude:abcd1234", []string{"RUN_USER"}, child(t, "leaks", "RUN_USER", 0))...)
	if code != 0 || strings.Contains(out+errs, "TESTSECRET_edit_kind_exec") || !strings.Contains(out, "[REDACTED:RUN_USER]") {
		t.Fatalf("text: exec code=%d out=%q err=%q", code, out, errs)
	}

	// Everything else is as it was.
	if w.value("SSH_USER") != editKindValue {
		t.Fatal("edit changed the value")
	}
	_, desc, _ := w.run("", "--json", "describe", "SSH_USER")
	for _, want := range []string{`"description":"login"`, `"binaries":["ssh"]`, `"hosts":["a.example"]`, `"sensitive":false`} {
		if !strings.Contains(desc, want) {
			t.Fatalf("describe lost %s: %s", want, desc)
		}
	}
	if _, grants, _ := w.run("", "--json", "grants"); !strings.Contains(grants, "SSH_USER") {
		t.Fatalf("grant lost: %s", grants)
	}

	// Back to secret: both guards block again.
	w.mustRun("", "edit", "SSH_USER", "--kind", "secret")
	if code, out, errs := userPrompt(w, "ssh "+editKindValue); code != 0 || errs != "" || out != blockPrompt {
		t.Fatalf("secret again: prompt code=%d out=%q err=%q", code, out, errs)
	}
	if code, out, errs := writeEvent(w, "user="+editKindValue); code != 0 || errs != "" || out != denyWrite {
		t.Fatalf("secret again: write code=%d out=%q err=%q", code, out, errs)
	}
}

func TestEditKindKeepsRecordIDGrantsAndPreviousValue(t *testing.T) {
	w := editKindWorld(t)
	w.mustRun(editKindValue+"_new", "set", "SSH_USER", "--global", "--stdin", "--kind", "secret")
	w.grantTo("claude:abcd1234", "SSH_USER", "session")
	idBefore := w.recordID("SSH_USER")
	_, before, _ := w.run("", "--json", "describe", "SSH_USER")
	w.mustRun("", "edit", "SSH_USER", "--kind", "text")
	_, after, _ := w.run("", "--json", "describe", "SSH_USER")
	if idAfter := w.recordID("SSH_USER"); idBefore == "" || idAfter != idBefore {
		t.Fatalf("record id changed: before=%q after=%q", idBefore, idAfter)
	}
	if !strings.Contains(before, `"grants":[{`) || !strings.Contains(after, `"grants":[{`) {
		t.Fatalf("grants: before=%s after=%s", before, after)
	}
	if !strings.Contains(before, "previous") || !strings.Contains(after, "previous") {
		t.Fatalf("previous value: before=%s after=%s", before, after)
	}
	if got := w.value("SSH_USER"); got != editKindValue+"_new" {
		t.Fatalf("value=%q", got)
	}
	// The previous value is a stored value too: text means the prompt hook
	// skips it as well.
	if code, out, errs := userPrompt(w, editKindValue); code != 0 || errs != "" || out != "" {
		t.Fatalf("previous: code=%d out=%q err=%q", code, out, errs)
	}
}

func TestEditKindAloneIsAChangeAndSameKindSucceeds(t *testing.T) {
	w := editKindWorld(t)
	for _, kind := range []string{"secret", "text", "text"} {
		code, out, errs := w.run("", "--json", "edit", "SSH_USER", "--kind", kind)
		if code != 0 || errs != "" || out != `{"ok":true,"name":"SSH_USER","layer":"global","project":null,"updated":true}`+"\n" {
			t.Fatalf("--kind %s: code=%d out=%q err=%q", kind, code, out, errs)
		}
	}
	// With other flags too.
	w.mustRun("", "edit", "SSH_USER", "--kind", "secret", "--description", "again")
	if _, d, _ := w.run("", "--json", "describe", "SSH_USER"); !strings.Contains(d, `"description":"again"`) {
		t.Fatalf("describe=%s", d)
	}
}

func TestEditKindInvalidIsAUsageErrorAndWritesNothing(t *testing.T) {
	w := editKindWorld(t)
	before := w.snapshot()
	for _, kind := range []string{"password", "", "Text", "secret,text"} {
		code, out, errs := w.run("", "edit", "SSH_USER", "--kind", kind, "--description", "x")
		if code != exitcode.Usage || out != "" || errs != usageErr("invalid --kind: must be secret or text") {
			t.Fatalf("--kind %q: code=%d out=%q err=%q", kind, code, out, errs)
		}
	}
	if w.snapshot() != before {
		t.Fatal("a refused edit changed the vault")
	}
	if code, out, errs := userPrompt(w, editKindValue); code != 0 || errs != "" || out != fmt.Sprintf(wantHookBlockIdentFmt, "SSH_USER") {
		t.Fatalf("still secret: code=%d out=%q err=%q", code, out, errs)
	}
}

func TestEditKindTargetsTheResolvedLayer(t *testing.T) {
	w := newWorld(t)
	w.mustRun(editKindValue, "set", "A_KEY", "--global", "--stdin")
	w.inRepo()
	w.mustRun("TESTSECRET_edit_kind_project", "set", "A_KEY", "--project", "--stdin")
	w.mustRun("", "edit", "A_KEY", "--kind", "text")
	if code, out, _ := userPrompt(w, "x TESTSECRET_edit_kind_project"); code != 0 || out != "" {
		t.Fatalf("project record is still secret: out=%q", out)
	}
	if code, out, _ := userPrompt(w, "x "+editKindValue); code != 0 || out != fmt.Sprintf(wantHookBlockFmt, "A_KEY") {
		t.Fatalf("global record changed kind: out=%q", out)
	}
}

func TestEditKindAuditNotesTheChangeWithoutAValue(t *testing.T) {
	w := editKindWorld(t)
	w.mustRun("", "edit", "SSH_USER", "--kind", "text")
	w.mustRun("", "edit", "SSH_USER", "--description", "plain")
	w.mustRun("", "edit", "SSH_USER", "--kind", "text") // same kind: no change to note
	recs := w.auditEvents("edit")
	if len(recs) != 3 {
		t.Fatalf("edit records=%d", len(recs))
	}
	if recs[0].Detail != "kind: secret -> text" || recs[1].Detail != "" || recs[2].Detail != "" {
		t.Fatalf("details=%q %q %q", recs[0].Detail, recs[1].Detail, recs[2].Detail)
	}
	noFixtures(t, "audit", w.auditText())
}

// The kind is the user's decision: the agent has no way to change it.
func TestEditKindIsRefusedToTheAgent(t *testing.T) {
	w := editKindWorld(t)
	before := w.snapshot()
	f := withBackend(t, answers(yes()))
	code, m, _ := w.broker("manage", manageReq(w.outside, `"action":"edit","name":"SSH_USER","layer":"global","changes":{"kind":"text"}`))
	if code != exitcode.Refusal || refusalType(m) != "internal" || m["refusal"].(map[string]any)["message"] != "invalid request: changes" || len(f.Calls) != 0 {
		t.Fatalf("manage: code=%d m=%v calls=%d", code, m, len(f.Calls))
	}
	if w.snapshot() != before {
		t.Fatal("a refused manage changed the vault")
	}
	ev := `{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"qbit-vault edit SSH_USER --kind text"}}`
	code, out, errs := w.run(ev, "hook", "pre-bash")
	if code != 0 || errs != "" || !strings.Contains(out, `"permissionDecision":"deny"`) {
		t.Fatalf("pre-bash: code=%d out=%q err=%q", code, out, errs)
	}
}
