package cli

import (
	"strings"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/exitcode"
	"github.com/qbitdevz/qbit-vault/internal/prompt/i18n"
	"github.com/qbitdevz/qbit-vault/internal/prompt/prompttest"
)

// Issue #109: `reclassify` marks the entries of kind secret that look like
// identifiers as text, one question each, in one locked write
// (odd/tasks/identifier-entries.md S7, S9).

const (
	rcLong  = "TESTSECRET_reclassify_0123456789"
	rcQShop = "DB_HOST (shop-api) looks like an identifier. Mark it as text (not checked in prompts, still redacted in output)?"
)

// rcWorld holds, inside the repository: global SSH_USER and PIN (short value)
// that look like identifiers, project DB_HOST that does too, global API_KEY
// that does not and global TXT_USER that is already text.
func rcWorld(t *testing.T) *world {
	t.Helper()
	w := newWorld(t)
	w.setSecret("SSH_USER", rcLong+"_u", "--global")
	w.setSecret("PIN", "pin42", "--global")
	w.setSecret("API_KEY", rcLong+"_k", "--global")
	w.setSecret("TXT_USER", rcLong+"_t", "--global", "--kind", "text")
	w.inRepo()
	w.setSecret("DB_HOST", rcLong+"_h", "--project")
	return w
}

func TestReclassifyAsksEachOneAndMarksTheYesAnswers(t *testing.T) {
	w := rcWorld(t)
	idBefore := w.recordID("SSH_USER")
	f := withBackend(t, answers(yes(), no(), yes()))
	code, out, errs := w.run("", "reclassify")
	if code != exitcode.OK || out != "marked 2 as text: DB_HOST, SSH_USER\n" || errs != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	// Sorted by name; the project layer of this repository is looked at too.
	wantQ := []string{rcQShop, "PIN (global) looks like an identifier. Mark it as text (not checked in prompts, still redacted in output)?", "SSH_USER (global) looks like an identifier. Mark it as text (not checked in prompts, still redacted in output)?"}
	if len(f.Calls) != 3 {
		t.Fatalf("calls=%+v", f.Calls)
	}
	for i, q := range wantQ {
		if f.Calls[i].Kind != "confirm" || f.Calls[i].Q != q {
			t.Fatalf("question %d = %+v, want %q", i, f.Calls[i], q)
		}
	}
	for name, want := range map[string]string{"DB_HOST": "text", "SSH_USER": "text", "PIN": "secret", "API_KEY": "secret", "TXT_USER": "text"} {
		if got := storedKind(t, w, name); got != want {
			t.Errorf("%s is %s, want %s", name, got, want)
		}
	}
	// Only the kind changed: the value and the record are the ones that were.
	if w.value("SSH_USER") != rcLong+"_u" || w.recordID("SSH_USER") != idBefore {
		t.Fatal("reclassify touched more than the kind")
	}
	// Each change is an edit with the detail of `edit --kind text`; no value anywhere.
	recs := w.auditEvents("edit")
	if len(recs) != 2 || recs[0].Detail != "kind: secret -> text" || recs[1].Detail != "kind: secret -> text" ||
		recs[0].Names[0] != "DB_HOST" || recs[1].Names[0] != "SSH_USER" {
		t.Fatalf("audit=%+v", recs)
	}
	noFixtures(t, "stdout, stderr, dialogs and audit", out+errs+w.auditText()+questionsOf(f))
}

func questionsOf(f *prompttest.Fake) string {
	var b strings.Builder
	for _, c := range f.Calls {
		b.WriteString(c.Q + "\n")
	}
	return b.String()
}

func TestReclassifyYesMarksAllWithoutAsking(t *testing.T) {
	w := rcWorld(t)
	f := withBackend(t, answers())
	code, out, errs := w.run("", "reclassify", "--yes")
	if code != exitcode.OK || out != "marked 3 as text: DB_HOST, PIN, SSH_USER\n" || errs != "" || len(f.Calls) != 0 {
		t.Fatalf("code=%d out=%q err=%q calls=%+v", code, out, errs, f.Calls)
	}
	if storedKind(t, w, "API_KEY") != "secret" {
		t.Fatal("an entry that does not look like an identifier was marked")
	}
	// Nothing is left, and the second run says so.
	if code, out, _ := w.run("", "reclassify", "--yes"); code != exitcode.OK || out != "nothing to reclassify\n" {
		t.Fatalf("second run: code=%d out=%q", code, out)
	}
}

func TestReclassifyJSON(t *testing.T) {
	w := rcWorld(t)
	withBackend(t, answers(yes(), no(), yes()))
	code, out, errs := w.run("", "--json", "reclassify")
	want := `{"ok":true,"marked":[{"name":"DB_HOST","layer":"project"},{"name":"SSH_USER","layer":"global"}],"skipped":1}` + "\n"
	if code != exitcode.OK || out != want || errs != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	code, out, _ = w.run("", "--json", "reclassify", "--yes")
	if want := `{"ok":true,"marked":[{"name":"PIN","layer":"global"}],"skipped":0}` + "\n"; code != exitcode.OK || out != want {
		t.Fatalf("--yes: code=%d out=%q", code, out)
	}
	noFixtures(t, "output", out)
}

func TestReclassifyNothingToDoWritesAndAsksNothing(t *testing.T) {
	w := newWorld(t)
	w.setSecret("API_KEY", rcLong, "--global")
	w.setSecret("TXT_USER", rcLong+"_t", "--global", "--kind", "text")
	f := withBackend(t, answers())
	before, vaultBefore, audits := w.snapshot(), w.vaultBytes(), len(w.auditEvents("edit"))
	code, out, errs := w.run("", "reclassify")
	if code != exitcode.OK || out != "nothing to reclassify\n" || errs != "" || len(f.Calls) != 0 {
		t.Fatalf("code=%d out=%q err=%q calls=%+v", code, out, errs, f.Calls)
	}
	code, out, _ = w.run("", "--json", "reclassify")
	if code != exitcode.OK || out != `{"ok":true,"marked":[],"skipped":0}`+"\n" {
		t.Fatalf("json: code=%d out=%q", code, out)
	}
	if w.snapshot() != before || w.vaultBytes() != vaultBefore || len(w.auditEvents("edit")) != audits {
		t.Fatal("a run with nothing to do wrote something")
	}
}

func TestReclassifyDeclinedEverythingStoresNothing(t *testing.T) {
	w := rcWorld(t)
	before, vaultBefore := w.snapshot(), w.vaultBytes()
	withBackend(t, answers(no(), no(), no()))
	code, out, errs := w.run("", "reclassify")
	if code != exitcode.OK || out != "marked 0 as text\n" || errs != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	withBackend(t, answers(no(), no(), no()))
	if _, out, _ := w.run("", "--json", "reclassify"); out != `{"ok":true,"marked":[],"skipped":3}`+"\n" {
		t.Fatalf("json=%q", out)
	}
	if w.snapshot() != before || w.vaultBytes() != vaultBefore {
		t.Fatal("declining wrote the vault")
	}
}

// A cancel or a missing terminal ends the run before anything is written, even
// after some yes answers.
func TestReclassifyCancelAndNoTerminalWriteNothing(t *testing.T) {
	w := rcWorld(t)
	before, vaultBefore := w.snapshot(), w.vaultBytes()
	withBackend(t, answers(yes(), cancel()))
	if code, out, errs := w.run("", "reclassify"); code != exitcode.Failure || out != "" || errs != msgCancelled {
		t.Fatalf("cancel: code=%d out=%q err=%q", code, out, errs)
	}
	withBackend(t, &prompttest.Fake{Unavailable: true})
	if code, out, errs := w.run("", "reclassify"); code != exitcode.Usage || out != "" || errs != usageErr("confirmation required; pass --yes") {
		t.Fatalf("no terminal: code=%d out=%q err=%q", code, out, errs)
	}
	if w.snapshot() != before || w.vaultBytes() != vaultBefore || len(w.auditEvents("edit")) != 0 {
		t.Fatal("a run that did not finish wrote something")
	}
}

func TestReclassifyLayerFlags(t *testing.T) {
	w := rcWorld(t)
	f := withBackend(t, answers())
	if code, out, _ := w.run("", "reclassify", "--global", "--yes"); code != exitcode.OK || out != "marked 2 as text: PIN, SSH_USER\n" {
		t.Fatalf("--global: code=%d out=%q", code, out)
	}
	if storedKind(t, w, "DB_HOST") != "secret" {
		t.Fatal("--global marked a project entry")
	}
	if code, out, _ := w.run("", "reclassify", "--project", "--yes"); code != exitcode.OK || out != "marked 1 as text: DB_HOST\n" {
		t.Fatalf("--project: code=%d out=%q", code, out)
	}
	if code, _, errs := w.run("", "reclassify", "--global", "--project", "--yes"); code != exitcode.Usage || errs != usageErr("choose only one of --global and --project") {
		t.Fatalf("both: code=%d err=%q", code, errs)
	}
	if code, _, errs := w.run("", "reclassify", "extra"); code != exitcode.Usage || errs != usageErr("unexpected arguments") {
		t.Fatalf("argument: code=%d err=%q", code, errs)
	}
	// Outside a repository there is no project layer to name; the global one is looked at alone.
	w.outRepo()
	if code, _, _ := w.run("", "reclassify", "--project", "--yes"); code == exitcode.OK {
		t.Fatal("--project outside a repository succeeded")
	}
	if len(f.Calls) != 0 {
		t.Fatalf("calls=%+v", f.Calls)
	}
}

// Another project's entries are never looked at from here.
func TestReclassifyIgnoresOtherProjectsAndKeepsGrants(t *testing.T) {
	w := newExecWorld(t)
	other := w.mkRepo("billing")
	t.Chdir(other)
	w.setSecret("BILL_USER", rcLong+"_b", "--project")
	w.outRepo()
	w.setSecret("SSH_USER", rcLong+"_u", "--global")
	w.grantTo("claude:abcd1234", "SSH_USER", "session")
	if code, out, _ := w.run("", "reclassify", "--yes"); code != exitcode.OK || out != "marked 1 as text: SSH_USER\n" {
		t.Fatalf("code=%d out=%q", code, out)
	}
	if g := w.mustRun("", "--json", "--session", "claude:abcd1234", "grants"); !strings.Contains(g, `"name":"SSH_USER"`) {
		t.Fatalf("the grant was dropped: %s", g)
	}
	t.Chdir(other)
	if storedKind(t, w, "BILL_USER") != "secret" {
		t.Fatal("another project's entry was marked")
	}
}

// S9: the question follows the dialog language.
func TestReclassifyQuestionFollowsTheDialogLanguage(t *testing.T) {
	w := rcWorld(t)
	f := withBackend(t, answers(no(), no(), no()))
	env := map[string]string{i18n.EnvLocale: "es"}
	if code, _, _ := run(t, env, "--home", w.home, "reclassify"); code != exitcode.OK {
		t.Fatal("a declined run failed")
	}
	if q := f.Calls[0].Q; q != "DB_HOST (shop-api) parece un identificador. ¿Marcarlo como text (no se revisa en los prompts, se sigue censurando en la salida)?" {
		t.Errorf("Spanish question=%q", q)
	}
	f = withBackend(t, answers(no(), no(), no()))
	run(t, nil, "--home", w.home, "reclassify")
	if q := f.Calls[0].Q; q != rcQShop {
		t.Errorf("English question=%q", q)
	}
}

// The kind is the user's call: the agent's shell cannot run reclassify, and
// nothing changes.
func TestReclassifyIsRefusedToTheAgent(t *testing.T) {
	w := rcWorld(t)
	before := w.snapshot()
	for _, cmd := range []string{"qbit-vault reclassify", "qbit-vault reclassify --yes", "cd /x && qbit-vault --json reclassify --global --yes"} {
		ev := `{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"` + cmd + `"}}`
		code, out, errs := w.run(ev, "hook", "pre-bash")
		if code != 0 || errs != "" || !strings.Contains(out, `"permissionDecision":"deny"`) {
			t.Fatalf("%q: code=%d out=%q err=%q", cmd, code, out, errs)
		}
	}
	if w.snapshot() != before {
		t.Fatal("a denied command changed the vault")
	}
}
