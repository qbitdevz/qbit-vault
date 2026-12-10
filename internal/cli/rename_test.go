package cli

import (
	"strings"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/audit"
	"github.com/qbitdevz/qbit-vault/internal/exitcode"
	"github.com/qbitdevz/qbit-vault/internal/prompt/prompttest"
	"github.com/qbitdevz/qbit-vault/internal/vault"
)

// S10 (odd/tasks/repeat-requests.md): `rename OLD NEW` renames a record in its
// layer, keeping value, metadata and previous value, dropping its grants.

func TestRenameGlobalKeepsValueMetadataAndPrevious(t *testing.T) {
	pinVault(t)
	w := newWorld(t)
	w.mustRun(pvOld, "set", "OLD_KEY", "--global", "--stdin", "--description", "desc", "--sensitive", "--binaries", "gh", "--hosts", "h.example")
	w.mustRun(pvNew, "set", "OLD_KEY", "--global", "--stdin", "--description", "desc", "--sensitive", "--binaries", "gh", "--hosts", "h.example")
	_, before, _ := w.run("", "--json", "describe", "OLD_KEY")

	code, out, errs := w.run("", "--json", "rename", "OLD_KEY", "NEW_KEY", "--yes")
	want := `{"ok":true,"old":"OLD_KEY","new":"NEW_KEY","layer":"global","project":null}` + "\n"
	if code != 0 || out != want || errs != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	_, after, _ := w.run("", "--json", "describe", "NEW_KEY")
	if after != strings.ReplaceAll(before, "OLD_KEY", "NEW_KEY") {
		t.Fatalf("metadata changed:\n got %s\nwant %s", after, strings.ReplaceAll(before, "OLD_KEY", "NEW_KEY"))
	}
	if w.value("NEW_KEY") != pvNew {
		t.Fatal("value changed")
	}
	if v, ok := w.previous("NEW_KEY"); !ok || v != pvOld {
		t.Fatalf("previous = %q ok=%v", v, ok)
	}
	if _, ok := w.previous("OLD_KEY"); ok {
		t.Fatal("the old name still holds a previous value")
	}
	code, out, _ = w.run("", "--json", "describe", "OLD_KEY")
	if code != exitcode.Refusal || !strings.Contains(out, `"unknown_secret"`) {
		t.Fatalf("the old name remains: code=%d out=%s", code, out)
	}
	noFixtures(t, "rename output", out+after)
	w.scanHome(pvOld, pvNew)
}

func TestRenameProjectLayerFromCwd(t *testing.T) {
	w := newWorld(t)
	w.mustRun(fxVal+"g", "set", "OLD_KEY", "--global", "--stdin")
	w.inRepo()
	w.mustRun(fxVal+"p", "set", "OLD_KEY", "--project", "--stdin")

	// No flag: the layer OLD resolves to from the cwd, here the project's.
	code, out, errs := w.run("", "--json", "rename", "OLD_KEY", "NEW_KEY", "--yes")
	want := `{"ok":true,"old":"OLD_KEY","new":"NEW_KEY","layer":"project","project":` + w.projectJSON() + `}` + "\n"
	if code != 0 || out != want || errs != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	if w.value("NEW_KEY") != fxVal+"p" || w.value("OLD_KEY") != fxVal+"g" {
		t.Fatal("wrong layer renamed")
	}

	// --global from inside the repository renames the global record.
	code, out, errs = w.run("", "rename", "OLD_KEY", "OTHER_KEY", "--global", "--yes")
	if code != 0 || out != "renamed OLD_KEY to OTHER_KEY (global)\n" || errs != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	// --project says so in the human output.
	code, out, _ = w.run("", "rename", "NEW_KEY", "THIRD_KEY", "--project", "--yes")
	if code != 0 || out != "renamed NEW_KEY to THIRD_KEY (project shop-api)\n" {
		t.Fatalf("code=%d out=%q", code, out)
	}
	if w.value("OTHER_KEY") != fxVal+"g" || w.value("THIRD_KEY") != fxVal+"p" {
		t.Fatal("values moved")
	}
}

func TestRenameDropsAndCountsGrants(t *testing.T) {
	pinClock(t)
	asTerminal(t, true)
	w := newWorld(t)
	w.mustRun(fxVal, "set", "OLD_KEY", "--global", "--stdin")
	w.mustRun(fxVal, "set", "KEEP_KEY", "--global", "--stdin")
	w.mustRun("y\n", "--session", sessA, "grant", "OLD_KEY", "--scope", "session")
	w.mustRun("y\n", "--session", sessA, "grant", "KEEP_KEY", "--scope", "session")
	w.inRepo()
	w.mustRun("y\n", "grant", "OLD_KEY", "--global", "--scope", "project")
	w.outRepo()

	code, out, errs := w.run("", "--json", "rename", "OLD_KEY", "NEW_KEY", "--yes")
	want := `{"ok":true,"old":"OLD_KEY","new":"NEW_KEY","layer":"global","project":null,"grants_dropped":2}` + "\n"
	if code != 0 || out != want || errs != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	state := w.grantsState()
	if strings.Contains(state, "OLD_KEY") || strings.Contains(state, "NEW_KEY") || !strings.Contains(state, "KEEP_KEY") {
		t.Fatalf("grants after rename: %s", state)
	}
	// Renaming back does not bring them back.
	w.mustRun("", "rename", "NEW_KEY", "OLD_KEY", "--yes")
	if s := w.grantsState(); strings.Contains(s, "OLD_KEY") {
		t.Fatalf("grants came back: %s", s)
	}
}

func TestRenameRefusesAnExistingNameAndChangesNothing(t *testing.T) {
	w := newWorld(t)
	w.mustRun(fxVal+"1", "set", "OLD_KEY", "--global", "--stdin")
	w.mustRun(fxVal+"2", "set", "NEW_KEY", "--global", "--stdin")
	w.inRepo()
	w.mustRun(fxVal+"3", "set", "FREE_KEY", "--project", "--stdin")
	before := w.snapshot()
	vaultBefore := w.vaultBytes()

	code, out, errs := w.run("", "rename", "OLD_KEY", "NEW_KEY", "--global", "--yes")
	if code != exitcode.Usage || out != "" || errs != usageErr("NEW_KEY already exists in global") {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	code, out, errs = w.run("", "--json", "rename", "OLD_KEY", "NEW_KEY", "--global", "--yes")
	if code != exitcode.Usage || errs != "" || out != `{"ok":false,"error":{"code":"usage","message":"NEW_KEY already exists in global"}}`+"\n" {
		t.Fatalf("json: code=%d out=%q err=%q", code, out, errs)
	}
	// Renaming a name to itself is the same refusal.
	if code, _, errs = w.run("", "rename", "OLD_KEY", "OLD_KEY", "--global", "--yes"); code != exitcode.Usage || errs != usageErr("OLD_KEY already exists in global") {
		t.Fatalf("same name: code=%d err=%q", code, errs)
	}
	// The refusal comes before any question.
	f := withBackend(t, answers())
	if code, _, _ = w.run("", "rename", "OLD_KEY", "NEW_KEY", "--global"); code != exitcode.Usage || len(f.Calls) != 0 {
		t.Fatalf("code=%d calls=%d", code, len(f.Calls))
	}
	if w.snapshot() != before || w.vaultBytes() != vaultBefore {
		t.Fatal("a refused rename changed the vault")
	}
	// A clash in the project layer is refused the same way.
	w.mustRun(fxVal+"4", "set", "NEW_KEY", "--project", "--stdin")
	if code, _, errs = w.run("", "rename", "FREE_KEY", "NEW_KEY", "--project", "--yes"); code != exitcode.Usage {
		t.Fatalf("project clash: code=%d err=%q", code, errs)
	}
	w.mustRun("", "rename", "OLD_KEY", "OTHER_KEY", "--global", "--yes")
}

func TestRenameErrors(t *testing.T) {
	w := newWorld(t)
	w.mustRun(fxVal, "set", "OLD_KEY", "--global", "--stdin")
	before := w.snapshot()
	vaultBefore := w.vaultBytes()
	tests := []struct {
		name string
		args []string
		code int
		err  string
	}{
		{"no args", []string{"rename"}, exitcode.Usage, usageErr("usage: rename OLD NEW")},
		{"one arg", []string{"rename", "OLD_KEY"}, exitcode.Usage, usageErr("usage: rename OLD NEW")},
		{"three args", []string{"rename", "OLD_KEY", "NEW_KEY", "X_KEY"}, exitcode.Usage, usageErr("usage: rename OLD NEW")},
		{"both layer flags", []string{"rename", "OLD_KEY", "NEW_KEY", "--global", "--project", "--yes"}, exitcode.Usage, ""},
		{"invalid new", []string{"rename", "OLD_KEY", "TESTSECRET_x y", "--yes"}, exitcode.Refusal, "error: invalid secret name\n"},
		{"invalid new, lower case", []string{"rename", "OLD_KEY", "bad-name", "--yes"}, exitcode.Refusal, "error: invalid secret name\n"},
		{"invalid old", []string{"rename", "TESTSECRET_x y", "NEW_KEY", "--yes"}, exitcode.Refusal, "error: invalid secret name\n"},
		{"unknown old", []string{"rename", "NOPE_KEY", "NEW_KEY", "--yes"}, exitcode.Refusal, "error: NOPE_KEY is not stored\n"},
		{"project layer outside a repository", []string{"rename", "OLD_KEY", "NEW_KEY", "--project", "--yes"}, exitcode.Refusal, "error: not inside a repository\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, out, errs := w.run("", tt.args...)
			if code != tt.code || out != "" || (tt.err != "" && errs != tt.err) {
				t.Fatalf("code=%d out=%q err=%q", code, out, errs)
			}
			noFixtures(t, "output", out+errs)
			if w.snapshot() != before || w.vaultBytes() != vaultBefore {
				t.Fatal("vault changed")
			}
		})
	}
	code, out, _ := w.run("", "--json", "rename", "NOPE_KEY", "NEW_KEY", "--yes")
	if code != exitcode.Refusal || !strings.Contains(out, `"type":"unknown_secret"`) && !strings.Contains(out, `"unknown_secret"`) {
		t.Fatalf("typed refusal: code=%d out=%s", code, out)
	}
}

func TestRenameAsksUnlessYes(t *testing.T) {
	w := newWorld(t)
	w.mustRun(fxVal, "set", "OLD_KEY", "--global", "--stdin")
	before := w.snapshot()
	const q = "Rename OLD_KEY to NEW_KEY in all projects? Its permissions end."

	for name, a := range map[string]prompttest.Answer{"no": no(), "cancel": cancel()} {
		f := withBackend(t, answers(a))
		code, out, errs := w.run("", "rename", "OLD_KEY", "NEW_KEY")
		if code != exitcode.Failure || out != "" || errs != msgCancelled {
			t.Fatalf("%s: code=%d out=%q err=%q", name, code, out, errs)
		}
		if len(f.Calls) != 1 || f.Calls[0].Kind != "confirm" || f.Calls[0].Q != q {
			t.Fatalf("%s: calls = %+v", name, f.Calls)
		}
		if w.snapshot() != before {
			t.Fatalf("%s: the vault changed", name)
		}
	}
	// With nobody to ask, --yes is required and nothing changes.
	withBackend(t, &prompttest.Fake{Unavailable: true})
	if code, out, errs := w.run("", "rename", "OLD_KEY", "NEW_KEY"); code != exitcode.Usage || out != "" || errs != usageErr("confirmation required; pass --yes") {
		t.Fatalf("no terminal: code=%d out=%q err=%q", code, out, errs)
	}
	if w.snapshot() != before {
		t.Fatal("the vault changed")
	}

	f := withBackend(t, answers(yes()))
	code, out, errs := w.run("", "rename", "OLD_KEY", "NEW_KEY")
	if code != 0 || out != "renamed OLD_KEY to NEW_KEY (global)\n" || errs != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	if len(f.Calls) != 1 || f.Calls[0].Q != q {
		t.Fatalf("calls = %+v", f.Calls)
	}
	// The question names the project in a project layer.
	w.inRepo()
	w.mustRun(fxVal, "set", "P_KEY", "--project", "--stdin")
	f = withBackend(t, answers(yes()))
	w.mustRun("", "rename", "P_KEY", "Q_KEY")
	if len(f.Calls) != 1 || f.Calls[0].Q != "Rename P_KEY to Q_KEY in project shop-api? Its permissions end." {
		t.Fatalf("project calls = %+v", f.Calls)
	}
	// --yes asks nothing.
	f = withBackend(t, answers())
	w.mustRun("", "rename", "Q_KEY", "R_KEY", "--yes")
	if len(f.Calls) != 0 {
		t.Fatalf("--yes asked: %+v", f.Calls)
	}
}

func TestRenameIsAudited(t *testing.T) {
	w := newWorld(t)
	w.mustRun(fxVal, "set", "OLD_KEY", "--global", "--stdin", "--description", fxVal+"_desc")
	w.mustRun("", "rename", "OLD_KEY", "NEW_KEY", "--yes")
	recs := w.auditEvents("rename")
	want := audit.Record{Event: "rename", Session: "cli", By: "user", Layer: "global", Names: []string{"NEW_KEY"}, Detail: "OLD_KEY -> NEW_KEY"}
	if len(recs) != 1 {
		t.Fatalf("records = %+v", recs)
	}
	got := recs[0]
	if got.Event != want.Event || got.Session != want.Session || got.By != want.By || got.Layer != want.Layer ||
		strings.Join(got.Names, ",") != "NEW_KEY" || got.Detail != want.Detail {
		t.Fatalf("record = %+v", got)
	}
	noFixtures(t, "audit log", w.auditText())

	// A refusal writes no rename record.
	w.run("", "rename", "NOPE_KEY", "X_KEY", "--yes")
	if n := len(w.auditEvents("rename")); n != 1 {
		t.Fatalf("rename records = %d", n)
	}
}

func TestRenameWorksWithTheNewNameEverywhere(t *testing.T) {
	w := newWorld(t)
	w.mustRun(fxVal, "set", "OLD_KEY", "--global", "--stdin")
	w.mustRun("", "rename", "OLD_KEY", "NEW_KEY", "--yes")
	code, out, _ := w.run("", "--json", "list", "--layer", "all")
	if code != 0 || !strings.Contains(out, `"name":"NEW_KEY"`) || strings.Contains(out, "OLD_KEY") {
		t.Fatalf("list: %s", out)
	}
	noFixtures(t, "list", out)
	// The old name is free again: a new record under it is a new secret.
	w.mustRun(fxVal+"2", "set", "OLD_KEY", "--global", "--stdin")
	if w.value("OLD_KEY") != fxVal+"2" || w.value("NEW_KEY") != fxVal {
		t.Fatal("values mixed up")
	}
}

// Records are keyed by name, so a rename syncs as the removal of the old name
// and a new record: the other device ends with the new name only, the same
// value and the same previous value.
func TestRenameSyncsToTheOtherDevice(t *testing.T) {
	pinVault(t)
	_, _, a, b := syncPair(t)
	a.mustRun(pvOld, "set", "RN_OLD", "--global", "--stdin")
	a.mustRun(pvNew, "set", "RN_OLD", "--global", "--stdin")
	b.mustRun("", "remote", "sync")
	if b.value("RN_OLD") != pvNew {
		t.Fatal("B did not receive RN_OLD")
	}
	before := readState(t, a).LastVersion

	code, out, errs := a.run("", "--json", "rename", "RN_OLD", "RN_NEW", "--yes")
	want := `{"ok":true,"old":"RN_OLD","new":"RN_NEW","layer":"global","project":null,"remote":"synced"}` + "\n"
	if code != 0 || out != want || errs != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	if st := readState(t, a); st.PendingPush || st.LastVersion <= before {
		t.Fatalf("rename did not push: %+v", st)
	}

	b.mustRun("", "remote", "sync")
	if l := b.globalList(); strings.Contains(l, `"RN_OLD"`) || !strings.Contains(l, `"RN_NEW"`) {
		t.Fatalf("B after sync: %s", l)
	}
	if b.value("RN_NEW") != pvNew {
		t.Fatal("B lost the value")
	}
	if v, ok := b.previous("RN_NEW"); !ok || v != pvOld {
		t.Fatalf("B previous = %q ok=%v", v, ok)
	}
	if a.globalList() != b.globalList() {
		t.Fatalf("devices differ:\nA %s\nB %s", a.globalList(), b.globalList())
	}
}

// The vault write of a rename is done when ending the old grants fails: the
// command says so (and that nothing is lost), still audits the rename and
// pushes it, and exits with an error.
func TestRenameWithAFailedGrantsStepIsReportedAuditedAndSynced(t *testing.T) {
	_, _, a, b := syncPair(t)
	a.mustRun(fxVal, "set", "OLD_KEY", "--global", "--stdin")
	b.mustRun("", "remote", "sync")

	old := newGrantsEditor
	newGrantsEditor = func() vault.GrantsEditor { return failingDrop{} }
	code, out, errs := a.run("", "rename", "OLD_KEY", "NEW_KEY", "--yes")
	newGrantsEditor = old
	want := "error: renamed OLD_KEY to NEW_KEY (global), but ending the permissions of OLD_KEY failed; they are inert and cannot apply to NEW_KEY\n"
	if code != exitcode.Failure || out != "" || errs != want {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	noFixtures(t, "rename output", out+errs)
	if a.value("NEW_KEY") != fxVal {
		t.Fatal("the renamed record lost its value")
	}
	recs := a.auditEvents(audit.EventRename)
	if len(recs) != 1 || recs[0].Detail != "OLD_KEY -> NEW_KEY" || strings.Join(recs[0].Names, ",") != "NEW_KEY" {
		t.Fatalf("rename audit = %+v", recs)
	}
	// The change reached the server: another device takes it.
	b.mustRun("", "remote", "sync")
	if l := b.globalList(); !strings.Contains(l, "NEW_KEY") || strings.Contains(l, "OLD_KEY") {
		t.Fatalf("the other device did not receive the rename: %s", l)
	}
}
