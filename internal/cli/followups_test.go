package cli

import (
	"encoding/json"
	"strings"
	"testing"
	"time"

	"github.com/qbitdevz/qbit-vault/internal/exitcode"
	"github.com/qbitdevz/qbit-vault/internal/exportfile"
	"github.com/qbitdevz/qbit-vault/internal/grants"
	"github.com/qbitdevz/qbit-vault/internal/prompt"
	"github.com/qbitdevz/qbit-vault/internal/prompt/i18n"
	"github.com/qbitdevz/qbit-vault/internal/refusal"
	"github.com/qbitdevz/qbit-vault/internal/secret"
)

// T10 (odd/tasks/repeat-requests.md): follow-ups of T6 (rename) and T8
// (aliases): canonical grants, commands that take an alias, usage history
// kept by rename, the rename question in the dialog language.

// grantNames are the names of the stored grants, as `grants --json` lists them.
func (w *world) grantNames() []string {
	w.t.Helper()
	var b grantsBody
	if err := json.Unmarshal([]byte(w.mustRun("", "--json", "grants")), &b); err != nil {
		w.t.Fatal(err)
	}
	names := []string{}
	for _, g := range b.Grants {
		names = append(names, g.Name)
	}
	return names
}

// aliasGrant stores a session grant under the alias name through the broker's
// grant op, as an older binary's request did.
func (w *world) aliasGrant() {
	w.t.Helper()
	tok := w.issueTokenFor(alName, "global", w.recordID(alReal), grants.ScopeSession, brokerSession, 0)
	if code, m, out := w.broker("grant", envelope("grant", w.outside, `"name":"`+alName+`","layer":"global","scope":"session","prompt_token":`+jsonString(tok))); code != exitcode.OK || m["ok"] != true {
		w.t.Fatalf("grant: code=%d out=%s", code, out)
	}
}

func revoked(n int) string { return `{"ok":true,"revoked":` + string(rune('0'+n)) + `}` + "\n" }

// ---- 1. canonical grants ----

func TestRequestByAliasGrantsUnderTheRecordName(t *testing.T) {
	w := aliasWorld(t)
	withBackend(t, answers(pick(1)))
	req := envelope("request", w.outside, `"name":"`+alName+`","reason":"deploy the dev environment now","suggested_scope":"session"`)
	code, m, out := w.broker("request", req)
	if code != exitcode.OK || m["ok"] != true || m["ref"] != "secret://"+alName {
		t.Fatalf("code=%d out=%s", code, out)
	}
	if got := w.grantNames(); len(got) != 1 || got[0] != alReal {
		t.Fatalf("grants are stored under %v, want [%s]", got, alReal)
	}
	// The user ends it by the secret's own name.
	if code, out, _ := w.run("", "--json", "revoke", alReal); code != 0 || out != revoked(1) {
		t.Fatalf("revoke: code=%d out=%q", code, out)
	}
	run := child(t, "env", alName, 0)
	if code, m, _ := w.broker("exec", envelope("exec", w.outside, `"command":`+jsonString(run)+`,"secrets":[{"name":"`+alName+`"}]`)); code != exitcode.Refusal || refusalType(m) != "grant_required" {
		t.Fatalf("revoked, still granted: code=%d m=%v", code, m)
	}
}

func TestRevokeEndsTheRecordsGrantsWhateverNameTheyAreStoredUnder(t *testing.T) {
	for _, by := range []string{alReal, alName} {
		t.Run("revoke "+by, func(t *testing.T) {
			w := aliasWorld(t)
			w.aliasGrant()                      // stored under the alias (older binaries)
			w.grantTo(sessA, alReal, "session") // stored under the name
			if got := w.grantNames(); len(got) != 2 {
				t.Fatalf("grants = %v", got)
			}
			if code, out, errs := w.run("", "--json", "revoke", by); code != 0 || out != revoked(2) || errs != "" {
				t.Fatalf("code=%d out=%q err=%q", code, out, errs)
			}
			if got := w.grantNames(); len(got) != 0 {
				t.Fatalf("grants left: %v", got)
			}
			run := child(t, "env", alReal, 0)
			w.wantRefusal(refusal.GrantRequired, alReal, execArgs(sessA, []string{alReal}, run)...)
		})
	}
}

func TestRevokeOfAnotherRecordKeepsTheGrants(t *testing.T) {
	w := aliasWorld(t)
	w.setSecret("OTHER_KEY", alVal+"o", "--global")
	w.aliasGrant()
	w.grantTo(sessA, "OTHER_KEY", "session")
	if code, out, _ := w.run("", "--json", "revoke", "OTHER_KEY"); code != 0 || out != revoked(1) {
		t.Fatalf("code=%d out=%q", code, out)
	}
	if got := w.grantNames(); len(got) != 1 || got[0] != alName {
		t.Fatalf("grants = %v", got)
	}
	// A name nobody holds revokes nothing and is not an error.
	if code, out, _ := w.run("", "--json", "revoke", "NOBODY_KEY"); code != 0 || out != revoked(0) {
		t.Fatalf("code=%d out=%q", code, out)
	}
}

func TestRevokeInALayerLeavesTheRecordsOfOtherLayers(t *testing.T) {
	w := aliasWorld(t)
	w.inRepo()
	w.setSecret("DB_URL", alVal+"p", "--project")
	w.grantTo(sessA, alName, "session")
	if code, out, _ := w.run("", "--json", "revoke", alName, "--project"); code != 0 || out != revoked(0) {
		t.Fatalf("project: code=%d out=%q", code, out)
	}
	if got := w.grantNames(); len(got) != 1 {
		t.Fatalf("the global record lost its grant: %v", got)
	}
	if code, out, _ := w.run("", "--json", "revoke", alName, "--global"); code != 0 || out != revoked(1) {
		t.Fatalf("global: code=%d out=%q", code, out)
	}
}

// ---- 2. commands that take a name accept an alias ----

func TestDescribeEditGrantTakeAnAlias(t *testing.T) {
	w := aliasWorld(t)
	code, out, errs := w.run("", "--json", "describe", alName)
	if code != 0 || errs != "" || !strings.Contains(out, `"name":"`+alReal+`"`) || !strings.Contains(out, `"aliases":["`+alName+`"]`) {
		t.Fatalf("describe: code=%d out=%q err=%q", code, out, errs)
	}
	if code, out, _ := w.run("", "describe", alName); code != 0 || !strings.HasPrefix(out, alReal+" (global)\n") {
		t.Fatalf("describe human: code=%d out=%q", code, out)
	}

	code, out, errs = w.run("", "edit", alName, "--description", "edited through the alias")
	if code != 0 || out != "updated "+alReal+" (global)\n" || errs != "" {
		t.Fatalf("edit: code=%d out=%q err=%q", code, out, errs)
	}
	if _, out, _ = w.run("", "--json", "describe", alReal); !strings.Contains(out, `"description":"edited through the alias"`) {
		t.Fatalf("describe after edit: %s", out)
	}

	code, out, errs = w.run("y\n", "--session", sessA, "grant", alName, "--scope", "session")
	if code != 0 || !strings.HasPrefix(out, "granted "+alReal+" (global): session") || !strings.Contains(errs, "Secret:   "+alReal+"\n") {
		t.Fatalf("grant: code=%d out=%q err=%q", code, out, errs)
	}
	if got := w.grantNames(); len(got) != 1 || got[0] != alReal {
		t.Fatalf("the grant is stored under %v, want [%s]", got, alReal)
	}
	for _, name := range []string{alName, alReal} {
		if code, out, _ := w.run("", execArgs(sessA, []string{name}, child(t, "env", name, 0))...); code != 0 || nl(out) != name+"=...3456789\n" {
			t.Fatalf("exec %s: code=%d out=%q", name, code, out)
		}
	}
	noFixtures(t, "alias commands", out+errs)
	if w.value(alReal) != alVal {
		t.Fatal("the value changed")
	}
}

func TestMvAndRevertTakeAnAlias(t *testing.T) {
	w := aliasWorld(t)
	w.inRepo()
	code, out, errs := w.run("", "mv", alName, "--to", "project")
	if code != 0 || !strings.HasPrefix(out, "moved "+alReal+" from ") || errs != "" {
		t.Fatalf("mv: code=%d out=%q err=%q", code, out, errs)
	}
	if _, out, _ = w.run("", "--json", "describe", alName); !strings.Contains(out, `"layer":"project"`) || !strings.Contains(out, `"name":"`+alReal+`"`) {
		t.Fatalf("after mv: %s", out)
	}
	if code, _, errs := w.run("", "mv", "NOBODY_KEY", "--to", "global"); code != exitcode.Refusal || errs != "error: NOBODY_KEY is not stored\n" {
		t.Fatalf("unknown: code=%d err=%q", code, errs)
	}

	w.setSecret(alReal, alVal+"2", "--project") // replaces the value: the old one is kept
	code, out, errs = w.run("", "revert", alName, "--yes")
	if code != 0 || !strings.HasPrefix(out, "restored the previous value of "+alReal+" (") || errs != "" {
		t.Fatalf("revert: code=%d out=%q err=%q", code, out, errs)
	}
	if w.value(alReal) != alVal {
		t.Fatalf("revert through the alias did not restore the value")
	}
	noFixtures(t, "mv and revert", out+errs)
}

func TestRmRefusesAnAliasAndSaysWhatToDo(t *testing.T) {
	w := aliasWorld(t)
	before, vaultBefore := w.snapshot(), w.vaultBytes()
	want := usageErr(alName + " is an alias of " + alReal + "; run 'qbit-vault unalias " + alName + "' to remove the alias or 'qbit-vault rm " + alReal + "' to delete the secret")
	for _, args := range [][]string{{"rm", alName, "--yes"}, {"rm", alName}, {"rm", alName, "--global", "--yes"}} {
		f := withBackend(t, answers(yes()))
		if code, out, errs := w.run("", args...); code != exitcode.Usage || out != "" || errs != want {
			t.Fatalf("%v: code=%d out=%q err=%q", args, code, out, errs)
		}
		if len(f.Calls) != 0 {
			t.Fatalf("%v asked: %+v", args, f.Calls)
		}
	}
	code, out, _ := w.run("", "--json", "rm", alName, "--yes")
	if code != exitcode.Usage || !strings.Contains(out, `"code":"usage"`) {
		t.Fatalf("json: code=%d out=%q", code, out)
	}
	if w.snapshot() != before || w.vaultBytes() != vaultBefore {
		t.Fatal("a refused rm changed the vault")
	}
	// The secret's own name still removes it, with its aliases.
	w.mustRun("", "rm", alReal, "--yes")
	if code, _, _ := w.run("", "describe", alName); code != exitcode.Refusal {
		t.Fatal("the alias outlived its secret")
	}
}

func TestManageTakesAnAlias(t *testing.T) {
	w := aliasWorld(t)
	f := withBackend(t, answers(yes()))
	code, m, out := w.broker("manage", manageReq(w.outside, `"action":"edit","name":"`+alName+`","layer":"global","changes":{"description":"edited by the agent"}`))
	if code != exitcode.OK || m["ok"] != true || m["applied"] != true || m["name"] != alName {
		t.Fatalf("code=%d out=%s", code, out)
	}
	// The user is asked about the record, by its own name.
	if q := f.Calls[0].Q; !strings.Contains(q, alReal) || strings.Contains(q, alName) {
		t.Fatalf("question=%q", q)
	}
	if _, d, _ := w.run("", "--json", "describe", alReal); !strings.Contains(d, `"description":"edited by the agent"`) || !strings.Contains(d, `"aliases":["`+alName+`"]`) {
		t.Fatalf("describe=%s", d)
	}
	// What it asked for and what it changed are both in the audit.
	recs := w.auditEvents("manage")
	if len(recs) != 1 || len(recs[0].Names) != 1 || recs[0].Names[0] != alName || !strings.Contains(recs[0].Detail, "via alias: "+alName+" -> "+alReal) {
		t.Fatalf("audit = %+v", recs)
	}
	noFixtures(t, "manage", out+w.auditText())
}

func TestManageRemoveByAliasIsRefusedBeforeAnyDialog(t *testing.T) {
	w := aliasWorld(t)
	before := w.snapshot()
	f := withBackend(t, answers(yes()))
	code, m, _ := w.broker("manage", manageReq(w.outside, `"action":"remove","name":"`+alName+`","layer":"global"`))
	if code != exitcode.Refusal || refusalType(m) != "internal" || len(f.Calls) != 0 {
		t.Fatalf("code=%d m=%v calls=%v", code, m, f.Calls)
	}
	if msg, _ := m["refusal"].(map[string]any)["message"].(string); !strings.Contains(msg, alName+" is an alias of "+alReal) {
		t.Fatalf("message = %q", msg)
	}
	if w.snapshot() != before {
		t.Fatal("the vault changed")
	}
	// An unknown name is still unknown_secret.
	if code, m, _ := w.broker("manage", manageReq(w.outside, `"action":"remove","name":"NOBODY_KEY","layer":"global"`)); code != exitcode.Refusal || refusalType(m) != "unknown_secret" {
		t.Fatalf("unknown: code=%d m=%v", code, m)
	}
}

func TestManageDeclineByAliasCoolsDownTheRecord(t *testing.T) {
	w := aliasWorld(t)
	withBackend(t, answers(no()))
	edit := func(name string) (int, map[string]any) {
		code, m, _ := w.broker("manage", manageReq(w.outside, `"action":"edit","name":"`+name+`","layer":"global","changes":{"description":"x"}`))
		return code, m
	}
	if code, m := edit(alName); code != exitcode.Refusal || refusalType(m) != "user_declined" {
		t.Fatalf("decline: code=%d m=%v", code, m)
	}
	f := withBackend(t, answers(yes()))
	for _, name := range []string{alName, alReal} {
		if code, m := edit(name); code != exitcode.Refusal || refusalType(m) != "rate_limited" || len(f.Calls) != 0 {
			t.Fatalf("%s after a decline: code=%d m=%v", name, code, m)
		}
	}
}

// ---- 5. rename keeps the usage history ----

func TestRenameKeepsTheLastUseHistory(t *testing.T) {
	w := newExecWorld(t)
	w.setSecret("OLD_KEY", alVal, "--global")
	w.setSecret("OTHER_KEY", alVal+"o", "--global")
	w.grantTo(sessA, "OLD_KEY", "session")
	w.mustRun("", execArgs(sessA, []string{"OLD_KEY"}, child(t, "args", "", 0))...)
	_, before, _ := w.run("", "--json", "describe", "OLD_KEY")
	var b struct {
		LastUsedAt string `json:"last_used_at"`
		LastOKAt   string `json:"last_ok_at"`
		LastExit   *int   `json:"last_exit_code"`
	}
	if err := json.Unmarshal([]byte(before), &b); err != nil || b.LastUsedAt == "" || b.LastOKAt == "" || b.LastExit == nil {
		t.Fatalf("no use recorded: %v %s", err, before)
	}

	w.mustRun("", "rename", "OLD_KEY", "NEW_KEY", "--yes")
	_, after, _ := w.run("", "--json", "describe", "NEW_KEY")
	got := b
	got.LastUsedAt, got.LastOKAt, got.LastExit = "", "", nil
	if err := json.Unmarshal([]byte(after), &got); err != nil || got.LastUsedAt != b.LastUsedAt || got.LastOKAt != b.LastOKAt || got.LastExit == nil || *got.LastExit != *b.LastExit {
		t.Fatalf("the history changed: %v\n got %s\nwant used=%s ok=%s exit=%d", err, after, b.LastUsedAt, b.LastOKAt, *b.LastExit)
	}
	if _, out, _ := w.run("", "describe", "NEW_KEY"); !strings.Contains(out, "last used:   "+b.LastUsedAt) {
		t.Fatalf("human describe lost the history: %s", out)
	}
	// A rename of a record never used adds nothing, and the neighbour keeps its (empty) history.
	w.mustRun("", "rename", "OTHER_KEY", "OTHER_NEW", "--yes")
	if _, out, _ := w.run("", "--json", "describe", "OTHER_NEW"); strings.Contains(out, "last_used_at") {
		t.Fatalf("a history appeared from nowhere: %s", out)
	}
	// The renamed record is used again: one history, continuing.
	w.grantTo(sessA, "NEW_KEY", "session")
	w.mustRun("", execArgs(sessA, []string{"NEW_KEY"}, child(t, "args", "", 0))...)
	if _, out, _ := w.run("", "--json", "describe", "NEW_KEY"); !strings.Contains(out, `"last_used_at"`) {
		t.Fatalf("after another use: %s", out)
	}
}

// ---- 6. the rename question follows the dialog language ----

func TestRenameQuestionFollowsTheDialogLanguage(t *testing.T) {
	w := newWorld(t)
	w.mustRun(fxVal, "set", "OLD_KEY", "--global", "--stdin")
	f := withBackend(t, answers(no()))
	env := map[string]string{i18n.EnvLocale: "es"}
	if code, _, _ := run(t, env, "--home", w.home, "rename", "OLD_KEY", "NEW_KEY"); code == exitcode.OK {
		t.Fatal("a declined rename succeeded")
	}
	if q := f.Calls[0].Q; q != "¿Renombrar OLD_KEY a NEW_KEY en todos los proyectos? Sus permisos terminan." {
		t.Errorf("Spanish question=%q", q)
	}
	f = withBackend(t, answers(no()))
	run(t, nil, "--home", w.home, "rename", "OLD_KEY", "NEW_KEY")
	if q := f.Calls[0].Q; q != "Rename OLD_KEY to NEW_KEY in all projects? Its permissions end." {
		t.Errorf("English question=%q", q)
	}
	w.inRepo()
	w.mustRun(fxVal, "set", "P_KEY", "--project", "--stdin")
	f = withBackend(t, answers(no()))
	run(t, env, "--home", w.home, "rename", "P_KEY", "Q_KEY")
	if q := f.Calls[0].Q; q != "¿Renombrar P_KEY a Q_KEY en proyecto shop-api? Sus permisos terminan." {
		t.Errorf("Spanish project question=%q", q)
	}
	if w.value("OLD_KEY") != fxVal {
		t.Fatal("a declined rename changed the vault")
	}
}

// ---- 8. aliases are scrubbed from the inherited environment (THREAT_MODEL L6) ----

func TestExecScrubsAliasesFromTheInheritedEnvironment(t *testing.T) {
	w := aliasWorld(t)
	w.setSecret("OTHER_KEY", alVal+"o", "--global")
	w.grantTo(sessA, "OTHER_KEY", "session")
	w.grantTo(sessA, alReal, "session")
	t.Setenv(alName, "STALE_PARENT_VALUE")
	t.Setenv(alReal, "STALE_PARENT_VALUE")
	env := child(t, "env", alName+","+alReal+",OTHER_KEY", 0)
	// A command that asks for another record: neither the alias nor the name
	// of the aliased one reaches it from the parent's environment.
	code, out, errs := w.run("", execArgs(sessA, []string{"OTHER_KEY"}, env)...)
	if code != 0 || nl(out) != alName+"=<unset>\n"+alReal+"=<unset>\nOTHER_KEY=...456789o\n" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	// Asking for the record by its name injects that one only, never the alias.
	code, out, _ = w.run("", execArgs(sessA, []string{alReal}, env)...)
	if code != 0 || !strings.HasPrefix(nl(out), alName+"=<unset>\n"+alReal+"=...3456789\n") {
		t.Fatalf("by name: code=%d out=%q", code, out)
	}
	noFixtures(t, "exec", out+errs)
	if strings.Contains(out+errs, "STALE_PARENT_VALUE") {
		t.Fatal("the parent's value reached the output")
	}
}

// ---- 9. import --from-export refuses the names that change how a child starts ----

// sealedExport writes an export file holding one record, as a file made by
// something other than `export` could (the passphrase is fxExport).
func sealedExport(t *testing.T, name string, aliases ...string) string {
	t.Helper()
	p := exportfile.Payload{Layers: []exportfile.Layer{{Records: []exportfile.Record{{
		Name: name, Value: []byte(alVal), Aliases: aliases, Binaries: []string{}, Hosts: []string{},
		CreatedAt: "2026-01-01T00:00:00Z", UpdatedAt: "2026-01-01T00:00:00Z",
	}}}}}
	data, err := exportfile.Seal(secret.New("export passphrase", []byte(fxExport)), p, time.Now())
	if err != nil {
		t.Fatal(err)
	}
	file := exportFile(t)
	if err := exportfile.Write(file, data, false); err != nil {
		t.Fatal(err)
	}
	return file
}

func TestImportFromExportRefusesAStartupNameAsAnAliasOrAName(t *testing.T) {
	for _, tt := range []struct{ name, record string }{
		{"alias LD_PRELOAD", "SAFE_KEY"}, {"alias PATH", "SAFE_KEY"}, {"alias DYLD_INSERT_LIBRARIES", "SAFE_KEY"},
		{"record LD_PRELOAD", "LD_PRELOAD"}, {"record PATH", "PATH"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			bad := strings.Fields(tt.name)[1]
			var file string
			if strings.HasPrefix(tt.name, "alias") {
				file = sealedExport(t, tt.record, bad)
			} else {
				file = sealedExport(t, bad)
			}
			n := newBareWorld(t)
			n.mustRun("", "init")
			n.setSecret("EXISTING_KEY", alVal+"n", "--global")
			before, snap := n.vaultBytes(), n.snapshot()
			withBackend(t, answers(val(fxExport)))
			code, out, errs := n.run("", "import", "--from-export", file, "--yes")
			if code != exitcode.Usage || out != "" || errs != usageErr(startupMsg(bad)) {
				t.Fatalf("code=%d out=%q err=%q", code, out, errs)
			}
			if n.vaultBytes() != before || n.snapshot() != snap {
				t.Fatal("a refused import changed the vault")
			}
			noFixtures(t, "import", out+errs)
		})
	}
}

// ---- 10. mv and an alias that clashes in the target layer ----

func TestMvRefusesAnAliasClashBeforeAnyQuestion(t *testing.T) {
	tests := []struct {
		name  string
		setup func(w *world) // runs inside the repository: the target layer is the project
		clash string
	}{
		{"an alias that is a secret of the target", func(w *world) { w.setSecret(alName, alVal+"p", "--project") }, alName},
		{"an alias of another record of the target", func(w *world) {
			w.setSecret("OTHER_KEY", alVal+"p", "--project")
			w.mustRun("", "alias", "OTHER_KEY", alName, "--project")
		}, alName},
		{"the name is an alias of the target", func(w *world) {
			w.setSecret("OTHER_KEY", alVal+"p", "--project")
			w.mustRun("", "alias", "OTHER_KEY", alReal, "--project")
		}, alReal},
	}
	for _, tt := range tests {
		for _, flags := range [][]string{nil, {"--yes"}} {
			t.Run(tt.name+" "+strings.Join(flags, ""), func(t *testing.T) {
				w := aliasWorld(t)
				w.inRepo()
				tt.setup(w)
				before, vaultBefore := w.snapshot(), w.vaultBytes()
				f := withBackend(t, answers(yes()))
				code, out, errs := w.run("", append([]string{"mv", alReal, "--to", "project"}, flags...)...)
				if code != exitcode.Usage || out != "" || errs != usageErr(tt.clash+" already exists in project") {
					t.Fatalf("code=%d out=%q err=%q", code, out, errs)
				}
				if len(f.Calls) != 0 {
					t.Fatalf("asked: %+v", f.Calls)
				}
				if w.snapshot() != before || w.vaultBytes() != vaultBefore {
					t.Fatal("a refused mv changed the vault")
				}
			})
		}
	}
}

func TestMvStillOverwritesASameNamedSecretOnly(t *testing.T) {
	w := aliasWorld(t)
	w.inRepo()
	w.setSecret(alReal, alVal+"p", "--project")
	// Without --yes the user is asked, naming the secret.
	f := withBackend(t, answers(no()))
	if code, _, errs := w.run("", "mv", alReal, "--to", "project"); code != exitcode.Failure || errs != msgCancelled {
		t.Fatalf("declined: code=%d err=%q", code, errs)
	}
	if len(f.Calls) != 1 || !strings.Contains(f.Calls[0].Q, alReal+" already exists in") {
		t.Fatalf("calls=%+v", f.Calls)
	}
	// --yes overwrites it, and the alias comes along.
	f = withBackend(t, answers())
	if code, out, errs := w.run("", "mv", alReal, "--to", "project", "--yes"); code != 0 || !strings.HasPrefix(out, "moved "+alReal+" from ") || errs != "" {
		t.Fatalf("--yes: code=%d out=%q err=%q", code, out, errs)
	}
	if len(f.Calls) != 0 {
		t.Fatalf("--yes asked: %+v", f.Calls)
	}
	if _, d, _ := w.run("", "--json", "describe", alName); !strings.Contains(d, `"layer":"project"`) {
		t.Fatalf("describe=%s", d)
	}
}

// ---- 11. the audit of a request made by alias carries the record name ----

func TestRequestByAliasAuditsTheRecordNameToo(t *testing.T) {
	w := aliasWorld(t)
	withBackend(t, answers(pick(1)))
	req := envelope("request", w.outside, `"name":"`+alName+`","reason":"deploy the dev environment now","suggested_scope":"session"`)
	if code, m, out := w.broker("request", req); code != exitcode.OK || m["ok"] != true {
		t.Fatalf("code=%d out=%s", code, out)
	}
	via := "via alias: " + alName + " -> " + alReal
	gr := w.auditEvents("grant")
	if len(gr) != 1 || len(gr[0].Names) != 1 || gr[0].Names[0] != alReal || gr[0].Detail != "terminal; "+via && gr[0].Detail != "prompt token; "+via {
		t.Fatalf("grant audit = %+v", gr)
	}
	pr := w.auditEvents("prompt")
	if len(pr) != 1 || len(pr[0].Names) != 1 || pr[0].Names[0] != alName || pr[0].Detail != via || pr[0].Outcome != "issued" {
		t.Fatalf("prompt audit = %+v", pr)
	}
	// A declined request by alias says it too; one by the name says nothing.
	withBackend(t, answers(pick(4)))
	w.run("", "revoke", "--all")
	w.broker("request", envelope("request", w.outside, `"name":"`+alReal+`","reason":"deploy the dev environment now"`))
	for _, r := range w.auditEvents("prompt") {
		if len(r.Names) == 1 && r.Names[0] == alReal && r.Detail != "" {
			t.Fatalf("a request by the record's own name carries %q", r.Detail)
		}
	}
	noFixtures(t, "audit", w.auditText())
}

// ---- 12. the permission dialog says which secret an alias is ----

func TestPermissionDialogNamesTheSecretBehindAnAlias(t *testing.T) {
	w := aliasWorld(t)
	f := withBackend(t, answers(pick(1), pick(1), pick(1), pick(1)))
	ask := func(name, locale string) *prompt.Grid {
		extra := ""
		if locale != "" {
			extra = `,"locale":"` + locale + `"`
		}
		if code, m, out := w.broker("request", envelope("request", w.outside, `"name":"`+name+`","reason":"deploy the dev environment now","suggested_scope":"session"`+extra)); code != exitcode.OK || m["ok"] != true {
			t.Fatalf("%s: code=%d out=%s", name, code, out)
		}
		return f.Calls[len(f.Calls)-1].Grid
	}
	for _, locale := range []string{"", "es"} {
		secretRow := func(g *prompt.Grid) prompt.Row {
			for _, r := range g.Rows {
				if r.Mark == prompt.MarkKey {
					return r
				}
			}
			t.Fatalf("no secret row: %+v", g)
			return prompt.Row{}
		}
		byAlias, byName := secretRow(ask(alName, locale)), secretRow(ask(alReal, locale))
		if byAlias.Value != alName+" ("+alReal+")" {
			t.Errorf("locale %q by alias: %q", locale, byAlias.Value)
		}
		if byName.Value != alReal {
			t.Errorf("locale %q by name: %q (must not change)", locale, byName.Value)
		}
		if byAlias.Label != byName.Label {
			t.Errorf("locale %q: labels differ: %q vs %q", locale, byAlias.Label, byName.Label)
		}
	}
	if q := f.Calls[0].Q; !strings.Contains(q, alName+" ("+alReal+") (all projects)") {
		t.Errorf("plain question = %q", q)
	}
}

// ---- 13. list does not show an alias that a project name shadows ----

func TestListHidesAGlobalAliasThatAProjectNameShadows(t *testing.T) {
	aliasesOf := func(w *world, cwd, name string) (string, bool) {
		t.Helper()
		_, m, out := w.broker("list", envelope("list", cwd, ""))
		for _, e := range m["secrets"].([]any) {
			s := e.(map[string]any)
			if s["name"] == name {
				got, _ := json.Marshal(s["aliases"])
				return string(got), true
			}
		}
		t.Fatalf("%s is not listed: %s", name, out)
		return "", false
	}
	w := aliasWorld(t)
	// Outside the repository, and inside one with no such project name, the
	// global record lists its alias.
	if got, _ := aliasesOf(w, w.outside, alReal); got != `["`+alName+`"]` {
		t.Fatalf("outside: %s", got)
	}
	if got, _ := aliasesOf(w, w.repo, alReal); got != `["`+alName+`"]` {
		t.Fatalf("in a repository: %s", got)
	}
	// A project secret of that name answers for it from inside the repository.
	w.inRepo()
	w.setSecret(alName, alVal+"p", "--project")
	if got, _ := aliasesOf(w, w.repo, alReal); got != "null" {
		t.Fatalf("shadowed by a project secret: %s", got)
	}
	if got, _ := aliasesOf(w, w.outside, alReal); got != `["`+alName+`"]` {
		t.Fatalf("outside again: %s", got)
	}
	// So does a project alias of another record.
	w.mustRun("", "rm", alName, "--project", "--yes")
	w.setSecret("PROJ_KEY", alVal+"q", "--project")
	if got, _ := aliasesOf(w, w.repo, alReal); got != `["`+alName+`"]` {
		t.Fatalf("after removing the shadow: %s", got)
	}
	w.mustRun("", "alias", "PROJ_KEY", alName, "--project")
	if got, _ := aliasesOf(w, w.repo, alReal); got != "null" {
		t.Fatalf("shadowed by a project alias: %s", got)
	}
	// What the agent is told matches what exec does: the name is the project's.
	run := child(t, "env", alName, 0)
	w.grantTo(brokerSession, "PROJ_KEY", "session")
	code, m, out := w.broker("exec", envelope("exec", w.repo, `"command":`+jsonString(run)+`,"secrets":[{"name":"`+alName+`"}]`))
	if code != exitcode.OK || m["ok"] != true || !strings.Contains(nl(m["stdout"].(string)), alName+"=...456789q") {
		t.Fatalf("exec: code=%d out=%s", code, out)
	}
}

// A paused layer still lets the user remove an entry by its own name, which
// only narrows access, as before aliases were accepted by the NAME commands.
func TestRmByNameInAPausedLayerStillWorks(t *testing.T) {
	w := pausedWorld(t)
	code, out, errs := w.run("", "rm", "P_KEY", "--project", "--yes")
	if code != exitcode.OK || out != "removed P_KEY (project shop-api)\n" || errs != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
}

// Revoking a name ends the grants of the records it stands for, never those of
// an unrelated record that happens to share one of their names in another
// layer (verifier L10).
func TestRevokeByNameKeepsAnUnrelatedRecordOfTheSameName(t *testing.T) {
	w := newExecWorld(t)
	w.setSecret("X_KEY", alVal+"x", "--global")
	w.setSecret("P_KEY", alVal+"g", "--global")
	w.inRepo()
	w.setSecret("P_KEY", alVal+"p", "--project")
	w.mustRun("", "alias", "P_KEY", "X_KEY", "--project")
	for _, where := range []string{"repo", "outside"} {
		if where == "outside" {
			w.outRepo()
		}
		w.grantTo(sessA, "X_KEY", "session", "--global")
		w.grantTo(sessA, "P_KEY", "session", "--global")
		if code, out, _ := w.run("", "--json", "revoke", "X_KEY"); code != 0 || out != revoked(1) {
			t.Fatalf("%s: code=%d out=%q", where, code, out)
		}
		if got := w.grantNames(); len(got) != 1 || got[0] != "P_KEY" {
			t.Fatalf("%s: the unrelated global P_KEY lost its grant: %v", where, got)
		}
		w.mustRun("", "revoke", "--all")
	}
}

// A broker exec scrubs the aliases of every layer from the inherited
// environment, not only the ones the call asked for (verifier L10, B3).
func TestBrokerExecScrubsAliasesOfEveryLayer(t *testing.T) {
	w := aliasWorld(t)
	w.setSecret("OTHER_KEY", alVal+"o", "--global")
	w.inRepo()
	w.setSecret("PROJ_ONLY", alVal+"r", "--project")
	w.mustRun("", "alias", "PROJ_ONLY", "PROJ_ALIAS_X", "--project")
	w.outRepo()
	w.grantTo(brokerSession, "OTHER_KEY", "session")
	for _, n := range []string{alName, alReal, "PROJ_ALIAS_X"} {
		t.Setenv(n, "STALE_PARENT_VALUE")
	}
	run := child(t, "env", alName+","+alReal+",PROJ_ALIAS_X,OTHER_KEY", 0)
	code, m, out := w.broker("exec", envelope("exec", w.outside, `"command":`+jsonString(run)+`,"secrets":[{"name":"OTHER_KEY"}]`))
	if code != 0 || m["stdout"] != alName+"=<unset>\n"+alReal+"=<unset>\nPROJ_ALIAS_X=<unset>\nOTHER_KEY=...456789o\n" {
		t.Fatalf("code=%d out=%s", code, out)
	}
	noFixtures(t, "exec", out)
}
