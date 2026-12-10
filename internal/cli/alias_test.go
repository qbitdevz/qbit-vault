package cli

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/audit"
	"github.com/qbitdevz/qbit-vault/internal/exitcode"
	"github.com/qbitdevz/qbit-vault/internal/grants"
	"github.com/qbitdevz/qbit-vault/internal/refusal"
)

// S11 (odd/tasks/repeat-requests.md): `alias NAME ALIAS` gives a record
// another name in its layer; every place that takes a name resolves it;
// exec injects the value under the name the caller asked for.

const (
	alVal  = "TESTSECRET_alias_value_0123456789" // tail "3456789"
	alReal = "DOKPLOY_URL"
	alName = "TEC5_DEV_DOKPLOY_URL"
)

// aliasWorld is a world with a global DOKPLOY_URL aliased as TEC5_DEV_DOKPLOY_URL.
func aliasWorld(t *testing.T) *world {
	t.Helper()
	w := newExecWorld(t)
	w.setSecret(alReal, alVal, "--global", "--description", "Dokploy tec5 dev: URL")
	w.mustRun("", "alias", alReal, alName)
	return w
}

func TestAliasCreatesAndSays(t *testing.T) {
	w := newExecWorld(t)
	w.setSecret(alReal, alVal, "--global")
	code, out, errs := w.run("", "alias", alReal, alName)
	if code != 0 || out != alName+" is now another name of "+alReal+" (global)\n" || errs != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	code, out, errs = w.run("", "--json", "alias", alReal, "OTHER_ALIAS", "--global")
	want := `{"ok":true,"name":"` + alReal + `","alias":"OTHER_ALIAS","layer":"global","project":null}` + "\n"
	if code != 0 || out != want || errs != "" {
		t.Fatalf("json: code=%d out=%q err=%q", code, out, errs)
	}
	noFixtures(t, "alias output", out+errs)
	if w.value(alReal) != alVal {
		t.Fatal("the value changed")
	}
}

func TestAliasIsShownByDescribeAndList(t *testing.T) {
	w := aliasWorld(t)
	w.setSecret("PLAIN_KEY", alVal+"x", "--global")
	code, out, _ := w.run("", "--json", "describe", alReal)
	if code != 0 || !strings.Contains(out, `"aliases":["`+alName+`"]`) {
		t.Fatalf("describe json: code=%d out=%s", code, out)
	}
	if _, out, _ = w.run("", "--json", "describe", "PLAIN_KEY"); strings.Contains(out, "aliases") {
		t.Fatalf("a record without aliases shows the field: %s", out)
	}
	if _, out, _ = w.run("", "describe", alReal); !strings.Contains(out, "  aliases:     "+alName+"\n") {
		t.Fatalf("describe human: %s", out)
	}
	if _, out, _ = w.run("", "describe", "PLAIN_KEY"); strings.Contains(out, "aliases") {
		t.Fatalf("a record without aliases shows a line: %s", out)
	}
	_, out, _ = w.run("", "--json", "list")
	var l struct {
		Secrets []struct {
			Name    string   `json:"name"`
			Aliases []string `json:"aliases"`
		} `json:"secrets"`
	}
	if err := json.Unmarshal([]byte(out), &l); err != nil || len(l.Secrets) != 2 {
		t.Fatalf("list json: %v %s", err, out)
	}
	for _, s := range l.Secrets {
		if s.Name == alReal && len(s.Aliases) != 1 || s.Name == "PLAIN_KEY" && len(s.Aliases) != 0 {
			t.Fatalf("list aliases of %s = %v", s.Name, s.Aliases)
		}
	}
	if _, out, _ = w.run("", "list"); !strings.Contains(out, "(aliases: "+alName+")") {
		t.Fatalf("list human: %s", out)
	}
	noFixtures(t, "list", out)
}

func TestAliasRefusals(t *testing.T) {
	w := aliasWorld(t)
	w.setSecret("OTHER_KEY", alVal+"o", "--global")
	before, vaultBefore := w.snapshot(), w.vaultBytes()
	tests := []struct {
		name string
		args []string
		code int
		err  string
	}{
		{"no args", []string{"alias"}, exitcode.Usage, usageErr("usage: alias NAME ALIAS")},
		{"one arg", []string{"alias", alReal}, exitcode.Usage, usageErr("usage: alias NAME ALIAS")},
		{"three args", []string{"alias", alReal, "A_X", "B_X"}, exitcode.Usage, usageErr("usage: alias NAME ALIAS")},
		{"both layer flags", []string{"alias", alReal, "A_X", "--global", "--project"}, exitcode.Usage, ""},
		{"alias equals a secret", []string{"alias", alReal, "OTHER_KEY"}, exitcode.Usage, usageErr("OTHER_KEY already exists in global")},
		{"alias equals the record itself", []string{"alias", alReal, alReal}, exitcode.Usage, usageErr(alReal + " already exists in global")},
		{"alias equals an alias", []string{"alias", "OTHER_KEY", alName}, exitcode.Usage, usageErr(alName + " already exists in global")},
		{"invalid alias", []string{"alias", alReal, "TESTSECRET_x y"}, exitcode.Refusal, "error: invalid secret name\n"},
		{"lower case alias", []string{"alias", alReal, "bad-name"}, exitcode.Refusal, "error: invalid secret name\n"},
		{"invalid name", []string{"alias", "TESTSECRET_x y", "A_X"}, exitcode.Refusal, "error: invalid secret name\n"},
		{"unknown record", []string{"alias", "NOPE_KEY", "A_X"}, exitcode.Refusal, "error: NOPE_KEY is not stored\n"},
		{"an alias is not a record", []string{"alias", alName, "A_X"}, exitcode.Refusal, "error: " + alName + " is not stored\n"},
		{"a name that changes how a command starts", []string{"alias", alReal, "LD_PRELOAD"}, exitcode.Usage, usageErr("LD_PRELOAD cannot be used as a secret or variable name: it changes how a command starts")},
		{"a prefix that changes how a command starts", []string{"alias", alReal, "DYLD_INSERT_LIBRARIES"}, exitcode.Usage, ""},
		{"project layer outside a repository", []string{"alias", alReal, "A_X", "--project"}, exitcode.Refusal, "error: not inside a repository\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, out, errs := w.run("", tt.args...)
			if code != tt.code || out != "" || (tt.err != "" && errs != tt.err) || errs == "" {
				t.Fatalf("code=%d out=%q err=%q", code, out, errs)
			}
			noFixtures(t, "output", out+errs)
		})
	}
	if w.snapshot() != before || w.vaultBytes() != vaultBefore {
		t.Fatal("a refused alias changed the vault")
	}
	if n := len(w.auditEvents(audit.EventAlias)); n != 1 {
		t.Fatalf("a refused alias was audited as alias: %d events", n)
	}
	code, out, _ := w.run("", "--json", "alias", alReal, "OTHER_KEY")
	if code != exitcode.Usage || out != `{"ok":false,"error":{"code":"usage","message":"OTHER_KEY already exists in global"}}`+"\n" {
		t.Fatalf("json: code=%d out=%q", code, out)
	}
}

func TestAliasLayers(t *testing.T) {
	w := newExecWorld(t)
	w.setSecret("DB_URL", fxVal+"g", "--global")
	w.inRepo()
	w.setSecret("DB_URL", fxVal+"p", "--project")
	w.setSecret("OTHER_KEY", fxVal+"o", "--project")

	// No flag: the layer the name resolves to, here the project's.
	code, out, errs := w.run("", "--json", "alias", "DB_URL", "SHOP_DB")
	want := `{"ok":true,"name":"DB_URL","alias":"SHOP_DB","layer":"project","project":` + w.projectJSON() + `}` + "\n"
	if code != 0 || out != want || errs != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	// --global from inside the repository aliases the global record, and the
	// same alias name is free there (another layer).
	code, out, _ = w.run("", "alias", "DB_URL", "SHOP_DB", "--global")
	if code != 0 || out != "SHOP_DB is now another name of DB_URL (global)\n" {
		t.Fatalf("global: code=%d out=%q", code, out)
	}
	// A clash is a clash within the layer only.
	if code, _, errs = w.run("", "alias", "OTHER_KEY", "SHOP_DB", "--project"); code != exitcode.Usage || errs != usageErr("SHOP_DB already exists in project") {
		t.Fatalf("project clash: code=%d err=%q", code, errs)
	}
	// In the repository the project record answers the alias, outside the global one.
	run := child(t, "env", "SHOP_DB", 0)
	w.grantTo(sessA, "DB_URL", "session", "--project")
	if code, out, _ = w.run("", execArgs(sessA, []string{"SHOP_DB"}, run)...); code != 0 || nl(out) != "SHOP_DB=..."+(fxVal + "p")[len(fxVal+"p")-7:]+"\n" {
		t.Fatalf("in the repository: code=%d out=%q", code, out)
	}
	w.outRepo()
	w.grantTo(sessA, "DB_URL", "session", "--global")
	if code, out, _ = w.run("", execArgs(sessA, []string{"SHOP_DB"}, run)...); code != 0 || nl(out) != "SHOP_DB=..."+(fxVal + "g")[len(fxVal+"g")-7:]+"\n" {
		t.Fatalf("outside: code=%d out=%q", code, out)
	}
}

func TestProjectAliasDoesNotLeakToAnotherProject(t *testing.T) {
	w := newExecWorld(t)
	w.inRepo()
	w.setSecret("DB_URL", fxVal+"p", "--project")
	w.mustRun("", "alias", "DB_URL", "SHOP_DB")
	w.grantTo(sessA, "DB_URL", "session", "--project")
	run := child(t, "env", "SHOP_DB", 0)
	if code, _, _ := w.run("", execArgs(sessA, []string{"SHOP_DB"}, run)...); code != 0 {
		t.Fatalf("own project: code=%d", code)
	}
	other := w.mkRepo("blog")
	for name, dir := range map[string]string{"another project": other, "no project": w.outside} {
		w.wantRefusal(refusal.UnknownSecret, "SHOP_DB", execArgs(sessA, []string{"SHOP_DB"}, run, "--cwd", dir)...)
		code, m, _ := w.check(dir, "SHOP_DB")
		if code != exitcode.Refusal || refusalType(m) != "unknown_secret" {
			t.Fatalf("%s: check code=%d m=%v", name, code, m)
		}
		_, m, _ = w.broker("list", envelope("list", dir, ""))
		if strings.Contains(jsonOf(t, m), "SHOP_DB") {
			t.Fatalf("%s: list shows the project alias: %v", name, m)
		}
	}
}

func TestUnalias(t *testing.T) {
	w := aliasWorld(t)
	w.setSecret("OTHER_KEY", alVal+"o", "--global")
	w.grantTo(sessA, alReal, "session")
	code, out, errs := w.run("", "--json", "unalias", alName)
	want := `{"ok":true,"alias":"` + alName + `","name":"` + alReal + `","layer":"global","project":null}` + "\n"
	if code != 0 || out != want || errs != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	if _, out, _ = w.run("", "--json", "describe", alReal); strings.Contains(out, "aliases") {
		t.Fatalf("describe still shows the alias: %s", out)
	}
	w.wantRefusal(refusal.UnknownSecret, alName, execArgs(sessA, []string{alName}, child(t, "env", alName, 0))...)
	// The name stays granted: removing an alias never touches the record's own grant.
	if code, _, _ = w.run("", execArgs(sessA, []string{alReal}, child(t, "env", alReal, 0))...); code != 0 {
		t.Fatalf("the record lost its grant: code=%d", code)
	}
	// The alias is free again, for any record.
	if code, out, _ = w.run("", "alias", "OTHER_KEY", alName); code != 0 || out != alName+" is now another name of OTHER_KEY (global)\n" {
		t.Fatalf("realias: code=%d out=%q", code, out)
	}
	if code, out, _ = w.run("", "unalias", alName, "--global"); code != 0 || out != "removed alias "+alName+" of OTHER_KEY (global)\n" {
		t.Fatalf("human: code=%d out=%q", code, out)
	}
}

func TestUnaliasRefusals(t *testing.T) {
	w := aliasWorld(t)
	before, vaultBefore := w.snapshot(), w.vaultBytes()
	tests := []struct {
		name string
		args []string
		code int
		err  string
	}{
		{"no args", []string{"unalias"}, exitcode.Usage, usageErr("usage: unalias ALIAS")},
		{"two args", []string{"unalias", alName, "X_Y"}, exitcode.Usage, usageErr("usage: unalias ALIAS")},
		{"both flags", []string{"unalias", alName, "--global", "--project"}, exitcode.Usage, ""},
		{"invalid", []string{"unalias", "bad-name"}, exitcode.Refusal, "error: invalid secret name\n"},
		{"unknown", []string{"unalias", "NOPE_ALIAS"}, exitcode.Refusal, "error: NOPE_ALIAS is not stored\n"},
		{"a secret is not an alias", []string{"unalias", alReal}, exitcode.Usage, usageErr(alReal + " is a secret, not an alias")},
		{"wrong layer", []string{"unalias", alName, "--project"}, exitcode.Refusal, "error: not inside a repository\n"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			code, out, errs := w.run("", tt.args...)
			if code != tt.code || out != "" || (tt.err != "" && errs != tt.err) || errs == "" {
				t.Fatalf("code=%d out=%q err=%q", code, out, errs)
			}
		})
	}
	if w.snapshot() != before || w.vaultBytes() != vaultBefore || len(w.auditEvents(audit.EventUnalias)) != 0 {
		t.Fatal("a refused unalias changed something")
	}
}

func TestAliasAndUnaliasAreAudited(t *testing.T) {
	w := newExecWorld(t)
	w.setSecret(alReal, alVal, "--global")
	w.mustRun("", "alias", alReal, alName)
	w.mustRun("", "unalias", alName)
	for _, ev := range []string{audit.EventAlias, audit.EventUnalias} {
		recs := w.auditEvents(ev)
		if len(recs) != 1 || recs[0].Detail != alName+" -> "+alReal || len(recs[0].Names) != 1 || recs[0].Names[0] != alReal || recs[0].Layer != "global" {
			t.Fatalf("%s records = %+v", ev, recs)
		}
		if recs[0].By != "" && recs[0].By != "user" {
			t.Fatalf("%s by %q", ev, recs[0].By)
		}
	}
	noFixtures(t, "audit", w.auditText())
}

func TestExecViaAliasInjectsUnderTheAliasName(t *testing.T) {
	w := aliasWorld(t)
	w.grantTo(sessA, alReal, "session")
	env := child(t, "env", alName+","+alReal, 0)

	// Asked by the alias: the child sees the alias, not the record name.
	code, out, errs := w.run("", execArgs(sessA, []string{alName}, env)...)
	if code != 0 || nl(out) != alName+"=...3456789\n"+alReal+"=<unset>\n" || errs != "" {
		t.Fatalf("alias: code=%d out=%q err=%q", code, out, errs)
	}
	// Asked by the name: the child sees the name, not the alias.
	code, out, _ = w.run("", execArgs(sessA, []string{alReal}, env)...)
	if code != 0 || nl(out) != alName+"=<unset>\n"+alReal+"=...3456789\n" {
		t.Fatalf("name: code=%d out=%q", code, out)
	}
	// ENV=ALIAS and the file form take an alias as the source too.
	code, out, _ = w.run("", execArgs(sessA, []string{"OTHER_NAME=" + alName}, child(t, "env", "OTHER_NAME,"+alName, 0))...)
	if code != 0 || nl(out) != "OTHER_NAME=...3456789\n"+alName+"=<unset>\n" {
		t.Fatalf("ENV=ALIAS: code=%d out=%q", code, out)
	}
	code, out, _ = w.run("", "--session", sessA, "exec", "--secret-file", "CRED_FILE="+alName, "--", child(t, "leakfile", "CRED_FILE", 0))
	if code != 0 || strings.Contains(out, "TESTSECRET_") || !strings.Contains(out, "raw:[REDACTED:") {
		t.Fatalf("--secret-file: code=%d out=%q", code, out)
	}
	// The name and the alias together: two variables, one record.
	env = child(t, "env", alName+","+alReal, 0)
	code, out, _ = w.run("", execArgs(sessA, []string{alName, alReal}, env)...)
	if code != 0 || nl(out) != alName+"=...3456789\n"+alReal+"=...3456789\n" {
		t.Fatalf("both: code=%d out=%q", code, out)
	}
	noFixtures(t, "exec", out+errs)
}

func TestExecViaAliasThroughTheBroker(t *testing.T) {
	w := aliasWorld(t)
	w.grantTo(brokerSession, alReal, "session")
	exe := child(t, "leaks", alName, 0)
	req := envelope("exec", w.outside, `"command":`+jsonString(exe)+`,"secrets":[{"name":"`+alName+`"}]`)
	code, m, out := w.broker("exec", req)
	if code != exitcode.OK || m["ok"] != true || !strings.Contains(m["stdout"].(string), "raw:[REDACTED:") {
		t.Fatalf("code=%d out=%s", code, out)
	}
	// The injected name is the one asked even when `from` names the alias.
	exe = child(t, "env", "TOKEN", 0)
	_, m, _ = w.broker("exec", envelope("exec", w.outside, `"command":`+jsonString(exe)+`,"secrets":[{"name":"TOKEN","from":"`+alName+`"}]`))
	if m["ok"] != true || nl(m["stdout"].(string)) != "TOKEN=...3456789\n" {
		t.Fatalf("from an alias: %v", m)
	}
	// The dump guard sees the alias name that the child will see.
	w.grantTo(sessA, alReal, "session")
	w.wantDump(refusal.ValuePrint, 0, execArgs(sessA, []string{alName}, "echo $"+alName)...)
}

func TestExecViaAliasNeedsTheRecordsGrant(t *testing.T) {
	w := aliasWorld(t)
	w.setSecret("OTHER_KEY", alVal+"o", "--global")
	w.grantTo(sessA, "OTHER_KEY", "session")
	run := child(t, "env", alName, 0)
	// A grant for another record never covers the alias.
	w.wantRefusal(refusal.GrantRequired, alName, execArgs(sessA, []string{alName}, run)...)
	w.wantRefusal(refusal.GrantRequired, alReal, execArgs(sessA, []string{alReal}, run)...)
}

func TestGrantThroughTheAliasCoversTheNameAndViceVersa(t *testing.T) {
	w := aliasWorld(t)
	rid := w.recordID(alReal)
	run := child(t, "env", alReal+","+alName, 0)
	runName, runAlias := run, run

	// A grant given for the alias (the broker's grant op with a prompt token).
	tok := w.issueTokenFor(alName, "global", rid, grants.ScopeSession, brokerSession, 0)
	code, m, out := w.broker("grant", envelope("grant", w.outside, `"name":"`+alName+`","layer":"global","scope":"session","prompt_token":`+jsonString(tok)))
	if code != exitcode.OK || m["ok"] != true {
		t.Fatalf("grant via the alias: code=%d out=%s", code, out)
	}
	for name, run := range map[string]string{alReal: runName, alName: runAlias} {
		code, m, out := w.broker("exec", envelope("exec", w.outside, `"command":`+jsonString(run)+`,"secrets":[{"name":"`+name+`"}]`))
		if code != exitcode.OK || m["ok"] != true || !strings.Contains(nl(m["stdout"].(string)), name+"=...3456789") {
			t.Fatalf("exec %s after a grant via the alias: code=%d out=%s", name, code, out)
		}
	}
	// list shows the grant on the record, through its name.
	_, m, _ = w.broker("list", envelope("list", w.outside, ""))
	if g := m["secrets"].([]any)[0].(map[string]any)["grant"]; g == nil {
		t.Fatalf("list: no grant on the record: %v", m)
	}
	// Revoking the record by its name ends the grant given through the alias.
	_, m, _ = w.broker("revoke", envelope("revoke", w.outside, `"name":"`+alReal+`"`))
	if m["ok"] != true || m["revoked"].(float64) < 1 {
		t.Fatalf("revoke by name: %v", m)
	}
	if code, m, _ := w.broker("exec", envelope("exec", w.outside, `"command":`+jsonString(runAlias)+`,"secrets":[{"name":"`+alName+`"}]`)); code != exitcode.Refusal || refusalType(m) != "grant_required" {
		t.Fatalf("revoked, still granted: code=%d m=%v", code, m)
	}
	// The other way: a grant given for the name covers the alias.
	w.grantTo(brokerSession, alReal, "session")
	if code, m, out := w.broker("exec", envelope("exec", w.outside, `"command":`+jsonString(runAlias)+`,"secrets":[{"name":"`+alName+`"}]`)); code != exitcode.OK || m["ok"] != true {
		t.Fatalf("grant via the name, exec via the alias: code=%d out=%s", code, out)
	}
}

func TestAOnceGrantIsUsedOnceWhateverNameAsksForIt(t *testing.T) {
	w := aliasWorld(t)
	w.grantTo(sessA, alReal, "once")
	run := child(t, "env", alName+","+alReal, 0)
	// Both names of the same record in one command spend one once grant.
	if code, out, _ := w.run("", execArgs(sessA, []string{alName, alReal}, run)...); code != 0 || nl(out) != alName+"=...3456789\n"+alReal+"=...3456789\n" {
		t.Fatalf("both: code=%d out=%q", code, out)
	}
	w.wantRefusal(refusal.GrantRequired, alName, execArgs(sessA, []string{alName}, run)...)
	w.wantRefusal(refusal.GrantRequired, alReal, execArgs(sessA, []string{alReal}, run)...)
}

func TestAnAliasThatPointsToAnotherRecordInheritsNoGrant(t *testing.T) {
	w := aliasWorld(t)
	w.setSecret("OTHER_KEY", alVal+"o", "--global")
	// A grant stored under the alias name (as a request for the alias does).
	rid := w.recordID(alReal)
	tok := w.issueTokenFor(alName, "global", rid, grants.ScopeSession, brokerSession, 0)
	if code, m, out := w.broker("grant", envelope("grant", w.outside, `"name":"`+alName+`","layer":"global","scope":"session","prompt_token":`+jsonString(tok))); code != exitcode.OK || m["ok"] != true {
		t.Fatalf("grant: code=%d out=%s", code, out)
	}
	// Re-point the alias at another record: the old grant is for the old one.
	w.mustRun("", "unalias", alName)
	w.mustRun("", "alias", "OTHER_KEY", alName)
	run := child(t, "env", alName, 0)
	code, m, _ := w.broker("exec", envelope("exec", w.outside, `"command":`+jsonString(run)+`,"secrets":[{"name":"`+alName+`"}]`))
	if code != exitcode.Refusal || refusalType(m) != "grant_required" {
		t.Fatalf("the new record inherited the grant: code=%d m=%v", code, m)
	}
}

func TestListAndCheckThroughTheBroker(t *testing.T) {
	w := aliasWorld(t)
	w.grantTo(brokerSession, alReal, "session")
	code, m, out := w.broker("list", envelope("list", w.outside, ""))
	if code != exitcode.OK {
		t.Fatalf("code=%d out=%s", code, out)
	}
	if _, err := bpSchema(t).Response("list", []byte(out)); err != nil {
		t.Fatalf("list breaks the contract schema: %v\n%s", err, out)
	}
	s := m["secrets"].([]any)[0].(map[string]any)
	if got, _ := json.Marshal(s["aliases"]); string(got) != `["`+alName+`"]` || s["name"] != alReal {
		t.Fatalf("list entry = %v", s)
	}
	w.put("PLAIN_KEY", alVal+"p", "session")
	_, m, _ = w.broker("list", envelope("list", w.outside, ""))
	for _, e := range m["secrets"].([]any) {
		if e.(map[string]any)["name"] == "PLAIN_KEY" {
			if _, has := e.(map[string]any)["aliases"]; has {
				t.Fatalf("a record without aliases lists the field: %v", e)
			}
		}
	}

	// check resolves the alias and answers under the name asked.
	code, m, out = w.check(w.outside, alName, alReal, "PLAIN_KEY")
	if code != exitcode.OK {
		t.Fatalf("check: code=%d out=%s", code, out)
	}
	if _, err := bpSchema(t).Response("check", []byte(out)); err != nil {
		t.Fatalf("check breaks the contract schema: %v", err)
	}
	res := resultsOf(t, m)
	if res[alName]["length"] != float64(len(alVal)) || res[alName]["layer"] != "global" || res[alReal]["length"] != float64(len(alVal)) {
		t.Fatalf("results = %v", res)
	}
	if got := sameAs(res[alName]); len(got) != 1 || got[0] != alReal {
		t.Fatalf("same_as(alias) = %v", got)
	}
	if got := sameAs(res[alReal]); len(got) != 1 || got[0] != alName {
		t.Fatalf("same_as(name) = %v", got)
	}
	checks := w.auditEvents(audit.EventCheck)
	last := checks[len(checks)-1]
	if strings.Join(last.Names, ",") != alName+","+alReal+",PLAIN_KEY" || last.Detail != "via alias: "+alName+" -> "+alReal {
		t.Fatalf("check audit = %+v", last)
	}
	noFixtures(t, "broker answers", out)
}

func TestCheckOfAnAliasWithoutAGrantAsksForTheName(t *testing.T) {
	w := aliasWorld(t)
	code, m, _ := w.check(w.outside, alName)
	if code != exitcode.Refusal || refusalType(m) != "grant_required" || m["refusal"].(map[string]any)["name"] != alName {
		t.Fatalf("code=%d m=%v", code, m)
	}
}

func TestExecAuditNamesWhatWasAskedAndTheRecord(t *testing.T) {
	w := aliasWorld(t)
	w.grantTo(sessA, alReal, "session")
	run := child(t, "args", "", 0)
	w.mustRun("", execArgs(sessA, []string{alName}, run)...)
	recs := w.auditEvents(audit.EventExec)
	if len(recs) != 2 {
		t.Fatalf("exec records = %d", len(recs))
	}
	started, finished := recs[0], recs[1]
	if started.Outcome != "started" || strings.Join(started.Names, ",") != alName || started.Detail != "via alias: "+alName+" -> "+alReal {
		t.Fatalf("started = %+v", started)
	}
	if finished.Outcome != "finished" || strings.Join(finished.Names, ",") != alName {
		t.Fatalf("finished = %+v", finished)
	}
	// Asked by the name the record is the name and nothing else is said.
	w.mustRun("", execArgs(sessA, []string{alReal}, run)...)
	recs = w.auditEvents(audit.EventExec)
	if recs[2].Detail != "" || strings.Join(recs[2].Names, ",") != alReal {
		t.Fatalf("by name = %+v", recs[2])
	}
	// The refusal names what was asked.
	w.mustRun("", "--session", sessA, "revoke", alReal)
	w.wantRefusal(refusal.GrantRequired, alName, execArgs(sessA, []string{alName}, run)...)
	noFixtures(t, "audit", w.auditText())
}

func TestExecRecordsOneUseOfTheRecord(t *testing.T) {
	w := aliasWorld(t)
	w.grantTo(sessA, alReal, "session")
	w.mustRun("", execArgs(sessA, []string{alName, alReal}, child(t, "args", "", 0))...)
	_, out, _ := w.run("", "--json", "describe", alReal)
	if !strings.Contains(out, `"last_used_at"`) {
		t.Fatalf("no use recorded: %s", out)
	}
}

func TestRmRemovesTheAliasesAndTheirGrants(t *testing.T) {
	w := aliasWorld(t)
	w.setSecret("OTHER_KEY", alVal+"o", "--global")
	w.grantTo(sessA, alReal, "session")
	w.grantTo(sessA, "OTHER_KEY", "session")
	code, out, _ := w.run("", "--json", "rm", alReal, "--yes")
	if code != 0 || !strings.Contains(out, `"grants_dropped":1`) {
		t.Fatalf("rm: code=%d out=%s", code, out)
	}
	w.wantRefusal(refusal.UnknownSecret, alName, execArgs(sessA, []string{alName}, child(t, "env", alName, 0))...)
	if state := w.grantsState(); strings.Contains(state, alReal) || strings.Contains(state, alName) || !strings.Contains(state, "OTHER_KEY") {
		t.Fatalf("grants after rm: %s", state)
	}
	// The alias name is free: a secret can take it now.
	w.setSecret(alName, alVal+"n", "--global")
}

func TestARecordCannotBeCreatedUnderAnAliasName(t *testing.T) {
	w := aliasWorld(t)
	before := w.vaultBytes()
	code, out, errs := w.run(alVal+"x\n", "set", alName, "--global", "--stdin")
	if code == 0 || out != "" {
		t.Fatalf("set over an alias: code=%d out=%q err=%q", code, out, errs)
	}
	noFixtures(t, "set", out+errs)
	if w.vaultBytes() != before {
		t.Fatal("a refused set changed the vault")
	}
}

func TestRenameKeepsTheAliasesAndCountsTheirGrants(t *testing.T) {
	w := aliasWorld(t)
	w.grantTo(sessA, alReal, "session")
	// A grant for the alias, as another session gave it.
	tok := w.issueTokenFor(alName, "global", w.recordID(alReal), grants.ScopeSession, brokerSession, 0)
	if code, m, out := w.broker("grant", envelope("grant", w.outside, `"name":"`+alName+`","layer":"global","scope":"session","prompt_token":`+jsonString(tok))); code != exitcode.OK || m["ok"] != true {
		t.Fatalf("grant: code=%d out=%s", code, out)
	}
	code, out, errs := w.run("", "--json", "rename", alReal, "DOKPLOY_TEC5DEV_URL", "--yes")
	want := `{"ok":true,"old":"` + alReal + `","new":"DOKPLOY_TEC5DEV_URL","layer":"global","project":null,"grants_dropped":2}` + "\n"
	if code != 0 || out != want || errs != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	if _, d, _ := w.run("", "--json", "describe", "DOKPLOY_TEC5DEV_URL"); !strings.Contains(d, `"aliases":["`+alName+`"]`) {
		t.Fatalf("rename lost the aliases: %s", d)
	}
	// The alias is a name: it cannot be a rename target.
	w.setSecret("OTHER_KEY", alVal+"o", "--global")
	if code, _, errs = w.run("", "rename", "OTHER_KEY", alName, "--yes"); code != exitcode.Usage || errs != usageErr(alName+" already exists in global") {
		t.Fatalf("rename onto an alias: code=%d err=%q", code, errs)
	}
	// Permissions ended with the rename; a new grant covers the alias again.
	w.wantRefusal(refusal.GrantRequired, alName, execArgs(sessA, []string{alName}, child(t, "env", alName, 0))...)
	w.grantTo(sessA, "DOKPLOY_TEC5DEV_URL", "session")
	if code, out, _ = w.run("", execArgs(sessA, []string{alName}, child(t, "env", alName, 0))...); code != 0 || nl(out) != alName+"=...3456789\n" {
		t.Fatalf("exec via the alias after rename: code=%d out=%q", code, out)
	}
}

// `mv ALIAS` moves the record the alias stands for, not a record named like the
// alias: the value, the alias and the layer follow it, and nothing stays behind.
func TestMvByAliasMovesTheAliasedRecord(t *testing.T) {
	w := aliasWorld(t)
	w.inRepo()
	code, out, errs := w.run("", "mv", alName, "--to", "project", "--yes")
	if code != 0 || !strings.HasPrefix(out, "moved "+alReal+" from global to project ") || errs != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	if strings.Contains(out, alName+" ") {
		t.Fatalf("the output names the alias as the moved secret: %q", out)
	}
	for _, name := range []string{alReal, alName} {
		_, d, _ := w.run("", "--json", "describe", name)
		if !strings.Contains(d, `"name":"`+alReal+`"`) || !strings.Contains(d, `"layer":"project"`) || !strings.Contains(d, `"aliases":["`+alName+`"]`) {
			t.Fatalf("describe %s after mv: %s", name, d)
		}
	}
	if l := w.globalList(); strings.Contains(l, alReal) || strings.Contains(l, alName) {
		t.Fatalf("the global layer still has it: %s", l)
	}
	if w.value(alReal) != alVal {
		t.Fatal("the value changed")
	}
	noFixtures(t, "mv by alias", out+errs)
}

func TestMvMovesTheAliasesWithTheRecord(t *testing.T) {
	w := aliasWorld(t)
	w.inRepo()
	w.mustRun("", "mv", alReal, "--to", "project", "--yes")
	if _, out, _ := w.run("", "--json", "describe", alReal); !strings.Contains(out, `"aliases":["`+alName+`"]`) || !strings.Contains(out, `"layer":"project"`) {
		t.Fatalf("describe after mv: %s", out)
	}
	w.outRepo()
	w.wantRefusal(refusal.UnknownSecret, alName, execArgs(sessA, []string{alName}, child(t, "env", alName, 0))...)
}

func TestExportAndImportCarryTheAliases(t *testing.T) {
	w := aliasWorld(t)
	w.inRepo()
	w.setSecret("DB_URL", fxVal+"p", "--project")
	w.mustRun("", "alias", "DB_URL", "SHOP_DB")
	w.outRepo()
	file := exportFile(t)
	if code, _, errs := w.doExport(file, fxExport); code != 0 {
		t.Fatalf("export: code=%d err=%q", code, errs)
	}
	if holdsFixture(readBytes(t, file), alVal) || strings.Contains(string(readBytes(t, file)), alName) {
		t.Fatal("the export file shows a value or an alias in clear")
	}
	n := newBareWorld(t)
	n.mustRun("", "init")
	withBackend(t, answers(val(fxExport)))
	code, out, errs := n.run("", "import", "--from-export", file, "--yes")
	if code != 0 {
		t.Fatalf("import: code=%d out=%q err=%q", code, out, errs)
	}
	if _, d, _ := n.run("", "--json", "describe", alReal); !strings.Contains(d, `"aliases":["`+alName+`"]`) {
		t.Fatalf("the imported record has no alias: %s", d)
	}
	withBackend(t, answers(yes()))
	n.mustRun("", "--session", sessA, "grant", alReal, "--scope", "session")
	if code, out, _ = n.run("", execArgs(sessA, []string{alName}, child(t, "env", alName, 0))...); code != 0 || nl(out) != alName+"=...3456789\n" {
		t.Fatalf("exec via the imported alias: code=%d out=%q", code, out)
	}
	noFixtures(t, "import", out+errs)
}

func TestImportRefusesAnAliasThatClashes(t *testing.T) {
	w := aliasWorld(t)
	file := exportFile(t)
	if code, _, errs := w.doExport(file, fxExport); code != 0 {
		t.Fatalf("export: code=%d err=%q", code, errs)
	}
	// A vault where that alias name is a secret: the import is refused whole.
	n := newBareWorld(t)
	n.mustRun("", "init")
	n.setSecret(alName, alVal+"n", "--global")
	before := n.vaultBytes()
	withBackend(t, answers(val(fxExport)))
	code, out, errs := n.run("", "import", "--from-export", file, "--yes")
	if code == 0 || out != "" || n.vaultBytes() != before {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	noFixtures(t, "import", out+errs)
}

func TestAliasLeakBattery(t *testing.T) {
	w := aliasWorld(t)
	w.grantTo(sessA, alReal, "session")
	var seen strings.Builder
	grab := func(code int, out, errs string) {
		seen.WriteString(out)
		seen.WriteString(errs)
	}
	grab(w.run("", "describe", alReal))
	grab(w.run("", "--json", "list"))
	grab(w.run("", "list"))
	grab(w.run("", "alias", alReal, "SECOND_ALIAS"))
	grab(w.run("", "alias", alReal, "SECOND_ALIAS"))
	grab(w.run("", "unalias", "SECOND_ALIAS"))
	grab(w.run("", execArgs(sessA, []string{alName}, child(t, "leaks", alName, 0))...))
	grab(w.run("", "--json", "audit", "--tail", "100"))
	_, _, out := w.check(w.outside, alName)
	seen.WriteString(out)
	noFixtures(t, "captured output", seen.String())
	noFixtures(t, "audit log", w.auditText())
	w.scanHome(alVal)
}

// secret_request with an alias finds the record: the user is asked for the
// grant only (no SAVE form), and what it grants covers the name and the alias.
func TestRequestByAliasAsksForTheGrantOnly(t *testing.T) {
	w := aliasWorld(t)
	f := withBackend(t, answers(pick(1))) // the scope menu: once, session, ...
	req := envelope("request", w.outside, `"name":"`+alName+`","reason":"deploy the dev environment now","suggested_scope":"session"`)
	code, m, out := w.broker("request", req)
	if code != exitcode.OK || m["ok"] != true || m["ref"] != "secret://"+alName || m["layer"] != "global" {
		t.Fatalf("code=%d out=%s", code, out)
	}
	if len(f.Calls) != 1 || f.Calls[0].Kind != "choose" {
		t.Fatalf("calls=%+v: a SAVE form was opened for a name that resolves", f.Calls)
	}
	if _, err := bpSchema(t).Response("request", []byte(out)); err != nil {
		t.Fatalf("request breaks the contract schema: %v", err)
	}
	if w.value(alReal) != alVal {
		t.Fatal("the value changed")
	}
	for _, name := range []string{alName, alReal} {
		run := child(t, "env", name, 0)
		code, m, out := w.broker("exec", envelope("exec", w.outside, `"command":`+jsonString(run)+`,"secrets":[{"name":"`+name+`"}]`))
		if code != exitcode.OK || m["ok"] != true || !strings.Contains(nl(m["stdout"].(string)), name+"=...3456789") {
			t.Fatalf("exec %s after the grant: code=%d out=%s", name, code, out)
		}
	}
	noFixtures(t, "request", out)
}

// A grant created for an alias ends with the record's other permissions when
// the user revokes the secret by its name through the broker.
func TestRevokeByNameEndsTheGrantsGivenThroughItsAliases(t *testing.T) {
	w := aliasWorld(t)
	withBackend(t, answers(pick(1)))
	req := envelope("request", w.outside, `"name":"`+alName+`","reason":"deploy the dev environment now","suggested_scope":"session"`)
	if code, m, out := w.broker("request", req); code != exitcode.OK || m["ok"] != true {
		t.Fatalf("code=%d out=%s", code, out)
	}
	_, m, _ := w.broker("revoke", envelope("revoke", w.outside, `"name":"`+alReal+`"`))
	if m["ok"] != true || m["revoked"].(float64) != 1 {
		t.Fatalf("revoke: %v", m)
	}
	_, m, _ = w.broker("list", envelope("list", w.outside, ""))
	if g := m["secrets"].([]any)[0].(map[string]any)["grant"]; g != nil {
		t.Fatalf("still granted: %v", g)
	}
}
