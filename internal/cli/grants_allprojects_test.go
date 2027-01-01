package cli

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/exitcode"
	"github.com/qbitdevz/qbit-vault/internal/grants"
	"github.com/qbitdevz/qbit-vault/internal/refusal"
)

// The all_projects grant (odd/tasks/all-projects-grant.md S4-S6, S11): one
// explicit grant of a global, non-sensitive secret for every repository on
// this device, until revoked. These tests drive the CLI and the broker only.

const (
	apNoRepoMsg  = " has an all_projects grant, but it applies only inside a repository; call secret_request"
	apNoRepoNote = "the all-projects grant applies only inside a repository; call secret_request"
	apNeedsRepo  = "all_projects scope needs a git repository, and the current directory is not inside one: run it inside a repository, or use --scope session --session <host>:<id>"
	apGlobalOnly = "all_projects scope applies to global secrets only"
)

func apWarning(name string) string {
	return "warning: " + name + " has no binaries allowlist: any command in any repository can receive it\n"
}

// apWorld is a world with a global A_KEY (no binaries unless given) and a
// terminal that answers the grant question.
func apWorld(t *testing.T, flags ...string) *world {
	t.Helper()
	pinClock(t)
	asTerminal(t, true)
	w := newWorld(t)
	w.mustRun(xg+"\n", append([]string{"set", "A_KEY", "--global", "--stdin"}, flags...)...)
	return w
}

// grantFiles is the grants store as bytes plus the state file that holds its
// write counter: a refusal must leave both as they were.
func (w *world) grantFiles() string {
	w.t.Helper()
	var b strings.Builder
	for _, f := range []string{"grants.enc", "state.json"} {
		data, err := os.ReadFile(filepath.Join(w.home, f))
		if err != nil && !os.IsNotExist(err) {
			w.t.Fatal(err)
		}
		b.WriteString(f + ":" + string(data) + "\n")
	}
	return b.String()
}

// grantAllProjects grants A_KEY in every repository from inside w.repo.
func (w *world) grantAllProjects(name string) {
	w.t.Helper()
	w.inRepo()
	w.mustRun("y\n", "grant", name, "--global", "--scope", "all_projects")
	w.outRepo()
}

// listRaw is a broker list issued in dir: the entry of name and the raw line.
func (w *world) listRaw(dir, name string) (map[string]any, string) {
	w.t.Helper()
	code, m, out := w.broker("list", envelope("list", dir, ""))
	if code != exitcode.OK || m["ok"] != true {
		w.t.Fatalf("list in %s: code=%d out=%s", dir, code, out)
	}
	for _, s := range m["secrets"].([]any) {
		if e := s.(map[string]any); e["name"] == name {
			return e, out
		}
	}
	w.t.Fatalf("list in %s: %s is not listed: %s", dir, name, out)
	return nil, ""
}

// S6, S3, S5, S11: the grant, its output, its listing and its audit record.
func TestGrantAllProjectsFromARepository(t *testing.T) {
	w := apWorld(t, "--binaries", "gh")
	w.inRepo()

	code, out, errs := w.run("y\n", "grant", "A_KEY", "--global", "--scope", "all_projects")
	if code != exitcode.OK || out != "granted A_KEY (global): all_projects, until revoked\n" ||
		errs != grantPrompt("A_KEY", "global", "all projects", "all_projects") {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	code, out, errs = w.run("y\n", "--json", "grant", "A_KEY", "--global", "--scope", "all_projects")
	if want := `{"ok":true,"grant":{"name":"A_KEY","layer":"global","scope":"all_projects","session":null,"expires_at":null}}` + "\n"; code != 0 || out != want {
		t.Fatalf("json: code=%d out=%q err=%q", code, out, errs)
	}

	// Listed anywhere: one row, nothing in session, expiry or remaining, no root.
	w.outRepo()
	row := `{"name":"A_KEY","layer":"global","project":null,"scope":"all_projects","session":null,"expires_at":null,"remaining":null}`
	if got, want := w.grantsState(), `{"ok":true,"grants":[`+row+`]}`+"\n"; got != want {
		t.Fatalf("grants --json:\n got %s\nwant %s", got, want)
	}
	table := "NAME   LAYER   SCOPE         SESSION  EXPIRES  REMAINING\nA_KEY  global  all_projects  -        -        -\n"
	if code, out, errs = w.run("", "grants"); code != 0 || out != table || errs != "" {
		t.Fatalf("grants: code=%d out=%q err=%q", code, out, errs)
	}

	// S11: no root, no expiry, no session of the grant's own; the repository
	// where it was approved is nowhere in the audit log.
	got := w.records("--event", "grant")
	if len(got) != 2 {
		t.Fatalf("grant records: %+v", got)
	}
	for _, r := range got {
		if r.Scope != "all_projects" || r.Layer != "global" || r.ExpiresAt != "" || r.Detail != "terminal" ||
			len(r.Names) != 1 || r.Names[0] != "A_KEY" || r.Cwd != "" || r.By != "user" {
			t.Fatalf("grant record: %+v", r)
		}
	}
	if strings.Contains(w.auditText(), w.root) {
		t.Fatal("the repository root reached the audit log")
	}
	noFixtures(t, "all_projects grant output", out+errs+w.auditText())
}

// S6, S3: no session is needed, one given is not stored, and a repeat replaces.
func TestGrantAllProjectsIsIndependentOfTheSession(t *testing.T) {
	w := apWorld(t, "--binaries", "gh")
	w.inRepo()
	w.mustRun("y\n", "grant", "A_KEY", "--global", "--scope", "all_projects")
	code, out, errs := w.run("y\n", "--session", sessA, "grant", "A_KEY", "--global", "--scope", "all_projects")
	if code != 0 || out != "granted A_KEY (global): all_projects, until revoked\n" || errs != grantPrompt("A_KEY", "global", "all projects", "all_projects") {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	var l struct{ Grants []struct{ Scope string } }
	if err := json.Unmarshal([]byte(w.grantsState()), &l); err != nil || len(l.Grants) != 1 || l.Grants[0].Scope != "all_projects" {
		t.Fatalf("a repeat must replace the first: %v %+v", err, l)
	}
	if !strings.Contains(w.grantsState(), `"session":null`) {
		t.Fatalf("the grant stored a session: %s", w.grantsState())
	}
}

// S6: the warning is on stderr, before the question, and only without binaries.
func TestGrantAllProjectsWarnsWithoutABinariesAllowlist(t *testing.T) {
	w := apWorld(t)
	w.inRepo()
	code, out, errs := w.run("y\n", "grant", "A_KEY", "--global", "--scope", "all_projects")
	if code != exitcode.OK || out != "granted A_KEY (global): all_projects, until revoked\n" ||
		errs != apWarning("A_KEY")+grantPrompt("A_KEY", "global", "all projects", "all_projects") {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	// It warns, never requires: a declined question keeps the exit code of a decline.
	code, out, errs = w.run("n\n", "grant", "A_KEY", "--global", "--scope", "all_projects")
	if code != exitcode.Refusal || out != "" || errs != apWarning("A_KEY")+grantPrompt("A_KEY", "global", "all projects", "all_projects")+"error: "+msgDeclined+"\n" {
		t.Fatalf("declined: code=%d out=%q err=%q", code, out, errs)
	}
	// The other scopes never warn.
	if _, _, errs = w.run("y\n", "grant", "A_KEY", "--global", "--scope", "project"); strings.Contains(errs, "warning") {
		t.Fatalf("project scope warned: %q", errs)
	}

	w2 := apWorld(t, "--binaries", "gh")
	w2.inRepo()
	if _, _, errs = w2.run("y\n", "grant", "A_KEY", "--global", "--scope", "all_projects"); strings.Contains(errs, "warning") {
		t.Fatalf("a secret with binaries warned: %q", errs)
	}
	noFixtures(t, "warning", errs+w.auditText())
}

// S2, S6: every refusal is typed, comes before any warning or question, and
// leaves grants.enc and its counter exactly as they were.
func TestGrantAllProjectsRefusalsLeaveTheGrantsUntouched(t *testing.T) {
	w := apWorld(t)
	w.mustRun(xp+"\n", "set", "S_KEY", "--global", "--stdin", "--sensitive")
	w.inRepo()
	w.mustRun(xp+"\n", "set", "P_KEY", "--project", "--stdin")
	w.outRepo()
	before := w.grantFiles()

	scopeRefusal := func(msg, hint string) refusal.Refusal {
		r := refusal.New(refusal.ScopeNotAllowed, "").WithMessage(msg)
		if hint != "" {
			r = r.WithHint(hint)
		}
		return r
	}
	cases := []struct {
		name string
		dir  string
		args []string
		want refusal.Refusal
	}{
		{"outside a repository", w.outside, []string{"grant", "A_KEY", "--global", "--scope", "all_projects"}, scopeRefusal(apNeedsRepo, refusal.HintNeedsRepository)},
		{"a project secret", w.repo, []string{"grant", "P_KEY", "--project", "--scope", "all_projects"}, scopeRefusal(apGlobalOnly, "")},
		{"a sensitive secret", w.repo, []string{"grant", "S_KEY", "--global", "--scope", "all_projects"}, refusal.New(refusal.ScopeNotAllowed, "")},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			t.Chdir(c.dir)
			name := c.args[1]
			rf := c.want
			rf.Name = &name
			f := withBackend(t, answers())
			w.wantRefusalIs(rf, c.args...)
			if len(f.Calls) != 0 {
				t.Fatalf("a question was asked: %+v", f.Calls)
			}
			if w.grantFiles() != before {
				t.Fatal("a refused grant changed grants.enc or its counter")
			}
		})
	}
	// The refusal text is the one of the spec, verbatim, with no warning ahead of it.
	w.outRepo()
	code, out, errs := w.run("y\n", "grant", "A_KEY", "--global", "--scope", "all_projects")
	if code != exitcode.Refusal || out != "" || errs != "error: "+apNeedsRepo+"\n" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	noFixtures(t, "refusals", errs+w.auditText())
}

// S2: --ttl is a usage error for all_projects; nothing changes.
func TestGrantAllProjectsRejectsATTL(t *testing.T) {
	w := apWorld(t)
	w.inRepo()
	before := w.grantFiles()
	for _, ttl := range []string{"5m", "12h", "30s"} {
		code, out, errs := w.run("y\n", "grant", "A_KEY", "--global", "--scope", "all_projects", "--ttl", ttl)
		if code != exitcode.Usage || out != "" || errs != usageErr("--ttl does not apply to the all_projects scope: it lasts until revoked") {
			t.Fatalf("--ttl %s: code=%d out=%q err=%q", ttl, code, out, errs)
		}
	}
	if w.grantFiles() != before {
		t.Fatal("a refused grant changed grants.enc or its counter")
	}
}

// S6: --from-prompt-token redeems only a token issued for exactly all_projects;
// a token for project or once does not (and is burned).
func TestGrantAllProjectsWithAPromptToken(t *testing.T) {
	w := apWorld(t, "--binaries", "gh")
	asTerminal(t, false)
	w.inRepo()
	id := w.recordID("A_KEY")

	for _, other := range []grants.Scope{grants.ScopeProject, grants.ScopeOnce} {
		wrong := w.issueTokenFor("A_KEY", "global", id, other, "", 0)
		code, out, errs := w.run("", "grant", "A_KEY", "--global", "--scope", "all_projects", "--from-prompt-token", wrong)
		if code != exitcode.Refusal || out != "" || errs != "error: "+msgNotModel+"\n" || strings.Contains(w.grantsState(), "all_projects") {
			t.Fatalf("a %s token: code=%d out=%q err=%q", other, code, out, errs)
		}
	}

	tok := w.issueTokenFor("A_KEY", "global", id, grants.ScopeAllProjects, "", 0)
	code, out, errs := w.run("", "grant", "A_KEY", "--global", "--scope", "all_projects", "--from-prompt-token", tok)
	if code != exitcode.OK || out != "granted A_KEY (global): all_projects, until revoked\n" || errs != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	if got := w.records("--event", "grant"); len(got) != 1 || got[0].Detail != "prompt token" || got[0].Scope != "all_projects" {
		t.Fatalf("audit: %+v", got)
	}
	if strings.Contains(w.auditText(), tok) {
		t.Fatal("the token reached the audit log")
	}
}

// S6: set --grant all_projects, with a token (--stdin) and interactively.
func TestSetGrantAllProjects(t *testing.T) {
	pinClock(t)
	asTerminal(t, false)
	w := newWorld(t)
	w.inRepo()

	tok := w.issueToken("NEW_KEY", "global", grants.ScopeAllProjects, "")
	code, out, errs := w.run(fxVal+"\n", "set", "NEW_KEY", "--global", "--stdin", "--grant", "all_projects", "--from-prompt-token", tok)
	if want := "stored NEW_KEY (global)\ngranted NEW_KEY (global): all_projects, until revoked\n"; code != 0 || out != want || errs != apWarning("NEW_KEY") {
		t.Fatalf("stdin: code=%d out=%q err=%q", code, out, errs)
	}

	// Interactively the value is asked, then the same confirmation as grant.
	f := withBackend(t, answers(val(fxVal+"_ask"), yes()))
	code, out, errs = w.run("", "set", "ASK_KEY", "--global", "--grant", "all_projects")
	if want := "stored ASK_KEY (global)\ngranted ASK_KEY (global): all_projects, until revoked\n"; code != 0 || out != want {
		t.Fatalf("interactive: code=%d out=%q err=%q", code, out, errs)
	}
	if errs != apWarning("ASK_KEY") || len(f.Calls) != 2 {
		t.Fatalf("interactive stderr=%q calls=%d", errs, len(f.Calls))
	}
	// A declined confirmation stores nothing.
	f = withBackend(t, answers(val(fxVal+"_no"), no()))
	before := w.snapshot()
	code, out, errs = w.run("", "set", "NO_KEY", "--global", "--grant", "all_projects")
	if code != exitcode.Refusal || out != "" || !strings.HasSuffix(errs, "error: "+msgDeclined+"\n") || w.snapshot() != before {
		t.Fatalf("declined: code=%d out=%q err=%q", code, out, errs)
	}

	// Refused before the value is asked: outside a repository, and for a project secret.
	w.outRepo()
	f = withBackend(t, answers())
	guard := w.grantFiles()
	code, out, errs = w.run("", "set", "OUT_KEY", "--grant", "all_projects")
	if code != exitcode.Refusal || out != "" || errs != "error: "+apNeedsRepo+"\n" || len(f.Calls) != 0 {
		t.Fatalf("outside: code=%d out=%q err=%q calls=%d", code, out, errs, len(f.Calls))
	}
	w.inRepo()
	code, out, errs = w.run("", "set", "PRJ_KEY", "--project", "--grant", "all_projects")
	if code != exitcode.Refusal || out != "" || errs != "error: "+apGlobalOnly+"\n" || len(f.Calls) != 0 {
		t.Fatalf("project: code=%d out=%q err=%q calls=%d", code, out, errs, len(f.Calls))
	}
	if w.grantFiles() != guard {
		t.Fatal("a refused set changed the grants")
	}
	noFixtures(t, "set output", out+errs+w.auditText())
}

// S4: exec accepts it in any repository, with or without --session, and does
// not spend a once grant of the same secret.
func TestExecAcceptsAnAllProjectsGrant(t *testing.T) {
	w := apWorld(t)
	w.grantAllProjects("A_KEY")
	other := w.mkRepo("blog")
	nested := filepath.Join(w.repo, "vendor", "lib")
	if err := os.MkdirAll(filepath.Join(nested, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(other, "pkg")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{w.repo, other, nested, sub} {
		t.Chdir(dir)
		for _, session := range []string{"", sessA} {
			run := child(t, "leaks", "A_KEY", 0)
			code, out, errs := w.run("", append([]string{"--json"}, execArgs(session, []string{"A_KEY"}, run)...)...)
			if code != exitcode.OK || errs != "" || !strings.Contains(out, `"ok":true`) {
				t.Fatalf("%s session=%q: code=%d out=%q err=%q", dir, session, code, out, errs)
			}
			noFixtures(t, "exec output", out+errs)
		}
	}
	noFixtures(t, "audit", w.auditText())

	// Covered by all_projects, a once grant of the same secret stays unspent.
	w.outRepo()
	w.mustRun("y\n", "--session", sessA, "grant", "A_KEY", "--global", "--scope", "once")
	t.Chdir(w.repo)
	run := child(t, "mark", marker(t), 0)
	w.mustRun("", execArgs(sessA, []string{"A_KEY"}, run)...)
	var l struct{ Grants []struct{ Scope string } }
	if err := json.Unmarshal([]byte(w.grantsState()), &l); err != nil || len(l.Grants) != 2 {
		t.Fatalf("the once grant was spent by an all_projects use: %v %+v", err, l)
	}
}

// S4: outside a repository it does not cover, and exec says why; the same
// words reach the user and the agent, in the CLI and in the broker.
func TestExecOutsideARepositoryWithAnAllProjectsGrant(t *testing.T) {
	w := apWorld(t)
	w.grantAllProjects("A_KEY")
	w.outRepo()
	rf := refusal.New(refusal.GrantRequired, "A_KEY").WithMessage("A_KEY" + apNoRepoMsg).WithHint(refusal.HintGrantNotApplying)
	w.wantRefusalIs(rf, execArgs("", []string{"A_KEY"}, "true")...)
	w.wantRefusalIs(rf, execArgs(sessA, []string{"A_KEY"}, "true")...)

	code, m, _ := w.broker("exec", envelope("exec", w.outside, `"command":"true","secrets":[{"name":"TOKEN","from":"A_KEY"}]`))
	if code != exitcode.Refusal || refusalType(m) != "grant_required" || refusalMessage(m) != "A_KEY"+apNoRepoMsg {
		t.Fatalf("broker exec: code=%d m=%v", code, m)
	}
	if got := m["refusal"].(map[string]any)["hint"]; got != refusal.HintGrantNotApplying {
		t.Fatalf("hint=%v", got)
	}
	code, m, _ = w.check(w.outside, "A_KEY")
	if code != exitcode.Refusal || refusalMessage(m) != "A_KEY"+apNoRepoMsg {
		t.Fatalf("check: code=%d m=%v", code, m)
	}
}

// S4: a paused repository keeps its own message and hint, not the one of "outside".
func TestAllProjectsGrantInAPausedRepositoryKeepsThePausedMessage(t *testing.T) {
	pinClock(t)
	asTerminal(t, true)
	w := newWorld(t)
	w.setOrigin(originA)
	w.inRepo()
	w.mustRun(xp+"\n", "set", "P_KEY", "--project", "--stdin")
	w.mustRun(xg+"\n", "set", "A_KEY", "--global", "--stdin")
	w.mustRun("y\n", "grant", "A_KEY", "--global", "--scope", "all_projects")
	w.setOrigin(originB)

	paused := pausedRefusal("A_KEY")
	w.wantRefusalIs(paused, execArgs("", []string{"A_KEY"}, "true")...)
	if code, m, _ := w.check(w.repo, "A_KEY"); code != exitcode.Refusal || refusalMessage(m) != paused.Message {
		t.Fatalf("check: code=%d m=%v", code, m)
	}
	e, out := w.listRaw(w.repo, "A_KEY")
	if e["grant"] != nil || e["grant_note"] != notePaused {
		t.Fatalf("list: %s", out)
	}
	// Elsewhere the pause is not in the way, and outside a repository it is the other message.
	other := w.mkRepo("blog")
	if e, out := w.listRaw(other, "A_KEY"); e["grant"] == nil {
		t.Fatalf("list in another repository: %s", out)
	}

	// Accepting the new origin lifts it.
	withBackend(t, answers(yes()))
	w.mustRun("", "accept-origin")
	if code, _, errs := w.run("", execArgs("", []string{"A_KEY"}, child(t, "mark", marker(t), 0))...); code != 0 {
		t.Fatalf("exec after accept-origin: code=%d err=%q", code, errs)
	}
}

// S4: list says the same as exec: the grant where it applies, null and the note where not.
func TestListShowsAnAllProjectsGrantWhereItApplies(t *testing.T) {
	w := apWorld(t)
	w.grantAllProjects("A_KEY")
	other := w.mkRepo("blog")
	nested := filepath.Join(w.repo, "vendor", "lib")
	if err := os.MkdirAll(filepath.Join(nested, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	sub := filepath.Join(w.repo, "pkg")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	for _, dir := range []string{w.repo, other, nested, sub} {
		e, out := w.listRaw(dir, "A_KEY")
		g, _ := e["grant"].(map[string]any)
		if _, hasExpiry := g["expires_at"]; g["scope"] != "all_projects" || g["expires_at"] != nil || !hasExpiry {
			t.Fatalf("%s: grant=%v (%s)", dir, e["grant"], out)
		}
		for k := range g {
			if k != "scope" && k != "expires_at" {
				t.Fatalf("%s: the grant carries %q (a root or a session?): %s", dir, k, out)
			}
		}
		if _, has := e["grant_note"]; has {
			t.Fatalf("an applicable grant carries a note: %s", out)
		}
	}
	e, out := w.listRaw(w.outside, "A_KEY")
	if e["grant"] != nil || !strings.Contains(out, `"grant":null`) || e["grant_note"] != apNoRepoNote {
		t.Fatalf("outside: %s", out)
	}
	noFixtures(t, "list", out)
}

// S4: Lookup ranks project over all_projects, and a project grant for another
// directory still explains itself outside a repository.
func TestProjectGrantStillWinsOverAnAllProjectsGrant(t *testing.T) {
	w := apWorld(t)
	w.inRepo()
	w.mustRun("y\n", "grant", "A_KEY", "--global", "--scope", "project")
	w.mustRun("y\n", "grant", "A_KEY", "--global", "--scope", "all_projects")
	w.outRepo()
	if e, out := w.listRaw(w.repo, "A_KEY"); e["grant"].(map[string]any)["scope"] != "project" {
		t.Fatalf("in the repository the project grant ranks first: %s", out)
	}
	if e, out := w.listRaw(w.mkRepo("blog"), "A_KEY"); e["grant"].(map[string]any)["scope"] != "all_projects" {
		t.Fatalf("in another repository: %s", out)
	}
	// Outside a repository the project grant of another directory is the reason given.
	e, out := w.listRaw(w.outside, "A_KEY")
	if e["grant"] != nil || e["grant_note"] != noteOtherDir {
		t.Fatalf("outside: %s", out)
	}
	w.wantRefusalIs(refusal.New(refusal.GrantRequired, "A_KEY").WithMessage("A_KEY has a project grant for another directory; call secret_request").WithHint(refusal.HintGrantNotApplying),
		execArgs("", []string{"A_KEY"}, "true")...)
}

// S5: revoke NAME and --all remove it; --session-only does not (it has no session).
func TestRevokeAndAllProjectsGrants(t *testing.T) {
	w := apWorld(t)
	w.grantAllProjects("A_KEY")
	count := func() int {
		t.Helper()
		var l struct{ Grants []json.RawMessage }
		if err := json.Unmarshal([]byte(w.grantsState()), &l); err != nil {
			t.Fatal(err)
		}
		return len(l.Grants)
	}
	if code, out, _ := w.run("", "--session", sessA, "revoke", "--session-only"); code != 0 || out != "revoked 0 grants\n" || count() != 1 {
		t.Fatalf("--session-only: code=%d out=%q", code, out)
	}
	if code, out, _ := w.run("", "revoke", "A_KEY"); code != 0 || out != "revoked 1 grant\n" || count() != 0 {
		t.Fatalf("by name: code=%d out=%q", code, out)
	}
	w.grantAllProjects("A_KEY")
	if code, out, _ := w.run("", "revoke", "--all"); code != 0 || out != "revoked 1 grant\n" || count() != 0 {
		t.Fatalf("--all: code=%d out=%q", code, out)
	}
	// Revoked, it covers nothing.
	w.inRepo()
	w.wantRefusal(refusal.GrantRequired, "A_KEY", execArgs(sessA, []string{"A_KEY"}, "true")...)
}

// S5: replacing the value drops the grant and the new record does not inherit it.
func TestReplacingTheValueDropsAnAllProjectsGrant(t *testing.T) {
	w := apWorld(t)
	w.grantAllProjects("A_KEY")
	w.mustRun(xg+"2\n", "set", "A_KEY", "--global", "--stdin")
	if got := w.grantsState(); !strings.Contains(got, `"grants":[]`) {
		t.Fatalf("grants after a replace: %s", got)
	}
	e, out := w.listRaw(w.repo, "A_KEY")
	if e["grant"] != nil {
		t.Fatalf("list: %s", out)
	}
}

// PRESERVE: what the CLI said about the other scopes before all_projects.
func TestAllProjectsLeavesTheOtherScopesAsTheyWere(t *testing.T) {
	w := apWorld(t)
	w.inRepo()
	for _, scope := range []string{"once"} {
		code, out, errs := w.run("y\n", "--session", sessA, "grant", "A_KEY", "--global", "--scope", scope, "--ttl", "5m")
		if code != exitcode.Usage || out != "" || errs != usageErr("--ttl applies to the session and project scopes only") {
			t.Fatalf("%s: code=%d out=%q err=%q", scope, code, out, errs)
		}
	}
	// The message of an unknown scope names the scopes the user may type.
	code, _, errs := w.run("y\n", "--session", sessA, "grant", "A_KEY", "--scope", "forever")
	if code != exitcode.Usage || errs != usageErr("invalid scope: must be once, session, project or all_projects") {
		t.Fatalf("unknown scope: code=%d err=%q", code, errs)
	}
	// prompt --scopes (host plumbing) does not accept it.
	code, _, errs = w.run("", "--session", sessA, "prompt", "--name", "A_KEY", "--reason", "run it", "--scopes", "all_projects")
	if code != exitcode.Usage || errs != usageErr("invalid --scopes: must be once, session or project") {
		t.Fatalf("prompt --scopes: code=%d err=%q", code, errs)
	}
	// A project grant still binds one repository and nothing else.
	w.mustRun("y\n", "grant", "A_KEY", "--global", "--scope", "project")
	nested := filepath.Join(w.repo, "vendor", "lib")
	if err := os.MkdirAll(filepath.Join(nested, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Chdir(nested)
	w.wantRefusalIs(refusal.New(refusal.GrantRequired, "A_KEY").WithMessage("A_KEY has a project grant for another directory; call secret_request").WithHint(refusal.HintGrantNotApplying),
		execArgs("", []string{"A_KEY"}, "true")...)
}
