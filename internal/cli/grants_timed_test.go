package cli

import (
	"strings"
	"testing"
	"time"

	"github.com/qbitdevz/qbit-vault/internal/audit"
	"github.com/qbitdevz/qbit-vault/internal/exitcode"
	"github.com/qbitdevz/qbit-vault/internal/grants"
	"github.com/qbitdevz/qbit-vault/internal/prompt/i18n"
	"github.com/qbitdevz/qbit-vault/internal/refusal"
)

func timedWorld(t *testing.T) (*world, func(time.Time)) {
	t.Helper()
	at := pinClock(t)
	asTerminal(t, true)
	w := newWorld(t)
	w.mustRun(fxVal, "set", "A_KEY", "--global", "--stdin")
	w.inRepo()
	return w, at
}

// S4: the expiry is stored, shown, audited and enforced, and use never moves it.
func TestGrantProjectWithTTL(t *testing.T) {
	w, at := timedWorld(t)
	code, out, errs := w.run("y\n", "grant", "A_KEY", "--scope", "project", "--ttl", "12h")
	wantErr := grantPrompt("A_KEY", "global", "this project", "project, expires in 12h")
	if code != exitcode.OK || out != "granted A_KEY (global): project, until 2026-11-04T00:00:00Z\n" || errs != wantErr {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	row := func(remaining string) string {
		return `{"ok":true,"grants":[{"name":"A_KEY","layer":"global","project":null,"scope":"project","session":null,"expires_at":"2026-11-04T00:00:00Z","remaining":"` + remaining + `"}]}` + "\n"
	}
	if got := w.grantsState(); got != row("12h0m0s") {
		t.Fatalf("grants: %s", got)
	}
	if got := w.mustRun("", "grants"); !strings.Contains(got, "2026-11-04T00:00:00Z  12h0m0s") {
		t.Fatalf("grants table: %q", got)
	}
	rec := w.auditEvents(audit.EventGrant)
	if len(rec) != 1 || rec[0].Scope != "project" || rec[0].ExpiresAt != "2026-11-04T00:00:00Z" {
		t.Fatalf("audit: %+v", rec)
	}

	at(gt0.Add(11 * time.Hour))
	w.mustRun("", execArgs("", []string{"A_KEY"}, "true")...)
	if got := w.grantsState(); got != row("1h0m0s") {
		t.Fatalf("use moved the expiry: %s", got)
	}
	other := w.mkRepo("other-repo")
	t.Chdir(other)
	code, out, errs = w.run("", execArgs("", []string{"A_KEY"}, "true")...)
	if code != exitcode.Refusal || out != "" || errs != "error: A_KEY has a project grant for another directory; call secret_request\n" {
		t.Fatalf("other repository: code=%d out=%q err=%q", code, out, errs)
	}

	w.inRepo()
	at(gt0.Add(12 * time.Hour))
	code, out, errs = w.run("", execArgs("", []string{"A_KEY"}, "true")...)
	if code != exitcode.Refusal || out != "" || errs != "error: A_KEY has no project grant; a once or session grant needs --session <host>:<id>\n" {
		t.Fatalf("expired: code=%d out=%q err=%q", code, out, errs)
	}
	if got := w.grantsState(); !strings.Contains(got, `"grants":[]`) {
		t.Fatalf("expired grant listed: %s", got)
	}
}

func TestGrantProjectTTLBoundsAndRevoke(t *testing.T) {
	w, _ := timedWorld(t)
	before := w.grantsState()
	for _, ttl := range []string{"59s", "25h", "0s", "-1m"} {
		code, out, errs := w.run("y\n", "grant", "A_KEY", "--scope", "project", "--ttl", ttl)
		if code != exitcode.Usage || out != "" || errs != usageErr(ttlHelp) || w.grantsState() != before {
			t.Fatalf("--ttl %s: code=%d out=%q err=%q", ttl, code, out, errs)
		}
	}
	for ttl, until := range map[string]string{"1m": "2026-11-03T12:01:00Z", "24h": "2026-11-04T12:00:00Z"} {
		code, out, errs := w.run("y\n", "grant", "A_KEY", "--scope", "project", "--ttl", ttl)
		if code != exitcode.OK || out != "granted A_KEY (global): project, until "+until+"\n" {
			t.Fatalf("--ttl %s: code=%d out=%q err=%q", ttl, code, out, errs)
		}
	}
	if out := w.mustRun("", "revoke", "A_KEY"); out != "revoked 1 grant\n" || w.grantsState() != before {
		t.Fatalf("revoke: %q", out)
	}
	w.wantRefusal(refusal.GrantRequired, "A_KEY", execArgs(sessA, []string{"A_KEY"}, "true")...)
	if u := newGrant(&globals{}).Flags().Lookup("ttl").Usage; u != "session or project lifetime, 1m to 24h (session default 12h; a project grant without it lasts until revoked)" {
		t.Fatalf("--ttl help: %q", u)
	}
}

// S5: the latest explicit choice replaces the previous project grant.
func TestGrantProjectReplacesTimedAndUnlimited(t *testing.T) {
	w, _ := timedWorld(t)
	const head = `{"ok":true,"grants":[{"name":"A_KEY","layer":"global","project":null,"scope":"project","session":null,`
	unlimited := head + `"expires_at":null,"remaining":null}]}` + "\n"
	timed := head + `"expires_at":"2026-11-03T13:00:00Z","remaining":"1h0m0s"}]}` + "\n"
	for i, step := range []struct {
		flags []string
		want  string
	}{{nil, unlimited}, {[]string{"--ttl", "1h"}, timed}, {nil, unlimited}} {
		w.mustRun("y\n", append([]string{"grant", "A_KEY", "--scope", "project"}, step.flags...)...)
		if got := w.grantsState(); got != step.want {
			t.Fatalf("step %d: %s", i, got)
		}
	}
}

// S4: the approved TTL is bound to the prompt token.
func TestGrantProjectTokenBindsTTL(t *testing.T) {
	pinClock(t)
	asTerminal(t, false)
	w := newWorld(t)
	w.inRepo()
	w.mustRun(fxVal, "set", "DB_URL", "--project", "--stdin")
	layer := grants.ProjectLayer(w.root)
	before := w.grantsState()
	for _, tc := range []struct {
		bound time.Duration
		flags []string
	}{{time.Hour, nil}, {time.Hour, []string{"--ttl", "12h"}}, {0, []string{"--ttl", "12h"}}} {
		tok := w.issueTokenFor("DB_URL", layer, "", grants.ScopeProject, "", tc.bound)
		code, out, errs := w.run("", append([]string{"grant", "DB_URL", "--scope", "project", "--from-prompt-token", tok}, tc.flags...)...)
		if code != exitcode.Refusal || out != "" || errs != "error: "+msgNotModel+"\n" || w.grantsState() != before {
			t.Fatalf("%v: code=%d out=%q err=%q", tc, code, out, errs)
		}
	}
	tok := w.issueTokenFor("DB_URL", layer, "", grants.ScopeProject, "", time.Hour)
	code, out, errs := w.run("", "grant", "DB_URL", "--scope", "project", "--ttl", "1h", "--from-prompt-token", tok)
	if code != exitcode.OK || out != "granted DB_URL (project shop-api): project, until 2026-11-03T13:00:00Z\n" || errs != "" {
		t.Fatalf("matching ttl: code=%d out=%q err=%q", code, out, errs)
	}
}

func TestTimedProjectGrantQuestionNamesTheExpiry(t *testing.T) {
	w, _ := timedWorld(t)
	for _, tc := range []struct {
		env  map[string]string
		ttl  []string
		want string
	}{
		{nil, []string{"--ttl", "12h"}, "Grant A_KEY (all projects) to this project, scope project, expires in 12h?"},
		{nil, []string{"--ttl", "90m"}, "Grant A_KEY (all projects) to this project, scope project, expires in 1h30m?"},
		{map[string]string{i18n.EnvLocale: "es"}, []string{"--ttl", "12h"}, "¿Conceder A_KEY (todos los proyectos) a este proyecto, con alcance (scope) project, vence en 12h?"},
		{nil, nil, "Grant A_KEY (all projects) to this project, scope project?"},
	} {
		f := withBackend(t, answers(no()))
		w.runEnv(tc.env, "", append([]string{"grant", "A_KEY", "--scope", "project"}, tc.ttl...)...)
		if len(f.Calls) != 1 || f.Calls[0].Q != tc.want {
			t.Errorf("%v: calls=%+v", tc.ttl, f.Calls)
		}
	}
	if got := w.grantsState(); !strings.Contains(got, `"grants":[]`) {
		t.Fatalf("a declined grant was stored: %s", got)
	}
}
