package cli

import (
	"strings"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/exitcode"
	"github.com/qbitdevz/qbit-vault/internal/prompt/i18n"
)

// The agent's dialogs and the interactive set menu offer "always in all
// projects" (odd/tasks/all-projects-grant.md S7, S14, L5): only for a global,
// non-sensitive record with a binaries allowlist, in a repository whose
// project layer is not paused. Everywhere else the dialog is byte-identical to
// the one the three older scopes made.

const (
	apOnceEN    = "Once: only the next command"
	apProjectEN = "Always: in this project, until you revoke it"
	apAllEN     = "Always: in all projects, until you revoke it"
	apDenyEN    = "Don't allow"
	apOnceES    = "Una vez (once): solo el siguiente comando"
	apProjectES = "Siempre (project): en este proyecto, hasta que lo revoques"
	apAllES     = "Siempre (all_projects): en todos los proyectos, hasta que lo revoques"
	apDenyES    = "No permitir"

	apReplOnceEN    = "Replace, allow once"
	apReplProjEN    = "Replace, always in this repository (other projects ask once)"
	apReplAllEN     = "Replace, always in all projects"
	apReplAskEN     = "Replace, but ask me before each use"
	apReplNoEN      = "Don't replace"
	apReplOnceES    = "Reemplazar y permitir una vez (once)"
	apReplProjES    = "Reemplazar y permitir siempre en este repositorio (otros proyectos preguntan una vez)"
	apReplAllES     = "Reemplazar y permitir siempre en todos los proyectos (all_projects)"
	apReplAskES     = "Reemplazar, pero preguntarme antes de cada uso"
	apReplNoES      = "No reemplazar"
	apReplTimedES   = "Reemplazar y permitir 12 horas en este repositorio (otros proyectos preguntan una vez)"
	apSaveOnlyEN    = "Save it, don't allow yet"
	apBinariesFlag  = "--binaries"
	apBinariesValue = "gh"
)

func opts(o ...string) string { return strings.Join(o, "|") }

// dialogWorld has a global A (TESTSECRET value) with the given set flags.
func dialogWorld(t *testing.T, flags ...string) *world {
	t.Helper()
	pinClock(t)
	w := newWorld(t)
	w.mustRun("TESTSECRET_dlg\n", append([]string{"set", "A", "--global", "--stdin"}, flags...)...)
	return w
}

// S7: request in a repository, global non-sensitive record with binaries.
func TestRequestOffersAllProjectsBetweenProjectAndDeny(t *testing.T) {
	w := dialogWorld(t, apBinariesFlag, apBinariesValue)
	f := withBackend(t, answers(pick(3)))
	code, m, out := w.broker("request", reqFor(w.repo, ""))
	if code != exitcode.OK || m["grant"].(map[string]any)["scope"] != "all_projects" {
		t.Fatalf("code=%d out=%s", code, out)
	}
	c := f.Calls[0]
	if got, want := opts(c.Options...), opts(apOnceEN, apTimedEN, apProjectEN, apAllEN, apDenyEN); got != want || c.Default != 0 {
		t.Fatalf("options=%q default=%d", c.Options, c.Default)
	}
	// The grant covers every repository on the device, not outside one.
	for _, dir := range []string{w.repo, w.mkRepo("blog")} {
		e, raw := w.listRaw(dir, "A")
		g, _ := e["grant"].(map[string]any)
		if g == nil || g["scope"] != "all_projects" || g["expires_at"] != nil {
			t.Fatalf("list in %s: %s", dir, raw)
		}
	}
	if e, raw := w.listRaw(w.outside, "A"); e["grant"] != nil {
		t.Fatalf("outside a repository: %s", raw)
	}
	if !w.auditHas(`"event":"grant"`) || !w.auditHas(`"scope":"all_projects"`) || w.auditHas(`"project_root"`) {
		t.Fatalf("audit: %s", w.auditText())
	}
	noFixtures(t, "request dialog", c.Q+opts(c.Options...)+out+w.auditText())
}

// The new option is never preselected, whatever the agent suggests; once is.
func TestRequestAllProjectsIsNeverPreselected(t *testing.T) {
	w := dialogWorld(t, apBinariesFlag, apBinariesValue)
	for _, suggested := range []string{"", `,"suggested_scope":"project"`, `,"suggested_scope":"session"`, `,"suggested_scope":"all_projects"`} {
		f := withBackend(t, answers(pick(0)))
		if code, m, _ := w.broker("request", reqFor(w.repo, suggested)); code != exitcode.OK {
			t.Fatalf("%q: code=%d m=%v", suggested, code, m)
		}
		if c := f.Calls[0]; c.Default != 0 || len(c.Options) != 5 {
			t.Fatalf("%q: options=%q default=%d", suggested, c.Options, c.Default)
		}
	}
}

// S7: each condition that is missing leaves today's dialog, byte for byte.
func TestRequestWithoutAllProjectsIsTheOldDialog(t *testing.T) {
	today := opts(apOnceEN, apTimedEN, apProjectEN, apDenyEN)
	for _, tc := range []struct {
		name  string
		setup func(w *world)
		cwd   func(w *world) string
		want  string
	}{
		{"no binaries allowlist", func(w *world) { w.mustRun("TESTSECRET_a\n", "set", "A", "--global", "--stdin") },
			func(w *world) string { return w.repo }, today},
		{"sensitive record", func(w *world) {
			w.mustRun("TESTSECRET_a\n", "set", "A", "--global", "--stdin", "--sensitive", apBinariesFlag, apBinariesValue)
		}, func(w *world) string { return w.repo }, opts(apOnceEN, apDenyEN)},
		{"project record", func(w *world) {
			w.inRepo()
			w.mustRun("TESTSECRET_a\n", "set", "A", "--project", "--stdin", apBinariesFlag, apBinariesValue)
			w.outRepo()
		}, func(w *world) string { return w.repo }, today},
		{"outside a repository", func(w *world) {
			w.mustRun("TESTSECRET_a\n", "set", "A", "--global", "--stdin", apBinariesFlag, apBinariesValue)
		}, func(w *world) string { return w.outside }, opts(apOnceEN, "Session: until the agent restarts (max 12h)", apDenyEN)},
		{"paused repository", func(w *world) {
			w.setOrigin(originA)
			w.inRepo()
			w.mustRun("TESTSECRET_p\n", "set", "P_KEY", "--project", "--stdin")
			w.mustRun("TESTSECRET_a\n", "set", "A", "--global", "--stdin", apBinariesFlag, apBinariesValue)
			w.outRepo()
			w.setOrigin(originB)
		}, func(w *world) string { return w.repo }, today},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pinClock(t)
			w := newWorld(t)
			tc.setup(w)
			f := withBackend(t, answers(pick(0)))
			code, m, out := w.broker("request", reqFor(tc.cwd(w), ""))
			if code != exitcode.OK || len(f.Calls) != 1 {
				t.Fatalf("code=%d m=%v calls=%d", code, m, len(f.Calls))
			}
			if c := f.Calls[0]; opts(c.Options...) != tc.want || c.Default != 0 {
				t.Fatalf("options=%q default=%d, want %q", c.Options, c.Default, tc.want)
			}
			noFixtures(t, "request", out+w.auditText())
		})
	}
}

// A new secret has no allowlist, and a form of several secrets offers the
// scope only when every one of them qualifies.
func TestRequestAllProjectsNeedsEveryFieldToQualify(t *testing.T) {
	w := dialogWorld(t, apBinariesFlag, apBinariesValue)
	w.mustRun("TESTSECRET_b\n", "set", "B", "--global", "--stdin")
	two := func(second string) string {
		return envelope("request", w.repo, `"fields":[{"name":"A"},{"name":"`+second+`"}],"reason":"`+reqReason+`"`)
	}
	f := withBackend(t, answers(pick(0)))
	if code, m, _ := w.broker("request", two("B")); code != exitcode.OK {
		t.Fatalf("code=%d m=%v", code, m)
	}
	if got := opts(f.Calls[0].Options...); got != opts(apOnceEN, apTimedEN, apProjectEN, apDenyEN) {
		t.Fatalf("one field without binaries: options=%q", got)
	}
	w.mustRun("TESTSECRET_c\n", "set", "C", "--global", "--stdin", apBinariesFlag, apBinariesValue)
	f = withBackend(t, answers(pick(3)))
	code, m, _ := w.broker("request", two("C"))
	if code != exitcode.OK || m["grant"].(map[string]any)["scope"] != "all_projects" {
		t.Fatalf("code=%d m=%v", code, m)
	}
	if got := opts(f.Calls[0].Options...); got != opts(apOnceEN, apTimedEN, apProjectEN, apAllEN, apDenyEN) {
		t.Fatalf("both with binaries: options=%q", got)
	}
	for _, n := range []string{"A", "C"} {
		if e, raw := w.listRaw(w.mkRepo("blog"), n); e["grant"] == nil {
			t.Fatalf("%s: %s", n, raw)
		}
	}
}

// A secret the agent asks for by a new name never has a allowlist yet.
func TestRequestNewSecretNeverOffersAllProjects(t *testing.T) {
	w := newWorld(t)
	f := withBackend(t, answers(pick(0), val("TESTSECRET_new"), pick(0)))
	if code, m, _ := w.broker("request", reqFor(w.repo, `,"suggested_layer":"global"`)); code != exitcode.OK {
		t.Fatalf("code=%d m=%v", code, m)
	}
	last := f.Calls[len(f.Calls)-1]
	if opts(last.Options...) != opts(apOnceEN, apTimedEN, apProjectEN, apDenyEN) {
		t.Fatalf("options=%q", last.Options)
	}
}

// S7 in Spanish: the strings of the catalog, the grant of the English one.
func TestRequestAllProjectsInSpanish(t *testing.T) {
	w := dialogWorld(t, apBinariesFlag, apBinariesValue)
	f := withBackend(t, answers(pick(3)))
	code, m, out := w.broker("request", reqEsFor(w.repo, `,"locale":"es"`))
	if code != exitcode.OK || m["grant"].(map[string]any)["scope"] != "all_projects" {
		t.Fatalf("code=%d out=%s", code, out)
	}
	if got := opts(f.Calls[0].Options...); got != opts(apOnceES, apTimedES, apProjectES, apAllES, apDenyES) {
		t.Fatalf("options=%q", f.Calls[0].Options)
	}
	noFixtures(t, "request", out+w.auditText())
}

// S7, replace: the option sits after the project one, before "ask me".
func TestManageReplaceOffersAllProjects(t *testing.T) {
	for _, tc := range []struct {
		locale string
		want   string
	}{
		{"en", opts(apReplOnceEN, apReplTimedEN, apReplProjEN, apReplAllEN, apReplAskEN, apReplNoEN)},
		{"es", opts(apReplOnceES, apReplTimedES, apReplProjES, apReplAllES, apReplAskES, apReplNoES)},
	} {
		w := dialogWorld(t, apBinariesFlag, apBinariesValue)
		f := withBackend(t, answers(pick(3), val("TESTSECRET_new")))
		code, m, out := w.broker("manage", manageReq(w.repo, `"action":"replace","name":"A","layer":"global","locale":"`+tc.locale+`"`))
		if code != exitcode.OK {
			t.Fatalf("%s: code=%d m=%v", tc.locale, code, m)
		}
		if c := f.Calls[0]; opts(c.Options...) != tc.want || c.Default != 0 {
			t.Fatalf("%s: options=%q default=%d", tc.locale, c.Options, c.Default)
		}
		if w.value("A") != "TESTSECRET_new" {
			t.Fatalf("%s: not replaced", tc.locale)
		}
		// The new record has the permission in every repository.
		for _, dir := range []string{w.repo, w.mkRepo("blog")} {
			if e, raw := w.listRaw(dir, "A"); e["grant"] == nil || e["grant"].(map[string]any)["scope"] != "all_projects" {
				t.Fatalf("%s: list in %s: %s", tc.locale, dir, raw)
			}
		}
		if !w.auditHas(`"event":"manage"`) || !w.auditHas(`"scope":"all_projects"`) {
			t.Fatalf("audit: %s", w.auditText())
		}
		noFixtures(t, "replace", out+w.auditText()+f.Calls[0].Q)
	}
}

// S7, replace: without any of the conditions the dialog is today's.
func TestManageReplaceWithoutAllProjectsIsTheOldDialog(t *testing.T) {
	old := opts(apReplOnceEN, apReplTimedEN, apReplProjEN, apReplAskEN, apReplNoEN)
	for _, tc := range []struct {
		name  string
		setup func(w *world)
		cwd   func(w *world) string
		want  string
	}{
		{"no binaries allowlist", func(w *world) { w.mustRun("TESTSECRET_a\n", "set", "A", "--global", "--stdin") },
			func(w *world) string { return w.repo }, old},
		{"sensitive record", func(w *world) {
			w.mustRun("TESTSECRET_a\n", "set", "A", "--global", "--stdin", "--sensitive", apBinariesFlag, apBinariesValue)
		}, func(w *world) string { return w.repo }, opts(apReplOnceEN, apReplAskEN, apReplNoEN)},
		{"outside a repository", func(w *world) {
			w.mustRun("TESTSECRET_a\n", "set", "A", "--global", "--stdin", apBinariesFlag, apBinariesValue)
		}, func(w *world) string { return w.outside },
			opts(apReplOnceEN, "Replace, allow for this session (max 12h)", apReplAskEN, apReplNoEN)},
		{"project record", func(w *world) {
			w.inRepo()
			w.mustRun("TESTSECRET_a\n", "set", "A", "--project", "--stdin", apBinariesFlag, apBinariesValue)
			w.outRepo()
		}, func(w *world) string { return w.repo },
			opts(apReplOnceEN, "Replace, allow 12 hours in this project", "Replace, always in this project", apReplAskEN, apReplNoEN)},
	} {
		t.Run(tc.name, func(t *testing.T) {
			pinClock(t)
			w := newWorld(t)
			tc.setup(w)
			layer := "global"
			if tc.name == "project record" {
				layer = "project"
			}
			f := withBackend(t, answers(pick(0), val("TESTSECRET_new")))
			code, m, _ := w.broker("manage", manageReq(tc.cwd(w), `"action":"replace","name":"A","layer":"`+layer+`"`))
			if code != exitcode.OK {
				t.Fatalf("code=%d m=%v", code, m)
			}
			if c := f.Calls[0]; opts(c.Options...) != tc.want || c.Default != 0 {
				t.Fatalf("options=%q default=%d, want %q", c.Options, c.Default, tc.want)
			}
		})
	}
}

// L5: the interactive set menu offers it under the same conditions, and
// choosing it there is the confirmation (no second question).
func TestSetMenuOffersAllProjects(t *testing.T) {
	pinClock(t)
	w := newWorld(t)
	w.inRepo()
	f := withBackend(t, answers(val("TESTSECRET_menu"), pick(4)))
	code, out, errs := w.run("", "--session", sessA, "set", "A_KEY", "--global", apBinariesFlag, apBinariesValue, "--grant", "session")
	if want := "stored A_KEY (global)\ngranted A_KEY (global): all_projects, until revoked\n"; code != 0 || out != want || errs != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	if len(f.Calls) != 2 {
		t.Fatalf("calls=%d", len(f.Calls))
	}
	m := f.Calls[1]
	wantOpts := []string{apOnceEN, "Session: until the agent restarts (max 12h)", apTimedEN, apProjectEN, apAllEN, apSaveOnlyEN}
	if opts(m.Options...) != opts(wantOpts...) || m.Default != 1 {
		t.Fatalf("options=%q default=%d", m.Options, m.Default)
	}
	if e, raw := w.listRaw(w.mkRepo("blog"), "A_KEY"); e["grant"] == nil || e["grant"].(map[string]any)["scope"] != "all_projects" {
		t.Fatalf("list: %s", raw)
	}
	noFixtures(t, "set", out+errs+m.Q+w.auditText())
}

// L5: the user's own --grant all_projects preselects the entry; without
// binaries the menu has none and the flag keeps working as in T3.
func TestSetMenuAllProjectsFlagAndMissingConditions(t *testing.T) {
	pinClock(t)
	w := newWorld(t)
	w.inRepo()
	f := withBackend(t, answers(val("TESTSECRET_menu2"), pick(4)))
	code, out, errs := w.run("", "--session", sessA, "set", "B_KEY", "--global", apBinariesFlag, apBinariesValue, "--grant", "all_projects")
	if want := "stored B_KEY (global)\ngranted B_KEY (global): all_projects, until revoked\n"; code != 0 || out != want || errs != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	if m := f.Calls[1]; m.Default != 4 || len(m.Options) != 6 {
		t.Fatalf("options=%q default=%d", m.Options, m.Default)
	}

	// No allowlist: the older menu, byte for byte.
	f = withBackend(t, answers(val("TESTSECRET_menu3"), pick(4)))
	code, out, errs = w.run("", "--session", sessA, "set", "C_KEY", "--global", "--grant", "project")
	if code != 0 || out != "stored C_KEY (global)\n" || errs != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	if m := f.Calls[1]; opts(m.Options...) != opts(apOnceEN, "Session: until the agent restarts (max 12h)", apTimedEN, apProjectEN, apSaveOnlyEN) || m.Default != 3 {
		t.Fatalf("options=%q default=%d", m.Options, m.Default)
	}
	// A sensitive secret never has it.
	f = withBackend(t, answers(val("TESTSECRET_menu4"), pick(1)))
	code, _, errs = w.run("", "--session", sessA, "set", "D", "--global", "--sensitive", apBinariesFlag, apBinariesValue, "--grant", "once")
	if code != 0 {
		t.Fatalf("code=%d err=%q", code, errs)
	}
	if m := f.Calls[1]; opts(m.Options...) != opts(apOnceEN, apSaveOnlyEN) {
		t.Fatalf("sensitive options=%q", m.Options)
	}
	// Outside a repository the flag is refused before anything is asked.
	w.outRepo()
	f = withBackend(t, answers())
	if code, _, errs = w.run("", "set", "E", "--global", apBinariesFlag, apBinariesValue, "--grant", "all_projects"); code != exitcode.Refusal || len(f.Calls) != 0 {
		t.Fatalf("outside: code=%d err=%q calls=%d", code, errs, len(f.Calls))
	}
}

// The same ES and EN catalog keys exist, with the same arguments (L38).
func TestAllProjectsCatalogKeys(t *testing.T) {
	for _, tc := range []struct{ tag, key, want string }{
		{"en", "scope.all_projects", apAllEN},
		{"en", "opt.replace_all_projects", apReplAllEN},
		{"es", "scope.all_projects", apAllES},
		{"es", "opt.replace_all_projects", apReplAllES},
	} {
		loc, ok := i18n.Match(tc.tag)
		if got := loc.T(tc.key); !ok || got != tc.want {
			t.Errorf("%s %s = %q, want %q", tc.tag, tc.key, got, tc.want)
		}
	}
}
