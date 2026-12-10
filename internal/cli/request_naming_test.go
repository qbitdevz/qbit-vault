package cli

import (
	"fmt"
	"strings"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/exitcode"
	"github.com/qbitdevz/qbit-vault/internal/prompt"
	"github.com/qbitdevz/qbit-vault/internal/prompt/i18n"
)

const (
	namingEN   = "This name does not follow the naming convention (SERVICE_INSTANCE_DATA, see docs/NAMING.md)."
	namingES   = "Este nombre no sigue la convención de nombres (SERVICIO_INSTANCIA_DATO, ver docs/NAMING.md)."
	namingWarn = "warning: " + namingEN + "\n"
)

// S9: the SAVE form of a new name that is not UPPER_SNAKE with two tokens adds
// the naming line, in the dialog's language.
func TestRequestFormWarnsAboutNonConformingNames(t *testing.T) {
	for _, name := range []string{"TOKEN", "DOKPLOY__URL", "DOKPLOY_URL_", "A"} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			f := withBackend(t, answers(val("TESTSECRET_nam_new"), pick(0)))
			code, _, out := w.broker("request", reqName(w.outside, name))
			if code != exitcode.OK {
				t.Fatalf("code=%d out=%s", code, out)
			}
			req := f.Calls[0].Request
			if f.Calls[0].Kind != "secret" || !req.OffConvention {
				t.Fatalf("form request=%+v", req)
			}
			if h := prompt.HeaderIn(i18n.En, req); !strings.Contains(h, "  Note:     "+namingEN+"\n") {
				t.Fatalf("EN form lacks the line:\n%s", h)
			}
			if h := prompt.HeaderIn(i18n.Es, req); !strings.Contains(h, namingES+"\n") {
				t.Fatalf("ES form lacks the line:\n%s", h)
			}
			noFixtures(t, "dialog calls", fmt.Sprintf("%+v", f.Calls)+out)
		})
	}
}

// Several new names: one line per name that does not follow the convention.
func TestRequestFormWarnsPerNonConformingName(t *testing.T) {
	w := newWorld(t)
	f := withBackend(t, answers(val("TESTSECRET_nam_1"), val("TESTSECRET_nam_2"), val("TESTSECRET_nam_3"), pick(0)))
	req := envelope("request", w.outside, `"fields":[{"name":"BAD__ONE"},{"name":"GOOD_NAME"},{"name":"BAD"}],"reason":"`+reqReason+`"`)
	if code, _, out := w.broker("request", req); code != exitcode.OK {
		t.Fatalf("code=%d out=%s", code, out)
	}
	var flags []bool
	for _, c := range f.Calls {
		if c.Kind == "secret" {
			flags = append(flags, c.Request.OffConvention)
		}
	}
	if fmt.Sprint(flags) != "[true false true]" {
		t.Fatalf("flags=%v calls=%+v", flags, f.Calls)
	}
}

// A conforming name: the form is the one it always was.
func TestRequestFormConformingNameIsUnchanged(t *testing.T) {
	w := newWorld(t)
	f := withBackend(t, answers(val("TESTSECRET_nam_new"), pick(0)))
	code, _, out := w.broker("request", reqName(w.outside, "DOKPLOY_TEC5DEV_URL"))
	if code != exitcode.OK {
		t.Fatalf("code=%d out=%s", code, out)
	}
	req := f.Calls[0].Request
	if req.OffConvention {
		t.Fatalf("request=%+v", req)
	}
	for _, loc := range []i18n.Locale{i18n.En, i18n.Es} {
		h := prompt.HeaderIn(loc, req)
		if strings.Contains(h, "naming") || strings.Contains(h, "convención") || strings.Contains(h, "docs/NAMING.md") {
			t.Fatalf("form changed:\n%s", h)
		}
	}
}

// A name that resolves gets the permission grid as today, never the line,
// even when it does not follow the convention.
func TestRequestExistingNonConformingNameGetsNoNamingLine(t *testing.T) {
	w := newWorld(t)
	w.mustRun("TESTSECRET_nam_a\n", "set", "LEGACY", "--global", "--stdin")
	f := withBackend(t, answers(pick(0)))
	code, _, out := w.broker("request", reqName(w.outside, "LEGACY"))
	if code != exitcode.OK || len(f.Calls) != 1 || f.Calls[0].Kind != "choose" {
		t.Fatalf("code=%d out=%s calls=%+v", code, out, f.Calls)
	}
	if strings.Contains(fmt.Sprintf("%+v", f.Calls), "NAMING") {
		t.Fatalf("grid mentions the convention: %+v", f.Calls)
	}
}

// `set` warns on stderr once the value is stored, never blocks, and the exit code is 0.
func TestSetWarnsAboutNonConformingName(t *testing.T) {
	for _, name := range []string{"TOKEN", "DOKPLOY__URL", "DOKPLOY_URL_", "A"} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			code, stdout, stderr := w.run("TESTSECRET_nam_set\n", "set", name, "--global", "--stdin")
			if code != exitcode.OK || stderr != namingWarn {
				t.Fatalf("code=%d stderr=%q", code, stderr)
			}
			noFixtures(t, "stdout and stderr", stdout+stderr)
			if got := w.mustRun("", "list"); !strings.Contains(got, name) {
				t.Fatalf("not stored: %s", got)
			}
		})
	}
}

func TestSetConformingNameDoesNotWarn(t *testing.T) {
	w := newWorld(t)
	code, _, stderr := w.run("TESTSECRET_nam_set\n", "set", "DOKPLOY_TEC5DEV_URL", "--global", "--stdin")
	if code != exitcode.OK || strings.Contains(stderr, "naming") {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
}

// The warning comes once the grant step and the store have succeeded: a set
// whose grant is refused prints the refusal and no naming warning, and stores
// nothing. Replacing keeps working.
func TestSetRefusedGrantPrintsNoNamingWarning(t *testing.T) {
	for name, args := range map[string][]string{
		"a prompt token that is not valid": {"--session", sessA, "set", "TOKEN", "--global", "--stdin", "--grant", "session", "--from-prompt-token", "not-a-token"},
		"a grant the record cannot have":   {"--session", sessA, "set", "TOKEN", "--global", "--stdin", "--grant", "all_projects", "--from-prompt-token", "not-a-token"},
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			before := w.snapshot()
			code, stdout, stderr := w.run("TESTSECRET_nam_set\n", args...)
			if code == exitcode.OK || stderr == "" || strings.Contains(stderr, "naming") {
				t.Fatalf("code=%d stdout=%q stderr=%q", code, stdout, stderr)
			}
			noFixtures(t, "stdout and stderr", stdout+stderr)
			if w.snapshot() != before {
				t.Fatal("a refused set stored a value")
			}
		})
	}
}

// The warning does not change a replace: a refused set (bad name
// for injection) is not warned about, and replacing keeps working.
func TestSetWarningDoesNotChangeReplace(t *testing.T) {
	w := newWorld(t)
	w.mustRun("TESTSECRET_nam_1\n", "set", "LEGACY", "--global", "--stdin")
	code, _, stderr := w.run("TESTSECRET_nam_2\n", "set", "LEGACY", "--global", "--stdin")
	if code != exitcode.OK || stderr != namingWarn {
		t.Fatalf("code=%d stderr=%q", code, stderr)
	}
}
