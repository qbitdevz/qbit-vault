package cli

import (
	"strings"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/exitcode"
)

// The note the replace question ends with: where the new value applies, and
// that the option only decides what the agent may do with it.
const (
	noteGlobalEN  = "The new value is used in every project; the choice below only sets what the agent may do with it."
	noteProjectEN = "The new value is used only in this project; the choice below only sets what the agent may do with it."
	noteGlobalES  = "El valor nuevo se usa en todos los proyectos; la opción de abajo solo decide qué puede hacer el agente con él."
	noteProjectES = "El valor nuevo se usa solo en este proyecto; la opción de abajo solo decide qué puede hacer el agente con él."
)

// A replace of a global record says the new value reaches every project and
// that the project option limits only the permission to this repository.
func TestManageReplaceGlobalQuestionSaysWhereTheValueApplies(t *testing.T) {
	for _, tc := range []struct{ locale, want, project string }{
		{"en", "Pi wants to replace the value of A (all projects).\nWhy: " + manageReason + "\n" + noteGlobalEN, "Replace, always in this repository (other projects ask once)"},
		{"es", "Pi quiere reemplazar el valor de A (todos los proyectos).\nMotivo: " + manageReason + "\n" + noteGlobalES, "Reemplazar y permitir siempre en este repositorio (otros proyectos preguntan una vez)"},
	} {
		w := newWorld(t)
		w.mustRun("TESTSECRET_old\n", "set", "A", "--global", "--stdin")
		f := withBackend(t, answers(pick(1), val("TESTSECRET_new")))
		code, m, out := w.broker("manage", manageReq(w.repo, `"action":"replace","name":"A","layer":"global","locale":"`+tc.locale+`"`))
		if code != exitcode.OK {
			t.Fatalf("%s: code=%d m=%v", tc.locale, code, m)
		}
		c := f.Calls[0]
		if c.Q != tc.want {
			t.Errorf("%s: question = %q, want %q", tc.locale, c.Q, tc.want)
		}
		if len(c.Options) != 4 || c.Options[1] != tc.project {
			t.Errorf("%s: options = %q", tc.locale, c.Options)
		}
		noFixtures(t, "output", c.Q+strings.Join(c.Options, "|")+out+w.auditText())
	}
}

// A replace of a project record says the new value is used only there, and
// keeps the project option as it was.
func TestManageReplaceProjectQuestionSaysWhereTheValueApplies(t *testing.T) {
	for _, tc := range []struct{ locale, want, project string }{
		{"en", "Pi wants to replace the value of A (project shop-api).\nWhy: " + manageReason + "\n" + noteProjectEN, "Replace, always in this project"},
		{"es", "Pi quiere reemplazar el valor de A (proyecto shop-api).\nMotivo: " + manageReason + "\n" + noteProjectES, "Reemplazar y permitir siempre en este proyecto (project)"},
	} {
		w := newWorld(t)
		w.inRepo()
		w.mustRun("TESTSECRET_old\n", "set", "A", "--stdin", "--project")
		f := withBackend(t, answers(pick(1), val("TESTSECRET_new")))
		code, m, out := w.broker("manage", manageReq(w.repo, `"action":"replace","name":"A","layer":"project","locale":"`+tc.locale+`"`))
		if code != exitcode.OK {
			t.Fatalf("%s: code=%d m=%v", tc.locale, code, m)
		}
		c := f.Calls[0]
		if c.Q != tc.want {
			t.Errorf("%s: question = %q, want %q", tc.locale, c.Q, tc.want)
		}
		if len(c.Options) != 4 || c.Options[1] != tc.project {
			t.Errorf("%s: options = %q", tc.locale, c.Options)
		}
		noFixtures(t, "output", c.Q+strings.Join(c.Options, "|")+out+w.auditText())
	}
}

// Only the text changed: the same four answers in the same order, once
// preselected, and picking the project answer still grants the new value to
// the repository it was approved in and nowhere else.
func TestManageReplaceOptionsAndGrantUnchangedByTheNote(t *testing.T) {
	w := newWorld(t)
	w.mustRun("TESTSECRET_old\n", "set", "A", "--global", "--stdin")
	f := withBackend(t, answers(pick(1), val("TESTSECRET_new")))
	if code, m, _ := w.broker("manage", manageReq(w.repo, `"action":"replace","name":"A","layer":"global"`)); code != exitcode.OK {
		t.Fatalf("code=%d m=%v", code, m)
	}
	c := f.Calls[0]
	if len(c.Options) != 4 || c.Default != 0 || c.Options[0] != "Replace, allow once" ||
		c.Options[2] != "Replace, but ask me before each use" || c.Options[3] != "Don't replace" {
		t.Fatalf("options=%q default=%d", c.Options, c.Default)
	}
	if w.value("A") != "TESTSECRET_new" {
		t.Fatal("not replaced")
	}
	if err := w.checkIn("A", "mcp:restarted", w.repo); err != nil {
		t.Fatalf("the project grant is missing: %v", err)
	}
	if !w.auditHas(`"event":"manage"`) || !w.auditHas(`"event":"grant"`) {
		t.Fatalf("audit: %s", w.auditText())
	}
}
