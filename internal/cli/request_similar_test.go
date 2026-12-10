package cli

import (
	"fmt"
	"strings"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/exitcode"
	"github.com/qbitdevz/qbit-vault/internal/prompt"
	"github.com/qbitdevz/qbit-vault/internal/prompt/i18n"
	"github.com/qbitdevz/qbit-vault/internal/prompt/prompttest"
)

const (
	similarEN = "Already stored with a similar name: DOKPLOY_URL (global). If it is the same credential, cancel and tell the agent to use that name."
	similarES = "Ya guardado con un nombre parecido: DOKPLOY_URL (global). Si es la misma credencial, cancelá y decile al agente que use ese nombre."
)

func reqName(cwd, name string) string {
	return envelope("request", cwd, `"name":"`+name+`","reason":"`+reqReason+`"`)
}

// S1: the SAVE form of a name that does not resolve lists the stored global
// names that look like it, in the dialog's language.
func TestRequestFormListsSimilarGlobalName(t *testing.T) {
	w := newWorld(t)
	w.mustRun("TESTSECRET_sim_global\n", "set", "DOKPLOY_URL", "--global", "--stdin")
	w.mustRun("TESTSECRET_sim_other\n", "set", "AWS_REGION", "--global", "--stdin")
	f := withBackend(t, answers(val("TESTSECRET_sim_new"), pick(0)))
	code, _, out := w.broker("request", reqName(w.outside, "TEC5_DEV_DOKPLOY_URL"))
	if code != exitcode.OK {
		t.Fatalf("code=%d out=%s", code, out)
	}
	req := f.Calls[0].Request
	if f.Calls[0].Kind != "secret" || strings.Join(req.Similar, "|") != "DOKPLOY_URL (global)" {
		t.Fatalf("form request=%+v", req)
	}
	if h := prompt.HeaderIn(i18n.En, req); !strings.Contains(h, similarEN+"\n") {
		t.Fatalf("EN form lacks the line:\n%s", h)
	}
	if h := prompt.HeaderIn(i18n.Es, req); !strings.Contains(h, similarES+"\n") {
		t.Fatalf("ES form lacks the line:\n%s", h)
	}
	noFixtures(t, "dialog calls", fmt.Sprintf("%+v", f.Calls))
}

// A project name of this repository is listed with its layer as `list` shows it.
func TestRequestFormListsSimilarNameOfThisRepository(t *testing.T) {
	w := newWorld(t)
	w.inRepo()
	w.mustRun("TESTSECRET_sim_proj\n", "set", "DOKPLOY_URL", "--project", "--stdin")
	w.mustRun("TESTSECRET_sim_glob\n", "set", "TEC5_DOKPLOY_URL", "--global", "--stdin")
	f := withBackend(t, answers(pick(0), val("TESTSECRET_sim_new"), pick(0)))
	code, _, out := w.broker("request", reqName(w.repo, "PROD_DOKPLOY_URL"))
	if code != exitcode.OK {
		t.Fatalf("code=%d out=%s", code, out)
	}
	// choose (layer), secret, choose (scope)
	req := f.Calls[1].Request
	if f.Calls[1].Kind != "secret" || strings.Join(req.Similar, "|") != "DOKPLOY_URL (project shop-api)|TEC5_DOKPLOY_URL (global)" {
		t.Fatalf("form request=%+v", req)
	}
	line := "Already stored with a similar name: DOKPLOY_URL (project shop-api), TEC5_DOKPLOY_URL (global). If it is the same credential, cancel and tell the agent to use that name."
	if h := prompt.HeaderIn(i18n.En, req); !strings.Contains(h, line+"\n") {
		t.Fatalf("form lacks the line:\n%s", h)
	}
}

// Another project's names are never shown, in the form or to the agent.
func TestRequestFormNeverListsAnotherProjectsNames(t *testing.T) {
	for _, where := range []string{"outside", "repo"} {
		t.Run(where, func(t *testing.T) {
			w := newWorld(t)
			other := w.mkRepo("billing")
			t.Chdir(other)
			w.mustRun("TESTSECRET_sim_other\n", "set", "DOKPLOY_URL", "--project", "--stdin")
			w.mustRun("TESTSECRET_sim_other2\n", "set", "PROD_DOKPLOY_URL", "--project", "--stdin")
			cwd, script := w.outside, answers(val("TESTSECRET_sim_new"), pick(2)) // deny after typing
			if where == "repo" {
				cwd, script = w.repo, answers(pick(0), val("TESTSECRET_sim_new"), pick(2))
			}
			t.Chdir(cwd)
			f := withBackend(t, script)
			code, m, out := w.broker("request", reqName(cwd, "TEC5_DOKPLOY_URL"))
			if code != exitcode.Refusal || refusalType(m) != "user_declined" {
				t.Fatalf("code=%d out=%s", code, out)
			}
			for _, c := range f.Calls {
				if len(c.Request.Similar) != 0 {
					t.Fatalf("a similar name was offered: %+v", c.Request)
				}
			}
			if msg := m["refusal"].(map[string]any)["message"]; msg != "the user declined" {
				t.Fatalf("refusal message=%q", msg)
			}
			// The audit holds the setup `set` calls of the other repository: only the
			// dialogs and the answer are checked for its name.
			text := fmt.Sprintf("%+v", f.Calls) + out
			for _, leak := range []string{"billing", "PROD_DOKPLOY_URL", "similar stored names"} {
				if strings.Contains(text, leak) {
					t.Fatalf("another project leaked (%q)", leak)
				}
			}
		})
	}
}

// Nothing similar: the form is the one it always was.
func TestRequestFormWithoutSimilarNamesIsUnchanged(t *testing.T) {
	w := newWorld(t)
	w.mustRun("TESTSECRET_sim_a\n", "set", "AWS_REGION", "--global", "--stdin")
	f := withBackend(t, answers(val("TESTSECRET_sim_new"), pick(0)))
	code, _, out := w.broker("request", reqName(w.outside, "DOKPLOY_URL"))
	if code != exitcode.OK {
		t.Fatalf("code=%d out=%s", code, out)
	}
	req := f.Calls[0].Request
	if len(req.Similar) != 0 {
		t.Fatalf("similar=%q", req.Similar)
	}
	plain := req
	plain.Similar = nil
	for _, loc := range []i18n.Locale{i18n.En, i18n.Es} {
		h := prompt.HeaderIn(loc, req)
		if h != prompt.HeaderIn(loc, plain) || strings.Contains(strings.ToLower(h), "similar") || strings.Contains(h, "parecido") {
			t.Fatalf("form changed:\n%s", h)
		}
	}
}

// Names that resolve get the permission grid as today, no similar line.
func TestRequestExistingNameGetsNoSimilarLine(t *testing.T) {
	w := newWorld(t)
	w.mustRun("TESTSECRET_sim_a\n", "set", "DOKPLOY_URL", "--global", "--stdin")
	w.mustRun("TESTSECRET_sim_b\n", "set", "TEC5_DOKPLOY_URL", "--global", "--stdin")
	f := withBackend(t, answers(pick(0)))
	code, _, out := w.broker("request", reqName(w.outside, "TEC5_DOKPLOY_URL"))
	if code != exitcode.OK || len(f.Calls) != 1 || f.Calls[0].Kind != "choose" {
		t.Fatalf("code=%d out=%s calls=%+v", code, out, f.Calls)
	}
	if strings.Contains(fmt.Sprintf("%+v", f.Calls), "similar") {
		t.Fatalf("grid mentions similar names: %+v", f.Calls)
	}
}

// S2: a cancelled or declined form tells the agent the similar names, names
// only, sorted and without repeats.
func TestRequestDeclinedNamesTheSimilarStoredNames(t *testing.T) {
	const want = "the user declined; similar stored names: DOKPLOY_API_KEY, DOKPLOY_URL"
	cases := map[string]func() *prompttest.Fake{
		"cancelled": func() *prompttest.Fake { return answers(cancel()) },
		"denied": func() *prompttest.Fake {
			return answers(val("TESTSECRET_sim_1"), val("TESTSECRET_sim_2"), val("TESTSECRET_sim_3"), pick(2))
		},
	}
	for name, script := range cases {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			w.mustRun("TESTSECRET_sim_a\n", "set", "DOKPLOY_URL", "--global", "--stdin")
			w.mustRun("TESTSECRET_sim_b\n", "set", "DOKPLOY_API_KEY", "--global", "--stdin")
			f := withBackend(t, script())
			req := envelope("request", w.outside, `"fields":[{"name":"TEC5_DOKPLOY_URL"},{"name":"TEC5_DOKPLOY_API_KEY"},{"name":"GITHUB_TOKEN"}],"reason":"`+reqReason+`"`)
			code, m, out := w.broker("request", req)
			if code != exitcode.Refusal || refusalType(m) != "user_declined" {
				t.Fatalf("code=%d out=%s", code, out)
			}
			r := m["refusal"].(map[string]any)
			if r["message"] != want || r["retryable"] != false {
				t.Fatalf("refusal=%v", r)
			}
			// Each box lists the names that look like its own field.
			var shown []string
			for _, c := range f.Calls {
				shown = append(shown, strings.Join(c.Request.Similar, "|"))
			}
			if name == "denied" && strings.Join(shown[:3], ";") != "DOKPLOY_URL (global);DOKPLOY_API_KEY (global);" {
				t.Fatalf("boxes show %q", shown)
			}
			noFixtures(t, "declined refusal and dialogs", out+w.auditText()+fmt.Sprintf("%+v", f.Calls))
		})
	}
}

// A declined form with nothing similar keeps the refusal it always had.
func TestRequestDeclinedWithoutSimilarNamesIsUnchanged(t *testing.T) {
	w := newWorld(t)
	w.mustRun("TESTSECRET_sim_a\n", "set", "AWS_REGION", "--global", "--stdin")
	withBackend(t, answers(val("TESTSECRET_sim_1"), pick(2)))
	code, m, out := w.broker("request", reqName(w.outside, "DOKPLOY_URL"))
	if code != exitcode.Refusal || refusalType(m) != "user_declined" {
		t.Fatalf("code=%d out=%s", code, out)
	}
	if msg := m["refusal"].(map[string]any)["message"]; msg != "the user declined" {
		t.Fatalf("message=%q", msg)
	}
}

// A name stored in both layers is listed once per layer, as `list --layer all`
// shows it, instead of under the one label of whichever layer was seen last;
// the agent still hears the name once.
func TestRequestFormListsASimilarNameOfBothLayers(t *testing.T) {
	w := newWorld(t)
	w.inRepo()
	w.mustRun("TESTSECRET_sim_glob\n", "set", "DOKPLOY_URL", "--global", "--stdin")
	w.mustRun("TESTSECRET_sim_proj\n", "set", "DOKPLOY_URL", "--project", "--stdin")
	f := withBackend(t, answers(pick(0), val("TESTSECRET_sim_new"), pick(2)))
	code, m, out := w.broker("request", reqName(w.repo, "TEC5_DEV_DOKPLOY_URL"))
	if code != exitcode.Refusal || refusalType(m) != "user_declined" {
		t.Fatalf("code=%d out=%s", code, out)
	}
	// choose (layer), secret, choose (scope)
	req := f.Calls[1].Request
	if f.Calls[1].Kind != "secret" || strings.Join(req.Similar, "|") != "DOKPLOY_URL (global)|DOKPLOY_URL (project shop-api)" {
		t.Fatalf("form request=%+v", req)
	}
	line := "Already stored with a similar name: DOKPLOY_URL (global), DOKPLOY_URL (project shop-api). If it is the same credential, cancel and tell the agent to use that name."
	if h := prompt.HeaderIn(i18n.En, req); !strings.Contains(h, line+"\n") {
		t.Fatalf("form lacks the line:\n%s", h)
	}
	if msg := m["refusal"].(map[string]any)["message"]; msg != "the user declined; similar stored names: DOKPLOY_URL" {
		t.Fatalf("message=%q", msg)
	}
}
