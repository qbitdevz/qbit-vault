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

func reqName(cwd, name string) string {
	return envelope("request", cwd, `"name":"`+name+`","reason":"`+reqReason+`"`)
}

// S1 and S3: a name that does not resolve and has similar stored names visible
// here is first asked which of them it is (use it, or it is new); the SAVE form
// of "it is new" no longer repeats them.
func TestRequestPickListsSimilarGlobalName(t *testing.T) {
	w := newWorld(t)
	w.mustRun("TESTSECRET_sim_global\n", "set", "DOKPLOY_URL", "--global", "--stdin")
	w.mustRun("TESTSECRET_sim_other\n", "set", "AWS_REGION", "--global", "--stdin")
	f := withBackend(t, answers(pick(1), val("TESTSECRET_sim_new"), pick(0)))
	code, _, out := w.broker("request", reqName(w.outside, "TEC5_DEV_DOKPLOY_URL"))
	if code != exitcode.OK {
		t.Fatalf("code=%d out=%s", code, out)
	}
	q := f.Calls[0]
	if q.Kind != "choose" || strings.Join(q.Options, "|") != "Use DOKPLOY_URL (all projects)|It is new" {
		t.Fatalf("pick question = %+v", q)
	}
	req := f.Calls[1].Request
	if f.Calls[1].Kind != "secret" || len(req.Similar) != 0 {
		t.Fatalf("form request=%+v", req)
	}
	for _, loc := range []i18n.Locale{i18n.En, i18n.Es} {
		if h := prompt.HeaderIn(loc, req); strings.Contains(strings.ToLower(h), "similar") || strings.Contains(h, "parecido") {
			t.Fatalf("the form repeats the similar name after the user said it is new:\n%s", h)
		}
	}
	noFixtures(t, "dialog calls", fmt.Sprintf("%+v", f.Calls))
}

// A project name of this repository is offered with its layer, next to a
// global one; both resolve here.
func TestRequestPickListsSimilarNameOfThisRepository(t *testing.T) {
	w := newWorld(t)
	w.inRepo()
	w.mustRun("TESTSECRET_sim_proj\n", "set", "DOKPLOY_URL", "--project", "--stdin")
	w.mustRun("TESTSECRET_sim_glob\n", "set", "TEC5_DOKPLOY_URL", "--global", "--stdin")
	f := withBackend(t, answers(pick(2), pick(0), val("TESTSECRET_sim_new"), pick(0)))
	code, _, out := w.broker("request", reqName(w.repo, "PROD_DOKPLOY_URL"))
	if code != exitcode.OK {
		t.Fatalf("code=%d out=%s", code, out)
	}
	// choose (pick), choose (layer), secret, choose (scope)
	q := f.Calls[0]
	if q.Kind != "choose" || strings.Join(q.Options, "|") != "Use DOKPLOY_URL (project shop-api)|Use TEC5_DOKPLOY_URL (all projects)|It is new" {
		t.Fatalf("pick question = %+v", q)
	}
	if f.Calls[2].Kind != "secret" || len(f.Calls[2].Request.Similar) != 0 {
		t.Fatalf("form request=%+v", f.Calls[2].Request)
	}
}

// Another project's names that do not look like the one asked are not offered
// and never reach a dialog, an answer or the agent: the flow is the usual one.
func TestRequestDoesNotOfferUnrelatedNamesOfAnotherProject(t *testing.T) {
	for _, where := range []string{"outside", "repo"} {
		t.Run(where, func(t *testing.T) {
			w := newWorld(t)
			other := w.mkRepo("billing")
			t.Chdir(other)
			w.mustRun("TESTSECRET_sim_other\n", "set", "AWS_REGION", "--project", "--stdin")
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
				if len(c.Request.Similar) != 0 || strings.Contains(strings.Join(c.Options, "|"), "AWS_REGION") {
					t.Fatalf("an unrelated name was offered: %+v", c)
				}
			}
			if msg := m["refusal"].(map[string]any)["message"]; msg != "the user declined" {
				t.Fatalf("refusal message=%q", msg)
			}
			// The audit holds the setup `set` calls of the other repository: only the
			// dialogs and the answer are checked for its name.
			text := fmt.Sprintf("%+v", f.Calls) + out
			for _, leak := range []string{"billing", "AWS_REGION", "similar stored names"} {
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

// S2: a cancelled or declined request tells the agent the similar names visible
// here, names only, sorted and without repeats.
func TestRequestDeclinedNamesTheSimilarStoredNames(t *testing.T) {
	const want = "the user declined; similar stored names: DOKPLOY_API_KEY, DOKPLOY_URL"
	cases := map[string]func() *prompttest.Fake{
		"cancelled": func() *prompttest.Fake { return answers(cancel()) },
		"denied": func() *prompttest.Fake {
			// "it is new" for the two names that have candidates, then the boxes
			return answers(pick(1), pick(1), val("TESTSECRET_sim_1"), val("TESTSECRET_sim_2"), val("TESTSECRET_sim_3"), pick(2))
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
			// Each name that has a candidate is asked on its own; the boxes that
			// follow do not repeat them.
			if name == "denied" {
				if f.Calls[0].Options[0] != "Use DOKPLOY_URL (all projects)" || f.Calls[1].Options[0] != "Use DOKPLOY_API_KEY (all projects)" {
					t.Fatalf("pick questions = %q, %q", f.Calls[0].Options, f.Calls[1].Options)
				}
				for _, c := range f.Calls[2:5] {
					if c.Kind != "secret" || len(c.Request.Similar) != 0 {
						t.Fatalf("box = %+v", c)
					}
				}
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

// A name stored in both layers is offered once, as the layer it resolves to
// (the project's); the agent still hears the name once after a decline.
func TestRequestPickOffersANameOfBothLayersOnce(t *testing.T) {
	w := newWorld(t)
	w.inRepo()
	w.mustRun("TESTSECRET_sim_glob\n", "set", "DOKPLOY_URL", "--global", "--stdin")
	w.mustRun("TESTSECRET_sim_proj\n", "set", "DOKPLOY_URL", "--project", "--stdin")
	f := withBackend(t, answers(pick(1), pick(0), val("TESTSECRET_sim_new"), pick(2)))
	code, m, out := w.broker("request", reqName(w.repo, "TEC5_DEV_DOKPLOY_URL"))
	if code != exitcode.Refusal || refusalType(m) != "user_declined" {
		t.Fatalf("code=%d out=%s", code, out)
	}
	// choose (pick), choose (layer), secret, choose (scope)
	if q := f.Calls[0]; q.Kind != "choose" || strings.Join(q.Options, "|") != "Use DOKPLOY_URL (project shop-api)|It is new" {
		t.Fatalf("pick question = %+v", q)
	}
	if msg := m["refusal"].(map[string]any)["message"]; msg != "the user declined; similar stored names: DOKPLOY_URL" {
		t.Fatalf("message=%q", msg)
	}
}
