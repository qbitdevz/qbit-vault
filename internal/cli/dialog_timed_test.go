package cli

import (
	"encoding/json"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/qbitdevz/qbit-vault/internal/audit"
	"github.com/qbitdevz/qbit-vault/internal/exitcode"
)

const (
	apTimedEN     = "12 hours: in this project"
	apTimedES     = "12 horas (project): en este proyecto"
	apReplTimedEN = "Replace, allow 12 hours in this repository (other projects ask once)"
	apSessionEN   = "Session: until the agent restarts (max 12h)"
	timedExpiry   = "2026-11-04T00:00:00Z" // gt0 + 12h
)

var timedMenu = opts(apOnceEN, apTimedEN, apProjectEN, apDenyEN)

func wantGrant(t *testing.T, w *world, kind string) { // "": no grant
	t.Helper()
	var st struct {
		Grants []struct {
			Scope string `json:"scope"`
			Exp   string `json:"expires_at"`
		} `json:"grants"`
	}
	if err := json.Unmarshal([]byte(w.grantsState()), &st); err != nil {
		t.Fatal(err)
	}
	rec := w.auditEvents(audit.EventGrant)
	if kind == "" {
		if len(st.Grants)+len(rec) != 0 {
			t.Fatalf("expected no grant: %s", w.grantsState())
		}
		return
	}
	scope := map[string]string{"once": "once", "session": "session", "timed": "project", "always": "project", "all": "all_projects"}[kind]
	if len(st.Grants) != 1 || len(rec) != 1 || st.Grants[0].Scope != scope || rec[0].Scope != scope {
		t.Fatalf("%s: grants=%s audit=%+v", kind, w.grantsState(), rec)
	}
	exp := st.Grants[0].Exp
	if (kind == "timed" && exp != timedExpiry) || ((kind == "always" || kind == "all") && exp != "") || rec[0].ExpiresAt != exp {
		t.Fatalf("%s: grants=%s audit=%+v", kind, w.grantsState(), rec)
	}
}

func timedWorldIn(t *testing.T, layer string, flags ...string) *world {
	t.Helper()
	pinClock(t)
	w := newWorld(t)
	w.inRepo()
	w.mustRun("TESTSECRET_old\n", append([]string{"set", "A", "--" + layer, "--stdin"}, flags...)...)
	return w
}

// S3, S7: every answer of every variant of the request and replace dialogs.
func TestDialogAnswersWithTimedProject(t *testing.T) {
	bins := []string{apBinariesFlag, apBinariesValue}
	for _, v := range []struct {
		name, layer  string
		flags, kinds []string
		menu         string
	}{
		{"project record", "project", nil, []string{"once", "timed", "always"}, timedMenu},
		{"global record", "global", nil, []string{"once", "timed", "always"}, timedMenu},
		{"with all projects", "global", bins, []string{"once", "timed", "always", "all"}, opts(apOnceEN, apTimedEN, apProjectEN, apAllEN, apDenyEN)},
	} {
		for i, kind := range append(slices.Clone(v.kinds), "") {
			t.Run(v.name+"/request/"+kind, func(t *testing.T) {
				w := timedWorldIn(t, v.layer, v.flags...)
				f := withBackend(t, answers(pick(i)))
				code, m, out := w.broker("request", reqFor(w.repo, ""))
				if (kind == "") != (code != exitcode.OK) || (kind == "" && refusalType(m) != "user_declined") {
					t.Fatalf("code=%d out=%s", code, out)
				}
				if c := f.Calls[0]; opts(c.Options...) != v.menu || c.Default != 0 {
					t.Fatalf("options=%q default=%d", c.Options, c.Default)
				}
				wantGrant(t, w, kind)
			})
		}
		repl := append(slices.Clone(v.kinds), "", "")
		for i, kind := range repl {
			t.Run(v.name+"/replace/"+kind, func(t *testing.T) {
				w := timedWorldIn(t, v.layer, v.flags...)
				f := withBackend(t, answers(pick(i), val("TESTSECRET_new")))
				code, _, out := w.broker("manage", manageReq(w.repo, `"action":"replace","name":"A","layer":"`+v.layer+`"`))
				declined := i == len(repl)-1
				if declined != (code != exitcode.OK) || (w.value("A") == "TESTSECRET_new") == declined {
					t.Fatalf("code=%d out=%s", code, out)
				}
				timed := map[string]string{"global": apReplTimedEN, "project": "Replace, allow 12 hours in this project"}[v.layer]
				if c := f.Calls[0]; len(c.Options) != len(repl) || c.Options[1] != timed || c.Default != 0 {
					t.Fatalf("options=%q default=%d", c.Options, c.Default)
				}
				wantGrant(t, w, kind)
			})
		}
	}
}

// S3.1: no hint preselects it. The grant ends after 12 hours and covers no
// other repository.
func TestTimedProjectAnswerHintsAndReach(t *testing.T) {
	at := pinClock(t)
	w := newWorld(t)
	w.mustRun("TESTSECRET_a\n", "set", "A", "--global", "--stdin")
	for _, hint := range []string{"project", "session"} {
		f := withBackend(t, answers(pick(1)))
		code, m, _ := w.broker("request", reqFor(w.repo, `,"suggested_scope":"`+hint+`"`))
		if code != exitcode.OK || f.Calls[0].Default != 0 {
			t.Fatalf("%s: code=%d m=%v default=%d", hint, code, m, f.Calls[0].Default)
		}
	}
	live := func(dir string) bool { e, _ := w.listRaw(dir, "A"); return e["grant"] != nil }
	at(gt0.Add(12*time.Hour - time.Second))
	if !live(w.repo) || live(w.mkRepo("blog")) {
		t.Fatal("the grant must cover its repository only")
	}
	if at(gt0.Add(12 * time.Hour)); live(w.repo) {
		t.Fatal("the grant outlived 12 hours")
	}
}

func TestTimedProjectAnswerManyFieldsSpanish(t *testing.T) {
	w := timedWorldIn(t, "global")
	w.mustRun("TESTSECRET_b\n", "set", "B", "--global", "--stdin")
	f := withBackend(t, answers(pick(1)))
	code, m, _ := w.broker("request", envelope("request", w.repo, `"fields":[{"name":"A"},{"name":"B"}],"reason":"`+reqReason+`","locale":"es"`))
	got := w.grantsState()
	if code != exitcode.OK || opts(f.Calls[0].Options...) != opts(apOnceES, apTimedES, apProjectES, apDenyES) ||
		strings.Count(got, `"scope":"project"`) != 2 || strings.Count(got, timedExpiry) != 2 {
		t.Fatalf("code=%d m=%v options=%q grants=%s", code, m, f.Calls[0].Options, got)
	}
}

func TestTimedProjectAnswerGenerateAndSet(t *testing.T) {
	for i, kind := range []string{"once", "timed", "always", ""} {
		t.Run("generate/"+kind, func(t *testing.T) {
			pinClock(t)
			w := newWorld(t)
			before := w.snapshot()
			f := withBackend(t, answers(pick(0), pick(i))) // the global layer, then the scope
			code, _, out := w.broker("request", envelope("request", w.repo, `"name":"DEPLOY_SSH_KEY","reason":"`+reqReason+`","generate":"ssh-ed25519"`))
			if (kind == "") != (code != exitcode.OK) || (kind == "" && w.snapshot() != before) {
				t.Fatalf("code=%d out=%s", code, out)
			}
			if c := f.Calls[1]; opts(c.Options...) != timedMenu || c.Default != 0 {
				t.Fatalf("options=%q default=%d", c.Options, c.Default)
			}
			wantGrant(t, w, kind)
		})
	}
	for i, kind := range []string{"once", "session", "timed", "always", ""} {
		t.Run("set/"+kind, func(t *testing.T) {
			pinClock(t)
			w := newWorld(t)
			w.inRepo()
			f := withBackend(t, answers(val("TESTSECRET_set"), pick(i))) // value, then scope
			w.mustRun("", "--session", brokerSession, "set", "A", "--global", "--grant", "project")
			if c := f.Calls[1]; opts(c.Options...) != opts(apOnceEN, apSessionEN, apTimedEN, apProjectEN, apSaveOnlyEN) || c.Default != 3 {
				t.Fatalf("options=%q default=%d", c.Options, c.Default)
			}
			wantGrant(t, w, kind)
		})
	}
}

// S7: the timed answer's prompt token is redeemed with its 12 hours, and set
// takes --ttl only for that.
func TestTimedProjectAnswerPromptToken(t *testing.T) {
	for _, redeem := range []string{"grant", "set"} {
		t.Run(redeem, func(t *testing.T) {
			w := timedWorldIn(t, "project")
			f := withBackend(t, answers(pick(2)))
			out := w.mustRun("", "--session", brokerSession, "prompt", "--name", "A", "--reason", "r", "--layers", "project")
			p := decodePrompt(t, out)
			if c := f.Calls[0]; opts(c.Options...) != opts(apOnceEN, apSessionEN, apTimedEN, apProjectEN, apDenyEN) || c.Default != 1 ||
				p.Scope != "project" || !strings.Contains(out, `"ttl":"12h"`) {
				t.Fatalf("options=%q default=%d out=%s", c.Options, c.Default, out)
			}
			args := []string{"grant", "A", "--project", "--scope", "project", "--ttl", "12h"}
			if redeem == "set" {
				args = []string{"set", "A", "--project", "--stdin", "--grant", "project", "--ttl", "12h"}
			}
			w.mustRun("TESTSECRET_p2\n", append(args, "--from-prompt-token", p.Token)...)
			wantGrant(t, w, "timed")
		})
	}
	w := timedWorldIn(t, "project")
	before := w.snapshot()
	for _, args := range [][]string{{"--ttl", "12h"}, {"--grant", "project", "--ttl", "12h"}} {
		code, out, errs := w.run("", append([]string{"set", "A", "--project"}, args...)...)
		if code != exitcode.Usage || out != "" || !strings.HasPrefix(errs, "error: --ttl on set needs --grant and --from-prompt-token\n") || w.snapshot() != before {
			t.Fatalf("%v: code=%d out=%q err=%q", args, code, out, errs)
		}
	}
}
