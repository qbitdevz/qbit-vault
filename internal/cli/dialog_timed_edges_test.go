package cli

import (
	"strings"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/exitcode"
)

// S7: a prompt token is redeemed only with the lifetime its answer showed, by
// grant and by set; a refused redemption leaves the value as it was. The
// output names a ttl for the 12-hour answer only.
func TestPromptTokenKeepsTheAnswersLifetime(t *testing.T) {
	const session, timed, always = 1, 2, 3
	for _, tc := range []struct {
		name   string
		answer int
		scope  string
		ttl    string
		ok     bool
	}{
		{"timed as unlimited", timed, "project", "", false},
		{"timed for longer", timed, "project", "24h", false},
		{"timed for less", timed, "project", "11h", false},
		{"timed as session", timed, "session", "12h", false},
		{"timed", timed, "project", "12h", true},
		{"always with a ttl", always, "project", "12h", false},
		{"always", always, "project", "", true},
		{"session as timed", session, "project", "12h", false},
	} {
		for _, via := range []string{"grant", "set"} {
			t.Run(tc.name+"/"+via, func(t *testing.T) {
				w := timedWorldIn(t, "project")
				withBackend(t, answers(pick(tc.answer)))
				out := w.mustRun("", "--session", brokerSession, "prompt", "--name", "A", "--reason", "r", "--layers", "project")
				if got := strings.Contains(out, `"ttl"`); got != (tc.answer == timed) {
					t.Fatalf("ttl field: %s", out)
				}
				args := []string{"--session", brokerSession, "grant", "A", "--project", "--scope", tc.scope}
				if via == "set" {
					args = []string{"--session", brokerSession, "set", "A", "--project", "--stdin", "--grant", tc.scope}
				}
				if tc.ttl != "" {
					args = append(args, "--ttl", tc.ttl)
				}
				code, _, errs := w.run("TESTSECRET_p2\n", append(args, "--from-prompt-token", decodePrompt(t, out).Token)...)
				if tc.ok {
					if code != exitcode.OK {
						t.Fatalf("code=%d err=%q", code, errs)
					}
					wantGrant(t, w, map[int]string{timed: "timed", always: "always"}[tc.answer])
					return
				}
				if code != exitcode.Refusal || w.value("A") != "TESTSECRET_old" {
					t.Fatalf("code=%d err=%q", code, errs)
				}
				wantGrant(t, w, "")
			})
		}
	}
}

// S6: the in-process name of the answer is not an input anywhere.
func TestTimedAnswerNameIsNotAScope(t *testing.T) {
	w := timedWorldIn(t, "project")
	for _, args := range [][]string{
		{"grant", "A", "--scope", "project_timed"},
		{"set", "A", "--project", "--grant", "project_timed"},
		{"prompt", "--name", "A", "--reason", "r", "--scopes", "project_timed"},
	} {
		f := withBackend(t, answers())
		if code, _, _ := w.run("", append([]string{"--session", brokerSession}, args...)...); code != exitcode.Usage || len(f.Calls) != 0 {
			t.Fatalf("%v: code=%d calls=%d", args, code, len(f.Calls))
		}
	}
	f := withBackend(t, answers())
	if code, _, _ := w.broker("request", reqFor(w.repo, `,"suggested_scope":"project_timed"`)); code == exitcode.OK || len(f.Calls) != 0 {
		t.Fatalf("suggested_scope: code=%d calls=%d", code, len(f.Calls))
	}
	if code, _, _ := w.broker("grant", envelope("grant", w.repo, `"name":"A","layer":"project","scope":"project_timed"`)); code == exitcode.OK {
		t.Fatal("broker grant accepted it")
	}
	wantGrant(t, w, "")
}

// S7: the Spanish replace dialog of a project record.
func TestManageReplaceTimedProjectSpanish(t *testing.T) {
	w := timedWorldIn(t, "project")
	f := withBackend(t, answers(pick(1), val("TESTSECRET_new")))
	code, _, out := w.broker("manage", manageReq(w.repo, `"action":"replace","name":"A","layer":"project","locale":"es"`))
	if code != exitcode.OK || f.Calls[0].Options[1] != "Reemplazar y permitir 12 horas en este proyecto (project)" {
		t.Fatalf("code=%d out=%s options=%q", code, out, f.Calls[0].Options)
	}
	wantGrant(t, w, "timed")
}
