package cli

import (
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/exitcode"
	"github.com/qbitdevz/qbit-vault/internal/refusal"
)

// S10 (issue #119): a project grant of a global secret that is refused
// wherever it runs says so; the interactive `grant` and `set` take the root
// from the cwd, so only outside a repository they say the cwd is not one.
const (
	projectOfGlobalMsg  = "project scope of a global secret is only granted by running 'qbit-vault grant' inside the repository; use another scope here"
	projectOfGlobalHint = "A project grant of a global secret is only made by the user running 'qbit-vault grant' inside the repository; ask for a once or session grant instead."
	noRepoProjectText   = "project scope needs a git repository, and the current directory is not inside one: run it inside a repository, or use --scope session --session <host>:<id>"
)

// projectOfGlobalRefused runs args in and outside a repository, human and
// --json, and checks the refusal, that nothing was asked (no dialog) and that
// the vault and the grants are as they were.
func projectOfGlobalRefused(t *testing.T, w *world, stdin string, args ...string) {
	t.Helper()
	for _, where := range []string{"inside a repository", "outside a repository"} {
		if where == "inside a repository" {
			w.inRepo()
		} else {
			w.outRepo()
		}
		before, grantsBefore := w.snapshot(), w.grantsState()
		f := withBackend(t, answers())
		code, out, errs := w.run(stdin, args...)
		if code != exitcode.Refusal || out != "" || errs != "error: "+projectOfGlobalMsg+"\n" {
			t.Fatalf("%s: code=%d out=%q err=%q", where, code, out, errs)
		}
		code, out, errs = w.run(stdin, append([]string{"--json"}, args...)...)
		name := "A_KEY"
		want := jsonOf(t, refusal.New(refusal.ScopeNotAllowed, name).WithMessage(projectOfGlobalMsg).WithHint(projectOfGlobalHint).Envelope())
		if code != exitcode.Refusal || out != want || errs != "" {
			t.Fatalf("%s json: code=%d out=%q err=%q want=%q", where, code, out, errs, want)
		}
		if len(f.Calls) != 0 {
			t.Fatalf("%s: a question was asked: %d", where, len(f.Calls))
		}
		if w.snapshot() != before || w.grantsState() != grantsBefore {
			t.Fatalf("%s: the vault or the grants changed", where)
		}
		noFixtures(t, "output", out+errs)
	}
}

// A prompt token was issued by another call, maybe in another repository:
// redeeming it never binds a global secret to this one.
func TestGrantFromPromptTokenRefusesProjectScopeOnAGlobalSecret(t *testing.T) {
	w := newWorld(t)
	w.mustRun("TESTSECRET_global\n", "set", "A_KEY", "--global", "--stdin")
	projectOfGlobalRefused(t, w, "", "grant", "A_KEY", "--scope", "project", "--from-prompt-token", "tok_anything")
}

func TestSetStdinTokenRefusesProjectGrantOfAGlobalValue(t *testing.T) {
	pinClock(t)
	w := newWorld(t)
	w.mustRun("TESTSECRET_global\n", "set", "A_KEY", "--global", "--stdin")
	// An existing global value, and the same with a new name.
	projectOfGlobalRefused(t, w, "TESTSECRET_new\n", "set", "A_KEY", "--global", "--stdin", "--grant", "project", "--from-prompt-token", "tok_anything")
}

// The interactive set takes the root from the cwd like the interactive grant:
// outside a repository it says the directory is not one.
func TestSetProjectGrantOfAGlobalValueOutsideARepositoryKeepsTheS1Text(t *testing.T) {
	w := newWorld(t)
	w.mustRun("TESTSECRET_global\n", "set", "A_KEY", "--global", "--stdin")
	w.outRepo()
	before, grantsBefore := w.snapshot(), w.grantsState()
	f := withBackend(t, answers())
	code, out, errs := w.run("", "--session", sessA, "set", "A_KEY", "--global", "--grant", "project")
	if code != exitcode.Refusal || out != "" || errs != "error: "+noRepoProjectText+"\n" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	code, out, errs = w.run("", "--json", "--session", sessA, "set", "A_KEY", "--global", "--grant", "project")
	want := jsonOf(t, refusal.New(refusal.ScopeNotAllowed, "A_KEY").WithMessage(noRepoProjectText).WithHint(refusal.HintNeedsRepository).Envelope())
	if code != exitcode.Refusal || out != want || errs != "" {
		t.Fatalf("json: code=%d out=%q err=%q", code, out, errs)
	}
	if len(f.Calls) != 0 || w.snapshot() != before || w.grantsState() != grantsBefore {
		t.Fatal("something was asked or changed")
	}
}

// `prompt` never offers a project grant of a global secret (the token is
// redeemed by another call): asked for only that, it is refused with no
// question, wherever it runs.
func TestPromptRefusesProjectScopeOfAGlobalSecret(t *testing.T) {
	w := newWorld(t)
	w.mustRun("TESTSECRET_global\n", "set", "A_KEY", "--global", "--stdin")
	projectOfGlobalRefused(t, w, "", "--session", sessA, "prompt", "--name", "A_KEY", "--reason", "run the release", "--layers", "global", "--scopes", "project")
}

// The interactive grant keeps working in a repository: it binds the global
// secret to the repository it runs in.
func TestInteractiveGrantOfAGlobalSecretStillWorksInARepository(t *testing.T) {
	pinClock(t)
	asTerminal(t, true)
	w := newWorld(t)
	w.mustRun("TESTSECRET_global\n", "set", "A_KEY", "--global", "--stdin")
	w.inRepo()
	if code, _, errs := w.run("y\n", "grant", "A_KEY", "--scope", "project"); code != exitcode.OK {
		t.Fatalf("code=%d err=%q", code, errs)
	}
	if err := w.checkIn("A_KEY", "", w.repo); err != nil {
		t.Fatalf("grant not usable in the repository: %v", err)
	}
}
