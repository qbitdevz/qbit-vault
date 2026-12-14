package cli

import (
	"strings"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/audit"
	"github.com/qbitdevz/qbit-vault/internal/exitcode"
	"github.com/qbitdevz/qbit-vault/internal/refusal"
)

// issue #119: a global secret used outside a git repository, doctor's prompt
// line, --version and the audit text view.

const (
	wantNoRepoMsg  = "GITHUB_TOKEN has no grant that applies here: the current directory is not inside a git repository, so no project or all_projects grant can apply; a once or session grant needs --session <host>:<id>"
	wantNoRepoHint = "Outside a git repository no project or all_projects grant applies; run the command inside the repository, or pass --session <host>:<id> with a once or session grant of that session."
)

// Outside a repository the refusal says why no project grant can be made or
// used here, and nothing is created or consumed.
func TestExecWithoutSessionOutsideARepositorySaysSo(t *testing.T) {
	w := newExecWorld(t)
	w.setSecret("GITHUB_TOKEN", xv, "--global")
	w.outRepo()
	before := w.grantsState()
	mk := marker(t)
	rf := refusal.New(refusal.GrantRequired, "GITHUB_TOKEN").WithMessage(wantNoRepoMsg).WithHint(wantNoRepoHint)
	w.wantRefusalIs(rf, noSessionArgs([]string{"GITHUB_TOKEN"}, child(t, "mark", mk, 0))...)
	if ran(mk) {
		t.Fatal("the command ran")
	}
	if w.grantsState() != before {
		t.Fatal("the refusal changed the grants")
	}
}

// A once or session grant of another session gets the same explanation
// outside a repository, and stays usable by its own session.
func TestExecWithoutSessionOutsideARepositoryKeepsSessionGrants(t *testing.T) {
	w := newExecWorld(t)
	w.setSecret("GITHUB_TOKEN", xv, "--global")
	w.outRepo()
	w.grantTo(sessA, "GITHUB_TOKEN", "session")
	mk := marker(t)
	rf := refusal.New(refusal.GrantRequired, "GITHUB_TOKEN").WithMessage(wantNoRepoMsg).WithHint(wantNoRepoHint)
	w.wantRefusalIs(rf, noSessionArgs([]string{"GITHUB_TOKEN"}, child(t, "mark", mk, 0))...)
	if code, _, errs := w.run("", execArgs(sessA, []string{"GITHUB_TOKEN"}, child(t, "mark", mk, 0))...); code != 0 || errs != "" || !ran(mk) {
		t.Fatalf("the session grant did not survive: code=%d stderr=%q", code, errs)
	}
}

// doctor names the terminal backend too, on a machine with no display.
func TestDoctorShowsTheTerminalPromptBackend(t *testing.T) {
	w := newWorld(t)
	const detail = "tty (questions are asked on the terminal that runs the command)"
	code, out, errs := w.run("", "doctor")
	if code != exitcode.OK || errs != "" || !strings.Contains(out, "ok    prompt       "+detail+"\n") {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	_, out, _ = w.run("", "--json", "doctor")
	if !strings.Contains(out, `{"name":"prompt","status":"ok","detail":"`+detail+`"}`) {
		t.Fatalf("json: %q", out)
	}
}

// --version is the version command.
func TestRootVersionFlagPrintsTheVersion(t *testing.T) {
	w := newWorld(t)
	for _, json := range []bool{false, true} {
		var pre []string
		if json {
			pre = []string{"--json"}
		}
		_, want, _ := w.run("", append(pre, "version")...)
		code, out, errs := w.run("", append(pre, "--version")...)
		if code != exitcode.OK || errs != "" || out != want || want == "" {
			t.Fatalf("json=%v: code=%d out=%q want=%q err=%q", json, code, out, want, errs)
		}
	}
	// A subcommand still runs as it did: --version belongs to the root only.
	if code, _, errs := w.run("", "list", "--version"); code == exitcode.OK || !strings.Contains(errs, "unknown flag") {
		t.Fatalf("list --version: code=%d err=%q", code, errs)
	}
}

// The text view of a refusal record ends with its type.
func TestAuditTextShowsTheRefusalType(t *testing.T) {
	w := newExecWorld(t)
	w.setSecret("GITHUB_TOKEN", xv, "--global")
	w.outRepo()
	w.run("", noSessionArgs([]string{"GITHUB_TOKEN"}, "x")...)
	if n := len(w.auditEvents(audit.EventRefusal)); n != 1 {
		t.Fatalf("refusal records: %d", n)
	}
	code, out, errs := w.run("", "audit", "--event", "refusal")
	if code != 0 || errs != "" || !strings.HasSuffix(out, " refusal GITHUB_TOKEN - cli refusal=grant_required\n") {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	// Other records are unchanged.
	_, out, _ = w.run("", "audit", "--event", "capture")
	if strings.Contains(out, "refusal=") || !strings.HasSuffix(out, " capture GITHUB_TOKEN global cli\n") {
		t.Fatalf("capture line: %q", out)
	}
}
