package cli

import (
	"fmt"
	"strings"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/exitcode"
)

// Issue #109: `set` stores a new name as text when its name says it holds an
// identifier, takes --kind, and asks the user at the terminal
// (odd/tasks/identifier-entries.md S6).

// set --stdin: the name decides unless --kind is passed.
func TestSetKindDefaultsByName(t *testing.T) {
	for _, c := range []struct {
		name string
		args []string
		want string
	}{
		{"SSH_USER", nil, "text"},
		{"DB_HOST", nil, "text"},
		{"APP_URL", nil, "text"},
		{"API_KEY", nil, "secret"},
		{"USER_TOKEN", nil, "secret"},
		{"SSH_USER", []string{"--kind", "secret"}, "secret"},
		{"API_KEY", []string{"--kind", "text"}, "text"},
		{"SSH_USER", []string{"--kind", "text"}, "text"},
	} {
		t.Run(c.name+" "+strings.Join(c.args, " "), func(t *testing.T) {
			w := newWorld(t)
			args := append([]string{"set", c.name, "--global", "--stdin"}, c.args...)
			code, out, errs := w.run("TESTSECRET_kind_set\n", args...)
			if code != exitcode.OK || out != "stored "+c.name+" (global)\n" || errs != "" {
				t.Fatalf("code=%d out=%q err=%q", code, out, errs)
			}
			if got := storedKind(t, w, c.name); got != c.want {
				t.Fatalf("stored as %s, want %s", got, c.want)
			}
			noFixtures(t, "stdout and stderr", out+errs)
		})
	}
}

func TestSetKindInvalidIsAUsageErrorAndStoresNothing(t *testing.T) {
	w := newWorld(t)
	before := w.snapshot()
	for _, kind := range []string{"password", "", "Text", "secret,text"} {
		code, out, errs := w.run("TESTSECRET_kind_set\n", "set", "SSH_USER", "--global", "--stdin", "--kind", kind)
		if code != exitcode.Usage || out != "" || errs != usageErr("invalid --kind: must be secret or text") {
			t.Fatalf("--kind %q: code=%d out=%q err=%q", kind, code, out, errs)
		}
	}
	if w.snapshot() != before {
		t.Fatal("a refused set changed the vault")
	}
}

// Replacing a record keeps its kind whatever the name says; --kind changes it.
func TestSetKindOfAStoredRecordIsNeverChangedByTheRule(t *testing.T) {
	w := newWorld(t)
	w.setSecret("SSH_USER", "TESTSECRET_kind_old_0123456789", "--global") // secret
	w.mustRun("TESTSECRET_kind_new_0123456789\n", "set", "SSH_USER", "--global", "--stdin")
	if storedKind(t, w, "SSH_USER") != "secret" {
		t.Fatal("a replace changed the kind by the name rule")
	}
	w.mustRun("TESTSECRET_kind_new2_0123456789\n", "set", "SSH_USER", "--global", "--stdin", "--kind", "text")
	if storedKind(t, w, "SSH_USER") != "text" {
		t.Fatal("--kind did not apply to a replace")
	}
	w.mustRun("TESTSECRET_kind_new3_0123456789\n", "set", "SSH_USER", "--global", "--stdin")
	if storedKind(t, w, "SSH_USER") != "text" {
		t.Fatal("a replace without --kind changed the kind")
	}
	// A record stored before kinds were chosen has none: it stays secret.
	noFixtures(t, "audit", w.auditText())
}

// Interactive set shows the same choice, preselected by the name, before the value.
func TestSetInteractiveAsksTheKind(t *testing.T) {
	for _, c := range []struct {
		name   string
		answer int
		want   string
		def    int
	}{
		{"SSH_USER", 1, "text", 1},
		{"SSH_USER", 0, "secret", 1},
		{"API_KEY", 1, "text", 0},
		{"API_KEY", 0, "secret", 0},
	} {
		t.Run(fmt.Sprintf("%s answer %d", c.name, c.answer), func(t *testing.T) {
			w := newWorld(t)
			f := withBackend(t, answers(pick(c.answer), val("TESTSECRET_kind_typed")))
			f.Skip = nil
			code, out, errs := w.run("", "set", c.name, "--global")
			if code != exitcode.OK || out != "stored "+c.name+" (global)\n" || errs != "" {
				t.Fatalf("code=%d out=%q err=%q", code, out, errs)
			}
			q := f.Calls[0]
			if q.Kind != "choose" || q.Q != fmt.Sprintf(kindQEN, c.name) || q.Default != c.def ||
				strings.Join(q.Options, "|") != kindSecretEN+"|"+kindTextEN || f.Calls[1].Kind != "secret" {
				t.Fatalf("calls=%+v", f.Calls)
			}
			if got := storedKind(t, w, c.name); got != c.want {
				t.Fatalf("stored as %s, want %s", got, c.want)
			}
			noFixtures(t, "stdout, stderr and dialogs", out+errs+fmt.Sprintf("%+v", f.Calls))
		})
	}
}

// Interactive set with --kind, or over a stored record, asks nothing more.
func TestSetInteractiveDoesNotAskWhenTheKindIsKnown(t *testing.T) {
	w := newWorld(t)
	f := withBackend(t, answers(val("TESTSECRET_kind_typed")))
	f.Skip = nil
	if code, out, errs := w.run("", "set", "API_KEY", "--global", "--kind", "text"); code != exitcode.OK {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	if len(f.Calls) != 1 || f.Calls[0].Kind != "secret" || storedKind(t, w, "API_KEY") != "text" {
		t.Fatalf("calls=%+v", f.Calls)
	}
	f = withBackend(t, answers(val("TESTSECRET_kind_typed2")))
	f.Skip = nil
	if code, out, errs := w.run("", "set", "API_KEY", "--global"); code != exitcode.OK {
		t.Fatalf("replace: code=%d out=%q err=%q", code, out, errs)
	}
	if len(f.Calls) != 1 || f.Calls[0].Kind != "secret" || storedKind(t, w, "API_KEY") != "text" {
		t.Fatalf("replace calls=%+v", f.Calls)
	}
}

// A cancelled kind question stores nothing.
func TestSetInteractiveKindCancelStoresNothing(t *testing.T) {
	w := newWorld(t)
	before := w.snapshot()
	f := withBackend(t, answers(cancel()))
	f.Skip = nil
	code, out, errs := w.run("", "set", "SSH_USER", "--global")
	if code == exitcode.OK || out != "" || errs != msgCancelled {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	if w.snapshot() != before {
		t.Fatal("a cancelled set stored something")
	}
}
