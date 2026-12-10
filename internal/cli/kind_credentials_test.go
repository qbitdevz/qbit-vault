package cli

import (
	"fmt"
	"strings"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/exitcode"
)

// T6 (odd/tasks/identifier-entries.md S4, S6, L6): a name that says it holds a
// credential, or a value that carries one, stays secret: by default at set,
// in doctor and reclassify, and in the prompt guard (import stores every new
// name as secret: TestImportStoresNewNamesAsSecret).

const (
	ccDBCred  = "postgres://admin:TESTSECRET_cc_pw_0123456789@db.example/app"
	ccDBPlain = "postgres://db.example/app"
	ccHook    = "https://hooks.example/services/TESTSECRET_cc_hook_0123456789"
	ccQuery   = "https://api.example/v1?access_token=TESTSECRET_cc_tok_0123456789"
)

func TestSetStdinKeepsCredentialsSecret(t *testing.T) {
	for _, c := range []struct{ name, value, want string }{
		{"DATABASE_URL", ccDBCred, "secret"},
		{"DATABASE_URL", ccDBPlain, "text"},
		{"SLACK_WEBHOOK_URL", ccHook, "secret"},
		{"API_URL", ccQuery, "secret"},
		{"DEPLOY_HOST_KEY", "TESTSECRET_cc_key_0123456789", "secret"},
		{"SSH_USER", "deploy", "text"},
		{"DB_HOST", "db.example.com", "text"},
	} {
		t.Run(c.name+" "+c.want, func(t *testing.T) {
			w := newWorld(t)
			code, out, errs := w.run(c.value+"\n", "set", c.name, "--global", "--stdin")
			if code != exitcode.OK || out != "stored "+c.name+" (global)\n" || errs != "" {
				t.Fatalf("code=%d out=%q err=%q", code, out, errs)
			}
			if got := storedKind(t, w, c.name); got != c.want {
				t.Fatalf("stored as %s, want %s", got, c.want)
			}
			noFixtures(t, "stdout and stderr", out+errs+w.auditText())
		})
	}
}

// The case the verifier found: a URL with a password is blocked in prompts.
func TestACredentialURLStoredWithoutKindIsBlockedInPrompts(t *testing.T) {
	w := hookWorld(t)
	w.setSecretNoKind("DATABASE_URL", ccDBCred)
	code, out, errs := userPrompt(w, "connect with "+ccDBCred+" and run the migration")
	if code != 0 || errs != "" || out == "" {
		t.Fatalf("a credential URL passed the prompt guard: code=%d out=%q err=%q", code, out, errs)
	}
	if !strings.Contains(out, "DATABASE_URL") || strings.Contains(out, "edit DATABASE_URL --kind text") {
		t.Fatalf("block advice: %s", out)
	}
	noFixtures(t, "hook output", out+errs)
}

func TestDoctorAndReclassifySkipCredentials(t *testing.T) {
	w := newWorld(t)
	w.outRepo()
	w.setSecret("DATABASE_URL", ccDBCred, "--global", "--kind", "secret")
	w.setSecret("API_URL", ccQuery, "--global", "--kind", "secret")
	w.setSecret("DEPLOY_HOST_KEY", "TESTSECRET_cc_key_0123456789", "--global", "--kind", "secret")
	w.setSecret("REPLICA_URL", ccDBPlain, "--global", "--kind", "secret")

	code, detail, status := doctorIdentifiers(t, w, nil)
	want := "secrets that look like identifiers (1): REPLICA_URL (global)" + editHint
	if code != exitcode.OK || status != "ok" || detail != want {
		t.Fatalf("code=%d status=%q\ndetail=%q\nwant  =%q", code, status, detail, want)
	}
	code, out, errs := w.run("", "reclassify", "--yes")
	if code != exitcode.OK || out != "marked 1 as text: REPLICA_URL\n" || errs != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	for _, n := range []string{"DATABASE_URL", "API_URL", "DEPLOY_HOST_KEY"} {
		if storedKind(t, w, n) != "secret" {
			t.Errorf("%s was marked text", n)
		}
	}
	noFixtures(t, "doctor and reclassify", detail+out+errs+w.auditText())
}

// An agent's text hint never preselects text for a credential name.
func TestRequestTextHintOnACredentialNamePreselectsSecret(t *testing.T) {
	for _, c := range []struct {
		name    string
		wantDef int
	}{
		{"API_KEY", 0},
		{"SLACK_WEBHOOK_URL", 0},
		{"DB_USER", 1},
	} {
		t.Run(fmt.Sprint(c.name), func(t *testing.T) {
			w := newWorld(t)
			f := withBackend(t, answers(pick(c.wantDef), val("TESTSECRET_cc_new_0123456789"), pick(0)))
			f.Skip = nil
			req := envelope("request", w.outside, `"fields":[{"name":"`+c.name+`","kind":"text"}],"reason":"`+reqReason+`"`)
			if code, _, out := w.broker("request", req); code != exitcode.OK {
				t.Fatalf("code=%d out=%s", code, out)
			}
			if f.Calls[0].Default != c.wantDef {
				t.Fatalf("preselected %d, want %d", f.Calls[0].Default, c.wantDef)
			}
		})
	}
}
