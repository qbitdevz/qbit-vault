package cli

import (
	"fmt"
	"strings"
	"testing"
)

// Issue #109, regression battery (odd/tasks/identifier-entries.md S10): a
// subagent's report that uses a short user name as a word was blocked and lost.
// The test drives the public `hook user-prompt` path the way the host does,
// with the report as the prompt, so it runs on every platform in CI.

// rgWord is a short common word, the value of the SSH user: shorter than 8
// bytes, so it is matched only as a whole word and only with a grant.
const rgWord = "deploy"

// rgReport is what a subagent reports back: the word stands alone, in prose
// and in a user@host.
const rgReport = "Subagent report: connected to the staging host as deploy, ssh deploy@staging.example answered, " +
	"the service was restarted and the health check passed. Nothing else to do."

func TestRegressionSubagentReportWithAnIdentifierIsBlockedWithTheFixAndPassesOnceText(t *testing.T) {
	w := hookWorld(t)
	// Stored as before issue #109: kind secret, a short word.
	w.setSecret("SSH_USER", rgWord, "--global", "--kind", "secret")
	w.grantTo("claude:abcd1234", "SSH_USER", "session")

	code, out, errs := userPrompt(w, rgReport)
	if code != 0 || errs != "" || out != fmt.Sprintf(wantHookBlockIdentFmt, "SSH_USER") {
		t.Fatalf("secret: code=%d out=%q err=%q", code, out, errs)
	}
	for _, want := range []string{"qbit-vault edit SSH_USER --kind text", "text entries are not checked in prompts but are still redacted in command output"} {
		if !strings.Contains(out, want) {
			t.Fatalf("the block lacks %q: %s", want, out)
		}
	}
	if strings.Contains(out, "a command printed") || strings.Contains(out, rgReport) {
		t.Fatalf("the block blames a command or echoes the report: %s", out)
	}

	// The user runs the command the block gave: the same report passes.
	w.mustRun("", "edit", "SSH_USER", "--kind", "text")
	if code, out, errs := userPrompt(w, rgReport); code != 0 || errs != "" || out != "" {
		t.Fatalf("after edit --kind text: code=%d out=%q err=%q", code, out, errs)
	}
	// Still redacted in command output: text is not checked in prompts only.
	if got := w.mustRun("", execArgs("claude:abcd1234", []string{"SSH_USER"}, child(t, "leaks", "SSH_USER", 0))...); strings.Contains(got, rgWord) || !strings.Contains(got, "[REDACTED:SSH_USER]") {
		t.Fatalf("a text entry was not redacted in exec output: %q", got)
	}
}

func TestRegressionANameCreatedNowIsTextFromTheStartAndNeverBlocks(t *testing.T) {
	w := hookWorld(t)
	// Created the way a user does today: no --kind, the name decides.
	w.setSecretNoKind("DB_USER", rgWord)
	w.grantTo("claude:abcd1234", "DB_USER", "session")
	if got := storedKind(t, w, "DB_USER"); got != "text" {
		t.Fatalf("DB_USER is %s, want text", got)
	}
	for _, p := range []string{rgReport, "the database user is " + rgWord + ".", rgWord} {
		if code, out, errs := userPrompt(w, p); code != 0 || errs != "" || out != "" {
			t.Fatalf("%q: code=%d out=%q err=%q", p, code, out, errs)
		}
	}
	// A credential created the same way is still checked.
	w.setSecretNoKind("DB_PASSWORD", "TESTSECRET_regression_password_0123456789")
	if got := storedKind(t, w, "DB_PASSWORD"); got != "secret" {
		t.Fatalf("DB_PASSWORD is %s, want secret", got)
	}
	code, out, errs := userPrompt(w, "the password is TESTSECRET_regression_password_0123456789")
	if code != 0 || errs != "" || !strings.Contains(out, `"decision":"block"`) || !strings.Contains(out, "DB_PASSWORD") {
		t.Fatalf("credential: code=%d out=%q err=%q", code, out, errs)
	}
	noFixtures(t, "block message", out)
}

// setSecretNoKind stores name as `set --stdin` does when the user passes no
// --kind, so the name rule decides.
func (w *world) setSecretNoKind(name, value string) {
	w.t.Helper()
	w.mustRun(value+"\n", "set", name, "--stdin", "--global")
}
