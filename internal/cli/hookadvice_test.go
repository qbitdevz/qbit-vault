package cli

import (
	"strings"
	"testing"
)

// Issue #109: the block message of the user-prompt hook tells the user how to
// stop an identifier from blocking prompts (odd/tasks/identifier-entries.md S2).

func TestHookUserPromptAdviceDependsOnWhetherTheEntryLooksLikeAnIdentifier(t *testing.T) {
	const (
		user = "TESTSECRET_advice_user_0123456789"
		host = "TESTSECRET_advice_host_0123456789"
		key  = "TESTSECRET_advice_key_0123456789"
	)
	w := newExecWorld(t)
	w.setSecret("SSH_USER", user, "--global")
	w.setSecret("DB_HOST", host, "--global")
	w.setSecret("API_KEY", key, "--global")

	code, out, errs := userPrompt(w, "ssh "+user)
	if code != 0 || errs != "" || out != wantHookBlockIdentFmtFor("SSH_USER") {
		t.Fatalf("identifier: code=%d out=%q err=%q", code, out, errs)
	}
	noFixtures(t, "identifier block", out+errs)

	code, out, errs = userPrompt(w, "key "+key)
	if code != 0 || errs != "" || out != strings.ReplaceAll(wantHookBlockFmt, "%[1]s", "API_KEY") {
		t.Fatalf("not an identifier: code=%d out=%q err=%q", code, out, errs)
	}
	noFixtures(t, "block", out+errs)

	// Several identifiers: the first name, and "these entries".
	code, out, errs = userPrompt(w, user+" at "+host)
	want := strings.ReplaceAll(wantHookBlockIdentFmt, "%[1]s is", "these entries are")
	want = strings.ReplaceAll(want, "If it is secret, it reached", "If they are secret, they reached")
	want = strings.ReplaceAll(want, "refer to it by name", "refer to them by name")
	want = strings.ReplaceAll(want, "stored secret %[1]s", "stored secrets DB_HOST, SSH_USER")
	want = strings.ReplaceAll(want, "%[1]s", "DB_HOST")
	if code != 0 || errs != "" || out != want {
		t.Fatalf("several: code=%d out=%q\nwant=%q err=%q", code, out, want, errs)
	}
	noFixtures(t, "several block", out+errs)

	// Mixed: the entry that does not look like an identifier decides the advice.
	code, out, errs = userPrompt(w, user+" and "+key)
	// Its edit hint names the entry that does look like one (S8).
	want = strings.ReplaceAll(wantHookBlockFmt, "stored secret %[1]s", "stored secrets API_KEY, SSH_USER")
	want = strings.ReplaceAll(want, "If NAME is not secret", "If SSH_USER is not secret")
	want = strings.ReplaceAll(want, "edit NAME --kind text", "edit SSH_USER --kind text")
	if code != 0 || errs != "" || out != want {
		t.Fatalf("mixed: code=%d out=%q\nwant=%q err=%q", code, out, want, errs)
	}
	noFixtures(t, "mixed block", out+errs)

	// Once the identifier is a text entry the prompt is let through.
	w.mustRun("", "edit", "SSH_USER", "--kind", "text")
	if code, out, errs := userPrompt(w, "ssh "+user); code != 0 || errs != "" || out != "" {
		t.Fatalf("text: code=%d out=%q err=%q", code, out, errs)
	}
}

func wantHookBlockIdentFmtFor(name string) string {
	return strings.ReplaceAll(wantHookBlockIdentFmt, "%[1]s", name)
}
