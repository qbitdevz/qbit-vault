package cli

import (
	"strings"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/audit"
	"github.com/qbitdevz/qbit-vault/internal/exitcode"
	"github.com/qbitdevz/qbit-vault/internal/vault"
)

// Follow-ups of the native reviews of v1.13.0 (odd/tasks/identifier-entries.md
// L10, odd/tasks/ssh-keygen.md L5).

// reclassify skips a paused project layer when no layer is named, and refuses
// it when --project names it; nothing in it changes either way.
func TestReclassifySkipsAndRefusesAPausedLayer(t *testing.T) {
	w := newWorld(t)
	w.setOrigin(originA)
	w.inRepo()
	w.setSecret("DB_HOST", rcLong+"_h", "--project", "--kind", "secret")
	w.setSecret("SSH_USER", rcLong+"_u", "--global", "--kind", "secret")
	w.setOrigin(originB)

	code, out, errs := w.run("", "reclassify", "--yes")
	if code != exitcode.OK || out != "marked 1 as text: SSH_USER\n" || errs != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	before := w.snapshot()
	code, out, errs = w.run("", "reclassify", "--project", "--yes")
	if code == exitcode.OK || out != "" || !strings.Contains(errs, "paused") {
		t.Fatalf("--project on a paused layer: code=%d out=%q err=%q", code, out, errs)
	}
	if w.snapshot() != before {
		t.Fatal("a refused reclassify changed the vault")
	}
}

// A grant that cannot be made is refused before the Kind question, so the
// user answers nothing in vain.
func TestSetRefusesAnImpossibleGrantBeforeTheKindQuestion(t *testing.T) {
	w := newWorld(t)
	w.outRepo()
	f := withBackend(t, answers())
	f.Skip = nil
	code, _, errs := w.run("", "set", "NEW_USER", "--global", "--sensitive", "--grant", "session", "--session", "claude:abcd1234")
	if code == exitcode.OK || errs == "" {
		t.Fatalf("code=%d err=%q", code, errs)
	}
	if len(f.Calls) != 0 {
		t.Fatalf("asked %d questions before refusing the grant: %+v", len(f.Calls), f.Calls)
	}
}

// --force replaces the pair even when ending the old grants fails: the
// command says so, still audits and keeps the new key.
func TestSSHKeygenForceWithAFailedGrantsStepIsReportedAndAudited(t *testing.T) {
	w := newWorld(t)
	w.mustRun("", "ssh-keygen", skName)
	oldPub := w.value(skPub)

	old := newGrantsEditor
	newGrantsEditor = func() vault.GrantsEditor { return failingDrop{} }
	code, out, errs := w.run("", "ssh-keygen", skName, "--force", "--yes")
	newGrantsEditor = old
	want := "error: stored SSH key " + skName + " (global), but ending the permissions of the old key failed; they are inert and cannot apply to the new key\n"
	if code != exitcode.Failure || out != "" || errs != want {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	if w.value(skPub) == oldPub {
		t.Fatal("the key pair was not replaced")
	}
	if recs := w.auditEvents(audit.EventSSHKeygen); len(recs) != 2 {
		t.Fatalf("ssh-keygen audit records = %d, want 2", len(recs))
	}
}

// Spaces around --comment are trimmed, so the public line and the key agree.
func TestSSHKeygenCommentIsTrimmed(t *testing.T) {
	w := newWorld(t)
	w.mustRun("", "ssh-keygen", skName, "--comment", "  deploy key  ")
	if pub := w.value(skPub); !strings.HasSuffix(pub, " deploy key") || strings.Contains(pub, "  ") {
		t.Fatalf("public key = %q", pub)
	}
}
