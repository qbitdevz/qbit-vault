package cli

import "testing"

// `set --kind` that changes the kind of a stored entry is audited like
// `edit --kind` (odd/tasks/identifier-entries.md S6): an `edit` record with
// `kind: secret -> text` besides the `capture`. No value is ever in it.
func TestSetKindChangeIsAuditedLikeEdit(t *testing.T) {
	w := newWorld(t)
	w.setSecret("SSH_USER", "TESTSECRET_setkind_old_0123456789", "--global") // secret
	w.mustRun("TESTSECRET_setkind_new_0123456789\n", "set", "SSH_USER", "--global", "--stdin", "--kind", "text")
	edits := w.auditEvents("edit")
	if len(edits) != 1 || edits[0].Detail != "kind: secret -> text" || len(edits[0].Names) != 1 || edits[0].Names[0] != "SSH_USER" || edits[0].Layer != "global" {
		t.Fatalf("edit records after the change = %+v", edits)
	}
	if got := len(w.auditEvents("capture")); got != 2 {
		t.Fatalf("capture records = %d, want 2 (the new set and the replace)", got)
	}

	// The other way round.
	w.mustRun("TESTSECRET_setkind_new2_0123456789\n", "set", "SSH_USER", "--global", "--stdin", "--kind", "secret")
	edits = w.auditEvents("edit")
	if len(edits) != 2 || edits[1].Detail != "kind: text -> secret" {
		t.Fatalf("edit records after the way back = %+v", edits)
	}

	// The same kind, no --kind and a new name note no change.
	w.mustRun("TESTSECRET_setkind_new3_0123456789\n", "set", "SSH_USER", "--global", "--stdin", "--kind", "secret")
	w.mustRun("TESTSECRET_setkind_new4_0123456789\n", "set", "SSH_USER", "--global", "--stdin")
	w.mustRun("TESTSECRET_setkind_new5_0123456789\n", "set", "DB_NAME_X", "--global", "--stdin", "--kind", "text")
	if got := len(w.auditEvents("edit")); got != 2 {
		t.Fatalf("edit records = %d, want 2: only a real change is noted", got)
	}
	noFixtures(t, "audit", w.auditText())
}
