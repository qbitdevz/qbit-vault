package cli

import (
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/exitcode"
)

// One `reclassify --yes` run across the global and the project layer is one
// locked write: exactly one backups/ snapshot, not one per entry or per layer
// (odd/tasks/identifier-entries.md S7).
func TestReclassifyYesAcrossLayersMakesOneSnapshot(t *testing.T) {
	w := rcWorld(t) // global SSH_USER and PIN, project DB_HOST look like identifiers
	before := len(w.backupIDs())
	code, out, errs := w.run("", "reclassify", "--yes")
	if code != exitcode.OK || out != "marked 3 as text: DB_HOST, PIN, SSH_USER\n" || errs != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	for _, name := range []string{"DB_HOST", "PIN", "SSH_USER"} {
		if got := storedKind(t, w, name); got != "text" {
			t.Fatalf("%s is %s, want text", name, got)
		}
	}
	if got := len(w.backupIDs()) - before; got != 1 {
		t.Fatalf("snapshots made by one run = %d, want 1", got)
	}
	// Nothing left to mark: no write, no snapshot.
	before = len(w.backupIDs())
	if code, out, _ := w.run("", "reclassify", "--yes"); code != exitcode.OK || out != "nothing to reclassify\n" {
		t.Fatalf("second run: code=%d out=%q", code, out)
	}
	if got := len(w.backupIDs()) - before; got != 0 {
		t.Fatalf("a run with nothing to do made %d snapshots", got)
	}
}
