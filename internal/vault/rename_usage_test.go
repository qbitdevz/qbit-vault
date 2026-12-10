package vault

import (
	"os"
	"path/filepath"
	"testing"
	"time"
)

// T10 item 5: a rename changes the name and the record id, not the value, so
// the last-use history of this device moves to the new id in the same step.

func TestRenameKeepsTheUsageHistory(t *testing.T) {
	pinClock(t, t0)
	v, _ := newVault(t)
	mustPut(t, v, Global(), "OLD", rec("TESTSECRET_one"))
	mustPut(t, v, Global(), "OTHER", rec("TESTSECRET_o"))
	oldID, otherID := idOf(t, v, "OLD"), idOf(t, v, "OTHER")
	t1, t2 := t0, t0.Add(time.Hour)
	if err := v.RecordUses([]string{oldID, otherID}, t1, 0); err != nil {
		t.Fatal(err)
	}
	if err := v.RecordUses([]string{oldID}, t2, 3); err != nil { // a failed run: the last success stays
		t.Fatal(err)
	}
	before, err := v.Usage()
	if err != nil {
		t.Fatal(err)
	}

	if _, err := v.RenameWithGrants(Global(), "OLD", "NEW", &fakeEditor{}); err != nil {
		t.Fatal(err)
	}
	newID := idOf(t, v, "NEW")
	if newID == oldID {
		t.Fatal("the record id must be new")
	}
	got, err := v.Usage()
	if err != nil {
		t.Fatal(err)
	}
	u := got[newID]
	w := before[oldID]
	if u.LastUsedAt != w.LastUsedAt || u.LastUsedAt != t2.Format(time.RFC3339) || u.LastOKAt != w.LastOKAt || u.LastOKAt != t1.Format(time.RFC3339) ||
		u.LastExitCode == nil || *u.LastExitCode != 3 {
		t.Fatalf("history of the renamed record = %+v, want %+v", u, w)
	}
	if _, has := got[oldID]; has {
		t.Fatal("the old id keeps an entry")
	}
	if o, w := got[otherID], before[otherID]; o.LastUsedAt != w.LastUsedAt || o.LastOKAt != w.LastOKAt || o.LastExitCode == nil || *o.LastExitCode != *w.LastExitCode {
		t.Fatalf("the neighbour's history changed: %+v", got[otherID])
	}
}

func TestRenameWithoutHistoryOrWithAnUnreadableFileStillRenames(t *testing.T) {
	pinClock(t, t0)
	v, home := newVault(t)
	mustPut(t, v, Global(), "OLD", rec("TESTSECRET_one"))
	// No usage file at all: the rename does not create one.
	if _, err := v.RenameWithGrants(Global(), "OLD", "NEW", &fakeEditor{}); err != nil {
		t.Fatal(err)
	}
	if got, err := v.Usage(); err != nil || len(got) != 0 {
		t.Fatalf("usage = %v err=%v", got, err)
	}
	if _, err := os.Stat(filepath.Join(home, UsageFile)); err == nil {
		t.Fatal("a rename of a record never used created the usage file")
	}
	// A file that cannot be trusted is only lost history, never a failed rename.
	if err := os.WriteFile(filepath.Join(home, UsageFile), []byte("not an envelope"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := v.RenameWithGrants(Global(), "NEW", "NEWER", &fakeEditor{}); err != nil {
		t.Fatalf("rename with an unreadable usage file: %v", err)
	}
	if _, _, err := v.Resolve("NEWER", t.TempDir()); err != nil {
		t.Fatal(err)
	}
}
