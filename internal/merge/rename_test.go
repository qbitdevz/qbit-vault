package merge

import "testing"

// A rename is a deletion of the old key and a new record under the new key
// (docs/STORAGE.md § Stamping): records are keyed by name, so it travels
// through the merge as two ordinary changes, with no special case.

// renamed applies a rename of global OLD to NEW stamped at h to b.
func renamed(b *Body, h string) {
	r := b.Global["OLD"]
	delete(b.Global, "OLD")
	b.Tombstones = append(b.Tombstones, Tombstone{Key: "global/OLD", HLC: h, DeletedBy: "a"})
	r["hlc"] = rec("", h)["hlc"]
	b.Global["NEW"] = r
}

func has(b *Body, name string) bool { _, ok := b.Global[name]; return ok }

func tombstoned(b *Body, key string) bool {
	for _, ts := range b.Tombstones {
		if ts.Key == key {
			return true
		}
	}
	return false
}

func TestRenamePropagatesToAnUnchangedDevice(t *testing.T) {
	b1 := hlc(1, "a")
	base, local, remote := body(), body(), body()
	for _, b := range []*Body{base, local, remote} {
		b.Global["OLD"] = rec("v1", b1)
	}
	renamed(local, hlc(5, "a"))

	for name, m := range map[string]*Body{
		"local renamed":  Merge(base, local, remote, "a", now),
		"remote renamed": Merge(base, remote, local, "b", now),
	} {
		if has(m, "OLD") || val(t, m, "NEW") != "v1" || len(m.Conflicts) != 0 {
			t.Fatalf("%s: old=%v new=%q conflicts=%+v", name, has(m, "OLD"), val(t, m, "NEW"), m.Conflicts)
		}
		if !tombstoned(m, "global/OLD") || tombstoned(m, "global/NEW") {
			t.Fatalf("%s: tombstones = %+v", name, m.Tombstones)
		}
	}
}

func TestRenameAgainstAnEditOfTheOldNameKeepsTheEdit(t *testing.T) {
	b1 := hlc(1, "a")
	base, local, remote := body(), body(), body()
	for _, b := range []*Body{base, local, remote} {
		b.Global["OLD"] = rec("v1", b1)
	}
	renamed(local, hlc(5, "a"))
	remote.Global["OLD"] = rec("edited", hlc(9, "b")) // the other device edited OLD afterwards

	m := Merge(base, local, remote, "a", now)
	// Nothing is lost: the later edit stays under the old name, the rename
	// created the new one, and the deletion it lost is kept as a conflict.
	if val(t, m, "OLD") != "edited" || val(t, m, "NEW") != "v1" {
		t.Fatalf("old=%q new=%q", val(t, m, "OLD"), val(t, m, "NEW"))
	}
	if len(m.Conflicts) != 1 || m.Conflicts[0].Key != "global/OLD" || !m.Conflicts[0].Deleted {
		t.Fatalf("conflicts = %+v", m.Conflicts)
	}
}

func TestRenameBackLeavesNoStaleTombstone(t *testing.T) {
	b1 := hlc(1, "a")
	base, local, remote := body(), body(), body()
	for _, b := range []*Body{base, local, remote} {
		b.Global["OLD"] = rec("v1", b1)
	}
	// OLD -> NEW and back: OLD is live again, so its tombstone must not stay.
	renamed(local, hlc(5, "a"))
	local.Global["OLD"] = rec("v1", hlc(7, "a"))
	delete(local.Global, "NEW")
	local.Tombstones = []Tombstone{{Key: "global/NEW", HLC: hlc(7, "a"), DeletedBy: "a"}}

	m := Merge(base, local, remote, "a", now)
	if val(t, m, "OLD") != "v1" || has(m, "NEW") || tombstoned(m, "global/OLD") {
		t.Fatalf("old=%q new=%v tombs=%+v", val(t, m, "OLD"), has(m, "NEW"), m.Tombstones)
	}
}
