package vault

import (
	"encoding/json"
	"errors"
	"testing"
	"time"

	"github.com/qbitdevz/qbit-vault/internal/merge"
)

// Rename (odd/tasks/repeat-requests.md S10): one locked write that moves a
// record to a new name in its layer, keeping value, metadata and previous
// value, dropping its grants.

func TestRenameKeepsTheRecordAndDropsItsGrants(t *testing.T) {
	pinClock(t, t0)
	v, _ := newVault(t)
	r := rec("TESTSECRET_one")
	r.Description, r.Sensitive, r.Binaries, r.Hosts, r.Kind = "d", true, []string{"gh"}, []string{"h.example"}, "text"
	mustPut(t, v, Global(), "OLD", r)
	r.Value = rec("TESTSECRET_two").Value
	mustPut(t, v, Global(), "OLD", r)
	mustPut(t, v, Global(), "OTHER", rec("TESTSECRET_o"))
	before, _, _ := v.Resolve("OLD", t.TempDir())
	oldID := before.ID

	ed := &fakeEditor{}
	if _, err := v.MutateGrants(func([]byte, bool) ([]byte, error) {
		return fakeBody(fakeRow{Name: "OLD", Layer: "global"}, fakeRow{Name: "OTHER", Layer: "global"}), nil
	}); err != nil {
		t.Fatal(err)
	}
	res, err := v.RenameWithGrants(Global(), "OLD", "NEW", ed)
	if err != nil || res.Changed != 1 {
		t.Fatalf("rename: res=%+v err=%v", res, err)
	}
	if _, _, err := v.Resolve("OLD", t.TempDir()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("old name resolves: %v", err)
	}
	got, l, err := v.Resolve("NEW", t.TempDir())
	if err != nil || l.Project || !sameValue(got, "TESTSECRET_two") {
		t.Fatalf("new: %v", err)
	}
	if got.Description != "d" || !got.Sensitive || got.Kind != "text" || len(got.Binaries) != 1 || len(got.Hosts) != 1 ||
		got.CreatedAt != before.CreatedAt || got.PreviousReplacedAt != before.PreviousReplacedAt || got.PreviousReplacedAt == "" {
		t.Fatalf("metadata changed: %+v vs %+v", got, before)
	}
	if got.ID == "" || got.ID == oldID {
		t.Fatalf("the record id must be new (grants never follow): %q vs %q", got.ID, oldID)
	}
	if p, _, ok := previousOf(t, v, "NEW"); !ok || p != "TESTSECRET_one" {
		t.Fatalf("previous = %q ok=%v", p, ok)
	}
	if p, _, ok := previousOf(t, v, "OLD"); ok || p != "" {
		t.Fatal("the old name keeps a previous value")
	}
	if len(ed.drops) != 1 || ed.drops[0] != [2]string{"OLD", "global"} {
		t.Fatalf("drops = %v", ed.drops)
	}
	left := map[string]bool{}
	if _, err := v.ReadGrants(func(b []byte) error {
		for _, row := range parseFake(t, b) {
			left[row.Name] = true
		}
		return nil
	}); err != nil || !left["OTHER"] || left["OLD"] {
		t.Fatalf("grants left = %v err=%v", left, err)
	}
	if _, _, err := v.Resolve("OTHER", t.TempDir()); err != nil {
		t.Fatal(err)
	}
}

func TestRenameRefusals(t *testing.T) {
	v, _ := newVault(t)
	mustPut(t, v, Global(), "OLD", rec("TESTSECRET_a"))
	mustPut(t, v, Global(), "TAKEN", rec("TESTSECRET_b"))
	proj := layerOf(t, mkRepo(t, t.TempDir(), "shop", false))
	mustPut(t, v, proj, "ONLY_HERE", rec("TESTSECRET_c"))
	before := plainBody(t, v)

	cases := []struct {
		name     string
		l        Layer
		from, to string
		want     error
	}{
		{"missing", Global(), "NOPE", "NEW", ErrNotFound},
		{"new taken", Global(), "OLD", "TAKEN", ErrExists},
		{"same name", Global(), "OLD", "OLD", ErrExists},
		{"invalid new", Global(), "OLD", "bad name", ErrInvalidName},
		{"invalid old", Global(), "bad name", "NEW", ErrInvalidName},
		{"other layer's secret", proj, "OLD", "NEW", ErrNotFound},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			ed := &fakeEditor{}
			_, err := v.RenameWithGrants(c.l, c.from, c.to, ed)
			if !errors.Is(err, c.want) {
				t.Fatalf("err = %v, want %v", err, c.want)
			}
			if len(ed.drops) != 0 || plainBody(t, v) != before {
				t.Fatal("a refused rename changed something")
			}
		})
	}
	// The same name in another layer is not a clash.
	mustPut(t, v, proj, "NEW", rec("TESTSECRET_d"))
	if _, err := v.RenameWithGrants(Global(), "OLD", "NEW", nil); err != nil {
		t.Fatalf("a name used in another layer: %v", err)
	}
}

func TestNameTaken(t *testing.T) {
	v, _ := newVault(t)
	mustPut(t, v, Global(), "A", rec("TESTSECRET_a"))
	if ok, err := v.NameTaken(Global(), "A"); err != nil || !ok {
		t.Fatalf("A: %v %v", ok, err)
	}
	if ok, err := v.NameTaken(Global(), "B"); err != nil || ok {
		t.Fatalf("B: %v %v", ok, err)
	}
	if _, err := v.NameTaken(Global(), "bad name"); !errors.Is(err, ErrInvalidName) {
		t.Fatalf("invalid: %v", err)
	}
}

// A rename leaves the old key to the tombstone rules and gives the new key a
// fresh clock, so it syncs like a deletion plus a new record.
func TestRenameStampsATombstoneAndANewClock(t *testing.T) {
	v, home := newVault(t)
	mustPut(t, v, Global(), "OLD", rec("TESTSECRET_a"))
	oldClock := hlcOf(t, home, "OLD")
	if _, err := v.RenameWithGrants(Global(), "OLD", "NEW", nil); err != nil {
		t.Fatal(err)
	}
	var b struct {
		Global     map[string]struct{ HLC string }
		Tombstones []tombstone
	}
	raw, err := v.Body()
	if err != nil || json.Unmarshal(raw, &b) != nil {
		t.Fatalf("body: %v", err)
	}
	if b.Global["NEW"].HLC == "" || b.Global["NEW"].HLC <= oldClock {
		t.Fatalf("new clock %q not above %q", b.Global["NEW"].HLC, oldClock)
	}
	if _, ok := b.Global["OLD"]; ok || len(b.Tombstones) != 1 || b.Tombstones[0].Key != "global/OLD" {
		t.Fatalf("body = %s", raw)
	}
}

// Two devices that share a version: one renames, the merge on the other
// removes the old name and brings the new one with its value and previous
// value (the rename is a change of the record, not a loss).
func TestRenameSyncsToAnotherDevice(t *testing.T) {
	pinClock(t, t0)
	a, _ := newVault(t)
	b, _ := newVault(t)
	mustPut(t, a, Global(), "OLD", rec("TESTSECRET_one"))
	mustPut(t, a, Global(), "OLD", rec("TESTSECRET_two")) // so there is a previous value
	base, err := a.Body()
	if err != nil {
		t.Fatal(err)
	}
	if err := b.ReplaceBody(base); err != nil {
		t.Fatal(err)
	}
	if _, err := a.RenameWithGrants(Global(), "OLD", "NEW", nil); err != nil {
		t.Fatal(err)
	}
	local, err := a.Body()
	if err != nil {
		t.Fatal(err)
	}
	remote, err := b.Body()
	if err != nil {
		t.Fatal(err)
	}
	parse := func(raw []byte) *merge.Body {
		var m merge.Body
		if err := json.Unmarshal(raw, &m); err != nil {
			t.Fatal(err)
		}
		return &m
	}
	merged := merge.Merge(parse(base), parse(remote), parse(local), "b", t0.Add(time.Hour))
	out, err := json.Marshal(merged)
	if err != nil {
		t.Fatal(err)
	}
	if err := b.ReplaceBody(out); err != nil {
		t.Fatal(err)
	}
	if _, _, err := b.Resolve("OLD", t.TempDir()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the other device still has the old name: %v", err)
	}
	got, _, err := b.Resolve("NEW", t.TempDir())
	if err != nil || !sameValue(got, "TESTSECRET_two") {
		t.Fatalf("the other device lacks the new name: %v", err)
	}
	if p, _, ok := previousOf(t, b, "NEW"); !ok || p != "TESTSECRET_one" {
		t.Fatalf("previous = %q ok=%v", p, ok)
	}
	if len(merged.Conflicts) != 0 {
		t.Fatalf("conflicts = %+v", merged.Conflicts)
	}
}
