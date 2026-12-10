package vault

import (
	"errors"
	"testing"
)

// SetKinds (odd/tasks/identifier-entries.md S7): the kind of several records
// changes in one locked write, everything else about them stays.

func TestSetKindsChangesOnlyTheKindsAndSkipsWhatDoesNotNeedIt(t *testing.T) {
	pinClock(t, t0)
	v, _ := newVault(t)
	a := rec("TESTSECRET_kinds_a")
	a.Description, a.Sensitive, a.Binaries = "d", true, []string{"ssh"}
	mustPut(t, v, Global(), "A_USER", a)
	mustPut(t, v, Global(), "B_USER", rec("TESTSECRET_kinds_b")) // empty kind: secret
	txt := rec("TESTSECRET_kinds_t")
	txt.Kind = "text"
	mustPut(t, v, Global(), "C_USER", txt)
	before, _, _ := v.Resolve("A_USER", t.TempDir())

	changed, err := v.SetKinds("text", []KindTarget{
		{Global(), "A_USER"}, {Global(), "B_USER"}, {Global(), "C_USER"}, {Global(), "GONE_USER"},
	})
	if err != nil || len(changed) != 2 || changed[0].Name != "A_USER" || changed[1].Name != "B_USER" {
		t.Fatalf("changed=%+v err=%v", changed, err)
	}
	got, _, _ := v.Resolve("A_USER", t.TempDir())
	if got.Kind != "text" || got.ID != before.ID || !sameValue(got, "TESTSECRET_kinds_a") || got.Description != "d" ||
		!got.Sensitive || len(got.Binaries) != 1 || got.CreatedAt != before.CreatedAt {
		t.Fatalf("a kind change touched more than the kind: %+v vs %+v", got, before)
	}
	if b, _, _ := v.Resolve("B_USER", t.TempDir()); b.Kind != "text" {
		t.Fatalf("B_USER kind=%q", b.Kind)
	}
	changed, err = v.SetKinds("secret", []KindTarget{{Global(), "A_USER"}})
	if err != nil || len(changed) != 1 {
		t.Fatalf("back to secret: %+v %v", changed, err)
	}
	if a, _, _ := v.Resolve("A_USER", t.TempDir()); a.Kind != "secret" {
		t.Fatalf("A_USER kind=%q", a.Kind)
	}
}

func TestSetKindsRefusesAnotherKindAndAPausedLayerAndWritesNothing(t *testing.T) {
	v, _ := aliasVault(t)
	root := fakeRepo(t, "https://github.com/acme/shop-api.git")
	pl := Layer{Project: true, Root: root, Label: "shop-api"}
	mustPut(t, v, Global(), "G_USER", rec("TESTSECRET_kinds_g"))
	mustPut(t, v, pl, "P_USER", rec("TESTSECRET_kinds_p"))
	before := plainBody(t, v)
	if _, err := v.SetKinds("password", []KindTarget{{Global(), "G_USER"}}); err == nil {
		t.Fatal("an invalid kind was accepted")
	}
	setOrigin(t, root, "https://github.com/other/thing.git")
	before = plainBody(t, v)
	if _, err := v.SetKinds("text", []KindTarget{{Global(), "G_USER"}, {pl, "P_USER"}}); !errors.Is(err, ErrPaused) {
		t.Fatalf("paused layer: %v", err)
	}
	if plainBody(t, v) != before {
		t.Fatal("a refused change wrote the body")
	}
	if g, _, _ := v.Resolve("G_USER", t.TempDir()); g.Kind == "text" {
		t.Fatal("a refused change was half applied")
	}
}
