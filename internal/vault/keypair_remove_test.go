package vault

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// RemoveManyWithGrants (odd/tasks/ssh-keys.md S9): several records of one layer
// go in one locked write, with the grants of each name and its aliases.

func removeManyVault(t *testing.T) (*Vault, string) {
	t.Helper()
	v, home := newVault(t)
	mustPut(t, v, Global(), "K_KEY", rec("TESTSECRET_k"))
	mustPut(t, v, Global(), "K_KEY_PUB", rec("ssh-ed25519 AAA"))
	mustPut(t, v, Global(), "KEEP_KEY", rec("TESTSECRET_keep"))
	if err := v.AddAlias(Global(), "K_KEY", "K_ALIAS"); err != nil {
		t.Fatal(err)
	}
	setGrants(t, v, fakeBody(
		fakeRow{Name: "K_KEY", Layer: "global"}, fakeRow{Name: "K_ALIAS", Layer: "global"},
		fakeRow{Name: "K_KEY_PUB", Layer: "global"}, fakeRow{Name: "KEEP_KEY", Layer: "global"},
		fakeRow{Name: "K_KEY", Layer: "project:/x"}))
	return v, home
}

func TestRemoveManyIsOneWriteAndDropsEveryGrant(t *testing.T) {
	v, home := removeManyVault(t)
	before := len(backupsOf(t, home))
	res, err := v.RemoveManyWithGrants(Global(), []string{"K_KEY", "K_KEY_PUB"}, &fakeEditor{})
	if err != nil {
		t.Fatal(err)
	}
	if len(backupsOf(t, home)) != before+1 {
		t.Fatal("not a single vault write")
	}
	if res.Changed != 3 {
		t.Fatalf("grants dropped = %d, want 3 (the name, its alias and the pair)", res.Changed)
	}
	for _, n := range []string{"K_KEY", "K_KEY_PUB", "K_ALIAS"} {
		if _, _, err := v.Resolve(n, t.TempDir()); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s is still there: %v", n, err)
		}
	}
	if r, _, err := v.Resolve("KEEP_KEY", t.TempDir()); err != nil || !sameValue(r, "TESTSECRET_keep") {
		t.Fatalf("another record was touched: %v", err)
	}
	body, _ := getGrants(t, v)
	left := map[string]string{}
	for _, r := range parseFake(t, body) {
		left[r.Name] = r.Layer
	}
	// The grants of the other layer's K_KEY and of KEEP_KEY stay.
	if len(left) != 2 || left["KEEP_KEY"] != "global" || left["K_KEY"] != "project:/x" {
		t.Fatalf("grants left = %v", left)
	}
	// Nothing is kept as a previous value: a remove is not a replace.
	if prev, err := v.PreviousValues(); err != nil || len(prev) != 0 {
		t.Fatalf("previous values = %d err=%v", len(prev), err)
	}
}

func TestRemoveManyWithoutAGrantsEditorOrGrants(t *testing.T) {
	v, _ := newVault(t)
	mustPut(t, v, Global(), "A_KEY", rec("a"))
	mustPut(t, v, Global(), "B_KEY", rec("b"))
	if _, err := v.RemoveManyWithGrants(Global(), []string{"A_KEY", "B_KEY"}, nil); err != nil {
		t.Fatal(err)
	}
	if all, err := v.ListAll(); err != nil || len(all) != 0 {
		t.Fatalf("records left: %d err=%v", len(all), err)
	}
	// No grants file at all: nothing to drop.
	v, _ = newVault(t)
	mustPut(t, v, Global(), "A_KEY", rec("a"))
	res, err := v.RemoveManyWithGrants(Global(), []string{"A_KEY"}, &fakeEditor{})
	if err != nil || res.Changed != 0 {
		t.Fatalf("res=%+v err=%v", res, err)
	}
}

func TestRemoveManyChangesNothingWhenOneNameIsMissing(t *testing.T) {
	v, home := removeManyVault(t)
	live, _ := os.ReadFile(filepath.Join(home, vaultFile))
	grantsBefore, _ := getGrants(t, v)
	_, err := v.RemoveManyWithGrants(Global(), []string{"K_KEY", "NOPE_KEY"}, &fakeEditor{})
	if !errors.Is(err, ErrNotFound) || !strings.Contains(err.Error(), "NOPE_KEY") {
		t.Fatalf("err = %v, want not-found naming NOPE_KEY", err)
	}
	if now, _ := os.ReadFile(filepath.Join(home, vaultFile)); string(now) != string(live) {
		t.Fatal("a refused removal changed the vault file")
	}
	if g, _ := getGrants(t, v); string(g) != string(grantsBefore) {
		t.Fatal("a refused removal changed the grants")
	}
	if _, _, err := v.Resolve("K_KEY", t.TempDir()); err != nil {
		t.Fatalf("K_KEY was removed next to a missing name: %v", err)
	}
}

// A grants edit that fails is found before the vault is written: both records
// are still there and the files are byte for byte what they were.
func TestRemoveManyWithAFailingGrantsEditLeavesTheVaultUnchanged(t *testing.T) {
	v, home := removeManyVault(t)
	live, _ := os.ReadFile(filepath.Join(home, vaultFile))
	grantsBefore, _ := getGrants(t, v)
	before := len(backupsOf(t, home))
	_, err := v.RemoveManyWithGrants(Global(), []string{"K_KEY", "K_KEY_PUB"}, failingEditor{})
	if err == nil {
		t.Fatal("a failing grants edit was not reported")
	}
	var step GrantsStepError
	if errors.As(err, &step) {
		t.Fatalf("the failure was found after the vault was written: %v", err)
	}
	if now, _ := os.ReadFile(filepath.Join(home, vaultFile)); string(now) != string(live) || len(backupsOf(t, home)) != before {
		t.Fatal("the vault changed although the grants edit failed")
	}
	if g, _ := getGrants(t, v); string(g) != string(grantsBefore) {
		t.Fatal("the grants changed")
	}
	for _, n := range []string{"K_KEY", "K_KEY_PUB"} {
		if _, _, err := v.Resolve(n, t.TempDir()); err != nil {
			t.Fatalf("%s was removed: %v", n, err)
		}
	}
}

func TestRemoveManyDropsAnEmptiedProjectLayerAndRejectsBadInput(t *testing.T) {
	v, _ := newVault(t)
	repo := mkRepo(t, t.TempDir(), "shop", false)
	pl := layerOf(t, repo)
	mustPut(t, v, pl, "P_KEY", rec("p"))
	mustPut(t, v, pl, "P_KEY_PUB", rec("pub"))
	if _, err := v.RemoveManyWithGrants(pl, []string{"P_KEY", "P_KEY_PUB"}, nil); err != nil {
		t.Fatal(err)
	}
	if all, err := v.ListAll(); err != nil || len(all) != 0 {
		t.Fatalf("records left: %d err=%v", len(all), err)
	}

	for name, args := range map[string][]string{
		"no names":   {},
		"same twice": {"A_KEY", "A_KEY"},
		"bad name":   {"A_KEY", "bad name"},
	} {
		mustPut(t, v, Global(), "A_KEY", rec("a"))
		if _, err := v.RemoveManyWithGrants(Global(), args, nil); err == nil {
			t.Fatalf("%s was accepted", name)
		}
		if _, _, err := v.Resolve("A_KEY", t.TempDir()); err != nil {
			t.Fatalf("%s: A_KEY was removed", name)
		}
	}
	if _, err := v.RemoveManyWithGrants(Layer{Project: true}, []string{"A_KEY"}, nil); err == nil {
		t.Fatal("a project layer without a root was accepted")
	}
}
