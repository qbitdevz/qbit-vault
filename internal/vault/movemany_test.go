package vault

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

func countBackups(t *testing.T, home string) int {
	t.Helper()
	es, err := os.ReadDir(filepath.Join(home, "backups"))
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	return len(es)
}

// MoveManyAndPut applies every move and the new values in one write, or none
// (odd/tasks/agent-guidance.md T4b).

func TestMoveManyAndPutAppliesEverythingInOneWrite(t *testing.T) {
	v, home := newVault(t)
	tmp := t.TempDir()
	blog, shop := layerOf(t, mkRepo(t, tmp, "blog", false)), layerOf(t, mkRepo(t, tmp, "shop", false))
	mustPut(t, v, blog, "CF_API_TOKEN", rec("TESTSECRET_mm_cf"))
	mustPut(t, v, shop, "DOKPLOY_KEY", rec("TESTSECRET_mm_dok"))
	backups := countBackups(t, home)

	_, err := v.MoveManyAndPut(Layer{}, []MoveItem{{"CF_API_TOKEN", blog}, {"DOKPLOY_KEY", shop}}, Global(), Global(),
		[]string{"NEW_KEY"}, map[string]Record{"NEW_KEY": rec("TESTSECRET_mm_new")}, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, n := range []string{"CF_API_TOKEN", "DOKPLOY_KEY", "NEW_KEY"} {
		if _, l, err := v.Resolve(n, tmp); err != nil || l.Project {
			t.Fatalf("%s after the write: layer %+v err %v", n, l, err)
		}
	}
	if got := countBackups(t, home) - backups; got != 1 {
		t.Fatalf("%d backups for one write", got)
	}
}

func TestMoveManyAndPutChangesNothingWhenOneStepFails(t *testing.T) {
	v, home := newVault(t)
	tmp := t.TempDir()
	blog, shop := layerOf(t, mkRepo(t, tmp, "blog", false)), layerOf(t, mkRepo(t, tmp, "shop", false))
	mustPut(t, v, blog, "CF_API_TOKEN", rec("TESTSECRET_mm_cf"))
	mustPut(t, v, shop, "CF_API_TOKEN", rec("TESTSECRET_mm_cf2"))
	before := readFile(t, home, "vault.enc")

	// The second move clashes with the first one's name.
	_, err := v.MoveManyAndPut(Layer{}, []MoveItem{{"CF_API_TOKEN", blog}, {"CF_API_TOKEN", shop}}, Global(), Global(), nil, nil, nil)
	var me MoveError
	var exists ExistsError
	if !errors.As(err, &me) || me.Name != "CF_API_TOKEN" || !errors.As(err, &exists) {
		t.Fatalf("err = %v", err)
	}
	if got := readFile(t, home, "vault.enc"); got != before {
		t.Fatal("a failed move changed the vault")
	}
	// A new value that is taken fails after the moves were applied to the body.
	mustPut(t, v, Global(), "TAKEN", rec("TESTSECRET_mm_taken"))
	before = readFile(t, home, "vault.enc")
	_, err = v.MoveManyAndPut(Layer{}, []MoveItem{{"CF_API_TOKEN", blog}}, Global(), Global(), []string{"TAKEN"}, map[string]Record{"TAKEN": rec("TESTSECRET_mm_x")}, nil)
	if !errors.As(err, &exists) || errors.As(err, &me) {
		t.Fatalf("err = %v", err)
	}
	if got := readFile(t, home, "vault.enc"); got != before {
		t.Fatal("a failed write changed the vault")
	}
}
