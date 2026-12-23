package vault

import (
	"errors"
	"path/filepath"
	"testing"
)

// MoveManyAndPut is whole or nothing when the world changes under the request
// (odd/tasks/agent-guidance.md T4c).

// When the grants cannot be saved after the vault was, the vault and its state
// are put back: the record is still in its project and a later write works.
func TestMoveManyAndPutRestoresTheVaultWhenTheGrantsCannotBeSaved(t *testing.T) {
	v, home := newVault(t)
	blog := layerOf(t, mkRepo(t, t.TempDir(), "blog", false))
	mustPut(t, v, blog, "CF_API_TOKEN", rec("TESTSECRET_mm_cf"))
	setGrants(t, v, fakeBody(fakeRow{Name: "CF_API_TOKEN", Layer: blog.Key()}))
	vaultBefore, stateBefore := readFile(t, home, "vault.enc"), readFile(t, home, "state.json")

	boom := errors.New("disk full")
	old := beforeRename
	beforeRename = func(_, target string) error {
		if filepath.Base(target) == grantsFile {
			return boom
		}
		return nil
	}
	t.Cleanup(func() { beforeRename = old })
	move := []MoveItem{{"CF_API_TOKEN", blog}}
	_, err := v.MoveManyAndPut(Layer{}, move, Global(), Global(), nil, nil, &fakeEditor{})
	var step GrantsStepError
	if !errors.Is(err, boom) || errors.As(err, &step) {
		t.Fatalf("err = %v", err)
	}
	if readFile(t, home, "vault.enc") != vaultBefore || readFile(t, home, "state.json") != stateBefore {
		t.Fatal("the vault was not put back")
	}
	beforeRename = old
	if _, err := v.MoveManyAndPut(Layer{}, move, Global(), Global(), nil, nil, &fakeEditor{}); err != nil {
		t.Fatalf("a later write: %v", err)
	}
}

// A grants edit that fails writes nothing; and the requesting project is
// checked inside the write: one that holds the moved name or an alias of it
// would hide the moved record, and a paused one takes no move.
func TestMoveManyAndPutChecksTheRequestingProjectInsideTheWrite(t *testing.T) {
	v, home := newVault(t)
	tmp := t.TempDir()
	blog, shop := layerOf(t, mkRepo(t, tmp, "blog", false)), layerOf(t, mkRepo(t, tmp, "shop", false))
	mustPut(t, v, blog, "CF_API_TOKEN", rec("TESTSECRET_mm_cf"))
	mustPut(t, v, shop, "OWN_KEY", rec("TESTSECRET_mm_own"))
	setGrants(t, v, fakeBody(fakeRow{Name: "CF_API_TOKEN", Layer: blog.Key()}))
	move := []MoveItem{{"CF_API_TOKEN", blog}}
	before := readFile(t, home, "vault.enc")
	unchanged := func(what string, err error) {
		t.Helper()
		if err == nil || readFile(t, home, "vault.enc") != before {
			t.Fatalf("%s: err = %v, vault changed: %v", what, err, readFile(t, home, "vault.enc") != before)
		}
	}

	_, err := v.MoveManyAndPut(Layer{}, move, Global(), Global(), nil, nil, failingEditor{})
	unchanged("a failing grants edit", err)

	var exists ExistsError
	if err := v.AddAlias(shop, "OWN_KEY", "CF_API_TOKEN"); err != nil {
		t.Fatal(err)
	}
	before = readFile(t, home, "vault.enc")
	_, err = v.MoveManyAndPut(shop, move, Global(), Global(), nil, nil, nil)
	unchanged("an alias of the name", err)
	if !errors.As(err, &exists) || !exists.Alias {
		t.Fatalf("an alias of the name: err = %v", err)
	}
	news := layerOf(t, mkRepo(t, tmp, "news", false))
	mustPut(t, v, news, "CF_API_TOKEN", rec("TESTSECRET_mm_own_cf"))
	before = readFile(t, home, "vault.enc")
	_, err = v.MoveManyAndPut(news, move, Global(), Global(), nil, nil, nil)
	unchanged("the name", err)
	if !errors.As(err, &exists) {
		t.Fatalf("the name: err = %v", err)
	}

	paused := layerOf(t, fakeRepo(t, "https://github.com/acme/shop-api.git"))
	mustPut(t, v, paused, "P_KEY", rec("TESTSECRET_mm_p"))
	setOrigin(t, paused.Root, "https://github.com/other/thing.git")
	before = readFile(t, home, "vault.enc")
	_, err = v.MoveManyAndPut(paused, move, Global(), Global(), nil, nil, nil)
	unchanged("a paused project", err)
	var me MoveError
	if !errors.Is(err, ErrPaused) || errors.As(err, &me) {
		t.Fatalf("a paused project: err = %v", err)
	}
}
