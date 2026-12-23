package vault

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// OtherProjectRecords is OtherProjects with the layer to move from; MoveCheck
// says whether Move would work, without writing (odd/tasks/agent-guidance.md S3).

func TestOtherProjectRecordsCarryTheLayerAndTheMetadata(t *testing.T) {
	v, _ := newVault(t)
	tmp := t.TempDir()
	repoA := mkRepo(t, tmp, "shop-api", false)
	repoB := mkRepo(t, tmp, "blog", false)
	r := described("TESTSECRET_opr_cf", "", "Cloudflare API token")
	r.Sensitive, r.Binaries = true, []string{"curl"}
	mustPut(t, v, layerOf(t, repoB), "CF_API_TOKEN", r)

	got, err := v.OtherProjectRecords(repoA)
	if err != nil {
		t.Fatal(err)
	}
	if len(got) != 1 {
		t.Fatalf("got %+v", got)
	}
	g := got[0]
	want := layerOf(t, repoB)
	if g.Name != "CF_API_TOKEN" || g.Project != "blog" || !g.Layer.Project || g.Layer.Root != want.Root || !g.Sensitive || len(g.Binaries) != 1 || g.Binaries[0] != "curl" {
		t.Fatalf("got %+v, want layer %+v", g, want)
	}
}

func TestMoveCheckAnswersLikeMoveAndWritesNothing(t *testing.T) {
	v, home := newVault(t)
	tmp := t.TempDir()
	repoB := mkRepo(t, tmp, "blog", false)
	from := layerOf(t, repoB)
	mustPut(t, v, from, "CF_API_TOKEN", rec("TESTSECRET_mc_cf"))
	mustPut(t, v, from, "ONLY_HERE", rec("TESTSECRET_mc_only"))
	mustPut(t, v, Global(), "CF_API_TOKEN", rec("TESTSECRET_mc_global"))
	before := readFile(t, home, "vault.enc")

	if err := v.MoveCheck("ONLY_HERE", from, Global()); err != nil {
		t.Fatalf("a move that works: %v", err)
	}
	var exists ExistsError
	if err := v.MoveCheck("CF_API_TOKEN", from, Global()); !errors.As(err, &exists) || exists.Name != "CF_API_TOKEN" {
		t.Fatalf("a clash with a global name: %v", err)
	}
	if err := v.MoveCheck("MISSING", from, Global()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a missing name: %v", err)
	}
	if err := v.MoveCheck("bad name", from, Global()); !errors.Is(err, ErrInvalidName) {
		t.Fatalf("an invalid name: %v", err)
	}
	if got := readFile(t, home, "vault.enc"); got != before {
		t.Fatal("MoveCheck wrote the vault")
	}
	// The record is still where it was.
	if _, _, err := v.Resolve("ONLY_HERE", repoB); err != nil {
		t.Fatalf("after the check: %v", err)
	}
}

func readFile(t *testing.T, dir, name string) string {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(dir, name))
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
