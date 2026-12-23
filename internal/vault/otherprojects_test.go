package vault

import (
	"encoding/json"
	"reflect"
	"strings"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/secret"
)

// OtherProjects (odd/tasks/agent-guidance.md S4): the entries stored in
// project layers other than cwd's, by name, kind, description and the layer's
// label, never a value.

func described(value, kind, desc string) Record {
	return Record{Value: secret.New("n", []byte(value)), Kind: kind, Description: desc}
}

func TestOtherProjectsListsTheNamesOfOtherLayers(t *testing.T) {
	v, _ := newVault(t)
	tmp := t.TempDir()
	repoA := mkRepo(t, tmp, "shop-api", false)
	repoB := mkRepo(t, tmp, "blog", false)
	repoC := mkRepo(t, tmp, "infra", false)
	mustPut(t, v, layerOf(t, repoB), "CF_API_TOKEN", described("TESTSECRET_op_cf", "", "Cloudflare API token"))
	mustPut(t, v, layerOf(t, repoC), "DOKPLOY_URL", described("TESTSECRET_op_dok", "text", "Dokploy panel"))

	got, err := v.OtherProjects(repoA)
	if err != nil {
		t.Fatal(err)
	}
	want := []OtherProjectSecret{
		{Name: "CF_API_TOKEN", Kind: "secret", Description: "Cloudflare API token", Project: "blog"},
		{Name: "DOKPLOY_URL", Kind: "text", Description: "Dokploy panel", Project: "infra"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %+v\nwant %+v", got, want)
	}
	// The type has no field that could carry a value, and nothing it holds is one.
	b, _ := json.Marshal(got)
	if strings.Contains(string(b), "TESTSECRET_") {
		t.Fatalf("a value reached the result: %s", b)
	}
}

func TestOtherProjectsExcludesTheCwdProjectAndTheGlobalLayer(t *testing.T) {
	v, _ := newVault(t)
	tmp := t.TempDir()
	repoA := mkRepo(t, tmp, "shop-api", false)
	repoB := mkRepo(t, tmp, "blog", false)
	sub := mkDir(t, repoA, "pkg", "deep")
	mustPut(t, v, Global(), "GLOBAL_ONE", rec("TESTSECRET_op_g"))
	mustPut(t, v, layerOf(t, repoA), "OWN_ONE", rec("TESTSECRET_op_own"))
	mustPut(t, v, layerOf(t, repoB), "THEIRS", rec("TESTSECRET_op_theirs"))

	for _, cwd := range []string{repoA, sub} {
		got, err := v.OtherProjects(cwd)
		if err != nil {
			t.Fatal(err)
		}
		if len(got) != 1 || got[0].Name != "THEIRS" || got[0].Project != "blog" {
			t.Fatalf("from %s: %+v", cwd, got)
		}
	}
}

func TestOtherProjectsIsEmptyWithNoOtherLayer(t *testing.T) {
	v, _ := newVault(t)
	tmp := t.TempDir()
	repoA := mkRepo(t, tmp, "shop-api", false)
	mustPut(t, v, Global(), "G", rec("TESTSECRET_op_g"))
	mustPut(t, v, layerOf(t, repoA), "P", rec("TESTSECRET_op_p"))
	got, err := v.OtherProjects(repoA)
	if err != nil || len(got) != 0 {
		t.Fatalf("got %+v err=%v", got, err)
	}
}

func TestOtherProjectsOutsideARepositoryEveryProjectLayerIsOther(t *testing.T) {
	v, _ := newVault(t)
	tmp := t.TempDir()
	repoA := mkRepo(t, tmp, "shop-api", false)
	repoB := mkRepo(t, tmp, "blog", false)
	plain := mkDir(t, t.TempDir(), "plain")
	skipIfInsideRepo(t, plain)
	mustPut(t, v, Global(), "G", rec("TESTSECRET_op_g"))
	mustPut(t, v, layerOf(t, repoA), "A_ONLY", rec("TESTSECRET_op_a"))
	mustPut(t, v, layerOf(t, repoB), "B_ONLY", rec("TESTSECRET_op_b"))
	got, err := v.OtherProjects(plain)
	if err != nil {
		t.Fatal(err)
	}
	var names []string
	for _, o := range got {
		names = append(names, o.Name+"@"+o.Project)
	}
	if !reflect.DeepEqual(names, []string{"A_ONLY@shop-api", "B_ONLY@blog"}) {
		t.Fatalf("got %v", names)
	}
}

// A linked worktree of the repository is the same project, not another one.
func TestOtherProjectsTreatsALinkedWorktreeAsThisProject(t *testing.T) {
	v, _ := newVault(t)
	base := t.TempDir()
	main := mkMain(t, base, "shop-api")
	wt, _ := mkLinked(t, main, base, "shop-api-feature", absolute)
	blog := mkRepo(t, base, "blog", false)
	mustPut(t, v, layerOf(t, main), "OWN", rec("TESTSECRET_op_own"))
	mustPut(t, v, layerOf(t, blog), "THEIRS", rec("TESTSECRET_op_theirs"))
	got, err := v.OtherProjects(wt)
	if err != nil || len(got) != 1 || got[0].Name != "THEIRS" {
		t.Fatalf("got %+v err=%v", got, err)
	}
}

// A paused layer of another project is still listed by name; the cwd's own
// paused layer is this project's, so it is never "other".
func TestOtherProjectsPausedLayers(t *testing.T) {
	v, _ := newVault(t)
	a := fakeRepo(t, "https://github.com/acme/shop-api.git")
	b := fakeRepo(t, "https://github.com/acme/blog.git")
	mustPut(t, v, layerOf(t, a), "OWN", rec("TESTSECRET_op_own"))
	mustPut(t, v, layerOf(t, b), "THEIRS", rec("TESTSECRET_op_theirs"))
	setOrigin(t, a, "https://github.com/someone/else.git")
	setOrigin(t, b, "https://github.com/someone/else.git")
	got, err := v.OtherProjects(a)
	if err != nil || len(got) != 1 || got[0].Name != "THEIRS" {
		t.Fatalf("got %+v err=%v", got, err)
	}
}
