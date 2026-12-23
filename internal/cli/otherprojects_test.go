package cli

import (
	"os"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/exitcode"
)

// other_projects on `list` (odd/tasks/agent-guidance.md S4): the names, kinds,
// descriptions and project labels of secrets stored in other projects' layers;
// never a value, a grant or a way to use them from here.

const (
	opCF      = "TESTSECRET_op_cf_value"
	opDokploy = "TESTSECRET_op_dokploy_value"
	opOwn     = "TESTSECRET_op_own_value"
	opGlobal  = "TESTSECRET_op_global_value"
)

// opWorld: global G, shop-api (w.repo) with OWN, blog with CF_API_TOKEN and
// infra with DOKPLOY_URL (a text entry).
func opWorld(t *testing.T) *world {
	t.Helper()
	pinClock(t)
	w := newWorld(t)
	w.setSecret("G", opGlobal, "--global")
	w.inRepo()
	w.setSecret("OWN", opOwn, "--project")
	t.Chdir(bpRepo(t, w, "blog"))
	w.mustRun(opCF+"\n", "set", "CF_API_TOKEN", "--stdin", "--project", "--kind", "secret", "--description", "Cloudflare API token")
	t.Chdir(bpRepo(t, w, "infra"))
	w.mustRun(opDokploy+"\n", "set", "DOKPLOY_URL", "--stdin", "--project", "--kind", "text", "--description", "Dokploy panel")
	w.outRepo()
	return w
}

func otherProjects(t *testing.T, w *world, cwd string) ([]map[string]any, map[string]any, string) {
	t.Helper()
	code, m, out := w.broker("list", envelope("list", cwd, ""))
	if code != exitcode.OK || m["ok"] != true {
		t.Fatalf("list in %s: code=%d out=%s", cwd, code, out)
	}
	if _, err := bpSchema(t).Response("list", []byte(out)); err != nil {
		t.Fatalf("list breaks the contract schema: %v\n%s", err, out)
	}
	var es []map[string]any
	raw, _ := m["other_projects"].([]any)
	for _, x := range raw {
		es = append(es, x.(map[string]any))
	}
	return es, m, out
}

func TestListNamesSecretsStoredInOtherProjects(t *testing.T) {
	w := opWorld(t)
	es, m, out := otherProjects(t, w, w.repo)
	want := []map[string]any{
		{"name": "CF_API_TOKEN", "kind": "secret", "description": "Cloudflare API token", "project": "blog"},
		{"name": "DOKPLOY_URL", "kind": "text", "description": "Dokploy panel", "project": "infra"},
	}
	if !reflect.DeepEqual(es, want) {
		t.Fatalf("other_projects = %v\nwant %v", es, want)
	}
	// By name only: no value, no grant, no path of another repository.
	for _, v := range []string{opCF, opDokploy, opOwn, opGlobal, filepath.Join(filepath.Dir(w.repo), "blog")} {
		if strings.Contains(out, v) {
			t.Fatalf("list output carries %q: %s", v, out)
		}
	}
	// They are not entries of this directory's own list.
	for _, s := range m["secrets"].([]any) {
		switch s.(map[string]any)["name"] {
		case "CF_API_TOKEN", "DOKPLOY_URL":
			t.Fatalf("an other-project name is listed as usable: %v", s)
		}
	}
}

func TestOtherProjectsExcludeTheCwdProjectAndTheGlobalLayer(t *testing.T) {
	w := opWorld(t)
	es, _, _ := otherProjects(t, w, w.repo)
	for _, e := range es {
		if e["name"] == "OWN" || e["name"] == "G" || e["project"] == "shop-api" {
			t.Fatalf("own or global entry in other_projects: %v", e)
		}
	}
	// A subdirectory is still this project.
	sub := filepath.Join(w.repo, "pkg")
	if err := os.MkdirAll(sub, 0o700); err != nil {
		t.Fatal(err)
	}
	if es, _, _ = otherProjects(t, w, sub); len(es) != 2 {
		t.Fatalf("from a subdirectory: %v", es)
	}
}

func TestOtherProjectsAreOmittedWhenThereAreNone(t *testing.T) {
	pinClock(t)
	w := newWorld(t)
	w.setSecret("G", opGlobal, "--global")
	w.inRepo()
	w.setSecret("OWN", opOwn, "--project")
	w.outRepo()
	code, m, out := w.broker("list", envelope("list", w.repo, ""))
	if code != exitcode.OK {
		t.Fatalf("code=%d out=%s", code, out)
	}
	if _, has := m["other_projects"]; has {
		t.Fatalf("other_projects present with none: %s", out)
	}
}

func TestOutsideARepositoryEveryProjectLayerIsOther(t *testing.T) {
	w := opWorld(t)
	es, _, _ := otherProjects(t, w, w.outside)
	var got []string
	for _, e := range es {
		got = append(got, e["name"].(string)+"@"+e["project"].(string))
	}
	want := []string{"CF_API_TOKEN@blog", "DOKPLOY_URL@infra", "OWN@shop-api"}
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("got %v, want %v", got, want)
	}
}

// The names stay unusable from here: list writes no grant and no value, and
// exec and check of such a name refuse exactly as they did before.
func TestOtherProjectNamesStayUnusableFromHere(t *testing.T) {
	w := opWorld(t)
	exe := child(t, "leaks", "TOKEN", 0)
	execReq := envelope("exec", w.repo, `"command":`+jsonString(exe)+`,"secrets":[{"name":"TOKEN","from":"CF_API_TOKEN"}]`)
	checkReq := envelope("check", w.repo, `"names":["CF_API_TOKEN"]`)
	refuse := func() (string, string) {
		t.Helper()
		ec, em, eout := w.broker("exec", execReq)
		cc, cm, cout := w.broker("check", checkReq)
		if ec != exitcode.Refusal || refusalType(em) != "unknown_secret" || cc != exitcode.Refusal || refusalType(cm) != "unknown_secret" {
			t.Fatalf("exec code=%d %s\ncheck code=%d %s", ec, eout, cc, cout)
		}
		return eout, cout
	}
	execBefore, checkBefore := refuse()
	filesBefore := opVaultFiles(t, w)
	auditBefore := len(w.records())

	otherProjects(t, w, w.repo)

	if got := opVaultFiles(t, w); !reflect.DeepEqual(got, filesBefore) {
		t.Fatal("list changed the vault or the grants")
	}
	if n := len(w.records()); n != auditBefore {
		t.Fatalf("list wrote %d audit records", n-auditBefore)
	}
	execAfter, checkAfter := refuse()
	if execAfter != execBefore || checkAfter != checkBefore {
		t.Fatalf("refusals changed after list:\n%s\n%s\n%s\n%s", execBefore, execAfter, checkBefore, checkAfter)
	}
}

func opVaultFiles(t *testing.T, w *world) map[string]string {
	t.Helper()
	out := map[string]string{}
	for _, n := range []string{"vault.enc", "grants.enc"} {
		b, err := os.ReadFile(filepath.Join(w.home, n))
		if err != nil && !os.IsNotExist(err) { // no grants file yet: none is written either
			t.Fatal(err)
		}
		out[n] = string(b)
	}
	return out
}
