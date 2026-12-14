package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/conformance"
	"github.com/qbitdevz/qbit-vault/internal/exitcode"
	"github.com/qbitdevz/qbit-vault/internal/grants"
)

// The all_projects scope over the broker contract
// (odd/tasks/all-projects-grant.md S9, S14): the `grant` op routes through the
// same Validate as the CLI with the repository root of the envelope's cwd, and
// every answer validates against the pinned schema.

func bpSchema(t *testing.T) *conformance.Schema {
	t.Helper()
	sch, err := conformance.Load(filepath.Join(pkgDir, "..", "..", "contracts", "secrets-broker", "v1", "secrets-broker.v1.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	return sch
}

// bpWorld is a world with a global A (binaries gh) and a project P in w.repo.
func bpWorld(t *testing.T) *world {
	t.Helper()
	pinClock(t)
	w := newWorld(t)
	w.mustRun("TESTSECRET_bp_a\n", "set", "A", "--global", "--stdin")
	w.inRepo()
	w.mustRun("TESTSECRET_bp_p\n", "set", "P", "--project", "--stdin")
	w.outRepo()
	return w
}

func bpRepo(t *testing.T, w *world, name string) string {
	t.Helper()
	dir := filepath.Join(filepath.Dir(w.repo), name)
	if err := os.MkdirAll(filepath.Join(dir, ".git"), 0o700); err != nil {
		t.Fatal(err)
	}
	return dir
}

// bpGrant sends the grant op for all_projects with a fresh prompt token.
func (w *world) bpGrant(cwd, name, layer string) (int, map[string]any, string) {
	w.t.Helper()
	tok := w.issueToken(name, layer, grants.ScopeAllProjects, "")
	return w.broker("grant", envelope("grant", cwd, `"name":"`+name+`","layer":"`+layer+`","scope":"all_projects","prompt_token":`+jsonString(tok)))
}

func TestCapabilitiesAnswerHasTheAllProjectsRow(t *testing.T) {
	w := newWorld(t)
	code, m, out := w.broker("capabilities", envelope("capabilities", w.outside, ""))
	if code != exitcode.OK || m["all_projects_scope"] != float64(1) || m["capabilities"] != "1.1" {
		t.Fatalf("code=%d out=%s", code, out)
	}
	if _, err := bpSchema(t).Response("capabilities", []byte(out)); err != nil {
		t.Fatalf("capabilities break the contract schema: %v\n%s", err, out)
	}
}

// S9: the grant op creates it from inside a repository, with the root of the
// envelope's cwd; another repository then sees it in list, and so does the
// policy.
func TestBrokerGrantAllProjects(t *testing.T) {
	w := bpWorld(t)
	sch := bpSchema(t)
	code, m, out := w.bpGrant(w.repo, "A", "global")
	if code != exitcode.OK || m["ok"] != true {
		t.Fatalf("grant in a repository: code=%d out=%s", code, out)
	}
	if g := m["grant"].(map[string]any); g["scope"] != "all_projects" || g["expires_at"] != nil || len(g) != 2 {
		t.Fatalf("grant=%v", g)
	}
	if _, err := sch.Response("grant", []byte(out)); err != nil {
		t.Fatalf("grant answer breaks the contract schema: %v\n%s", err, out)
	}
	if got := w.records("--event", "grant"); len(got) != 1 || got[0].Scope != "all_projects" || got[0].Detail != "prompt token" {
		t.Fatalf("audit: %+v", got)
	}

	other := bpRepo(t, w, "blog")
	for _, dir := range []string{w.repo, other} {
		e, _ := w.listed(dir, "A") // schema-checked
		g, _ := e["grant"].(map[string]any)
		if g["scope"] != "all_projects" || g["expires_at"] != nil || len(g) != 2 {
			t.Fatalf("list in %s: grant=%v", dir, e["grant"])
		}
	}
	_, _, out = w.broker("list", envelope("list", other, ""))
	if !strings.Contains(out, `"scopes":["once","session","project","all_projects"]`) {
		t.Fatalf("policy.scopes: %s", out)
	}
	// Outside a repository it does not apply, and says so.
	e, _ := w.listed(w.outside, "A")
	if e["grant"] != nil || e["grant_note"] != "the all-projects grant applies only inside a repository; call secret_request" {
		t.Fatalf("list outside: %v", e)
	}
	code, m = w.execIn(other)
	if code != exitcode.OK || m["ok"] != true {
		t.Fatalf("exec in another repository: code=%d m=%v", code, m)
	}
	code, m = w.execIn(w.outside)
	if code != exitcode.Refusal || refusalType(m) != "grant_required" {
		t.Fatalf("exec outside a repository: code=%d m=%v", code, m)
	}
}

// S2: the broker answers what the CLI answers, and a refusal stores nothing.
func TestBrokerGrantAllProjectsRefusals(t *testing.T) {
	w := bpWorld(t)
	code, m, out := w.bpGrant(w.outside, "A", "global")
	if code != exitcode.Refusal || refusalType(m) != "scope_not_allowed" ||
		refusalMessage(m) != "all_projects scope needs a git repository, and the current directory is not inside one: run it inside a repository, or use --scope session --session <host>:<id>" {
		t.Fatalf("outside a repository: code=%d out=%s", code, out)
	}
	if h := m["refusal"].(map[string]any)["hint"]; h != "Run it inside a repository, or ask for another scope." {
		t.Fatalf("hint=%v", h)
	}
	code, m, out = w.bpGrant(w.repo, "P", "project")
	if code != exitcode.Refusal || refusalType(m) != "scope_not_allowed" ||
		refusalMessage(m) != "all_projects scope applies to global secrets only" {
		t.Fatalf("project secret: code=%d out=%s", code, out)
	}
	if _, err := bpSchema(t).Response("grant", []byte(out)); err != nil {
		t.Fatalf("refusal breaks the contract schema: %v\n%s", err, out)
	}
	// A ttl does not go with it.
	tok := w.issueToken("A", "global", grants.ScopeAllProjects, "")
	code, m, _ = w.broker("grant", envelope("grant", w.repo, `"name":"A","layer":"global","scope":"all_projects","ttl_ms":120000,"prompt_token":`+jsonString(tok)))
	if code == exitcode.OK || m["ok"] == true {
		t.Fatalf("ttl_ms accepted: %v", m)
	}
	// A token for another scope does not confirm it.
	wrong := w.issueToken("A", "global", grants.ScopeProject, "")
	code, m, _ = w.broker("grant", envelope("grant", w.repo, `"name":"A","layer":"global","scope":"all_projects","prompt_token":`+jsonString(wrong)))
	if code != exitcode.Refusal || m["ok"] == true {
		t.Fatalf("a token for project confirmed all_projects: %v", m)
	}
	if got := w.records("--event", "grant"); len(got) != 0 {
		t.Fatalf("a refusal was audited as a grant: %+v", got)
	}
	// Nothing stored.
	e, _ := w.listed(w.repo, "A")
	if e["grant"] != nil {
		t.Fatalf("a refused grant covers: %v", e["grant"])
	}
}

// S14: no token, no grant; the model transport never reaches the op.
func TestBrokerGrantAllProjectsIsNotModelCallable(t *testing.T) {
	w := bpWorld(t)
	for _, extra := range []string{``, `,"prompt_token":"forged_token_0123456789"`} {
		code, m, out := w.broker("grant", envelope("grant", w.repo, `"name":"A","layer":"global","scope":"all_projects"`+extra))
		if code != exitcode.Refusal || refusalType(m) != "not_model_callable" {
			t.Fatalf("%q: code=%d out=%s", extra, code, out)
		}
	}
	if e, _ := w.listed(w.repo, "A"); e["grant"] != nil {
		t.Fatalf("an unconfirmed grant covers: %v", e["grant"])
	}
}

// S4: a paused repository is not covered, with its own message.
func TestBrokerAllProjectsGrantIsNotCoveredInAPausedRepository(t *testing.T) {
	w := newWorld(t)
	w.setOrigin(originA)
	w.inRepo()
	w.mustRun("TESTSECRET_bp_p\n", "set", "P", "--project", "--stdin")
	w.mustRun("TESTSECRET_bp_a\n", "set", "A", "--global", "--stdin")
	w.outRepo()
	if code, _, out := w.bpGrant(w.repo, "A", "global"); code != exitcode.OK {
		t.Fatalf("grant: %s", out)
	}
	w.setOrigin(originB)
	if e, out := w.listed(w.repo, "A"); e["grant"] != nil {
		t.Fatalf("a paused repository is covered: %s", out)
	}
	if code, m := w.execIn(w.repo); code != exitcode.Refusal || refusalType(m) != "grant_required" {
		t.Fatalf("exec in a paused repository: code=%d m=%v", code, m)
	}
	if e, out := w.listed(bpRepo(t, w, "blog"), "A"); e["grant"] == nil {
		t.Fatalf("another repository lost it: %s", out)
	}
}

// A broker project grant of a global secret is refused wherever the call
// runs (a token never binds a global secret): the message that says only an
// interactive grant makes it, not the outside-a-repository one (issue #119).
func TestBrokerProjectGrantOfAGlobalSecretSaysItNeedsAnInteractiveGrant(t *testing.T) {
	w := bpWorld(t)
	for _, dir := range []string{w.outside, w.repo} {
		tok := w.issueToken("A", "global", grants.ScopeProject, "")
		code, m, out := w.broker("grant", envelope("grant", dir, `"name":"A","layer":"global","scope":"project","prompt_token":`+jsonString(tok)))
		if code != exitcode.Refusal || refusalType(m) != "scope_not_allowed" ||
			refusalMessage(m) != projectOfGlobalMsg || refusalHint(m) != projectOfGlobalHint {
			t.Fatalf("%s: code=%d out=%s", dir, code, out)
		}
	}
}
