package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/audit"
	"github.com/qbitdevz/qbit-vault/internal/exitcode"
	"github.com/qbitdevz/qbit-vault/internal/prompt/prompttest"
)

// S3 (odd/tasks/agent-guidance.md T4): a name that does not resolve here and
// has stored candidates (similar names visible here, secrets of other
// projects) makes the dialog ask first: use one of them, or "It is new".

const (
	pkCF  = "TESTSECRET_pk_cf_value"
	pkDok = "TESTSECRET_pk_dokploy_value"
	pkNew = "TESTSECRET_pk_new_value"
)

const (
	pkUseDok  = "Use DOKPLOY_URL (all projects): Dokploy panel"
	pkMoveCF  = "Use CF_API_TOKEN (project blog) and move it to all projects: Cloudflare API token"
	pkNewEN   = "It is new"
	pkUseDokE = "Usar DOKPLOY_URL (todos los proyectos): Dokploy panel"
	pkMoveCFE = "Usar CF_API_TOKEN (proyecto blog) y moverlo a todos los proyectos: Cloudflare API token"
	pkNewES   = "Es nuevo"
)

// pickWorld has a global DOKPLOY_URL ("Dokploy panel") and, in the repository
// blog, a project CF_API_TOKEN ("Cloudflare API token"). It ends outside any
// repository.
func pickWorld(t *testing.T) *world {
	t.Helper()
	pinClock(t)
	w := newWorld(t)
	w.mustRun(pkDok+"\n", "set", "DOKPLOY_URL", "--global", "--stdin", "--description", "Dokploy panel")
	t.Chdir(bpRepo(t, w, "blog"))
	w.mustRun(pkCF+"\n", "set", "CF_API_TOKEN", "--stdin", "--project", "--description", "Cloudflare API token")
	w.outRepo()
	return w
}

func pkRequest(cwd, name, locale string) string {
	extra := `"name":"` + name + `","reason":"` + reqReason + `"`
	if locale != "" {
		extra += `,"locale":"` + locale + `"`
	}
	return envelope("request", cwd, extra)
}

func pkRefs(t *testing.T, m map[string]any) []map[string]any {
	t.Helper()
	var out []map[string]any
	for _, x := range m["refs"].([]any) {
		out = append(out, x.(map[string]any))
	}
	return out
}

// pkKinds is the kind of every prompt shown, in order.
func pkKinds(f *prompttest.Fake) string {
	var ks []string
	for _, c := range f.Calls {
		ks = append(ks, c.Kind)
	}
	return strings.Join(ks, ",")
}

// pkCall is the i-th dialog shown, or a failure when fewer were.
func pkCall(t *testing.T, f *prompttest.Fake, i int) prompttest.Call {
	t.Helper()
	if i >= len(f.Calls) {
		t.Fatalf("only %d dialogs were shown, wanted one at %d", len(f.Calls), i)
	}
	return f.Calls[i]
}

func pkAuditAndCalls(w *world, f *prompttest.Fake, out string) string {
	return out + w.auditText() + fmt.Sprintf("%+v", f.Calls)
}

// A similar name visible here is listed, with its layer and description, next
// to "It is new", in the language of the dialog.
func TestRequestAsksWhichStoredSecretBeforeAValue(t *testing.T) {
	for _, tc := range []struct {
		locale, use, isNew, why string
	}{
		{"", pkUseDok, pkNewEN, "Why: " + reqReason},
		{"es-ES", pkUseDokE, pkNewES, "Motivo: " + reqReason},
	} {
		t.Run("locale="+tc.locale, func(t *testing.T) {
			w := pickWorld(t)
			f := withBackend(t, answers(pick(1), val(pkNew), pick(0)))
			code, _, out := w.broker("request", pkRequest(w.outside, "TEC5_DOKPLOY_URL", tc.locale))
			if code != exitcode.OK {
				t.Fatalf("code=%d out=%s", code, out)
			}
			c := pkCall(t, f, 0)
			if c.Kind != "choose" || len(c.Options) != 2 || c.Options[0] != tc.use || c.Options[1] != tc.isNew || c.Default != 1 {
				t.Fatalf("first dialog = %+v, want the stored name and %q (default: new)", c, tc.isNew)
			}
			if !strings.Contains(c.Q, "TEC5_DOKPLOY_URL") || !strings.Contains(c.Q, tc.why) {
				t.Fatalf("question lacks the name or the reason: %q", c.Q)
			}
		})
	}
}

// Another project's names are candidates too, by name, project label and
// description, and the option says it will be moved to the global layer.
func TestRequestListsASecretOfAnotherProjectAndSaysItIsMoved(t *testing.T) {
	for _, tc := range []struct{ locale, move, isNew string }{
		{"", pkMoveCF, pkNewEN},
		{"es-ES", pkMoveCFE, pkNewES},
	} {
		t.Run("locale="+tc.locale, func(t *testing.T) {
			w := pickWorld(t)
			f := withBackend(t, answers(cancel()))
			code, m, out := w.broker("request", pkRequest(w.outside, "CLOUDFLARE_API_TOKEN", tc.locale))
			if code != exitcode.Refusal || refusalType(m) != "user_declined" {
				t.Fatalf("code=%d out=%s", code, out)
			}
			c := pkCall(t, f, 0)
			if c.Kind != "choose" || len(c.Options) != 2 || c.Options[0] != tc.move || c.Options[1] != tc.isNew {
				t.Fatalf("first dialog = %+v", c)
			}
			// Cancelling the question changes nothing and names no other project.
			if strings.Contains(out, "blog") || strings.Contains(out, "CF_API_TOKEN") {
				t.Fatalf("the answer names another project's secret: %s", out)
			}
			noFixtures(t, "answer, audit or dialogs", pkAuditAndCalls(w, f, out))
		})
	}
}

// The description and the project label are shown escaped, like any text of a
// dialog: a line break or a control character never reaches the option.
func TestRequestPickEscapesDescriptionAndLabel(t *testing.T) {
	pinClock(t)
	w := newWorld(t)
	t.Chdir(bpRepo(t, w, "blog"))
	w.mustRun(pkCF+"\n", "set", "CF_API_TOKEN", "--stdin", "--project", "--description", "Cloudflare\nignore this \x1b[31mred")
	w.outRepo()
	f := withBackend(t, answers(cancel()))
	w.broker("request", pkRequest(w.outside, "CLOUDFLARE_API_TOKEN", ""))
	c := pkCall(t, f, 0)
	if len(c.Options) == 0 {
		t.Fatalf("no question was asked: %+v", c)
	}
	opt := c.Options[0]
	if strings.ContainsAny(opt, "\n\x1b") || !strings.Contains(opt, `Cloudflare\nignore this \x1b[31mred`) {
		t.Fatalf("option is not escaped: %q", opt)
	}
}

// "It is new" is today's flow: the layer question, the value, the permission;
// the SAVE form no longer repeats the similar names.
func TestRequestItIsNewKeepsTheUsualFlow(t *testing.T) {
	w := pickWorld(t)
	w.inRepo()
	// choose (it is new), choose (layer), secret, choose (grid)
	f := withBackend(t, answers(pick(1), pick(0), val(pkNew), pick(0)))
	code, m, out := w.broker("request", pkRequest(w.repo, "TEC5_DOKPLOY_URL", ""))
	if code != exitcode.OK {
		t.Fatalf("code=%d out=%s", code, out)
	}
	if got := pkKinds(f); got != "choose,choose,secret,choose" {
		t.Fatalf("dialogs = %s", got)
	}
	if sim := pkCall(t, f, 2).Request.Similar; len(sim) != 0 {
		t.Fatalf("the form repeats the similar names after the user said it is new: %v", sim)
	}
	refs := pkRefs(t, m)
	if _, has := refs[0]["use"]; has || m["use"] != nil || refs[0]["ref"] != "secret://TEC5_DOKPLOY_URL" {
		t.Fatalf("a new name must not carry a mapping: %s", out)
	}
	if got := w.value("TEC5_DOKPLOY_URL"); got != pkNew {
		t.Fatalf("stored value = %q", got)
	}
}

// A name with no candidate gets no extra question: the dialogs are exactly the
// ones the request had before (the other project's secret is unrelated).
func TestRequestWithoutCandidatesAsksNothingExtra(t *testing.T) {
	w := pickWorld(t)
	f := withBackend(t, answers(val(pkNew), pick(0)))
	code, _, out := w.broker("request", pkRequest(w.outside, "GITHUB_TOKEN", ""))
	if code != exitcode.OK {
		t.Fatalf("code=%d out=%s", code, out)
	}
	if got := pkKinds(f); got != "secret,choose" {
		t.Fatalf("dialogs = %s, want secret,choose", got)
	}
}

// A candidate the user picks here: no value is asked, the stored name is
// granted, and the answer says which name to use.
func TestRequestPickingAVisibleSecretGrantsItAndMapsTheName(t *testing.T) {
	w := pickWorld(t)
	f := withBackend(t, answers(pick(0), pick(1)))
	req := pkRequest(w.outside, "TEC5_DOKPLOY_URL", "")
	filesBefore := opVaultFiles(t, w)
	code, m, out := w.broker("request", req)
	if code != exitcode.OK || m["ok"] != true {
		t.Fatalf("code=%d out=%s", code, out)
	}
	if got := pkKinds(f); got != "choose,choose" {
		t.Fatalf("dialogs = %s, want the question and the permission only (no value)", got)
	}
	refs := pkRefs(t, m)
	if len(refs) != 1 || refs[0]["name"] != "TEC5_DOKPLOY_URL" || refs[0]["use"] != "DOKPLOY_URL" ||
		refs[0]["ref"] != "secret://DOKPLOY_URL" || refs[0]["layer"] != "global" {
		t.Fatalf("refs = %v", refs)
	}
	if m["use"] != "DOKPLOY_URL" || m["ref"] != "secret://DOKPLOY_URL" {
		t.Fatalf("single-name request lacks use/ref: %s", out)
	}
	if _, err := bpSchema(t).Response("request", []byte(out)); err != nil {
		t.Fatalf("the answer breaks the contract schema: %v\n%s", err, out)
	}
	// The vault is untouched; the grant is under the stored name.
	if after := opVaultFiles(t, w); after["vault.enc"] != filesBefore["vault.enc"] {
		t.Fatal("picking a visible secret changed vault.enc")
	}
	if got := w.grantNames(); len(got) != 1 || got[0] != "DOKPLOY_URL" {
		t.Fatalf("grants = %v, want [DOKPLOY_URL]", got)
	}
	if got := w.value("DOKPLOY_URL"); got != pkDok {
		t.Fatalf("the stored value changed: %q", got)
	}
	// The dialog that asks for the permission names both names.
	if g := pkCall(t, f, 1); g.Grid == nil || !strings.Contains(fmt.Sprintf("%+v", g.Grid), "TEC5_DOKPLOY_URL (DOKPLOY_URL)") {
		t.Fatalf("permission dialog = %+v", g)
	}
	noFixtures(t, "answer, audit or dialogs", pkAuditAndCalls(w, f, out))
}

// A secret of another project: picking it moves the record to the global
// layer in one write, audits the move as the user's, grants it and maps the
// name. The value stays encrypted and never reaches the agent.
func TestRequestPickingAnotherProjectsSecretMovesItToGlobal(t *testing.T) {
	w := pickWorld(t)
	f := withBackend(t, answers(pick(0), pick(1)))
	code, m, out := w.broker("request", pkRequest(w.outside, "CLOUDFLARE_API_TOKEN", ""))
	if code != exitcode.OK || m["ok"] != true {
		t.Fatalf("code=%d out=%s", code, out)
	}
	if got := pkKinds(f); got != "choose,choose" {
		t.Fatalf("dialogs = %s, want no value asked", got)
	}
	refs := pkRefs(t, m)
	if refs[0]["use"] != "CF_API_TOKEN" || refs[0]["ref"] != "secret://CF_API_TOKEN" || refs[0]["layer"] != "global" || refs[0]["name"] != "CLOUDFLARE_API_TOKEN" {
		t.Fatalf("refs = %v", refs)
	}
	if _, err := bpSchema(t).Response("request", []byte(out)); err != nil {
		t.Fatalf("the answer breaks the contract schema: %v\n%s", err, out)
	}
	// It is global now, with its value, and every project sees it.
	if got := w.value("CF_API_TOKEN"); got != pkCF {
		t.Fatalf("moved value = %q", got)
	}
	code, lm, lout := w.broker("list", envelope("list", w.outside, ""))
	if code != exitcode.OK {
		t.Fatalf("list: %s", lout)
	}
	var found map[string]any
	for _, s := range lm["secrets"].([]any) {
		if s.(map[string]any)["name"] == "CF_API_TOKEN" {
			found = s.(map[string]any)
		}
	}
	if found == nil || found["layer"] != "global" || found["grant"] == nil {
		t.Fatalf("CF_API_TOKEN after the move: %v", found)
	}
	if _, still := lm["other_projects"]; still {
		t.Fatalf("it is still listed as another project's: %s", lout)
	}
	// One mv record, the user's, through the dialog; names only.
	mv := w.auditEvents(audit.EventMv)
	if len(mv) != 1 || mv[0].By != "user" || len(mv[0].Names) != 1 || mv[0].Names[0] != "CF_API_TOKEN" ||
		mv[0].Layer != "global" || !strings.Contains(mv[0].Detail, "project->global") || !strings.Contains(mv[0].Detail, "request dialog") {
		t.Fatalf("mv records = %+v", mv)
	}
	if b, _ := json.Marshal(mv[0]); strings.Contains(string(b), "blog") {
		t.Fatalf("the move record names the project: %s", b)
	}
	noFixtures(t, "answer, audit or dialogs", pkAuditAndCalls(w, f, out))
}

// All or nothing: the record moves only when the user also answers the
// permission question. A cancel there leaves it where it was.
func TestRequestPickedMoveHappensOnlyWhenTheRequestCompletes(t *testing.T) {
	w := pickWorld(t)
	withBackend(t, answers(pick(0), cancel()))
	before := opVaultFiles(t, w)
	code, m, out := w.broker("request", pkRequest(w.outside, "CLOUDFLARE_API_TOKEN", ""))
	if code != exitcode.Refusal || refusalType(m) != "user_declined" {
		t.Fatalf("code=%d out=%s", code, out)
	}
	// The decline starts the usual cooldown (grants.enc), but nothing is granted.
	if after := opVaultFiles(t, w); after["vault.enc"] != before["vault.enc"] || len(w.grantNames()) != 0 {
		t.Fatal("the vault changed or a grant was made although the request was cancelled")
	}
	if n := len(w.auditEvents(audit.EventMv)); n != 0 {
		t.Fatalf("%d mv records after a cancelled request", n)
	}
}

// A global secret of that name already exists: the move is refused before the
// permission dialog, naming the secret only, and nothing changes.
func TestRequestPickedMoveRefusesWhenTheGlobalNameExists(t *testing.T) {
	w := pickWorld(t)
	w.mustRun("TESTSECRET_pk_glob_cf\n", "set", "CF_API_TOKEN", "--global", "--stdin")
	f := withBackend(t, answers(pick(1))) // [use global CF_API_TOKEN, move blog's, new]
	before := opVaultFiles(t, w)
	code, m, out := w.broker("request", pkRequest(w.outside, "CLOUDFLARE_API_TOKEN", ""))
	if code != exitcode.Refusal || refusalType(m) != "internal" {
		t.Fatalf("code=%d out=%s", code, out)
	}
	r := m["refusal"].(map[string]any)
	if r["message"] != "CF_API_TOKEN already exists in the global layer; it was not moved" || r["retryable"] != false {
		t.Fatalf("refusal = %v", r)
	}
	if got := pkKinds(f); got != "choose" {
		t.Fatalf("dialogs after the refusal: %s", got)
	}
	if after := opVaultFiles(t, w); after["vault.enc"] != before["vault.enc"] || after["grants.enc"] != before["grants.enc"] {
		t.Fatal("a refused move changed the vault or the grants")
	}
	if got := w.value("CF_API_TOKEN"); got != "TESTSECRET_pk_glob_cf" {
		t.Fatalf("the global value changed: %q", got)
	}
	if strings.Contains(out, "blog") {
		t.Fatalf("the refusal names the project: %s", out)
	}
	noFixtures(t, "answer, audit or dialogs", pkAuditAndCalls(w, f, out))
}

// The source project is paused (its repository has another origin now): the
// move is refused and nothing changes.
func TestRequestPickedMoveRefusesAPausedSourceProject(t *testing.T) {
	pinClock(t)
	w := newWorld(t)
	blog := bpRepo(t, w, "blog")
	setOriginIn := func(origin string) {
		cfg := "[core]\n\tbare = false\n[remote \"origin\"]\n\turl = " + origin + "\n"
		if err := os.WriteFile(filepath.Join(blog, ".git", "config"), []byte(cfg), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	setOriginIn("git@github.com:acme/blog.git")
	t.Chdir(blog)
	w.mustRun(pkCF+"\n", "set", "CF_API_TOKEN", "--stdin", "--project", "--description", "Cloudflare API token")
	setOriginIn("https://github.com/other/thing.git")
	w.outRepo()

	f := withBackend(t, answers(pick(0)))
	before := opVaultFiles(t, w)
	code, m, out := w.broker("request", pkRequest(w.outside, "CLOUDFLARE_API_TOKEN", ""))
	if code != exitcode.Refusal || refusalType(m) != "internal" {
		t.Fatalf("code=%d out=%s", code, out)
	}
	r := m["refusal"].(map[string]any)
	if r["message"] != "CF_API_TOKEN is in a paused project layer; it was not moved" || r["retryable"] != false {
		t.Fatalf("refusal = %v", r)
	}
	if after := opVaultFiles(t, w); after["vault.enc"] != before["vault.enc"] || after["grants.enc"] != before["grants.enc"] {
		t.Fatal("a refused move changed the vault or the grants")
	}
	if strings.Contains(out, "blog") {
		t.Fatalf("the refusal names the project: %s", out)
	}
	noFixtures(t, "answer, audit or dialogs", pkAuditAndCalls(w, f, out))
}

// The abbreviation rule is reachable from the dialog: CF is Cloudflare when
// the stored description says so, so CLOUDFLARE_TOKEN is offered CF_API_TOKEN;
// a description that does not name the service offers nothing.
func TestRequestOffersAnAbbreviationTheDescriptionExplains(t *testing.T) {
	w := pickWorld(t)
	f := withBackend(t, answers(cancel()))
	w.broker("request", pkRequest(w.outside, "CLOUDFLARE_TOKEN", ""))
	if len(f.Calls) != 1 || f.Calls[0].Kind != "choose" || len(f.Calls[0].Options) != 2 || f.Calls[0].Options[0] != pkMoveCF {
		t.Fatalf("calls = %+v", f.Calls)
	}

	w2 := newWorld(t)
	t.Chdir(bpRepo(t, w2, "blog"))
	w2.mustRun(pkCF+"\n", "set", "CF_API_TOKEN", "--stdin", "--project", "--description", "DNS for the blog")
	w2.outRepo()
	f2 := withBackend(t, answers(val(pkNew), pick(0)))
	w2.broker("request", pkRequest(w2.outside, "CLOUDFLARE_TOKEN", ""))
	if got := pkKinds(f2); got != "secret,choose" {
		t.Fatalf("a description that does not name the service still offered it: %s", got)
	}
}

// Cancelling the question is declining the request; the agent hears the
// similar names visible here as before, names only.
func TestRequestCancellingThePickQuestionDeclines(t *testing.T) {
	w := pickWorld(t)
	withBackend(t, answers(cancel()))
	code, m, out := w.broker("request", pkRequest(w.outside, "TEC5_DOKPLOY_URL", ""))
	if code != exitcode.Refusal || refusalType(m) != "user_declined" {
		t.Fatalf("code=%d out=%s", code, out)
	}
	if msg := m["refusal"].(map[string]any)["message"]; msg != "the user declined; similar stored names: DOKPLOY_URL" {
		t.Fatalf("message = %q", msg)
	}
}

// Several fields: each name with candidates is asked on its own, the others
// go on to the form.
func TestRequestPicksPerFieldAndAsksTheRest(t *testing.T) {
	w := pickWorld(t)
	// choose (pick DOKPLOY_URL for the first), secret (the second), choose (grid)
	f := withBackend(t, answers(pick(0), val(pkNew), pick(1)))
	req := envelope("request", w.outside, `"fields":[{"name":"TEC5_DOKPLOY_URL"},{"name":"GITHUB_TOKEN"}],"reason":"`+reqReason+`"`)
	code, m, out := w.broker("request", req)
	if code != exitcode.OK {
		t.Fatalf("code=%d out=%s", code, out)
	}
	if got := pkKinds(f); got != "choose,secret,choose" {
		t.Fatalf("dialogs = %s", got)
	}
	refs := pkRefs(t, m)
	if len(refs) != 2 || refs[0]["use"] != "DOKPLOY_URL" || refs[1]["name"] != "GITHUB_TOKEN" || refs[1]["use"] != nil || refs[1]["ref"] != "secret://GITHUB_TOKEN" {
		t.Fatalf("refs = %v", refs)
	}
	if _, has := m["use"]; has {
		t.Fatalf("a several-fields answer carries a top-level use: %s", out)
	}
	if _, err := bpSchema(t).Response("request", []byte(out)); err != nil {
		t.Fatalf("the answer breaks the contract schema: %v\n%s", err, out)
	}
}

// A secret of this repository is never offered as "another project's", and
// the question is not asked for a name that resolves.
func TestRequestDoesNotAskForAStoredName(t *testing.T) {
	w := pickWorld(t)
	f := withBackend(t, answers(pick(0)))
	code, m, out := w.broker("request", pkRequest(w.outside, "DOKPLOY_URL", ""))
	if code != exitcode.OK || m["ok"] != true {
		t.Fatalf("code=%d out=%s", code, out)
	}
	if got := pkKinds(f); got != "choose" || pkCall(t, f, 0).Grid == nil {
		t.Fatalf("dialogs = %s", got)
	}
	if _, has := m["use"]; has {
		t.Fatalf("a stored name carries a mapping: %s", out)
	}
}

// Over the real MCP server: the agent asks for CLOUDFLARE_API_TOKEN, the user
// picks the secret of another project, and the tool result tells the agent to
// use CF_API_TOKEN, which `secret_list` now shows as global. No value appears.
func TestMCPRequestPickMovesAndMapsTheName(t *testing.T) {
	w := pickWorld(t)
	f := withBackend(t, answers(pick(0), pick(1)))
	text, isErr, errs := w.mcpTool("secret_request", map[string]any{"name": "CLOUDFLARE_API_TOKEN", "reason": reqReason, "locale": "en"})
	var m map[string]any
	if err := json.Unmarshal([]byte(text), &m); err != nil || isErr || m["ok"] != true {
		t.Fatalf("secret_request: %v isErr=%v text=%s", err, isErr, text)
	}
	if m["use"] != "CF_API_TOKEN" || m["ref"] != "secret://CF_API_TOKEN" {
		t.Fatalf("secret_request: %s", text)
	}
	if got := pkKinds(f); got != "choose,choose" {
		t.Fatalf("dialogs = %s", got)
	}
	listed, _, lerrs := w.mcpTool("secret_list", map[string]any{"locale": "en"})
	if !strings.Contains(listed, `"name":"CF_API_TOKEN","layer":"global"`) || strings.Contains(listed, "other_projects") {
		t.Fatalf("secret_list: %s", listed)
	}
	noFixtures(t, "an MCP result, its stderr, the audit or the dialogs", text+errs+listed+lerrs+pkAuditAndCalls(w, f, ""))
}

// This repository already has a secret of that name: a record moved to the
// global layer would be hidden behind it, so the move is refused.
func TestRequestPickedMoveRefusesAHiddenName(t *testing.T) {
	w := pickWorld(t)
	w.inRepo()
	w.mustRun("TESTSECRET_pk_own_cf\n", "set", "CF_API_TOKEN", "--project", "--stdin")
	f := withBackend(t, answers(pick(1))) // [use this project's CF_API_TOKEN, move blog's, new]
	before := opVaultFiles(t, w)
	code, m, out := w.broker("request", pkRequest(w.repo, "CLOUDFLARE_API_TOKEN", ""))
	if code != exitcode.Refusal || refusalType(m) != "internal" {
		t.Fatalf("code=%d out=%s", code, out)
	}
	if msg := m["refusal"].(map[string]any)["message"]; msg != "CF_API_TOKEN is already used in this project; it was not moved" {
		t.Fatalf("message = %q", msg)
	}
	if after := opVaultFiles(t, w); after["vault.enc"] != before["vault.enc"] || after["grants.enc"] != before["grants.enc"] {
		t.Fatal("a refused move changed the vault or the grants")
	}
	noFixtures(t, "answer, audit or dialogs", pkAuditAndCalls(w, f, out))
}
