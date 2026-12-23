package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/audit"
	"github.com/qbitdevz/qbit-vault/internal/exitcode"
	"github.com/qbitdevz/qbit-vault/internal/refusal"
	"github.com/qbitdevz/qbit-vault/internal/vault"
)

// S3 (odd/tasks/agent-guidance.md T4c): every check of a pick runs inside the
// one write, so a request that changed under the user's hands is applied whole
// or not at all.

// wantRefusedBeforeAnswer fails unless the refusal is the typed internal one
// named name with message msg and the vault and grants are what they were when
// the user was answering (before), with no mv record and no new capture.
func wantRefusedBeforeAnswer(t *testing.T, w *world, before pkState, code int, m map[string]any, out, name, msg string) {
	t.Helper()
	if code != exitcode.Refusal || refusalType(m) != "internal" {
		t.Fatalf("code=%d out=%s", code, out)
	}
	if r := m["refusal"].(map[string]any); r["name"] != name || r["message"] != msg || r["retryable"] != false {
		t.Fatalf("refusal = %v", r)
	}
	if after := opVaultFiles(t, w); after["vault.enc"] != before.files["vault.enc"] || after["grants.enc"] != before.files["grants.enc"] {
		t.Fatal("a refused request changed the vault or the grants")
	}
	if n := len(w.auditEvents(audit.EventMv)); n != 0 || len(w.auditEvents(audit.EventCapture)) != before.captures {
		t.Fatalf("%d mv records, or a capture record, after a refused request", n)
	}
	noFixtures(t, "answer or audit", out+w.auditText())
}

// A project secret of a picked name is stored in the requesting repository
// while the permission question is open: it would hide the moved record, so
// the request is refused when it is applied. Nothing moves and the typed new
// value is not stored.
func TestRequestAMoveHiddenByAProjectNameSetDuringTheGridMovesNothing(t *testing.T) {
	w := pickWorld(t)
	pkProject(t, w, "shop", "DOKPLOY_API_KEY", "Dokploy API key")
	var before pkState
	// CF: [blog's, new] -> blog's; DOKPLOY: [shop's, new] -> shop's; the new
	// field has no candidate: global, its value, then the permission question.
	h := &gridHook{Fake: answers(pick(0), pick(0), pick(0), val(pkNew), pick(0)), fn: func() {
		w.inRepo()
		w.mustRun("TESTSECRET_pk_hider\n", "set", "CF_API_TOKEN", "--project", "--stdin")
		w.outRepo()
		before = pkStateOf(t, w)
	}}
	withBackendIface(t, h)
	req := envelope("request", w.repo, `"fields":[{"name":"CLOUDFLARE_API_TOKEN"},{"name":"TEC5_DOKPLOY_API_KEY"},{"name":"BRAND_NEW_WEBHOOK_SECRET"}],"reason":"`+reqReason+`"`)
	code, m, out := w.broker("request", req)
	if before.files == nil {
		t.Fatalf("the permission question was never shown: code=%d out=%s", code, out)
	}
	wantRefusedBeforeAnswer(t, w, before, code, m, out, "CF_API_TOKEN", "CF_API_TOKEN is already used in this project; it was not moved")
}

// The requesting repository is paused while the permission question is open
// (its origin changed): the moves are refused as any request of a paused
// repository is, with the paused refusal, and nothing moves.
func TestRequestAMoveFromAPausedRepositoryMovesNothing(t *testing.T) {
	w := pickWorld(t)
	w.setOrigin(originA)
	w.inRepo()
	w.mustRun("TESTSECRET_pk_own\n", "set", "OWN_KEY", "--project", "--stdin")
	w.outRepo()
	var before pkState
	h := &gridHook{Fake: answers(pick(0), pick(0)), fn: func() {
		w.setOrigin(originB)
		before = pkStateOf(t, w)
	}}
	withBackendIface(t, h)
	code, m, out := w.broker("request", pkRequest(w.repo, "CLOUDFLARE_API_TOKEN", ""))
	if before.files == nil {
		t.Fatalf("the permission question was never shown: code=%d out=%s", code, out)
	}
	r, _ := m["refusal"].(map[string]any)
	if code != exitcode.Refusal || r["type"] != "grant_required" || r["hint"] != refusal.HintPaused || !strings.Contains(r["message"].(string), " paused: ") {
		t.Fatalf("code=%d out=%s", code, out)
	}
	if after := opVaultFiles(t, w); after["vault.enc"] != before.files["vault.enc"] || after["grants.enc"] != before.files["grants.enc"] {
		t.Fatal("a refused request changed the vault or the grants")
	}
	if n := len(w.auditEvents(audit.EventMv)); n != 0 {
		t.Fatalf("%d mv records after a refused request", n)
	}
}

// The grants cannot be read or saved when the request is applied: the vault is
// as it was (the record is still in its project), the agent gets the internal
// refusal and no mv record exists.
func TestRequestAMoveWhoseGrantsCannotBeSavedMovesNothing(t *testing.T) {
	w := pickWorld(t)
	var vaultBefore []byte
	var restore func()
	h := &gridHook{Fake: answers(pick(0), pick(0)), fn: func() {
		var err error
		if vaultBefore, err = os.ReadFile(filepath.Join(w.home, "vault.enc")); err != nil {
			t.Fatal(err)
		}
		restore = breakGrantsFile(t, w)
	}}
	withBackendIface(t, h)
	code, m, out := w.broker("request", pkRequest(w.outside, "CLOUDFLARE_API_TOKEN", ""))
	if restore == nil {
		t.Fatalf("the permission question was never shown: code=%d out=%s", code, out)
	}
	restore()
	if code != exitcode.Refusal || refusalType(m) != "internal" {
		t.Fatalf("code=%d out=%s", code, out)
	}
	if after, _ := os.ReadFile(filepath.Join(w.home, "vault.enc")); string(after) != string(vaultBefore) {
		t.Fatal("a request whose grants could not be saved changed the vault")
	}
	if n := len(w.auditEvents(audit.EventMv)); n != 0 {
		t.Fatalf("%d mv records after a refused request", n)
	}
}

// A new field named like an alias of a picked record is the same name: refused
// when the pick is made, before any value is asked, like a second pick.
func TestRequestANewNameThatIsAnAliasOfAPickedRecordMovesNothing(t *testing.T) {
	w := pickWorld(t)
	t.Chdir(bpRepo(t, w, "blog"))
	w.mustRun("", "alias", "CF_API_TOKEN", "CLOUDFLARE_KEY", "--project")
	w.outRepo()
	f := withBackend(t, answers(pick(0), val(pkNew), pick(1)))
	before := pkStateOf(t, w)
	code, m, out := w.broker("request", pkFields(w, "CLOUDFLARE_API_TOKEN", "CLOUDFLARE_KEY"))
	if r, _ := m["refusal"].(map[string]any); r["message"] != "CLOUDFLARE_KEY is asked twice in this request; nothing was moved or stored" {
		t.Fatalf("refusal = %v", r)
	}
	wantNothingChanged(t, w, f, before, code, m, out, "CLOUDFLARE_KEY", "choose")
}

// The sync server is pushed only when the request wrote something: moves or new
// values. A request that only uses a stored name changes no record.
func TestRequestPushesOnlyWhenItWroteSomething(t *testing.T) {
	pending := func(t *testing.T, name string) bool {
		t.Helper()
		w := pickWorld(t)
		if err := vault.WriteRemote(w.home, &vault.Remote{Server: "https://sync.invalid", AccountID: "acct", Generation: 1, LastVersion: 1}); err != nil {
			t.Fatal(err)
		}
		withBackend(t, answers(pick(0), pick(1)))
		code, out, errs := w.runEnv(map[string]string{envNoRemote: "1"}, pkRequest(w.outside, name, ""), "broker", "--op", "request")
		if code != exitcode.OK {
			t.Fatalf("code=%d out=%s err=%s", code, out, errs)
		}
		return readState(t, w).PendingPush
	}
	if !pending(t, "CLOUDFLARE_API_TOKEN") {
		t.Fatal("a request that moved a record did not push")
	}
	if pending(t, "TEC5_DOKPLOY_URL") {
		t.Fatal("a request that wrote nothing pushed")
	}
}

// Probes of the independent verifier (T4c): they pin behavior that already
// held, before and after the checks moved inside the one write.

const pkAskedTwice = "CF_ZONE_TOKEN is asked twice in this request; nothing was moved or stored"

// Blog's record is picked first and carries the alias CF_ZONE_TOKEN; the second
// field picks shop's record of that name: two records would end with one name.
func TestProbeSecondPickNamedLikeAnAliasOfTheFirstMovesNothing(t *testing.T) {
	w := pickWorld(t)
	t.Chdir(bpRepo(t, w, "blog"))
	w.mustRun("", "alias", "CF_API_TOKEN", "CF_ZONE_TOKEN", "--project")
	w.outRepo()
	pkProject(t, w, "shop", "CF_ZONE_TOKEN", "Cloudflare zone token")
	// The second field is offered blog's record (by its alias) and shop's: shop's.
	f := withBackend(t, answers(pick(0), pick(1), pick(2)))
	before := pkStateOf(t, w)
	code, m, out := w.broker("request", pkFields(w, "CLOUDFLARE_API_TOKEN", "CLOUDFLARE_ZONE_TOKEN"))
	if r, _ := m["refusal"].(map[string]any); r["message"] != pkAskedTwice {
		t.Fatalf("refusal = %v", r)
	}
	wantNothingChanged(t, w, f, before, code, m, out, "CF_ZONE_TOKEN", "choose,choose")
}

// The same clash the other way round: a field answered "It is new" comes first
// and a later pick is a record that carries that name as an alias.
func TestRequestANewNameThenAPickOfARecordWithThatAliasMovesNothing(t *testing.T) {
	w := pickWorld(t)
	t.Chdir(bpRepo(t, w, "blog"))
	w.mustRun("", "alias", "CF_API_TOKEN", "CF_ZONE_TOKEN", "--project")
	w.outRepo()
	// CF_ZONE_TOKEN has no candidate here: it is new without a question.
	f := withBackend(t, answers(pick(0), pick(1)))
	before := pkStateOf(t, w)
	code, m, out := w.broker("request", pkFields(w, "CF_ZONE_TOKEN", "CLOUDFLARE_API_TOKEN"))
	if r, _ := m["refusal"].(map[string]any); r["message"] != pkAskedTwice {
		t.Fatalf("refusal = %v", r)
	}
	wantNothingChanged(t, w, f, before, code, m, out, "CF_ZONE_TOKEN", "choose")
}

// The source project's origin changes while the permission question is open:
// the record is in a paused layer by the time it would move.
func TestProbeASourceProjectPausedDuringTheGridMovesNothing(t *testing.T) {
	pinClock(t)
	w := newWorld(t)
	shop := bpRepo(t, w, "shop")
	pkSetOrigin(t, shop, "git@github.com:acme/shop.git")
	t.Chdir(shop)
	w.mustRun("TESTSECRET_pk_shop\n", "set", "DOKPLOY_API_KEY", "--stdin", "--project", "--description", "Dokploy API key")
	w.outRepo()
	var before pkState
	withBackendIface(t, &gridHook{Fake: answers(pick(0), pick(0)), fn: func() {
		pkSetOrigin(t, shop, "https://github.com/other/thing.git")
		before = pkStateOf(t, w)
	}})
	code, m, out := w.broker("request", pkRequest(w.outside, "TEC5_DOKPLOY_API_KEY", ""))
	if before.files == nil {
		t.Fatalf("the permission question was never shown: code=%d out=%s", code, out)
	}
	wantRefusedBeforeAnswer(t, w, before, code, m, out, "DOKPLOY_API_KEY", "DOKPLOY_API_KEY is in a paused project layer; it was not moved")
}
