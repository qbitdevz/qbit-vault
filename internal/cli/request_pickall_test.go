package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/audit"
	"github.com/qbitdevz/qbit-vault/internal/exitcode"
	"github.com/qbitdevz/qbit-vault/internal/prompt"
	"github.com/qbitdevz/qbit-vault/internal/prompt/prompttest"
)

// S3 (odd/tasks/agent-guidance.md T4b): the picks of one request move all or
// nothing, and the dialog never offers a move that cannot happen.

// pkProject stores name in the project repo, described desc, and ends outside.
func pkProject(t *testing.T, w *world, repo, name, desc string) {
	t.Helper()
	t.Chdir(bpRepo(t, w, repo))
	w.mustRun("TESTSECRET_pk_"+repo+"\n", "set", name, "--stdin", "--project", "--description", desc)
	w.outRepo()
}

func pkFields(w *world, names ...string) string {
	var fs []string
	for _, n := range names {
		fs = append(fs, `{"name":"`+n+`"}`)
	}
	return envelope("request", w.outside, `"fields":[`+strings.Join(fs, ",")+`],"reason":"`+reqReason+`"`)
}

// pkState is the vault, the grants and the capture records of a world.
type pkState struct {
	files    map[string]string
	captures int
}

func pkStateOf(t *testing.T, w *world) pkState {
	t.Helper()
	return pkState{opVaultFiles(t, w), len(w.auditEvents(audit.EventCapture))}
}

// wantNothingChanged fails unless the request was refused as an internal
// refusal naming name, and the vault, the grants and the audit are as before.
func wantNothingChanged(t *testing.T, w *world, f *prompttest.Fake, before pkState, code int, m map[string]any, out, name, dialogs string) {
	t.Helper()
	if code != exitcode.Refusal || refusalType(m) != "internal" {
		t.Fatalf("code=%d out=%s", code, out)
	}
	if r := m["refusal"].(map[string]any); r["name"] != name || r["retryable"] != false {
		t.Fatalf("refusal = %v", r)
	}
	if got := pkKinds(f); got != dialogs {
		t.Fatalf("dialogs = %s, want %s", got, dialogs)
	}
	if after := opVaultFiles(t, w); after["vault.enc"] != before.files["vault.enc"] || after["grants.enc"] != before.files["grants.enc"] {
		t.Fatal("a refused request changed the vault or the grants")
	}
	if n := len(w.auditEvents(audit.EventMv)); n != 0 || len(w.auditEvents(audit.EventCapture)) != before.captures {
		t.Fatalf("%d mv records, or a capture record, after a refused request", n)
	}
	if strings.Contains(out, "blog") || strings.Contains(out, "news") {
		t.Fatalf("the refusal names a project: %s", out)
	}
	noFixtures(t, "answer, audit or dialogs", pkAuditAndCalls(w, f, out))
}

// Two fields that pick the same stored name (two projects keep it, or one
// record is picked twice) cannot both be moved: nothing is.
func TestRequestTwoPicksThatClashMoveNothing(t *testing.T) {
	for _, tc := range []struct {
		name         string
		first, other int
	}{
		{"two projects keep the name", 0, 1},
		{"the same record twice", 0, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := pickWorld(t)
			pkProject(t, w, "news", "CF_API_TOKEN", "Cloudflare API token")
			f := withBackend(t, answers(pick(tc.first), pick(tc.other), pick(1)))
			before := pkStateOf(t, w)
			code, m, out := w.broker("request", pkFields(w, "CLOUDFLARE_API_TOKEN", "CLOUDFLARE_TOKEN"))
			wantNothingChanged(t, w, f, before, code, m, out, "CF_API_TOKEN", "choose,choose")
		})
	}
}

// A new name that is the name another field picked would be stored where the
// moved record goes: refused before any value is typed, nothing moves.
func TestRequestNewNameEqualToAPickedMoveMovesNothing(t *testing.T) {
	w := pickWorld(t)
	// CF_API_TOKEN: [blog's, new] -> new; CLOUDFLARE_API_TOKEN: [blog's, new] -> blog's.
	f := withBackend(t, answers(pick(1), pick(0), val(pkNew), pick(1)))
	before := pkStateOf(t, w)
	code, m, out := w.broker("request", pkFields(w, "CF_API_TOKEN", "CLOUDFLARE_API_TOKEN"))
	wantNothingChanged(t, w, f, before, code, m, out, "CF_API_TOKEN", "choose,choose")
}

// Two valid picks of two projects with different names move together, in one
// write of the vault and one of the grants: two mv records, and no more backups
// than one pick makes.
func TestRequestTwoPicksFromTwoProjectsMoveInOneWrite(t *testing.T) {
	run := func(script []prompttest.Answer, names ...string) (*world, map[string]any, int) {
		w := pickWorld(t)
		pkProject(t, w, "shop", "DOKPLOY_API_KEY", "Dokploy API key")
		f := withBackend(t, answers(script...))
		backups := len(w.backupIDs())
		code, m, out := w.broker("request", pkFields(w, names...))
		if code != exitcode.OK || m["ok"] != true {
			t.Fatalf("code=%d out=%s", code, out)
		}
		if len(f.Script) != 0 {
			t.Fatalf("%d answers unused", len(f.Script))
		}
		return w, m, len(w.backupIDs()) - backups
	}
	_, _, one := run([]prompttest.Answer{pick(0), pick(1)}, "CLOUDFLARE_API_TOKEN")
	// CLOUDFLARE_API_TOKEN: [blog's CF_API_TOKEN, new]; TEC5_DOKPLOY_API_KEY: [shop's, new]; scope.
	w, m, two := run([]prompttest.Answer{pick(0), pick(0), pick(1)}, "CLOUDFLARE_API_TOKEN", "TEC5_DOKPLOY_API_KEY")
	refs := pkRefs(t, m)
	if len(refs) != 2 || refs[0]["use"] != "CF_API_TOKEN" || refs[1]["use"] != "DOKPLOY_API_KEY" || refs[1]["layer"] != "global" {
		t.Fatalf("refs = %v", refs)
	}
	if w.value("CF_API_TOKEN") != pkCF || w.value("DOKPLOY_API_KEY") != "TESTSECRET_pk_shop" {
		t.Fatal("a moved value is not global")
	}
	mv := w.auditEvents(audit.EventMv)
	if len(mv) != 2 || mv[0].Names[0] != "CF_API_TOKEN" || mv[1].Names[0] != "DOKPLOY_API_KEY" {
		t.Fatalf("mv records = %+v", mv)
	}
	if two != one {
		t.Fatalf("two picks made %d backups, one pick made %d", two, one)
	}
}

// A move that cannot happen is not in the question at all: another project's
// entry whose name the global layer, this project or a paused source blocks.
func TestRequestDoesNotOfferAMoveThatCannotHappen(t *testing.T) {
	t.Run("global name exists", func(t *testing.T) {
		w := pickWorld(t)
		w.mustRun("TESTSECRET_pk_glob_cf\n", "set", "CF_API_TOKEN", "--global", "--stdin")
		f := withBackend(t, answers(cancel()))
		w.broker("request", pkRequest(w.outside, "CLOUDFLARE_API_TOKEN", ""))
		pkWantNoMove(t, f)
	})
	t.Run("this project has the name", func(t *testing.T) {
		w := pickWorld(t)
		w.inRepo()
		w.mustRun("TESTSECRET_pk_own_cf\n", "set", "CF_API_TOKEN", "--project", "--stdin")
		f := withBackend(t, answers(cancel()))
		w.broker("request", pkRequest(w.repo, "CLOUDFLARE_API_TOKEN", ""))
		pkWantNoMove(t, f)
	})
	t.Run("paused source project", func(t *testing.T) {
		pinClock(t)
		w := newWorld(t)
		blog := bpRepo(t, w, "blog")
		pkSetOrigin(t, blog, "git@github.com:acme/blog.git")
		t.Chdir(blog)
		w.mustRun(pkCF+"\n", "set", "CF_API_TOKEN", "--stdin", "--project", "--description", "Cloudflare API token")
		pkSetOrigin(t, blog, "https://github.com/other/thing.git")
		w.outRepo()
		f := withBackend(t, answers(cancel()))
		w.broker("request", pkRequest(w.outside, "CLOUDFLARE_API_TOKEN", ""))
		// No candidate at all: the user is asked for a value, not a pick.
		if len(f.Calls) != 1 || f.Calls[0].Kind != "secret" {
			t.Fatalf("calls = %+v", f.Calls)
		}
	})
}

func pkSetOrigin(t *testing.T, repo, origin string) {
	t.Helper()
	cfg := "[core]\n\tbare = false\n[remote \"origin\"]\n\turl = " + origin + "\n"
	if err := os.WriteFile(filepath.Join(repo, ".git", "config"), []byte(cfg), 0o600); err != nil {
		t.Fatal(err)
	}
}

func pkWantNoMove(t *testing.T, f *prompttest.Fake) {
	t.Helper()
	c := pkCall(t, f, 0)
	if c.Kind != "choose" || len(c.Options) != 2 || strings.Contains(strings.Join(c.Options, "|"), "move it") || strings.Contains(strings.Join(c.Options, "|"), "blog") {
		t.Fatalf("first dialog offers a move that cannot happen: %+v", c)
	}
}

// gridHook runs fn once, when the permission question is shown: the time the
// user takes to answer it.
type gridHook struct {
	*prompttest.Fake
	fn func()
}

func (h *gridHook) ChooseGrid(plain string, g prompt.Grid, options []string, def int) (int, error) {
	if h.fn != nil {
		h.fn()
		h.fn = nil
	}
	return h.Fake.ChooseGrid(plain, g, options, def)
}

// The state changes while the permission question is open (a global secret of
// that name is stored): the request is refused when it is applied, naming the
// secret, and nothing is moved, stored or granted.
func TestRequestAMoveThatBecomesImpossibleMovesNothing(t *testing.T) {
	w := pickWorld(t)
	f := answers(pick(0), pick(1))
	var before map[string]string
	withBackendIface(t, &gridHook{Fake: f, fn: func() {
		w.mustRun("TESTSECRET_pk_glob_cf\n", "set", "CF_API_TOKEN", "--global", "--stdin")
		before = opVaultFiles(t, w)
	}})
	code, m, out := w.broker("request", pkRequest(w.outside, "CLOUDFLARE_API_TOKEN", ""))
	if code != exitcode.Refusal || refusalType(m) != "internal" {
		t.Fatalf("code=%d out=%s", code, out)
	}
	r := m["refusal"].(map[string]any)
	if r["name"] != "CF_API_TOKEN" || r["message"] != "CF_API_TOKEN already exists in the global layer; it was not moved" {
		t.Fatalf("refusal = %v", r)
	}
	if after := opVaultFiles(t, w); after["vault.enc"] != before["vault.enc"] || after["grants.enc"] != before["grants.enc"] {
		t.Fatal("a refused request changed the vault or the grants")
	}
	if len(w.auditEvents(audit.EventMv)) != 0 || strings.Contains(out, "blog") {
		t.Fatalf("mv recorded or project named: %s", out)
	}
}
