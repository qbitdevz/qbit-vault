package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/audit"
	"github.com/qbitdevz/qbit-vault/internal/exitcode"
	"github.com/qbitdevz/qbit-vault/internal/vault"
)

// secret_manage remove of an SSH key (odd/tasks/ssh-keys.md S11): its public
// key goes with it, the dialog says so; every other removal is as before.

const (
	sshRemoveQuestion = "Pi wants to remove the SSH key " + skName + " (all projects) and its public key " + skPub + ".\nWhy: " + manageReason
	sshRemoveApplied  = `{"ok":true,"applied":true,"action":"remove","name":"` + skName + `","layer":null}` + "\n"
)

func proposeSSHRemove(w *world, name string) (int, map[string]any, string) {
	return w.broker("manage", manageReq(w.outside, `"action":"remove","name":"`+name+`","layer":"global"`))
}

func TestManageRemoveOfAnSSHKeyRemovesItsPublicKeyAndGrants(t *testing.T) {
	pinVault(t)
	w := newWorld(t)
	asTerminal(t, true)
	w.mustRun("", "ssh-keygen", skName)
	w.mustRun("", "ssh-keygen", "SSH_KEEP_KEY")
	w.grantTo(sessA, skName, "session")
	w.grantTo(sessA, skPub, "session")
	w.grantTo(sessA, "SSH_KEEP_KEY", "session")
	keep, keepPub := w.value("SSH_KEEP_KEY"), w.value("SSH_KEEP_KEY_PUB")
	f := withBackend(t, answers(yes()))

	code, _, out := proposeSSHRemove(w, skName)
	if code != exitcode.OK || out != sshRemoveApplied {
		t.Fatalf("code=%d out=%s", code, out)
	}
	if len(f.Calls) != 1 || f.Calls[0].Kind != "confirm" || f.Calls[0].Q != sshRemoveQuestion {
		t.Fatalf("calls=%+v", f.Calls)
	}
	if !srGone(w, skName) || !srGone(w, skPub) {
		t.Fatal("a record of the pair is still there")
	}
	if w.value("SSH_KEEP_KEY") != keep || w.value("SSH_KEEP_KEY_PUB") != keepPub {
		t.Fatal("another key changed")
	}
	if state := w.grantsState(); strings.Contains(state, `"`+skName+`"`) || strings.Contains(state, `"`+skPub+`"`) || !strings.Contains(state, "SSH_KEEP_KEY") {
		t.Fatalf("grants after the removal: %s", state)
	}
	if v, ok := w.previous(skName); ok {
		t.Fatalf("a previous value was kept (%d bytes)", len(v))
	}
	recs := w.auditEvents(audit.EventManage)
	if len(recs) != 1 || recs[0].By != "agent" || recs[0].Outcome != "applied" || strings.Join(recs[0].Names, ",") != skName ||
		recs[0].Detail != "remove; with its public key "+skPub {
		t.Fatalf("audit: %+v", recs)
	}
	noKey(t, w, "SSH_KEEP_KEY", "audit", w.auditText())
}

func TestManageRemoveOfAnSSHKeyDeclinedChangesNothing(t *testing.T) {
	pinVault(t)
	w := newWorld(t)
	asTerminal(t, true)
	w.mustRun("", "ssh-keygen", skName)
	w.grantTo(sessA, skName, "session")
	before, grantsBefore := w.snapshot(), w.grantsState()
	f := withBackend(t, answers(no()))
	if code, m, _ := proposeSSHRemove(w, skName); code != exitcode.Refusal || refusalType(m) != "user_declined" {
		t.Fatalf("code=%d m=%v", code, m)
	}
	if len(f.Calls) != 1 || f.Calls[0].Q != sshRemoveQuestion {
		t.Fatalf("calls=%+v", f.Calls)
	}
	if w.snapshot() != before || w.grantsState() != grantsBefore {
		t.Fatal("a declined removal changed the vault")
	}
	f = withBackend(t, answers())
	if code, m, _ := proposeSSHRemove(w, skName); code != exitcode.Refusal || refusalType(m) != "rate_limited" || len(f.Calls) != 0 {
		t.Fatalf("cooldown: code=%d m=%v", code, m)
	}
}

// NAME_PUB that is not the key's own public key stays, and the dialog is the
// plain one.
func TestManageRemoveOfAnSSHKeyKeepsAForeignPublicName(t *testing.T) {
	pinVault(t)
	w := newWorld(t)
	asTerminal(t, true)
	w.mustRun("", "ssh-keygen", skName)
	w.mustRun("", "edit", skPub, "--description", "my own note")
	pub := w.value(skPub)
	f := withBackend(t, answers(yes()))
	code, _, out := proposeSSHRemove(w, skName)
	if code != exitcode.OK || out != sshRemoveApplied {
		t.Fatalf("code=%d out=%s", code, out)
	}
	if want := "Pi wants to remove " + skName + " (all projects).\nWhy: " + manageReason; len(f.Calls) != 1 || f.Calls[0].Q != want {
		t.Fatalf("calls=%+v", f.Calls)
	}
	if !srGone(w, skName) || w.value(skPub) != pub {
		t.Fatal("the foreign public name was touched")
	}
	if recs := w.auditEvents(audit.EventManage); len(recs) != 1 || recs[0].Detail != "remove" {
		t.Fatalf("audit: %+v", recs)
	}
}

// A name that is not an SSH key is removed as before, whatever its neighbour
// is called.
func TestManageRemoveOfAPlainSecretIsUnchanged(t *testing.T) {
	pinVault(t)
	w := newWorld(t)
	asTerminal(t, true)
	w.mustRun(fxVal, "set", "API_TOKEN", "--global", "--stdin")
	w.mustRun("ssh-ed25519 AAAA\n", "set", "API_TOKEN_PUB", "--global", "--stdin", "--kind", "text", "--description", "SSH public key of API_TOKEN")
	f := withBackend(t, answers(yes()))
	code, _, out := proposeSSHRemove(w, "API_TOKEN")
	if code != exitcode.OK || out != `{"ok":true,"applied":true,"action":"remove","name":"API_TOKEN","layer":null}`+"\n" {
		t.Fatalf("code=%d out=%s", code, out)
	}
	if want := "Pi wants to remove API_TOKEN (all projects).\nWhy: " + manageReason; len(f.Calls) != 1 || f.Calls[0].Q != want {
		t.Fatalf("calls=%+v", f.Calls)
	}
	if !srGone(w, "API_TOKEN") || w.value("API_TOKEN_PUB") != "ssh-ed25519 AAAA" {
		t.Fatal("a plain removal touched its neighbour")
	}
}

// The pair of a project layer goes from that layer only.
func TestManageRemoveOfAProjectSSHKeyLeavesTheGlobalPair(t *testing.T) {
	pinVault(t)
	w := newWorld(t)
	asTerminal(t, true)
	w.mustRun("", "ssh-keygen", skName, "--global")
	globalPub := w.value(skPub)
	w.inRepo()
	w.mustRun("", "ssh-keygen", skName, "--project")
	f := withBackend(t, answers(yes()))
	code, _, out := w.broker("manage", manageReq(w.repo, `"action":"remove","name":"`+skName+`","layer":"project"`))
	if code != exitcode.OK {
		t.Fatalf("code=%d out=%s", code, out)
	}
	if want := "Pi wants to remove the SSH key " + skName + " (project shop-api) and its public key " + skPub + ".\nWhy: " + manageReason; len(f.Calls) != 1 || f.Calls[0].Q != want {
		t.Fatalf("calls=%+v", f.Calls)
	}
	if got := w.value(skPub); got != globalPub {
		t.Fatal("the global public key was removed or shadowed by a leftover project one")
	}
	keys := slRun(t, w, "--layer", "project")
	if len(keys) != 0 {
		t.Fatalf("the project pair is still there: %s", slNames(keys))
	}
}

// An SSH key is removed under its own name only, as any record.
func TestManageRemoveOfAnSSHKeyByAliasIsStillRefused(t *testing.T) {
	pinVault(t)
	w := newWorld(t)
	asTerminal(t, true)
	w.mustRun("", "ssh-keygen", skName)
	w.mustRun("", "alias", skName, "DEPLOY_ALIAS")
	f := withBackend(t, answers(yes()))
	code, m, _ := proposeSSHRemove(w, "DEPLOY_ALIAS")
	if code != exitcode.Refusal || refusalType(m) != "internal" || len(f.Calls) != 0 {
		t.Fatalf("code=%d m=%v calls=%d", code, m, len(f.Calls))
	}
}

// The public key was the key's own when the question was asked; if the user
// rewrote its description (or removed it) while the dialog was open, the write
// keeps it and the audit says only what was removed.
func TestManageRemoveOfAnSSHKeyKeepsAPublicKeyThatChangedDuringTheDialog(t *testing.T) {
	for name, tc := range map[string]struct {
		during     func(w *world)
		pubStays   bool
		wantDetail string
	}{
		"changed": {func(w *world) { w.mustRun("", "edit", skPub, "--description", "my own note") }, true, "remove"},
		"removed": {func(w *world) { w.mustRun("", "rm", skPub, "--yes") }, false, "remove"},
	} {
		t.Run(name, func(t *testing.T) {
			pinVault(t)
			w := newWorld(t)
			asTerminal(t, true)
			w.mustRun("", "ssh-keygen", skName)
			w.grantTo(sessA, skPub, "session")
			h := &confirmHook{Fake: answers(yes()), fn: func() { tc.during(w) }}
			withBackendIface(t, h)
			code, _, out := proposeSSHRemove(w, skName)
			if code != exitcode.OK || out != sshRemoveApplied {
				t.Fatalf("code=%d out=%s", code, out)
			}
			if len(h.Calls) != 1 || h.Calls[0].Q != sshRemoveQuestion {
				t.Fatalf("the question was %+v", h.Calls)
			}
			if !srGone(w, skName) || srGone(w, skPub) != !tc.pubStays {
				t.Fatalf("key gone=%v, public record gone=%v", srGone(w, skName), srGone(w, skPub))
			}
			if tc.pubStays && !strings.Contains(w.grantsState(), skPub) {
				t.Fatal("the grant of the record that stays was dropped")
			}
			if recs := w.auditEvents(audit.EventManage); len(recs) != 1 || recs[0].Detail != tc.wantDetail || recs[0].Outcome != "applied" {
				t.Fatalf("audit: %+v", recs)
			}
		})
	}
}

// sshPairNames tells the key's own public record from a foreign one and from
// none, and says so when the vault cannot be read.
func TestSSHPairNames(t *testing.T) {
	w := newWorld(t)
	asTerminal(t, true)
	w.mustRun("", "ssh-keygen", skName)
	w.mustRun("", "ssh-keygen", "SSH_FOREIGN_KEY")
	w.mustRun("", "edit", "SSH_FOREIGN_KEY_PUB", "--description", "my own note")
	w.mustRun("", "ssh-keygen", "SSH_NOPUB_KEY")
	w.mustRun("", "rm", "SSH_NOPUB_KEY_PUB", "--yes")
	g := &globals{getenv: envFrom(nil), home: w.home}
	s, err := g.openSession()
	if err != nil {
		t.Fatal(err)
	}
	defer s.close()
	for name, want := range map[string][3]any{
		skName:            {skPub, true, false},
		"SSH_FOREIGN_KEY": {"SSH_FOREIGN_KEY_PUB", false, true},
		"SSH_NOPUB_KEY":   {"SSH_NOPUB_KEY_PUB", false, false},
	} {
		pub, own, foreign, err := sshPairNames(s, vault.Global(), name)
		if err != nil || pub != want[0] || own != want[1] || foreign != want[2] {
			t.Errorf("%s: %q own=%v foreign=%v err=%v", name, pub, own, foreign, err)
		}
	}
	// A vault that cannot be read is an error, never "no public key".
	if err := os.WriteFile(filepath.Join(w.home, "vault.enc"), []byte("not a vault"), 0o600); err != nil {
		t.Fatal(err)
	}
	if pub, own, foreign, err := sshPairNames(s, vault.Global(), skName); err == nil || pub != "" || own || foreign {
		t.Fatalf("unreadable vault: %q own=%v foreign=%v err=%v", pub, own, foreign, err)
	}
}
