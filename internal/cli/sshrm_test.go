package cli

import (
	"strings"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/audit"
	"github.com/qbitdevz/qbit-vault/internal/exitcode"
	"github.com/qbitdevz/qbit-vault/internal/prompt/prompttest"
)

// ssh-rm (odd/tasks/ssh-keys.md S9): the SSH key NAME and its public key
// NAME_PUB, with their grants, in one locked write, after a confirmation.

const (
	srWithPub    = "Remove the SSH key " + skName + " (global) and its public key " + skPub + "? Servers that trust this key will stop accepting it."
	srWithoutPub = "Remove the SSH key " + skName + " (global)? Servers that trust this key will stop accepting it."
)

func srNotAKey(name string) string { return name + " is not an SSH key; use qbit-vault rm" }

// srGone reports whether name resolves nowhere from the current directory.
func srGone(w *world, name string) bool {
	code, _, _ := w.run("", "describe", name)
	return code != exitcode.OK
}

func TestSSHRmRemovesTheKeyItsPublicKeyAndTheirGrants(t *testing.T) {
	pinVault(t)
	w := newWorld(t)
	asTerminal(t, true)
	w.mustRun("", "ssh-keygen", skName)
	w.mustRun("", "ssh-keygen", "SSH_KEEP_KEY")
	w.mustRun(fxVal, "set", "API_TOKEN", "--global", "--stdin")
	w.grantTo(sessA, skName, "session")
	w.grantTo(sessA, "SSH_KEEP_KEY", "session")
	priv := w.value(skName)
	keep := w.value("SSH_KEEP_KEY")
	f := withBackend(t, answers())

	code, out, errs := w.run("", "ssh-rm", skName, "--yes")
	if code != exitcode.OK || errs != "" || out != "removed SSH key "+skName+" (global) and "+skPub+"\n" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	if len(f.Calls) != 0 {
		t.Fatalf("--yes asked: %+v", f.Calls)
	}
	if !srGone(w, skName) || !srGone(w, skPub) {
		t.Fatal("a record of the pair is still there")
	}
	if w.value("SSH_KEEP_KEY") != keep || w.value("API_TOKEN") != fxVal {
		t.Fatal("another record changed")
	}
	if state := w.grantsState(); strings.Contains(state, `"`+skName+`"`) || !strings.Contains(state, "SSH_KEEP_KEY") {
		t.Fatalf("grants after the removal: %s", state)
	}
	if v, ok := w.previous(skName); ok {
		t.Fatalf("a previous value was kept (%d bytes): rm keeps none", len(v))
	}
	if v, ok := w.previous(skPub); ok {
		t.Fatalf("a previous value of %s was kept (%d bytes)", skPub, len(v))
	}
	recs := w.auditEvents(audit.EventSSHRm)
	if len(recs) != 1 || recs[0].Layer != "global" || strings.Join(recs[0].Names, ",") != skName+","+skPub {
		t.Fatalf("audit = %+v", recs)
	}
	noKeyText(t, "an output or the audit", priv, out+errs+w.auditText())
	w.scanHome(priv)
	// The name is free again.
	w.mustRun("", "ssh-keygen", skName)
}

func TestSSHRmJSON(t *testing.T) {
	w := newWorld(t)
	w.mustRun("", "ssh-keygen", skName)
	code, out, errs := w.run("", "--json", "ssh-rm", skName, "--yes")
	if code != exitcode.OK || errs != "" || out != `{"ok":true,"name":"`+skName+`","public_name":"`+skPub+`","layer":"global"}`+"\n" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	// A key without a NAME_PUB.
	f := skNew(t)
	w.mustRun(f.text, "set", "SSH_HAND_KEY", "--global", "--stdin")
	code, out, errs = w.run("", "--json", "ssh-rm", "SSH_HAND_KEY", "--yes")
	if code != exitcode.OK || errs != "" || out != `{"ok":true,"name":"SSH_HAND_KEY","public_name":null,"layer":"global"}`+"\n" {
		t.Fatalf("no public key: code=%d out=%q err=%q", code, out, errs)
	}
	if code, out, _ = w.run("", "ssh-rm", "SSH_HAND_KEY", "--yes"); code == exitcode.OK {
		t.Fatalf("a second removal succeeded: %q", out)
	}
}

func TestSSHRmAsksAndALeftAloneVaultIsUnchanged(t *testing.T) {
	w := newWorld(t)
	asTerminal(t, true)
	w.mustRun("", "ssh-keygen", skName)
	w.grantTo(sessA, skName, "session")
	before, snap, grantsBefore := w.vaultBytes(), w.snapshot(), w.grantsState()

	// A no and a cancel remove nothing and change nothing.
	for name, a := range map[string]prompttest.Answer{"no": no(), "cancel": cancel()} {
		f := withBackend(t, answers(a))
		code, out, errs := w.run("", "ssh-rm", skName)
		if code != exitcode.Failure || out != "" || errs != msgCancelled {
			t.Fatalf("%s: code=%d out=%q err=%q", name, code, out, errs)
		}
		if len(f.Calls) != 1 || f.Calls[0].Kind != "confirm" || f.Calls[0].Q != srWithPub {
			t.Fatalf("%s: calls = %+v", name, f.Calls)
		}
		if w.vaultBytes() != before || w.snapshot() != snap || w.grantsState() != grantsBefore || len(w.auditEvents(audit.EventSSHRm)) != 0 {
			t.Fatalf("%s: the vault, the grants or the audit changed", name)
		}
	}

	// No terminal and no --yes.
	withBackend(t, &prompttest.Fake{Unavailable: true})
	code, out, errs := w.run("", "ssh-rm", skName)
	if code != exitcode.Usage || out != "" || errs != usageErr("confirmation required; pass --yes") || w.vaultBytes() != before {
		t.Fatalf("no terminal: code=%d out=%q err=%q", code, out, errs)
	}
	asTerminal(t, false)
	code, out, errs = w.run("", "ssh-rm", skName)
	if code != exitcode.Usage || out != "" || errs != usageErr("confirmation required; pass --yes") || w.vaultBytes() != before {
		t.Fatalf("no backend: code=%d out=%q err=%q", code, out, errs)
	}

	// A yes removes it.
	f := withBackend(t, answers(yes()))
	code, out, errs = w.run("", "ssh-rm", skName)
	if code != exitcode.OK || errs != "" || out != "removed SSH key "+skName+" (global) and "+skPub+"\n" || len(f.Calls) != 1 || f.Calls[0].Q != srWithPub {
		t.Fatalf("yes: code=%d out=%q err=%q calls=%+v", code, out, errs, f.Calls)
	}
	if !srGone(w, skName) || !srGone(w, skPub) {
		t.Fatal("the pair is still there")
	}
}

func TestSSHRmRefusesWhatIsNotAnSSHKeyBeforeAnyQuestion(t *testing.T) {
	w := newWorld(t)
	w.mustRun("", "ssh-keygen", skName)
	w.mustRun(fxVal, "set", "API_TOKEN", "--global", "--stdin")
	w.mustRun("not a key\n", "set", "SSH_JUNK_KEY", "--global", "--stdin")
	w.mustRun("", "alias", skName, "SSH_ALIAS_KEY", "--global")
	before, snap := w.vaultBytes(), w.snapshot()
	f := withBackend(t, answers(yes()))

	for name, want := range map[string]string{
		"API_TOKEN":    srNotAKey("API_TOKEN"),
		"SSH_JUNK_KEY": srNotAKey("SSH_JUNK_KEY"),
		skPub:          srNotAKey(skPub),
	} {
		code, out, errs := w.run("", "ssh-rm", name)
		if code != exitcode.Usage || out != "" || errs != usageErr(want) {
			t.Fatalf("%s: code=%d out=%q err=%q", name, code, out, errs)
		}
		noFixtures(t, name, out+errs)
	}
	// An alias is not removed through its alias name.
	code, out, errs := w.run("", "ssh-rm", "SSH_ALIAS_KEY")
	if code != exitcode.Usage || out != "" || errs != usageErr("SSH_ALIAS_KEY is an alias of "+skName+"; run 'qbit-vault unalias SSH_ALIAS_KEY' to remove the alias or 'qbit-vault ssh-rm "+skName+"' to delete the key") {
		t.Fatalf("alias: code=%d out=%q err=%q", code, out, errs)
	}
	// A name that is not there answers as rm does.
	rmCode, _, rmErrs := w.run("", "rm", "NOPE_KEY", "--yes")
	code, out, errs = w.run("", "ssh-rm", "NOPE_KEY", "--yes")
	if code != rmCode || out != "" || errs != rmErrs {
		t.Fatalf("unknown: code=%d out=%q err=%q (rm: %d %q)", code, out, errs, rmCode, rmErrs)
	}
	// An invalid name.
	if code, out, _ = w.run("", "ssh-rm", "bad-name", "--yes"); code == exitcode.OK || out != "" {
		t.Fatalf("invalid name: code=%d out=%q", code, out)
	}
	if len(f.Calls) != 0 || w.vaultBytes() != before || w.snapshot() != snap || len(w.auditEvents(audit.EventSSHRm)) != 0 {
		t.Fatalf("a refusal asked (%d), wrote or was audited", len(f.Calls))
	}
}

func TestSSHRmLeavesAPublicKeyThatIsNotItsOwn(t *testing.T) {
	w := newWorld(t)
	w.mustRun("", "ssh-keygen", skName)
	w.mustRun("", "edit", skPub, "--description", "my own note")
	f := withBackend(t, answers(yes()))

	code, out, errs := w.run("", "ssh-rm", skName)
	want := "removed SSH key " + skName + " (global)\nkept " + skPub + ": its description is not \"SSH public key of " + skName + "\"\n"
	if code != exitcode.OK || errs != "" || out != want {
		t.Fatalf("code=%d out=%q err=%q\nwant %q", code, out, errs, want)
	}
	if len(f.Calls) != 1 || f.Calls[0].Q != srWithoutPub {
		t.Fatalf("calls = %+v", f.Calls)
	}
	if !srGone(w, skName) || srGone(w, skPub) {
		t.Fatal("the private key must be gone and the public record kept")
	}
	if recs := w.auditEvents(audit.EventSSHRm); len(recs) != 1 || strings.Join(recs[0].Names, ",") != skName {
		t.Fatalf("audit = %+v", recs)
	}
	// JSON: no public name was removed.
	w.mustRun("", "ssh-keygen", "SSH_SECOND_KEY")
	w.mustRun("", "edit", "SSH_SECOND_KEY_PUB", "--description", "my own note")
	code, out, _ = w.run("", "--json", "ssh-rm", "SSH_SECOND_KEY", "--yes")
	if code != exitcode.OK || out != `{"ok":true,"name":"SSH_SECOND_KEY","public_name":null,"layer":"global"}`+"\n" {
		t.Fatalf("json: code=%d out=%q", code, out)
	}
	// A key with no NAME_PUB at all says nothing about one.
	f2 := skNew(t)
	w.mustRun(f2.text, "set", "SSH_HAND_KEY", "--global", "--stdin")
	if out := w.mustRun("", "ssh-rm", "SSH_HAND_KEY", "--yes"); out != "removed SSH key SSH_HAND_KEY (global)\n" {
		t.Fatalf("out = %q", out)
	}
}

func TestSSHRmLayers(t *testing.T) {
	w := newWorld(t)
	w.inRepo()
	w.mustRun("", "ssh-keygen", skName, "--global")
	w.mustRun("", "ssh-keygen", skName, "--project")
	globalKey := func() string {
		w.outRepo()
		defer w.inRepo()
		return w.value(skName)
	}()
	withBackend(t, answers())

	// Resolution is project first, as for every secret.
	out := w.mustRun("", "ssh-rm", skName, "--yes")
	if out != "removed SSH key "+skName+" (project shop-api) and "+skPub+"\n" {
		t.Fatalf("out = %q", out)
	}
	if got := w.value(skName); got != globalKey {
		t.Fatal("the global key was touched by a project removal")
	}
	if rec := w.auditEvents(audit.EventSSHRm); len(rec) != 1 || rec[0].Layer != "project:"+w.root {
		t.Fatalf("audit = %+v", rec)
	}
	// --project when the project has none: not found; the global pair stays.
	if code, out, _ := w.run("", "ssh-rm", skName, "--project", "--yes"); code == exitcode.OK || out != "" {
		t.Fatalf("--project without a project key: code=%d out=%q", code, out)
	}
	// --global removes the global pair even from inside the repository.
	w.mustRun("", "ssh-keygen", skName, "--project")
	out = w.mustRun("", "--json", "ssh-rm", skName, "--global", "--yes")
	if out != `{"ok":true,"name":"`+skName+`","public_name":"`+skPub+`","layer":"global"}`+"\n" {
		t.Fatalf("json = %q", out)
	}
	if got := w.mustRun("", "--json", "list", "--layer", "project"); !strings.Contains(got, `"name":"`+skName+`"`) || !strings.Contains(got, `"name":"`+skPub+`"`) {
		t.Fatalf("the project pair was removed too: %s", got)
	}
	if code, _, errs := w.run("", "ssh-rm", skName, "--global", "--project", "--yes"); code != exitcode.Usage || errs != usageErr("choose only one of --global and --project") {
		t.Fatalf("both flags: code=%d err=%q", code, errs)
	}
	// The dialog names the project layer.
	w.mustRun("", "ssh-keygen", "SSH_P2_KEY", "--project")
	f := withBackend(t, answers(no()))
	w.run("", "ssh-rm", "SSH_P2_KEY")
	if len(f.Calls) != 1 || f.Calls[0].Q != "Remove the SSH key SSH_P2_KEY (project shop-api) and its public key SSH_P2_KEY_PUB? Servers that trust this key will stop accepting it." {
		t.Fatalf("calls = %+v", f.Calls)
	}
}

func TestSSHRmHasHelp(t *testing.T) {
	w := newWorld(t)
	code, out, errs := w.run("", "ssh-rm", "--help")
	if code != exitcode.OK || errs != "" {
		t.Fatalf("code=%d err=%q", code, errs)
	}
	for _, s := range []string{"ssh-rm NAME", "--global", "--project", "--yes", "user-only"} {
		if !strings.Contains(out, s) {
			t.Fatalf("help lacks %q:\n%s", s, out)
		}
	}
}
