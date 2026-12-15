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

// ssh-rm (odd/tasks/ssh-keys.md S9) when the vault changes while the dialog is
// open, and when the grants cannot be saved after the vault was written.

// duringTheDialog runs the ssh-rm of skName with fn executed while the user is
// being asked, and --yes not given.
func duringTheDialog(t *testing.T, w *world, fn func(), args ...string) (int, string, string) {
	t.Helper()
	h := &confirmHook{Fake: answers(yes()), fn: fn}
	withBackendIface(t, h)
	return w.run("", append([]string{"ssh-rm", skName}, args...)...)
}

// NAME_PUB was the key's own when it was asked about; if the user rewrote its
// description meanwhile, it stays (the check is made again under the lock).
func TestSSHRmKeepsAPublicKeyThatChangedDuringTheDialog(t *testing.T) {
	w := newWorld(t)
	asTerminal(t, true)
	w.mustRun("", "ssh-keygen", skName)
	w.grantTo(sessA, skPub, "session")
	pub := w.value(skPub)
	code, out, errs := duringTheDialog(t, w, func() {
		w.mustRun("", "edit", skPub, "--description", "my own note")
	})
	want := "removed SSH key " + skName + " (global)\nkept " + skPub + ": its description is not \"SSH public key of " + skName + "\"\n"
	if code != exitcode.OK || errs != "" || out != want {
		t.Fatalf("code=%d out=%q err=%q\nwant %q", code, out, errs, want)
	}
	if !srGone(w, skName) || srGone(w, skPub) || w.value(skPub) != pub {
		t.Fatal("the key must be gone and the changed public record kept")
	}
	if !strings.Contains(w.grantsState(), skPub) {
		t.Fatal("the grant of the record that stays was dropped")
	}
	if recs := w.auditEvents(audit.EventSSHRm); len(recs) != 1 || strings.Join(recs[0].Names, ",") != skName {
		t.Fatalf("audit = %+v", recs)
	}
}

// A NAME_PUB that was removed while the dialog was open is not an error: the
// key goes and the output does not claim the public key.
func TestSSHRmWhenThePublicKeyWentDuringTheDialog(t *testing.T) {
	w := newWorld(t)
	w.mustRun("", "ssh-keygen", skName)
	code, out, errs := duringTheDialog(t, w, func() { w.mustRun("", "rm", skPub, "--yes") }, "--json")
	if code != exitcode.OK || errs != "" || !strings.Contains(out, `"public_name":null`) {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	if !srGone(w, skName) {
		t.Fatal("the key is still there")
	}
	if recs := w.auditEvents(audit.EventSSHRm); len(recs) != 1 || strings.Join(recs[0].Names, ",") != skName {
		t.Fatalf("audit = %+v", recs)
	}
}

// The key itself vanished during the dialog: the error names it.
func TestSSHRmWhenTheKeyWentDuringTheDialogNamesIt(t *testing.T) {
	w := newWorld(t)
	w.mustRun("", "ssh-keygen", skName)
	code, out, errs := duringTheDialog(t, w, func() { w.mustRun("", "ssh-rm", skName, "--yes") })
	if code == exitcode.OK || out != "" || !strings.Contains(errs, skName) {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	// The one ssh-rm record is the inner removal (the one made during the
	// dialog); the outer ssh-rm, which found the key gone, removed nothing and
	// is not audited. Two records would mean the failed one was audited too.
	if recs := w.auditEvents(audit.EventSSHRm); len(recs) != 1 || strings.Join(recs[0].Names, ",") != skName+","+skPub {
		t.Fatalf("want exactly one ssh-rm record, the inner removal of %s and %s, and none for the failed outer ssh-rm; got %+v", skName, skPub, recs)
	}
}

// saveBreaker is the real grants editor that, once, makes the grants file
// impossible to save (a directory takes its place) after the edit was
// prepared: the vault is written, then saving the grants fails.
type saveBreaker struct {
	grantsEditor
	home string
	done bool
}

func (b *saveBreaker) DropRecord(body []byte, name, layer string) ([]byte, int, error) {
	out, n, err := b.grantsEditor.DropRecord(body, name, layer)
	if !b.done {
		b.done = true
		p := filepath.Join(b.home, "grants.enc")
		if err := os.Remove(p); err != nil {
			return nil, 0, err
		}
		if err := os.MkdirAll(filepath.Join(p, "x"), 0o700); err != nil {
			return nil, 0, err
		}
	}
	return out, n, err
}

// The vault write is done when saving the grants fails: the command says so
// (nothing is lost, the grants are inert), still audits the removal, pushes it
// and exits 1; --json says the same.
func TestSSHRmWithAFailedGrantsStepIsReportedAuditedAndSynced(t *testing.T) {
	for _, jsonOut := range []bool{false, true} {
		_, _, a, b := syncPair(t)
		asTerminal(t, true)
		a.mustRun("", "ssh-keygen", skName)
		a.grantTo(sessA, skName, "session")
		b.mustRun("", "remote", "sync")
		if srGone(b, skName) {
			t.Fatal("the other device did not get the key")
		}
		old := newGrantsEditor
		newGrantsEditor = func() vault.GrantsEditor { return &saveBreaker{home: a.home} }
		args := []string{"ssh-rm", skName, "--yes"}
		if jsonOut {
			args = append([]string{"--json"}, args...)
		}
		code, out, errs := a.run("", args...)
		newGrantsEditor = old
		msg := "removed SSH key " + skName + " (global), but ending its permissions failed; they are inert and cannot apply to a new key"
		wantOut, wantErr := "", "error: "+msg+"\n"
		if jsonOut {
			wantOut, wantErr = `{"ok":false,"error":{"code":"internal","message":"`+msg+`"}}`+"\n", ""
		}
		if code != exitcode.Failure || out != wantOut || errs != wantErr {
			t.Fatalf("json=%v: code=%d out=%q err=%q", jsonOut, code, out, errs)
		}
		if srGone(a, skName) == false || srGone(a, skPub) == false {
			t.Fatal("the pair was not removed")
		}
		if recs := a.auditEvents(audit.EventSSHRm); len(recs) != 1 || strings.Join(recs[0].Names, ",") != skName+","+skPub {
			t.Fatalf("audit = %+v", recs)
		}
		// The removal reached the server: the other device takes it.
		b.mustRun("", "remote", "sync")
		if !srGone(b, skName) || !srGone(b, skPub) {
			t.Fatal("the other device did not receive the removal")
		}
		noFixtures(t, "ssh-rm", out+errs+a.auditText())
	}
}
