package cli

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"fmt"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/qbitdevz/qbit-vault/internal/audit"
	"github.com/qbitdevz/qbit-vault/internal/exitcode"
	"github.com/qbitdevz/qbit-vault/internal/vault"
)

// Review follow-ups of ssh-import (odd/tasks/ssh-keys.md S2, S6).

// A legacy encrypted PEM opened with a wrong passphrase usually fails with
// x509.IncorrectPasswordError, but about once in 256 the padding looks valid
// and the failure is another error. Both are a wrong try: three of them are
// `wrong passphrase`, not a different message.
func TestSSHImportLegacyPEMWrongPassphraseWithAnotherError(t *testing.T) {
	rk := skRSA(t, 2048)
	block, err := x509.EncryptPEMBlock(rand.Reader, "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rk), []byte(siPass), x509.PEMCipherAES256)
	if err != nil {
		t.Fatal(err)
	}
	text := pem.EncodeToMemory(block)
	// Find a wrong passphrase that gets past the padding check.
	var odd string
	for i := 0; i < 200000 && odd == ""; i++ {
		cand := fmt.Sprintf("wrong-%d", i)
		if _, err := ssh.ParseRawPrivateKeyWithPassphrase(text, []byte(cand)); err != nil && !errors.Is(err, x509.IncorrectPasswordError) {
			odd = cand
		}
	}
	if odd == "" {
		t.Skip("no wrong passphrase with another error turned up (about 1 in 256)")
	}
	f := skFile{path: skWrite(t, "legacy", text), text: string(text)}
	w := newWorld(t)
	before := w.vaultBytes()
	fk := withBackend(t, answers(val(odd), val(odd), val(odd), val(siPass)))
	code, out, errs := w.run("", "ssh-import", skName, "--file", f.path, "--yes")
	if code != exitcode.Usage || out != "" || errs != usageErr("wrong passphrase") || len(fk.Calls) != 3 {
		t.Fatalf("code=%d out=%q err=%q calls=%d", code, out, errs, len(fk.Calls))
	}
	if w.vaultBytes() != before || !siReadable(t, f) {
		t.Fatal("a refused import changed something")
	}
	// The odd passphrase and then the right one is still an import.
	fk = withBackend(t, answers(val(odd), val(siPass)))
	if code, out, errs = w.run("", "ssh-import", skName, "--file", f.path, "--yes"); code != exitcode.OK || len(fk.Calls) != 2 {
		t.Fatalf("code=%d out=%q err=%q calls=%d", code, out, errs, len(fk.Calls))
	}
}

// The new key is stored, the old grants could not be ended: the command says so
// and exits 1, the original file is not touched, the import is audited, and
// --json reports the same.
func TestSSHImportWithAFailedGrantsStep(t *testing.T) {
	for _, jsonOut := range []bool{false, true} {
		w := newWorld(t)
		asTerminal(t, true)
		w.mustRun("", "ssh-keygen", skName)
		w.grantTo(sessA, skName, "session")
		f := skNew(t)
		old := newGrantsEditor
		newGrantsEditor = func() vault.GrantsEditor { return failingDrop{} }
		fk := withBackend(t, answers())
		args := []string{"ssh-import", skName, "--file", f.path, "--force", "--yes"}
		if jsonOut {
			args = append([]string{"--json"}, args...)
		}
		code, out, errs := w.run("", args...)
		newGrantsEditor = old
		msg := "imported SSH key " + skName + " (global), but ending the permissions of the old key failed; they are inert and cannot apply to the new key"
		wantOut, wantErr := "", "error: "+msg+"\n"
		if jsonOut {
			wantOut, wantErr = `{"ok":false,"error":{"code":"internal","message":"`+msg+`"}}`+"\n", ""
		}
		if code != exitcode.Failure || out != wantOut || errs != wantErr {
			t.Fatalf("json=%v: code=%d out=%q err=%q", jsonOut, code, out, errs)
		}
		if len(fk.Calls) != 0 || !siReadable(t, f) {
			t.Fatal("the original file was offered for removal or touched after a failed step")
		}
		signer, err := ssh.ParsePrivateKey([]byte(w.value(skName)))
		if err != nil || ssh.FingerprintSHA256(signer.PublicKey()) != f.fingerprint {
			t.Fatalf("the new key was not stored (err=%v)", err)
		}
		recs := w.auditEvents(audit.EventSSHImport)
		if len(recs) != 1 || recs[0].Detail != "ed25519 "+f.fingerprint || strings.Join(recs[0].Names, ",") != skName+","+skPub {
			t.Fatalf("audit = %+v", recs)
		}
		noKeyText(t, "output", f.text, out+errs+w.auditText(), f.pub)
	}
}

// parseSSHKey and opensshComment per key type: what ssh-import stores (the
// OpenSSH re-encoding) and what the user's own file holds are read back with
// their type, fingerprint and comment; a public line, a passphrase-protected
// key and garbage are not keys.
func TestParseSSHKeyAndCommentPerKeyType(t *testing.T) {
	for label, f := range skAll(t) {
		t.Run(label, func(t *testing.T) {
			signer, err := ssh.ParsePrivateKey([]byte(f.text))
			if err != nil {
				t.Fatal(err)
			}
			enc, err := encodeSSHKey("N_KEY", rawOf(t, f.text), signer.PublicKey(), "a comment")
			if err != nil {
				t.Fatal(err)
			}
			for what, value := range map[string][]byte{"as imported": []byte(f.text), "re-encoded": enc.Reveal()} {
				info, raw, ok := parseSSHKey(value)
				if !ok {
					t.Fatalf("%s: not a key", what)
				}
				wipeRawKey(raw)
				if info.typ != f.typ || info.fingerprint != f.fingerprint {
					t.Errorf("%s: type %q fingerprint %q, want %q %q", what, info.typ, info.fingerprint, f.typ, f.fingerprint)
				}
				want := ""
				switch {
				case what == "re-encoded":
					want = "a comment"
				case label == "openssh ed25519":
					want = "me@laptop"
				}
				if got := opensshComment(value); got != want {
					t.Errorf("%s: comment %q, want %q", what, got, want)
				}
			}
		})
	}
	ed := skEd25519(t)
	for what, value := range map[string][]byte{
		"a public line":       []byte("ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIFAKE comment"),
		"a protected key":     skOpenSSH(t, ed, "c", siPass),
		"garbage":             []byte("not a key"),
		"an empty value":      nil,
		"a truncated OpenSSH": skOpenSSH(t, ed, "c", "")[:90],
	} {
		if info, raw, ok := parseSSHKey(value); ok || raw != nil || info.fingerprint != "" {
			t.Errorf("%s was read as a key", what)
		}
	}
	// A protected key has no readable comment either: it is encrypted.
	if c := opensshComment(skOpenSSH(t, ed, "secret-comment", siPass)); c != "" {
		t.Errorf("comment of a protected key = %q", c)
	}
	if c := opensshComment([]byte("garbage")); c != "" {
		t.Errorf("comment of garbage = %q", c)
	}
}

// rawOf parses a key file the way the importer does, for the tests that
// re-encode it.
func rawOf(t *testing.T, text string) any {
	t.Helper()
	key, err := ssh.ParseRawPrivateKey([]byte(text))
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// S6, behavior: the pre-bash hook, as the host runs it on the agent's Bash
// call, denies ssh-import (and the other user-only commands) and lets ssh-list
// and exec --ssh-agent through. The pass-through is the half that proves the
// deny is not a blanket one.
func TestHookPreBashDeniesSSHImportAndPassesSSHList(t *testing.T) {
	event := func(cmd string) string {
		b, _ := json.Marshal(map[string]any{"hook_event_name": "PreToolUse", "tool_name": "Bash", "tool_input": map[string]any{"command": cmd}})
		return string(b)
	}
	for _, cmd := range []string{
		"qbit-vault ssh-import DEPLOY_KEY --file ./id_key",
		"qbit-vault ssh-import DEPLOY_KEY --file k --yes",
		"cd /tmp && qbit-vault ssh-export DEPLOY_KEY --private --out k",
		"qbit-vault ssh-rm DEPLOY_KEY --yes",
	} {
		code, out, errb := runHook(t, event(cmd), "pre-bash")
		if code != 0 || errb != "" || !strings.Contains(out, `"permissionDecision":"deny"`) {
			t.Errorf("%q: code=%d out=%q err=%q", cmd, code, out, errb)
		}
		if strings.Contains(out, "DEPLOY_KEY") || strings.Contains(out, "id_key") {
			t.Errorf("%q: the hook output repeats the command", cmd)
		}
	}
	for _, cmd := range []string{"qbit-vault ssh-list", "qbit-vault ssh-list --json --layer all", "qbit-vault exec --ssh-agent DEPLOY_KEY -- ssh host true"} {
		if code, out, errb := runHook(t, event(cmd), "pre-bash"); code != 0 || out != "" || errb != "" {
			t.Errorf("%q: code=%d out=%q err=%q", cmd, code, out, errb)
		}
	}
}
