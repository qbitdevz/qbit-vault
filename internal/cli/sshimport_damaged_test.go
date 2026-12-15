package cli

import (
	"encoding/pem"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/qbitdevz/qbit-vault/internal/audit"
	"github.com/qbitdevz/qbit-vault/internal/exitcode"
)

// damagedOpenSSH rewrites the key-derivation options of an encrypted OpenSSH
// key into bytes that do not parse, so that opening it fails with an error that
// is not "wrong passphrase" whatever passphrase is given.
func damagedOpenSSH(t *testing.T, text []byte) []byte {
	t.Helper()
	block, _ := pem.Decode(text)
	if block == nil {
		t.Fatal("not a PEM block")
	}
	const magicLen = len("openssh-key-") + len("v1\x00") // the format's magic, as a length only
	var env struct {
		CipherName   string
		KdfName      string
		KdfOpts      string
		NumKeys      uint32
		PubKey       []byte
		PrivKeyBlock []byte
		Rest         []byte `ssh:"rest"`
	}
	if err := ssh.Unmarshal(block.Bytes[magicLen:], &env); err != nil {
		t.Fatal(err)
	}
	env.KdfOpts = "x"
	body := append(append([]byte{}, block.Bytes[:magicLen]...), ssh.Marshal(env)...)
	return pem.EncodeToMemory(&pem.Block{Type: block.Type, Bytes: body})
}

// An encrypted OpenSSH key that is damaged (not wrong-passphrase: the check
// bytes of a wrong passphrase are a different error) is refused at once, with
// one question at most and no retry notice; the three tries are for a wrong
// passphrase, and for a legacy PEM, where a wrong one can look like damage.
func TestSSHImportDamagedOpenSSHKeyFailsAtOnce(t *testing.T) {
	ed := skEd25519(t)
	text := damagedOpenSSH(t, skOpenSSH(t, ed, "c", siPass))
	f := skFile{path: skWrite(t, "damaged", text), text: string(text)}
	w := newWorld(t)
	before, snap := w.vaultBytes(), w.snapshot()
	fk := withBackend(t, answers(val(siPass), val(siPass), val(siPass)))
	code, out, errs := w.run("", "ssh-import", skName, "--file", f.path, "--yes")
	want := usageErr(oneLine(f.path) + " holds an unsupported or damaged key")
	if code != exitcode.Usage || out != "" || errs != want || len(fk.Calls) != 1 {
		t.Fatalf("code=%d out=%q err=%q calls=%d", code, out, errs, len(fk.Calls))
	}
	if w.vaultBytes() != before || w.snapshot() != snap || len(w.auditEvents(audit.EventSSHImport)) != 0 || !siReadable(t, f) {
		t.Fatal("a refused import changed something")
	}
	noFixtures(t, "output", out+errs+w.auditText())
}

// A wrong passphrase on an OpenSSH key is still three tries and
// `wrong passphrase` (the check bytes differ), unchanged by the rule above.
func TestSSHImportWrongPassphraseOnOpenSSHKeyStillThreeTries(t *testing.T) {
	ed := skEd25519(t)
	enc := skFixture(t, "enc", "ed25519", ed, skOpenSSH(t, ed, "c", siPass))
	w := newWorld(t)
	fk := withBackend(t, answers(val("a"), val("b"), val("c")))
	code, out, errs := w.run("", "ssh-import", skName, "--file", enc.path, "--yes")
	if code != exitcode.Usage || out != "" || errs != usageErr("wrong passphrase") || len(fk.Calls) != 3 {
		t.Fatalf("code=%d out=%q err=%q calls=%d", code, out, errs, len(fk.Calls))
	}
}
