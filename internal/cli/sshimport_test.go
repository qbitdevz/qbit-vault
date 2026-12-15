package cli

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/qbitdevz/qbit-vault/internal/audit"
	"github.com/qbitdevz/qbit-vault/internal/exitcode"
	"github.com/qbitdevz/qbit-vault/internal/prompt/prompttest"
)

// ssh-import (odd/tasks/ssh-keys.md S1, S2): an existing private key file is
// stored in the vault as NAME (re-encoded without a passphrase) and NAME_PUB.

const (
	siPass     = "correct horse battery"
	siRetry    = "Wrong passphrase. Try again."
	siLabelFmt = "Passphrase of the SSH key %s"
)

func siHuman(name, layer, pub, fp string) string {
	return "imported SSH key " + name + " (" + layer + ")\npublic key (" + name + "_PUB):\n" + pub + "\nfingerprint: " + fp + "\n"
}

func siRemoveQ(path string) string {
	return "Remove the original file " + path + "? The key now lives only in the vault."
}

// siReadable reports whether the file still has its text.
func siReadable(t *testing.T, f skFile) bool {
	t.Helper()
	b, err := os.ReadFile(f.path)
	return err == nil && string(b) == f.text
}

func TestSSHImportReadsEveryFormat(t *testing.T) {
	for label, f := range skAll(t) {
		t.Run(label, func(t *testing.T) {
			w := newWorld(t)
			fk := withBackend(t, answers(no()))
			code, out, errs := w.run("", "ssh-import", skName, "--file", f.path)
			if code != exitcode.OK || errs != "" {
				t.Fatalf("code=%d out=%q err=%q", code, out, errs)
			}
			pubLine := f.pub + " " + skName + "@qbit-vault"
			if want := siHuman(skName, "global", pubLine, f.fingerprint); out != want {
				t.Fatalf("stdout = %q\nwant     %q", out, want)
			}
			// What is stored: the key in OpenSSH format without a passphrase.
			priv := w.value(skName)
			if !strings.HasPrefix(priv, pemHeader) {
				t.Fatal("the stored key is not in OpenSSH format")
			}
			signer, err := ssh.ParsePrivateKey([]byte(priv))
			if err != nil {
				t.Fatalf("the stored key does not parse: %v", err)
			}
			if got := ssh.FingerprintSHA256(signer.PublicKey()); got != f.fingerprint {
				t.Fatalf("fingerprint = %s, want %s", got, f.fingerprint)
			}
			if got := w.value(skPub); got != pubLine {
				t.Fatalf("%s = %q, want %q", skPub, got, pubLine)
			}
			if k, d := w.kindOf(skName); k != "secret" || d != "SSH private key ("+f.typ+")" {
				t.Fatalf("%s: kind=%q description=%q", skName, k, d)
			}
			if k, d := w.kindOf(skPub); k != "text" || d != "SSH public key of "+skName {
				t.Fatalf("%s: kind=%q description=%q", skPub, k, d)
			}
			// The remove question was asked and answered no: the file stays.
			if len(fk.Calls) != 1 || fk.Calls[0].Kind != "confirm" || fk.Calls[0].Q != siRemoveQ(f.path) {
				t.Fatalf("calls = %+v", fk.Calls)
			}
			if !siReadable(t, f) {
				t.Fatal("the original file changed")
			}
			// Nothing of the key reached an output, the audit or the disk.
			noKeyText(t, "stdout", f.text, out+errs+w.auditText(), f.pub)
			noKeyText(t, "the audit", priv, w.auditText(), f.pub)
			w.scanHome(f.text, priv)
		})
	}
}

func TestSSHImportJSONAndAudit(t *testing.T) {
	w := newWorld(t)
	f := skAll(t)["openssh ed25519"]
	withBackend(t, answers(no()))
	code, out, errs := w.run("", "--json", "ssh-import", skName, "--file", f.path, "--comment", "deploy key")
	if code != exitcode.OK || errs != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	pubJSON, _ := json.Marshal(f.pub + " deploy key")
	want := `{"ok":true,"name":"` + skName + `","public_name":"` + skPub + `","layer":"global","public_key":` + string(pubJSON) + `,"fingerprint":"` + f.fingerprint + `","source_removed":false}` + "\n"
	if out != want {
		t.Fatalf("json = %q\nwant   %q", out, want)
	}
	if got := w.value(skPub); got != f.pub+" deploy key" {
		t.Fatalf("public key = %q", got)
	}
	recs := w.auditEvents(audit.EventSSHImport)
	if len(recs) != 1 {
		t.Fatalf("%d ssh-import events", len(recs))
	}
	r := recs[0]
	if r.Layer != "global" || strings.Join(r.Names, ",") != skName+","+skPub || r.Detail != "ed25519 "+f.fingerprint {
		t.Fatalf("record = %+v", r)
	}
	noKeyText(t, "the audit", f.text, w.auditText(), f.pub)
}

func TestSSHImportDefaultCommentAndEmptyComment(t *testing.T) {
	w := newWorld(t)
	f := skAll(t)["openssh ed25519"]
	withBackend(t, answers(no(), no()))
	w.mustRun("", "ssh-import", skName, "--file", f.path)
	if got := w.value(skPub); got != f.pub+" "+skName+"@qbit-vault" {
		t.Fatalf("default comment: %q", got)
	}
	w.mustRun("", "ssh-import", "SSH_BARE_KEY", "--file", f.path, "--comment", "")
	if got := w.value("SSH_BARE_KEY_PUB"); got != f.pub {
		t.Fatalf("empty comment: %q", got)
	}
	code, out, errs := w.run("", "ssh-import", "SSH_BAD_KEY", "--file", f.path, "--comment", "two\nlines", "--yes")
	if code != exitcode.Usage || out != "" || errs != usageErr("--comment cannot hold line breaks or control characters") {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
}

func TestSSHImportRemovesTheOriginal(t *testing.T) {
	f := skAll(t)["openssh ed25519"]
	q := siRemoveQ(f.path)

	// A yes wipes and removes it.
	w := newWorld(t)
	fk := withBackend(t, answers(yes()))
	code, out, errs := w.run("", "ssh-import", skName, "--file", f.path)
	if code != exitcode.OK || errs != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	if want := siHuman(skName, "global", f.pub+" "+skName+"@qbit-vault", f.fingerprint) + "removed the original file " + f.path + "\n"; out != want {
		t.Fatalf("stdout = %q\nwant     %q", out, want)
	}
	if len(fk.Calls) != 1 || fk.Calls[0].Q != q {
		t.Fatalf("calls = %+v", fk.Calls)
	}
	if _, err := os.Lstat(f.path); !os.IsNotExist(err) {
		t.Fatalf("the original is still there: %v", err)
	}

	// --yes removes without asking, and --json says so.
	f = skAll(t)["openssh ed25519"]
	fk = withBackend(t, answers())
	code, out, errs = w.run("", "--json", "ssh-import", "SSH_YES_KEY", "--file", f.path, "--yes")
	if code != exitcode.OK || errs != "" || !strings.HasSuffix(out, `"source_removed":true}`+"\n") || len(fk.Calls) != 0 {
		t.Fatalf("code=%d out=%q err=%q calls=%d", code, out, errs, len(fk.Calls))
	}
	if _, err := os.Lstat(f.path); !os.IsNotExist(err) {
		t.Fatalf("--yes left the original: %v", err)
	}

	// A cancel keeps the file; the key is stored all the same.
	f = skAll(t)["openssh ed25519"]
	withBackend(t, answers(cancel()))
	code, out, errs = w.run("", "ssh-import", "SSH_CAN_KEY", "--file", f.path)
	if code != exitcode.OK || errs != "" || strings.Contains(out, "removed") || !siReadable(t, f) {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	skParse(t, w.value("SSH_CAN_KEY"))

	// Nobody to ask: kept, with a note.
	f = skAll(t)["openssh ed25519"]
	withBackend(t, &prompttest.Fake{Unavailable: true})
	code, out, errs = w.run("", "ssh-import", "SSH_NOASK_KEY", "--file", f.path)
	if code != exitcode.OK || errs != "note: "+f.path+" was kept; pass --yes to remove it after importing\n" || !siReadable(t, f) {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
}

func TestSSHImportDoesNotRemoveWhatIsNotARegularFile(t *testing.T) {
	w := newWorld(t)
	f := skAll(t)["openssh ed25519"]
	link := filepath.Join(t.TempDir(), "link")
	if err := os.Symlink(f.path, link); err != nil {
		t.Skip("symlinks are not available")
	}
	withBackend(t, answers())
	code, out, errs := w.run("", "--json", "ssh-import", skName, "--file", link, "--yes")
	if code != exitcode.OK || !strings.HasSuffix(out, `"source_removed":false}`+"\n") || errs != "warning: "+link+" was not removed: it is not a regular file\n" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	if !siReadable(t, f) {
		t.Fatal("the link's target changed")
	}
	skParse(t, w.value(skName))
}

func TestWipeFileOverwritesWithZerosThenRemoves(t *testing.T) {
	p := skWrite(t, "key", []byte(strings.Repeat("TESTSECRET_wipe_me_", 400)))
	size := int64(len("TESTSECRET_wipe_me_") * 400)
	// Read the inode after the wipe through a handle opened before it (on
	// Windows an open handle would block the removal, so only the removal is
	// checked there).
	var fh *os.File
	if runtime.GOOS != "windows" {
		var err error
		if fh, err = os.Open(p); err != nil {
			t.Fatal(err)
		}
		defer fh.Close()
	}
	if err := wipeFile(p, idOf(t, p)); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Lstat(p); !os.IsNotExist(err) {
		t.Fatalf("the file is still there: %v", err)
	}
	if fh == nil {
		return
	}
	b := make([]byte, size+10)
	n, _ := fh.Read(b)
	if int64(n) != size {
		t.Fatalf("the wiped file has %d bytes, want %d", n, size)
	}
	for _, c := range b[:n] {
		if c != 0 {
			t.Fatal("the file was not overwritten with zeros")
		}
	}
}

// A file with another name, or one that cannot be deleted, is refused before a
// byte is written.
func TestWipeFileRefusesWhatItCannotRemoveAndLeavesItIntact(t *testing.T) {
	p := skWrite(t, "key", []byte("TESTSECRET_keep_me"))
	hard := filepath.Join(filepath.Dir(p), "hard")
	if err := os.Link(p, hard); err != nil {
		t.Skip("hard links are not available")
	}
	if err := wipeFile(p, idOf(t, p)); !errors.Is(err, errHardLinked) {
		t.Fatalf("hard linked: %v", err)
	}
	for _, f := range []string{p, hard} {
		if b, err := os.ReadFile(f); err != nil || string(b) != "TESTSECRET_keep_me" {
			t.Fatalf("%s changed: %v", f, err)
		}
	}
	if os.Geteuid() == 0 || runtime.GOOS == "windows" {
		return
	}
	dir := t.TempDir()
	q := filepath.Join(dir, "key")
	if err := os.WriteFile(q, []byte("TESTSECRET_keep_me"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(dir, 0o500); err != nil {
		t.Fatal(err)
	}
	defer os.Chmod(dir, 0o700)
	if err := wipeFile(q, idOf(t, q)); !errors.Is(err, errNoUnlink) {
		t.Fatalf("read-only directory: %v", err)
	}
	if b, _ := os.ReadFile(q); string(b) != "TESTSECRET_keep_me" {
		t.Fatal("the file was changed")
	}
}

func TestWipeFileRefusesWhatIsNotARegularFile(t *testing.T) {
	dir := t.TempDir()
	if err := wipeFile(dir, fileID{}); err == nil {
		t.Fatal("a directory was wiped")
	}
	if _, err := os.Stat(dir); err != nil {
		t.Fatal("the directory is gone")
	}
	target := skWrite(t, "target", []byte("keep"))
	link := filepath.Join(t.TempDir(), "l")
	if err := os.Symlink(target, link); err != nil {
		t.Skip("symlinks are not available")
	}
	if err := wipeFile(link, fileID{}); err == nil {
		t.Fatal("a symlink was wiped")
	}
	if b, _ := os.ReadFile(target); string(b) != "keep" {
		t.Fatal("the link's target was touched")
	}
	if err := wipeFile(filepath.Join(dir, "missing"), fileID{}); err == nil {
		t.Fatal("a missing file was reported as wiped")
	}
}

func TestSSHImportPassphrase(t *testing.T) {
	ed := skEd25519(t)
	enc := skFixture(t, "enc", "ed25519", ed, skOpenSSH(t, ed, "c", siPass))
	wantLabel := "Passphrase of the SSH key " + enc.path

	// The right passphrase, first try.
	w := newWorld(t)
	fk := withBackend(t, answers(val(siPass)))
	code, out, errs := w.run("", "ssh-import", skName, "--file", enc.path, "--yes")
	if code != exitcode.OK || errs != "" || !strings.HasPrefix(out, "imported SSH key "+skName+" (global)\n") {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	if len(fk.Calls) != 1 || fk.Calls[0].Kind != "passphrase" || fk.Calls[0].Confirm || fk.Calls[0].Passphrase.Label != wantLabel {
		t.Fatalf("calls = %+v", fk.Calls)
	}
	signer, err := ssh.ParsePrivateKey([]byte(w.value(skName)))
	if err != nil || ssh.FingerprintSHA256(signer.PublicKey()) != enc.fingerprint {
		t.Fatalf("the stored key is not the imported one (err=%v)", err)
	}
	// Stored without a passphrase: the vault is what encrypts it.
	if _, err := ssh.ParsePrivateKey([]byte(w.value(skName))); err != nil {
		t.Fatalf("the stored key still needs a passphrase: %v", err)
	}
	noFixtures(t, "output", out+errs+w.auditText())
	if strings.Contains(out+errs+w.auditText(), siPass) {
		t.Fatal("the passphrase reached an output or the audit")
	}

	// A wrong one, then the right one.
	w = newWorld(t)
	enc = skFixture(t, "enc", "ed25519", ed, skOpenSSH(t, ed, "c", siPass))
	fk = withBackend(t, answers(val("nope"), val(siPass)))
	code, out, errs = w.run("", "ssh-import", skName, "--file", enc.path, "--yes")
	if code != exitcode.OK || errs != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	if len(fk.Calls) != 2 || fk.Calls[0].Passphrase.Reason != "" || fk.Calls[1].Passphrase.Reason != siRetry {
		t.Fatalf("calls = %+v", fk.Calls)
	}

	// Three wrong ones: refused, nothing stored, the file untouched.
	w = newWorld(t)
	enc = skFixture(t, "enc", "ed25519", ed, skOpenSSH(t, ed, "c", siPass))
	before, snap := w.vaultBytes(), w.snapshot()
	fk = withBackend(t, answers(val("a"), val("b"), val("c"), val(siPass)))
	code, out, errs = w.run("", "ssh-import", skName, "--file", enc.path, "--yes")
	if code != exitcode.Usage || out != "" || errs != usageErr("wrong passphrase") {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	if len(fk.Calls) != 3 {
		t.Fatalf("asked %d times, want 3", len(fk.Calls))
	}
	if w.vaultBytes() != before || w.snapshot() != snap || len(w.auditEvents(audit.EventSSHImport)) != 0 || !siReadable(t, enc) {
		t.Fatal("a refused import changed something")
	}
	withBackend(t, answers(val("a"), val("b"), val("c")))
	code, out, errs = w.run("", "--json", "ssh-import", skName, "--file", enc.path, "--yes")
	if code != exitcode.Usage || errs != "" || out != `{"ok":false,"error":{"code":"usage","message":"wrong passphrase"}}`+"\n" {
		t.Fatalf("json: code=%d out=%q err=%q", code, out, errs)
	}

	// An empty answer counts as a wrong one.
	withBackend(t, answers(val(""), val(""), val("")))
	if code, _, errs = w.run("", "ssh-import", skName, "--file", enc.path, "--yes"); code != exitcode.Usage || errs != usageErr("wrong passphrase") {
		t.Fatalf("empty: code=%d err=%q", code, errs)
	}

	// A cancel is a cancel.
	withBackend(t, answers(cancel()))
	if code, out, errs = w.run("", "ssh-import", skName, "--file", enc.path, "--yes"); code != exitcode.Failure || out != "" || errs != msgCancelled {
		t.Fatalf("cancel: code=%d out=%q err=%q", code, out, errs)
	}

	// Nobody to ask.
	withBackend(t, &prompttest.Fake{Unavailable: true})
	if code, out, errs = w.run("", "ssh-import", skName, "--file", enc.path, "--yes"); code != exitcode.Usage || out != "" || !strings.HasPrefix(errs, "error: no controlling terminal available") {
		t.Fatalf("no terminal: code=%d out=%q err=%q", code, out, errs)
	}
}

func TestSSHImportLegacyEncryptedPEM(t *testing.T) {
	rk := skRSA(t, 2048)
	block, err := x509.EncryptPEMBlock(rand.Reader, "RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rk), []byte(siPass), x509.PEMCipherAES256)
	if err != nil {
		t.Fatal(err)
	}
	fp, pub := skFingerprint(t, rk)
	text := pem.EncodeToMemory(block)
	f := skFile{path: skWrite(t, "legacy", text), text: string(text), fingerprint: fp, pub: pub, typ: "rsa-2048"}
	w := newWorld(t)
	fk := withBackend(t, answers(val("nope"), val(siPass)))
	code, out, errs := w.run("", "ssh-import", skName, "--file", f.path, "--yes")
	if code != exitcode.OK || errs != "" || len(fk.Calls) != 2 {
		t.Fatalf("code=%d out=%q err=%q calls=%d", code, out, errs, len(fk.Calls))
	}
	signer, err := ssh.ParsePrivateKey([]byte(w.value(skName)))
	if err != nil || ssh.FingerprintSHA256(signer.PublicKey()) != f.fingerprint {
		t.Fatalf("the stored key is not the imported one (err=%v)", err)
	}
}

func TestSSHImportEncryptedPKCS8IsExplained(t *testing.T) {
	w := newWorld(t)
	p := skWrite(t, "p8", skPEM("ENCRYPTED PRIVATE KEY", []byte("TESTSECRET_not_really_der_0123456789")))
	fk := withBackend(t, answers())
	before := w.vaultBytes()
	code, out, errs := w.run("", "ssh-import", skName, "--file", p, "--yes")
	want := usageErr(p + " is a PKCS#8 key protected by a passphrase, which qbit-vault cannot open; convert it first with ssh-keygen -p -f " + p)
	if code != exitcode.Usage || out != "" || errs != want || len(fk.Calls) != 0 || w.vaultBytes() != before {
		t.Fatalf("code=%d out=%q err=%q calls=%d", code, out, errs, len(fk.Calls))
	}
	noFixtures(t, "output", out+errs)
}

func TestSSHImportRefusesWhatIsNotAKey(t *testing.T) {
	ed := skEd25519(t)
	pubOnly := []byte(strings.TrimSpace(skFixture(t, "x", "ed25519", ed, skOpenSSH(t, ed, "", "")).pub) + " me@laptop\n")
	big := []byte(strings.Repeat("A", 300*1024))
	for name, data := range map[string][]byte{
		"text":        []byte("hello TESTSECRET_not_a_key_0123456789\n"),
		"empty":       nil,
		"public line": pubOnly,
		"certificate": skPEM("CERTIFICATE", []byte("TESTSECRET_cert_bytes_0123456789")),
		"garbage pem": skPEM("PRIVATE KEY", []byte("TESTSECRET_garbage_der_0123456789")),
		"too large":   big,
	} {
		w := newWorld(t)
		p := skWrite(t, "f", data)
		fk := withBackend(t, answers())
		before, snap := w.vaultBytes(), w.snapshot()
		code, out, errs := w.run("", "ssh-import", skName, "--file", p, "--yes")
		if code != exitcode.Usage || out != "" || errs != usageErr(p+" is not an SSH private key") {
			t.Fatalf("%s: code=%d out=%q err=%q", name, code, out, errs)
		}
		if len(fk.Calls) != 0 || w.vaultBytes() != before || w.snapshot() != snap || len(w.auditEvents(audit.EventSSHImport)) != 0 {
			t.Fatalf("%s: a refusal asked, wrote or was audited", name)
		}
		if b, _ := os.ReadFile(p); string(b) != string(data) {
			t.Fatalf("%s: the file changed", name)
		}
		noFixtures(t, name+" output", out+errs)
	}
}

func TestSSHImportRefusesAFileThatCannotBeRead(t *testing.T) {
	w := newWorld(t)
	withBackend(t, answers())
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing")
	for _, tt := range []struct{ path, msg string }{
		{missing, "cannot read " + missing},
		{dir, dir + " is not a regular file"},
	} {
		code, out, errs := w.run("", "ssh-import", skName, "--file", tt.path, "--yes")
		if code != exitcode.Usage || out != "" || errs != usageErr(tt.msg) {
			t.Fatalf("%s: code=%d out=%q err=%q", tt.path, code, out, errs)
		}
	}
	code, out, errs := w.run("", "ssh-import", skName)
	if code != exitcode.Usage || out != "" || errs != usageErr("missing --file PATH") {
		t.Fatalf("no --file: code=%d out=%q err=%q", code, out, errs)
	}
}

func TestSSHImportRefusesSmallRSAAndUnsupportedKeys(t *testing.T) {
	small := skRSA(t, 1024)
	p224, err := ecdsa.GenerateKey(elliptic.P224(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	for name, tt := range map[string]struct {
		file skFile
		msg  string
	}{
		"rsa 1024 pkcs1": {skFixture(t, "r1", "", small, skPEM("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(small))), " holds an RSA key under 2048 bits; generate a new one with qbit-vault ssh-keygen"},
		"rsa 1024 pkcs8": {skFixture(t, "r8", "", small, skPKCS8(t, small)), " holds an RSA key under 2048 bits; generate a new one with qbit-vault ssh-keygen"},
		"ecdsa p224":     {skFile{path: skWrite(t, "e224", skPKCS8(t, p224)), text: "x"}, " holds an unsupported key type; use Ed25519, RSA (2048 bits or more) or ECDSA"},
	} {
		w := newWorld(t)
		fk := withBackend(t, answers())
		before := w.vaultBytes()
		code, out, errs := w.run("", "ssh-import", skName, "--file", tt.file.path, "--yes")
		if code != exitcode.Usage || out != "" || errs != usageErr(tt.file.path+tt.msg) {
			t.Fatalf("%s: code=%d out=%q err=%q", name, code, out, errs)
		}
		if len(fk.Calls) != 0 || w.vaultBytes() != before || len(w.auditEvents(audit.EventSSHImport)) != 0 {
			t.Fatalf("%s: a refusal asked, wrote or was audited", name)
		}
	}
	// An encrypted OpenSSH key shows its public half: a small one is refused
	// before the passphrase is asked.
	w := newWorld(t)
	rsaBlock, err := ssh.MarshalPrivateKeyWithPassphrase(small, "", []byte(siPass))
	if err != nil {
		t.Fatal(err)
	}
	p := skWrite(t, "enc1024", skPEM(rsaBlock.Type, rsaBlock.Bytes))
	fk := withBackend(t, answers(val(siPass)))
	before := w.vaultBytes()
	code, out, errs := w.run("", "ssh-import", skName, "--file", p, "--yes")
	if code != exitcode.Usage || out != "" || errs != usageErr(p+" holds an RSA key under 2048 bits; generate a new one with qbit-vault ssh-keygen") || w.vaultBytes() != before || len(fk.Calls) != 0 {
		t.Fatalf("encrypted small: code=%d out=%q err=%q calls=%d", code, out, errs, len(fk.Calls))
	}
}

func TestSSHImportNamesAreChecked(t *testing.T) {
	w := newWorld(t)
	f := skAll(t)["openssh ed25519"]
	withBackend(t, answers())
	before := w.vaultBytes()
	long := "K" + strings.Repeat("A", 61)
	for _, name := range []string{"bad-name", "lower", long, "LD_PRELOAD", "PATH"} {
		code, out, errs := w.run("", "ssh-import", name, "--file", f.path, "--yes")
		if code == exitcode.OK || out != "" {
			t.Fatalf("%q: code=%d out=%q err=%q", name, code, out, errs)
		}
	}
	if w.vaultBytes() != before || !siReadable(t, f) {
		t.Fatal("a refused name changed the vault or the file")
	}
	code, _, errs := w.run("", "ssh-import", "MYKEY", "--file", f.path)
	if code != exitcode.OK || errs != warnNaming {
		t.Fatalf("off-convention name: code=%d err=%q", code, errs)
	}
}

func TestSSHImportRefusesAnExistingNameAndWritesNothing(t *testing.T) {
	const msgFmt = "%s already exists in global; pass --force to replace it"
	for _, tt := range []struct {
		name, clash string
		setup       func(w *world)
	}{
		{"private name", skName, func(w *world) { w.mustRun(fxVal, "set", skName, "--global", "--stdin") }},
		{"public name", skPub, func(w *world) { w.mustRun(fxVal, "set", skPub, "--global", "--stdin") }},
		{"alias of the public name", skPub, func(w *world) {
			w.mustRun(fxVal, "set", "OTHER_PUB", "--global", "--stdin")
			w.mustRun("", "alias", "OTHER_PUB", skPub, "--global")
		}},
	} {
		w := newWorld(t)
		tt.setup(w)
		f := skAll(t)["openssh ed25519"]
		msg := "ssh-import"
		before, snap := w.vaultBytes(), w.snapshot()
		fk := withBackend(t, answers())
		code, out, errs := w.run("", msg, skName, "--file", f.path, "--yes")
		want := usageErr(strings.Replace(msgFmt, "%s", tt.clash, 1))
		if code != exitcode.Usage || out != "" || errs != want {
			t.Fatalf("%s: code=%d out=%q err=%q", tt.name, code, out, errs)
		}
		if len(fk.Calls) != 0 || w.vaultBytes() != before || w.snapshot() != snap || !siReadable(t, f) || len(w.auditEvents(audit.EventSSHImport)) != 0 {
			t.Fatalf("%s: a refusal asked, wrote, removed or was audited", tt.name)
		}
	}
	// The same names in another layer are not a clash.
	w := newWorld(t)
	w.inRepo()
	w.mustRun(fxVal, "set", skName, "--project", "--stdin")
	f := skAll(t)["openssh ed25519"]
	withBackend(t, answers())
	w.mustRun("", "ssh-import", skName, "--file", f.path, "--global", "--yes")
}

func TestSSHImportForceReplacesBothAfterTheQuestion(t *testing.T) {
	pinVault(t)
	w := newWorld(t)
	asTerminal(t, true)
	w.mustRun("", "ssh-keygen", skName)
	w.mustRun("", "edit", skName, "--description", "ssh key of tec5dev", "--sensitive=false", "--binaries", "ssh")
	old, oldPub := w.value(skName), w.value(skPub)
	w.grantTo(sessA, skName, "session")
	f := skAll(t)["openssh ed25519"]
	before := w.vaultBytes()
	const q = "Replace the SSH key " + skName + " in all projects? The old key stops working where it was installed."

	// A no or a cancel replaces nothing and leaves the file.
	for name, a := range map[string]prompttest.Answer{"no": no(), "cancel": cancel()} {
		fk := withBackend(t, answers(a))
		code, out, errs := w.run("", "ssh-import", skName, "--file", f.path, "--force")
		if code != exitcode.Failure || out != "" || errs != msgCancelled {
			t.Fatalf("%s: code=%d out=%q err=%q", name, code, out, errs)
		}
		if len(fk.Calls) != 1 || fk.Calls[0].Kind != "confirm" || fk.Calls[0].Q != q {
			t.Fatalf("%s: calls = %+v", name, fk.Calls)
		}
		if w.vaultBytes() != before || !siReadable(t, f) {
			t.Fatalf("%s: the vault or the file changed", name)
		}
	}

	// No terminal and no --yes: refused before anything is written.
	asTerminal(t, false)
	code, out, errs := w.run("", "ssh-import", skName, "--file", f.path, "--force")
	if code == exitcode.OK || out != "" || !strings.Contains(errs, "confirmation required; pass --yes") || w.vaultBytes() != before {
		t.Fatalf("no terminal: code=%d out=%q err=%q", code, out, errs)
	}

	// A yes replaces both, then asks about the file (no).
	fk := withBackend(t, answers(yes(), no()))
	code, out, errs = w.run("", "ssh-import", skName, "--file", f.path, "--force")
	if code != exitcode.OK || errs != "" || len(fk.Calls) != 2 || fk.Calls[0].Q != q || fk.Calls[1].Q != siRemoveQ(f.path) {
		t.Fatalf("code=%d out=%q err=%q calls=%+v", code, out, errs, fk.Calls)
	}
	if w.value(skName) == old || w.value(skPub) == oldPub {
		t.Fatal("the pair was not replaced")
	}
	signer, err := ssh.ParsePrivateKey([]byte(w.value(skName)))
	if err != nil || ssh.FingerprintSHA256(signer.PublicKey()) != f.fingerprint {
		t.Fatalf("the new key is not the imported one (err=%v)", err)
	}
	if k, d := w.kindOf(skName); k != "secret" || d != "ssh key of tec5dev" {
		t.Fatalf("kind=%q description=%q", k, d)
	}
	if v, ok := w.previous(skName); !ok || v != old {
		t.Fatalf("previous of %s: ok=%v", skName, ok)
	}
	if v, ok := w.previous(skPub); !ok || v != oldPub {
		t.Fatalf("previous of %s: ok=%v", skPub, ok)
	}
	if state := w.grantsState(); strings.Contains(state, skName) {
		t.Fatalf("grants of %s survived the replace: %s", skName, state)
	}

	// --yes replaces without asking.
	f2 := skAll(t)["openssh rsa"]
	fk = withBackend(t, answers())
	cur := w.value(skName)
	if code, _, errs = w.run("", "ssh-import", skName, "--file", f2.path, "--force", "--yes"); code != exitcode.OK || errs != "" || len(fk.Calls) != 0 {
		t.Fatalf("--yes: code=%d err=%q calls=%d", code, errs, len(fk.Calls))
	}
	if w.value(skName) == cur {
		t.Fatal("--yes did not replace the key")
	}
	noFixtures(t, "audit", w.auditText())
}

func TestSSHImportForceRefusesAnAliasName(t *testing.T) {
	w := newWorld(t)
	w.mustRun(fxVal, "set", "OTHER_PUB", "--global", "--stdin")
	w.mustRun("", "alias", "OTHER_PUB", skPub, "--global")
	f := skAll(t)["openssh ed25519"]
	before := w.vaultBytes()
	code, out, errs := w.run("", "ssh-import", skName, "--file", f.path, "--force", "--yes")
	want := usageErr(skPub + " is an alias of OTHER_PUB; run 'qbit-vault unalias " + skPub + "' first")
	if code != exitcode.Usage || out != "" || errs != want || w.vaultBytes() != before || !siReadable(t, f) {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
}

func TestSSHImportLayer(t *testing.T) {
	w := newWorld(t)
	w.inRepo()
	nf := func() string { return skNew(t).path }

	// --project stores in the project layer; the human line names the project.
	fk := withBackend(t, answers())
	out, _ := w.mustRunHuman("ssh-import", "SSH_PROJ_KEY", "--file", nf(), "--project", "--yes")
	if !strings.HasPrefix(out, "imported SSH key SSH_PROJ_KEY (project shop-api)\n") {
		t.Fatalf("human project output = %q", out)
	}
	list := w.mustRun("", "--json", "list", "--layer", "project")
	if !strings.Contains(list, `"name":"SSH_PROJ_KEY"`) || !strings.Contains(list, `"name":"SSH_PROJ_KEY_PUB"`) || len(fk.Calls) != 0 {
		t.Fatalf("project list = %s", list)
	}
	if g := w.mustRun("", "--json", "list", "--layer", "global"); strings.Contains(g, "SSH_PROJ_KEY") {
		t.Fatalf("a project key reached the global layer: %s", g)
	}
	if out := w.mustRun("", "--json", "ssh-import", "SSH_P2_KEY", "--file", nf(), "--project", "--yes"); !strings.Contains(out, `"layer":"project"`) {
		t.Fatalf("json = %s", out)
	}
	rec := w.auditEvents(audit.EventSSHImport)
	if got := rec[len(rec)-1].Layer; got != "project:"+w.root {
		t.Fatalf("audit layer = %q", got)
	}

	// --global from inside the repository stores globally.
	w.mustRun("", "ssh-import", "SSH_GLOB_KEY", "--file", nf(), "--global", "--yes")
	if g := w.mustRun("", "--json", "list", "--layer", "global"); !strings.Contains(g, `"name":"SSH_GLOB_KEY_PUB"`) {
		t.Fatalf("global list = %s", g)
	}

	// No flag inside a repository: the layer question, answered by the user.
	fk = withBackend(t, answers(pick(1)))
	w.mustRun("", "ssh-import", "SSH_ASK_KEY", "--file", nf(), "--yes")
	if len(fk.Calls) != 1 || fk.Calls[0].Kind != "choose" || fk.Calls[0].Q != "Where should SSH_ASK_KEY live?" {
		t.Fatalf("calls = %+v", fk.Calls)
	}
	if p := w.mustRun("", "--json", "list", "--layer", "project"); !strings.Contains(p, `"name":"SSH_ASK_KEY"`) {
		t.Fatalf("the question's answer was not honoured: %s", p)
	}

	// No flag and nobody to ask: the usage error, nothing stored.
	withBackend(t, answers())
	asTerminal(t, false)
	before := w.vaultBytes()
	code, out2, errs := w.run("", "ssh-import", "SSH_NOASK_KEY", "--file", nf(), "--yes")
	if code != exitcode.Usage || out2 != "" || errs != usageErr("no controlling terminal available; pass --global or --project") || w.vaultBytes() != before {
		t.Fatalf("code=%d out=%q err=%q", code, out2, errs)
	}

	// Outside a repository: global, no question.
	w.outRepo()
	fk = withBackend(t, answers())
	w.mustRun("", "ssh-import", "SSH_OUT_KEY", "--file", nf(), "--yes")
	if len(fk.Calls) != 0 {
		t.Fatalf("a question was asked outside a repository: %+v", fk.Calls)
	}
	if code, _, errs := w.run("", "ssh-import", "SSH_OUT2_KEY", "--file", nf(), "--project", "--yes"); code == exitcode.OK || errs == "" {
		t.Fatalf("--project outside a repository: code=%d err=%q", code, errs)
	}
}

func TestSSHImportIsUserOnlyAndHasHelp(t *testing.T) {
	w := newWorld(t)
	code, out, errs := w.run("", "ssh-import", "--help")
	if code != exitcode.OK || errs != "" {
		t.Fatalf("code=%d err=%q", code, errs)
	}
	for _, s := range []string{"ssh-import NAME --file PATH", "--global", "--project", "--comment", "--force", "--yes", "user-only"} {
		if !strings.Contains(out, s) {
			t.Fatalf("help lacks %q:\n%s", s, out)
		}
	}
}

// Keys made by OpenSSH's own ssh-keygen import to the same public key (skipped
// when ssh-keygen is not installed).
func TestSSHImportReadsKeysMadeByOpenSSH(t *testing.T) {
	bin, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen is not on PATH")
	}
	for _, tt := range []struct {
		label string
		args  []string
		pass  string
	}{
		{"ed25519", []string{"-t", "ed25519"}, ""},
		{"rsa 3072 openssh", []string{"-t", "rsa", "-b", "3072"}, ""},
		{"rsa 2048 pem", []string{"-t", "rsa", "-b", "2048", "-m", "PEM"}, ""},
		{"ecdsa pkcs8", []string{"-t", "ecdsa", "-b", "384", "-m", "PKCS8"}, ""},
		{"ed25519 with passphrase", []string{"-t", "ed25519"}, siPass},
		{"rsa pem with passphrase", []string{"-t", "rsa", "-b", "2048", "-m", "PEM"}, siPass},
	} {
		t.Run(tt.label, func(t *testing.T) {
			dir := t.TempDir()
			file := filepath.Join(dir, "k")
			args := append([]string{"-q", "-N", tt.pass, "-C", "made-by-openssh", "-f", file}, tt.args...)
			if out, err := exec.Command(bin, args...).CombinedOutput(); err != nil {
				t.Skipf("ssh-keygen cannot make this key: %v %s", err, out)
			}
			pubBytes, err := os.ReadFile(file + ".pub")
			if err != nil {
				t.Fatal(err)
			}
			wantPub, _, _, _, err := ssh.ParseAuthorizedKey(pubBytes)
			if err != nil {
				t.Fatal(err)
			}
			w := newWorld(t)
			script := []prompttest.Answer{}
			if tt.pass != "" {
				script = append(script, val(tt.pass))
			}
			withBackend(t, answers(script...))
			code, out, errs := w.run("", "--json", "ssh-import", skName, "--file", file, "--yes")
			if code != exitcode.OK || errs != "" || !strings.Contains(out, `"fingerprint":"`+ssh.FingerprintSHA256(wantPub)+`"`) {
				t.Fatalf("code=%d out=%q err=%q", code, out, errs)
			}
			// The stored key signs for the same public key, as ssh-keygen sees it.
			stored := skWrite(t, "stored", []byte(w.value(skName)+"\n"))
			got, err := exec.Command(bin, "-y", "-f", stored).Output()
			if err != nil {
				t.Fatalf("ssh-keygen -y on the stored key: %v", err)
			}
			gotPub, _, _, _, err := ssh.ParseAuthorizedKey(got)
			if err != nil || ssh.FingerprintSHA256(gotPub) != ssh.FingerprintSHA256(wantPub) {
				t.Fatalf("the stored key is not the original (err=%v)", err)
			}
		})
	}
}
