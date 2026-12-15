package cli

import (
	"encoding/json"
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
	"github.com/qbitdevz/qbit-vault/internal/exportfile"
	"github.com/qbitdevz/qbit-vault/internal/prompt/prompttest"
)

// ssh-export (odd/tasks/ssh-keys.md S4): the public line, or the private key
// always encrypted under a passphrase chosen now.

const (
	seNeverStdout = "an exported private key is never written to stdout; use --out PATH"
	seEmptyPass   = "an exported private key must be encrypted; type a passphrase"
	sePass        = "export passphrase 42"
)

func seExists(path string) string { return path + " exists; pass --force to overwrite" }

func seQuestion(name, layer, path string) string {
	return "Export the private SSH key " + name + " (" + layer + ") to " + path + "? Anyone with this file and its passphrase can use the key."
}

func seOut(t *testing.T, name string) string { return filepath.Join(t.TempDir(), name) }

func seMode(t *testing.T, p string) os.FileMode {
	t.Helper()
	fi, err := os.Stat(p)
	if err != nil {
		t.Fatal(err)
	}
	return fi.Mode().Perm()
}

func seNoFile(t *testing.T, p string) {
	t.Helper()
	if _, err := os.Lstat(p); !errors.Is(err, os.ErrNotExist) {
		t.Fatalf("%s exists (err=%v)", p, err)
	}
}

func TestSSHExportPublicToStdout(t *testing.T) {
	w := newWorld(t)
	w.mustRun("", "ssh-keygen", skName, "--comment", "deploy@tec5")
	before, snap := w.vaultBytes(), w.snapshot()
	f := withBackend(t, answers())

	code, out, errs := w.run("", "--session", sessB, "ssh-export", skName, "--public")
	if code != exitcode.OK || errs != "" || out != w.value(skPub)+"\n" || !strings.HasSuffix(out, " deploy@tec5\n") {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	if len(f.Calls) != 0 || w.vaultBytes() != before || w.snapshot() != snap {
		t.Fatalf("a public export asked (%d) or changed the vault", len(f.Calls))
	}
	// --json.
	code, out, errs = w.run("", "--json", "ssh-export", skName, "--public")
	pubJSON, _ := json.Marshal(w.value(skPub))
	want := `{"ok":true,"name":"` + skName + `","layer":"global","kind":"public","fingerprint":"` + slFingerprint(t, w, skName) + `","public_key":` + string(pubJSON) + `}` + "\n"
	if code != exitcode.OK || errs != "" || out != want {
		t.Fatalf("json: code=%d out=%q err=%q\nwant %q", code, out, errs, want)
	}
	// --out - is stdout, too.
	if code, out, errs = w.run("", "ssh-export", skName, "--public", "--out", "-"); code != exitcode.OK || errs != "" || out != w.value(skPub)+"\n" {
		t.Fatalf("--out -: code=%d out=%q err=%q", code, out, errs)
	}
	// Audited by name, with no key.
	recs := w.auditEvents(audit.EventSSHExport)
	if len(recs) != 3 || recs[0].Layer != "global" || strings.Join(recs[0].Names, ",") != skName || recs[0].Detail != "public" {
		t.Fatalf("audit = %+v", recs)
	}
	noKeyText(t, "the audit", w.value(skName), w.auditText(), w.value(skPub))
}

func TestSSHExportPublicWritesAFile(t *testing.T) {
	w := newWorld(t)
	w.mustRun("", "ssh-keygen", skName)
	p := seOut(t, "id.pub")
	code, out, errs := w.run("", "ssh-export", skName, "--public", "--out", p)
	if code != exitcode.OK || errs != "" || out != "wrote the public key of "+skName+" to "+p+"\n" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	if b, _ := os.ReadFile(p); string(b) != w.value(skPub)+"\n" {
		t.Fatalf("file = %q", b)
	}
	if runtime.GOOS != "windows" && seMode(t, p) != 0o644 {
		t.Fatalf("mode = %v, want 0644", seMode(t, p))
	}
	if ents, _ := os.ReadDir(filepath.Dir(p)); len(ents) != 1 {
		t.Fatalf("temporary files left: %v", ents)
	}
	// JSON names the file.
	p2 := seOut(t, "id2.pub")
	out = w.mustRun("", "--json", "ssh-export", skName, "--public", "--out", p2)
	if !strings.Contains(out, `"file":`+seJSON(p2)) {
		t.Fatalf("json = %s", out)
	}

	// An existing file is refused, then replaced by --force.
	old, _ := os.ReadFile(p)
	if err := os.WriteFile(p, []byte("old\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs = w.run("", "ssh-export", skName, "--public", "--out", p)
	if code != exitcode.Usage || out != "" || errs != usageErr(seExists(p)) {
		t.Fatalf("existing: code=%d out=%q err=%q", code, out, errs)
	}
	if b, _ := os.ReadFile(p); string(b) != "old\n" {
		t.Fatal("a refused export changed the file")
	}
	w.mustRun("", "ssh-export", skName, "--public", "--out", p, "--force")
	if b, _ := os.ReadFile(p); string(b) != string(old) {
		t.Fatalf("--force: file = %q", b)
	}
}

func seJSON(v any) string {
	b, _ := json.Marshal(v)
	return string(b)
}

func TestSSHExportPublicOfAKeyWithoutNAMEPUBAndOfProjectKeys(t *testing.T) {
	w := newWorld(t)
	f := skNew(t)
	w.mustRun(f.text, "set", "SSH_HAND_KEY", "--global", "--stdin")
	if out := w.mustRun("", "ssh-export", "SSH_HAND_KEY", "--public"); out != f.pub+" me@laptop\n" {
		t.Fatalf("out = %q", out)
	}
	// The project key wins over the global key of the same name.
	w.inRepo()
	w.mustRun("", "ssh-keygen", skName, "--global")
	w.mustRun("", "ssh-keygen", skName, "--project")
	projPub := w.value(skPub)
	if out := w.mustRun("", "ssh-export", skName, "--public"); out != projPub+"\n" {
		t.Fatalf("in the repository: %q, want the project key %q", out, projPub)
	}
	w.outRepo()
	if out := w.mustRun("", "ssh-export", skName, "--public"); out == projPub+"\n" {
		t.Fatal("outside the repository the project key was exported")
	}
	w.inRepo()
	recs := w.auditEvents(audit.EventSSHExport)
	if got := recs[1].Layer; got != "project:"+w.root {
		t.Fatalf("audit layer = %q", got)
	}
}

func TestSSHExportPrivateIsEncryptedAndRoundTrips(t *testing.T) {
	w := newWorld(t)
	w.mustRun("", "ssh-keygen", skName)
	priv, fp := w.value(skName), slFingerprint(t, w, skName)
	p := seOut(t, "exported_key")
	fk := withBackend(t, answers(val(sePass), yes()))

	code, out, errs := w.run("", "ssh-export", skName, "--private", "--out", p)
	if code != exitcode.OK || errs != "" || out != "exported the private SSH key "+skName+" (global) to "+p+", encrypted with the passphrase you typed\n" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	// The passphrase is asked twice in the export dialog, then the question.
	if len(fk.Calls) != 2 || fk.Calls[0].Kind != "passphrase" || !fk.Calls[0].Confirm || fk.Calls[0].Passphrase.ID != "export" {
		t.Fatalf("calls = %+v", fk.Calls)
	}
	if fk.Calls[1].Kind != "confirm" || fk.Calls[1].Q != seQuestion(skName, "global", p) {
		t.Fatalf("question = %+v", fk.Calls[1])
	}
	if runtime.GOOS != "windows" && seMode(t, p) != 0o600 {
		t.Fatalf("mode = %v, want 0600", seMode(t, p))
	}
	if ents, _ := os.ReadDir(filepath.Dir(p)); len(ents) != 1 {
		t.Fatalf("temporary files left: %v", ents)
	}
	file, _ := os.ReadFile(p)

	// OpenSSH format, encrypted: it needs the passphrase and gives the same key.
	if !strings.HasPrefix(string(file), pemHeader) {
		t.Fatal("the export is not in OpenSSH format")
	}
	var missing *ssh.PassphraseMissingError
	if _, err := ssh.ParsePrivateKey(file); !errors.As(err, &missing) {
		t.Fatalf("the exported key opens without a passphrase (err=%v)", err)
	}
	if _, err := ssh.ParsePrivateKeyWithPassphrase(file, []byte("not it")); err == nil {
		t.Fatal("a wrong passphrase opened the export")
	}
	signer, err := ssh.ParsePrivateKeyWithPassphrase(file, []byte(sePass))
	if err != nil || ssh.FingerprintSHA256(signer.PublicKey()) != fp {
		t.Fatalf("the export is not the stored key (err=%v)", err)
	}

	// Nothing plain anywhere: not in the file, an output or the audit.
	noKeyText(t, "the exported file", priv, string(file), w.value(skPub))
	noKeyText(t, "an output", priv, out+errs+w.auditText(), w.value(skPub))
	for _, o := range []string{out, errs, w.auditText(), string(file)} {
		if strings.Contains(o, sePass) {
			t.Fatal("the passphrase reached an output, the file or the audit")
		}
	}
	rec := w.auditEvents(audit.EventSSHExport)
	if len(rec) != 1 || rec[0].Layer != "global" || strings.Join(rec[0].Names, ",") != skName || rec[0].Detail != "private encrypted "+fp {
		t.Fatalf("audit = %+v", rec)
	}

	// ssh-import reads it back, with the passphrase: same fingerprint.
	fk = withBackend(t, answers(val(sePass), no()))
	code, out, errs = w.run("", "--json", "ssh-import", "SSH_BACK_KEY", "--file", p)
	if code != exitcode.OK || errs != "" || !strings.Contains(out, `"fingerprint":"`+fp+`"`) {
		t.Fatalf("import: code=%d out=%q err=%q", code, out, errs)
	}
	if slFingerprint(t, w, "SSH_BACK_KEY") != fp {
		t.Fatal("the round trip changed the key")
	}
}

func TestSSHExportPrivateIsReadByOpenSSH(t *testing.T) {
	bin, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen is not on PATH")
	}
	for _, f := range []skFile{skNew(t), skAll(t)["openssh rsa"], skAll(t)["pkcs8 ecdsa"]} {
		w := newWorld(t)
		w.mustRun(f.text, "set", skName, "--global", "--stdin")
		p := seOut(t, "k")
		withBackend(t, answers(val(sePass), yes()))
		w.mustRun("", "ssh-export", skName, "--private", "--out", p)
		got, err := exec.Command(bin, "-y", "-P", sePass, "-f", p).Output()
		if err != nil {
			t.Fatalf("ssh-keygen -y -P: %v", err)
		}
		pub, _, _, _, err := ssh.ParseAuthorizedKey(got)
		if err != nil || ssh.FingerprintSHA256(pub) != f.fingerprint {
			t.Fatalf("ssh-keygen read another key (err=%v)", err)
		}
	}
}

func TestSSHExportPrivateRefusals(t *testing.T) {
	w := newWorld(t)
	w.mustRun("", "ssh-keygen", skName)
	p := seOut(t, "k")
	before := w.vaultBytes()
	check := func(label string, code int, out, errs string, wantCode int, wantErr string) {
		t.Helper()
		if code != wantCode || out != "" || errs != wantErr {
			t.Fatalf("%s: code=%d out=%q err=%q", label, code, out, errs)
		}
		noFixtures(t, label, out+errs)
		seNoFile(t, p)
	}
	noFiles := func() {
		t.Helper()
		if ents, _ := os.ReadDir(filepath.Dir(p)); len(ents) != 0 {
			t.Fatalf("files left by a refused export: %v", ents)
		}
		if len(w.auditEvents(audit.EventSSHExport)) != 0 || w.vaultBytes() != before {
			t.Fatal("a refused export was audited or changed the vault")
		}
	}

	// stdout is never a destination, and every such refusal comes before a question.
	f := withBackend(t, answers(val(sePass), yes()))
	code, out, errs := w.run("", "ssh-export", skName, "--private")
	check("no --out", code, out, errs, exitcode.Usage, usageErr(seNeverStdout))
	code, out, errs = w.run("", "ssh-export", skName, "--private", "--out", "-")
	check("--out -", code, out, errs, exitcode.Usage, usageErr(seNeverStdout))
	code, out, errs = w.run("", "--json", "ssh-export", skName, "--private", "--out", "-")
	if code != exitcode.Usage || errs != "" || out != `{"ok":false,"error":{"code":"usage","message":"`+seNeverStdout+`"}}`+"\n" {
		t.Fatalf("json: code=%d out=%q err=%q", code, out, errs)
	}
	seNoFile(t, "-")
	if len(f.Calls) != 0 {
		t.Fatalf("asked %d questions before refusing", len(f.Calls))
	}

	// Which of --public and --private.
	code, out, errs = w.run("", "ssh-export", skName)
	check("neither", code, out, errs, exitcode.Usage, usageErr("pass --public or --private"))
	code, out, errs = w.run("", "ssh-export", skName, "--public", "--private", "--out", p)
	check("both", code, out, errs, exitcode.Usage, usageErr("choose only one of --public and --private"))

	// An empty passphrase.
	f = withBackend(t, answers(val(""), yes()))
	code, out, errs = w.run("", "ssh-export", skName, "--private", "--out", p)
	check("empty passphrase", code, out, errs, exitcode.Usage, usageErr(seEmptyPass))
	if len(f.Calls) != 1 {
		t.Fatalf("calls = %+v, want only the passphrase dialog", f.Calls)
	}
	noFiles()

	// A cancel or a no at either dialog.
	for label, script := range map[string][]prompttest.Answer{
		"cancel at the passphrase": {cancel()},
		"no at the question":       {val(sePass), no()},
		"cancel at the question":   {val(sePass), cancel()},
	} {
		withBackend(t, answers(script...))
		code, out, errs = w.run("", "ssh-export", skName, "--private", "--out", p)
		check(label, code, out, errs, exitcode.Failure, msgCancelled)
		noFiles()
	}

	// Nobody to ask.
	withBackend(t, &prompttest.Fake{Unavailable: true})
	code, out, errs = w.run("", "ssh-export", skName, "--private", "--out", p)
	if code != exitcode.Usage || out != "" || !strings.HasPrefix(errs, "error: no controlling terminal available") {
		t.Fatalf("no terminal: code=%d out=%q err=%q", code, out, errs)
	}
	noFiles()

	// A record that is not an SSH key, and a name that is not there.
	w.mustRun(fxVal, "set", "API_TOKEN", "--global", "--stdin")
	for _, args := range [][]string{{"--public"}, {"--private", "--out", p}} {
		withBackend(t, answers())
		code, out, errs = w.run("", append([]string{"ssh-export", "API_TOKEN"}, args...)...)
		check("not a key "+args[0], code, out, errs, exitcode.Usage, usageErr("API_TOKEN is not an SSH private key"))
	}
	missingCode, _, missingErrs := w.run("", "describe", "NOPE_KEY")
	code, out, errs = w.run("", "ssh-export", "NOPE_KEY", "--public")
	if code != missingCode || out != "" || errs != missingErrs {
		t.Fatalf("unknown name: code=%d out=%q err=%q (describe: %d %q)", code, out, errs, missingCode, missingErrs)
	}
}

func TestSSHExportRefusesAnExistingFileBeforeAnyQuestion(t *testing.T) {
	w := newWorld(t)
	w.mustRun("", "ssh-keygen", skName)
	p := seOut(t, "k")
	if err := os.WriteFile(p, []byte("keep me\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	f := withBackend(t, answers(val(sePass), yes()))
	code, out, errs := w.run("", "ssh-export", skName, "--private", "--out", p)
	if code != exitcode.Usage || out != "" || errs != usageErr(seExists(p)) || len(f.Calls) != 0 {
		t.Fatalf("code=%d out=%q err=%q calls=%d", code, out, errs, len(f.Calls))
	}
	if b, _ := os.ReadFile(p); string(b) != "keep me\n" {
		t.Fatal("the file changed")
	}
	if len(w.auditEvents(audit.EventSSHExport)) != 0 {
		t.Fatal("a refusal was audited as an export")
	}

	// --force asks the questions and replaces it, owner-only.
	code, out, errs = w.run("", "ssh-export", skName, "--private", "--out", p, "--force")
	if code != exitcode.OK || errs != "" || len(f.Calls) != 2 {
		t.Fatalf("--force: code=%d out=%q err=%q calls=%d", code, out, errs, len(f.Calls))
	}
	file, _ := os.ReadFile(p)
	if _, err := ssh.ParsePrivateKeyWithPassphrase(file, []byte(sePass)); err != nil {
		t.Fatalf("the replaced file is not the export: %v", err)
	}
	if runtime.GOOS != "windows" && seMode(t, p) != 0o600 {
		t.Fatalf("mode after --force = %v, want 0600", seMode(t, p))
	}
}

func TestSSHExportPrivateOfAProjectKeyNamesTheProject(t *testing.T) {
	w := newWorld(t)
	w.inRepo()
	w.mustRun("", "ssh-keygen", skName, "--project")
	p := seOut(t, "k")
	fk := withBackend(t, answers(val(sePass), yes()))
	out := w.mustRun("", "ssh-export", skName, "--private", "--out", p)
	if want := "exported the private SSH key " + skName + " (project shop-api) to " + p + ", encrypted with the passphrase you typed\n"; out != want {
		t.Fatalf("out = %q", out)
	}
	if fk.Calls[1].Q != seQuestion(skName, "project shop-api", p) {
		t.Fatalf("question = %q", fk.Calls[1].Q)
	}
	if rec := w.auditEvents(audit.EventSSHExport); len(rec) != 1 || rec[0].Layer != "project:"+w.root {
		t.Fatalf("audit = %+v", rec)
	}
}

func TestSSHExportHasHelp(t *testing.T) {
	w := newWorld(t)
	code, out, errs := w.run("", "ssh-export", "--help")
	if code != exitcode.OK || errs != "" {
		t.Fatalf("code=%d err=%q", code, errs)
	}
	for _, s := range []string{"ssh-export NAME", "--public", "--private", "--out", "--force", "user-only", "encrypted"} {
		if !strings.Contains(out, s) {
			t.Fatalf("help lacks %q:\n%s", s, out)
		}
	}
}

// writeFileAtomic does not replace an existing file without force (the early
// refusal), replaces it with force, sets the mode, and leaves no temp file. A
// file that appears after the early check is the case of exportfile.Place, and
// is tested there (TestPlaceNeverReplacesWithoutForce).
func TestWriteFileAtomicNeverClobbersWithoutForce(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "k.pub")
	if err := writeFileAtomic(path, []byte("one\n"), 0o644, false); err != nil {
		t.Fatal(err)
	}
	if runtime.GOOS != "windows" {
		if fi, err := os.Stat(path); err != nil || fi.Mode().Perm() != 0o644 {
			t.Fatalf("mode: %v %v", fi, err)
		}
	}
	if err := writeFileAtomic(path, []byte("two\n"), 0o644, false); !errors.Is(err, exportfile.ErrExists) {
		t.Fatalf("err = %v", err)
	}
	if b, _ := os.ReadFile(path); string(b) != "one\n" {
		t.Fatalf("an existing file was replaced: %q", b)
	}
	if err := writeFileAtomic(path, []byte("three\n"), 0o644, true); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(path); string(b) != "three\n" {
		t.Fatalf("force did not replace: %q", b)
	}
	if ents, _ := os.ReadDir(dir); len(ents) != 1 {
		t.Fatalf("temp files left: %d entries", len(ents))
	}
}
