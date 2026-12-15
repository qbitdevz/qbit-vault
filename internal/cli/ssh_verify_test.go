package cli

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/qbitdevz/qbit-vault/internal/exitcode"
	"github.com/qbitdevz/qbit-vault/internal/hook"
	"github.com/qbitdevz/qbit-vault/internal/vault"
)

// 1. S4: --force over a symlink never writes through it.
func TestSSHExportForceReplacesASymlinkNotItsTarget(t *testing.T) {
	w := newWorld(t)
	w.mustRun("", "ssh-keygen", skName)
	dir := t.TempDir()
	target, link := filepath.Join(dir, "target"), filepath.Join(dir, "link")
	_ = os.WriteFile(target, []byte("keep"), 0o644)
	if err := os.Symlink(target, link); err != nil {
		t.Skip("no symlinks")
	}
	f := withBackend(t, answers())
	if code, _, _ := w.run("", "ssh-export", skName, "--private", "--out", link); code != exitcode.Usage || len(f.Calls) != 0 {
		t.Fatalf("a symlink PATH was not refused before any question: %d", code)
	}
	withBackend(t, answers(val(sePass), yes()))
	w.mustRun("", "ssh-export", skName, "--private", "--out", link, "--force")
	if b, _ := os.ReadFile(target); string(b) != "keep" {
		t.Fatal("wrote through the symlink")
	}
	fi, err := os.Lstat(link)
	if err != nil || fi.Mode()&os.ModeSymlink != 0 {
		t.Fatalf("link not replaced by a file: %v", err)
	}
	// POSIX modes only: Windows keeps the file owner-only with an ACL, tested
	// where the export file is written (internal/perm).
	if runtime.GOOS != "windows" && fi.Mode().Perm() != 0o600 {
		t.Fatalf("mode %o, want 600", fi.Mode().Perm())
	}
}

// 2. S9: a failing grants edit changes nothing.
func TestSSHRmFailingGrantsEditChangesNothing(t *testing.T) {
	asTerminal(t, true)
	w := newWorld(t)
	w.mustRun("", "ssh-keygen", skName)
	w.grantTo(sessA, skName, "session")
	before, snap, gs := w.vaultBytes(), w.snapshot(), w.grantsState()
	old := newGrantsEditor
	newGrantsEditor = func() vault.GrantsEditor { return failingDrop{} }
	defer func() { newGrantsEditor = old }()
	withBackend(t, answers())
	if code, _, _ := w.run("", "ssh-rm", skName, "--yes"); code == 0 {
		t.Fatal("ssh-rm succeeded with a failing grants edit")
	}
	if w.vaultBytes() != before || w.snapshot() != snap || w.grantsState() != gs {
		t.Fatal("state changed")
	}
}

// 3. S6: wrapper forms.
func TestSSHHookWrapperForms(t *testing.T) {
	for _, c := range []string{
		"sudo -u root qbit-vault ssh-import X_KEY --file k",
		"doas -u u qbit-vault ssh-rm X_KEY",
		"env -u FOO qbit-vault ssh-export X_KEY --public",
		`sh -c "qbit-vault ssh-rm X_KEY"`,
		"timeout 5 qbit-vault ssh-export X --public",
		"echo X | xargs qbit-vault ssh-rm",
		"qbit-vault ssh-list; qbit-vault ssh-import X --file k",
		"echo $(qbit-vault ssh-export X --public)",
		"qbit-vault --home ssh-list ssh-import X --file k",
		"qbit-vault exec -- qbit-vault ssh-export X --public",
		"npx -y qbit-vault@1 ssh-import X --file k",
	} {
		if !hook.Refuses(c) {
			t.Errorf("not denied: %s", c)
		}
	}
	for _, c := range []string{
		"sudo qbit-vault ssh-list",
		"bash -c 'qbit-vault ssh-list --json'",
		"env FOO=1 qbit-vault ssh-list --layer all",
	} {
		if hook.Refuses(c) {
			t.Errorf("denied: %s", c)
		}
	}
}

// 4. A file that cannot be deleted is not zeroed.
func TestSSHImportReadOnlyDirKeepsTheFileIntact(t *testing.T) {
	skipWithoutDirPermissions(t)
	w := newWorld(t)
	f := skNew(t)
	_ = os.Chmod(filepath.Dir(f.path), 0o500)
	defer os.Chmod(filepath.Dir(f.path), 0o700)
	withBackend(t, answers())
	out := w.mustRun("", "--json", "ssh-import", "SSH_ROD_KEY", "--file", f.path, "--yes")
	if !strings.Contains(out, `"source_removed":false`) || !siReadable(t, f) {
		t.Fatal("the file was overwritten although it could not be deleted")
	}
}

// 5. The description follows the new type on a --force import over an SSH key.
func TestSSHImportForceSetsTheTypeDescription(t *testing.T) {
	w := newWorld(t)
	w.mustRun("", "ssh-keygen", skName)
	f := skAll(t)["pkcs1 rsa"]
	withBackend(t, answers())
	w.mustRun("", "ssh-import", skName, "--file", f.path, "--force", "--yes", "--global")
	if !strings.Contains(w.snapshot(), `"description":"SSH private key (rsa-2048)"`) {
		t.Fatal("stale description after a --force import")
	}
}

// A --force import (or ssh-keygen) over a key whose description is the one this
// tool gave it follows the new type; a description the user wrote, and the
// description of a record that is not an SSH key, are kept.
func TestSSHForceDescriptionRules(t *testing.T) {
	desc := func(w *world, name string) string { _, d := w.kindOf(name); return d }
	rk := skRSA(t, 2048)
	// A fresh file each time: an import with --yes removes its source.
	newRSA := func() skFile {
		return skFixture(t, "rsa1.pem", "rsa-2048", rk, skPEM("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rk)))
	}

	t.Run("a custom description is kept", func(t *testing.T) {
		w := newWorld(t)
		w.mustRun("", "ssh-keygen", skName)
		w.mustRun("", "edit", skName, "--description", "prod deploy key")
		withBackend(t, answers())
		w.mustRun("", "ssh-import", skName, "--file", newRSA().path, "--force", "--yes")
		if d := desc(w, skName); d != "prod deploy key" {
			t.Fatalf("description = %q", d)
		}
		if d := desc(w, skPub); d != "SSH public key of "+skName {
			t.Fatalf("public description = %q", d)
		}
	})
	t.Run("a plain secret keeps its own", func(t *testing.T) {
		w := newWorld(t)
		w.mustRun(fxVal+"\n", "set", skName, "--stdin", "--description", "Stripe key")
		withBackend(t, answers())
		w.mustRun("", "ssh-import", skName, "--file", newRSA().path, "--force", "--yes")
		if d := desc(w, skName); d != "Stripe key" {
			t.Fatalf("description = %q", d)
		}
	})
	t.Run("an SSH key stored by set without a description gets one", func(t *testing.T) {
		w := newWorld(t)
		old := skAll(t)["openssh ed25519"]
		w.mustRun(old.text, "set", skName, "--stdin")
		if d := desc(w, skName); d != "" {
			t.Fatalf("setup: description = %q", d)
		}
		withBackend(t, answers())
		w.mustRun("", "ssh-import", skName, "--file", newRSA().path, "--force", "--yes")
		if d := desc(w, skName); d != "SSH private key (rsa-2048)" {
			t.Fatalf("description = %q", d)
		}
	})
	t.Run("ssh-keygen over an imported RSA key", func(t *testing.T) {
		w := newWorld(t)
		withBackend(t, answers(no()))
		w.mustRun("", "ssh-import", skName, "--file", newRSA().path)
		if d := desc(w, skName); d != "SSH private key (rsa-2048)" {
			t.Fatalf("setup: description = %q", d)
		}
		w.mustRun("", "ssh-keygen", skName, "--force", "--yes")
		if d := desc(w, skName); d != "SSH private key (ed25519)" {
			t.Fatalf("description = %q", d)
		}
	})
}

// A source that cannot be deleted is left intact and the message says why.
func TestSSHImportReadOnlyDirMessage(t *testing.T) {
	skipWithoutDirPermissions(t)
	w := newWorld(t)
	f := skNew(t)
	dir := filepath.Dir(f.path)
	_ = os.Chmod(dir, 0o500)
	defer os.Chmod(dir, 0o700)
	withBackend(t, answers())
	code, out, errs := w.run("", "--json", "ssh-import", "SSH_ROD_KEY", "--file", f.path, "--yes")
	if code != exitcode.OK || !strings.Contains(out, `"source_removed":false`) || !siReadable(t, f) {
		t.Fatalf("code=%d out=%q", code, out)
	}
	if want := "warning: " + f.path + " was not removed: its directory is not writable\n"; errs != want {
		t.Fatalf("stderr = %q, want %q", errs, want)
	}
	// The key is stored all the same.
	if w.value("SSH_ROD_KEY") == "" {
		t.Fatal("the key was not stored")
	}
}

// A file with another hard link is not wiped: zeroing it would also zero the
// other name.
func TestSSHImportHardLinkedSourceIsNotWiped(t *testing.T) {
	w := newWorld(t)
	f := skNew(t)
	other := filepath.Join(t.TempDir(), "other-name")
	if err := os.Link(f.path, other); err != nil {
		t.Skip("no hard links here")
	}
	withBackend(t, answers())
	code, out, errs := w.run("", "--json", "ssh-import", "SSH_LNK_KEY", "--file", f.path, "--yes")
	if code != exitcode.OK || !strings.Contains(out, `"source_removed":false`) {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	if want := "warning: " + f.path + " has other hard links; it was not removed\n"; errs != want {
		t.Fatalf("stderr = %q, want %q", errs, want)
	}
	if !siReadable(t, f) {
		t.Fatal("the file was changed")
	}
	if b, err := os.ReadFile(other); err != nil || string(b) != f.text {
		t.Fatalf("the other link was changed: %v", err)
	}
	// Once the other name is gone, the file is wiped as before.
	if err := os.Remove(other); err != nil {
		t.Fatal(err)
	}
	w2 := newWorld(t)
	withBackend(t, answers())
	out = w2.mustRun("", "--json", "ssh-import", "SSH_LNK_KEY", "--file", f.path, "--yes")
	if !strings.Contains(out, `"source_removed":true`) {
		t.Fatalf("a single link was not removed: %s", out)
	}
	if _, err := os.Lstat(f.path); !os.IsNotExist(err) {
		t.Fatal("the file is still there")
	}
}

// ssh-list says whether a grant applies from the current directory and
// session, as secret_list says it for the agent.
func TestSSHListGrantFollowsDirectoryAndSession(t *testing.T) {
	w := newWorld(t)
	asTerminal(t, true)
	w.inRepo()
	w.mustRun("", "ssh-keygen", "SSH_PROJ_KEY", "--project")
	w.mustRun("", "ssh-keygen", "SSH_GLOB_KEY", "--global")
	w.mustRun("y\n", "grant", "SSH_PROJ_KEY", "--scope", "project")
	w.grantTo(sessA, "SSH_GLOB_KEY", "session")
	granted := func(extra ...string) string {
		var names []string
		for _, k := range slRun(t, w, append([]string{"--layer", "all"}, extra...)...) {
			if k.Grant {
				names = append(names, k.Name)
			}
		}
		return strings.Join(names, ",")
	}
	slRunSession := func(session string) string {
		out := w.mustRun("", "--json", "--session", session, "ssh-list", "--layer", "all")
		var names []string
		var body struct{ Keys []slKey }
		if err := json.Unmarshal([]byte(out), &body); err != nil {
			t.Fatal(err)
		}
		for _, k := range body.Keys {
			if k.Grant {
				names = append(names, k.Name)
			}
		}
		return strings.Join(names, ",")
	}
	// In the repository, with no session: only the project grant applies (a
	// session grant needs its session, as for exec).
	if got := granted(); got != "SSH_PROJ_KEY" {
		t.Fatalf("in the repository, no session: %q", got)
	}
	if got := slRunSession(sessA); got != "SSH_GLOB_KEY,SSH_PROJ_KEY" && got != "SSH_PROJ_KEY,SSH_GLOB_KEY" {
		t.Fatalf("in the repository, session A: %q", got)
	}
	if got := slRunSession(sessB); got != "SSH_PROJ_KEY" {
		t.Fatalf("in the repository, session B: %q", got)
	}
	// Outside it the project grant does not apply, the session one does.
	w.outRepo()
	if got := granted(); got != "" {
		t.Fatalf("outside, no session: %q", got)
	}
	if got := slRunSession(sessA); got != "SSH_GLOB_KEY" {
		t.Fatalf("outside, session A: %q", got)
	}
	if got := slRunSession(sessB); got != "" {
		t.Fatalf("outside, session B: %q", got)
	}
	// The table agrees with the JSON.
	w.inRepo()
	human := w.mustRun("", "--session", sessA, "ssh-list", "--layer", "all")
	if n := strings.Count(human, "  yes  "); n != 2 || strings.Contains(human, "  no  ") {
		t.Fatalf("table = %q", human)
	}
}

// A key made by `openssl ecparam -genkey` starts with an EC PARAMETERS block:
// it is skipped; a file with nothing but parameters is still not a key.
func TestSSHImportSkipsECParameters(t *testing.T) {
	ec := skECDSA(t)
	der, err := x509.MarshalECPrivateKey(ec)
	if err != nil {
		t.Fatal(err)
	}
	// The DER of the OID of prime256v1, 1.2.840.10045.3.1.7.
	params := skPEM("EC PARAMETERS", []byte{0x06, 0x08, 0x2a, 0x86, 0x48, 0xce, 0x3d, 0x03, 0x01, 0x07})
	text := append(append([]byte{}, params...), skPEM("EC PRIVATE KEY", der)...)
	f := skFixture(t, "openssl-ec.pem", "ecdsa-nistp256", ec, text)
	check := func(t *testing.T, f skFile) {
		t.Helper()
		w := newWorld(t)
		withBackend(t, answers(no()))
		code, out, errs := w.run("", "ssh-import", skName, "--file", f.path)
		if code != exitcode.OK || errs != "" || !strings.Contains(out, "fingerprint: "+f.fingerprint) {
			t.Fatalf("code=%d out=%q err=%q", code, out, errs)
		}
		if k, d := w.kindOf(skName); k != "secret" || d != "SSH private key (ecdsa-nistp256)" {
			t.Fatalf("kind=%q description=%q", k, d)
		}
		if !siReadable(t, f) {
			t.Fatal("the file changed")
		}
	}
	t.Run("fixture", func(t *testing.T) { check(t, f) })
	t.Run("openssl", func(t *testing.T) {
		if _, err := exec.LookPath("openssl"); err != nil {
			t.Skip("openssl is not installed")
		}
		p := filepath.Join(t.TempDir(), "k.pem")
		if out, err := exec.Command("openssl", "ecparam", "-name", "prime256v1", "-genkey", "-out", p).CombinedOutput(); err != nil {
			t.Skipf("openssl ecparam: %v %s", err, out)
		}
		b, err := os.ReadFile(p)
		if err != nil {
			t.Fatal(err)
		}
		raw, err := ssh.ParseRawPrivateKey(skStripParams(b))
		if err != nil {
			t.Skipf("the openssl key is not readable here: %v", err)
		}
		fp, pub := skFingerprint(t, raw)
		check(t, skFile{path: p, text: string(b), fingerprint: fp, pub: pub, typ: "ecdsa-nistp256"})
	})
	t.Run("only parameters", func(t *testing.T) {
		w := newWorld(t)
		p := skWrite(t, "params.pem", params)
		withBackend(t, answers())
		code, out, errs := w.run("", "ssh-import", skName, "--file", p)
		if code != exitcode.Usage || out != "" || errs != usageErr(p+" is not an SSH private key") {
			t.Fatalf("code=%d out=%q err=%q", code, out, errs)
		}
		if len(slRun(t, w)) != 0 {
			t.Fatal("something was stored")
		}
	})
}

// skStripParams is the key block of an openssl file, for the test's own parse.
func skStripParams(b []byte) []byte {
	for {
		blk, rest := pem.Decode(b)
		if blk == nil {
			return nil
		}
		if blk.Type != "EC PARAMETERS" {
			return pem.EncodeToMemory(blk)
		}
		b = rest
	}
}

// skipWithoutDirPermissions skips a test that relies on a read-only directory
// keeping a file from being deleted: root is not bound by it, and Windows
// directories do not work that way.
func skipWithoutDirPermissions(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("directory permission bits do not keep a file from being deleted on Windows")
	}
	if os.Geteuid() == 0 {
		t.Skip("root can delete from a read-only directory")
	}
}
