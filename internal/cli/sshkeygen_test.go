package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/qbitdevz/qbit-vault/internal/audit"
	"github.com/qbitdevz/qbit-vault/internal/exitcode"
	"github.com/qbitdevz/qbit-vault/internal/prompt/prompttest"
)

// ssh-keygen (odd/tasks/ssh-keygen.md S1-S4): the command generates an Ed25519
// key pair in memory and stores NAME (the private key) and NAME_PUB (the public
// key line) in one locked write.

const (
	skName = "SSH_TEC5DEV_KEY"
	skPub  = "SSH_TEC5DEV_KEY_PUB"

	skHuman = "stored SSH key SSH_TEC5DEV_KEY (global)\npublic key (SSH_TEC5DEV_KEY_PUB):\n%s\nadd it to the server's ~/.ssh/authorized_keys, or to GitHub/Dokploy as a deploy key\n"
)

// kindOf reads the kind and description of a record through the vault API.
func (w *world) kindOf(name string) (kind, desc string) {
	w.t.Helper()
	g := &globals{getenv: envFrom(nil), home: w.home}
	s, err := g.openSession()
	if err != nil {
		w.t.Fatal(err)
	}
	defer s.close()
	cwd, _ := os.Getwd()
	rec, _, err := s.v.Resolve(name, cwd)
	if err != nil {
		w.t.Fatal(err)
	}
	defer rec.Value.Wipe()
	return rec.Kind, rec.Description
}

// pemBody lists the base64 lines of a PEM private key: the distinctive part a
// leak would carry.
func pemBody(t *testing.T, pem string) []string {
	t.Helper()
	var lines []string
	for _, l := range strings.Split(strings.TrimSpace(pem), "\n") {
		if !strings.HasPrefix(l, "-----") && len(l) >= 20 {
			lines = append(lines, l)
		}
	}
	if len(lines) < 2 {
		t.Fatalf("not a PEM private key (%d body lines)", len(lines))
	}
	return lines
}

// skParse parses a stored private key and returns its public key line without
// the comment.
func skParse(t *testing.T, priv string) string {
	t.Helper()
	signer, err := ssh.ParsePrivateKey([]byte(priv))
	if err != nil {
		t.Fatalf("the stored key does not parse: %v", err)
	}
	if signer.PublicKey().Type() != ssh.KeyAlgoED25519 {
		t.Fatalf("key type = %s", signer.PublicKey().Type())
	}
	return strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
}

func TestSSHKeygenStoresAParseablePair(t *testing.T) {
	w := newWorld(t)
	code, out, errs := w.run("", "ssh-keygen", skName)
	if code != exitcode.OK || errs != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	priv, pub := w.value(skName), w.value(skPub)
	bare := skParse(t, priv)
	if want := bare + " " + skName + "@qbit-vault"; pub != want {
		t.Fatalf("%s = %q, want %q", skPub, pub, want)
	}
	if want := strings.Replace(skHuman, "%s", pub, 1); out != want {
		t.Fatalf("stdout = %q, want %q", out, want)
	}
	if !strings.HasPrefix(priv, pemHeader) {
		t.Fatal("the private key is not in OpenSSH format")
	}
	// Kinds and descriptions.
	if k, d := w.kindOf(skName); k != "secret" || d != "SSH private key (ed25519)" {
		t.Fatalf("%s: kind=%q description=%q", skName, k, d)
	}
	if k, d := w.kindOf(skPub); k != "text" || d != "SSH public key of "+skName {
		t.Fatalf("%s: kind=%q description=%q", skPub, k, d)
	}
	// Both are listed like any record.
	list := w.mustRun("", "--json", "list", "--layer", "global")
	if !strings.Contains(list, `"name":"`+skName+`"`) || !strings.Contains(list, `"name":"`+skPub+`"`) {
		t.Fatalf("list = %s", list)
	}
	// Two runs give two different keys.
	w.mustRun("", "ssh-keygen", "SSH_OTHER_KEY")
	if w.value("SSH_OTHER_KEY") == priv {
		t.Fatal("two keys are equal")
	}
}

func TestSSHKeygenComment(t *testing.T) {
	w := newWorld(t)
	w.mustRun("", "ssh-keygen", skName, "--comment", "deploy key for tec5dev")
	if got := w.value(skPub); !strings.HasSuffix(got, " deploy key for tec5dev") || strings.Count(got, "\n") != 0 {
		t.Fatalf("public key = %q", got)
	}
	for _, c := range []string{"two\nlines", "tab\there", "nul\x00"} {
		code, out, errs := w.run("", "ssh-keygen", "SSH_BAD_KEY", "--comment", c)
		if code != exitcode.Usage || out != "" || !strings.HasPrefix(errs, "error: --comment cannot hold line breaks or control characters\n") {
			t.Fatalf("%q: code=%d out=%q err=%q", c, code, out, errs)
		}
	}
}

func TestSSHKeygenJSON(t *testing.T) {
	w := newWorld(t)
	code, out, errs := w.run("", "--json", "ssh-keygen", skName)
	if code != exitcode.OK || errs != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	signer, err := ssh.ParsePrivateKey([]byte(w.value(skName)))
	if err != nil {
		t.Fatal(err)
	}
	pubJSON, _ := json.Marshal(w.value(skPub))
	want := `{"ok":true,"name":"` + skName + `","public_name":"` + skPub + `","layer":"global","public_key":` + string(pubJSON) + `,"fingerprint":"` + ssh.FingerprintSHA256(signer.PublicKey()) + `"}` + "\n"
	if out != want {
		t.Fatalf("json = %q\nwant   %q", out, want)
	}
	if !strings.HasPrefix(ssh.FingerprintSHA256(signer.PublicKey()), "SHA256:") {
		t.Fatal("fingerprint is not SHA256")
	}
}

func TestSSHKeygenLayer(t *testing.T) {
	w := newWorld(t)
	w.inRepo()

	// --project stores in the project layer.
	code, out, errs := w.run("", "--json", "ssh-keygen", "SSH_PROJ_KEY", "--project")
	if code != exitcode.OK || errs != "" || !strings.Contains(out, `"layer":"project"`) {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	list := w.mustRun("", "--json", "list", "--layer", "project")
	if !strings.Contains(list, `"name":"SSH_PROJ_KEY"`) || !strings.Contains(list, `"name":"SSH_PROJ_KEY_PUB"`) {
		t.Fatalf("project list = %s", list)
	}
	if out, _ := w.mustRunHuman("ssh-keygen", "SSH_P2_KEY", "--project"); !strings.HasPrefix(out, "stored SSH key SSH_P2_KEY (project shop-api)\n") {
		t.Fatalf("human project output = %q", out)
	}

	// --global from inside the repository stores globally.
	w.mustRun("", "ssh-keygen", "SSH_GLOB_KEY", "--global")
	if g := w.mustRun("", "--json", "list", "--layer", "global"); !strings.Contains(g, `"name":"SSH_GLOB_KEY_PUB"`) || strings.Contains(g, "SSH_PROJ_KEY") {
		t.Fatalf("global list = %s", g)
	}

	// No flag inside a repository: the layer question, answered by the user.
	f := withBackend(t, answers(pick(1)))
	w.mustRun("", "ssh-keygen", "SSH_ASK_KEY")
	if len(f.Calls) != 1 || f.Calls[0].Kind != "choose" || f.Calls[0].Q != "Where should SSH_ASK_KEY live?" {
		t.Fatalf("calls = %+v", f.Calls)
	}
	if p := w.mustRun("", "--json", "list", "--layer", "project"); !strings.Contains(p, `"name":"SSH_ASK_KEY"`) {
		t.Fatalf("the question's answer was not honoured: %s", p)
	}

	// No flag and nobody to ask: the usage error, nothing stored.
	withBackend(t, answers())
	asTerminal(t, false)
	before := w.vaultBytes()
	code, out, errs = w.run("", "ssh-keygen", "SSH_NOASK_KEY")
	if code != exitcode.Usage || out != "" || errs != usageErr("no controlling terminal available; pass --global or --project") {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	if w.vaultBytes() != before {
		t.Fatal("a refused command wrote the vault")
	}
}

// mustRunHuman is mustRun that also returns stderr.
func (w *world) mustRunHuman(args ...string) (string, string) {
	w.t.Helper()
	code, out, errs := w.run("", args...)
	if code != exitcode.OK {
		w.t.Fatalf("%v: code=%d out=%q err=%q", args, code, out, errs)
	}
	return out, errs
}

func TestSSHKeygenNamesAreChecked(t *testing.T) {
	w := newWorld(t)
	before := w.vaultBytes()
	long := "K" + strings.Repeat("A", 61) // valid, but NAME_PUB would be 66 characters
	for _, name := range []string{"bad-name", "lower", long, "LD_PRELOAD", "PATH"} {
		code, out, errs := w.run("", "ssh-keygen", name)
		if code == exitcode.OK || out != "" {
			t.Fatalf("%q: code=%d out=%q err=%q", name, code, out, errs)
		}
		noFixtures(t, "output", out+errs)
	}
	if w.vaultBytes() != before {
		t.Fatal("a refused name changed the vault")
	}
	// A name that does not follow the convention still works, with the warning.
	code, _, errs := w.run("", "ssh-keygen", "MYKEY")
	if code != exitcode.OK || errs != warnNaming {
		t.Fatalf("code=%d err=%q", code, errs)
	}
}

func TestSSHKeygenRefusesAnExistingNameAndWritesNothing(t *testing.T) {
	w := newWorld(t)
	const msgFmt = "%s already exists in global; pass --force to replace it"

	for _, tt := range []struct {
		name  string
		clash string // the record that actually clashes
		setup func()
	}{
		{"private name", skName, func() { w.mustRun(fxVal, "set", skName, "--global", "--stdin") }},
		{"public name", skPub, func() { w.mustRun(fxVal, "set", skPub, "--global", "--stdin") }},
		{"alias of the public name", skPub, func() {
			w.mustRun(fxVal, "set", "OTHER_PUB", "--global", "--stdin")
			w.mustRun("", "alias", "OTHER_PUB", skPub, "--global")
		}},
	} {
		w = newWorld(t)
		tt.setup()
		msg := fmt.Sprintf(msgFmt, tt.clash)
		before, snap := w.vaultBytes(), w.snapshot()
		f := withBackend(t, answers())
		code, out, errs := w.run("", "ssh-keygen", skName)
		if code != exitcode.Usage || out != "" || errs != usageErr(msg) {
			t.Fatalf("%s: code=%d out=%q err=%q", tt.name, code, out, errs)
		}
		code, out, errs = w.run("", "--json", "ssh-keygen", skName, "--global")
		if code != exitcode.Usage || errs != "" || out != `{"ok":false,"error":{"code":"usage","message":"`+msg+`"}}`+"\n" {
			t.Fatalf("%s json: code=%d out=%q err=%q", tt.name, code, out, errs)
		}
		if len(f.Calls) != 0 || w.vaultBytes() != before || w.snapshot() != snap {
			t.Fatalf("%s: a refused command asked or wrote (calls=%d)", tt.name, len(f.Calls))
		}
		if strings.Contains(w.auditText(), `"ssh-keygen"`) {
			t.Fatalf("%s: a refusal was audited as a key generation", tt.name)
		}
	}

	// The same names in another layer are not a clash.
	w = newWorld(t)
	w.inRepo()
	w.mustRun(fxVal, "set", skName, "--project", "--stdin")
	w.mustRun("", "ssh-keygen", skName, "--global")
}

func TestSSHKeygenForceReplacesBothAfterTheQuestion(t *testing.T) {
	pinVault(t)
	w := newWorld(t)
	asTerminal(t, true)
	w.mustRun("", "ssh-keygen", skName)
	w.mustRun("", "edit", skName, "--description", "ssh key of tec5dev", "--sensitive=false", "--binaries", "ssh")
	old, oldPub := w.value(skName), w.value(skPub)
	w.grantTo(sessA, skName, "session")
	before := w.vaultBytes()
	const q = "Replace the SSH key " + skName + " in all projects? The old key stops working where it was installed."

	// A no or a cancel replaces nothing.
	for name, a := range map[string]prompttest.Answer{"no": no(), "cancel": cancel()} {
		f := withBackend(t, answers(a))
		code, out, errs := w.run("", "ssh-keygen", skName, "--force")
		if code != exitcode.Failure || out != "" || errs != msgCancelled {
			t.Fatalf("%s: code=%d out=%q err=%q", name, code, out, errs)
		}
		if len(f.Calls) != 1 || f.Calls[0].Kind != "confirm" || f.Calls[0].Q != q {
			t.Fatalf("%s: calls = %+v", name, f.Calls)
		}
		if w.vaultBytes() != before {
			t.Fatalf("%s: the vault changed", name)
		}
	}

	// No terminal and no --yes: refused before anything is generated.
	asTerminal(t, false)
	asTerminalOff := w.vaultBytes()
	code, out, errs := w.run("", "ssh-keygen", skName, "--force")
	if code == exitcode.OK || out != "" || !strings.Contains(errs, "confirmation required; pass --yes") || w.vaultBytes() != asTerminalOff {
		t.Fatalf("no terminal: code=%d out=%q err=%q", code, out, errs)
	}

	// A yes replaces both.
	f := withBackend(t, answers(yes()))
	code, out, errs = w.run("", "ssh-keygen", skName, "--force")
	if code != exitcode.OK || errs != "" || len(f.Calls) != 1 || f.Calls[0].Q != q {
		t.Fatalf("code=%d out=%q err=%q calls=%+v", code, out, errs, f.Calls)
	}
	assertReplaced(t, w, old, oldPub)

	// --yes replaces without asking.
	f = withBackend(t, answers())
	cur, curPub := w.value(skName), w.value(skPub)
	if code, _, errs = w.run("", "ssh-keygen", skName, "--force", "--yes"); code != exitcode.OK || errs != "" || len(f.Calls) != 0 {
		t.Fatalf("--yes: code=%d err=%q calls=%d", code, errs, len(f.Calls))
	}
	if w.value(skName) == cur || w.value(skPub) == curPub {
		t.Fatal("--yes did not replace the pair")
	}
	// The previous value is the one just replaced.
	if v, ok := w.previous(skName); !ok || v != cur {
		t.Fatalf("previous = ok=%v", ok)
	}
	if state := w.grantsState(); strings.Contains(state, skName) {
		t.Fatalf("grants after a replace: %s", state)
	}
	noFixtures(t, "audit", w.auditText())
}

// assertReplaced checks the pair differs from the old one, parses, matches, and
// kept the description the record had and its previous value.
func assertReplaced(t *testing.T, w *world, old, oldPub string) {
	t.Helper()
	priv, pub := w.value(skName), w.value(skPub)
	if priv == old || pub == oldPub {
		t.Fatal("the pair was not replaced")
	}
	if !strings.HasPrefix(pub, skParse(t, priv)+" ") {
		t.Fatal("the new public key does not belong to the new private key")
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
}

func TestSSHKeygenForceCreatesWhatIsMissing(t *testing.T) {
	w := newWorld(t)
	w.mustRun(fxVal, "set", skName, "--global", "--stdin")
	w.mustRun("", "ssh-keygen", skName, "--force", "--yes")
	skParse(t, w.value(skName))
	if !strings.HasPrefix(w.value(skPub), skParse(t, w.value(skName))+" ") {
		t.Fatal("pair does not match")
	}
	// --force on a fresh name is just a create.
	w.mustRun("", "ssh-keygen", "SSH_NEW_KEY", "--force", "--yes")
	skParse(t, w.value("SSH_NEW_KEY"))
}

func TestSSHKeygenForceRefusesAnAliasName(t *testing.T) {
	w := newWorld(t)
	w.mustRun(fxVal, "set", "OTHER_PUB", "--global", "--stdin")
	w.mustRun("", "alias", "OTHER_PUB", skPub, "--global")
	before := w.vaultBytes()
	code, out, errs := w.run("", "ssh-keygen", skName, "--force", "--yes")
	want := usageErr(skPub + " is an alias of OTHER_PUB; run 'qbit-vault unalias " + skPub + "' first")
	if code != exitcode.Usage || out != "" || errs != want || w.vaultBytes() != before {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
}

func TestSSHKeygenIsAudited(t *testing.T) {
	w := newWorld(t)
	w.mustRun("", "ssh-keygen", skName)
	w.inRepo()
	w.mustRun("", "ssh-keygen", "SSH_PROJ_KEY", "--project")

	var got []audit.Record
	for _, r := range w.auditRecords() {
		if r.Event == "ssh-keygen" {
			got = append(got, r)
		}
	}
	if len(got) != 2 {
		t.Fatalf("%d ssh-keygen events, want 2", len(got))
	}
	signer, err := ssh.ParsePrivateKey([]byte(w.value(skName)))
	if err != nil {
		t.Fatal(err)
	}
	r := got[0]
	if r.Layer != "global" || strings.Join(r.Names, ",") != skName+","+skPub || r.Detail != "ed25519 "+ssh.FingerprintSHA256(signer.PublicKey()) {
		t.Fatalf("record = %+v", r)
	}
	if got[1].Layer != "project:"+w.root || strings.Join(got[1].Names, ",") != "SSH_PROJ_KEY,SSH_PROJ_KEY_PUB" {
		t.Fatalf("project record = %+v", got[1])
	}
	if code, out, errs := w.run("", "audit", "--verify"); code != 0 || errs != "" || !strings.Contains(out, "audit log ok") {
		t.Fatalf("verify: code=%d out=%q err=%q", code, out, errs)
	}
}

// The private key never reaches stdout, stderr, the audit or a plaintext file
// of the vault home (invariants 1 and 2).
func TestSSHKeygenNeverLeaksThePrivateKey(t *testing.T) {
	pinVault(t)
	w := newWorld(t)
	asTerminal(t, false)
	var seen strings.Builder
	grab := func(code int, out, errs string) {
		seen.WriteString(out)
		seen.WriteString(errs)
		_ = code
	}
	grab(w.run("", "ssh-keygen", skName))
	priv := w.value(skName)
	needles := pemBody(t, priv)
	grab(w.run("", "ssh-keygen", skName))                                // exists
	grab(w.run("", "--json", "ssh-keygen", skName))                      // exists, json
	grab(w.run("", "--json", "ssh-keygen", skName, "--force", "--yes"))  // replaced
	grab(w.run("", "ssh-keygen", skName, "--force"))                     // no terminal
	grab(w.run("", "--json", "ssh-keygen", "bad-name"))                  // invalid name
	grab(w.run("", "ssh-keygen", "SSH_X_KEY", "--comment", "bad\ncomm")) // invalid comment
	grab(w.run("", "--json", "list", "--layer", "all"))                  // listing
	grab(w.run("", "--json", "describe", skName))                        // describe
	grab(w.run("", "--json", "audit", "--tail", "100"))                  // audit read
	replaced := w.value(skName)                                          // the key after --force
	needles = append(needles, pemBody(t, replaced)...)
	all := seen.String() + w.auditText()
	for _, n := range needles {
		if strings.Contains(all, n) {
			t.Fatalf("a private key line reached stdout, stderr or the audit: %.8s...", n)
		}
	}
	noFixtures(t, "output", all)
	// No plaintext (raw or encoded) anywhere under the vault home, backups too.
	w.scanHome(needles...)
	if ents, _ := os.ReadDir(filepath.Join(w.home, "run")); len(ents) != 0 {
		t.Fatalf("run dir not empty: %d entries", len(ents))
	}
}

// PRESERVE: set, alias and rename around the new command keep their behaviour.
func TestSSHKeygenLeavesSetAndRenameAlone(t *testing.T) {
	w := newWorld(t)
	w.mustRun("", "ssh-keygen", skName)
	if code, out, _ := w.run(fxVal+"\n", "set", "PLAIN_KEY", "--global", "--stdin"); code != 0 || out != "stored PLAIN_KEY (global)\n" {
		t.Fatalf("set: code=%d out=%q", code, out)
	}
	if k, _ := w.kindOf("PLAIN_KEY"); k != "" && k != "secret" {
		t.Fatalf("set kind = %q", k)
	}
	w.mustRun("", "rename", skName, "SSH_RENAMED_KEY", "--yes")
	skParse(t, w.value("SSH_RENAMED_KEY"))
}

// pemHeader is the first line of an OpenSSH private key. It is built in two
// parts so this file does not carry the header line itself, which secret
// scanners and prompt guards take for a key.
const pemHeader = "-----BEGIN OPENSSH PRIVATE" + " KEY-----\n"

// An empty --comment leaves no trailing space on the public key line, and the
// key still parses.
func TestSSHKeygenEmptyCommentHasNoTrailingSpace(t *testing.T) {
	w := newWorld(t)
	w.mustRun("", "ssh-keygen", skName, "--comment", "")
	pub := w.value(skPub)
	if pub != strings.TrimSpace(pub) || strings.Count(pub, " ") != 1 {
		t.Fatalf("public key = %q, want type and key only", pub)
	}
	if bare := skParse(t, w.value(skName)); bare != pub {
		t.Fatalf("public key = %q, want %q", pub, bare)
	}
}

// A comment over 256 bytes has its own message; control characters keep theirs.
func TestSSHKeygenLongCommentHasItsOwnMessage(t *testing.T) {
	w := newWorld(t)
	code, out, errs := w.run("", "ssh-keygen", "SSH_LONG_KEY", "--comment", strings.Repeat("a", 257))
	if code != exitcode.Usage || out != "" || errs != usageErr("--comment is longer than 256 bytes") {
		t.Fatalf("257 bytes: code=%d out=%q err=%q", code, out, errs)
	}
	if strings.Contains(errs, "aaaa") {
		t.Fatal("the comment was echoed")
	}
	// 256 bytes is allowed.
	w.mustRun("", "ssh-keygen", "SSH_LONG_KEY", "--comment", strings.Repeat("a", 256))
	if !strings.HasSuffix(w.value("SSH_LONG_KEY_PUB"), " "+strings.Repeat("a", 256)) {
		t.Fatal("a 256-byte comment was not kept")
	}
}

// The pair travels through export and import like any secret (S4): the private
// key still parses and its public key matches NAME_PUB.
func TestSSHKeygenExportImportRoundTrip(t *testing.T) {
	w := newWorld(t)
	w.mustRun("", "ssh-keygen", skName)
	priv, pub := w.value(skName), w.value(skPub)
	file := exportFile(t)
	withBackend(t, answers(val(fxExport)))
	w.mustRun("", "export", file)

	n := newBareWorld(t)
	n.mustRun("", "init")
	withBackend(t, answers(val(fxExport)))
	n.mustRun("", "import", "--from-export", file, "--yes")
	if n.value(skName) != priv || n.value(skPub) != pub {
		t.Fatal("the imported pair differs from the exported one")
	}
	if bare := skParse(t, n.value(skName)); !strings.HasPrefix(n.value(skPub), bare+" ") {
		t.Fatalf("the imported public key %q does not belong to the imported private key", n.value(skPub))
	}
	if k, _ := n.kindOf(skName); k != "secret" {
		t.Fatalf("private kind = %q", k)
	}
	if k, _ := n.kindOf(skPub); k != "text" {
		t.Fatalf("public kind = %q", k)
	}
}
