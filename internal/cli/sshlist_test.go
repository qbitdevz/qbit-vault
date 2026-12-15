package cli

import (
	"encoding/json"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/qbitdevz/qbit-vault/internal/exitcode"
	"github.com/qbitdevz/qbit-vault/internal/vault"
)

// ssh-list (odd/tasks/ssh-keys.md S3): the stored SSH keys, never a value.

type slKey struct {
	Name        string      `json:"name"`
	Layer       string      `json:"layer"`
	Project     *projectRef `json:"project"`
	Type        string      `json:"type"`
	Fingerprint string      `json:"fingerprint"`
	Comment     string      `json:"comment"`
	PublicName  *string     `json:"public_name"`
	PublicKey   string      `json:"public_key"`
	Grant       bool        `json:"grant"`
}

func slRun(t *testing.T, w *world, args ...string) []slKey {
	t.Helper()
	out := w.mustRun("", append([]string{"--json", "ssh-list"}, args...)...)
	var body struct {
		OK   bool    `json:"ok"`
		Keys []slKey `json:"keys"`
	}
	if err := json.Unmarshal([]byte(out), &body); err != nil || !body.OK || body.Keys == nil {
		t.Fatalf("ssh-list --json = %q (err=%v)", out, err)
	}
	return body.Keys
}

func slNames(keys []slKey) string {
	var n []string
	for _, k := range keys {
		n = append(n, k.Layer+":"+k.Name)
	}
	return strings.Join(n, ",")
}

// slFingerprint is the fingerprint of the stored private key NAME.
func slFingerprint(t *testing.T, w *world, name string) string {
	t.Helper()
	signer, err := ssh.ParsePrivateKey([]byte(w.value(name)))
	if err != nil {
		t.Fatal(err)
	}
	return ssh.FingerprintSHA256(signer.PublicKey())
}

func TestSSHListShowsKeysAndNeverValues(t *testing.T) {
	w := newWorld(t)
	w.mustRun("", "ssh-keygen", skName)
	w.mustRun(fxVal, "set", "API_TOKEN", "--global", "--stdin")
	w.mustRun("", "ssh-keygen", "SSH_ZETA_KEY", "--comment", "zeta box")
	priv := w.value(skName)

	out := w.mustRun("", "--json", "ssh-list")
	pubJSON, _ := json.Marshal(w.value(skPub))
	wantFirst := `{"name":"` + skName + `","layer":"global","project":null,"type":"ed25519","fingerprint":"` + slFingerprint(t, w, skName) + `","comment":"` + skName + `@qbit-vault","public_name":"` + skPub + `","public_key":` + string(pubJSON) + `,"grant":false}`
	if !strings.HasPrefix(out, `{"ok":true,"keys":[`+wantFirst+",") || !strings.HasSuffix(out, "]}\n") {
		t.Fatalf("json = %s\nwant it to start with %s", out, wantFirst)
	}
	keys := slRun(t, w)
	if slNames(keys) != "global:"+skName+",global:SSH_ZETA_KEY" {
		t.Fatalf("keys = %s (a non-key secret or a public key was listed?)", slNames(keys))
	}
	if keys[1].Comment != "zeta box" || keys[1].Fingerprint != slFingerprint(t, w, "SSH_ZETA_KEY") {
		t.Fatalf("zeta = %+v", keys[1])
	}

	// The human table: a header and one row per key, the comment last. (The
	// padding itself is pinned literally in TestSSHListTableLayout.)
	human := w.mustRun("", "--session", sessA, "ssh-list")
	lines := strings.Split(strings.TrimSuffix(human, "\n"), "\n")
	wantRows := [][]string{ // the first six columns, then the comment
		{"NAME", "LAYER", "TYPE", "FINGERPRINT", "PUBLIC", "GRANT", "COMMENT"},
		{skName, "global", "ed25519", keys[0].Fingerprint, skPub, "no", skName + "@qbit-vault"},
		{"SSH_ZETA_KEY", "global", "ed25519", keys[1].Fingerprint, "SSH_ZETA_KEY_PUB", "no", "zeta box"},
	}
	if len(lines) != len(wantRows) {
		t.Fatalf("table = %q", human)
	}
	for i, line := range lines {
		comment := wantRows[i][6]
		if !strings.HasSuffix(line, "  "+comment) || strings.Join(strings.Fields(strings.TrimSuffix(line, comment)), " ") != strings.Join(wantRows[i][:6], " ") {
			t.Errorf("row %d = %q, want the columns %q, then the comment %q", i, line, wantRows[i][:6], comment)
		}
	}

	// Nothing of any value reaches an output.
	code, stderrOut, errs := w.run("", "ssh-list", "--layer", "all")
	if code != exitcode.OK || errs != "" {
		t.Fatalf("code=%d err=%q", code, errs)
	}
	for _, o := range []string{out, human, stderrOut} {
		noKeyText(t, "the listing", priv, o, w.value(skPub))
		noFixtures(t, "the listing", o)
		if strings.Contains(o, fxVal) {
			t.Fatal("the value of another secret reached the listing")
		}
	}
}

// The layout of the table, literally: every column but the last padded to its
// widest cell, two spaces between columns, the comment last and never padded,
// no trailing spaces; "-" for a missing public name or comment.
func TestSSHListTableLayout(t *testing.T) {
	pub := "DEPLOY_KEY_PUB"
	keys := []sshListed{
		{out: sshListEntry{Name: "DEPLOY_KEY", Type: "ed25519", Fingerprint: "SHA256:aaaa", PublicName: &pub, Comment: "deploy box", Grant: true}, layer: vault.Global()},
		{out: sshListEntry{Name: "A_KEY", Type: "rsa-3072", Fingerprint: "SHA256:b"}, layer: vault.Layer{Project: true, Root: "/r/shop", Label: "shop"}},
	}
	want := "" +
		"NAME        LAYER         TYPE      FINGERPRINT  PUBLIC          GRANT  COMMENT\n" +
		"DEPLOY_KEY  global        ed25519   SHA256:aaaa  DEPLOY_KEY_PUB  yes    deploy box\n" +
		"A_KEY       project shop  rsa-3072  SHA256:b     -               no     -\n"
	if got := sshListTable(keys); got != want {
		t.Fatalf("table:\n%s\nwant:\n%s", got, want)
	}
	if got := sshListTable(nil); got != "no SSH keys\n" {
		t.Fatalf("empty table = %q", got)
	}
}

func TestSSHListEmpty(t *testing.T) {
	w := newWorld(t)
	w.mustRun(fxVal, "set", "API_TOKEN", "--global", "--stdin")
	if out := w.mustRun("", "ssh-list"); out != "no SSH keys\n" {
		t.Fatalf("out = %q", out)
	}
	if out := w.mustRun("", "--json", "ssh-list"); out != `{"ok":true,"keys":[]}`+"\n" {
		t.Fatalf("json = %q", out)
	}
}

func TestSSHListLayers(t *testing.T) {
	w := newWorld(t)
	w.inRepo()
	w.mustRun("", "ssh-keygen", "SSH_GLOB_KEY", "--global")
	w.mustRun("", "ssh-keygen", "SSH_PROJ_KEY", "--project")
	w.mustRun("", "ssh-keygen", "SSH_BOTH_KEY", "--global")
	w.mustRun("", "ssh-keygen", "SSH_BOTH_KEY", "--project")

	all := slRun(t, w, "--layer", "all")
	if slNames(all) != "global:SSH_BOTH_KEY,global:SSH_GLOB_KEY,project:SSH_BOTH_KEY,project:SSH_PROJ_KEY" {
		t.Fatalf("all = %s", slNames(all))
	}
	for _, k := range all {
		if (k.Layer == "project") != (k.Project != nil) || (k.Project != nil && (k.Project.Label != "shop-api" || k.Project.Root != w.root)) {
			t.Fatalf("project of %s/%s = %+v", k.Layer, k.Name, k.Project)
		}
	}
	// here (the default): what a command here resolves; the project key wins.
	if got := slNames(slRun(t, w)); got != "global:SSH_GLOB_KEY,project:SSH_BOTH_KEY,project:SSH_PROJ_KEY" {
		t.Fatalf("here = %s", got)
	}
	if got := slNames(slRun(t, w, "--layer", "here")); got != "global:SSH_GLOB_KEY,project:SSH_BOTH_KEY,project:SSH_PROJ_KEY" {
		t.Fatalf("--layer here = %s", got)
	}
	if got := slNames(slRun(t, w, "--layer", "global")); got != "global:SSH_BOTH_KEY,global:SSH_GLOB_KEY" {
		t.Fatalf("global = %s", got)
	}
	if got := slNames(slRun(t, w, "--layer", "project")); got != "project:SSH_BOTH_KEY,project:SSH_PROJ_KEY" {
		t.Fatalf("project = %s", got)
	}
	// The human table names the project layer.
	if human := w.mustRun("", "ssh-list", "--layer", "project"); !strings.Contains(human, "project shop-api") {
		t.Fatalf("table = %q", human)
	}

	// Outside a repository: here is global only, project is refused as list refuses it.
	w.outRepo()
	if got := slNames(slRun(t, w)); got != "global:SSH_BOTH_KEY,global:SSH_GLOB_KEY" {
		t.Fatalf("outside, here = %s", got)
	}
	_, _, listErrs := w.run("", "list", "--layer", "project")
	code, out, errs := w.run("", "ssh-list", "--layer", "project")
	if code == exitcode.OK || out != "" || errs != listErrs {
		t.Fatalf("project outside a repository: code=%d out=%q err=%q (list says %q)", code, out, errs, listErrs)
	}
	code, out, errs = w.run("", "ssh-list", "--layer", "bogus")
	if code != exitcode.Usage || out != "" || errs != usageErr("invalid --layer: must be here, global, project or all") {
		t.Fatalf("bogus layer: code=%d out=%q err=%q", code, out, errs)
	}
	if code, _, errs := w.run("", "ssh-list", "EXTRA"); code != exitcode.Usage || !strings.HasPrefix(errs, "error: ") {
		t.Fatalf("an argument: code=%d err=%q", code, errs)
	}
}

func TestSSHListOnlyListsRecordsThatParseAsPrivateKeys(t *testing.T) {
	w := newWorld(t)
	f := skNew(t)
	enc := skFixture(t, "enc", "ed25519", skEd25519(t), skOpenSSH(t, skEd25519(t), "", siPass))
	w.mustRun(f.text, "set", "SSH_HAND_KEY", "--global", "--stdin")
	w.mustRun(enc.text, "set", "SSH_ENC_KEY", "--global", "--stdin")
	w.mustRun("not a key TESTSECRET_x\n", "set", "SSH_JUNK_KEY", "--global", "--stdin")
	w.mustRun(f.pub+" me@laptop\n", "set", "SSH_PUBLIC_KEY", "--global", "--stdin", "--kind", "text")

	keys := slRun(t, w)
	if slNames(keys) != "global:SSH_HAND_KEY" {
		t.Fatalf("keys = %s", slNames(keys))
	}
	k := keys[0]
	// A key set by hand has no NAME_PUB: the public line is derived and its
	// comment is the key's own.
	if k.PublicName != nil || k.Fingerprint != f.fingerprint || k.Type != "ed25519" || k.Comment != "me@laptop" || k.PublicKey != f.pub+" me@laptop" {
		t.Fatalf("key = %+v", k)
	}
	if human := w.mustRun("", "ssh-list"); !strings.Contains(human, "  -  ") {
		t.Fatalf("a missing public name is not shown as '-': %q", human)
	}
	noKeyText(t, "the listing", f.text, w.mustRun("", "ssh-list")+w.mustRun("", "--json", "ssh-list"), f.pub)
}

func TestSSHListTypesOfEveryFormat(t *testing.T) {
	w := newWorld(t)
	want := map[string]string{} // name -> type and fingerprint
	i := 0
	for _, f := range skAll(t) {
		i++
		name := "SSH_FMT" + string(rune('A'+i)) + "_KEY"
		w.mustRun(f.text, "set", name, "--global", "--stdin")
		want[name] = f.typ + " " + f.fingerprint
	}
	keys := slRun(t, w)
	if len(keys) != len(want) {
		t.Fatalf("%d keys listed, want %d", len(keys), len(want))
	}
	for _, k := range keys {
		if want[k.Name] != k.Type+" "+k.Fingerprint {
			t.Fatalf("%s: type and fingerprint = %s %s, want %s", k.Name, k.Type, k.Fingerprint, want[k.Name])
		}
	}
}

func TestSSHListShowsWhetherAGrantApplies(t *testing.T) {
	w := newWorld(t)
	asTerminal(t, true)
	w.mustRun("", "ssh-keygen", skName)
	w.mustRun("", "ssh-keygen", "SSH_OTHER_KEY")
	// A session grant applies for the session it was given to.
	grant := func() string {
		granted := []string{}
		out := w.mustRun("", "--json", "--session", sessA, "ssh-list")
		var body struct{ Keys []slKey }
		if err := json.Unmarshal([]byte(out), &body); err != nil {
			t.Fatal(err)
		}
		for _, k := range body.Keys {
			if k.Grant {
				granted = append(granted, k.Name)
			}
		}
		return strings.Join(granted, ",")
	}
	if got := grant(); got != "" {
		t.Fatalf("grants before any: %s", got)
	}
	w.grantTo(sessA, skName, "session")
	if got := grant(); got != skName {
		t.Fatalf("grants after granting %s: %q", skName, got)
	}
	human := w.mustRun("", "--session", sessA, "ssh-list")
	cols := map[string]string{}
	for _, l := range strings.Split(strings.TrimSpace(human), "\n")[1:] {
		f := strings.Fields(l)
		cols[f[0]] = f[5]
	}
	if cols[skName] != "yes" || cols["SSH_OTHER_KEY"] != "no" {
		t.Fatalf("table = %q", human)
	}
	w.mustRun("", "--session", sessA, "revoke", skName)
	if got := grant(); got != "" {
		t.Fatalf("a revoked grant still shows: %q", got)
	}
}

func TestSSHListNeedsNoGrantAndNeverAsks(t *testing.T) {
	w := newWorld(t)
	w.mustRun("", "ssh-keygen", skName)
	f := withBackend(t, answers())
	code, out, errs := w.run("", "--session", sessB, "ssh-list")
	if code != exitcode.OK || errs != "" || !strings.Contains(out, skName) || len(f.Calls) != 0 {
		t.Fatalf("code=%d out=%q err=%q calls=%d", code, out, errs, len(f.Calls))
	}
}

func TestSSHListHasHelp(t *testing.T) {
	w := newWorld(t)
	code, out, errs := w.run("", "ssh-list", "--help")
	if code != exitcode.OK || errs != "" {
		t.Fatalf("code=%d err=%q", code, errs)
	}
	for _, s := range []string{"ssh-list [--layer here|global|project|all]", "never", "--layer"} {
		if !strings.Contains(out, s) {
			t.Fatalf("help lacks %q:\n%s", s, out)
		}
	}
}

// A once grant shows as a grant for its own session, never for another, and
// listing never spends it: the next exec still gets it, and after that exec it
// is gone from the listing.
func TestSSHListNeverConsumesOrMisshowsAOnceGrant(t *testing.T) {
	w := newWorld(t)
	asTerminal(t, true)
	w.mustRun("", "ssh-keygen", skName)
	w.grantTo(sessA, skName, "once")
	granted := func(session string) bool {
		out := w.mustRun("", "--json", "--session", session, "ssh-list")
		var body struct{ Keys []slKey }
		if err := json.Unmarshal([]byte(out), &body); err != nil || len(body.Keys) != 1 {
			t.Fatalf("ssh-list = %q (err=%v)", out, err)
		}
		return body.Keys[0].Grant
	}
	for i := 0; i < 3; i++ {
		if !granted(sessA) {
			t.Fatalf("listing %d: the once grant of session A is not shown", i)
		}
		if granted(sessB) {
			t.Fatalf("listing %d: the once grant of session A is shown for session B", i)
		}
	}
	if code, out, errs := w.run("", execArgs(sessA, []string{skName}, "true")...); code != exitcode.OK {
		t.Fatalf("the once grant was spent by listing: code=%d out=%q err=%q", code, out, errs)
	}
	if granted(sessA) {
		t.Fatal("a spent once grant is still shown")
	}
}
