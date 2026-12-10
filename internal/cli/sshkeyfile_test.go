package cli

import (
	"os"
	"os/exec"
	"runtime"
	"strings"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/hosts/skill"
)

// odd/tasks/ssh-keygen.md S5: a generated key is used as a file,
// `exec --secret-file KEY=NAME -- ssh -i "$KEY" ...`. ssh refuses a private key
// file that others can read, so the temporary file must be owner-only.

func TestExecSecretFileIsOwnerOnly(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("POSIX modes only; Windows uses a DACL (internal/perm)")
	}
	w := newExecWorld(t)
	w.mustRun("", "ssh-keygen", skName)
	w.grantTo(sessA, skName, "session")
	run := child(t, "filemode", "KEY", 0)
	code, out, errs := w.run("", fileArgs(sessA, []string{"KEY=" + skName}, run)...)
	if code != 0 || errs != "" || !strings.Contains(out, "mode:0600\n") || !strings.Contains(out, "dirmode:0700\n") {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	noFixtures(t, "exec output", out+errs)
}

// The stored key works for the program that reads it: ssh-keygen -y reads the
// private key file (and, like ssh, refuses one with a wide mode) and prints the
// public key, which is the one stored as NAME_PUB.
func TestExecSecretFileGivesSSHTheStoredKey(t *testing.T) {
	bin, err := exec.LookPath("ssh-keygen")
	if err != nil {
		t.Skip("ssh-keygen is not on PATH")
	}
	_ = bin
	if runtime.GOOS == "windows" {
		t.Skip("the command is written for a POSIX shell")
	}
	w := newExecWorld(t)
	w.mustRun("", "ssh-keygen", skName)
	w.grantTo(sessA, skName, "session")
	code, out, errs := w.run("", fileArgs(sessA, []string{"KEY=" + skName}, `ssh-keygen -y -f "$KEY"`)...)
	if code != 0 || errs != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	if got, want := strings.TrimSpace(out), w.value(skPub); got != want {
		t.Fatalf("ssh-keygen -y printed %q, want %q", got, want)
	}
	// The private key file is gone and nothing of it is left under the home.
	if hits := fixtureFilesUnder(t, w.home); len(hits) != 0 {
		t.Fatalf("a fixture is left on disk: %v", hits)
	}
	for _, n := range pemBody(t, w.value(skName)) {
		if strings.Contains(out+errs+w.auditText(), n) {
			t.Fatal("a private key line reached the output or the audit")
		}
	}
	w.scanHome(pemBody(t, w.value(skName))...)
	if ents, _ := os.ReadDir(w.home + "/run"); len(ents) != 0 {
		t.Fatalf("run dir not empty: %d entries", len(ents))
	}
}

// S5: the agent skill sends the user to ssh-keygen and uses the key as a file.
func TestSkillTellsTheAgentToAskForSSHKeygen(t *testing.T) {
	text := string(skill.Content)
	for _, want := range []string{"qbit-vault ssh-keygen", `as: "file"`, "never generate, paste or ask for a private key"} {
		if !strings.Contains(text, want) {
			t.Errorf("the skill does not say %q", want)
		}
	}
}
