package cli

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/exitcode"
)

// issue #118 (S8): `session-id` mints a session id for a host with no
// qbit-vault integration.

var mintedRE = regexp.MustCompile(`^([a-z0-9-]+):[0-9a-f]{16}$`)

func sessionIDEnv(t *testing.T) (map[string]string, string) {
	t.Helper()
	home := filepath.Join(t.TempDir(), "no-vault-here")
	return map[string]string{"QBIT_VAULT_HOME": home}, home
}

func TestSessionIDPrintsAnIDWithTheDefaultHost(t *testing.T) {
	env, _ := sessionIDEnv(t)
	code, out, errs := run(t, env, "session-id")
	id := strings.TrimSuffix(out, "\n")
	m := mintedRE.FindStringSubmatch(id)
	if code != exitcode.OK || errs != "" || !strings.HasSuffix(out, "\n") || strings.Count(out, "\n") != 1 || m == nil || m[1] != "shell" || !sessionRE.MatchString(id) {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
}

func TestSessionIDHostFlag(t *testing.T) {
	env, _ := sessionIDEnv(t)
	for _, host := range []string{"hermes", "my-agent-2", "0"} {
		code, out, errs := run(t, env, "session-id", "--host", host)
		id := strings.TrimSuffix(out, "\n")
		m := mintedRE.FindStringSubmatch(id)
		if code != exitcode.OK || errs != "" || m == nil || m[1] != host || !sessionRE.MatchString(id) {
			t.Fatalf("host %q: code=%d out=%q err=%q", host, code, out, errs)
		}
	}
}

func TestSessionIDJSON(t *testing.T) {
	env, _ := sessionIDEnv(t)
	code, out, errs := run(t, env, "--json", "session-id", "--host", "hermes")
	var body struct {
		OK      bool   `json:"ok"`
		Session string `json:"session"`
	}
	if err := json.Unmarshal([]byte(out), &body); code != exitcode.OK || errs != "" || err != nil || !body.OK || !strings.HasPrefix(body.Session, "hermes:") || !mintedRE.MatchString(body.Session) || strings.Count(out, "\n") != 1 {
		t.Fatalf("code=%d out=%q err=%q (%v)", code, out, errs, err)
	}
	var raw map[string]any
	if err := json.Unmarshal([]byte(out), &raw); err != nil || len(raw) != 2 {
		t.Fatalf("want exactly ok and session: %q", out)
	}
}

func TestSessionIDRejectsABadHost(t *testing.T) {
	env, _ := sessionIDEnv(t)
	const msg = "invalid --host: use letters a-z, digits and '-' only, e.g. hermes"
	for _, host := range []string{"Hermes", "a:b", "", "a b", "a_b", "TESTSECRET_x"} {
		code, out, errs := run(t, env, "session-id", "--host", host)
		if code != exitcode.Usage || out != "" || errs != "error: "+msg+"\n"+helpHint {
			t.Fatalf("host %q human: code=%d out=%q err=%q", host, code, out, errs)
		}
		code, out, errs = run(t, env, "--json", "session-id", "--host", host)
		if code != exitcode.Usage || out != jsonUsage(msg) || errs != "" {
			t.Fatalf("host %q json: code=%d out=%q err=%q", host, code, out, errs)
		}
	}
}

func TestSessionIDTwoCallsDiffer(t *testing.T) {
	env, _ := sessionIDEnv(t)
	_, a, _ := run(t, env, "session-id")
	_, b, _ := run(t, env, "session-id")
	if a == b {
		t.Fatalf("same id twice: %q", a)
	}
}

func TestSessionIDNeedsNoVaultAndWritesNothing(t *testing.T) {
	env, home := sessionIDEnv(t)
	run(t, env, "session-id")
	run(t, env, "--json", "session-id", "--host", "x")
	if _, err := os.Stat(home); !os.IsNotExist(err) {
		t.Fatalf("the vault home was created: %v", err)
	}

	// An existing home is left exactly as it was, audit log included.
	w := newWorld(t)
	before := dirListing(t, w.home)
	if code, out, errs := w.run("", "session-id"); code != exitcode.OK || mintedRE.FindString(strings.TrimSpace(out)) == "" || errs != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	if after := dirListing(t, w.home); after != before {
		t.Fatalf("session-id changed the vault home:\nbefore %s\nafter  %s", before, after)
	}
}

func dirListing(t *testing.T, root string) string {
	t.Helper()
	var sb strings.Builder
	err := filepath.Walk(root, func(p string, fi os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		fmt.Fprintf(&sb, "%s:%s:%d\n", p, fi.ModTime(), fi.Size())
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return sb.String()
}

func TestSessionIDRejectsArguments(t *testing.T) {
	env, _ := sessionIDEnv(t)
	code, out, errs := run(t, env, "session-id", "extra")
	if code != exitcode.Usage || out != "" || errs != "error: unexpected arguments\n"+helpHint {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	code, out, errs = run(t, env, "--json", "session-id", "extra")
	if code != exitcode.Usage || out != jsonUsage("unexpected arguments") || errs != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
}
