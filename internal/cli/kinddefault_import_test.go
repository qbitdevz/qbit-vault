package cli

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/exitcode"
)

// S6 (odd/tasks/identifier-entries.md): a new name imported from the
// environment or a dotenv file is stored as text when its name says it holds an
// identifier; a name that already exists keeps its kind.

func TestImportFromEnvDefaultsTheKindByName(t *testing.T) {
	w := newWorld(t)
	w.setSecret("DB_HOST", "TESTSECRET_import_kind_old_0123456789", "--global") // secret, stays secret
	env := map[string]string{
		"SSH_USER": "TESTSECRET_import_kind_user_0123456789",
		"API_KEY":  "TESTSECRET_import_kind_key_0123456789",
		"DB_HOST":  "TESTSECRET_import_kind_host_0123456789",
	}
	code, out, errs := w.runEnv(env, "", "import", "--from-env", "SSH_USER,API_KEY,DB_HOST", "--yes")
	if code != exitcode.OK || out != "imported 3 secrets into global: SSH_USER, API_KEY, DB_HOST (replaced: DB_HOST)\n" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	for name, want := range map[string]string{"SSH_USER": "text", "API_KEY": "secret", "DB_HOST": "secret"} {
		if got := storedKind(t, w, name); got != want {
			t.Errorf("%s is %s, want %s", name, got, want)
		}
	}
	noFixtures(t, "import output and audit", out+errs+w.auditText())
}

func TestImportFromFileDefaultsTheKindByName(t *testing.T) {
	w := newWorld(t)
	w.setSecret("APP_URL", "TESTSECRET_import_kind_old_0123456789", "--global", "--kind", "text") // text, stays text
	w.setSecret("DB_ID", "TESTSECRET_import_kind_old2_0123456789", "--global", "--kind", "secret")
	file := filepath.Join(t.TempDir(), "vars.dotenv")
	content := "DB_USER=TESTSECRET_import_kind_u_0123456789\nTOKEN_KEY=TESTSECRET_import_kind_t_0123456789\nAPP_URL=TESTSECRET_import_kind_a_0123456789\nDB_ID=TESTSECRET_import_kind_i_0123456789\n"
	if err := os.WriteFile(file, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	code, out, errs := w.run("", "import", "--from-file", file, "--yes")
	if code != exitcode.OK {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	for name, want := range map[string]string{"DB_USER": "text", "TOKEN_KEY": "secret", "APP_URL": "text", "DB_ID": "secret"} {
		if got := storedKind(t, w, name); got != want {
			t.Errorf("%s is %s, want %s", name, got, want)
		}
	}
	noFixtures(t, "import output and audit", out+errs+w.auditText())
}
