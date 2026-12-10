package cli

import (
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/exitcode"
)

// Import asks no Kind question, so every new name it stores is secret, even a
// name that ends in USER or URL: a dotenv file or an environment mostly holds
// credentials, and a DATABASE_URL there often carries a password. The user
// reclassifies identifiers afterwards (reclassify asks per entry).
func TestImportStoresNewNamesAsSecret(t *testing.T) {
	w := newWorld(t)
	env := map[string]string{
		"SSH_USER":     "TESTSECRET_import_kind_user_0123456789",
		"DATABASE_URL": "postgres://app:TESTSECRET_import_kind_pw@db.example/app",
	}
	code, out, errs := w.runEnv(env, "", "import", "--from-env", "SSH_USER,DATABASE_URL", "--yes")
	if code != exitcode.OK || out != "imported 2 secrets into global: SSH_USER, DATABASE_URL\n" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	for _, name := range []string{"SSH_USER", "DATABASE_URL"} {
		if got := storedKind(t, w, name); got != "secret" {
			t.Errorf("%s is %s, want secret", name, got)
		}
	}
	noFixtures(t, "import output and audit", out+errs+w.auditText())
}
