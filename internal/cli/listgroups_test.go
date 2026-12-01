package cli

import (
	"strings"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/keychain"
	"github.com/qbitdevz/qbit-vault/internal/secret"
	"github.com/qbitdevz/qbit-vault/internal/vault"
)

// TestListGroupsByLayerInOrder covers S4: global first, then this repository,
// then the other projects by label, unlinked layers last, names sorted.
func TestListGroupsByLayerInOrder(t *testing.T) {
	w := newWorld(t)
	w.mustRun(fxVal, "set", "ZED", "--global", "--stdin", "--description", "last")
	w.mustRun(fxVal, "set", "ALPHA", "--global", "--stdin")
	for _, name := range []string{"zeta", "alpha"} {
		t.Chdir(w.mkRepo(name))
		w.mustRun(fxVal, "set", "K_"+strings.ToUpper(name), "--project", "--stdin")
	}
	w.inRepo()
	w.mustRun(fxVal, "set", "ZED", "--project", "--stdin")
	w.mustRun(fxVal, "set", "MINE", "--project", "--stdin", "--description", "mine")

	id, _ := vault.ReadID(w.home)
	key, _, err := keychain.Unlock(w.home, id, keychain.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer key.Wipe()
	if err := vault.AddUnlinkedForTesting(w.home, key, "aaa-synced", "github.com/acme/aaa", "DB", secret.New("DB", []byte("TESTSECRET_synced"))); err != nil {
		t.Fatal(err)
	}

	want := "global\n" +
		"  ALPHA\n" +
		"  ZED    last\n" +
		"\n" +
		"project shop-api (this repository)\n" +
		"  MINE  mine\n" +
		"  ZED   (overrides global)\n" +
		"\n" +
		"project alpha\n" +
		"  K_ALPHA\n" +
		"\n" +
		"project zeta\n" +
		"  K_ZETA\n" +
		"\n" +
		"project aaa-synced (not linked on this device)\n" +
		"  DB\n"
	code, out, errs := w.run("", "list", "--layer", "all")
	if code != 0 || out != want || errs != "" {
		t.Fatalf("code=%d\nout =%q\nwant=%q\nerr=%q", code, out, want, errs)
	}
	noFixtures(t, "list", out)
}
