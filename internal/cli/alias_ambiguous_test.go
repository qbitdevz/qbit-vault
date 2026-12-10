package cli

import (
	"strings"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/exitcode"
	"github.com/qbitdevz/qbit-vault/internal/keychain"
	"github.com/qbitdevz/qbit-vault/internal/refusal"
	"github.com/qbitdevz/qbit-vault/internal/vault"
)

// An alias that two records of the repository's project layer claim (a body
// two devices produced and nothing merged) resolves to nothing there: it does
// not fall through to the global secret of that name, so exec refuses and no
// child starts with a value (STORAGE.md § Aliases).
func TestAmbiguousProjectAliasDoesNotReachTheGlobalValue(t *testing.T) {
	w := newExecWorld(t)
	w.setSecret("CLASH_ALIAS", xg, "--global")
	w.grantTo(sessA, "CLASH_ALIAS", "session", "--global")
	w.inRepo()
	w.setSecret("PROJ_ONE", xp+"1", "--project")
	w.setSecret("PROJ_TWO", xp+"2", "--project")

	id, _ := vault.ReadID(w.home)
	key, _, err := keychain.Unlock(w.home, id, keychain.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer key.Wipe()
	// The layer as the vault resolves it from the repository (its root is
	// the canonical path: /private/var on macOS, the long form on Windows).
	v, err := vault.Open(w.home, key)
	if err != nil {
		t.Fatal(err)
	}
	rec, layer, err := v.Resolve("PROJ_ONE", w.repo)
	if err != nil || !layer.Project {
		t.Fatalf("resolve PROJ_ONE: layer=%+v err=%v", layer, err)
	}
	rec.Value.Wipe()
	for _, n := range []string{"PROJ_ONE", "PROJ_TWO"} {
		if err := vault.SetAliasesForTesting(w.home, key, layer, n, "CLASH_ALIAS"); err != nil {
			t.Fatal(err)
		}
	}

	mark := marker(t)
	w.wantRefusal(refusal.UnknownSecret, "CLASH_ALIAS", execArgs(sessA, []string{"CLASH_ALIAS"}, child(t, "mark", mark, 0))...)
	if ran(mark) {
		t.Fatal("the command ran with an ambiguous alias")
	}
	code, m, _ := w.check(w.repo, "CLASH_ALIAS")
	if code != exitcode.Refusal || refusalType(m) != "unknown_secret" {
		t.Fatalf("check: code=%d m=%v", code, m)
	}

	// Outside the repository the global secret is still the one that answers.
	w.outRepo()
	run := child(t, "env", "CLASH_ALIAS", 0)
	if code, out, _ := w.run("", execArgs(sessA, []string{"CLASH_ALIAS"}, run)...); code != 0 || !strings.Contains(nl(out), "CLASH_ALIAS=..."+xg[len(xg)-7:]) {
		t.Fatalf("outside: code=%d out=%q", code, out)
	}
}

// An import names where a clash comes from: a name or alias of the file that
// the vault already uses, or two names of the vault that clash by themselves.
func TestImportSaysWhereAnAliasClashComes(t *testing.T) {
	w := aliasWorld(t)
	file := exportFile(t)
	if code, _, errs := w.doExport(file, fxExport); code != 0 {
		t.Fatalf("export: code=%d err=%q", code, errs)
	}

	fromFile := newBareWorld(t)
	fromFile.mustRun("", "init")
	fromFile.setSecret(alName, alVal+"n", "--global")
	before := fromFile.vaultBytes()
	withBackend(t, answers(val(fxExport)))
	code, out, errs := fromFile.run("", "import", "--from-export", file, "--yes")
	if code != exitcode.Usage || out != "" || errs != usageErr(alName+" in the export is already used as a name or an alias in the vault; nothing was imported") {
		t.Fatalf("clash from the file: code=%d out=%q err=%q", code, out, errs)
	}
	if fromFile.vaultBytes() != before {
		t.Fatal("a refused import changed the vault")
	}

	inVault := newBareWorld(t)
	inVault.mustRun("", "init")
	inVault.setSecret("ONE_KEY", alVal+"1", "--global")
	inVault.setSecret("TWO_KEY", alVal+"2", "--global")
	id, _ := vault.ReadID(inVault.home)
	key, _, err := keychain.Unlock(inVault.home, id, keychain.Options{})
	if err != nil {
		t.Fatal(err)
	}
	defer key.Wipe()
	for _, n := range []string{"ONE_KEY", "TWO_KEY"} {
		if err := vault.SetAliasesForTesting(inVault.home, key, vault.Global(), n, "CLASH_ALIAS"); err != nil {
			t.Fatal(err)
		}
	}
	before = inVault.vaultBytes()
	withBackend(t, answers(val(fxExport)))
	code, out, errs = inVault.run("", "import", "--from-export", file, "--yes")
	if code != exitcode.Usage || out != "" || errs != usageErr("CLASH_ALIAS clashes with another name or alias already in the vault, not with the export; nothing was imported") {
		t.Fatalf("clash in the vault: code=%d out=%q err=%q", code, out, errs)
	}
	if inVault.vaultBytes() != before {
		t.Fatal("a refused import changed the vault")
	}
	noFixtures(t, "import", out+errs)
}
