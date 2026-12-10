package cli

import (
	"strings"
	"testing"
)

// S11 and sync (docs/STORAGE.md § Aliases): aliases travel with their record;
// an alias that two devices gave to different records is removed from both,
// the same way on every device.

const (
	syV1 = "TESTSECRET_sync_alias_one_0001"
	syV2 = "TESTSECRET_sync_alias_two_0002"
)

func TestAliasSyncsToTheOtherDeviceAndBack(t *testing.T) {
	_, _, a, b := syncPair(t)
	a.mustRun(syV1, "set", "SY_ONE", "--global", "--stdin")
	b.mustRun("", "remote", "sync")

	code, out, errs := a.run("", "--json", "alias", "SY_ONE", "SY_ALIAS")
	want := `{"ok":true,"name":"SY_ONE","alias":"SY_ALIAS","layer":"global","project":null,"remote":"synced"}` + "\n"
	if code != 0 || out != want || errs != "" {
		t.Fatalf("alias: code=%d out=%q err=%q", code, out, errs)
	}
	b.mustRun("", "remote", "sync")
	if l := b.globalList(); !strings.Contains(l, `"aliases":["SY_ALIAS"]`) {
		t.Fatalf("B after sync: %s", l)
	}
	if a.globalList() != b.globalList() {
		t.Fatalf("devices differ:\nA %s\nB %s", a.globalList(), b.globalList())
	}
	// The second device resolves it.
	if _, d, _ := b.run("", "--json", "describe", "SY_ONE"); !strings.Contains(d, `"aliases":["SY_ALIAS"]`) {
		t.Fatalf("B describe: %s", d)
	}

	// Removing it travels the same way.
	code, out, errs = b.run("", "--json", "unalias", "SY_ALIAS")
	want = `{"ok":true,"alias":"SY_ALIAS","name":"SY_ONE","layer":"global","project":null,"remote":"synced"}` + "\n"
	if code != 0 || out != want || errs != "" {
		t.Fatalf("unalias: code=%d out=%q err=%q", code, out, errs)
	}
	a.mustRun("", "remote", "sync")
	if l := a.globalList(); strings.Contains(l, "aliases") {
		t.Fatalf("A after sync: %s", l)
	}
	noFixtures(t, "sync output", out+errs)
}

func TestTheSameAliasOnTwoRecordsOnTwoDevicesIsRemovedFromBoth(t *testing.T) {
	_, _, a, b := syncPair(t)
	a.mustRun(syV1, "set", "SY_ONE", "--global", "--stdin")
	a.mustRun(syV2, "set", "SY_TWO", "--global", "--stdin")
	b.mustRun("", "remote", "sync")

	// A gives the alias to one record and syncs; B, which has not pulled,
	// gives the same alias to the other one.
	a.mustRun("", "alias", "SY_ONE", "SY_SHARED")
	b.mustRun("", "alias", "SY_TWO", "SY_SHARED")
	b.mustRun("", "remote", "sync")
	a.mustRun("", "remote", "sync")

	for name, w := range map[string]*world{"A": a, "B": b} {
		if l := w.globalList(); strings.Contains(l, "SY_SHARED") {
			t.Fatalf("%s still has the clashing alias: %s", name, l)
		}
		if w.value("SY_ONE") != syV1 || w.value("SY_TWO") != syV2 {
			t.Fatalf("%s: a value changed", name)
		}
	}
	if a.globalList() != b.globalList() {
		t.Fatalf("devices differ:\nA %s\nB %s", a.globalList(), b.globalList())
	}
	// Nobody answers to the alias any more: no value goes to the wrong record.
	for name, w := range map[string]*world{"A": a, "B": b} {
		code, out, _ := w.run("", "--json", "unalias", "SY_SHARED")
		if code == 0 || !strings.Contains(out, "unknown_secret") {
			t.Fatalf("%s: code=%d out=%s", name, code, out)
		}
	}
	// The user can give it again, to the record they mean.
	a.mustRun("", "alias", "SY_TWO", "SY_SHARED")
	b.mustRun("", "remote", "sync")
	if l := b.globalList(); !strings.Contains(l, `"name":"SY_TWO"`) || strings.Count(l, "SY_SHARED") != 1 {
		t.Fatalf("B after re-alias: %s", l)
	}
}

func TestAnAliasAndASecretWithTheSameNameOnTwoDevicesKeepTheSecret(t *testing.T) {
	_, _, a, b := syncPair(t)
	a.mustRun(syV1, "set", "SY_ONE", "--global", "--stdin")
	b.mustRun("", "remote", "sync")
	a.mustRun("", "alias", "SY_ONE", "SY_NAME")
	b.mustRun(syV2, "set", "SY_NAME", "--global", "--stdin")
	b.mustRun("", "remote", "sync")
	a.mustRun("", "remote", "sync")
	for name, w := range map[string]*world{"A": a, "B": b} {
		if w.value("SY_NAME") != syV2 || w.value("SY_ONE") != syV1 {
			t.Fatalf("%s: values mixed up", name)
		}
		if l := w.globalList(); strings.Contains(l, "aliases") {
			t.Fatalf("%s: the alias outlived the secret that took its name: %s", name, l)
		}
	}
}
