package cli

import (
	"strings"
	"testing"
)

// T10 item 3: a merge that removes an alias because another device gave it to
// a different secret says so on stderr (human output only).

const aliasDroppedNote = "note: alias SY_SHARED was removed: another device gave it to a different secret\n"

// clashingAlias makes A give SY_SHARED to SY_ONE and B give it to SY_TWO, and
// returns what B printed while its change met A's.
func clashingAlias(t *testing.T, bFlags ...string) (a, b *world, stdout, stderr string) {
	t.Helper()
	_, _, a, b = syncPair(t)
	a.mustRun(syV1, "set", "SY_ONE", "--global", "--stdin")
	a.mustRun(syV2, "set", "SY_TWO", "--global", "--stdin")
	b.mustRun("", "remote", "sync")
	a.mustRun("", "alias", "SY_ONE", "SY_SHARED")
	code, out, errs := b.run("", append(bFlags, "alias", "SY_TWO", "SY_SHARED")...)
	if code != 0 {
		t.Fatalf("alias on B: code=%d out=%q err=%q", code, out, errs)
	}
	code, out2, errs2 := b.run("", append(bFlags, "remote", "sync")...)
	if code != 0 {
		t.Fatalf("sync on B: code=%d out=%q err=%q", code, out2, errs2)
	}
	return a, b, out + out2, errs + errs2
}

func TestAnAliasRemovedByAMergeIsSaidOnce(t *testing.T) {
	a, b, out, errs := clashingAlias(t)
	if n := strings.Count(errs, aliasDroppedNote); n != 1 {
		t.Fatalf("the note was printed %d times: stderr=%q", n, errs)
	}
	if strings.Contains(out, "note:") {
		t.Fatalf("the note is on stdout: %q", out)
	}
	// Once it is said, the other device that takes the settled body has nothing to say.
	code, aout, aerrs := a.run("", "remote", "sync")
	if code != 0 || strings.Contains(aout+aerrs, "was removed") {
		t.Fatalf("A: code=%d out=%q err=%q", code, aout, aerrs)
	}
	if l := b.globalList(); strings.Contains(l, "SY_SHARED") {
		t.Fatalf("the alias is still there: %s", l)
	}
	noFixtures(t, "sync note", out+errs)
}

func TestAnAliasRemovedByAMergeIsNotSaidInJSON(t *testing.T) {
	_, _, out, errs := clashingAlias(t, "--json")
	if strings.Contains(out+errs, "was removed") {
		t.Fatalf("--json says it: out=%q err=%q", out, errs)
	}
}
