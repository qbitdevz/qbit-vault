package merge

import (
	"encoding/json"
	"reflect"
	"regexp"
	"slices"
	"testing"
)

// Aliases travel inside their record (docs/STORAGE.md § Aliases). Two devices
// can each give the same alias to another record, or an alias that a secret
// of the other device takes as its name: the merge removes every alias that
// would name two things, the same way on every device.

// aliased is r with the given aliases.
func aliased(r Record, aliases ...string) Record {
	out := Record{}
	for k, v := range r {
		out[k] = v
	}
	raw, _ := json.Marshal(aliases)
	out["aliases"] = raw
	return out
}

func aliasList(r Record) []string {
	var a []string
	_ = json.Unmarshal(r["aliases"], &a)
	return a
}

func TestAnAliasAddedOnOneDeviceTravels(t *testing.T) {
	b1 := hlc(1, "a")
	base, local, remote := body(), body(), body()
	for _, b := range []*Body{base, local, remote} {
		b.Global["A"] = rec("v1", b1)
	}
	local.Global["A"] = aliased(rec("v1", hlc(5, "a")), "A_ALIAS")

	for name, m := range map[string]*Body{
		"local added":  Merge(base, local, remote, "a", now),
		"remote added": Merge(base, remote, local, "b", now),
	} {
		if got := aliasList(m.Global["A"]); !slices.Equal(got, []string{"A_ALIAS"}) {
			t.Fatalf("%s: aliases = %v", name, got)
		}
		if len(m.AliasesDropped) != 0 || len(m.Conflicts) != 0 {
			t.Fatalf("%s: dropped=%v conflicts=%v", name, m.AliasesDropped, m.Conflicts)
		}
	}
}

func TestTheSameAliasOnTheSameRecordOnBothDevicesIsKept(t *testing.T) {
	b1 := hlc(1, "a")
	base, local, remote := body(), body(), body()
	base.Global["A"] = rec("v1", b1)
	local.Global["A"] = aliased(rec("v1", hlc(5, "a")), "A_ALIAS")
	remote.Global["A"] = aliased(rec("v1", hlc(6, "b")), "A_ALIAS")
	m := Merge(base, local, remote, "a", now)
	if got := aliasList(m.Global["A"]); !slices.Equal(got, []string{"A_ALIAS"}) || len(m.AliasesDropped) != 0 {
		t.Fatalf("aliases = %v dropped=%v", got, m.AliasesDropped)
	}
}

func TestTheSameAliasOnTwoRecordsIsDroppedFromBothOnEveryDevice(t *testing.T) {
	b1 := hlc(1, "a")
	base, local, remote := body(), body(), body()
	for _, b := range []*Body{base, local, remote} {
		b.Global["A"] = rec("va", b1)
		b.Global["B"] = rec("vb", b1)
	}
	local.Global["A"] = aliased(rec("va", hlc(5, "a")), "SHARED", "A_ONLY")
	remote.Global["B"] = aliased(rec("vb", hlc(9, "b")), "SHARED")

	l := Merge(base, local, remote, "a", now)
	r := Merge(base, remote, local, "b", now)
	for name, m := range map[string]*Body{"device a": l, "device b": r} {
		if got := aliasList(m.Global["A"]); !slices.Equal(got, []string{"A_ONLY"}) {
			t.Fatalf("%s: A aliases = %v", name, got)
		}
		if _, has := m.Global["B"]["aliases"]; has {
			t.Fatalf("%s: B kept its alias list: %s", name, m.Global["B"]["aliases"])
		}
		want := []AliasDrop{{Layer: "global", Alias: "SHARED", Records: []string{"A", "B"}}}
		if !reflect.DeepEqual(m.AliasesDropped, want) {
			t.Fatalf("%s: dropped = %+v, want %+v", name, m.AliasesDropped, want)
		}
		// Values are untouched; the clocks of the records that lost the alias
		// step up, so the removal is a change the other devices take.
		if val(t, m, "A") != "va" || val(t, m, "B") != "vb" {
			t.Fatalf("%s: records changed beyond the alias", name)
		}
		if compare(m.Global["B"].HLC(), hlc(9, "b")) <= 0 || compare(m.Global["A"].HLC(), hlc(5, "a")) <= 0 {
			t.Fatalf("%s: clocks did not step: A=%s B=%s", name, m.Global["A"].HLC(), m.Global["B"].HLC())
		}
	}
	// Same records whichever side is "local" (only the device in the clock of
	// a rewritten record differs).
	if noClock(canonical(t, l)) != noClock(canonical(t, r)) {
		t.Fatalf("devices disagree:\n%s\n%s", canonical(t, l), canonical(t, r))
	}
}

func canonical(t *testing.T, b *Body) string {
	t.Helper()
	raw, err := json.Marshal(b.Global)
	if err != nil {
		t.Fatal(err)
	}
	return string(raw)
}

var clockRE = regexp.MustCompile(`"hlc":"[^"]*"`)

func noClock(s string) string { return clockRE.ReplaceAllString(s, `"hlc":""`) }

func TestAnAliasThatAnotherDeviceTookAsASecretNameIsDropped(t *testing.T) {
	b1 := hlc(1, "a")
	base, local, remote := body(), body(), body()
	for _, b := range []*Body{base, local, remote} {
		b.Global["A"] = rec("va", b1)
	}
	local.Global["A"] = aliased(rec("va", hlc(5, "a")), "TAKEN", "FINE")
	remote.Global["TAKEN"] = rec("vt", hlc(6, "b")) // a new secret with that name

	for name, m := range map[string]*Body{
		"device a": Merge(base, local, remote, "a", now),
		"device b": Merge(base, remote, local, "b", now),
	} {
		if val(t, m, "TAKEN") != "vt" {
			t.Fatalf("%s: the secret lost its name", name)
		}
		if got := aliasList(m.Global["A"]); !slices.Equal(got, []string{"FINE"}) {
			t.Fatalf("%s: aliases = %v", name, got)
		}
		want := []AliasDrop{{Layer: "global", Alias: "TAKEN", Records: []string{"A"}}}
		if !reflect.DeepEqual(m.AliasesDropped, want) {
			t.Fatalf("%s: dropped = %+v", name, m.AliasesDropped)
		}
	}
}

func TestAliasClashesInAProjectLayerAreSeparateFromGlobal(t *testing.T) {
	b1 := hlc(1, "a")
	mk := func() *Body {
		b := body()
		b.Projects["p1"] = &Project{Label: "shop", Roots: map[string]string{"a": "/r"}, Secrets: map[string]Record{"P": rec("vp", b1), "Q": rec("vq", b1)}}
		b.Global["G"] = rec("vg", b1)
		return b
	}
	base, local, remote := mk(), mk(), mk()
	// Global G and project P may both use SAME; two project records may not.
	local.Global["G"] = aliased(rec("vg", hlc(5, "a")), "SAME")
	local.Projects["p1"].Secrets["P"] = aliased(rec("vp", hlc(5, "a")), "SAME", "PA")
	remote.Projects["p1"].Secrets["Q"] = aliased(rec("vq", hlc(6, "b")), "SAME")

	m := Merge(base, local, remote, "a", now)
	if got := aliasList(m.Global["G"]); !slices.Equal(got, []string{"SAME"}) {
		t.Fatalf("global alias dropped for a project clash: %v", got)
	}
	if got := aliasList(m.Projects["p1"].Secrets["P"]); !slices.Equal(got, []string{"PA"}) {
		t.Fatalf("P aliases = %v", got)
	}
	if _, has := m.Projects["p1"].Secrets["Q"]["aliases"]; has {
		t.Fatal("Q kept SAME")
	}
	want := []AliasDrop{{Layer: "project/p1", Alias: "SAME", Records: []string{"P", "Q"}}}
	if !reflect.DeepEqual(m.AliasesDropped, want) {
		t.Fatalf("dropped = %+v", m.AliasesDropped)
	}
}

func TestMergeDoesNotChangeItsInputsWhenItDropsAnAlias(t *testing.T) {
	b1 := hlc(1, "a")
	base, local, remote := body(), body(), body()
	local.Global["A"] = aliased(rec("va", hlc(5, "a")), "SHARED")
	remote.Global["B"] = aliased(rec("vb", hlc(6, "b")), "SHARED")
	_ = b1
	before := canonical(t, local) + canonical(t, remote)
	Merge(base, local, remote, "a", now)
	if canonical(t, local)+canonical(t, remote) != before {
		t.Fatal("Merge changed a record of its inputs")
	}
}

func TestMergingTwiceIsStable(t *testing.T) {
	b1 := hlc(1, "a")
	base, local, remote := body(), body(), body()
	for _, b := range []*Body{base, local, remote} {
		b.Global["A"] = rec("va", b1)
		b.Global["B"] = rec("vb", b1)
	}
	local.Global["A"] = aliased(rec("va", hlc(5, "a")), "SHARED")
	remote.Global["B"] = aliased(rec("vb", hlc(6, "b")), "SHARED")
	once := Merge(base, local, remote, "a", now)
	// The device that merged pushes the result; the other merges it again.
	again := Merge(base, remote, once, "b", now)
	if noClock(canonical(t, again)) != noClock(canonical(t, once)) || len(again.AliasesDropped) != 0 {
		t.Fatalf("a second merge changed the result: %s vs %s dropped=%v", canonical(t, again), canonical(t, once), again.AliasesDropped)
	}
}
