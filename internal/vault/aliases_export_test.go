package vault

import (
	"encoding/json"
	"errors"
	"slices"
	"testing"
)

// Aliases through export and import (S11): they are part of the record.

func TestExportCarriesAliasesAndImportRestoresThem(t *testing.T) {
	v, _ := aliasVault(t)
	if err := v.AddAlias(Global(), "DOKPLOY_URL", "ALIAS_ONE"); err != nil {
		t.Fatal(err)
	}
	pl := layerOf(t, mkRepo(t, t.TempDir(), "shop", false))
	mustPut(t, v, pl, "PROJ_KEY", rec("TESTSECRET_proj"))
	if err := v.AddAlias(pl, "PROJ_KEY", "PROJ_ALIAS"); err != nil {
		t.Fatal(err)
	}
	layers, _, err := v.ExportAll()
	if err != nil {
		t.Fatal(err)
	}
	exported := map[string][]string{}
	for _, l := range layers {
		for _, nr := range l.Records {
			exported[l.Layer.Key()+" "+nr.Name] = nr.Record.Aliases
		}
	}
	if !slices.Equal(exported["global DOKPLOY_URL"], []string{"ALIAS_ONE"}) ||
		!slices.Equal(exported["project:"+pl.Root+" PROJ_KEY"], []string{"PROJ_ALIAS"}) ||
		len(exported["global OTHER_KEY"]) != 0 {
		t.Fatalf("exported aliases = %v", exported)
	}

	// Into an empty vault the aliases come back, in their layers.
	other, _ := newVault(t)
	if _, _, err := other.ImportAll(layers, nil); err != nil {
		t.Fatal(err)
	}
	if a, _, err := other.Resolve("ALIAS_ONE", t.TempDir()); err != nil || a.Name != "DOKPLOY_URL" || !sameValue(a, "TESTSECRET_url") {
		t.Fatalf("imported alias: %v", err)
	}
	if a, l, err := other.Resolve("PROJ_ALIAS", pl.Root); err != nil || !l.Project || a.Name != "PROJ_KEY" {
		t.Fatalf("imported project alias: %v", err)
	}
	if _, _, err := other.Resolve("PROJ_ALIAS", t.TempDir()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("a project alias leaked to the global layer: %v", err)
	}
}

func TestImportOverARecordKeepsItsAliasesAddsTheFilesAndDropsTheirGrants(t *testing.T) {
	v, _ := aliasVault(t)
	if err := v.AddAlias(Global(), "DOKPLOY_URL", "LOCAL_ALIAS"); err != nil {
		t.Fatal(err)
	}
	setGrants(t, v, fakeBody(fakeRow{Name: "LOCAL_ALIAS", Layer: "global"}, fakeRow{Name: "OTHER_KEY", Layer: "global"}))
	in := rec("TESTSECRET_imported")
	in.Aliases = []string{"FILE_ALIAS"}
	res, replaced, err := v.ImportAll([]LayerRecords{{Layer: Global(), Records: []NamedRecord{{Name: "DOKPLOY_URL", Record: in}}}}, &fakeEditor{})
	if err != nil || len(replaced) != 1 || res.Changed != 1 {
		t.Fatalf("import: res=%+v replaced=%v err=%v", res, replaced, err)
	}
	if got := aliasesOf(t, v, Global(), "DOKPLOY_URL"); !slices.Equal(got, []string{"FILE_ALIAS", "LOCAL_ALIAS"}) {
		t.Fatalf("aliases = %v", got)
	}
	body, _ := getGrants(t, v)
	if rows := parseFake(t, body); len(rows) != 1 || rows[0].Name != "OTHER_KEY" {
		t.Fatalf("grants = %+v", rows)
	}
}

func TestImportRefusesAnAliasThatClashesAndWritesNothing(t *testing.T) {
	v, _ := aliasVault(t)
	if err := v.AddAlias(Global(), "DOKPLOY_URL", "TAKEN_ALIAS"); err != nil {
		t.Fatal(err)
	}
	before := plainBody(t, v)
	one := func(name string, aliases ...string) LayerRecords {
		r := rec("TESTSECRET_imported")
		r.Aliases = aliases
		return LayerRecords{Layer: Global(), Records: []NamedRecord{{Name: name, Record: r}}}
	}
	two := LayerRecords{Layer: Global(), Records: []NamedRecord{
		{Name: "NEW_KEY", Record: Record{Value: rec("TESTSECRET_a").Value, Aliases: []string{"SECOND_KEY"}}},
		{Name: "SECOND_KEY", Record: rec("TESTSECRET_b")},
	}}
	cases := []struct {
		name   string
		layers []LayerRecords
	}{
		{"alias equals a secret of the vault", []LayerRecords{one("NEW_KEY", "OTHER_KEY")}},
		{"alias equals an alias of another record", []LayerRecords{one("NEW_KEY", "TAKEN_ALIAS")}},
		{"a new secret named like an alias", []LayerRecords{one("TAKEN_ALIAS")}},
		{"alias equals its own record", []LayerRecords{one("NEW_KEY", "NEW_KEY")}},
		{"alias that is not a name", []LayerRecords{one("NEW_KEY", "bad-name")}},
		{"alias equals another imported secret", []LayerRecords{two}},
	}
	for _, tt := range cases {
		if _, _, err := v.ImportAll(tt.layers, nil); err == nil {
			t.Errorf("%s: imported", tt.name)
		}
		if plainBody(t, v) != before {
			t.Fatalf("%s: a refused import changed the body", tt.name)
		}
	}
}

func TestBackupRestoreAndRekeyKeepAliases(t *testing.T) {
	v, home := aliasVault(t)
	if err := v.AddAlias(Global(), "DOKPLOY_URL", "ALIAS_ONE"); err != nil {
		t.Fatal(err)
	}
	mustPut(t, v, Global(), "THIRD_KEY", rec("TESTSECRET_c")) // snapshot: the alias exists
	ids := backupsOf(t, home)
	if _, _, err := v.RemoveAliasWithGrants(Global(), "ALIAS_ONE", nil); err != nil {
		t.Fatal(err)
	}
	if err := Restore(home, ids[len(ids)-1], testKey(1)); err != nil {
		t.Fatal(err)
	}
	v2, err := Open(home, testKey(1))
	if err != nil {
		t.Fatal(err)
	}
	if got := aliasesOf(t, v2, Global(), "DOKPLOY_URL"); !slices.Equal(got, []string{"ALIAS_ONE"}) {
		t.Fatalf("after restore aliases = %v", got)
	}
	if err := Rekey(home, testKey(1), testKey(2)); err != nil {
		t.Fatal(err)
	}
	v3, err := Open(home, testKey(2))
	if err != nil {
		t.Fatal(err)
	}
	if got := aliasesOf(t, v3, Global(), "DOKPLOY_URL"); !slices.Equal(got, []string{"ALIAS_ONE"}) {
		t.Fatalf("after rekey aliases = %v", got)
	}
}

// A clash the vault already had (two of its records claim one alias, nothing
// merged them) is told apart from one the file brings: ExistsError.InVault.
func TestImportTellsAClashAlreadyInTheVaultFromOneInTheFile(t *testing.T) {
	v, home := aliasVault(t)
	one := func(name string, aliases ...string) []LayerRecords {
		r := rec("TESTSECRET_imported")
		r.Aliases = aliases
		return []LayerRecords{{Layer: Global(), Records: []NamedRecord{{Name: name, Record: r}}}}
	}
	// From the file: its alias is a secret of the vault.
	var fromFile ExistsError
	if _, _, err := v.ImportAll(one("NEW_KEY", "OTHER_KEY"), nil); !errors.As(err, &fromFile) || fromFile.Name != "OTHER_KEY" || fromFile.InVault {
		t.Fatalf("file clash: %+v %v", fromFile, err)
	}
	// Already in the vault, whatever the file holds.
	var m map[string]any
	if err := json.Unmarshal([]byte(plainBody(t, v)), &m); err != nil {
		t.Fatal(err)
	}
	g := m["global"].(map[string]any)
	g["DOKPLOY_URL"].(map[string]any)["aliases"] = []string{"CLASH_ALIAS"}
	g["OTHER_KEY"].(map[string]any)["aliases"] = []string{"CLASH_ALIAS"}
	raw, _ := json.Marshal(m)
	writeBody(t, home, string(raw))
	before := plainBody(t, v)
	var inVault ExistsError
	if _, _, err := v.ImportAll(one("NEW_KEY"), nil); !errors.As(err, &inVault) || inVault.Name != "CLASH_ALIAS" || !inVault.InVault {
		t.Fatalf("vault clash: %+v %v", inVault, err)
	}
	if plainBody(t, v) != before {
		t.Fatal("a refused import changed the body")
	}
}
