package vault

import (
	"encoding/json"
	"errors"
	"slices"
	"strings"
	"testing"
)

// Aliases (odd/tasks/repeat-requests.md S11, T8): another name of one record
// in the same layer. They are stored with the record, resolve everywhere a
// name does, never equal a secret or another alias of their layer, and die
// with the record.

func aliasVault(t *testing.T) (*Vault, string) {
	t.Helper()
	pinClock(t, t0)
	v, home := newVault(t)
	mustPut(t, v, Global(), "DOKPLOY_URL", rec("TESTSECRET_url"))
	mustPut(t, v, Global(), "OTHER_KEY", rec("TESTSECRET_other"))
	return v, home
}

func aliasesOf(t *testing.T, v *Vault, layer Layer, name string) []string {
	t.Helper()
	all, err := v.ListAll()
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range all {
		if e.Name == name && e.Layer.same(layer) {
			return e.Record.Aliases
		}
	}
	t.Fatalf("%s not listed", name)
	return nil
}

func TestAddAliasResolvesToItsRecord(t *testing.T) {
	v, _ := aliasVault(t)
	before, _, _ := v.Resolve("DOKPLOY_URL", t.TempDir())
	if err := v.AddAlias(Global(), "DOKPLOY_URL", "TEC5_DEV_DOKPLOY_URL"); err != nil {
		t.Fatal(err)
	}
	got, l, err := v.Resolve("TEC5_DEV_DOKPLOY_URL", t.TempDir())
	if err != nil || l.Project || !sameValue(got, "TESTSECRET_url") {
		t.Fatalf("alias: layer=%+v err=%v", l, err)
	}
	if got.Name != "DOKPLOY_URL" || got.ID != before.ID {
		t.Fatalf("the alias must resolve to the same record: name=%q id=%q want %q", got.Name, got.ID, before.ID)
	}
	if !slices.Equal(got.Aliases, []string{"TEC5_DEV_DOKPLOY_URL"}) {
		t.Fatalf("aliases = %v", got.Aliases)
	}
	// The name still resolves, to the same record.
	if n, _, err := v.Resolve("DOKPLOY_URL", t.TempDir()); err != nil || n.ID != before.ID || n.Name != "DOKPLOY_URL" {
		t.Fatalf("name: %+v %v", n, err)
	}
	// Adding an alias is not a change of the value or the record id: grants stay.
	if after, _, _ := v.Resolve("DOKPLOY_URL", t.TempDir()); after.UpdatedAt != before.UpdatedAt {
		t.Fatalf("updated_at moved: %s -> %s", before.UpdatedAt, after.UpdatedAt)
	}
}

func TestAliasesAreSortedAndListed(t *testing.T) {
	v, _ := aliasVault(t)
	for _, a := range []string{"ZED_URL", "ALPHA_URL", "MID_URL"} {
		if err := v.AddAlias(Global(), "DOKPLOY_URL", a); err != nil {
			t.Fatal(err)
		}
	}
	if got := aliasesOf(t, v, Global(), "DOKPLOY_URL"); !slices.Equal(got, []string{"ALPHA_URL", "MID_URL", "ZED_URL"}) {
		t.Fatalf("aliases = %v", got)
	}
	if got := aliasesOf(t, v, Global(), "OTHER_KEY"); len(got) != 0 {
		t.Fatalf("OTHER_KEY aliases = %v", got)
	}
	es, err := v.List(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range es {
		if e.Name == "DOKPLOY_URL" && len(e.Record.Aliases) != 3 {
			t.Fatalf("List aliases = %v", e.Record.Aliases)
		}
	}
}

func TestAddAliasRefusals(t *testing.T) {
	v, _ := aliasVault(t)
	if err := v.AddAlias(Global(), "DOKPLOY_URL", "ALIAS_ONE"); err != nil {
		t.Fatal(err)
	}
	before := plainBody(t, v)
	tests := []struct {
		name          string
		target, name2 string
		want          error
	}{
		{"alias equals a secret name", "DOKPLOY_URL", "OTHER_KEY", ErrExists},
		{"alias equals its own record name", "DOKPLOY_URL", "DOKPLOY_URL", ErrExists},
		{"alias equals an alias of the same record", "DOKPLOY_URL", "ALIAS_ONE", ErrExists},
		{"alias equals an alias of another record", "OTHER_KEY", "ALIAS_ONE", ErrExists},
		{"unknown record", "NOPE_KEY", "NEW_ALIAS", ErrNotFound},
		{"alias is not a name", "DOKPLOY_URL", "bad-name", ErrInvalidName},
		{"record is not a name", "bad name", "NEW_ALIAS", ErrInvalidName},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			err := v.AddAlias(Global(), tt.target, tt.name2)
			if !errors.Is(err, tt.want) {
				t.Fatalf("err = %v, want %v", err, tt.want)
			}
			if after := plainBody(t, v); after != before {
				t.Fatal("a refused alias changed the body")
			}
			if err != nil && strings.Contains(err.Error(), "TESTSECRET_") {
				t.Fatalf("error mentions a value: %v", err)
			}
		})
	}
	if err := v.AddAlias(Layer{Project: true}, "DOKPLOY_URL", "X_ALIAS"); !errors.Is(err, ErrNoProject) {
		t.Fatalf("project layer without a root: %v", err)
	}
}

func TestAliasOnlyClashesInItsOwnLayer(t *testing.T) {
	v, _ := aliasVault(t)
	pl := layerOf(t, mkRepo(t, t.TempDir(), "shop", false))
	mustPut(t, v, pl, "PROJ_KEY", rec("TESTSECRET_proj"))
	// A project alias may equal a global name (a project name may too), and a
	// global alias may equal a project name.
	if err := v.AddAlias(pl, "PROJ_KEY", "OTHER_KEY"); err != nil {
		t.Fatalf("project alias named like a global secret: %v", err)
	}
	if err := v.AddAlias(Global(), "OTHER_KEY", "PROJ_KEY"); err != nil {
		t.Fatalf("global alias named like a project secret: %v", err)
	}
	// Inside the repository the project layer answers first.
	got, l, err := v.Resolve("OTHER_KEY", pl.Root)
	if err != nil || !l.Project || !sameValue(got, "TESTSECRET_proj") || got.Name != "PROJ_KEY" {
		t.Fatalf("inside the repository: layer=%+v name=%q err=%v", l, got.Name, err)
	}
	// Elsewhere only the global layer is seen.
	got, l, err = v.Resolve("OTHER_KEY", t.TempDir())
	if err != nil || l.Project || !sameValue(got, "TESTSECRET_other") {
		t.Fatalf("outside: layer=%+v err=%v", l, err)
	}
}

func TestProjectAliasDoesNotLeakToAnotherProject(t *testing.T) {
	v, _ := aliasVault(t)
	a := layerOf(t, mkRepo(t, t.TempDir(), "shop", false))
	b := layerOf(t, mkRepo(t, t.TempDir(), "blog", false))
	mustPut(t, v, a, "PROJ_KEY", rec("TESTSECRET_proj"))
	mustPut(t, v, b, "BLOG_KEY", rec("TESTSECRET_blog"))
	if err := v.AddAlias(a, "PROJ_KEY", "SHOP_ALIAS"); err != nil {
		t.Fatal(err)
	}
	if _, _, err := v.Resolve("SHOP_ALIAS", a.Root); err != nil {
		t.Fatalf("own project: %v", err)
	}
	for name, dir := range map[string]string{"another project": b.Root, "no project": t.TempDir()} {
		if _, _, err := v.Resolve("SHOP_ALIAS", dir); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s resolves the alias: %v", name, err)
		}
	}
	if got := aliasesOf(t, v, b, "BLOG_KEY"); len(got) != 0 {
		t.Fatalf("the other project's record gained aliases: %v", got)
	}
}

func TestANewSecretCannotTakeAnAliasName(t *testing.T) {
	v, _ := aliasVault(t)
	if err := v.AddAlias(Global(), "DOKPLOY_URL", "ALIAS_ONE"); err != nil {
		t.Fatal(err)
	}
	before := plainBody(t, v)
	if err := v.Put(Global(), "ALIAS_ONE", rec("TESTSECRET_x")); !errors.Is(err, ErrExists) {
		t.Fatalf("Put over an alias: %v", err)
	}
	if err := v.PutMissing(Global(), []string{"ALIAS_ONE"}, map[string]Record{"ALIAS_ONE": rec("TESTSECRET_x")}); !errors.Is(err, ErrExists) {
		t.Fatalf("PutMissing over an alias: %v", err)
	}
	if _, _, err := v.PutManyWithGrants(Global(), []string{"ALIAS_ONE"}, map[string]Record{"ALIAS_ONE": rec("TESTSECRET_x")}, nil); !errors.Is(err, ErrExists) {
		t.Fatalf("PutMany over an alias: %v", err)
	}
	if _, err := v.ReplaceWithGrants(Global(), "ALIAS_ONE", rec("TESTSECRET_x"), nil); !errors.Is(err, ErrExists) {
		t.Fatalf("Replace over an alias: %v", err)
	}
	if after := plainBody(t, v); after != before {
		t.Fatal("a refused write changed the body")
	}
	// The same name is free in another layer.
	pl := layerOf(t, mkRepo(t, t.TempDir(), "shop", false))
	mustPut(t, v, pl, "ALIAS_ONE", rec("TESTSECRET_proj"))
}

func TestReplaceAndEditKeepAliases(t *testing.T) {
	v, _ := aliasVault(t)
	if err := v.AddAlias(Global(), "DOKPLOY_URL", "ALIAS_ONE"); err != nil {
		t.Fatal(err)
	}
	if _, err := v.ReplaceWithGrants(Global(), "DOKPLOY_URL", rec("TESTSECRET_new"), nil); err != nil {
		t.Fatal(err)
	}
	if got := aliasesOf(t, v, Global(), "DOKPLOY_URL"); !slices.Equal(got, []string{"ALIAS_ONE"}) {
		t.Fatalf("a value replace lost the aliases: %v", got)
	}
	cur, _, _ := v.Resolve("DOKPLOY_URL", t.TempDir())
	cur.Description = "edited"
	if _, err := v.EditWithGrants(Global(), "DOKPLOY_URL", cur, nil); err != nil {
		t.Fatal(err)
	}
	if got := aliasesOf(t, v, Global(), "DOKPLOY_URL"); !slices.Equal(got, []string{"ALIAS_ONE"}) {
		t.Fatalf("an edit lost the aliases: %v", got)
	}
	if _, _, err := v.PutManyWithGrants(Global(), []string{"DOKPLOY_URL"}, map[string]Record{"DOKPLOY_URL": rec("TESTSECRET_many")}, nil); err != nil {
		t.Fatal(err)
	}
	if got := aliasesOf(t, v, Global(), "DOKPLOY_URL"); !slices.Equal(got, []string{"ALIAS_ONE"}) {
		t.Fatalf("dotenv import lost the aliases: %v", got)
	}
	got, _, err := v.Resolve("ALIAS_ONE", t.TempDir())
	if err != nil || !sameValue(got, "TESTSECRET_many") {
		t.Fatalf("alias after replaces: %v", err)
	}
}

func TestRevertKeepsAliases(t *testing.T) {
	v, _ := aliasVault(t)
	if err := v.AddAlias(Global(), "DOKPLOY_URL", "ALIAS_ONE"); err != nil {
		t.Fatal(err)
	}
	mustPut(t, v, Global(), "DOKPLOY_URL", rec("TESTSECRET_two"))
	if _, err := v.RevertWithGrants(Global(), "DOKPLOY_URL", nil); err != nil {
		t.Fatal(err)
	}
	if got := aliasesOf(t, v, Global(), "DOKPLOY_URL"); !slices.Equal(got, []string{"ALIAS_ONE"}) {
		t.Fatalf("revert lost the aliases: %v", got)
	}
}

func TestRemoveDropsTheAliasesAndTheirGrants(t *testing.T) {
	v, _ := aliasVault(t)
	if err := v.AddAlias(Global(), "DOKPLOY_URL", "ALIAS_ONE"); err != nil {
		t.Fatal(err)
	}
	setGrants(t, v, fakeBody(
		fakeRow{Name: "DOKPLOY_URL", Layer: "global"}, fakeRow{Name: "ALIAS_ONE", Layer: "global"}, fakeRow{Name: "OTHER_KEY", Layer: "global"}))
	res, err := v.RemoveWithGrants(Global(), "DOKPLOY_URL", &fakeEditor{})
	if err != nil || res.Changed != 2 {
		t.Fatalf("remove: res=%+v err=%v", res, err)
	}
	if _, _, err := v.Resolve("ALIAS_ONE", t.TempDir()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the alias outlived its record: %v", err)
	}
	left := map[string]bool{}
	body, _ := getGrants(t, v)
	for _, r := range parseFake(t, body) {
		left[r.Name] = true
	}
	if !left["OTHER_KEY"] || left["ALIAS_ONE"] || left["DOKPLOY_URL"] {
		t.Fatalf("grants left = %v", left)
	}
	// The name is free again, for a secret or an alias.
	mustPut(t, v, Global(), "ALIAS_ONE", rec("TESTSECRET_fresh"))
	if strings.Contains(plainBody(t, v), `"aliases"`) {
		t.Fatal("the body still holds an aliases field")
	}
}

func TestRenameKeepsAliasesAndDropsTheirGrants(t *testing.T) {
	v, _ := aliasVault(t)
	if err := v.AddAlias(Global(), "DOKPLOY_URL", "ALIAS_ONE"); err != nil {
		t.Fatal(err)
	}
	setGrants(t, v, fakeBody(fakeRow{Name: "ALIAS_ONE", Layer: "global"}))
	res, err := v.RenameWithGrants(Global(), "DOKPLOY_URL", "DOKPLOY_PROD_URL", &fakeEditor{})
	if err != nil || res.Changed != 1 {
		t.Fatalf("rename: res=%+v err=%v", res, err)
	}
	got, _, err := v.Resolve("ALIAS_ONE", t.TempDir())
	if err != nil || got.Name != "DOKPLOY_PROD_URL" || !sameValue(got, "TESTSECRET_url") {
		t.Fatalf("alias after rename: name=%q err=%v", got.Name, err)
	}
	// An alias is a name: the new name cannot be one.
	if _, err := v.RenameWithGrants(Global(), "OTHER_KEY", "ALIAS_ONE", nil); !errors.Is(err, ErrExists) {
		t.Fatalf("rename onto an alias: %v", err)
	}
	if taken, err := v.NameTaken(Global(), "ALIAS_ONE"); err != nil || !taken {
		t.Fatalf("NameTaken(alias) = %v %v", taken, err)
	}
	if taken, err := v.NameTaken(Global(), "FREE_NAME"); err != nil || taken {
		t.Fatalf("NameTaken(free) = %v %v", taken, err)
	}
}

func TestRemoveAliasFreesTheName(t *testing.T) {
	v, _ := aliasVault(t)
	if err := v.AddAlias(Global(), "DOKPLOY_URL", "ALIAS_ONE"); err != nil {
		t.Fatal(err)
	}
	setGrants(t, v, fakeBody(fakeRow{Name: "ALIAS_ONE", Layer: "global"}, fakeRow{Name: "DOKPLOY_URL", Layer: "global"}))
	name, res, err := v.RemoveAliasWithGrants(Global(), "ALIAS_ONE", &fakeEditor{})
	if err != nil || name != "DOKPLOY_URL" || res.Changed != 1 {
		t.Fatalf("remove alias: name=%q res=%+v err=%v", name, res, err)
	}
	if _, _, err := v.Resolve("ALIAS_ONE", t.TempDir()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("alias still resolves: %v", err)
	}
	if got := aliasesOf(t, v, Global(), "DOKPLOY_URL"); len(got) != 0 {
		t.Fatalf("aliases = %v", got)
	}
	body, _ := getGrants(t, v)
	if rows := parseFake(t, body); len(rows) != 1 || rows[0].Name != "DOKPLOY_URL" {
		t.Fatalf("grants = %+v: the record's own grant must stay", rows)
	}
	// The alias can point to another record now.
	if err := v.AddAlias(Global(), "OTHER_KEY", "ALIAS_ONE"); err != nil {
		t.Fatal(err)
	}
	// A secret name or a missing alias is not an alias.
	for _, n := range []string{"OTHER_KEY", "NOPE_ALIAS"} {
		if _, _, err := v.RemoveAliasWithGrants(Global(), n, nil); !errors.Is(err, ErrNotFound) {
			t.Fatalf("RemoveAlias(%s) = %v", n, err)
		}
	}
	if _, _, err := v.RemoveAliasWithGrants(Global(), "bad-name", nil); !errors.Is(err, ErrInvalidName) {
		t.Fatalf("invalid alias: %v", err)
	}
}

func TestMoveCarriesAliasesAndRefusesAClash(t *testing.T) {
	v, _ := aliasVault(t)
	pl := layerOf(t, mkRepo(t, t.TempDir(), "shop", false))
	if err := v.AddAlias(Global(), "DOKPLOY_URL", "ALIAS_ONE"); err != nil {
		t.Fatal(err)
	}
	// The target layer has a secret with the alias's name: refused, nothing moves.
	mustPut(t, v, pl, "ALIAS_ONE", rec("TESTSECRET_proj"))
	before := plainBody(t, v)
	if err := v.Move("DOKPLOY_URL", Global(), pl, false); !errors.Is(err, ErrExists) {
		t.Fatalf("move onto a secret named like its alias: %v", err)
	}
	if err := v.Move("DOKPLOY_URL", Global(), pl, true); !errors.Is(err, ErrExists) {
		t.Fatalf("move with overwrite onto a secret named like its alias: %v", err)
	}
	if plainBody(t, v) != before {
		t.Fatal("a refused move changed the body")
	}
	if err := v.Remove(pl, "ALIAS_ONE"); err != nil {
		t.Fatal(err)
	}
	if err := v.Move("DOKPLOY_URL", Global(), pl, false); err != nil {
		t.Fatal(err)
	}
	if got := aliasesOf(t, v, pl, "DOKPLOY_URL"); !slices.Equal(got, []string{"ALIAS_ONE"}) {
		t.Fatalf("aliases did not move with the record: %v", got)
	}
	if _, _, err := v.Resolve("ALIAS_ONE", t.TempDir()); !errors.Is(err, ErrNotFound) {
		t.Fatal("the alias stayed in the global layer")
	}
	// A secret cannot be moved onto a name that is an alias in the target layer.
	mustPut(t, v, Global(), "OTHER_KEY", rec("TESTSECRET_other2"))
	if err := v.AddAlias(pl, "DOKPLOY_URL", "OTHER_KEY"); err != nil {
		t.Fatal(err)
	}
	if err := v.Move("OTHER_KEY", Global(), pl, true); !errors.Is(err, ErrExists) {
		t.Fatalf("move onto an alias name (even with overwrite): %v", err)
	}
}

func TestPausedLayerRefusesAliasChanges(t *testing.T) {
	v, _ := aliasVault(t)
	root := fakeRepo(t, "https://github.com/acme/shop-api.git")
	pl := Layer{Project: true, Root: root, Label: "shop-api"}
	mustPut(t, v, pl, "PROJ_KEY", rec("TESTSECRET_proj"))
	if err := v.AddAlias(pl, "PROJ_KEY", "PROJ_ALIAS"); err != nil {
		t.Fatal(err)
	}
	setOrigin(t, root, "https://github.com/other/thing.git")
	before := plainBody(t, v)
	if err := v.AddAlias(pl, "PROJ_KEY", "SECOND_ALIAS"); !errors.Is(err, ErrPaused) {
		t.Fatalf("add in a paused layer: %v", err)
	}
	if _, _, err := v.RemoveAliasWithGrants(pl, "PROJ_ALIAS", nil); !errors.Is(err, ErrPaused) {
		t.Fatalf("remove in a paused layer: %v", err)
	}
	if _, _, err := v.Resolve("PROJ_ALIAS", root); !errors.Is(err, ErrPaused) {
		t.Fatalf("a paused alias resolves or falls back to global: %v", err)
	}
	if plainBody(t, v) != before {
		t.Fatal("a refused change wrote the body")
	}
}

func TestBodyWithoutAliasesIsUnchanged(t *testing.T) {
	v, _ := aliasVault(t)
	if strings.Contains(plainBody(t, v), "aliases") {
		t.Fatalf("a vault with no alias writes the field: %s", plainBody(t, v))
	}
	// An older body (no field) decodes with no aliases.
	for _, e := range mustListAll(t, v) {
		if len(e.Record.Aliases) != 0 {
			t.Fatalf("%s has aliases %v", e.Name, e.Record.Aliases)
		}
	}
}

func mustListAll(t *testing.T, v *Vault) []Entry {
	t.Helper()
	all, err := v.ListAll()
	if err != nil {
		t.Fatal(err)
	}
	return all
}

func TestAliasesAreInTheBodyAndAnOlderDecoderStillReadsIt(t *testing.T) {
	v, _ := aliasVault(t)
	if err := v.AddAlias(Global(), "DOKPLOY_URL", "ALIAS_ONE"); err != nil {
		t.Fatal(err)
	}
	var w struct {
		Schema int                     `json:"schema"`
		Global map[string]legacyRecord `json:"global"`
	}
	if err := json.Unmarshal([]byte(plainBody(t, v)), &w); err != nil {
		t.Fatalf("an older body decoder refuses the new body: %v", err)
	}
	if w.Schema != 2 || schemaVersion != 2 || w.Global["DOKPLOY_URL"].Value != "TESTSECRET_url" {
		t.Fatalf("schema=%d", w.Schema)
	}
	var raw struct {
		Global map[string]struct {
			Aliases []string `json:"aliases"`
		} `json:"global"`
	}
	if err := json.Unmarshal([]byte(plainBody(t, v)), &raw); err != nil || !slices.Equal(raw.Global["DOKPLOY_URL"].Aliases, []string{"ALIAS_ONE"}) {
		t.Fatalf("aliases not stored under \"aliases\": %v %v", err, raw)
	}
}

func TestAddingAnAliasStampsTheRecordForSync(t *testing.T) {
	v, home := aliasVault(t)
	h0, other0 := hlcOf(t, home, "DOKPLOY_URL"), hlcOf(t, home, "OTHER_KEY")
	if err := v.AddAlias(Global(), "DOKPLOY_URL", "ALIAS_ONE"); err != nil {
		t.Fatal(err)
	}
	h1 := hlcOf(t, home, "DOKPLOY_URL")
	if compareHLC(h1, h0) <= 0 {
		t.Fatalf("hlc did not advance: %s -> %s", h0, h1)
	}
	if hlcOf(t, home, "OTHER_KEY") != other0 {
		t.Fatal("an unrelated record was restamped")
	}
	if err := v.AddAlias(Global(), "DOKPLOY_URL", "ALIAS_TWO"); err != nil {
		t.Fatal(err)
	}
	if h2 := hlcOf(t, home, "DOKPLOY_URL"); compareHLC(h2, h1) <= 0 {
		t.Fatalf("a second alias did not advance the hlc: %s -> %s", h1, h2)
	}
	if _, _, err := v.RemoveAliasWithGrants(Global(), "ALIAS_TWO", nil); err != nil {
		t.Fatal(err)
	}
	if h3 := hlcOf(t, home, "DOKPLOY_URL"); compareHLC(h3, h1) <= 0 {
		t.Fatalf("removing an alias did not advance the hlc: %s", h3)
	}
}

func TestAmbiguousAliasClaimsResolveToNothing(t *testing.T) {
	v, home := aliasVault(t)
	// A body that two devices produced independently (merge cleans these up;
	// this is what a reader does with one that was not merged).
	body := plainBody(t, v)
	var m map[string]any
	if err := json.Unmarshal([]byte(body), &m); err != nil {
		t.Fatal(err)
	}
	g := m["global"].(map[string]any)
	g["DOKPLOY_URL"].(map[string]any)["aliases"] = []string{"CLASH_ALIAS", "FINE_ALIAS"}
	g["OTHER_KEY"].(map[string]any)["aliases"] = []string{"CLASH_ALIAS", "DOKPLOY_URL"}
	raw, _ := json.Marshal(m)
	writeBody(t, home, string(raw))
	if _, _, err := v.Resolve("CLASH_ALIAS", t.TempDir()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("an alias two records claim resolves: %v", err)
	}
	if got, _, err := v.Resolve("FINE_ALIAS", t.TempDir()); err != nil || got.Name != "DOKPLOY_URL" {
		t.Fatalf("an unambiguous alias stopped resolving: %v", err)
	}
	// A secret name always wins over an alias that claims it.
	if got, _, err := v.Resolve("DOKPLOY_URL", t.TempDir()); err != nil || got.Name != "DOKPLOY_URL" {
		t.Fatalf("a name claimed as alias: %q %v", got.Name, err)
	}
	if taken, _ := v.NameTaken(Global(), "CLASH_ALIAS"); !taken {
		t.Fatal("an ambiguous alias must still count as taken")
	}
}

// A project alias that two records claim is nobody's, and the lookup stops
// there (STORAGE.md § Aliases): it never falls through to the global secret of
// that name, which is not the one this repository's project meant.
func TestAmbiguousProjectAliasDoesNotFallBackToGlobal(t *testing.T) {
	v, home := aliasVault(t)
	pl := layerOf(t, mkRepo(t, t.TempDir(), "shop", false))
	mustPut(t, v, pl, "PROJ_ONE", rec("TESTSECRET_one"))
	mustPut(t, v, pl, "PROJ_TWO", rec("TESTSECRET_two"))
	// The global layer has a secret of the name both project records claim.
	mustPut(t, v, Global(), "CLASH_ALIAS", rec("TESTSECRET_global_clash"))
	var m map[string]any
	if err := json.Unmarshal([]byte(plainBody(t, v)), &m); err != nil {
		t.Fatal(err)
	}
	for _, p := range m["projects"].(map[string]any) {
		secrets := p.(map[string]any)["secrets"].(map[string]any)
		for _, n := range []string{"PROJ_ONE", "PROJ_TWO"} {
			secrets[n].(map[string]any)["aliases"] = []string{"CLASH_ALIAS"}
		}
	}
	raw, _ := json.Marshal(m)
	writeBody(t, home, string(raw))

	got, l, err := v.Resolve("CLASH_ALIAS", pl.Root)
	if !errors.Is(err, ErrNotFound) {
		t.Fatalf("an ambiguous project alias resolved: layer=%+v name=%q err=%v", l, got.Name, err)
	}
	if sameValue(got, "TESTSECRET_global_clash") {
		t.Fatal("the ambiguous project alias answered with the global value")
	}
	// Outside the repository the global secret is the one that answers.
	if got, l, err := v.Resolve("CLASH_ALIAS", t.TempDir()); err != nil || l.Project || !sameValue(got, "TESTSECRET_global_clash") {
		t.Fatalf("outside the repository: layer=%+v err=%v", l, err)
	}
	// An unambiguous name of the project still resolves there.
	if got, _, err := v.Resolve("PROJ_ONE", pl.Root); err != nil || !sameValue(got, "TESTSECRET_one") {
		t.Fatalf("a project secret stopped resolving: %v", err)
	}
}

// failingEditor is a grants editor whose drops always fail: the vault write of
// a rename is committed and the grants step is what breaks.
type failingEditor struct{}

func (failingEditor) DropRecord([]byte, string, string) ([]byte, int, error) {
	return nil, 0, errors.New("simulated drop failure")
}

func (failingEditor) DropNonOnce([]byte, string, string, string) ([]byte, int, error) {
	return nil, 0, errors.New("simulated drop failure")
}

func (failingEditor) DropLayer([]byte, string) ([]byte, int, error) {
	return nil, 0, errors.New("simulated drop failure")
}

// A grants step that fails after the vault write leaves the rename done; the
// error says which step failed, so a caller can tell it from a rename that
// did not happen.
func TestRenameWithAFailedGrantsStepSaysTheRenameIsDone(t *testing.T) {
	v, _ := aliasVault(t)
	setGrants(t, v, fakeBody(fakeRow{Name: "DOKPLOY_URL", Layer: "global"}))
	_, err := v.RenameWithGrants(Global(), "DOKPLOY_URL", "DOKPLOY_PROD_URL", failingEditor{})
	var step GrantsStepError
	if !errors.As(err, &step) {
		t.Fatalf("want a GrantsStepError, got %v", err)
	}
	if got, _, err := v.Resolve("DOKPLOY_PROD_URL", t.TempDir()); err != nil || !sameValue(got, "TESTSECRET_url") {
		t.Fatalf("the rename is not in the vault: %v", err)
	}
	if _, _, err := v.Resolve("DOKPLOY_URL", t.TempDir()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("the old name remains: %v", err)
	}
	// A rename that fails before the write is not a grants step error.
	if _, err := v.RenameWithGrants(Global(), "NOPE_KEY", "OTHER_NEW", failingEditor{}); errors.As(err, &step) {
		t.Fatalf("a missing record reported a grants step: %v", err)
	}
}
