package vault

import (
	"errors"
	"testing"
)

// T10 item 10: a move says whether it clashed with an alias (which overwriting
// cannot settle) or with a secret of the same name (which it can).
func TestMoveSaysWhetherTheClashIsAnAlias(t *testing.T) {
	v, _ := aliasVault(t)
	root := fakeRepo(t, "https://github.com/acme/shop-api.git")
	pl := Layer{Project: true, Root: root, Label: "shop-api"}
	mustPut(t, v, Global(), "MOVED_KEY", rec("TESTSECRET_moved"))
	if err := v.AddAlias(Global(), "MOVED_KEY", "MOVED_ALIAS"); err != nil {
		t.Fatal(err)
	}
	mustPut(t, v, pl, "MOVED_ALIAS", rec("TESTSECRET_p1")) // the alias is a secret of the target
	for _, overwrite := range []bool{false, true} {
		err := v.Move("MOVED_KEY", Global(), pl, overwrite)
		var x ExistsError
		if !errors.As(err, &x) || !x.Alias || x.Name != "MOVED_ALIAS" {
			t.Fatalf("overwrite=%v: %v", overwrite, err)
		}
	}
	// The same name as a secret of the target is the overwritable clash.
	mustPut(t, v, pl, "MOVED_KEY", rec("TESTSECRET_p2"))
	mustPut(t, v, Global(), "PLAIN_KEY", rec("TESTSECRET_plain"))
	mustPut(t, v, pl, "PLAIN_KEY", rec("TESTSECRET_p3"))
	var x ExistsError
	if err := v.Move("PLAIN_KEY", Global(), pl, false); !errors.As(err, &x) || x.Alias || x.Name != "PLAIN_KEY" {
		t.Fatalf("plain clash: %v", err)
	}
	if err := v.Move("PLAIN_KEY", Global(), pl, true); err != nil {
		t.Fatalf("overwrite: %v", err)
	}
}
