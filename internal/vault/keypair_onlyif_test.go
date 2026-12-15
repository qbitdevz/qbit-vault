package vault

import (
	"errors"
	"os"
	"path/filepath"
	"reflect"
	"testing"
)

// RemoveOnlyIf (odd/tasks/ssh-keys.md L12 I, L13 X): the optional name that the
// predicate keeps is not touched, and a failing grants edit changes nothing even
// when an optional name would have gone.

func onlyIfVault(t *testing.T) (*Vault, string) {
	t.Helper()
	v, home := removeManyVault(t)
	r := rec("TESTSECRET_pub_value")
	r.Description = "a description the user wrote"
	mustPut(t, v, Global(), "K_KEY_PUB", r)
	return v, home
}

// A NAME_PUB the predicate keeps is left as it was, field for field.
func TestRemoveOnlyIfKeepsTheRecordUntouched(t *testing.T) {
	v, _ := onlyIfVault(t)
	before, _, err := v.Resolve("K_KEY_PUB", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	res, err := v.RemoveManyWithGrants(Global(), []string{"K_KEY", "K_KEY_PUB"}, &fakeEditor{}, RemoveOnlyIf("K_KEY_PUB", func(Record) bool { return false }))
	if err != nil || len(res.Removed) != 1 || res.Removed[0] != "K_KEY" || len(res.Kept) != 1 || res.Kept[0] != "K_KEY_PUB" {
		t.Fatalf("res=%+v err=%v", res, err)
	}
	after, _, err := v.Resolve("K_KEY_PUB", t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	if string(after.Value.Reveal()) != "TESTSECRET_pub_value" || after.Description != "a description the user wrote" {
		t.Fatalf("the kept record changed: %q %q", after.Value.Reveal(), after.Description)
	}
	if before.Kind != after.Kind || before.Sensitive != after.Sensitive || !reflect.DeepEqual(before.Aliases, after.Aliases) {
		t.Fatalf("the kept record's fields changed: %+v -> %+v", before, after)
	}
	if _, _, err := v.Resolve("K_KEY", t.TempDir()); !errors.Is(err, ErrNotFound) {
		t.Fatalf("K_KEY is still there: %v", err)
	}
}

// A grants edit that fails leaves the vault file and the grants byte for byte as
// they were, with an optional name that would have been removed, and the error
// is not a GrantsStepError (that one says the vault was written).
func TestRemoveOnlyIfWithAFailingGrantsEditChangesNothing(t *testing.T) {
	v, home := onlyIfVault(t)
	live, _ := os.ReadFile(filepath.Join(home, vaultFile))
	grantsBefore, _ := getGrants(t, v)
	before := len(backupsOf(t, home))
	_, err := v.RemoveManyWithGrants(Global(), []string{"K_KEY", "K_KEY_PUB"}, failingEditor{}, RemoveOnlyIf("K_KEY_PUB", func(Record) bool { return true }))
	if err == nil {
		t.Fatal("a failing grants edit was not reported")
	}
	var step GrantsStepError
	if errors.As(err, &step) {
		t.Fatalf("the failure was found after the vault was written: %v", err)
	}
	if now, _ := os.ReadFile(filepath.Join(home, vaultFile)); string(now) != string(live) || len(backupsOf(t, home)) != before {
		t.Fatal("the vault changed although the grants edit failed")
	}
	if g, _ := getGrants(t, v); string(g) != string(grantsBefore) {
		t.Fatal("the grants changed")
	}
}
