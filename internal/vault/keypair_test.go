package vault

import (
	"errors"
	"os"
	"path/filepath"
	"testing"
)

// PutPairWithGrants (odd/tasks/ssh-keygen.md S1, S2): two records in one locked
// write, a clash refuses both, a replace keeps metadata and the previous value.

func pairOf(priv, pub string) [2]NamedRecord {
	k, p := rec(priv), rec(pub)
	k.Kind, p.Kind = "secret", "text"
	return [2]NamedRecord{{Name: "K_KEY", Record: k}, {Name: "K_KEY_PUB", Record: p}}
}

func TestPutPairIsOneWriteAndWritesNothingOnAClash(t *testing.T) {
	v, home := newVault(t)
	before := len(backupsOf(t, home))
	if _, err := v.PutPairWithGrants(Global(), pairOf("TESTSECRET_k1", "ssh-ed25519 AAA1"), false, nil); err != nil {
		t.Fatal(err)
	}
	if len(backupsOf(t, home)) != before+1 {
		t.Fatal("not a single vault write")
	}
	for _, name := range []string{"secret", "alias"} {
		v, home := newVault(t)
		if name == "secret" {
			mustPut(t, v, Global(), "K_KEY_PUB", rec("x"))
		} else {
			mustPut(t, v, Global(), "OWNER_KEY", rec("TESTSECRET_o"))
			if err := v.AddAlias(Global(), "OWNER_KEY", "K_KEY_PUB"); err != nil {
				t.Fatal(err)
			}
		}
		live, _ := os.ReadFile(filepath.Join(home, vaultFile))
		_, err := v.PutPairWithGrants(Global(), pairOf("TESTSECRET_k2", "ssh-ed25519 AAA2"), false, nil)
		var ex ExistsError
		if !errors.Is(err, ErrExists) || !errors.As(err, &ex) || ex.Name != "K_KEY_PUB" || ex.Alias != (name == "alias") {
			t.Fatalf("%s: err = %v", name, err)
		}
		if _, _, err := v.Resolve("K_KEY", t.TempDir()); !errors.Is(err, ErrNotFound) {
			t.Fatalf("%s: K_KEY was written next to a clash (%v)", name, err)
		}
		if now, _ := os.ReadFile(filepath.Join(home, vaultFile)); string(now) != string(live) {
			t.Fatalf("%s: a refused pair changed the vault file", name)
		}
		// An alias is never replaced, even when replacing is allowed.
		if name == "alias" {
			if _, err := v.PutPairWithGrants(Global(), pairOf("TESTSECRET_k3", "ssh-ed25519 AAA3"), true, nil); !errors.As(err, &ex) || !ex.Alias {
				t.Fatalf("replace over an alias: %v", err)
			}
		}
	}
}

func TestPutPairReplaceKeepsMetadataAndThePreviousValue(t *testing.T) {
	v, _ := newVault(t)
	first := pairOf("TESTSECRET_k1", "ssh-ed25519 AAA1")
	first[0].Record.Description, first[0].Record.Binaries = "mine", []string{"ssh"}
	if _, err := v.PutPairWithGrants(Global(), first, false, nil); err != nil {
		t.Fatal(err)
	}
	// A replace of the pair, with a different description in the new records.
	next := pairOf("TESTSECRET_k2", "ssh-ed25519 AAA2")
	next[0].Record.Description = "ignored"
	ed := &dropAll{}
	res, err := v.PutPairWithGrants(Global(), next, true, ed)
	if err != nil {
		t.Fatal(err)
	}
	if res.Changed != 2 || len(ed.dropped) != 2 || ed.dropped[0] != "K_KEY@global" {
		t.Fatalf("res=%+v dropped=%v", res, ed.dropped)
	}
	r, _, err := v.Resolve("K_KEY", t.TempDir())
	if err != nil || !sameValue(r, "TESTSECRET_k2") || r.Description != "mine" || len(r.Binaries) != 1 || r.Kind != "secret" {
		t.Fatalf("K_KEY = %+v err=%v", r, err)
	}
	p, _, err := v.Resolve("K_KEY_PUB", t.TempDir())
	if err != nil || !sameValue(p, "ssh-ed25519 AAA2") || p.Kind != "text" {
		t.Fatalf("K_KEY_PUB = %+v err=%v", p, err)
	}
	prev, err := v.PreviousValues()
	if err != nil || len(prev) != 2 {
		t.Fatalf("previous values = %d err=%v", len(prev), err)
	}
}

func TestPutPairRejectsBadInput(t *testing.T) {
	v, _ := newVault(t)
	same := pairOf("a", "b")
	same[1].Name = same[0].Name
	if _, err := v.PutPairWithGrants(Global(), same, false, nil); err == nil {
		t.Fatal("the same name twice was accepted")
	}
	bad := pairOf("a", "b")
	bad[1].Name = "bad name"
	if _, err := v.PutPairWithGrants(Global(), bad, false, nil); !errors.Is(err, ErrInvalidName) {
		t.Fatalf("invalid name: %v", err)
	}
	if _, err := v.PutPairWithGrants(Layer{Project: true}, pairOf("a", "b"), false, nil); err == nil {
		t.Fatal("a project layer without a root was accepted")
	}
}

// RedescribeReplaced lets the caller replace the kept description of a record
// it replaces (ssh-import --force over a key of another type): the function
// sees the name and the old record, and returns the description to store; it
// is not called for a record that is new, and without the option a replace
// keeps the old description as before.
func TestPutPairRedescribeReplaced(t *testing.T) {
	v, _ := newVault(t)
	first := pairOf("TESTSECRET_k1", "ssh-ed25519 AAA1")
	first[0].Record.Description, first[1].Record.Description = "SSH private key (ed25519)", "SSH public key of K_KEY"
	if _, err := v.PutPairWithGrants(Global(), first, false, nil, RedescribeReplaced(func(string, Record) (string, bool) {
		t.Error("called for a new record")
		return "", false
	})); err != nil {
		t.Fatal(err)
	}
	var seen []string
	next := pairOf("TESTSECRET_k2", "ssh-ed25519 AAA2")
	next[0].Record.Description = "SSH private key (rsa-3072)"
	if _, err := v.PutPairWithGrants(Global(), next, true, nil, RedescribeReplaced(func(name string, old Record) (string, bool) {
		seen = append(seen, name+"="+old.Description)
		if name == "K_KEY" {
			return "SSH private key (rsa-3072)", true
		}
		return "", false
	})); err != nil {
		t.Fatal(err)
	}
	if len(seen) != 2 || seen[0] != "K_KEY=SSH private key (ed25519)" || seen[1] != "K_KEY_PUB=SSH public key of K_KEY" {
		t.Fatalf("seen = %v", seen)
	}
	k, _, _ := v.Resolve("K_KEY", t.TempDir())
	p, _, _ := v.Resolve("K_KEY_PUB", t.TempDir())
	if k.Description != "SSH private key (rsa-3072)" || p.Description != "SSH public key of K_KEY" {
		t.Fatalf("descriptions %q, %q", k.Description, p.Description)
	}
	// Without the option the old one is kept.
	third := pairOf("TESTSECRET_k3", "ssh-ed25519 AAA3")
	third[0].Record.Description = "ignored"
	if _, err := v.PutPairWithGrants(Global(), third, true, nil); err != nil {
		t.Fatal(err)
	}
	if k, _, _ = v.Resolve("K_KEY", t.TempDir()); k.Description != "SSH private key (rsa-3072)" {
		t.Fatalf("kept description = %q", k.Description)
	}
}
