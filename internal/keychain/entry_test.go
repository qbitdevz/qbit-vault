package keychain

import (
	"path/filepath"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/secret"
)

// The OS keychain entry carries a name a person can search for in KWallet,
// Seahorse or Keychain Access, with the attributes go-keyring looks it up by.
func TestOSBackendSetNamesTheEntry(t *testing.T) {
	type call struct{ service, user, label string }
	var got []call
	old := setEntry
	setEntry = func(service, user, _, label string) error {
		got = append(got, call{service, user, label})
		return nil
	}
	t.Cleanup(func() { setEntry = old })

	key := secret.New("master", make([]byte, keySize))
	if err := NewOS().Set(testID, key); err != nil {
		t.Fatalf("Set: %v", err)
	}
	want := call{"qbit-vault", "master:" + testID, "qbit-vault master key (vault " + testID + ")"}
	if len(got) != 1 || got[0] != want {
		t.Fatalf("entry written as %+v, want %+v", got, want)
	}
}

func TestProviderName(t *testing.T) {
	for comm, want := range map[string]string{
		"kwalletd5":       "KWallet (kwalletd5)",
		"kwalletd6":       "KWallet (kwalletd6)",
		"ksecretd":        "KWallet (ksecretd)",
		"gnome-keyring-d": "GNOME Keyring (gnome-keyring-d)",
		"keepassxc":       "KeePassXC (keepassxc)",
		"oo7-daemon":      "oo7-daemon",
		"":                "an unknown program",
	} {
		if got := providerName(comm); got != want {
			t.Errorf("providerName(%q) = %q, want %q", comm, got, want)
		}
	}
}

func TestDescribeSecretService(t *testing.T) {
	cases := []struct{ comm, coll, item, want string }{
		{"kwalletd6", "kdewallet", "qbit-vault master key (vault x)",
			`secret-service: KWallet (kwalletd6), collection "kdewallet", item "qbit-vault master key (vault x)"`},
		{"gnome-keyring-d", "", "Password for 'master:x' on 'qbit-vault'",
			`secret-service: GNOME Keyring (gnome-keyring-d), item "Password for 'master:x' on 'qbit-vault'"`},
		{"keepassxc", "Passwords", "",
			`secret-service: KeePassXC (keepassxc), collection "Passwords", no entry found for service "qbit-vault", account "master:x"`},
	}
	for _, c := range cases {
		if got := describeSecretService(c.comm, c.coll, c.item, "qbit-vault", "master:x", false); got != c.want {
			t.Errorf("describe(%q,%q,%q) =\n %q\nwant\n %q", c.comm, c.coll, c.item, got, c.want)
		}
	}
}

// A search that failed (timeout, locked provider) must not claim the key is missing.
func TestDescribeSecretServiceSearchFailed(t *testing.T) {
	got := describeSecretService("kwalletd6", "", "", "qbit-vault", "master:x", true)
	want := `secret-service: KWallet (kwalletd6), could not search it for service "qbit-vault", account "master:x" (no answer)`
	if got != want {
		t.Fatalf("got %q, want %q", got, want)
	}
}

func TestStaticLocation(t *testing.T) {
	for goos, want := range map[string]string{
		"darwin":  `macOS login keychain: item "qbit-vault", account "master:x" (Keychain Access)`,
		"windows": `Windows Credential Manager: generic credential "qbit-vault:master:x"`,
		"freebsd": `secret-service: service "qbit-vault", account "master:x"`,
	} {
		if got := staticLocation(goos, "qbit-vault", "master:x"); got != want {
			t.Errorf("staticLocation(%s) = %q, want %q", goos, got, want)
		}
	}
}

func TestLocate(t *testing.T) {
	home := t.TempDir()
	old := locateEntry
	locateEntry = func(service, user string) string { return "where " + service + " " + user }
	t.Cleanup(func() { locateEntry = old })

	if got, want := Locate(home, testID, ModePassphrase), "passphrase-file: "+filepath.Join(home, "key.enc"); got != want {
		t.Errorf("passphrase: %q, want %q", got, want)
	}
	if got, want := Locate(home, testID, ModeSecretSvc), "where qbit-vault master:"+testID; got != want {
		t.Errorf("keychain: %q, want %q", got, want)
	}
}
