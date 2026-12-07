package doctor

import (
	"bytes"
	"errors"
	"path/filepath"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/hosts"
	"github.com/qbitdevz/qbit-vault/internal/secret"
	"github.com/qbitdevz/qbit-vault/internal/vault"
)

// The `keychain` check names where the master key lives, right after the
// vault line, and is information only; a locked vault or an empty location
// adds no line.
func TestKeychainCheck(t *testing.T) {
	const where = `secret-service: KWallet (kwalletd6), collection "kdewallet", item "qbit-vault master key (vault x)"`
	for _, tc := range []struct {
		name   string
		opened Opened
		err    error
		want   *Check
	}{
		{"unlocked", Opened{Keychain: "secret-service", KeyLocation: where}, nil, &Check{"keychain", OK, where}},
		{"no location", Opened{Keychain: "secret-service"}, nil, nil},
		{"locked", Opened{KeyLocation: where}, ErrLocked, nil},
		{"cannot open", Opened{KeyLocation: where}, errors.New("broken"), nil},
	} {
		t.Run(tc.name, func(t *testing.T) {
			home := filepath.Join(t.TempDir(), "home")
			if _, err := vault.Init(home, vault.NewID(), secret.New("key", bytes.Repeat([]byte{7}, 32))); err != nil {
				t.Fatal(err)
			}
			rep := Run(Inputs{Home: home, Env: hosts.Env{VaultHome: home, UserHome: home},
				Open: func() (Opened, error) { return tc.opened, tc.err }})
			var got *Check
			for i, c := range rep.Checks {
				if c.Name == "keychain" {
					got = &rep.Checks[i]
					if i != 1 || rep.Checks[0].Name != "vault" {
						t.Errorf("keychain check at %d, want right after vault: %+v", i, rep.Checks)
					}
				}
			}
			switch {
			case tc.want == nil && got != nil:
				t.Fatalf("unexpected keychain check %+v", *got)
			case tc.want != nil && (got == nil || *got != *tc.want):
				t.Fatalf("keychain check = %+v, want %+v", got, *tc.want)
			}
		})
	}
}
