package keychain

import (
	"fmt"
	"os"
	"path/filepath"

	"github.com/qbitdevz/qbit-vault/internal/secret"
)

// cacheStamp says when the unlock cache entry was last written ("" when there
// is none), without reading it: a caller that waited takes the entry only when
// this changed.
func cacheStamp(opts Options, vaultID string) string {
	dir := cacheDir(opts)
	if dir == "" {
		return ""
	}
	fi, err := os.Stat(filepath.Join(dir, vaultID+".key"))
	if err != nil {
		return ""
	}
	return fmt.Sprintf("%d:%d", fi.ModTime().UnixNano(), fi.Size())
}

// askUnderGate is for the prompts of a rekey (Stage, Staged): they take the
// same gate, so no second passphrase dialog opens while one is, and then ask.
// They never take a cached key and never give up on a cancel: they only wait
// their turn.
func askUnderGate(home, vaultID string, opts Options, confirm bool) (secret.Secret, error) {
	g, err := openGate(home, vaultID, opts)
	if err != nil {
		return secret.Secret{}, err
	}
	defer g.release()
	return askPassphrase(opts.Passphrase, confirm)
}
