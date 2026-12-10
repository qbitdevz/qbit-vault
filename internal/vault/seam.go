package vault

import (
	"time"

	"github.com/qbitdevz/qbit-vault/internal/secret"
)

// SetWalkStopForTesting makes the upward search for a repository root stop
// before inspecting dir or anything above it, and returns a func that
// restores the previous value. It exists so tests outside this package are
// isolated from a checkout that happens to contain the temp directory
// (for example a home directory that is itself a Git repository). Production
// code must not call it; the default behavior is unchanged.
func SetWalkStopForTesting(dir string) (restore func()) {
	old := walkStop
	walkStop = dir
	return func() { walkStop = old }
}

// SetNowForTesting replaces the clock the vault stamps records and expires
// previous values with, and returns a func that restores the previous one.
// Production code must not call it.
func SetNowForTesting(fn func() time.Time) (restore func()) {
	old := now
	now = fn
	return func() { now = old }
}

// SetAliasesForTesting writes aliases straight into the record name of layer,
// skipping the checks AddAlias makes, so tests outside this package can build
// the body that two devices produce independently and nothing merged yet (an
// alias claimed by two records). Production code must not call it.
func SetAliasesForTesting(home string, key secret.Secret, layer Layer, name string, aliases ...string) error {
	v, err := Open(home, key)
	if err != nil {
		return err
	}
	return v.mutate(func(b *body) error {
		layerRecords := b.secrets(layer, false)
		w, ok := layerRecords[name]
		if !ok {
			return withName(ErrNotFound, name)
		}
		w.Aliases = sortedAliases(aliases)
		layerRecords[name] = w
		return nil
	})
}
