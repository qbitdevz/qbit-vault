package keychain

import (
	"encoding/json"
	"io"
	"os"
	"path/filepath"
	"time"

	"github.com/qbitdevz/qbit-vault/internal/perm"
)

// UnlockCooldown is how long an agent call may not open the unlock dialog
// again after the user cancelled one (odd/tasks/unlock-cooldown.md S1).
const UnlockCooldown = 60 * time.Second

// maxMarker bounds what is read of a marker: it holds one timestamp.
const maxMarker = 256

// cooldownMarker is the whole content of the marker file: a time, never a
// passphrase, a name or a value (S2).
type cooldownMarker struct {
	CancelledAt string `json:"cancelled_at"`
}

// cooldownName is the marker's file name; the vault id is already part of the
// cache file names next to it.
func cooldownName(vaultID string) string { return vaultID + ".cancelled" }

// cooldownDirs are the places a marker may be, preferred first: the cache
// directory (owner-only, memory-backed) and, where there is none, the run
// directory of the vault home. A process looks in both so that two processes
// of one user that disagree on the runtime dir still see each other's.
func cooldownDirs(home string, opts Options) []string {
	var dirs []string
	if d := cacheDir(opts); d != "" {
		dirs = append(dirs, d)
	}
	if home != "" {
		dirs = append(dirs, filepath.Join(home, "run"))
	}
	return dirs
}

// MarkUnlockCancelled records, best effort, that the user cancelled the unlock
// dialog of an agent call at now. Failures are silent: the marker is only a
// convenience that spares the user the next dialog.
func MarkUnlockCancelled(home, vaultID string, now time.Time, opts Options) {
	if checkID(vaultID) != nil {
		return
	}
	dirs := cooldownDirs(home, opts)
	if len(dirs) == 0 {
		return
	}
	dir := dirs[0]
	if os.MkdirAll(dir, 0o700) != nil || perm.EnsureDir(dir) != nil {
		return
	}
	body, err := json.Marshal(cooldownMarker{CancelledAt: now.UTC().Format(time.RFC3339)})
	if err != nil {
		return
	}
	_ = writeAtomic(dir, cooldownName(vaultID), body)
}

// UnlockCancelled reports whether the unlock dialog of an agent call is held
// back at now, and for how long still. A marker that is stale, from the
// future, too large or unreadable counts as absent.
func UnlockCancelled(home, vaultID string, now time.Time, opts Options) (left time.Duration, active bool) {
	if checkID(vaultID) != nil {
		return 0, false
	}
	for _, dir := range cooldownDirs(home, opts) {
		at, ok := readMarker(filepath.Join(dir, cooldownName(vaultID)))
		if !ok {
			continue
		}
		if age := now.Sub(at); age >= 0 && age < UnlockCooldown {
			left = max(left, UnlockCooldown-age)
		}
	}
	return left, left > 0
}

func readMarker(path string) (time.Time, bool) {
	f, err := os.Open(path)
	if err != nil {
		return time.Time{}, false
	}
	defer f.Close()
	data, err := io.ReadAll(io.LimitReader(f, maxMarker+1))
	if err != nil || len(data) > maxMarker {
		return time.Time{}, false
	}
	var m cooldownMarker
	if json.Unmarshal(data, &m) != nil {
		return time.Time{}, false
	}
	at, err := time.Parse(time.RFC3339, m.CancelledAt)
	return at, err == nil
}

// ClearUnlockCancelled removes the marker wherever it is; absent is fine.
// Every successful unlock does it (S2).
func ClearUnlockCancelled(home, vaultID string, opts Options) {
	if checkID(vaultID) != nil {
		return
	}
	for _, dir := range cooldownDirs(home, opts) {
		_ = os.Remove(filepath.Join(dir, cooldownName(vaultID)))
	}
}
