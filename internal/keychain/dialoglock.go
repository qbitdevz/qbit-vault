package keychain

import (
	"context"
	"encoding/hex"
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"time"

	"github.com/qbitdevz/qbit-vault/internal/lockfile"
	"github.com/qbitdevz/qbit-vault/internal/perm"
)

var (
	// ErrUnlockDeclined means the unlock dialog another process was showing
	// was cancelled (odd/tasks/unlock-dialog-once.md S1). The caller opened no
	// dialog of its own.
	ErrUnlockDeclined = errors.New("keychain: the unlock dialog that was open was cancelled")
	// ErrUnlockTimeout means the unlock dialog another process was showing was
	// still open when the caller's wait for it ended.
	ErrUnlockTimeout = errors.New("keychain: the unlock dialog that was open was not answered in time")
)

// defaultDialogWait is how long a caller waits for another process's unlock
// dialog when Options.DialogWait is not set: the default prompt timeout.
const defaultDialogWait = 5 * time.Minute

// afterBusy is a test seam that runs after the first attempt to take the gate
// failed and before the caller starts to wait, where the holder can finish.
var afterBusy = func() {}

// gatePoll is the pause between attempts to take the gate. A var for tests.
var gatePoll = 25 * time.Millisecond

// gateWaiting is how many callers are inside openGate, waiting for another
// process's (or call's) unlock dialog.
var gateWaiting atomic.Int32

// DialogGateWaiting is how many callers wait at the unlock gate behind a
// dialog that is open. Tests use it to know that a call waits behind a dialog
// without sleeping.
func DialogGateWaiting() int { return int(gateWaiting.Load()) }

func unlockLockName(vaultID string) string { return vaultID + ".unlocking" }

// IsRunEntry reports whether name has the shape of a file this package keeps
// in <home>/run: the unlock lock, the cancel marker or the unlock outcome of a
// vault id, or the temp file of an atomic write of one of them. It reads
// nothing; `uninstall --purge` uses it to tell these files from a user's own.
func IsRunEntry(name string) bool {
	base := name
	if b, tmp, ok := strings.Cut(name, ".tmp."); ok {
		if _, err := hex.DecodeString(tmp); err != nil || tmp == "" {
			return false
		}
		base = b
	}
	id, _, ok := strings.Cut(base, ".")
	if !ok || checkID(id) != nil {
		return false
	}
	return base == unlockLockName(id) || base == cooldownName(id) || base == outcomeName(id)
}

// gate is the right to show the unlock dialog of one vault home.
type gate struct {
	release func()
	// waited: another process held the gate first.
	waited bool
	// declined: while this caller waited, the dialog it waited for was
	// cancelled (a cooldown marker was written or rewritten).
	declined bool
	// fresh: the unlock cache was written while this caller waited, so what is
	// in it is the answer of the dialog it waited for, not an older entry.
	fresh bool
}

// openGate takes the cross-process gate of the unlock dialog of home: an
// flock-style lock on <home>/run/<vault id>.unlocking that the OS releases
// when its holder dies. While another process holds it, the caller waits
// (telling Options.OnDialogWait once), bounded by Options.DialogWait and
// Options.Context, and returns holding the gate. A gate that cannot be had at
// all (no run directory, an unwritable home) fails open: the caller goes on
// without one, as before the gate existed, and the returned release is a no-op.
func openGate(home, vaultID string, opts Options) (gate, error) {
	open := gate{release: func() {}}
	if home == "" {
		return open, nil
	}
	dir := filepath.Join(home, "run")
	if os.MkdirAll(dir, 0o700) != nil || perm.EnsureDir(dir) != nil {
		return open, nil
	}
	path := filepath.Join(dir, unlockLockName(vaultID))
	// What the dialog we may find open leaves behind is compared with what was
	// there before this first try, so a holder that finishes between the try
	// and the wait is still seen.
	before := baseline{marker: markerStamp(home, vaultID, opts), outcome: outcomeStamp(home, vaultID), cache: cacheStamp(opts, vaultID)}
	release, ok, err := lockfile.TryFlock(path)
	if err != nil {
		return open, nil
	}
	if ok {
		return gate{release: release}, nil
	}
	afterBusy()
	// A process that could show no dialog of its own does not wait for one:
	// it goes on without the gate and fails as it did before the gate existed.
	if opts.CanAsk != nil && !opts.CanAsk() {
		return open, nil
	}
	if opts.OnDialogWait != nil {
		opts.OnDialogWait()
	}
	gateWaiting.Add(1)
	defer gateWaiting.Add(-1)
	wait := opts.DialogWait
	if wait <= 0 {
		wait = defaultDialogWait
	}
	ctx := opts.Context
	if ctx == nil {
		ctx = context.Background()
	}
	deadline := time.NewTimer(wait)
	defer deadline.Stop()
	tick := time.NewTicker(gatePoll)
	defer tick.Stop()
	for {
		select {
		case <-ctx.Done():
			return open, ctx.Err()
		case <-deadline.C:
			return open, ErrUnlockTimeout
		case <-tick.C:
		}
		release, ok, err := lockfile.TryFlock(path)
		if err != nil {
			return open, nil
		}
		if ok {
			// A marker that is gone is a successful unlock (it removes the
			// marker), not a cancel: only a marker written or rewritten counts.
			// The same goes for the outcome stamp of a dialog that was
			// cancelled, which any holder leaves, a terminal command's too.
			after := baseline{marker: markerStamp(home, vaultID, opts), outcome: outcomeStamp(home, vaultID), cache: cacheStamp(opts, vaultID)}
			return gate{release: release, waited: true, declined: after.cancelledSince(before), fresh: after.cache != "" && after.cache != before.cache}, nil
		}
	}
}

// markerStamp is the content of the cooldown marker, "" when there is none:
// a cancel that happened while a caller waited changes it, whatever the clocks
// say.
func markerStamp(home, vaultID string, opts Options) string {
	var s string
	for _, dir := range cooldownDirs(home, opts) {
		if at, ok := readMarker(filepath.Join(dir, cooldownName(vaultID))); ok {
			s += at.UTC().Format(time.RFC3339Nano) + ";"
		}
	}
	return s
}

// baseline is what a dialog leaves behind, read at one moment.
type baseline struct{ marker, outcome, cache string }

// cancelledSince reports whether a cancel was written after b0: a marker or an
// outcome stamp that exists and differs from before.
func (b baseline) cancelledSince(b0 baseline) bool {
	return (b.marker != "" && b.marker != b0.marker) || (b.outcome != "" && b.outcome != b0.outcome)
}
