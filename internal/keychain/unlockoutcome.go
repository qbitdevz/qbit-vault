package keychain

import (
	"io"
	"os"
	"path/filepath"
	"strconv"
	"time"

	"github.com/qbitdevz/qbit-vault/internal/perm"
)

// The outcome stamp tells the callers that waited at the unlock gate that the
// dialog they waited for ended in a cancel or a timeout, whoever showed it:
// an agent's dialog also writes the cooldown marker, a terminal command's does
// not (the cooldown rules are the agent's alone). It is one time, never a
// passphrase, a name or a value; a successful unlock removes it.

func outcomeName(vaultID string) string { return vaultID + ".unlock-outcome" }

// noteOutcome records, best effort, that the dialog of this caller was
// cancelled or timed out. Failures are silent: a waiter then opens its own
// dialog after this one, one at a time, as it would without the stamp.
func noteOutcome(home, vaultID string) {
	if home == "" || checkID(vaultID) != nil {
		return
	}
	dir := filepath.Join(home, "run")
	if os.MkdirAll(dir, 0o700) != nil || perm.EnsureDir(dir) != nil {
		return
	}
	_ = writeAtomic(dir, outcomeName(vaultID), []byte(strconv.FormatInt(time.Now().UnixNano(), 10)))
}

// clearOutcome removes the stamp; absent is fine.
func clearOutcome(home, vaultID string) {
	if home == "" || checkID(vaultID) != nil {
		return
	}
	_ = os.Remove(filepath.Join(home, "run", outcomeName(vaultID)))
}

// outcomeStamp is the content of the stamp, "" when there is none.
func outcomeStamp(home, vaultID string) string {
	if home == "" {
		return ""
	}
	f, err := os.Open(filepath.Join(home, "run", outcomeName(vaultID)))
	if err != nil {
		return ""
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxMarker))
	if err != nil {
		return ""
	}
	return string(b)
}

// askedOutcome notes the outcome of a dialog that ended with err when err is
// the user giving up.
func askedOutcome(home, vaultID string, opts Options, err error) {
	if err != nil && opts.Cancelled != nil && opts.Cancelled(err) {
		noteOutcome(home, vaultID)
	}
}
