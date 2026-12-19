package lockfile

import (
	"errors"
	"os"
	"sync"

	"github.com/qbitdevz/qbit-vault/internal/perm"
)

// TryFlock takes an exclusive advisory lock on the file at path, creating it
// (owner-only, empty) when it is missing, and never waits. Unlike Acquire the
// lock is held by the open file handle, so the OS releases it when the holder
// exits or is killed: a dead holder can never block anyone, and there is no
// stale lock to break. The file stays after release (removing it would let two
// processes lock two different files of the same name); it holds nothing.
//
// It reports ok=false, with no error, when another handle holds the lock,
// also one of this process. A missing directory or any other failure is an
// error that never names the path. release is safe to call more than once.
func TryFlock(path string) (release func(), ok bool, err error) {
	f, err := os.OpenFile(path, os.O_RDWR|os.O_CREATE, 0o600)
	if err != nil {
		return nil, false, errors.New("lockfile: cannot open lock file")
	}
	if err := perm.EnsureFile(path); err != nil {
		_ = f.Close()
		return nil, false, errors.New("lockfile: cannot secure lock file")
	}
	held, err := lockHandle(f)
	if err != nil || !held {
		_ = f.Close()
		if err != nil {
			return nil, false, errors.New("lockfile: cannot lock file")
		}
		return nil, false, nil
	}
	var once sync.Once
	return func() {
		once.Do(func() {
			unlockHandle(f)
			_ = f.Close()
		})
	}, true, nil
}
