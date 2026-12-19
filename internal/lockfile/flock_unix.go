//go:build !windows

package lockfile

import (
	"errors"
	"os"
	"syscall"
)

// lockHandle takes flock(2) LOCK_EX without waiting. Two handles of one
// process conflict as two processes do.
func lockHandle(f *os.File) (bool, error) {
	for {
		err := syscall.Flock(int(f.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
		switch {
		case err == nil:
			return true, nil
		case errors.Is(err, syscall.EINTR):
			continue
		case errors.Is(err, syscall.EWOULDBLOCK):
			return false, nil
		default:
			return false, err
		}
	}
}

func unlockHandle(f *os.File) { _ = syscall.Flock(int(f.Fd()), syscall.LOCK_UN) }
