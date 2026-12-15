//go:build !windows

package cli

import (
	"os"
	"path/filepath"
	"syscall"

	"golang.org/x/sys/unix"
)

// otherLinks reports whether the file fi has more than one name: overwriting
// it would also overwrite the others.
func otherLinks(_ string, fi os.FileInfo) bool {
	st, ok := fi.Sys().(*syscall.Stat_t)
	return ok && uint64(st.Nlink) > 1
}

// canUnlink reports whether the file at path (already checked, fi) can be
// removed by this user: its directory is writable and searchable, and, when the
// directory is sticky, the file or the directory is the user's (root is not
// bound by either). It is checked before the file is overwritten so that a file
// that cannot go is never left zeroed.
func canUnlink(path string, fi os.FileInfo) bool {
	dir := filepath.Dir(path)
	if unix.Access(dir, unix.W_OK|unix.X_OK) != nil {
		return false
	}
	di, err := os.Stat(dir)
	if err != nil {
		return false
	}
	if di.Mode()&os.ModeSticky == 0 {
		// The directory's own permissions are all that counts; nothing below
		// is needed, so a platform whose FileInfo has no Stat_t is not
		// refused for it.
		return true
	}
	fst, ok1 := fi.Sys().(*syscall.Stat_t)
	dst, ok2 := di.Sys().(*syscall.Stat_t)
	if !ok1 || !ok2 {
		return false // sticky, and the owners cannot be read: do not guess
	}
	return stickyAllowsUnlink(true, uint32(os.Geteuid()), fst.Uid, dst.Uid)
}

// stickyAllowsUnlink is the sticky-directory rule: in a directory with the
// sticky bit only the file's owner, the directory's owner and root may remove
// a file; without the bit the directory's own permissions are all that counts.
func stickyAllowsUnlink(sticky bool, euid, fileUID, dirUID uint32) bool {
	return !sticky || euid == 0 || fileUID == euid || dirUID == euid
}

// openNoBlock opens path for reading without waiting for a peer: a FIFO that
// took the place of a regular file after it was looked at opens at once (and is
// then refused by the caller's look at the handle) instead of blocking until a
// writer shows up.
func openNoBlock(path string) (*os.File, error) {
	return os.OpenFile(path, os.O_RDONLY|syscall.O_NONBLOCK, 0)
}
