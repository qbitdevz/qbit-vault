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
	if di.Mode()&os.ModeSticky != 0 && os.Geteuid() != 0 {
		uid := uint32(os.Geteuid())
		fst, ok1 := fi.Sys().(*syscall.Stat_t)
		dst, ok2 := di.Sys().(*syscall.Stat_t)
		if !ok1 || !ok2 || (fst.Uid != uid && dst.Uid != uid) {
			return false
		}
	}
	return true
}
