//go:build windows

package cli

import (
	"os"
	"path/filepath"

	"golang.org/x/sys/windows"
)

// otherLinks reports whether the file at path has more than one name
// (NumberOfLinks of its file information): overwriting it would also
// overwrite the others. A file whose information cannot be read counts as
// linked, so it is left alone.
func otherLinks(path string, _ os.FileInfo) bool {
	p, err := windows.UTF16PtrFromString(path)
	if err != nil {
		return true
	}
	h, err := windows.CreateFile(p, 0, windows.FILE_SHARE_READ|windows.FILE_SHARE_WRITE|windows.FILE_SHARE_DELETE, nil, windows.OPEN_EXISTING, windows.FILE_FLAG_OPEN_REPARSE_POINT, 0)
	if err != nil {
		return true
	}
	defer windows.CloseHandle(h)
	var info windows.ByHandleFileInformation
	if windows.GetFileInformationByHandle(h, &info) != nil {
		return true
	}
	return info.NumberOfLinks > 1
}

// canUnlink reports whether the file at path can be removed: a probe file can
// be created and removed in its directory, and the file itself is not
// read-only. It is checked before the file is overwritten, so a file that
// cannot go is never left zeroed.
func canUnlink(path string, fi os.FileInfo) bool {
	if fi.Mode().Perm()&0o200 == 0 {
		return false
	}
	probe, err := os.CreateTemp(filepath.Dir(path), ".qbv-probe-*")
	if err != nil {
		return false
	}
	name := probe.Name()
	_ = probe.Close()
	return os.Remove(name) == nil
}

// openNoBlock opens path for reading (Windows has no FIFO to wait on; a named
// pipe is not a regular file and is refused by the caller before the open).
func openNoBlock(path string) (*os.File, error) { return os.Open(path) }
