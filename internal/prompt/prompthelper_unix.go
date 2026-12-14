//go:build linux || darwin

package prompt

import (
	"errors"
	"os"
	"path/filepath"
	"syscall"
)

// resolveFile follows every symbolic link of p.
func resolveFile(p string) (string, error) { return filepath.EvalSymlinks(p) }

// readLinkFile is the target of the link at p, as written in it.
func readLinkFile(p string) (string, error) { return os.Readlink(p) }

// statFacts is the mode and the owner of p, after following links.
func statFacts(p string) (fileFacts, error) {
	st, err := os.Stat(p)
	if err != nil {
		return fileFacts{}, err
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return fileFacts{}, errors.New("the owner is unknown")
	}
	return fileFacts{Mode: st.Mode(), UID: sys.Uid}, nil
}
