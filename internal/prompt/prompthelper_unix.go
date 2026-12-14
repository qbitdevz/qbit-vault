//go:build linux || darwin

package prompt

import (
	"errors"
	"os"
	"syscall"
)

// osReadlink is the target of the link at p, as written in it, read from the
// system (the default of the Env.readlink seam).
func osReadlink(p string) (string, error) { return os.Readlink(p) }

// lstatFacts is the mode and the owner of the entry p itself: a link is not
// followed.
func lstatFacts(p string) (fileFacts, error) {
	st, err := os.Lstat(p)
	if err != nil {
		return fileFacts{}, err
	}
	sys, ok := st.Sys().(*syscall.Stat_t)
	if !ok {
		return fileFacts{}, errors.New("the owner is unknown")
	}
	return fileFacts{Mode: st.Mode(), UID: sys.Uid}, nil
}
