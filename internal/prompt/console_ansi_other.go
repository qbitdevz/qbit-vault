//go:build !windows

package prompt

import (
	"os"

	"golang.org/x/term"
)

// enableANSI reports whether out is a terminal that takes ANSI sequences:
// a terminal, and TERM is not "dumb".
func enableANSI(out *os.File) bool {
	return term.IsTerminal(int(out.Fd())) && os.Getenv("TERM") != "dumb"
}
