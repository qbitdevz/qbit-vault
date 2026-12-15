//go:build unix

package prompt

import (
	"os/exec"
	"syscall"
)

// detach puts the helper in a process group of its own and makes the end of
// the context (the timeout, the cancel) kill the whole group, so a child the
// helper started cannot outlive the question or keep its pipes open. The
// group needs nothing after the start and nothing to release, so both
// functions it returns do nothing (Windows needs them for its job object).
func detach(cmd *exec.Cmd) (afterStart func() error, release func()) {
	cmd.SysProcAttr = &syscall.SysProcAttr{Setpgid: true}
	cmd.Cancel = func() error {
		if cmd.Process == nil {
			return nil
		}
		if err := syscall.Kill(-cmd.Process.Pid, syscall.SIGKILL); err != nil {
			return cmd.Process.Kill()
		}
		return nil
	}
	return func() error { return nil }, func() {}
}

// systemRoot is only a question on Windows.
func systemRoot() string { return "" }

// interactiveSession is only a question on Windows.
func interactiveSession() bool { return true }
