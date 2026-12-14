//go:build unix

package prompt

import (
	"os/exec"
	"syscall"
)

// detach puts the helper in a process group of its own and makes the end of
// the context (the timeout, the cancel) kill the whole group, so a child the
// helper started cannot outlive the question or keep its pipes open.
func detach(cmd *exec.Cmd) {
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
}

// systemRoot is only a question on Windows.
func systemRoot() string { return "" }

// interactiveSession is only a question on Windows.
func interactiveSession() bool { return true }
