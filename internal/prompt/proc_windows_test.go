//go:build windows

package prompt

import (
	"context"
	"errors"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"testing"
	"time"

	"golang.org/x/sys/windows"
)

// TestWindowsDialogProcess is not a test of its own: the two processes of
// TestDialogChildIsKilledWithTheJob run it (the test binary, as in the
// standard library's helper-process pattern). "parent" stands for the dialog
// process, which starts a child that holds its stdout and records the child's
// pid; "child" only waits.
func TestWindowsDialogProcess(t *testing.T) {
	switch os.Getenv("QBV_WIN_DIALOG") {
	case "parent":
		cmd := exec.Command(os.Args[0], "-test.run=^TestWindowsDialogProcess$")
		cmd.Env = append(os.Environ(), "QBV_WIN_DIALOG=child")
		cmd.Stdout = os.Stdout
		if err := cmd.Start(); err != nil {
			os.Exit(2)
		}
		tmp := os.Getenv("QBV_WIN_PIDFILE") + ".tmp"
		if err := os.WriteFile(tmp, []byte(strconv.Itoa(cmd.Process.Pid)), 0o600); err != nil || os.Rename(tmp, os.Getenv("QBV_WIN_PIDFILE")) != nil {
			os.Exit(2)
		}
		_ = cmd.Wait()
		os.Exit(0)
	case "child":
		time.Sleep(time.Minute)
		os.Exit(0)
	}
}

// processRunning reports whether the process pid still exists and has not
// exited.
func processRunning(pid int) bool {
	h, err := windows.OpenProcess(windows.PROCESS_QUERY_LIMITED_INFORMATION|windows.SYNCHRONIZE, false, uint32(pid))
	if err != nil {
		return false // no such process
	}
	defer windows.CloseHandle(h)
	ev, err := windows.WaitForSingleObject(h, 0)
	return err == nil && ev == uint32(windows.WAIT_TIMEOUT)
}

// The end of the context terminates the job of the dialog process: a child it
// started is gone too, not left running (issue #129; the POSIX counterpart is
// TestHelperChildIsKilledWithTheGroup).
func TestDialogChildIsKilledWithTheJob(t *testing.T) {
	pidFile := filepath.Join(t.TempDir(), "child.pid")
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	c := command{
		Path:     self,
		Args:     []string{"-test.run=^TestWindowsDialogProcess$"},
		Env:      append(os.Environ(), "QBV_WIN_DIALOG=parent", "QBV_WIN_PIDFILE="+pidFile),
		NoStderr: true,
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	done := make(chan error, 1)
	go func() {
		_, err := execRunner(ctx, c)
		done <- err
	}()

	// Wait until the dialog process has started its child, then end the call.
	var pid int
	deadline := time.Now().Add(30 * time.Second)
	for pid == 0 {
		if raw, err := os.ReadFile(pidFile); err == nil {
			pid, _ = strconv.Atoi(strings.TrimSpace(string(raw)))
		}
		if pid == 0 {
			if time.Now().After(deadline) {
				t.Fatal("the dialog process did not record its child")
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	t.Cleanup(func() {
		if p, err := os.FindProcess(pid); err == nil {
			_ = p.Kill()
		}
	})
	if !processRunning(pid) {
		t.Fatalf("the child %d is not running before the cancel", pid)
	}
	cancel()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("execRunner did not return after the cancel")
	}
	deadline = time.Now().Add(5 * time.Second)
	for processRunning(pid) {
		if time.Now().After(deadline) {
			t.Fatalf("the dialog process's child %d is still running after the cancel", pid)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
