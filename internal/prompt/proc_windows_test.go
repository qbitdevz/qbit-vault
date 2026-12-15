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
// process, which starts a child that holds its stdout and records its own pid and the child's; "child" only waits.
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
		if err := os.WriteFile(tmp, []byte(strconv.Itoa(os.Getpid())+" "+strconv.Itoa(cmd.Process.Pid)), 0o600); err != nil || os.Rename(tmp, os.Getenv("QBV_WIN_PIDFILE")) != nil {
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

// startDialogTree runs the dialog process under execRunner, waits until it has
// started its child, and returns both pids and the channel of the call's end.
func startDialogTree(t *testing.T, ctx context.Context) (dialog, child int, done chan error) {
	t.Helper()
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
	done = make(chan error, 1)
	go func() {
		_, err := execRunner(ctx, c)
		done <- err
	}()
	deadline := time.Now().Add(30 * time.Second)
	for dialog == 0 {
		if raw, err := os.ReadFile(pidFile); err == nil {
			if a, b, ok := strings.Cut(strings.TrimSpace(string(raw)), " "); ok {
				dialog, _ = strconv.Atoi(a)
				child, _ = strconv.Atoi(b)
			}
		}
		if dialog == 0 {
			if time.Now().After(deadline) {
				t.Fatal("the dialog process did not record its child")
			}
			time.Sleep(50 * time.Millisecond)
		}
	}
	t.Cleanup(func() {
		for _, pid := range []int{dialog, child} {
			if p, err := os.FindProcess(pid); err == nil {
				_ = p.Kill()
			}
		}
	})
	if !processRunning(dialog) || !processRunning(child) {
		t.Fatalf("the dialog process %d or its child %d is not running before the cancel", dialog, child)
	}
	return dialog, child, done
}

// waitGone fails the test unless the process ends within a few seconds.
func waitGone(t *testing.T, what string, pid int) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for processRunning(pid) {
		if time.Now().After(deadline) {
			t.Fatalf("%s %d is still running after the cancel", what, pid)
		}
		time.Sleep(20 * time.Millisecond)
	}
}

// waitCanceled fails the test unless the call ends with the cancel.
func waitCanceled(t *testing.T, done chan error) {
	t.Helper()
	select {
	case err := <-done:
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("execRunner did not return after the cancel")
	}
}

// The end of the context terminates the job of the dialog process: a child it
// started is gone too, not left running (issue #129; the POSIX counterpart is
// TestHelperChildIsKilledWithTheGroup).
func TestDialogChildIsKilledWithTheJob(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dialog, child, done := startDialogTree(t, ctx)
	cancel()
	waitCanceled(t, done)
	waitGone(t, "the dialog process", dialog)
	waitGone(t, "the dialog process's child", child)
}

// When the job cannot be made, the dialog still runs and the cancel kills the
// process alone (its child is not in a job, so it may stay).
func TestDialogRunsAndIsKilledWhenTheJobFails(t *testing.T) {
	old := createJob
	t.Cleanup(func() { createJob = old })
	createJob = func(int) (windows.Handle, error) { return 0, errors.New("no job") }
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	dialog, _, done := startDialogTree(t, ctx) // it ran: it started its child
	cancel()
	waitCanceled(t, done)
	waitGone(t, "the dialog process", dialog)
}

// A process that cannot be resumed is killed and waited for, and the call
// fails with the error of the step; when the context ended meanwhile, that is
// what the call reports.
func TestDialogThatCannotBeResumedIsKilled(t *testing.T) {
	old := resumeProcess
	t.Cleanup(func() { resumeProcess = old })
	self, err := os.Executable()
	if err != nil {
		t.Fatal(err)
	}
	c := command{Path: self, Args: []string{"-test.run=^TestWindowsDialogProcess$"}, Env: append(os.Environ(), "QBV_WIN_DIALOG=child"), NoStderr: true}

	boom := errors.New("resume failed")
	var pid int
	resumeProcess = func(p int) error { pid = p; return boom }
	if _, err := execRunner(context.Background(), c); !errors.Is(err, boom) {
		t.Fatalf("err = %v, want the failure of the resume", err)
	}
	if pid == 0 || processRunning(pid) {
		t.Fatalf("the process %d is still running after a failed resume", pid)
	}

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	resumeProcess = func(p int) error { pid = p; cancel(); return boom }
	if _, err := execRunner(ctx, c); !errors.Is(err, context.Canceled) {
		t.Fatalf("err = %v, want context.Canceled", err)
	}
	if processRunning(pid) {
		t.Fatalf("the process %d is still running after a cancelled start", pid)
	}
}
