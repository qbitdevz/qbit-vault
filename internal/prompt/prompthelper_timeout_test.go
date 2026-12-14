//go:build linux || darwin

package prompt

import (
	"context"
	"errors"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
	"testing"
	"time"
)

// holdingHelper writes an executable /bin/sh helper with the given body.
func holdingHelper(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(realTempDir(t), "helper")
	if err := os.WriteFile(p, []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

// A helper whose child keeps stdout open must not outlive the timeout: the
// call ends when the context does (issue #123), whoever still holds the pipe.
func TestExecRunnerReturnsWhenAChildHoldsStdout(t *testing.T) {
	for name, body := range map[string]string{
		// The helper exits at once; a background child keeps the pipe.
		"child holds the pipe, helper gone": "printf TESTSECRET_partial\nsleep 5 &\nexit 0\n",
		// The helper itself stays alive.
		"helper alive": "printf TESTSECRET_partial\nexec sleep 5\n",
		// Both: the helper waits for a child that holds the pipe.
		"helper waits for the child": "printf TESTSECRET_partial\nsleep 5 &\nwait\n",
	} {
		t.Run(name, func(t *testing.T) {
			ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
			defer cancel()
			start := time.Now()
			res, err := execRunner(ctx, command{Path: holdingHelper(t, body), Stdin: []byte("{}\n"), NoStderr: true})
			if took := time.Since(start); took > 3*time.Second {
				t.Errorf("returned after %v, want about the 300ms timeout", took)
			}
			if !errors.Is(err, context.DeadlineExceeded) {
				t.Errorf("err = %v, want context.DeadlineExceeded", err)
			}
			if len(res.Stdout) != 0 || len(res.Stderr) != 0 || res.Exit != 0 {
				t.Errorf("a timed out call returned output: %+v", res)
			}
		})
	}
}

// Through the backend the same helper ends in ErrTimeout, promptly.
func TestHelperTimeoutWhenAChildHoldsStdout(t *testing.T) {
	p := holdingHelper(t, "sleep 5 &\nexec sleep 5\n")
	n := newNative(helperTool{}, p, execRunner, 300*time.Millisecond)
	start := time.Now()
	_, err := n.Confirm("Remove X?")
	if !errors.Is(err, ErrTimeout) {
		t.Fatalf("err = %v, want ErrTimeout", err)
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("returned after %v", took)
	}
}

// The end of the context kills the helper's whole process group: a child it
// started in the background is gone too, not left running (issue #123).
func TestHelperChildIsKilledWithTheGroup(t *testing.T) {
	pidFile := filepath.Join(realTempDir(t), "child.pid")
	p := holdingHelper(t, "sleep 30 &\necho $! > '"+pidFile+"'\nwait\n")
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()
	if _, err := execRunner(ctx, command{Path: p, Stdin: []byte("{}\n"), NoStderr: true}); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("err = %v, want context.DeadlineExceeded", err)
	}
	raw, err := os.ReadFile(pidFile)
	if err != nil {
		t.Fatalf("the helper did not record its child: %v", err)
	}
	pid, err := strconv.Atoi(strings.TrimSpace(string(raw)))
	if err != nil || pid <= 1 {
		t.Fatalf("child pid %q", raw)
	}
	t.Cleanup(func() { _ = syscall.Kill(pid, syscall.SIGKILL) })
	deadline := time.Now().Add(3 * time.Second)
	for syscall.Kill(pid, 0) == nil {
		if time.Now().After(deadline) {
			t.Fatalf("the helper's child %d is still running after the timeout", pid)
		}
		time.Sleep(20 * time.Millisecond)
	}
}
