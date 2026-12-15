package prompt

import (
	"context"
	"errors"
	"os/exec"
	"testing"
	"time"
)

// failAfterStart replaces detach for one test: the process is detached as
// usual, but the step after the start runs fn, which may end the context, and
// fails with err.
func failAfterStart(t *testing.T, fn func(), err error) {
	t.Helper()
	old := detachCmd
	t.Cleanup(func() { detachCmd = old })
	detachCmd = func(cmd *exec.Cmd) (func() error, func()) {
		_, release := detach(cmd)
		return func() error {
			if fn != nil {
				fn()
			}
			return err
		}, release
	}
}

// A step after the start that fails kills and waits for the process and
// returns that failure, with no output (issue #129).
func TestExecRunnerStepAfterStartFails(t *testing.T) {
	boom := errors.New("the step after the start failed")
	failAfterStart(t, nil, boom)
	start := time.Now()
	res, err := execRunner(context.Background(), helper("sleep", ""))
	if !errors.Is(err, boom) {
		t.Fatalf("err = %v, want the failure of the step", err)
	}
	if len(res.Stdout) != 0 || len(res.Stderr) != 0 || res.Exit != 0 {
		t.Fatalf("a failed start returned output: %+v", res)
	}
	if took := time.Since(start); took > 20*time.Second {
		t.Fatalf("returned after %v: the process was not killed and waited for", took)
	}
}

// A cancel or a timeout that ended the context during that step is what the
// call reports, not the failure of a step on a process that was already going
// away, so the caller maps it to the cancelled or the timeout refusal.
func TestExecRunnerContextEndBeatsTheStepFailure(t *testing.T) {
	t.Run("cancel", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		defer cancel()
		failAfterStart(t, cancel, errors.New("the step after the start failed"))
		_, err := execRunner(ctx, helper("sleep", ""))
		if !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v, want context.Canceled", err)
		}
	})
	t.Run("timeout", func(t *testing.T) {
		ctx, cancel := context.WithTimeout(context.Background(), 300*time.Millisecond)
		defer cancel()
		failAfterStart(t, func() { <-ctx.Done() }, errors.New("the step after the start failed"))
		_, err := execRunner(ctx, helper("sleep", ""))
		if !errors.Is(err, context.DeadlineExceeded) {
			t.Fatalf("err = %v, want context.DeadlineExceeded", err)
		}
	})
}
