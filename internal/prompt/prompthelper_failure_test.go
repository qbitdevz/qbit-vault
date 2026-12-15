package prompt

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"testing"
	"time"
)

// A failing helper says which one failed and how, and nothing it printed.
func TestHelperFailureNamesTheHelperAndTheExit(t *testing.T) {
	leak := []byte(fxValue)
	tests := []struct {
		name string
		res  result
		want string
	}{
		{"exit 2", result{Exit: 2, Stdout: []byte(fxValue), Stderr: leak}, "exit status 2"},
		{"exit 255", result{Exit: 255, Stdout: []byte(fxValue)}, "exit status 255"},
		{"killed", result{Exit: -1, Stdout: []byte(fxValue), Stderr: leak}, "killed"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeRun{res: []result{tt.res}}
			_, err := helperBackend(f).Secret(req)
			if !errors.Is(err, ErrUnavailable) {
				t.Fatalf("err = %v", err)
			}
			for _, w := range []string{firstHelper, tt.want} {
				if !strings.Contains(err.Error(), w) {
					t.Errorf("error %q lacks %q", err, w)
				}
			}
			if strings.Contains(err.Error(), "TESTSECRET_") {
				t.Errorf("the error holds what the helper wrote: %v", err)
			}
		})
	}
}

// The path in the message is the one as written, not the real file started.
func TestHelperFailureNamesThePathAsWritten(t *testing.T) {
	f := &fakeRun{res: []result{{Exit: 3}}}
	b := newHelper(helperProbe{path: firstHelper, exec: "/opt/real/helper-4711", state: helperSafe}, f.run, time.Minute)
	_, err := b.Confirm("Remove X?")
	if !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), firstHelper) || strings.Contains(err.Error(), "helper-4711") || !strings.Contains(err.Error(), "exit status 3") {
		t.Fatalf("err = %v", err)
	}
	if f.cmds[0].Path != "/opt/real/helper-4711" {
		t.Fatalf("started %q", f.cmds[0].Path)
	}
}

// A menu answer that is not an index fails too, and says so without echoing it.
func TestHelperBadMenuAnswerSaysWhichHelper(t *testing.T) {
	f := &fakeRun{res: []result{ok(fxValue + "\n")}}
	_, err := helperBackend(f).Choose("Pick", []string{"a", "b"}, 0)
	if !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), firstHelper) || strings.Contains(err.Error(), "TESTSECRET_") {
		t.Fatalf("err = %v", err)
	}
}

// A helper that cannot start says which one, not why (the system's text could
// carry anything).
func TestHelperThatCannotStartNamesThePath(t *testing.T) {
	f := &fakeRun{err: errors.New(fxValue)}
	_, err := helperBackend(f).Secret(req)
	if !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), firstHelper) || strings.Contains(err.Error(), "TESTSECRET_") {
		t.Fatalf("err = %v", err)
	}
}

// Through the real runner: the helper writes a value to stdout and stderr and
// fails; the error has the exit code and none of it.
func TestHelperFailureThroughTheRealRunner(t *testing.T) {
	tests := []struct {
		mode, want string
		skipWin    bool
	}{
		{"leakfail", "exit status 7", false},
		{"killself", "killed", true},
	}
	for _, tt := range tests {
		t.Run(tt.mode, func(t *testing.T) {
			if tt.skipWin && runtime.GOOS == "windows" {
				t.Skip("a killed process has no signal exit on Windows")
			}
			run := func(ctx context.Context, c command) (result, error) {
				h := helper(tt.mode, "")
				return execRunner(ctx, h)
			}
			_, err := newNative(helperTool{}, firstHelper, run, time.Minute).Secret(req)
			if !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), firstHelper) || !strings.Contains(err.Error(), tt.want) {
				t.Fatalf("err = %v, want %q", err, tt.want)
			}
			if strings.Contains(err.Error(), "TESTSECRET_") {
				t.Fatalf("the error holds a value: %v", err)
			}
		})
	}
}
