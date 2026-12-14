//go:build linux

package prompt

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// A failing helper, run for real (/bin/sh scripts through execRunner): what
// the error says, and that nothing the helper wrote is in it (issue #123).

const failFixture = "TESTSECRET_helper_wrote_this"

// failingHelper writes the fixture to stdout and stderr, then runs tail.
func failingHelper(t *testing.T, tail string) string {
	t.Helper()
	body := "#!/bin/sh\necho " + failFixture + "\necho " + failFixture + " >&2\n" + tail + "\n"
	p := filepath.Join(realTempDir(t), "helper")
	if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
		t.Fatal(err)
	}
	return p
}

func realHelperBackend(exe string, timeout time.Duration) Backend {
	return newHelper(helperProbe{path: firstHelper, exec: exe, state: helperSafe}, execRunner, timeout)
}

func TestHelperFailsForRealWithTheExactMessage(t *testing.T) {
	for _, tt := range []struct {
		name, tail, want string
	}{
		{"exit 2", "exit 2", "the prompt helper " + firstHelper + " failed (exit status 2)"},
		{"exit 255", "exit 255", "the prompt helper " + firstHelper + " failed (exit status 255)"},
		{"kill -9", "kill -9 $$", "the prompt helper " + firstHelper + " was killed"},
		{"kill -TERM", "kill -TERM $$", "the prompt helper " + firstHelper + " was killed"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			_, err := realHelperBackend(failingHelper(t, tt.tail), time.Minute).Confirm("Remove X?")
			checkFail(t, err, tt.want)
		})
	}

	t.Run("bad choose answer", func(t *testing.T) {
		// "7" is not an index of two options; the fixture follows it.
		body := "#!/bin/sh\necho 7\necho " + failFixture + "\necho " + failFixture + " >&2\nexit 0\n"
		p := filepath.Join(realTempDir(t), "helper")
		if err := os.WriteFile(p, []byte(body), 0o755); err != nil {
			t.Fatal(err)
		}
		_, err := realHelperBackend(p, time.Minute).Choose("Pick", []string{"a", "b"}, 0)
		checkFail(t, err, "the prompt helper "+firstHelper+" gave an answer that is not valid")
	})

	t.Run("cannot start", func(t *testing.T) {
		missing := filepath.Join(realTempDir(t), "nope")
		_, err := realHelperBackend(missing, time.Minute).Confirm("Remove X?")
		checkFail(t, err, "cannot start the prompt helper "+firstHelper)
		if strings.Contains(err.Error(), missing) || strings.Contains(err.Error(), "no such file") {
			t.Errorf("the system's own text is in the message: %v", err)
		}
	})

	t.Run("a value dialog fails the same way", func(t *testing.T) {
		_, err := realHelperBackend(failingHelper(t, "exit 2"), time.Minute).Secret(SecretRequest{Name: "API_KEY"})
		checkFail(t, err, "the prompt helper "+firstHelper+" failed (exit status 2)")
	})
}

func checkFail(t *testing.T, err error, want string) {
	t.Helper()
	if err == nil {
		t.Fatalf("no error, want %q", want)
	}
	if err.Error() != want {
		t.Errorf("error = %q, want %q", err.Error(), want)
	}
	if !errors.Is(err, ErrUnavailable) {
		t.Errorf("errors.Is(%v, ErrUnavailable) is false", err)
	}
	if strings.Contains(err.Error(), failFixture) {
		t.Errorf("the helper's output is in the error: %v", err)
	}
}

// Exit 1 is still the user's no or cancel, and a tool that is not the helper
// keeps its own message.
func TestHelperExitOneIsStillCancelledAndZenityKeepsItsMessage(t *testing.T) {
	exe := failingHelper(t, "exit 1")
	n := realHelperBackend(exe, time.Minute)
	if ok, err := n.Confirm("Remove X?"); ok || err != nil {
		t.Errorf("confirm on exit 1 = %v, %v; want a no", ok, err)
	}
	if _, err := n.Secret(SecretRequest{Name: "API_KEY"}); !errors.Is(err, ErrCancelled) {
		t.Errorf("secret on exit 1: %v, want cancelled", err)
	}
	if _, err := n.Choose("Pick", []string{"a", "b"}, 0); !errors.Is(err, ErrCancelled) {
		t.Errorf("choose on exit 1: %v, want cancelled", err)
	}

	z := newNative(zenityTool{}, failingHelper(t, "exit 2"), execRunner, time.Minute)
	_, err := z.Confirm("Remove X?")
	if err == nil || err.Error() != "the zenity dialog failed" || !errors.Is(err, ErrUnavailable) {
		t.Errorf("zenity: %v", err)
	}
}

// A helper that never answers ends with the timeout, in time, with nothing
// of what it wrote.
func TestHelperTimeoutForReal(t *testing.T) {
	n := realHelperBackend(failingHelper(t, "exec sleep 5"), 300*time.Millisecond)
	start := time.Now()
	_, err := n.Secret(SecretRequest{Name: "API_KEY"})
	if !errors.Is(err, ErrTimeout) {
		t.Fatalf("err = %v, want ErrTimeout", err)
	}
	if took := time.Since(start); took > 3*time.Second {
		t.Errorf("returned after %v", took)
	}
	if strings.Contains(err.Error(), failFixture) {
		t.Errorf("the helper's output is in the error: %v", err)
	}
}

// A dialog a helper has no word for never starts it, whatever its number;
// only the three kinds it knows do, and a form is not one of them.
func TestHelperNeverStartsForAnUnknownKind(t *testing.T) {
	for k := -3; k <= 109; k++ {
		kind := dialogKind(k)
		if kind == dialogSecret || kind == dialogChoose || kind == dialogConfirm {
			continue
		}
		f := &fakeRun{res: []result{ok("0\n")}}
		n := helperBackend(f).(*native)
		_, _, err := n.ask(dialog{kind: kind, title: dialogTitle, text: "Remove X?", options: []string{"a"}})
		if !errors.Is(err, ErrUnavailable) {
			t.Errorf("kind %d: err = %v, want ErrUnavailable", k, err)
		}
		if len(f.cmds) != 0 {
			t.Errorf("kind %d: the helper was started %d times", k, len(f.cmds))
		}
	}
	f := &fakeRun{res: []result{ok("0\n")}}
	former, isFormer := helperBackend(f).(Former)
	if !isFormer {
		t.Fatal("native backends are Formers")
	}
	if _, err := former.Form([]SecretRequest{{Name: "A"}, {Name: "B"}}); !errors.Is(err, ErrNoForm) {
		t.Errorf("form: %v, want ErrNoForm", err)
	}
	if len(f.cmds) != 0 {
		t.Errorf("a form started the helper: %d", len(f.cmds))
	}
}
