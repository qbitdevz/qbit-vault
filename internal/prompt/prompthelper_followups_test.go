package prompt

import (
	"context"
	"errors"
	"runtime"
	"strings"
	"testing"
	"time"
)

// Follow-ups of the review of the prompt helper (issue #123).

// 1. A recovery key or a confirmation code is never given to the helper: Show
// on a helper-backed backend starts nothing and writes to the terminal.
func TestHelperShowStaysOnTheTerminal(t *testing.T) {
	f := &fakeRun{}
	term := &memTerm{lines: []string{""}}
	n := helperBackend(f).(*native)
	n.open = func() (Terminal, error) { return term, nil }
	s, ok := Backend(n).(Shower)
	if !ok {
		t.Fatal("native backends are Showers")
	}
	const code = "QVR1-TESTSECRET_shown_code"
	if err := s.Show("Recovery key", "Write it down.\n\n"+code); err != nil {
		t.Fatalf("show: %v", err)
	}
	if len(f.cmds) != 0 {
		t.Fatalf("the helper was started for a Show: %+v", f.cmds)
	}
	mustContain(t, "terminal show", term.out.String(), "QBit Vault: Recovery key", code, "Press Enter when done.")

	// Without a terminal it fails; the helper still starts nothing.
	n.open = func() (Terminal, error) { return nil, ErrNoTerminal }
	if err := n.Show("Recovery key", code); !errors.Is(err, ErrUnavailable) || len(f.cmds) != 0 {
		t.Fatalf("no terminal: %v, %d helper starts", err, len(f.cmds))
	}
}

// 2. The kind of a dialog is mapped explicitly, and a kind the helper has no
// word for fails closed instead of becoming a yes/no question.
func TestHelperRefusesAnUnexpectedDialogKind(t *testing.T) {
	for _, kind := range []dialogKind{dialogShow, dialogForm, dialogKind(-1), dialogKind(7)} {
		f := &fakeRun{res: []result{{Exit: 0}}}
		n := helperBackend(f).(*native)
		_, _, err := n.ask(dialog{kind: kind, title: dialogTitle, text: "Remove X?"})
		if !errors.Is(err, ErrUnavailable) {
			t.Errorf("kind %d: err = %v, want ErrUnavailable", kind, err)
		}
		if len(f.cmds) != 0 {
			t.Errorf("kind %d: the helper was started: %+v", kind, f.cmds)
		}
		if err != nil && !strings.Contains(err.Error(), firstHelper) {
			t.Errorf("kind %d: the error does not name the helper: %v", kind, err)
		}
	}
}

// The four kinds the helper knows keep their names.
func TestHelperKindNames(t *testing.T) {
	for _, tt := range []struct {
		d    dialog
		want string
	}{
		{dialog{kind: dialogConfirm, title: dialogTitle}, "confirm"},
		{dialog{kind: dialogChoose, title: dialogTitle, options: []string{"a", "b"}}, "choose"},
		{dialog{kind: dialogSecret, title: dialogTitle}, "secret"},
		{dialog{kind: dialogSecret, title: dialogTitle, passphrase: true}, "passphrase"},
	} {
		f := &fakeRun{res: []result{ok("0\n")}}
		n := helperBackend(f).(*native)
		if _, _, err := n.ask(tt.d); err != nil {
			t.Fatalf("%s: %v", tt.want, err)
		}
		if got := decodeRequest(t, f.cmds[0]).Kind; got != tt.want {
			t.Errorf("kind %q, want %q", got, tt.want)
		}
	}
}

// 3. A failing helper says which one failed and how, and nothing it printed.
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

// 4. A trailing slash on a link target ("real/") makes the system answer
// ENOTDIR for a file, so the walk refuses it too; "real/." the same.
func TestHelperLinkTargetWithATrailingSlashIsRefused(t *testing.T) {
	dir := "/usr/local/libexec/qbit-vault"
	for _, target := range []string{"real/", "real/.", "real//", dir + "/real/", "../qbit-vault/real/./"} {
		t.Run(target, func(t *testing.T) {
			f := withHelperAt(fakeFiles{}, dir+"/real")
			f.links[firstHelper] = target
			e := helperEnvOf("linux", nil, f)
			p := probeHelper(e)
			if p.state != helperUnsafe || !strings.Contains(p.reason, "is not a directory") || p.exec != "" {
				t.Fatalf("probe %+v", p)
			}
			if b, err := SelectWith(e); err != nil || b.Name() != "tty" {
				t.Fatalf("selected %v, %v", b, err)
			}
		})
	}
	// An ordinary directory with a trailing slash stays fine, in a link
	// target or in a middle of a path.
	f := withHelperAt(withHelperAt(fakeFiles{}, firstHelper), "/opt/v/prompt-helper")
	f.links[dir] = "/opt/v/"
	delete(f.facts, dir)
	delete(f.facts, firstHelper)
	if p := probeHelper(helperEnvOf("linux", nil, f)); p.state != helperSafe || p.exec != "/opt/v/prompt-helper" {
		t.Fatalf("link to a directory with a slash: %+v", p)
	}
	g := withHelperAt(withHelperAt(fakeFiles{}, firstHelper), "/opt/v/prompt-helper")
	g.links[firstHelper] = "/opt/./v/./prompt-helper"
	if p := probeHelper(helperEnvOf("linux", nil, g)); p.state != helperSafe || p.exec != "/opt/v/prompt-helper" {
		t.Fatalf("dots in a target: %+v", p)
	}
}
