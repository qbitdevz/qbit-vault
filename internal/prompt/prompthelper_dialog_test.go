package prompt

import (
	"errors"
	"strings"
	"testing"
)

// A recovery key or a confirmation code is never given to the helper: Show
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

// The kind of a dialog is mapped explicitly, and a kind the helper has no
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
