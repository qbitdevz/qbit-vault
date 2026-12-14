package cli

import (
	"errors"
	"strings"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/exitcode"
	"github.com/qbitdevz/qbit-vault/internal/prompt"
)

// The prompt line depends on the machine running the tests (a Windows box
// has a native dialog), so every test starts from the terminal backend.
func init() {
	describePrompt = func(*globals) (string, error) { return "tty", nil }
	missingDialogHelper = func(*globals) bool { return false }
	helperProblem = func(*globals) string { return "" }
}

// A Linux desktop with no zenity or kdialog: doctor says how to get dialogs,
// as information (exit 0), and init says it under its first line.
func TestDoctorAndInitSayToInstallZenityOnADesktopWithoutDialogs(t *testing.T) {
	old := missingDialogHelper
	t.Cleanup(func() { missingDialogHelper = old })
	missingDialogHelper = func(*globals) bool { return true }
	w := newWorld(t)
	code, out, errs := w.run("", "doctor")
	want := "ok    prompt       tty (" + prompt.HelperHint + ")\n"
	if code != exitcode.OK || errs != "" || !strings.Contains(out, want) {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	_, out, _ = w.run("", "--json", "doctor")
	if !strings.Contains(out, `{"name":"prompt","status":"ok","detail":"tty (`+prompt.HelperHint+`)"}`) {
		t.Fatalf("json: %q", out)
	}
	fresh := newBareWorld(t)
	code, out, _ = fresh.run("", "init")
	if code != exitcode.OK || !strings.Contains(out, "\nhint: "+prompt.HelperHint+"\n") {
		t.Fatalf("init code=%d out=%q", code, out)
	}
	noFixtures(t, "output", out)
}

// The hint only decorates the terminal: a native backend keeps its name and
// a forced backend that cannot run stays a warning.
func TestDoctorHintLeavesOtherPromptLinesAlone(t *testing.T) {
	oldHelper, oldDescribe := missingDialogHelper, describePrompt
	t.Cleanup(func() { missingDialogHelper, describePrompt = oldHelper, oldDescribe })
	missingDialogHelper = func(*globals) bool { return true }
	w := newWorld(t)

	describePrompt = func(*globals) (string, error) { return "zenity", nil }
	code, out, _ := w.run("", "doctor")
	if code != exitcode.OK || !strings.Contains(out, "ok    prompt       zenity\n") || strings.Contains(out, "install zenity") {
		t.Fatalf("native: code=%d out=%q", code, out)
	}

	describePrompt = func(*globals) (string, error) {
		return "", errors.New("prompt backend zenity is unavailable: zenity not found")
	}
	code, out, _ = w.run("", "doctor")
	if code != exitcode.Failure || doctorStatus(out, "prompt") != "warn" || strings.Contains(out, "install zenity") {
		t.Fatalf("forced: code=%d out=%q", code, out)
	}
}

// A terminal user with dialogs, or with no desktop at all, sees no hint.
func TestInitSaysNothingAboutDialogsWhenTheyWork(t *testing.T) {
	fresh := newBareWorld(t)
	code, out, _ := fresh.run("", "init")
	if code != exitcode.OK || strings.Contains(out, "zenity") {
		t.Fatalf("init code=%d out=%q", code, out)
	}
}

func TestDoctorNamesThePromptBackend(t *testing.T) {
	w := newWorld(t)
	old := describePrompt
	t.Cleanup(func() { describePrompt = old })
	describePrompt = func(*globals) (string, error) { return "powershell (WSL)", nil }
	code, out, errs := w.run("", "doctor")
	if code != exitcode.OK || errs != "" || doctorStatus(out, "prompt") != "ok" ||
		!strings.Contains(out, "ok    prompt       powershell (WSL)\n") {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	_, out, _ = w.run("", "--json", "doctor")
	if !strings.Contains(out, `{"name":"prompt","status":"ok","detail":"powershell (WSL)"}`) {
		t.Fatalf("json: %q", out)
	}
}

func TestDoctorWarnsWhenTheNamedPromptBackendCannotRun(t *testing.T) {
	w := newWorld(t)
	old := describePrompt
	t.Cleanup(func() { describePrompt = old })
	describePrompt = func(*globals) (string, error) {
		return "", errors.New("prompt backend zenity is unavailable: zenity not found")
	}
	code, out, _ := w.run("", "doctor")
	if code != exitcode.Failure || doctorStatus(out, "prompt") != "warn" {
		t.Fatalf("code=%d out=%q", code, out)
	}
}

// The terminal backend is shown too (issue #119); TestDoctorShowsTheTerminalPromptBackend
// pins its line.

// S6: a prompt helper that is installed but unsafe is not used, and doctor
// says so as a warning of its own; the prompt line keeps naming the backend
// that answers. Machines without a helper see no extra line.
func TestDoctorWarnsOfAnUnsafePromptHelper(t *testing.T) {
	old := helperProblem
	t.Cleanup(func() { helperProblem = old })
	w := newWorld(t)

	helperProblem = func(*globals) string { return "" }
	code, out, _ := w.run("", "doctor")
	if code != exitcode.OK || strings.Contains(out, "prompt.helper") {
		t.Fatalf("no helper: code=%d out=%q", code, out)
	}

	const problem = "helper /usr/local/libexec/qbit-vault/prompt-helper is not used: /usr/local/libexec/qbit-vault/prompt-helper is owned by uid 1000, not root"
	helperProblem = func(*globals) string { return problem }
	code, out, _ = w.run("", "doctor")
	if code != exitcode.Failure || doctorStatus(out, "prompt.helper") != "warn" || !strings.Contains(out, problem+"\n") ||
		!strings.Contains(out, "ok    prompt ") {
		t.Fatalf("unsafe: code=%d out=%q", code, out)
	}
	_, out, _ = w.run("", "--json", "doctor")
	if !strings.Contains(out, `{"name":"prompt.helper","status":"warn","detail":"`+problem+`"}`) {
		t.Fatalf("json: %q", out)
	}
}

// A usable helper is named with its path on the prompt line.
func TestDoctorNamesThePromptHelper(t *testing.T) {
	old := describePrompt
	t.Cleanup(func() { describePrompt = old })
	describePrompt = func(*globals) (string, error) { return "helper (/usr/local/libexec/qbit-vault/prompt-helper)", nil }
	w := newWorld(t)
	code, out, _ := w.run("", "doctor")
	if code != exitcode.OK || !strings.Contains(out, "ok    prompt       helper (/usr/local/libexec/qbit-vault/prompt-helper)\n") {
		t.Fatalf("code=%d out=%q", code, out)
	}
}
