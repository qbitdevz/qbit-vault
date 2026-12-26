package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/exitcode"
)

// Tests of the Pi extension install `update` runs (odd/tasks/update-notice.md
// S5). The installers are fake scripts on PATH; the "new binary" is a script
// that answers `--json version` like the real one.

const (
	piHostState = `{"format":"qbit-vault-state/1","vault_id":"0f8fad5b-d9cb-469f-a165-70867728950e","writes":0,"hosts":{"pi":{"registered_at":"2026-12-26T00:00:00Z","registered":["mcp"],"receipts":{}}}}`
	piSource    = "git:github.com/qbitdevz/qbit-vault@pi-v0.2.8"
	piCmd       = "gentle-shell -- install " + piSource
	piCmdPlain  = "pi install " + piSource
	piPlainQ    = "Update QBit Vault v1.0.0 to v1.1.0?"
	piQ         = "Update QBit Vault v1.0.0 to v1.1.0 and its Pi extension?"
	piFailed    = "the Pi extension could not be installed; run: "
	piGeneric   = "install the matching Pi extension: see qbit-vault init\n"
)

func skipNoShell(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the fake installers are shell scripts")
	}
}

// newBinaryAnswering makes the downloaded binary a script that prints body for `version`.
func (w *updWorld) newBinaryAnswering(body string) {
	w.setArchive("qbit-vault_linux_amd64.tar.gz", updTarGz(w.t, "qbit-vault", "#!/bin/sh\necho '"+body+"'\n"))
}

func (w *updWorld) withPiHost() {
	w.t.Helper()
	os.MkdirAll(w.home, 0o700)
	if err := os.WriteFile(filepath.Join(w.home, "state.json"), []byte(piHostState), 0o600); err != nil {
		w.t.Fatal(err)
	}
}

// fakeInstallers puts one script per name (name -> exit status) alone on PATH
// and returns the file their invocations are appended to, one line each.
func fakeInstallers(t *testing.T, installers map[string]int) string {
	t.Helper()
	skipNoShell(t)
	bin, log := t.TempDir(), filepath.Join(t.TempDir(), "calls.log")
	for name, status := range installers {
		script := "#!/bin/sh\necho \"" + name + " $*\" >> '" + log + "'\nexit " + string(rune('0'+status)) + "\n"
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin)
	return log
}

func calls(t *testing.T, log string) string {
	t.Helper()
	b, _ := os.ReadFile(log)
	return string(b)
}

const newVersionOK = `{"ok":true,"version":"v1.1.0","commit":"abc","go":"go","os":"linux","arch":"amd64","pi_extension":"0.2.8"}`

func piWorld(t *testing.T) *updWorld {
	t.Helper()
	skipNoShell(t)
	w := newUpdWorld(t, "v1.0.0", "v1.1.0")
	w.withPiHost()
	w.newBinaryAnswering(newVersionOK)
	return w
}

// S5: with the Pi host registered, the confirm names the extension and, after
// the swap, the new binary's extension version is installed through Gentle Shell.
func TestUpdateInstallsThePiExtensionWithGentleShell(t *testing.T) {
	w := piWorld(t)
	log := fakeInstallers(t, map[string]int{"gentle-shell": 0, "pi": 0})
	f := withBackend(t, answers(yes()))
	code, out, errs := w.run()
	want := updDoneLine + "installed the Pi extension 0.2.8\n"
	if code != exitcode.OK || out != want || errs != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	if len(f.Calls) != 1 || f.Calls[0].Q != piQ {
		t.Fatalf("prompt calls: %+v", f.Calls)
	}
	if got := calls(t, log); got != piCmd+"\n" {
		t.Fatalf("installer calls: %q", got)
	}
	if !strings.HasPrefix(w.binary(), "#!/bin/sh") {
		t.Fatal("binary not replaced")
	}
}

func TestUpdateInstallsThePiExtensionWithPiWhenThereIsNoGentleShell(t *testing.T) {
	w := piWorld(t)
	log := fakeInstallers(t, map[string]int{"pi": 0})
	withBackend(t, answers(yes()))
	code, out, errs := w.run()
	if code != exitcode.OK || out != updDoneLine+"installed the Pi extension 0.2.8\n" || errs != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	if got := calls(t, log); got != piCmdPlain+"\n" {
		t.Fatalf("installer calls: %q", got)
	}
}

// S5: the output of sync stays where it was and the extension line follows it.
func TestUpdatePiLineFollowsWhatSyncPrinted(t *testing.T) {
	w := piWorld(t)
	w.syncText = updSyncText
	fakeInstallers(t, map[string]int{"gentle-shell": 0})
	withBackend(t, answers(yes()))
	_, out, _ := w.run()
	if out != updDoneLine+updSyncText+"installed the Pi extension 0.2.8\n" {
		t.Fatalf("out=%q", out)
	}
}

// S5: a failing installer does not fail the update: the exact command is printed.
func TestUpdatePiInstallFailureKeepsTheUpdateAndPrintsTheCommand(t *testing.T) {
	w := piWorld(t)
	log := fakeInstallers(t, map[string]int{"gentle-shell": 1, "pi": 0})
	withBackend(t, answers(yes()))
	code, out, errs := w.run()
	if code != exitcode.OK || out != updDoneLine || errs != piFailed+piCmd+"\n" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	if calls(t, log) != piCmd+"\n" || !strings.HasPrefix(w.binary(), "#!/bin/sh") {
		t.Fatalf("calls %q; the binary stays updated", calls(t, log))
	}
}

func TestUpdatePiInstallFailureWithPlainPiNamesPi(t *testing.T) {
	w := piWorld(t)
	fakeInstallers(t, map[string]int{"pi": 1})
	withBackend(t, answers(yes()))
	code, _, errs := w.run()
	if code != exitcode.OK || errs != piFailed+piCmdPlain+"\n" {
		t.Fatalf("code=%d err=%q", code, errs)
	}
}

func TestUpdatePiInstallerMissingPrintsTheCommand(t *testing.T) {
	w := piWorld(t)
	log := fakeInstallers(t, map[string]int{})
	withBackend(t, answers(yes()))
	code, out, errs := w.run()
	if code != exitcode.OK || out != updDoneLine || errs != piFailed+piCmd+"\n" || calls(t, log) != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
}

// S5: with no Pi host registered the dialog and the behavior are unchanged.
func TestUpdateWithoutAPiHostIsUnchanged(t *testing.T) {
	skipNoShell(t)
	w := newUpdWorld(t, "v1.0.0", "v1.1.0")
	w.withVault() // state.json "{}": the vault exists, no host
	log := fakeInstallers(t, map[string]int{"gentle-shell": 0, "pi": 0})
	f := withBackend(t, answers(yes()))
	code, out, errs := w.run()
	if code != exitcode.OK || out != updDoneLine || errs != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	if f.Calls[0].Q != piPlainQ || calls(t, log) != "" || w.binary() != updNew {
		t.Fatalf("q=%q installer calls=%q", f.Calls[0].Q, calls(t, log))
	}
}

// A host record of another host (Claude Code) does not bring the extension in.
func TestUpdateWithAnotherHostOnlyIsUnchanged(t *testing.T) {
	skipNoShell(t)
	w := newUpdWorld(t, "v1.0.0", "v1.1.0")
	os.MkdirAll(w.home, 0o700)
	os.WriteFile(filepath.Join(w.home, "state.json"), []byte(strings.Replace(piHostState, `"pi"`, `"claude"`, 1)), 0o600)
	log := fakeInstallers(t, map[string]int{"gentle-shell": 0})
	f := withBackend(t, answers(yes()))
	if code, _, errs := w.run(); code != exitcode.OK || errs != "" {
		t.Fatalf("code=%d err=%q", code, errs)
	}
	if f.Calls[0].Q != piPlainQ || calls(t, log) != "" {
		t.Fatalf("q=%q calls=%q", f.Calls[0].Q, calls(t, log))
	}
}

// S5: QBIT_VAULT_NO_SYNC=1 also skips the extension (and the dialog does not promise it).
func TestUpdateNoSyncSkipsThePiExtension(t *testing.T) {
	w := piWorld(t)
	w.env["QBIT_VAULT_NO_SYNC"] = "1"
	log := fakeInstallers(t, map[string]int{"gentle-shell": 0})
	f := withBackend(t, answers(yes()))
	code, out, errs := w.run()
	if code != exitcode.OK || out != updDoneLine {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	if f.Calls[0].Q != piPlainQ || calls(t, log) != "" || !strings.Contains(errs, "QBIT_VAULT_NO_SYNC=1") {
		t.Fatalf("q=%q calls=%q err=%q", f.Calls[0].Q, calls(t, log), errs)
	}
}

func TestUpdateDeclinedRunsNoInstaller(t *testing.T) {
	w := piWorld(t)
	log := fakeInstallers(t, map[string]int{"gentle-shell": 0})
	withBackend(t, answers(no()))
	if code, out, errs := w.run(); code != exitcode.Failure || out != "" || errs != msgCancelled {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	if calls(t, log) != "" || w.binary() != updOld {
		t.Fatal("a decline must change nothing")
	}
}

// If the new binary does not say its extension version, nothing is installed
// and the generic instruction is printed: the old binary's version is never used.
func TestUpdatePiVersionMissingFromTheNewBinary(t *testing.T) {
	for name, body := range map[string]string{
		"no field":       `{"ok":true,"version":"v1.1.0"}`,
		"not json":       `not json`,
		"unsafe value":   `{"ok":true,"pi_extension":"0.2.8; touch x"}`,
		"flag-looking":   `{"ok":true,"pi_extension":"--force"}`,
		"empty":          `{"ok":true,"pi_extension":""}`,
		"not a string":   `{"ok":true,"pi_extension":8}`,
		"path-ish value": `{"ok":true,"pi_extension":"../0.2.8"}`,
	} {
		t.Run(name, func(t *testing.T) {
			w := piWorld(t)
			w.newBinaryAnswering(body)
			log := fakeInstallers(t, map[string]int{"gentle-shell": 0, "pi": 0})
			withBackend(t, answers(yes()))
			code, out, errs := w.run()
			if code != exitcode.OK || out != updDoneLine || errs != piGeneric || calls(t, log) != "" {
				t.Fatalf("code=%d out=%q err=%q calls=%q", code, out, errs, calls(t, log))
			}
		})
	}
}

// --json keeps one object; it carries the installed extension version.
func TestUpdateJSONNamesTheInstalledPiExtension(t *testing.T) {
	w := piWorld(t)
	fakeInstallers(t, map[string]int{"gentle-shell": 0})
	withBackend(t, answers(yes()))
	code, out, errs := w.run("--json")
	want := `{"ok":true,"current":"v1.0.0","latest":"v1.1.0","update_available":true,"updated":true,"pi_extension":"0.2.8"}` + "\n"
	if code != exitcode.OK || out != want || errs != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
}

// The installer gets no terminal input and cannot be asked anything.
func TestUpdatePiInstallerDoesNotInheritStdin(t *testing.T) {
	w := piWorld(t)
	bin := t.TempDir()
	marker := filepath.Join(t.TempDir(), "stdin")
	script := "#!/bin/sh\nif [ -t 0 ]; then echo tty > '" + marker + "'; else echo none > '" + marker + "'; fi\n"
	os.WriteFile(filepath.Join(bin, "gentle-shell"), []byte(script), 0o755)
	t.Setenv("PATH", bin)
	withBackend(t, answers(yes()))
	if code, _, errs := w.run(); code != exitcode.OK {
		t.Fatalf("code=%d err=%q", code, errs)
	}
	if b, _ := os.ReadFile(marker); string(b) != "none\n" {
		t.Fatalf("installer stdin: %q", b)
	}
}
