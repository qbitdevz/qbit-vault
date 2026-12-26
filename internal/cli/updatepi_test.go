package cli

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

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
	w.setArchive("qbit-vault_linux_amd64.tar.gz", updTarGz(w.t, "qbit-vault", "#!/bin/sh\nprintf '%s\\n' '"+body+"'\n"))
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
	want := `{"ok":true,"current":"v1.0.0","latest":"v1.1.0","update_available":true,"updated":true,"pi_extension":"0.2.8","pi_extension_install":{"installed":"0.2.8"}}` + "\n"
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

// installerScript puts one script named name, with the given body, alone on PATH.
func installerScript(t *testing.T, name, body string) {
	t.Helper()
	skipNoShell(t)
	bin := t.TempDir()
	if err := os.WriteFile(filepath.Join(bin, name), []byte("#!/bin/sh\n"+body), 0o755); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin)
}

// shortPiTimeouts makes the installer and `version` waits short for a test.
func shortPiTimeouts(t *testing.T) {
	t.Helper()
	oldP, oldV, oldD := piTimeout, versionWait, pipeWaitDelay
	piTimeout, versionWait, pipeWaitDelay = 300*time.Millisecond, 300*time.Millisecond, 300*time.Millisecond
	t.Cleanup(func() { piTimeout, versionWait, pipeWaitDelay = oldP, oldV, oldD })
}

// An installer that writes on both streams must not race with itself: the
// output is dropped, and the two copies never share a writer (go test -race).
func TestUpdatePiInstallerWritingOnBothStreamsIsRaceFree(t *testing.T) {
	w := piWorld(t)
	installerScript(t, "gentle-shell", `i=0
while [ $i -lt 400 ]; do
  echo "out $i"
  echo "err $i" >&2
  i=$((i+1))
done
`)
	withBackend(t, answers(yes()))
	code, out, errs := w.run()
	if code != exitcode.OK || out != updDoneLine+"installed the Pi extension 0.2.8\n" || errs != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
}

// A grandchild that keeps the installer's pipe open cannot keep `update`
// waiting past the installer's timeout.
func TestUpdatePiInstallerLeavingAChildOnThePipeDoesNotHang(t *testing.T) {
	w := piWorld(t)
	shortPiTimeouts(t)
	installerScript(t, "gentle-shell", "/bin/sleep 5 &\n/bin/sleep 5\n")
	withBackend(t, answers(yes()))
	start := time.Now()
	code, out, errs := w.run()
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("update waited %v for an installer that outlived its timeout", took)
	}
	if code != exitcode.OK || out != updDoneLine || errs != piFailed+piCmd+"\n" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
}

// The same for the new binary's `--json version`: a hung one is "unknown".
func TestUpdatePiNewBinaryLeavingAChildOnThePipeDoesNotHang(t *testing.T) {
	w := piWorld(t)
	shortPiTimeouts(t)
	w.setArchive("qbit-vault_linux_amd64.tar.gz", updTarGz(t, "qbit-vault", "#!/bin/sh\n/bin/sleep 5 &\n/bin/sleep 5\n"))
	log := fakeInstallers(t, map[string]int{"gentle-shell": 0})
	withBackend(t, answers(yes()))
	start := time.Now()
	code, out, errs := w.run()
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("update waited %v for a version call that outlived its timeout", took)
	}
	if code != exitcode.OK || out != updDoneLine || errs != piGeneric || calls(t, log) != "" {
		t.Fatalf("code=%d out=%q err=%q calls=%q", code, out, errs, calls(t, log))
	}
}

// The new binary's version answer is not trusted: whatever is not a plain
// semantic version installs nothing and gets the generic hint.
func TestUpdatePiVersionInjectionRefused(t *testing.T) {
	for name, value := range map[string]string{
		"newline then a flag": `"0.2.8\n--upload-pack=x"`,
		"leading v":           `"v0.2.8"`,
		"second source":       `"0.2.8 git:github.com/evil/x"`,
		"non-ASCII digit":     `"٠.2.8"`,
		"fragment":            `"0.2.8#x"`,
		"at sign":             `"0.2.8@evil"`,
		"leading zero":        `"01.2.8"`,
		"an array":            `["0.2.8"]`,
		"null":                `null`,
	} {
		t.Run(name, func(t *testing.T) {
			w := piWorld(t)
			w.newBinaryAnswering(`{"ok":true,"version":"v1.1.0","pi_extension":` + value + `}`)
			log := fakeInstallers(t, map[string]int{"gentle-shell": 0, "pi": 0})
			withBackend(t, answers(yes()))
			code, out, errs := w.run()
			if code != exitcode.OK || out != updDoneLine || errs != piGeneric || calls(t, log) != "" {
				t.Fatalf("code=%d out=%q err=%q calls=%q", code, out, errs, calls(t, log))
			}
		})
	}
}

// piNoticeLine is what the real `sync` prints under a registered Pi host.
const piNoticeLine = "  Pi extension (optional, run it yourself): gentle-shell -- install " + piSource

// A "new binary" whose `version` and `sync` behave like the real ones as far
// as this matters: sync prints its Pi suggestion unless QBIT_VAULT_SYNC_NO_PI_HINT=1.
const newBinaryWithSync = `#!/bin/sh
if [ "$2" = version ]; then
  printf '%s\n' '` + newVersionOK + `'
elif [ "$3" = sync ]; then
  echo "host pi: up to date"
  if [ "$QBIT_VAULT_SYNC_NO_PI_HINT" != 1 ]; then echo '` + piNoticeLine + `'; fi
fi
`

// S5: when update installs the extension itself, the sync it runs must not
// also tell the user to install it by hand, then say it was installed.
func TestUpdateDoesNotSuggestTheExtensionItInstalls(t *testing.T) {
	w := piWorld(t)
	updateResync = resyncWithNewBinary // the real step, against the script
	w.setArchive("qbit-vault_linux_amd64.tar.gz", updTarGz(t, "qbit-vault", newBinaryWithSync))
	log := fakeInstallers(t, map[string]int{"gentle-shell": 0})
	withBackend(t, answers(yes()))
	code, out, errs := w.run()
	want := updDoneLine + "host pi: up to date\n" + "installed the Pi extension 0.2.8\n"
	if code != exitcode.OK || out != want || errs != "" {
		t.Fatalf("code=%d out=%q want=%q err=%q", code, out, want, errs)
	}
	if strings.Contains(out, "run it yourself") || calls(t, log) != piCmd+"\n" {
		t.Fatalf("out=%q calls=%q", out, calls(t, log))
	}
}

// With QBIT_VAULT_NO_SYNC=1 no sync runs and no extension is installed, so the
// suggestion has nothing to hide behind: the variable is not passed on.
func TestUpdateSyncKeepsItsSuggestionWhenUpdateDoesNotInstallTheExtension(t *testing.T) {
	skipNoShell(t)
	w := newUpdWorld(t, "v1.0.0", "v1.1.0")
	w.withVault() // a vault with no Pi host: update installs no extension
	updateResync = resyncWithNewBinary
	w.setArchive("qbit-vault_linux_amd64.tar.gz", updTarGz(t, "qbit-vault", newBinaryWithSync))
	fakeInstallers(t, map[string]int{})
	withBackend(t, answers(yes()))
	code, out, errs := w.run()
	want := updDoneLine + "host pi: up to date\n" + piNoticeLine + "\n"
	if code != exitcode.OK || out != want || errs != "" {
		t.Fatalf("code=%d out=%q want=%q err=%q", code, out, want, errs)
	}
}

// S6: `update --json` reports the extension step, so Gentle Shell (which only
// reads that object) can show the user the exact command when it failed.
const jsonHead = `{"ok":true,"current":"v1.0.0","latest":"v1.1.0","update_available":true,"updated":true`

func TestUpdateJSONReportsTheExtensionCommandWhenTheInstallFailed(t *testing.T) {
	for name, c := range map[string]struct {
		installers map[string]int
		want       string
	}{
		"gentle-shell failed": {map[string]int{"gentle-shell": 1, "pi": 0}, "gentle-shell -- install " + piSource},
		"plain pi failed":     {map[string]int{"pi": 1}, "pi install " + piSource},
		"no installer":        {map[string]int{}, "gentle-shell -- install " + piSource},
	} {
		t.Run(name, func(t *testing.T) {
			w := piWorld(t)
			fakeInstallers(t, c.installers)
			withBackend(t, answers(yes()))
			code, out, errs := w.run("--json")
			want := jsonHead + `,"pi_extension_install":{"command":"` + c.want + `"}}` + "\n"
			if code != exitcode.OK || out != want || !strings.HasPrefix(errs, piFailed) {
				t.Fatalf("code=%d out=%q want=%q err=%q", code, out, want, errs)
			}
		})
	}
}

// With no valid version to name (the new binary did not report one, or
// QBIT_VAULT_NO_SYNC=1 skipped the step) there is no command: an empty object.
func TestUpdateJSONHasNoCommandWhenNoneCanBeNamed(t *testing.T) {
	t.Run("version missing", func(t *testing.T) {
		w := piWorld(t)
		w.newBinaryAnswering(`{"ok":true,"pi_extension":"0.2.8; touch x"}`)
		log := fakeInstallers(t, map[string]int{"gentle-shell": 0})
		withBackend(t, answers(yes()))
		code, out, errs := w.run("--json")
		if code != exitcode.OK || out != jsonHead+`,"pi_extension_install":{}}`+"\n" || errs != piGeneric || calls(t, log) != "" {
			t.Fatalf("code=%d out=%q err=%q", code, out, errs)
		}
	})
	t.Run("no sync", func(t *testing.T) {
		w := piWorld(t)
		w.env["QBIT_VAULT_NO_SYNC"] = "1"
		fakeInstallers(t, map[string]int{"gentle-shell": 0})
		withBackend(t, answers(yes()))
		code, out, _ := w.run("--json")
		if code != exitcode.OK || out != jsonHead+`,"pi_extension_install":{}}`+"\n" {
			t.Fatalf("code=%d out=%q", code, out)
		}
	})
}

// PRESERVE: no Pi host registered, no field; a plain update keeps its object.
func TestUpdateJSONWithoutAPiHostHasNoExtensionField(t *testing.T) {
	skipNoShell(t)
	w := newUpdWorld(t, "v1.0.0", "v1.1.0")
	w.withVault()
	fakeInstallers(t, map[string]int{"gentle-shell": 0})
	withBackend(t, answers(yes()))
	code, out, errs := w.run("--json")
	if code != exitcode.OK || out != jsonHead+"}\n" || errs != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
}

// An installer that succeeds and leaves a background child behind installed
// the extension: its output goes nowhere, so the child holds no pipe and the
// install is not reported as failed (native review R3-waitdelay-success-exit).
func TestUpdatePiInstallerThatSucceedsLeavingAChildIsInstalled(t *testing.T) {
	w := piWorld(t)
	shortPiTimeouts(t)
	installerScript(t, "gentle-shell", "/bin/sleep 5 &\nexit 0\n")
	withBackend(t, answers(yes()))
	start := time.Now()
	code, out, errs := w.run()
	if took := time.Since(start); took > 3*time.Second {
		t.Fatalf("update waited %v for the installer's background child", took)
	}
	if code != exitcode.OK || out != updDoneLine+"installed the Pi extension 0.2.8\n" || errs != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
}
