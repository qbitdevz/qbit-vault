package cli

import (
	"bytes"
	"context"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// S8.3 (odd/tasks/update-notice.md): on Windows an npm-installed Gentle Shell
// is `gentle-shell.cmd`. These tests run only on Windows (CI windows-latest);
// elsewhere they skip. The full `update` flow cannot run there in the tests
// (the fake new binary is a shell script), so they drive runPiInstaller, the
// installer step, with a given version.

const piCmdArgs = "-- install " + piSource

// fakeGentleShellCmd puts a gentle-shell.cmd first on PATH that appends its
// arguments to the returned log and exits with status.
func fakeGentleShellCmd(t *testing.T, status int) (log string) {
	t.Helper()
	if runtime.GOOS != "windows" {
		t.Skip("gentle-shell.cmd is a Windows npm shim")
	}
	bin := t.TempDir()
	log = filepath.Join(t.TempDir(), "calls.log")
	script := "@echo off\r\n>>\"" + log + "\" echo %*\r\nexit /b " + string(rune('0'+status)) + "\r\n"
	if err := os.WriteFile(filepath.Join(bin, "gentle-shell.cmd"), []byte(script), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("PATH", bin+string(os.PathListSeparator)+os.Getenv("PATH"))
	return log
}

func cmdCalls(t *testing.T, log string) []string {
	t.Helper()
	b, _ := os.ReadFile(log)
	var out []string
	for _, l := range strings.Split(string(b), "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

// runDirect reports exactly what Go does with the same program and arguments,
// for the failure message when the .cmd was not run (BatBadBut checks).
func runDirect(t *testing.T) string {
	t.Helper()
	path, err := exec.LookPath("gentle-shell")
	if err != nil {
		return "LookPath(gentle-shell): " + err.Error()
	}
	c := exec.Command(path, "--", "install", piSource)
	if err := c.Run(); err != nil {
		return "exec " + path + ": " + err.Error()
	}
	return "exec " + path + ": ran"
}

func TestWindowsPiInstallerRunsGentleShellCmdWithTheExactArguments(t *testing.T) {
	log := fakeGentleShellCmd(t, 0)
	var stderr bytes.Buffer
	got := runPiInstaller(context.Background(), "0.2.8", &stderr)
	if got != (piInstallBody{Installed: "0.2.8"}) || stderr.Len() != 0 {
		t.Fatalf("result %+v, stderr %q; %s", got, stderr.String(), runDirect(t))
	}
	if c := cmdCalls(t, log); len(c) != 1 || c[0] != piCmdArgs {
		t.Fatalf("gentle-shell.cmd got %q, want exactly [%q]", c, piCmdArgs)
	}
}

func TestWindowsPiInstallerFailureOfGentleShellCmdPrintsTheExactCommand(t *testing.T) {
	log := fakeGentleShellCmd(t, 1)
	var stderr bytes.Buffer
	got := runPiInstaller(context.Background(), "0.2.8", &stderr)
	if got != (piInstallBody{Command: piCmd}) {
		t.Fatalf("result %+v", got)
	}
	if want := piFailed + piCmd + "\n"; stderr.String() != want {
		t.Fatalf("stderr %q, want %q", stderr.String(), want)
	}
	// The failure is the .cmd's exit 1, not Go refusing to run it.
	if c := cmdCalls(t, log); len(c) != 1 || c[0] != piCmdArgs {
		t.Fatalf("gentle-shell.cmd got %q, want exactly [%q]; %s", c, piCmdArgs, runDirect(t))
	}
}
