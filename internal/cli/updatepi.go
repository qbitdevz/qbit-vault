package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"time"

	"github.com/qbitdevz/qbit-vault/internal/hosts/pi"
	"github.com/qbitdevz/qbit-vault/internal/vault"
)

// The Pi extension travels with the binary (odd/tasks/update-notice.md S5):
// after the swap and the `sync`, `update` installs the extension version the
// NEW binary goes with, when the Pi host is registered. The install is a host
// program (`gentle-shell`, else `pi`) that fetches a pinned tag from GitHub;
// it runs only after the user confirmed `update` and never from an agent.

const msgPiGeneric = "install the matching Pi extension: see qbit-vault init"

// Waits of the extension step; tests shorten them.
var (
	piTimeout   = 5 * time.Minute
	versionWait = 10 * time.Second
	// pipeWaitDelay is how long a child that outlived its timeout may keep the
	// output pipe open before Run gives up on it (exec.Cmd.WaitDelay).
	pipeWaitDelay = 2 * time.Second
)

// piRegistered reports whether the Pi host is registered in this vault home.
// state.json is read (not the vault); a missing or damaged one says no.
func (g *globals) piRegistered() bool {
	if _, err := os.Stat(filepath.Join(g.Home(), "state.json")); err != nil {
		return false
	}
	hosts, err := vault.ReadHosts(g.Home())
	if err != nil {
		return false
	}
	_, ok := hosts[pi.Name]
	return ok
}

// updateInstallsPi reports whether this `update` installs the Pi extension: the
// Pi host is registered and QBIT_VAULT_NO_SYNC=1 is not set.
func (g *globals) updateInstallsPi() bool {
	return g.piRegistered() && g.getenv(envNoSync) != "1"
}

// newBinaryPiVersion asks the binary just installed which extension version it
// goes with (`--json version`, field pi_extension). Not a JSON answer, a
// missing or non-string field, or anything pi.ExtensionInstall refuses is
// "unknown": the old binary's own version is never used instead.
func newBinaryPiVersion(ctx context.Context, target string) (string, bool) {
	ctx, cancel := context.WithTimeout(ctx, versionWait)
	defer cancel()
	var out bytes.Buffer
	c := exec.CommandContext(ctx, target, "--json", "version")
	c.Stdout = &limitedWriter{w: &out, left: maxSyncOutput}
	c.WaitDelay = pipeWaitDelay
	if c.Run() != nil {
		return "", false
	}
	var v struct {
		PiExtension string `json:"pi_extension"`
	}
	if json.Unmarshal(out.Bytes(), &v) != nil {
		return "", false
	}
	if _, _, ok := pi.ExtensionInstall(v.PiExtension, true); !ok {
		return "", false
	}
	return v.PiExtension, true
}

// piInstallBody is the extension step as `update --json` reports it
// (pi_extension_install): Installed is the version that was installed; Command
// is the exact command to run by hand when the install failed. Both empty (an
// empty object) means no command could be named: the new binary reported no
// valid extension version, or QBIT_VAULT_NO_SYNC=1 skipped the step.
type piInstallBody struct {
	Installed string `json:"installed,omitempty"`
	Command   string `json:"command,omitempty"`
}

// installPiExtension runs the extension install of the new binary. A failure
// never fails the update: stderr gets the exact command to run by hand, and
// the result carries it too.
func installPiExtension(ctx context.Context, target string, stderr io.Writer) piInstallBody {
	version, ok := newBinaryPiVersion(ctx, target)
	if !ok {
		fmt.Fprintln(stderr, msgPiGeneric)
		return piInstallBody{}
	}
	return runPiInstaller(ctx, version, stderr)
}

// runPiInstaller runs the install command for a validated extension version:
// the host program found on PATH (`gentle-shell`, else `pi`; on Windows an npm
// shim such as gentle-shell.cmd is found through PATHEXT). It is separate from
// installPiExtension so a test can drive the installer with a given version,
// without a new binary that answers `--json version`.
func runPiInstaller(ctx context.Context, version string, stderr io.Writer) piInstallBody {
	path, err := exec.LookPath("gentle-shell")
	gentle := err == nil
	if !gentle {
		path, err = exec.LookPath("pi")
	}
	// With neither program installed the user is shown the Gentle Shell form.
	prog, args, _ := pi.ExtensionInstall(version, gentle || err != nil)
	shown := prog + " " + strings.Join(args, " ")
	if err == nil {
		ctx, cancel := context.WithTimeout(ctx, piTimeout)
		defer cancel()
		c := exec.CommandContext(ctx, path, args...) // stdin is the null device: it cannot ask anything
		// The output is not used. Leaving Stdout and Stderr nil gives the child the
		// null device, not a pipe: there is no copying goroutine to share a writer,
		// and a background child it leaves behind holds no pipe, so a successful
		// install is not reported as failed when Run waits.
		c.WaitDelay = pipeWaitDelay
		err = c.Run()
	}
	if err != nil {
		fmt.Fprintln(stderr, "the Pi extension could not be installed; run: "+shown)
		return piInstallBody{Command: shown}
	}
	return piInstallBody{Installed: version}
}
