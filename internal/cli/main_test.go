package cli

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/keychain"

	"github.com/qbitdevz/qbit-vault/internal/prompt"
	"github.com/qbitdevz/qbit-vault/internal/vault"
)

// hostDirVars relocate a host's config dir away from the user home.
var hostDirVars = []string{"PI_CODING_AGENT_DIR", "CLAUDE_CONFIG_DIR", "CODEX_HOME"}

// TestMain swaps the OS keychain for an in-memory mock (keychain.MockInit) so no test
// can reach the real one. When envChild is set the test binary is the child
// process of an exec test instead (see exechelper_test.go).
func TestMain(m *testing.M) {
	if mode := os.Getenv(envChild); mode != "" {
		childMain(mode)
	}
	keychain.MockInit()
	if os.Getenv(envOnceChild) != "" {
		onceChildMain() // a process of TestUnlockDialogOnceAcrossProcesses; never returns
	}
	// No test may see the real user home: host adapters edit files such as
	// ~/.claude.json there. Every test of this binary gets a throwaway one.
	home, err := os.MkdirTemp("", "qbv-test-home")
	if err != nil {
		panic("cannot create a throwaway user home")
	}
	// Tests that run the go command (go build, go test) must keep the real
	// module and build caches: under the throwaway home, go would download
	// every module again and leave a read-only module cache that RemoveAll
	// cannot delete.
	pinGoDirs()
	for _, k := range []string{"USERPROFILE", "HOME"} {
		if err := os.Setenv(k, home); err != nil {
			panic("cannot isolate the user home")
		}
	}
	// A host config dir override would bypass the throwaway home.
	for _, k := range hostDirVars {
		if err := os.Unsetenv(k); err != nil {
			panic("cannot clear a host config override")
		}
	}
	// No test may reach a real terminal: by default there is none. Tests that
	// need one install a fake with withBackend or asTerminal.
	newPrompt = func(*globals) (prompt.Backend, error) { return nil, prompt.ErrNoTerminal }
	// Isolate repository discovery from any checkout that contains %TEMP%.
	if tmp, err := filepath.EvalSymlinks(os.TempDir()); err == nil {
		vault.SetWalkStopForTesting(tmp)
	}
	code := m.Run()
	if host := guardTripped.Load(); host != nil {
		// execute recovers panics into exit 1, so a test that ignores the exit code
		// would not fail on the guard alone: the whole run fails here instead.
		fmt.Fprintln(os.Stderr, "test guard: a test made a request to a non-loopback host:", *host)
		code = 1
	}
	removeAllWritable(home)
	os.Exit(code)
}

// pinGoDirs sets GOPATH, GOMODCACHE and GOCACHE to where the go command finds
// them under the real user home, unless they are set already.
func pinGoDirs() {
	if os.Getenv("GOPATH") == "" {
		if h, err := os.UserHomeDir(); err == nil {
			_ = os.Setenv("GOPATH", filepath.Join(h, "go"))
		}
	}
	if os.Getenv("GOMODCACHE") == "" {
		gopath := filepath.SplitList(os.Getenv("GOPATH"))
		if len(gopath) > 0 && gopath[0] != "" {
			_ = os.Setenv("GOMODCACHE", filepath.Join(gopath[0], "pkg", "mod"))
		}
	}
	if os.Getenv("GOCACHE") == "" {
		if c, err := os.UserCacheDir(); err == nil {
			_ = os.Setenv("GOCACHE", filepath.Join(c, "go-build"))
		}
	}
}

// removeAllWritable deletes dir even when it holds read-only directories (a
// go module cache does).
func removeAllWritable(dir string) {
	_ = filepath.WalkDir(dir, func(p string, d os.DirEntry, err error) error {
		if err == nil && d.IsDir() {
			_ = os.Chmod(p, 0o700)
		}
		return nil
	})
	_ = os.RemoveAll(dir)
}
