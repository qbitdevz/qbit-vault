//go:build linux || darwin

package prompt

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The real stat and symlink resolution, on a file of the test's own user: a
// helper this user owns is never safe, a link to it is resolved first, and a
// missing file is simply absent.
func TestRealFileSystemFacts(t *testing.T) {
	if os.Getuid() == 0 {
		t.Skip("the files of root are root's: nothing to refuse")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "real")
	if err := os.WriteFile(target, []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	link := filepath.Join(dir, "link")
	if err := os.Symlink(target, link); err != nil {
		t.Fatal(err)
	}
	old := helperPaths
	t.Cleanup(func() { helperPaths = old })
	e := systemEnv(func(string) string { return "" })
	e.GOOS = "linux"

	helperPaths = []string{filepath.Join(dir, "missing")}
	if p := probeHelper(e); p.state != helperAbsent {
		t.Fatalf("missing: %+v", p)
	}
	for _, p := range []string{target, link} {
		helperPaths = []string{p}
		got := probeHelper(e)
		if got.state != helperUnsafe || !strings.Contains(got.reason, "owned by uid") || !strings.Contains(got.reason, target) {
			t.Fatalf("%s: %+v", p, got)
		}
	}
	// A file that is not executable is refused before its owner is looked at.
	if err := os.Chmod(target, 0o644); err != nil {
		t.Fatal(err)
	}
	helperPaths = []string{target}
	if got := probeHelper(e); got.state != helperUnsafe || !strings.Contains(got.reason, "not executable") {
		t.Fatalf("not executable: %+v", got)
	}
}
