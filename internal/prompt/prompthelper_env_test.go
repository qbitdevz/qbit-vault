//go:build linux || darwin

package prompt

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/prompt/i18n"
)

// The helper runs with a fixed environment, never the caller's: an agent that
// runs qbit-vault itself sets that environment, and BASH_ENV, PATH or
// LD_PRELOAD would decide what the helper executes (approve a grant, copy a
// typed value).
func TestHelperGetsAFixedEnvironment(t *testing.T) {
	dir := t.TempDir()
	trap := filepath.Join(dir, "be.sh")
	if err := os.WriteFile(trap, []byte("exit 0\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("BASH_ENV", trap)
	t.Setenv("PATH", dir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("QBV_TEST_PROBE", "TESTSECRET_env_probe")
	helper := filepath.Join(dir, "helper")
	if err := os.WriteFile(helper, []byte("#!/bin/sh\nenv\n"), 0o700); err != nil {
		t.Fatal(err)
	}
	c := helperTool{}.build(helper, confirmDialog(i18n.En, "Grant A?"))
	r, err := execRunner(context.Background(), c)
	if err != nil || r.Exit != 0 {
		t.Fatalf("exit=%d err=%v", r.Exit, err)
	}
	got := strings.Split(strings.TrimSpace(string(r.Stdout)), "\n")
	want := map[string]bool{}
	for _, kv := range helperEnv {
		want[kv] = true
	}
	for _, kv := range got {
		name, _, _ := strings.Cut(kv, "=")
		switch name {
		case "PWD", "SHLVL", "_", "OLDPWD": // set by the shell itself
			continue
		}
		if !want[kv] {
			t.Errorf("the helper saw %q from the caller", kv)
		}
	}
	if !strings.Contains(string(r.Stdout), "PATH=/usr/sbin:/usr/bin:/sbin:/bin\n") {
		t.Fatalf("PATH is not the fixed one: %q", r.Stdout)
	}
}
