//go:build linux || darwin

package prompt

import (
	"errors"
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
	dir := realTempDir(t)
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

// rootFacts is lstatFacts as if root owned everything and nobody but the owner
// could write, except what lies under a directory in mine, which a user owns.
func rootFacts(mine ...string) func(string) (fileFacts, error) {
	return func(p string) (fileFacts, error) {
		f, err := lstatFacts(p)
		if err != nil {
			return f, err
		}
		f.UID, f.Mode = 0, f.Mode&^0o022
		for _, m := range mine {
			if strings.HasPrefix(p, m) {
				f.UID = 1000
			}
		}
		return f, nil
	}
}

// chainTree is sys/libexec/qbit-vault/prompt-helper -> attacker/hop ->
// sys/opt/real-helper: a chain whose middle link lives in a directory
// somebody else can write.
func chainTree(t *testing.T) (a, att, realFile string) {
	t.Helper()
	root := realTempDir(t)
	sys := filepath.Join(root, "sys")
	att = filepath.Join(root, "attacker")
	for _, d := range []string{filepath.Join(sys, "libexec", "qbit-vault"), filepath.Join(sys, "opt"), att} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	realFile = filepath.Join(sys, "opt", "real-helper")
	if err := os.WriteFile(realFile, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	hop := filepath.Join(att, "hop")
	a = filepath.Join(sys, "libexec", "qbit-vault", "prompt-helper")
	if err := os.Symlink(realFile, hop); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(hop, a); err != nil {
		t.Fatal(err)
	}
	old := helperPaths
	helperPaths = []string{a}
	t.Cleanup(func() { helperPaths = old })
	return a, att, realFile
}

// S6: every link of a chain counts, not only the first and the last: the
// agent repoints a link it can write at a program of its own.
func TestHelperChainThroughWritableDirIsUnsafe(t *testing.T) {
	_, att, _ := chainTree(t)
	e := Env{GOOS: "linux", Getenv: func(string) string { return "" }, facts: rootFacts(att)}
	if p := probeHelper(e); p.state != helperUnsafe || !strings.Contains(p.reason, att) {
		t.Fatalf("state=%v reason=%q: a hop link in %s must make the helper unsafe", p.state, p.reason, att)
	}
}

// S6: a chain of safe directories is fine, and what runs is the resolved
// file, not the path as written, so a link cannot be repointed after the
// check. The path as written is what doctor and Describe show.
func TestHelperRunsTheResolvedPath(t *testing.T) {
	a, _, _ := chainTree(t)
	want, err := filepath.EvalSymlinks(a)
	if err != nil {
		t.Fatal(err)
	}
	for _, vars := range []map[string]string{nil, {EnvBackend: "helper"}} {
		e := envOf("linux", vars)
		e.facts = rootFacts()
		b, err := SelectWith(e)
		if err != nil || b.Name() != "helper" {
			t.Fatalf("%v: %v, %v", vars, b, err)
		}
		if got := b.(*native).path; got != want {
			t.Errorf("%v: runs %q, want the resolved %q", vars, got, want)
		}
		if d, err := describeWith(e); err != nil || d != "helper ("+a+")" {
			t.Errorf("%v: describe %q, %v; want the path as written", vars, d, err)
		}
	}
}

// S6: the first fixed path that exists decides. A link there whose target is
// gone exists: it is unsafe, and the second path is not used instead.
func TestDanglingHelperLinkStillDecides(t *testing.T) {
	root := realTempDir(t)
	first, second := filepath.Join(root, "one"), filepath.Join(root, "two")
	if err := os.Symlink(filepath.Join(root, "gone"), first); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(second, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	old := helperPaths
	helperPaths = []string{first, second}
	t.Cleanup(func() { helperPaths = old })
	e := envOf("linux", nil)
	e.facts = rootFacts()
	p := probeHelper(e)
	if p.state != helperUnsafe || p.path != first || !strings.Contains(p.reason, filepath.Join(root, "gone")) {
		t.Fatalf("%+v", p)
	}
	if b, err := SelectWith(e); err != nil || b.Name() != "tty" {
		t.Fatalf("unset: %v, %v", b, err)
	}
	e.Getenv = func(k string) string { return map[string]string{EnvBackend: "helper"}[k] }
	if b, err := SelectWith(e); b != nil || !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), first) {
		t.Fatalf("forced: %v, %v", b, err)
	}
}

// A chain that never ends is refused, not followed.
func TestHelperLinkLoopIsUnsafe(t *testing.T) {
	root := realTempDir(t)
	a, b := filepath.Join(root, "a"), filepath.Join(root, "b")
	if err := os.Symlink(b, a); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(a, b); err != nil {
		t.Fatal(err)
	}
	old := helperPaths
	helperPaths = []string{a}
	t.Cleanup(func() { helperPaths = old })
	e := Env{GOOS: "linux", Getenv: func(string) string { return "" }, facts: rootFacts()}
	if p := probeHelper(e); p.state != helperUnsafe {
		t.Fatalf("%+v", p)
	}
}

// realTempDir is t.TempDir with its links resolved: on macOS the temporary
// directory is under /var, a link to /private/var, and the walk reports real
// paths, so the trees and the expected paths must be real too.
func realTempDir(t *testing.T) string {
	t.Helper()
	d, err := filepath.EvalSymlinks(t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	return d
}
