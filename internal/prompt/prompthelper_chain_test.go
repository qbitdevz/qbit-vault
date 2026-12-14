//go:build linux || darwin

// Regression tests of the single resolve-and-check walk (odd/tasks/issues-118-119.md
// S6, L11), on real symbolic links.

package prompt

import (
	"os"
	"path/filepath"
	"strings"
	"sync/atomic"
	"testing"
)

// physFacts is lstatFacts with the ownership faked by where the entry
// physically is: under att a user owns it, under root (and the directories
// above it, the temp ones) root does and nobody else can write; anything
// else keeps its real facts (/usr/bin/true).
func physFacts(root, att string) func(string) (fileFacts, error) {
	return func(p string) (fileFacts, error) {
		f, err := lstatFacts(p)
		if err != nil {
			return f, err
		}
		phys, err := filepath.EvalSymlinks(p)
		if err != nil {
			return f, err
		}
		switch {
		case phys == att || strings.HasPrefix(phys, att+"/"):
			f.UID = 1000
		case phys == root || strings.HasPrefix(phys, root+"/") || strings.HasPrefix(root, phys):
			f.UID, f.Mode = 0, f.Mode&^0o022
		}
		return f, nil
	}
}

func dotDotTree(t *testing.T, target func(root string) string) (Env, string) {
	root := realTempDir(t)
	att := filepath.Join(root, "att")
	p1 := filepath.Join(root, "r", "libexec", "qbit-vault", "prompt-helper")
	for _, d := range []string{filepath.Dir(p1), filepath.Join(root, "r", "a"), filepath.Join(att, "dir")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, l := range [][2]string{{filepath.Join(att, "dir"), filepath.Join(root, "r", "a", "link")}, {"/usr/bin/true", filepath.Join(att, "tool")}, {target(root), p1}} {
		if err := os.Symlink(l[0], l[1]); err != nil {
			t.Fatal(err)
		}
	}
	old := helperPaths
	helperPaths = []string{p1}
	t.Cleanup(func() { helperPaths = old })
	e := envOf("linux", nil)
	e.facts = physFacts(root, att)
	return e, att
}

func TestHelperDotDotThroughDirLinkIsUnsafe(t *testing.T) {
	for name, tgt := range map[string]func(string) string{
		"absolute": func(r string) string { return filepath.Join(r, "r", "a", "link") + "/../tool" },
		"relative": func(string) string { return "../../a/link/../tool" },
	} {
		e, att := dotDotTree(t, tgt)
		if p := probeHelper(e); p.state != helperUnsafe || !strings.Contains(p.reason, att) {
			t.Errorf("%s: %+v; want unsafe naming %s", name, p, att)
		}
	}
}

func TestHelperHopRaceNeverSafe(t *testing.T) {
	root := realTempDir(t)
	att := filepath.Join(root, "att")
	p1 := filepath.Join(root, "r", "libexec", "qbit-vault", "prompt-helper")
	for _, d := range []string{filepath.Dir(p1), att} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	hop := filepath.Join(att, "hop")
	if err := os.Symlink(hop, p1); err != nil {
		t.Fatal(err)
	}
	old := helperPaths
	helperPaths = []string{p1}
	t.Cleanup(func() { helperPaths = old })
	e := envOf("linux", nil)
	e.facts = physFacts(root, att)
	var stop atomic.Bool
	done := make(chan struct{})
	go func() {
		defer close(done)
		for !stop.Load() {
			_ = os.Symlink("/usr/bin/true", filepath.Join(att, "L"))
			_ = os.Rename(filepath.Join(att, "L"), hop)
			_ = os.WriteFile(filepath.Join(att, "F"), []byte("#!/bin/sh\nexit 0\n"), 0o755)
			_ = os.Rename(filepath.Join(att, "F"), hop)
		}
	}()
	safe := 0
	for i := 0; i < 5000; i++ {
		if probeHelper(e).state == helperSafe {
			safe++
		}
	}
	stop.Store(true)
	<-done
	if safe != 0 {
		t.Fatalf("judged safe %d times while the agent flipped %s", safe, hop)
	}
}

// A ".." that stays inside root's directories is fine, and what runs is the
// real path of the file it ends at.
func TestHelperDotDotInsideSafeDirsIsResolved(t *testing.T) {
	root := realTempDir(t)
	p1 := filepath.Join(root, "libexec", "qbit-vault", "prompt-helper")
	for _, d := range []string{filepath.Dir(p1), filepath.Join(root, "opt", "x")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	realFile := filepath.Join(root, "opt", "real-helper")
	if err := os.WriteFile(realFile, []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink("../../opt/x/../real-helper", p1); err != nil {
		t.Fatal(err)
	}
	old := helperPaths
	helperPaths = []string{p1}
	t.Cleanup(func() { helperPaths = old })
	e := envOf("linux", nil)
	e.facts = rootFacts()
	want, err := filepath.EvalSymlinks(realFile)
	if err != nil {
		t.Fatal(err)
	}
	if p := probeHelper(e); p.state != helperSafe || p.exec != want {
		t.Fatalf("%+v; want safe running %s", p, want)
	}
}
