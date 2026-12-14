//go:build linux

package prompt

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// The walk of the helper path, compared with what the kernel does for the
// same path: "..", ".", trailing and doubled slashes, links to files and to
// directories, and a link that lives where a user can write (issue #123).

// locFacts is lstatFacts with the ownership faked by where the entry is as
// the walk names it (not where it physically is): under att a user owns it,
// under root (and the directories above it) root does and nobody else can
// write.
func locFacts(root, att string) func(string) (fileFacts, error) {
	return func(p string) (fileFacts, error) {
		f, err := lstatFacts(p)
		if err != nil {
			return f, err
		}
		switch {
		case p == att || strings.HasPrefix(p, att+"/"):
			f.UID = 1000
		case p == root || strings.HasPrefix(p, root+"/") || strings.HasPrefix(root, p):
			f.UID, f.Mode = 0, f.Mode&^0o022
		}
		return f, nil
	}
}

// kernelReal is the path the kernel itself resolves p to, for opening a
// regular file: what an exec of p would run. It fails where the kernel
// refuses p (ENOENT, ENOTDIR, a directory, ...).
func kernelReal(p string) (string, error) {
	fd, err := syscall.Open(p, syscall.O_RDONLY, 0)
	if err != nil {
		return "", err
	}
	defer syscall.Close(fd)
	var st syscall.Stat_t
	if err := syscall.Fstat(fd, &st); err != nil {
		return "", err
	}
	if st.Mode&syscall.S_IFMT != syscall.S_IFREG {
		return "", fmt.Errorf("%s is not a regular file", p)
	}
	return os.Readlink(fmt.Sprintf("/proc/self/fd/%d", fd))
}

// dotsTargets are the link targets tried; "@" stands for the tree's root.
var dotsTargets = []string{
	// relative
	"f", "./f", ".//f", "../f", "../f/", "../f/.", "../f//", "../f/./",
	"fl", "fl/", "fl/.", "fl//", "../fl", "../fl/", "../fl/.",
	"rl/../f", "rl/../f/", "../rl/../f", "al/../uf", "al/../uf/", "ufl", "ufl/",
	"deep", "deep/", "d1", "d1/", "d1/..", "d1/../f", "al", "al/y",
	// absolute
	"@/r/f", "@/r/f/", "@/r/f/.", "@/r/./f", "@/r//f", "@/r/fl", "@/r/fl/",
	"@/r/rl/../f", "@/r/al/../uf", "@/r/ufl", "@/r/deep", "@/r/d1/../f",
	"@/r/f/..", "@/r/f/../f",
}

// dotsDecor decorates the fixed path itself.
var dotsDecor = map[string]func(p string) string{
	"plain":        func(p string) string { return p },
	"slash":        func(p string) string { return p + "/" },
	"dot":          func(p string) string { return p + "/." },
	"slash-dot":    func(p string) string { return filepath.Dir(p) + "/./" + filepath.Base(p) },
	"double-slash": func(p string) string { return filepath.Dir(p) + "//" + filepath.Base(p) },
	"trailing-two": func(p string) string { return p + "//" },
}

func TestHelperWalkAgreesWithTheKernelOnDots(t *testing.T) {
	root := realTempDir(t)
	att := filepath.Join(root, "att")
	for _, d := range []string{"r/d1", "att/x/y"} {
		if err := os.MkdirAll(filepath.Join(root, d), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for _, f := range []string{"r/f", "att/uf"} {
		if err := os.WriteFile(filepath.Join(root, f), []byte("#!/bin/sh\nexit 0\n"), 0o755); err != nil {
			t.Fatal(err)
		}
	}
	for link, target := range map[string]string{
		"r/al":         filepath.Join(root, "att", "x"),
		"r/rl":         "d1",
		"r/fl":         "f",
		"r/ufl":        filepath.Join(root, "att", "uf"),
		"r/deep":       filepath.Join(root, "att", "x", "y", "link"),
		"att/x/y/link": filepath.Join(root, "r", "f"),
	} {
		if err := os.Symlink(target, filepath.Join(root, link)); err != nil {
			t.Fatal(err)
		}
	}
	old := helperPaths
	t.Cleanup(func() { helperPaths = old })

	safe := 0
	for _, target := range dotsTargets {
		target = strings.ReplaceAll(target, "@", root)
		for _, dir := range []string{"r", "r/d1"} {
			base := filepath.Join(root, dir, "p")
			_ = os.Remove(base)
			if err := os.Symlink(target, base); err != nil {
				t.Fatal(err)
			}
			for name, decorate := range dotsDecor {
				p1 := decorate(base)
				var touched []string
				facts := locFacts(root, att)
				e := Env{GOOS: "linux", Getenv: func(string) string { return "" }, facts: func(p string) (fileFacts, error) {
					touched = append(touched, p)
					return facts(p)
				}}
				helperPaths = []string{p1}
				got := probeHelper(e)
				want, kerr := kernelReal(p1)
				through := false
				for _, p := range touched {
					through = through || p == att || strings.HasPrefix(p, att+"/")
				}
				label := fmt.Sprintf("%s -> %s (%s)", p1, target, name)
				switch {
				case got.state == helperSafe:
					safe++
					if kerr != nil {
						t.Errorf("%s: judged safe, but the kernel refuses it: %v", label, kerr)
					} else if got.exec != want {
						t.Errorf("%s: would run %s, the kernel opens %s", label, got.exec, want)
					}
					if through {
						t.Errorf("%s: judged safe after going through %s", label, att)
					}
				case got.state == helperAbsent:
					t.Errorf("%s: judged absent, but there is a link at the fixed path", label)
				}
			}
		}
	}
	if safe < 40 {
		t.Fatalf("only %d cases were judged safe: the comparison is not exercising the safe side", safe)
	}
}
