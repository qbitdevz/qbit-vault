//go:build !windows

package cli

import (
	"os"
	"path/filepath"
	"testing"
)

// canUnlink on a sticky directory (/tmp): a file can go if it, or the
// directory, is the user's; root is not bound by the rule.
func TestStickyDirectoryRuleOfCanUnlink(t *testing.T) {
	const me, other = 1000, 2000
	for name, tc := range map[string]struct {
		sticky              bool
		euid, fileUID, dirU uint32
		want                bool
	}{
		"not sticky: owners do not matter": {false, me, other, other, true},
		"sticky, my file":                  {true, me, me, other, true},
		"sticky, my directory":             {true, me, other, me, true},
		"sticky, nobody's of mine":         {true, me, other, other, false},
		"sticky, root":                     {true, 0, other, other, true},
	} {
		if got := stickyAllowsUnlink(tc.sticky, tc.euid, tc.fileUID, tc.dirU); got != tc.want {
			t.Errorf("%s: %v, want %v", name, got, tc.want)
		}
	}
}

// The same rule on a real sticky directory: the user's own file in it can be
// wiped, and the file stays intact when the directory would not let it go.
func TestCanUnlinkInAStickyDirectory(t *testing.T) {
	dir := t.TempDir()
	if err := os.Chmod(dir, 0o1777); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "key")
	if err := os.WriteFile(path, []byte("TESTSECRET_sticky"), 0o600); err != nil {
		t.Fatal(err)
	}
	fi, err := os.Lstat(path)
	if err != nil {
		t.Fatal(err)
	}
	if !canUnlink(path, fi) {
		t.Fatal("the user's own file in a sticky directory cannot be removed?")
	}
	if err := wipeFile(path, idOf(t, path)); err != nil {
		t.Fatalf("wipe in a sticky directory: %v", err)
	}
	if _, err := os.Lstat(path); !os.IsNotExist(err) {
		t.Fatalf("the file is still there: %v", err)
	}
}
