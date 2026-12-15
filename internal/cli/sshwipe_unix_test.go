//go:build !windows

package cli

import (
	"errors"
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

// A file that must not be wiped is left with its bytes (odd/tasks/ssh-keys.md
// L12 H, L13 X): every refusal is decided before the first byte is written.
func TestWipeFileLeavesTheBytesWhenItRefuses(t *testing.T) {
	const content = "TESTSECRET_probe_key_bytes"
	fresh := func(t *testing.T) (dir, path string) {
		t.Helper()
		dir = t.TempDir()
		path = filepath.Join(dir, "key")
		if err := os.WriteFile(path, []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
		return dir, path
	}
	same := func(t *testing.T, path string) {
		t.Helper()
		if b, err := os.ReadFile(path); err != nil || string(b) != content {
			t.Fatalf("the file changed: %q %v", b, err)
		}
	}

	t.Run("read-only file", func(t *testing.T) {
		skipWithoutDirPermissions(t)
		_, path := fresh(t)
		id := idOf(t, path)
		if err := os.Chmod(path, 0o400); err != nil {
			t.Fatal(err)
		}
		if err := wipeFile(path, id); err == nil {
			t.Fatal("a file that cannot be overwritten was wiped")
		}
		same(t, path)
	})
	t.Run("directory that does not let it go", func(t *testing.T) {
		skipWithoutDirPermissions(t)
		dir, path := fresh(t)
		id := idOf(t, path)
		if err := os.Chmod(dir, 0o500); err != nil {
			t.Fatal(err)
		}
		t.Cleanup(func() { _ = os.Chmod(dir, 0o700) })
		if err := wipeFile(path, id); !errors.Is(err, errNoUnlink) {
			t.Fatalf("err = %v, want errNoUnlink", err)
		}
		same(t, path)
	})
	t.Run("path is now a link to the file", func(t *testing.T) {
		_, path := fresh(t)
		id := idOf(t, path)
		moved := path + ".moved"
		if err := os.Rename(path, moved); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink(moved, path); err != nil {
			t.Skip("symlinks are not available")
		}
		if err := wipeFile(path, id); err == nil {
			t.Fatal("a link was followed and wiped")
		}
		same(t, moved)
	})
	t.Run("another hard link", func(t *testing.T) {
		_, path := fresh(t)
		id := idOf(t, path)
		other := path + ".l"
		if err := os.Link(path, other); err != nil {
			t.Skip("hard links are not available")
		}
		if err := wipeFile(path, id); !errors.Is(err, errHardLinked) {
			t.Fatalf("err = %v, want errHardLinked", err)
		}
		same(t, path)
		same(t, other)
	})
}
