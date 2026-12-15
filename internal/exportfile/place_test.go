package exportfile

import (
	"errors"
	"os"
	"path/filepath"
	"runtime"
	"syscall"
	"testing"
)

// Place (odd/tasks/ssh-keys.md L12 L, L13 U): the last step of an atomic write.

func tmpFile(t *testing.T, dir, content string) string {
	t.Helper()
	p := filepath.Join(dir, ".place.tmp")
	if err := os.WriteFile(p, []byte(content), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func read(t *testing.T, p string) string {
	t.Helper()
	b, err := os.ReadFile(p)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

func onlyEntries(t *testing.T, dir string, want ...string) {
	t.Helper()
	ents, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(ents) != len(want) {
		var got []string
		for _, e := range ents {
			got = append(got, e.Name())
		}
		t.Fatalf("directory holds %v, want %v", got, want)
	}
}

// A symbolic link at PATH is never written through: without force it is a
// file that exists (ErrExists, the target unchanged); with force the link
// itself is replaced and the target stays as it was.
func TestPlaceWithASymlinkAtPath(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	dir := t.TempDir()
	target := filepath.Join(dir, "target")
	if err := os.WriteFile(target, []byte("TESTSECRET_target"), 0o600); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(dir, "link")
	if err := os.Symlink(target, path); err != nil {
		t.Skip("symlinks are not available")
	}
	if err := Place(tmpFile(t, dir, "new"), path, false); !errors.Is(err, ErrExists) {
		t.Fatalf("err = %v, want ErrExists", err)
	}
	if read(t, target) != "TESTSECRET_target" {
		t.Fatal("the target of the link was written")
	}
	if fi, err := os.Lstat(path); err != nil || fi.Mode()&os.ModeSymlink == 0 {
		t.Fatalf("the link was replaced without force: %v %v", fi, err)
	}
	if err := Place(tmpFile(t, dir, "new"), path, true); err != nil {
		t.Fatal(err)
	}
	if fi, err := os.Lstat(path); err != nil || fi.Mode()&os.ModeSymlink != 0 || read(t, path) != "new" {
		t.Fatalf("force did not replace the link itself: %v %v", fi, err)
	}
	if read(t, target) != "TESTSECRET_target" {
		t.Fatal("force wrote through the link")
	}
	onlyEntries(t, dir, "link", "target")
}

// A dangling link is something that exists too: Write and Place do not create
// the file it points to.
func TestWriteOntoADanglingLinkIsExists(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	dir := t.TempDir()
	missing := filepath.Join(dir, "missing")
	path := filepath.Join(dir, "dangling")
	if err := os.Symlink(missing, path); err != nil {
		t.Skip("symlinks are not available")
	}
	if err := Write(path, []byte("x"), false); !errors.Is(err, ErrExists) {
		t.Fatalf("Write: %v", err)
	}
	if err := Place(tmpFile(t, dir, "x"), path, false); !errors.Is(err, ErrExists) {
		t.Fatalf("Place: %v", err)
	}
	if _, err := os.Lstat(missing); !os.IsNotExist(err) {
		t.Fatalf("the target of the dangling link was created: %v", err)
	}
	onlyEntries(t, dir, "dangling")
}

// A directory at PATH: ErrExists, and with force the rename cannot replace it
// (ErrWrite); the directory and its content stay, and no temp file is left.
func TestPlaceWithADirectoryAtPath(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "d")
	if err := os.Mkdir(path, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(path, "inside"), []byte("keep"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := Place(tmpFile(t, dir, "x"), path, false); !errors.Is(err, ErrExists) {
		t.Fatalf("err = %v, want ErrExists", err)
	}
	if err := Place(tmpFile(t, dir, "x"), path, true); !errors.Is(err, ErrWrite) {
		t.Fatalf("force: err = %v, want ErrWrite", err)
	}
	if read(t, filepath.Join(path, "inside")) != "keep" {
		t.Fatal("the directory was changed")
	}
	onlyEntries(t, dir, "d")
}

// A file system without hard links (the link call fails with something other
// than "exists" or "not found") falls back to a second look and a rename.
func TestPlaceFallbackWithoutHardLinks(t *testing.T) {
	noLink := func(string, string) error { return &os.LinkError{Op: "link", Err: syscall.EPERM} }
	t.Run("free path: renamed", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "k.pub")
		if err := place(tmpFile(t, dir, "new"), path, false, noLink); err != nil || read(t, path) != "new" {
			t.Fatalf("err=%v", err)
		}
		onlyEntries(t, dir, "k.pub")
	})
	t.Run("taken path: ErrExists and unchanged", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "k.pub")
		if err := os.WriteFile(path, []byte("one"), 0o644); err != nil {
			t.Fatal(err)
		}
		if err := place(tmpFile(t, dir, "two"), path, false, noLink); !errors.Is(err, ErrExists) {
			t.Fatalf("err = %v, want ErrExists", err)
		}
		if read(t, path) != "one" {
			t.Fatal("an existing file was replaced")
		}
		onlyEntries(t, dir, "k.pub")
	})
	t.Run("rename fails: ErrWrite and no temp file", func(t *testing.T) {
		dir := t.TempDir()
		path := filepath.Join(dir, "missing-dir", "k.pub")
		if err := place(tmpFile(t, dir, "new"), path, false, noLink); !errors.Is(err, ErrWrite) {
			t.Fatalf("err = %v, want ErrWrite", err)
		}
		onlyEntries(t, dir)
	})
}

// The temp file or the directory gone: nothing can be placed, and the error is
// ErrWrite (a link that reports "not found").
func TestPlaceWhenTheLinkSaysNotFound(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "k.pub")
	gone := func(string, string) error { return &os.LinkError{Op: "link", Err: syscall.ENOENT} }
	if err := place(tmpFile(t, dir, "new"), path, false, gone); !errors.Is(err, ErrWrite) {
		t.Fatalf("err = %v, want ErrWrite", err)
	}
	onlyEntries(t, dir)
}
