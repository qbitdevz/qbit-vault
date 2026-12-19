package lockfile

import (
	"bufio"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"testing"
	"time"

	"github.com/qbitdevz/qbit-vault/internal/perm"
)

// odd/tasks/unlock-dialog-once.md S1: the lock is held by an open file
// handle, so the OS releases it when the holder dies.

const envFlockChild = "QBIT_VAULT_TEST_FLOCK_CHILD"

// TestMain runs the lock holder of TestFlockReleasedWhenHolderIsKilled instead
// of the tests: it takes the lock, says so and waits to be killed.
func TestMain(m *testing.M) {
	if path := os.Getenv(envFlockChild); path != "" {
		release, ok, err := TryFlock(path)
		if err != nil || !ok {
			os.Exit(3)
		}
		defer release()
		_, _ = os.Stdout.WriteString("held\n")
		time.Sleep(time.Minute)
		return
	}
	os.Exit(m.Run())
}

func TestTryFlockExcludesAndReleases(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.unlocking")
	release, ok, err := TryFlock(path)
	if err != nil || !ok {
		t.Fatalf("first TryFlock ok=%v err=%v", ok, err)
	}
	if _, ok2, err := TryFlock(path); err != nil || ok2 {
		t.Fatalf("second TryFlock while held: ok=%v err=%v, want not ok and no error", ok2, err)
	}
	release()
	release() // safe to call twice
	r3, ok3, err := TryFlock(path)
	if err != nil || !ok3 {
		t.Fatalf("TryFlock after release: ok=%v err=%v", ok3, err)
	}
	r3()
}

func TestTryFlockFileIsEmptyOwnerOnlyAndStays(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.unlocking")
	release, ok, err := TryFlock(path)
	if err != nil || !ok {
		t.Fatalf("ok=%v err=%v", ok, err)
	}
	release()
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("the lock file was removed on release: %v", err)
	}
	if len(data) != 0 {
		t.Fatalf("the lock file holds %d bytes, want none", len(data))
	}
	if ok, detail := perm.Check(path); !ok {
		t.Fatalf("lock file not owner-only: %s", detail)
	}
	if runtime.GOOS != "windows" {
		if fi, _ := os.Stat(path); fi.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v, want 0600", fi.Mode().Perm())
		}
	}
}

func TestTryFlockMissingDirIsAnError(t *testing.T) {
	if _, ok, err := TryFlock(filepath.Join(t.TempDir(), "nope", "x")); err == nil || ok {
		t.Fatalf("ok=%v err=%v, want an error", ok, err)
	}
}

// A holder that is killed never leaves the lock held: the OS releases it.
func TestFlockReleasedWhenHolderIsKilled(t *testing.T) {
	path := filepath.Join(t.TempDir(), "x.unlocking")
	cmd := exec.Command(os.Args[0])
	cmd.Env = append(os.Environ(), envFlockChild+"="+path)
	out, err := cmd.StdoutPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer func() { _ = cmd.Process.Kill(); _ = cmd.Wait() }()
	if line, _ := bufio.NewReader(out).ReadString('\n'); line != "held\n" {
		t.Fatalf("child said %q", line)
	}
	if _, ok, err := TryFlock(path); err != nil || ok {
		t.Fatalf("while the child holds it: ok=%v err=%v", ok, err)
	}
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	_ = cmd.Wait()
	deadline := time.Now().Add(5 * time.Second)
	for {
		release, ok, err := TryFlock(path)
		if err != nil {
			t.Fatal(err)
		}
		if ok {
			release()
			return
		}
		if time.Now().After(deadline) {
			t.Fatal("the lock of a killed holder was never released")
		}
		time.Sleep(10 * time.Millisecond)
	}
}
