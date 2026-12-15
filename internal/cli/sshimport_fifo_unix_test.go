//go:build !windows

package cli

import (
	"os"
	"path/filepath"
	"syscall"
	"testing"
	"time"

	"github.com/qbitdevz/qbit-vault/internal/audit"
	"github.com/qbitdevz/qbit-vault/internal/exitcode"
)

// `ssh-import --file FIFO` used to open the path before looking at what it
// was, and a FIFO without a writer blocks the open forever. A path that is not
// a regular file is refused before it is opened.
func TestSSHImportRefusesAFIFOWithoutHanging(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "key.fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo is not available: %v", err)
	}
	w := newWorld(t)
	before, snap := w.vaultBytes(), w.snapshot()
	fk := withBackend(t, answers())
	type result struct {
		code      int
		out, errs string
	}
	done := make(chan result, 1)
	go func() {
		code, out, errs := w.run("", "ssh-import", skName, "--file", fifo, "--yes")
		done <- result{code, out, errs}
	}()
	select {
	case r := <-done:
		if r.code != exitcode.Usage || r.out != "" || r.errs != usageErr(fifo+" is not a regular file") || len(fk.Calls) != 0 {
			t.Fatalf("code=%d out=%q err=%q", r.code, r.out, r.errs)
		}
	case <-time.After(5 * time.Second):
		// Let the blocked open finish so the goroutine does not outlive the test.
		if f, err := os.OpenFile(fifo, os.O_RDWR, 0); err == nil {
			f.Close()
		}
		t.Fatal("ssh-import on a FIFO is blocked")
	}
	if w.vaultBytes() != before || w.snapshot() != snap || len(w.auditEvents(audit.EventSSHImport)) != 0 {
		t.Fatal("a refused import changed something")
	}
}

// A FIFO that takes the place of the file between the first look and the open
// does not block either: the open does not wait for a writer.
func TestOpenNoBlockDoesNotWaitOnAFIFO(t *testing.T) {
	fifo := filepath.Join(t.TempDir(), "swapped.fifo")
	if err := syscall.Mkfifo(fifo, 0o600); err != nil {
		t.Skipf("mkfifo is not available: %v", err)
	}
	done := make(chan error, 1)
	go func() {
		f, err := openNoBlock(fifo)
		if err == nil {
			f.Close()
		}
		done <- err
	}()
	select {
	case <-done:
	case <-time.After(5 * time.Second):
		if f, err := os.OpenFile(fifo, os.O_RDWR, 0); err == nil {
			f.Close()
		}
		t.Fatal("openNoBlock waited for a writer")
	}
}
