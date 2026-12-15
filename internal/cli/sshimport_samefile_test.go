package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// A file swapped in between the look at the path and the open is refused:
// the handle read must be the file that was looked at.
func TestReadSSHSourceRefusesAFileSwappedBeforeTheOpen(t *testing.T) {
	dir := t.TempDir()
	looked := filepath.Join(dir, "key")
	other := filepath.Join(dir, "other")
	if err := os.WriteFile(looked, []byte("TESTSECRET_looked"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(other, []byte("TESTSECRET_other"), 0o600); err != nil {
		t.Fatal(err)
	}
	old := openSource
	t.Cleanup(func() { openSource = old })
	openSource = func(string) (*os.File, error) { return os.Open(other) }

	src, err := readSSHSource(looked)
	if err == nil || src != nil {
		t.Fatalf("a swapped file was read: %v", err)
	}
	if msg := err.Error(); msg != "cannot read "+looked || strings.Contains(msg, "TESTSECRET_") {
		t.Fatalf("error %q", msg)
	}
}
