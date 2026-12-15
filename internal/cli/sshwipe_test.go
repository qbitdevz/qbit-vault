package cli

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/qbitdevz/qbit-vault/internal/audit"
	"github.com/qbitdevz/qbit-vault/internal/exitcode"
	"github.com/qbitdevz/qbit-vault/internal/prompt"
	"github.com/qbitdevz/qbit-vault/internal/prompt/prompttest"
)

// The wipe of the original file of ssh-import (odd/tasks/ssh-keys.md S2, T4
// verifier): the file is zeroed and removed only if the path still is the file
// that was imported, with the bytes that were imported.

// idOf is the identity of the file at path as ssh-import would have recorded it.
func idOf(t *testing.T, path string) fileID {
	t.Helper()
	f, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return newFileID(fi, data)
}

func TestWipeFileOnlyWipesTheFileThatWasRead(t *testing.T) {
	const orig, other = "TESTSECRET_the_imported_key", "TESTSECRET_a_different_file"
	for name, tc := range map[string]struct {
		change func(t *testing.T, path string, id fileID)
		want   error
		intact string // what the path must still hold; "" when it was wiped
	}{
		"unchanged": {func(*testing.T, string, fileID) {}, nil, ""},
		"another file took the path": {func(t *testing.T, path string, _ fileID) {
			next := filepath.Join(filepath.Dir(path), "next")
			if err := os.WriteFile(next, []byte(other), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Rename(next, path); err != nil {
				t.Skip("cannot replace an open path here")
			}
		}, errChanged, other},
		"same size, other bytes, same time": {func(t *testing.T, path string, id fileID) {
			if err := os.WriteFile(path, []byte(strings.Repeat("x", len(orig))), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(path, id.mtime, id.mtime); err != nil {
				t.Fatal(err)
			}
		}, errChanged, strings.Repeat("x", len(orig))},
		"same bytes, other time": {func(t *testing.T, path string, id fileID) {
			later := id.mtime.Add(time.Hour)
			if err := os.Chtimes(path, later, later); err != nil {
				t.Fatal(err)
			}
		}, errChanged, orig},
		"grown": {func(t *testing.T, path string, id fileID) {
			if err := os.WriteFile(path, []byte(orig+"more"), 0o600); err != nil {
				t.Fatal(err)
			}
			if err := os.Chtimes(path, id.mtime, id.mtime); err != nil {
				t.Fatal(err)
			}
		}, errChanged, orig + "more"},
	} {
		t.Run(name, func(t *testing.T) {
			p := skWrite(t, "key", []byte(orig))
			id := idOf(t, p)
			tc.change(t, p, id)
			err := wipeFile(p, id)
			if !errors.Is(err, tc.want) || (tc.want == nil && err != nil) {
				t.Fatalf("wipeFile = %v, want %v", err, tc.want)
			}
			b, rerr := os.ReadFile(p)
			if tc.intact == "" {
				if !os.IsNotExist(rerr) {
					t.Fatalf("the file is still there: %v", rerr)
				}
				return
			}
			if rerr != nil || string(b) != tc.intact {
				t.Fatalf("a refused file was touched: %q %v", b, rerr)
			}
		})
	}
	if err := wipeFile(skWrite(t, "k2", []byte(orig)), fileID{}); !errors.Is(err, errChanged) {
		t.Fatalf("no identity: %v", err)
	}
}

// withBackendIface makes every prompt of the command go to b.
func withBackendIface(t *testing.T, b prompt.Backend) {
	t.Helper()
	old := newPrompt
	newPrompt = func(*globals) (prompt.Backend, error) { return b, nil }
	t.Cleanup(func() { newPrompt = old })
}

// confirmHook runs fn once, when the user is asked a yes/no question, before
// the scripted answer is given: it is the time the user takes to answer.
type confirmHook struct {
	*prompttest.Fake
	fn func()
}

func (h *confirmHook) Confirm(q string) (bool, error) {
	if h.fn != nil {
		h.fn()
		h.fn = nil
	}
	return h.Fake.Confirm(q)
}

// Between the question and the answer the path is taken by another file: the
// import stays done, the other file is untouched and the user is told.
func TestSSHImportDoesNotWipeAFileThatWasReplacedDuringTheQuestion(t *testing.T) {
	w := newWorld(t)
	f := skNew(t)
	h := &confirmHook{Fake: answers(yes())}
	h.fn = func() {
		next := filepath.Join(filepath.Dir(f.path), "next")
		if err := os.WriteFile(next, []byte("TESTSECRET_precious_other_file"), 0o600); err != nil {
			t.Error(err)
		}
		if err := os.Rename(next, f.path); err != nil {
			t.Error(err)
		}
	}
	withBackendIface(t, h)
	code, out, errs := w.run("", "--json", "ssh-import", skName, "--file", f.path)
	if code != exitcode.OK || !strings.Contains(out, `"source_removed":false`) {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	if want := "warning: " + f.path + " changed since it was read; it was not removed\n"; errs != want {
		t.Fatalf("stderr = %q, want %q", errs, want)
	}
	if b, err := os.ReadFile(f.path); err != nil || string(b) != "TESTSECRET_precious_other_file" {
		t.Fatalf("the file that took the path was touched: %q %v", b, err)
	}
	skParse(t, w.value(skName))
	for _, r := range w.auditEvents(audit.EventSSHImport) {
		if r.Detail == detailSourceRemoved {
			t.Fatal("the audit says the source was removed")
		}
	}
}

// The wipe is audited, after the import's own record, and a kept file is not.
func TestSSHImportAuditsTheWipe(t *testing.T) {
	for _, tc := range []struct {
		name string
		args []string
		ans  []prompttest.Answer
		want bool
	}{
		{"answered yes", nil, []prompttest.Answer{yes()}, true},
		{"--yes", []string{"--yes"}, nil, true},
		{"answered no", nil, []prompttest.Answer{no()}, false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			f := skNew(t)
			withBackend(t, answers(tc.ans...))
			w.mustRun("", append([]string{"ssh-import", skName, "--file", f.path}, tc.args...)...)
			recs := w.auditEvents(audit.EventSSHImport)
			if tc.want {
				if len(recs) != 2 || recs[1].Detail != "source removed" || strings.Join(recs[1].Names, ",") != skName+","+skPub || recs[1].Layer != "global" {
					t.Fatalf("records = %+v", recs)
				}
			} else if len(recs) != 1 {
				t.Fatalf("records = %+v", recs)
			}
			noKeyText(t, "the audit", f.text, w.auditText(), f.pub)
			if strings.Contains(w.auditText(), f.path) {
				t.Fatal("the audit names the path")
			}
		})
	}
}
