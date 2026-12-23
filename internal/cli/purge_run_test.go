package cli

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/exitcode"
	"github.com/qbitdevz/qbit-vault/internal/vault"
)

const unsafePurgeMsg = "error: refusing to delete this directory: it does not look like a vault home\n"

func writeRunFile(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
}

// A vault that ever showed an unlock dialog has <home>/run with the files
// qbit-vault itself makes there; purge must accept them (STORAGE.md § Run
// directory), and only them.
func TestPurgeAcceptsTheRunDirectoryQbitVaultCreates(t *testing.T) {
	w, _ := registeredOver(t)
	id, err := vault.ReadID(w.home)
	if err != nil {
		t.Fatal(err)
	}
	run := filepath.Join(w.home, "run")
	for _, n := range []string{id + ".unlocking", id + ".cancelled", id + ".unlock-outcome", id + ".cancelled.tmp.0a1b2c3d"} {
		writeRunFile(t, filepath.Join(run, n))
	}
	left := filepath.Join(run, strings.Repeat("ab", 16))
	writeRunFile(t, filepath.Join(left, "0"))
	writeRunFile(t, filepath.Join(left, "1"))

	withBackend(t, answers(val("purge")))
	code, out, errs := w.run("", "--session", sessA, "uninstall", "--purge")
	want := "host fake: hooks deleted, mcp restored\nvault purged: " + w.home + "\n"
	if code != exitcode.OK || errs != "" || out != want {
		t.Fatalf("code=%d out=%q want=%q err=%q", code, out, want, errs)
	}
	if _, err := os.Stat(w.home); !os.IsNotExist(err) {
		t.Fatalf("vault home still there: %v", err)
	}
}

// A folder of the user's files that happens to be named run is still refused.
func TestPurgeRefusesARunDirectoryHoldingForeignEntries(t *testing.T) {
	id := func(w *world) string {
		v, err := vault.ReadID(w.home)
		if err != nil {
			t.Fatal(err)
		}
		return v
	}
	cases := map[string]func(w *world, run string){
		"a foreign file": func(w *world, run string) { writeRunFile(t, filepath.Join(run, "notes.txt")) },
		"a foreign file beside ours": func(w *world, run string) {
			writeRunFile(t, filepath.Join(run, id(w)+".unlocking"))
			writeRunFile(t, filepath.Join(run, "notes.txt"))
		},
		"a lock of something that is not a vault id": func(w *world, run string) {
			writeRunFile(t, filepath.Join(run, "mine.unlocking"))
		},
		"a foreign file in a run subdirectory": func(w *world, run string) {
			writeRunFile(t, filepath.Join(run, strings.Repeat("cd", 16), "notes.txt"))
		},
		"a directory that is not a run directory": func(w *world, run string) {
			writeRunFile(t, filepath.Join(run, "photos", "0"))
		},
		"a nested directory in a run directory": func(w *world, run string) {
			writeRunFile(t, filepath.Join(run, strings.Repeat("cd", 16), "0", "1"))
		},
	}
	for name, setup := range cases {
		t.Run(name, func(t *testing.T) {
			w, h := registeredOver(t)
			setup(w, filepath.Join(w.home, "run"))
			before := tree(t, w.home, h.Dir)
			withBackend(t, answers(val("purge")))
			code, out, errs := w.run("", "--session", sessA, "uninstall", "--purge")
			if code != exitcode.Failure || out != "" || errs != unsafePurgeMsg {
				t.Fatalf("code=%d out=%q err=%q", code, out, errs)
			}
			if after := tree(t, w.home, h.Dir); after != before {
				t.Fatal("a refused purge changed something")
			}
			if !keychainHas(t, w) {
				t.Fatal("a refused purge deleted the keychain entry")
			}
		})
	}
}
