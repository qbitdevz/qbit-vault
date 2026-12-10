package keychain

import (
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"
)

// S2 of odd/tasks/unlock-cooldown.md: the marker of a cancelled unlock dialog
// lives in the run directory of the vault home and holds a timestamp only.

var cooldownT0 = time.Date(2026, 12, 10, 12, 0, 0, 0, time.UTC)

func cooldownOpts(run string) Options {
	return Options{goos: "linux", getenv: env(map[string]string{"XDG_RUNTIME_DIR": run})}
}

func TestCooldownWindowIsSixtySeconds(t *testing.T) {
	home := t.TempDir()
	opts := cooldownOpts("")
	if _, on := UnlockCancelled(home, testID, cooldownT0, opts); on {
		t.Fatal("a marker that was never written is active")
	}
	MarkUnlockCancelled(home, testID, cooldownT0, opts)
	for _, c := range []struct {
		after time.Duration
		on    bool
		left  time.Duration
	}{
		{0, true, 60 * time.Second},
		{59 * time.Second, true, time.Second},
		{60 * time.Second, false, 0},
		{time.Hour, false, 0},
	} {
		left, on := UnlockCancelled(home, testID, cooldownT0.Add(c.after), opts)
		if on != c.on || left != c.left {
			t.Errorf("after %v: active=%v left=%v, want %v %v", c.after, on, left, c.on, c.left)
		}
	}
}

// The marker sits in the cache directory when there is one, and in the run
// directory of the vault home when there is none; owner-only, a timestamp only.
func TestCooldownMarkerLocationModeAndContent(t *testing.T) {
	for _, c := range []struct {
		name string
		run  func(t *testing.T, home string) (env string, dir string)
	}{
		{"runtime dir", func(t *testing.T, home string) (string, string) {
			return t.TempDir(), filepath.Join(home, "run") // shared by every process of the home
		}},
		{"no runtime dir", func(t *testing.T, home string) (string, string) { return "", filepath.Join(home, "run") }},
	} {
		t.Run(c.name, func(t *testing.T) {
			home := t.TempDir()
			run, dir := c.run(t, home)
			MarkUnlockCancelled(home, testID, cooldownT0, cooldownOpts(run))
			entries, err := os.ReadDir(dir)
			if err != nil || len(entries) != 1 {
				t.Fatalf("entries=%v err=%v in %s", entries, err, dir)
			}
			p := filepath.Join(dir, entries[0].Name())
			body, err := os.ReadFile(p)
			if err != nil {
				t.Fatal(err)
			}
			if got := string(body); got != `{"cancelled_at":"2026-12-10T12:00:00Z"}` {
				t.Fatalf("marker holds %q, want the timestamp only", got)
			}
			if strings.Contains(string(body), testID) || strings.Contains(entries[0].Name(), "TESTSECRET") {
				t.Fatal("the marker names more than a time")
			}
			if runtime.GOOS != "windows" {
				if fi, _ := os.Stat(p); fi.Mode().Perm() != 0o600 {
					t.Fatalf("marker mode %v, want 0600", fi.Mode().Perm())
				}
				if fi, _ := os.Stat(dir); fi.Mode().Perm() != 0o700 {
					t.Fatalf("directory mode %v, want 0700", fi.Mode().Perm())
				}
			}
			// No temp file stays behind (atomic write).
			for _, e := range entries {
				if strings.Contains(e.Name(), ".tmp.") {
					t.Fatalf("left over %s", e.Name())
				}
			}
		})
	}
}

// A marker that is stale, garbage, empty, huge or from the future counts as
// absent; it never blocks.
func TestCooldownStaleOrUnreadableMarkerIsAbsent(t *testing.T) {
	home := t.TempDir()
	opts := cooldownOpts("")
	MarkUnlockCancelled(home, testID, cooldownT0, opts)
	p := filepath.Join(home, "run", testID+".cancelled")
	if _, err := os.Stat(p); err != nil {
		t.Fatalf("marker not at the expected place: %v", err)
	}
	for name, body := range map[string]string{
		"garbage":     "\x00\x01 not json",
		"empty":       "",
		"no field":    `{}`,
		"bad time":    `{"cancelled_at":"yesterday"}`,
		"from future": `{"cancelled_at":"2027-01-01T00:00:00Z"}`,
		"huge":        `{"cancelled_at":"` + strings.Repeat("x", 1<<20) + `"}`,
	} {
		if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
			t.Fatal(err)
		}
		if _, on := UnlockCancelled(home, testID, cooldownT0, opts); on {
			t.Errorf("%s: an unreadable marker blocked", name)
		}
	}
	// A directory where the file should be is unreadable too.
	_ = os.Remove(p)
	if err := os.Mkdir(p, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, on := UnlockCancelled(home, testID, cooldownT0, opts); on {
		t.Error("a directory blocked")
	}
}

func TestCooldownClearRemovesEveryPlace(t *testing.T) {
	home, run := t.TempDir(), t.TempDir()
	MarkUnlockCancelled(home, testID, cooldownT0, cooldownOpts(run))
	MarkUnlockCancelled(home, testID, cooldownT0, cooldownOpts("")) // a process without a runtime dir
	ClearUnlockCancelled(home, testID, cooldownOpts(run))
	for _, o := range []Options{cooldownOpts(run), cooldownOpts("")} {
		if _, on := UnlockCancelled(home, testID, cooldownT0, o); on {
			t.Fatal("a cleared marker is still active")
		}
	}
	ClearUnlockCancelled(home, testID, cooldownOpts(run)) // absent is fine
}

// A process that has a runtime dir also honors a marker a process without one
// left in the run directory of the vault home.
func TestCooldownIsSeenByAProcessWithARuntimeDir(t *testing.T) {
	home, run := t.TempDir(), t.TempDir()
	MarkUnlockCancelled(home, testID, cooldownT0, cooldownOpts(""))
	if _, on := UnlockCancelled(home, testID, cooldownT0, cooldownOpts(run)); !on {
		t.Fatal("a process with a runtime dir missed the marker of one without")
	}
}

// Another vault's marker is not this vault's.
func TestCooldownIsPerVault(t *testing.T) {
	home := t.TempDir()
	MarkUnlockCancelled(home, testID, cooldownT0, cooldownOpts(""))
	other := "00000000-0000-4000-8000-000000000000"
	if _, on := UnlockCancelled(home, other, cooldownT0, cooldownOpts("")); on {
		t.Fatal("the marker of one vault blocks another")
	}
}

// A successful unlock by the key file path removes the marker: Unlock after a
// dialog or a terminal prompt, and Refresh (`unlock`).
func TestCooldownClearedBySuccessfulUnlockAndRefresh(t *testing.T) {
	cheapKDF(t)
	home := t.TempDir()
	run := t.TempDir()
	opts := Options{Passphrase: pass(fixturePass), goos: "linux", getenv: env(map[string]string{"XDG_RUNTIME_DIR": run})}
	if _, _, err := Setup(home, testID, Options{ForcePassphrase: true, Passphrase: pass(fixturePass), getenv: env(nil)}); err != nil {
		t.Fatal(err)
	}
	for name, unlock := range map[string]func() error{
		"Unlock":  func() error { _, _, err := Unlock(home, testID, opts); return err },
		"Refresh": func() error { _, _, _, _, err := Refresh(home, testID, opts); return err },
	} {
		_ = Lock(testID, opts)
		MarkUnlockCancelled(home, testID, time.Now(), opts)
		if err := unlock(); err != nil {
			t.Fatalf("%s: %v", name, err)
		}
		if _, on := UnlockCancelled(home, testID, time.Now(), opts); on {
			t.Errorf("%s left the marker", name)
		}
	}
	// A wrong passphrase keeps it.
	_ = Lock(testID, opts)
	MarkUnlockCancelled(home, testID, time.Now(), opts)
	bad := opts
	bad.Passphrase = pass(fixtureOther)
	if _, _, err := Unlock(home, testID, bad); err == nil {
		t.Fatal("wrong passphrase unlocked")
	}
	if _, on := UnlockCancelled(home, testID, time.Now(), opts); !on {
		t.Fatal("a failed unlock cleared the marker")
	}
}

// Processes of one vault home that disagree on XDG_RUNTIME_DIR see each
// other's cancel, and an unlock in either one ends the wait for both.
func TestCooldownIsSharedWhateverTheRuntimeDir(t *testing.T) {
	home, run := t.TempDir(), t.TempDir()
	with, without := cooldownOpts(run), cooldownOpts("")
	for _, c := range []struct {
		name        string
		mark, clear Options
	}{
		{"runtime dir cancels, none unlocks", with, without},
		{"none cancels, runtime dir unlocks", without, with},
	} {
		MarkUnlockCancelled(home, testID, cooldownT0, c.mark)
		for _, o := range []Options{with, without} {
			if _, on := UnlockCancelled(home, testID, cooldownT0.Add(time.Second), o); !on {
				t.Fatalf("%s: a process missed the cancel", c.name)
			}
		}
		ClearUnlockCancelled(home, testID, c.clear)
		for _, o := range []Options{with, without} {
			if _, on := UnlockCancelled(home, testID, cooldownT0.Add(time.Second), o); on {
				t.Fatalf("%s: an unlock left a process held back", c.name)
			}
		}
	}
}

// A marker that cannot be written fails open: no cooldown starts (the dialog
// may open again, as before this feature) and nothing else breaks.
func TestCooldownMarkerWriteFailureFailsOpen(t *testing.T) {
	home := t.TempDir()
	// A file where the run directory should be: the marker cannot be written.
	if err := os.WriteFile(filepath.Join(home, "run"), []byte("x"), 0o600); err != nil {
		t.Fatal(err)
	}
	MarkUnlockCancelled(home, testID, cooldownT0, cooldownOpts(""))
	if _, on := UnlockCancelled(home, testID, cooldownT0.Add(time.Second), cooldownOpts("")); on {
		t.Fatal("a marker that could not be written started a cooldown")
	}
	ClearUnlockCancelled(home, testID, cooldownOpts("")) // no panic, no error to report
}
