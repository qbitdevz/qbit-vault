package doctor

import (
	"bytes"
	"path/filepath"
	"strings"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/hosts"
	"github.com/qbitdevz/qbit-vault/internal/secret"
	"github.com/qbitdevz/qbit-vault/internal/vault"
)

func reportWithUpdate(t *testing.T, u func() (UpdateInfo, bool)) Report {
	t.Helper()
	home := filepath.Join(t.TempDir(), "home")
	if _, err := vault.Init(home, vault.NewID(), secret.New("key", bytes.Repeat([]byte{7}, 32))); err != nil {
		t.Fatal(err)
	}
	return Run(Inputs{Home: home, Env: hosts.Env{VaultHome: home, UserHome: home}, Update: u,
		Open: func() (Opened, error) { return Opened{Keychain: "os"}, nil }})
}

func TestUpdateCheckWarnsButStaysHealthy(t *testing.T) {
	r := reportWithUpdate(t, func() (UpdateInfo, bool) {
		return UpdateInfo{Current: "v1.0.0", Latest: "v1.1.0", Available: true}, true
	})
	c, ok := find(r, "update")
	if !ok || c.Status != Warn || c.Detail != "update available v1.0.0 -> v1.1.0 (qbit-vault update)" {
		t.Fatalf("check = %+v ok=%v", c, ok)
	}
	if !r.OK || r.Problems() != 0 {
		t.Fatalf("an available update made the report unhealthy: %+v", r)
	}
	var b bytes.Buffer
	if err := r.WriteHuman(&b); err != nil || !strings.HasSuffix(b.String(), "healthy\n") || !strings.Contains(b.String(), "warn  update") {
		t.Fatalf("human: %q %v", b.String(), err)
	}
}

func TestUpdateCheckUpToDate(t *testing.T) {
	r := reportWithUpdate(t, func() (UpdateInfo, bool) { return UpdateInfo{Current: "v1.0.0", Latest: "v1.0.0"}, true })
	if c, ok := find(r, "update"); !ok || c.Status != OK || c.Detail != "up to date" {
		t.Fatalf("check = %+v ok=%v", c, ok)
	}
}

func TestUpdateCheckAbsentWhenNothingIsKnown(t *testing.T) {
	for name, u := range map[string]func() (UpdateInfo, bool){
		"nil":     nil,
		"unknown": func() (UpdateInfo, bool) { return UpdateInfo{}, false },
	} {
		if _, ok := find(reportWithUpdate(t, u), "update"); ok {
			t.Errorf("%s: an update line was added", name)
		}
	}
}

// Another problem still counts when an update is also available.
func TestUpdateWarningDoesNotHideRealProblems(t *testing.T) {
	r := Report{Checks: []Check{{"update", Warn, "x"}, {"permissions", Warn, "y"}}}
	if r.Problems() != 1 {
		t.Fatalf("Problems = %d, want 1", r.Problems())
	}
}
