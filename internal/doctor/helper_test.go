package doctor

import (
	"bytes"
	"testing"
	"time"

	"github.com/qbitdevz/qbit-vault/internal/hosts"
	"github.com/qbitdevz/qbit-vault/internal/secret"
	"github.com/qbitdevz/qbit-vault/internal/vault"
)

// S6: a prompt helper that is installed but not safe is a warning of its
// own, named prompt.helper, with the text the prompt package gives. No
// problem, no check: a healthy report stays as it was.
func TestPromptHelperCheck(t *testing.T) {
	run := func(problem func() string) Report {
		home := t.TempDir()
		if _, err := vault.Init(home, vault.NewID(), secret.New("key", bytes.Repeat([]byte{7}, 32))); err != nil {
			t.Fatal(err)
		}
		return Run(Inputs{Home: home, Env: hosts.Env{VaultHome: home, UserHome: home}, Now: time.Now, HelperProblem: problem,
			Open: func() (Opened, error) { return Opened{Keychain: "os"}, nil }})
	}
	find := func(r Report) (Check, bool) {
		for _, c := range r.Checks {
			if c.Name == "prompt.helper" {
				return c, true
			}
		}
		return Check{}, false
	}
	if _, ok := find(run(nil)); ok {
		t.Error("no seam: a prompt.helper check")
	}
	if _, ok := find(run(func() string { return "" })); ok {
		t.Error("no problem: a prompt.helper check")
	}
	r := run(func() string { return "helper /x is not used: it is not executable" })
	c, ok := find(r)
	if !ok || c.Status != Warn || c.Detail != "helper /x is not used: it is not executable" || r.OK {
		t.Fatalf("check %+v ok=%v report ok=%v", c, ok, r.OK)
	}
}
