package cli

import (
	"testing"
	"time"

	"github.com/qbitdevz/qbit-vault/internal/exitcode"
)

// S3.2, S4, S5: a refused or declined timed grant leaves the stored one byte-identical.
func TestTimedProjectGrantRefusalsChangeNothing(t *testing.T) {
	w, _ := timedWorld(t)
	w.mustRun(fxVal, "set", "STRIPE_KEY", "--global", "--stdin", "--sensitive")
	w.mustRun("y\n", "grant", "A_KEY", "--scope", "project", "--ttl", "1h")
	before := w.grantFiles()
	code, out, errs := w.run("y\n", "grant", "STRIPE_KEY", "--scope", "project", "--ttl", "12h")
	if code != exitcode.Refusal || out != "" || errs != "error: "+msgScope+"\n" || w.grantFiles() != before {
		t.Fatalf("sensitive: code=%d out=%q err=%q", code, out, errs)
	}
	for _, flags := range [][]string{nil, {"--ttl", "24h"}} {
		code, out, _ := w.run("n\n", append([]string{"grant", "A_KEY", "--scope", "project"}, flags...)...)
		if code != exitcode.Refusal || out != "" || w.grantFiles() != before {
			t.Fatalf("declined %v: code=%d out=%q", flags, code, out)
		}
	}
}

// S4: list and check stop honouring the grant at the expiry instant, before any purge.
func TestExpiredProjectGrantIsNotListedOrChecked(t *testing.T) {
	w, at := timedWorld(t)
	w.mustRun("y\n", "grant", "A_KEY", "--scope", "project", "--ttl", "1h")
	check := func() int {
		code, _, _ := w.broker("check", envelope("check", w.repo, `"names":["A_KEY"]`))
		return code
	}
	at(gt0.Add(time.Hour - time.Second))
	e, _ := w.listRaw(w.repo, "A_KEY")
	if g, _ := e["grant"].(map[string]any); g == nil || g["expires_at"] != "2026-11-03T13:00:00Z" || check() != exitcode.OK {
		t.Fatalf("live grant: %v", e)
	}
	at(gt0.Add(time.Hour))
	if e, _ := w.listRaw(w.repo, "A_KEY"); e["grant"] != nil || check() != exitcode.Refusal {
		t.Fatalf("expired grant: %v", e)
	}
}
