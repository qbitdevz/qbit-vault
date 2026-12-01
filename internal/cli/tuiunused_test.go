package cli

import (
	"testing"
	"time"

	"github.com/qbitdevz/qbit-vault/internal/vault"
)

// The TUI gets the last use and the unused notice from the same predicate as
// list (odd/tasks/stale-secrets.md).
func TestTUISecretCarriesLastUseAndUnusedNotice(t *testing.T) {
	now := time.Date(2026, 12, 1, 12, 0, 0, 0, time.UTC)
	old := vault.Entry{Name: "OLD", Record: vault.Record{ID: "r1", CreatedAt: "2026-01-01T00:00:00Z", UpdatedAt: "2026-01-01T00:00:00Z"}}
	recent := vault.Entry{Name: "NEW", Record: vault.Record{ID: "r2", CreatedAt: "2026-11-30T00:00:00Z", UpdatedAt: "2026-11-30T00:00:00Z"}}
	usage := map[string]vault.Usage{"r1": {LastUsedAt: "2026-08-12T10:00:00Z"}}

	s := tuiSecretAt(old, usage, now, 90)
	if s.LastUsedAt != "2026-08-12T10:00:00Z" || !s.Unused || s.Never || s.Since != "2026-08-12" {
		t.Fatalf("old = %+v", s)
	}
	if s := tuiSecretAt(recent, usage, now, 90); s.LastUsedAt != "" || s.Unused {
		t.Fatalf("recent, never used = %+v", s)
	}
	if s := tuiSecretAt(old, nil, now, 90); !s.Unused || !s.Never || s.Since != "2026-01-01" {
		t.Fatalf("old, never used = %+v", s)
	}
	if s := tuiSecretAt(old, usage, now, 0); s.Unused {
		t.Fatalf("notice off = %+v", s)
	}
}
