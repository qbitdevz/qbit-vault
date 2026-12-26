package cli

import (
	"context"
	"fmt"
	"io"
	"path/filepath"
	"time"

	"github.com/qbitdevz/qbit-vault/internal/doctor"
	"github.com/qbitdevz/qbit-vault/internal/selfupdate"
)

// The cached release check (odd/tasks/update-notice.md S2-S4). Three callers
// use it, and only they: `update --check --cached`, `doctor` and the TUI at
// open. It never runs from exec, the MCP server, a hook or any command an
// agent calls, and it never touches the vault, the grants or the audit log.

// updateCache is the cache file of this vault home.
func (g *globals) updateCache() *selfupdate.Cache {
	return &selfupdate.Cache{Path: filepath.Join(g.Home(), selfupdate.CacheFile)}
}

// autoUpdateCheck reports whether an automatic check may run: this is a
// release build and QBIT_VAULT_NO_UPDATE_CHECK=1 is not set. A build that is
// not a release never shows a notice.
func (g *globals) autoUpdateCheck() bool {
	return selfupdate.IsRelease(Version) && g.getenv(envNoUpdateCheck) != "1"
}

// cachedUpdate answers from the cache, asking the releases API only when it
// is stale (once a day, a failure once an hour, 5 s at most).
func (g *globals) cachedUpdate(ctx context.Context) selfupdate.Entry {
	return g.updateCache().Get(ctx, selfupdate.NewClient(Version, updateAPI(g.getenv)))
}

// doctorUpdate is doctor's update line source: the cache, refreshed when
// stale. Nothing is said with the check off, on a non-release build or when
// the check failed and no release is known; a release found earlier is still
// reported while a failed refresh backs off.
func (g *globals) doctorUpdate(ctx context.Context) (doctor.UpdateInfo, bool) {
	if !g.autoUpdateCheck() {
		return doctor.UpdateInfo{}, false
	}
	e := g.cachedUpdate(ctx)
	if e.Latest == "" {
		return doctor.UpdateInfo{}, false
	}
	return doctor.UpdateInfo{Current: Version, Latest: e.Latest, Available: e.NewerThan(Version)}, true
}

// cachedBody is `update --check --json --cached`. latest, checked_at and url
// are absent when unknown.
type cachedBody struct {
	Current         string `json:"current"`
	Latest          string `json:"latest,omitempty"`
	UpdateAvailable bool   `json:"update_available"`
	CheckedAt       string `json:"checked_at,omitempty"`
	URL             string `json:"url,omitempty"`
}

// runCachedCheck is `update --check --cached`: it answers from the cache and
// refreshes it only when stale, never prompting, and exits 0 whenever it
// printed an answer. With the check off or on a non-release build it makes no
// request and says no update is available.
func runCachedCheck(ctx context.Context, g *globals, out io.Writer) error {
	body := cachedBody{Current: Version}
	if g.autoUpdateCheck() {
		e := g.cachedUpdate(ctx)
		if e.Latest != "" {
			body.Latest, body.URL = e.Latest, e.URL
			body.CheckedAt = e.CheckedAt.UTC().Format(time.RFC3339)
			body.UpdateAvailable = e.NewerThan(Version)
		}
	}
	if g.JSON {
		return writeJSON(out, body)
	}
	var err error
	switch {
	case body.UpdateAvailable:
		_, err = fmt.Fprintf(out, "update available: %s -> %s\n", body.Current, body.Latest)
	case body.Latest != "":
		_, err = fmt.Fprintf(out, "qbit-vault %s is up to date\n", body.Current)
	default:
		_, err = fmt.Fprintln(out, "no update information")
	}
	return err
}
