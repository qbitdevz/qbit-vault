package selfupdate

import (
	"context"
	"encoding/json"
	"io"
	"net/url"
	"os"
	"path/filepath"
	"time"
	"unicode"

	"github.com/qbitdevz/qbit-vault/internal/perm"
)

// The cached release check (odd/tasks/update-notice.md S2). The answer of the
// releases API is kept in <home>/update-check.json so that the TUI, doctor and
// Gentle Shell spend one request a day, not one per use. The file holds the
// time of the check, the tag of the latest release and the release notes URL:
// no secret, no vault data. It is written atomically and owner-only, and only
// into a home that exists (it never creates the vault home).
const (
	// CacheFile is the file name inside the vault home.
	CacheFile = "update-check.json"
	// CacheTTL is how long an answer is kept.
	CacheTTL = 24 * time.Hour
	// FailureTTL is how long a failed check (no network, 403, timeout) is
	// remembered, so a failing network is not retried at every use.
	FailureTTL = time.Hour
	// CheckTimeout bounds one automatic check.
	CheckTimeout = 5 * time.Second

	maxCacheFile = 4 << 10
	maxCacheURL  = 2048
	// clockSkew is how far into the future a checked_at may be before the
	// file is not believed (a clock that went back, or a planted file).
	clockSkew = time.Minute
)

// Entry is the content of the cache file. An entry with no Latest records a
// failed check: only its time counts.
type Entry struct {
	CheckedAt time.Time
	Latest    string
	URL       string
}

type entryJSON struct {
	CheckedAt string `json:"checked_at"`
	Latest    string `json:"latest,omitempty"`
	URL       string `json:"url,omitempty"`
}

// NewerThan reports whether the cached release is newer than current. A
// current version that is not a release counts as older than any release,
// like `update --check`.
func (e Entry) NewerThan(current string) bool {
	if e.Latest == "" {
		return false
	}
	newer, err := Newer(current, e.Latest)
	return err != nil || newer
}

// Cache is the cache file of one vault home. Now is time.Now when nil;
// Timeout is CheckTimeout when zero.
type Cache struct {
	Path    string
	Now     func() time.Time
	Timeout time.Duration
}

func (c *Cache) now() time.Time {
	if c.Now != nil {
		return c.Now()
	}
	return time.Now()
}

// Read returns the cached entry. A missing, oversized, corrupt or implausible
// file (a checked_at in the future, a tag that is not a release, a URL that is
// not https or loopback http) is not believed: false, as if there were none.
func (c *Cache) Read() (Entry, bool) {
	f, err := os.Open(c.Path)
	if err != nil {
		return Entry{}, false
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxCacheFile+1))
	if err != nil || len(b) > maxCacheFile {
		return Entry{}, false
	}
	var raw entryJSON
	if json.Unmarshal(b, &raw) != nil {
		return Entry{}, false
	}
	at, err := time.Parse(time.RFC3339, raw.CheckedAt)
	if err != nil || at.After(c.now().Add(clockSkew)) {
		return Entry{}, false
	}
	if raw.Latest != "" && !IsRelease(raw.Latest) {
		return Entry{}, false
	}
	if raw.URL != "" && !plausibleURL(raw.URL) {
		return Entry{}, false
	}
	return Entry{CheckedAt: at.UTC(), Latest: raw.Latest, URL: raw.URL}, true
}

func plausibleURL(s string) bool {
	if len(s) > maxCacheURL {
		return false
	}
	for _, r := range s {
		if unicode.IsControl(r) || unicode.IsSpace(r) {
			return false
		}
	}
	u, err := url.Parse(s)
	return err == nil && u.Host != "" && allowedURL(u) == nil
}

// Fresh reports whether e answers a check made at now: 24 hours for a release
// that was found, 1 hour for a failed check.
func (e Entry) Fresh(now time.Time) bool {
	ttl := CacheTTL
	if e.Latest == "" {
		ttl = FailureTTL
	}
	return now.Sub(e.CheckedAt) < ttl
}

// Put writes e atomically (temp file in the same directory, fsync, rename),
// owner-only. The directory must exist.
func (c *Cache) Put(e Entry) (err error) {
	b, err := json.Marshal(entryJSON{CheckedAt: e.CheckedAt.UTC().Format(time.RFC3339), Latest: e.Latest, URL: e.URL})
	if err != nil {
		return err
	}
	f, err := os.CreateTemp(filepath.Dir(c.Path), CacheFile+".tmp-*")
	if err != nil {
		return err
	}
	tmp := f.Name()
	defer func() {
		if err != nil {
			os.Remove(tmp)
		}
	}()
	if err = perm.EnsureFile(tmp); err != nil {
		f.Close()
		return err
	}
	if _, err = f.Write(b); err == nil {
		err = f.Sync()
	}
	if cerr := f.Close(); err == nil {
		err = cerr
	}
	if err != nil {
		return err
	}
	return os.Rename(tmp, c.Path)
}

// Get answers from the cache while it is fresh; otherwise it asks the
// releases API once (CheckTimeout), remembers the answer, or the failure, and
// returns it. A failed check returns an entry with no Latest: the release
// found before is not kept, so a notice never outlives a check that could not
// confirm it. A cache that cannot be written (no home yet, a read-only home)
// makes no request at all and answers like a failed check: see Refresh.
func (c *Cache) Get(ctx context.Context, cl *Client) Entry {
	if e, ok := c.Read(); ok && e.Fresh(c.now()) {
		return e
	}
	return c.Refresh(ctx, cl)
}

// Refresh asks the releases API now and remembers the answer. The attempt is
// recorded first (checked_at, no release: the state of a failed check) and the
// API is asked only if that write worked, so a cache that cannot be written
// never turns into one request per use, nor loses the failure backoff. The
// answer then replaces the record; if that second write fails the first one
// stands and the next use asks again after the failure backoff.
func (c *Cache) Refresh(ctx context.Context, cl *Client) Entry {
	e := Entry{CheckedAt: c.now().UTC().Truncate(time.Second)}
	if c.Put(e) != nil {
		return e
	}
	timeout := c.Timeout
	if timeout <= 0 {
		timeout = CheckTimeout
	}
	ctx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()
	if rel, err := cl.Latest(ctx); err == nil {
		e.Latest, e.URL = rel.Tag, rel.URL
		if !plausibleURL(e.URL) {
			e.URL = ""
		}
		if c.Put(e) != nil {
			// The answer could not be kept: still say it this once.
			return e
		}
	}
	return e
}
