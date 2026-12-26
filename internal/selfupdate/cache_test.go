package selfupdate

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"sync/atomic"
	"testing"
	"time"
)

// A releases API that counts its requests and can be made to fail.
type cacheAPI struct {
	srv    *httptest.Server
	hits   atomic.Int32
	status atomic.Int32
	tag    string
}

func newCacheAPI(t *testing.T, tag string) *cacheAPI {
	t.Helper()
	a := &cacheAPI{tag: tag}
	a.srv = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		a.hits.Add(1)
		if st := a.status.Load(); st != 0 {
			http.Error(rw, "no", int(st))
			return
		}
		b, _ := json.Marshal(map[string]any{"tag_name": a.tag, "published_at": "2026-02-01T00:00:00Z", "html_url": "https://example.test/notes/" + a.tag})
		rw.Write(b)
	}))
	t.Cleanup(a.srv.Close)
	return a
}

type clock struct{ now time.Time }

func (c *clock) Now() time.Time { return c.now }

func newCache(t *testing.T) (*Cache, *clock, string) {
	t.Helper()
	home := t.TempDir()
	clk := &clock{now: time.Date(2026, 12, 26, 10, 0, 0, 0, time.UTC)}
	return &Cache{Path: filepath.Join(home, CacheFile), Now: clk.Now}, clk, home
}

func TestCacheFileNameAndTTLs(t *testing.T) {
	if CacheFile != "update-check.json" || CacheTTL != 24*time.Hour || FailureTTL != time.Hour || CheckTimeout != 5*time.Second {
		t.Fatalf("%q %v %v %v", CacheFile, CacheTTL, FailureTTL, CheckTimeout)
	}
}

func TestCacheGetAsksOnceThenAnswersFromTheFile(t *testing.T) {
	c, clk, _ := newCache(t)
	api := newCacheAPI(t, "v1.2.0")
	cl := NewClient("v1.0.0", api.srv.URL)
	e := c.Get(context.Background(), cl)
	want := Entry{CheckedAt: clk.now, Latest: "v1.2.0", URL: "https://example.test/notes/v1.2.0"}
	if e != want || api.hits.Load() != 1 {
		t.Fatalf("entry %+v hits %d", e, api.hits.Load())
	}
	clk.now = clk.now.Add(23*time.Hour + 59*time.Minute)
	if e2 := c.Get(context.Background(), cl); e2.Latest != "v1.2.0" || e2.CheckedAt != want.CheckedAt || api.hits.Load() != 1 {
		t.Fatalf("within 24h: %+v hits %d", e2, api.hits.Load())
	}
	clk.now = want.CheckedAt.Add(24*time.Hour + time.Second)
	api.tag = "v1.3.0"
	if e3 := c.Get(context.Background(), cl); e3.Latest != "v1.3.0" || api.hits.Load() != 2 {
		t.Fatalf("after 24h: %+v hits %d", e3, api.hits.Load())
	}
}

func TestCacheFailureIsRememberedForAnHourWithoutLatest(t *testing.T) {
	c, clk, _ := newCache(t)
	api := newCacheAPI(t, "v1.2.0")
	api.status.Store(http.StatusForbidden)
	cl := NewClient("v1.0.0", api.srv.URL)
	if e := c.Get(context.Background(), cl); e.Latest != "" || !e.CheckedAt.Equal(clk.now) {
		t.Fatalf("failed entry %+v", e)
	}
	clk.now = clk.now.Add(59 * time.Minute)
	c.Get(context.Background(), cl)
	if api.hits.Load() != 1 {
		t.Fatalf("retried within the hour: %d", api.hits.Load())
	}
	clk.now = clk.now.Add(2 * time.Minute)
	api.status.Store(0)
	if e := c.Get(context.Background(), cl); e.Latest != "v1.2.0" || api.hits.Load() != 2 {
		t.Fatalf("after the hour: %+v hits %d", e, api.hits.Load())
	}
}

func TestCacheGetHonorsTheFiveSecondTimeout(t *testing.T) {
	c, _, _ := newCache(t)
	block := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) { <-block }))
	t.Cleanup(func() { close(block); slow.Close() })
	c.Timeout = 100 * time.Millisecond
	start := time.Now()
	if e := c.Get(context.Background(), NewClient("v1.0.0", slow.URL)); e.Latest != "" || time.Since(start) > 3*time.Second {
		t.Fatalf("entry %+v after %v", e, time.Since(start))
	}
}

func TestCacheWriteIsAtomicOwnerOnlyAndNeverCreatesTheHome(t *testing.T) {
	c, clk, home := newCache(t)
	if err := c.Put(Entry{CheckedAt: clk.now, Latest: "v1.2.0", URL: "https://example.test/n"}); err != nil {
		t.Fatal(err)
	}
	b, _ := os.ReadFile(c.Path)
	if string(b) != `{"checked_at":"2026-12-26T10:00:00Z","latest":"v1.2.0","url":"https://example.test/n"}` {
		t.Fatalf("file: %s", b)
	}
	if runtime.GOOS != "windows" {
		if st, _ := os.Stat(c.Path); st.Mode().Perm() != 0o600 {
			t.Fatalf("mode %v", st.Mode().Perm())
		}
	}
	if es, _ := os.ReadDir(home); len(es) != 1 {
		t.Fatalf("temp files left: %v", es)
	}
	missing := &Cache{Path: filepath.Join(home, "gone", CacheFile), Now: clk.Now}
	if err := missing.Put(Entry{CheckedAt: clk.now}); err == nil {
		t.Fatal("a missing home must be an error, not created")
	}
	if _, err := os.Stat(filepath.Join(home, "gone")); !os.IsNotExist(err) {
		t.Fatalf("the home was created: %v", err)
	}
}

func TestCacheReadRejectsWhatCannotBeTrusted(t *testing.T) {
	c, clk, _ := newCache(t)
	for name, content := range map[string]string{
		"corrupt":    "{",
		"no time":    `{"latest":"v1.0.0"}`,
		"junk tag":   `{"checked_at":"2026-12-26T09:00:00Z","latest":"<b>"}`,
		"bad url":    `{"checked_at":"2026-12-26T09:00:00Z","latest":"v1.0.0","url":"file:///etc/passwd"}`,
		"future":     `{"checked_at":"2026-12-26T13:00:00Z","latest":"v1.0.0"}`,
		"huge field": `{"checked_at":"2026-12-26T09:00:00Z","latest":"v1.0.0","url":"https://x/` + string(make([]byte, 5000)) + `"}`,
	} {
		os.WriteFile(c.Path, []byte(content), 0o600)
		if e, ok := c.Read(); ok {
			t.Errorf("%s: accepted %+v", name, e)
		}
	}
	os.WriteFile(c.Path, []byte(`{"checked_at":"2026-12-26T09:00:00Z","latest":"v1.0.0","url":"https://example.test/n"}`), 0o600)
	if e, ok := c.Read(); !ok || e.Latest != "v1.0.0" || !e.CheckedAt.Equal(clk.now.Add(-time.Hour)) {
		t.Fatalf("valid file rejected: %+v %v", e, ok)
	}
}

func TestEntryNewerThan(t *testing.T) {
	for _, c := range []struct {
		cur, latest string
		want        bool
	}{
		{"v1.0.0", "v1.1.0", true}, {"v1.1.0", "v1.1.0", false}, {"v1.2.0", "v1.1.0", false}, {"v1.0.0", "", false},
	} {
		if got := (Entry{Latest: c.latest}).NewerThan(c.cur); got != c.want {
			t.Errorf("NewerThan(%q) with latest %q = %v", c.cur, c.latest, got)
		}
	}
}

// unwritableCache makes the cache path a directory: the write fails for every
// user (root included), on every platform.
func unwritableCache(t *testing.T, c *Cache) {
	t.Helper()
	if err := os.Mkdir(c.Path, 0o700); err != nil {
		t.Fatal(err)
	}
}

// S2: the API is asked only after the attempt could be recorded. A cache that
// cannot be written makes no request, however often it is asked, and answers
// like a failed check (no release known).
func TestCacheThatCannotBeWrittenMakesNoRequest(t *testing.T) {
	c, _, _ := newCache(t)
	unwritableCache(t, c)
	api := newCacheAPI(t, "v1.2.0")
	cl := NewClient("v1.0.0", api.srv.URL)
	for i := 0; i < 3; i++ {
		if e := c.Get(context.Background(), cl); e.Latest != "" || e.URL != "" {
			t.Fatalf("call %d: entry %+v", i, e)
		}
	}
	if api.hits.Load() != 0 {
		t.Fatalf("an unwritable cache still made %d request(s)", api.hits.Load())
	}
}

func TestCacheInAMissingHomeMakesNoRequest(t *testing.T) {
	c, clk, home := newCache(t)
	c.Path = filepath.Join(home, "gone", CacheFile)
	api := newCacheAPI(t, "v1.2.0")
	if e := c.Get(context.Background(), NewClient("v1.0.0", api.srv.URL)); e.Latest != "" || !e.CheckedAt.Equal(clk.now) {
		t.Fatalf("entry %+v", e)
	}
	if api.hits.Load() != 0 {
		t.Fatalf("a missing home still made %d request(s)", api.hits.Load())
	}
	if _, err := os.Stat(filepath.Join(home, "gone")); !os.IsNotExist(err) {
		t.Fatalf("the home was created: %v", err)
	}
}

// The attempt is recorded before the request: a request that never answers
// leaves the failure marker, so the next use does not ask again at once.
func TestCacheRecordsTheAttemptBeforeTheRequest(t *testing.T) {
	c, clk, _ := newCache(t)
	seen := make(chan Entry, 1)
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		e, _ := c.Read()
		seen <- e
		http.Error(rw, "no", http.StatusForbidden)
	}))
	t.Cleanup(srv.Close)
	c.Get(context.Background(), NewClient("v1.0.0", srv.URL))
	if e := <-seen; !e.CheckedAt.Equal(clk.now) || e.Latest != "" {
		t.Fatalf("the attempt was not on disk when the request was made: %+v", e)
	}
}

// Put onto a symlinked cache path replaces the link, never writes through it.
func TestCachePutOntoASymlinkLeavesTheTargetAlone(t *testing.T) {
	if runtime.GOOS == "windows" {
		t.Skip("symlinks need privileges on Windows")
	}
	c, clk, home := newCache(t)
	target := filepath.Join(t.TempDir(), "victim")
	if err := os.WriteFile(target, []byte("KEEP-ME"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(target, c.Path); err != nil {
		t.Fatal(err)
	}
	if err := c.Put(Entry{CheckedAt: clk.now, Latest: "v1.2.0"}); err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(target); string(b) != "KEEP-ME" {
		t.Fatalf("the link target was written: %q", b)
	}
	st, err := os.Lstat(c.Path)
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm() != 0o600 {
		t.Fatalf("cache path after Put: %v, %v", st, err)
	}
	if es, _ := os.ReadDir(home); len(es) != 1 {
		t.Fatalf("temp files left: %v", es)
	}
}

// ---- a failed or interrupted refresh keeps the release already found (S8.2) ----

func writeRaw(t *testing.T, c *Cache, s string) {
	t.Helper()
	if err := os.WriteFile(c.Path, []byte(s), 0o600); err != nil {
		t.Fatal(err)
	}
}

func rawCache(t *testing.T, c *Cache) map[string]any {
	t.Helper()
	b, err := os.ReadFile(c.Path)
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("%v: %s", err, b)
	}
	return m
}

// (a) The record written before the request keeps the previous release and
// marks the attempt, so a process that ends before the answer (killed, a
// canceled context) leaves the notice visible and the backoff in place.
func TestCacheAttemptRecordKeepsThePreviousReleaseWhileTheRequestIsInFlight(t *testing.T) {
	c, clk, _ := newCache(t)
	writeRaw(t, c, `{"checked_at":"2026-12-25T08:00:00Z","latest":"v1.2.0","url":"https://example.test/notes/v1.2.0"}`)
	seen := make(chan map[string]any, 1)
	var onDisk Entry
	srv := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		onDisk, _ = c.Read()
		seen <- rawCache(t, c)
		<-r.Context().Done() // never answers: the process "ends" here
	}))
	t.Cleanup(srv.Close)
	ctx, cancel := context.WithCancel(context.Background())
	go func() { <-seen; cancel() }()
	got := c.Get(ctx, NewClient("v1.0.0", srv.URL))
	want := Entry{CheckedAt: clk.now, Latest: "v1.2.0", URL: "https://example.test/notes/v1.2.0", Failed: true}
	if got != want {
		t.Fatalf("returned %+v, want %+v", got, want)
	}
	if onDisk != want || !onDisk.NewerThan("v1.0.0") {
		t.Fatalf("on disk during the request: %+v, want %+v", onDisk, want)
	}
	// What a later process finds after the interruption: the notice, and no new request for an hour.
	if e, ok := c.Read(); !ok || e != want || !e.Fresh(clk.now.Add(59*time.Minute)) || e.Fresh(clk.now.Add(61*time.Minute)) {
		t.Fatalf("after the interruption: %+v %v", e, ok)
	}
}

// (b) A failed refresh after a success keeps the release and is not retried for an hour (not 24).
func TestCacheFailedRefreshAfterASuccessKeepsTheReleaseAndBacksOffAnHour(t *testing.T) {
	c, clk, _ := newCache(t)
	api := newCacheAPI(t, "v1.2.0")
	cl := NewClient("v1.0.0", api.srv.URL)
	c.Get(context.Background(), cl)
	clk.now = clk.now.Add(25 * time.Hour)
	api.status.Store(http.StatusForbidden)
	e := c.Get(context.Background(), cl)
	if e.Latest != "v1.2.0" || !e.Failed || !e.NewerThan("v1.0.0") || api.hits.Load() != 2 {
		t.Fatalf("failed refresh: %+v hits %d", e, api.hits.Load())
	}
	if m := rawCache(t, c); m["failed"] != true || m["latest"] != "v1.2.0" || len(m) != 4 {
		t.Fatalf("file: %v", m)
	}
	clk.now = clk.now.Add(59 * time.Minute)
	if e := c.Get(context.Background(), cl); e.Latest != "v1.2.0" || !e.Failed || api.hits.Load() != 2 {
		t.Fatalf("within the hour: %+v hits %d", e, api.hits.Load())
	}
	clk.now = clk.now.Add(2 * time.Minute)
	api.status.Store(0)
	api.tag = "v1.3.0"
	if e := c.Get(context.Background(), cl); e.Latest != "v1.3.0" || e.Failed || api.hits.Load() != 3 {
		t.Fatalf("after the hour: %+v hits %d", e, api.hits.Load())
	}
}

// A failed check with no earlier release records no release: only the time and the mark.
func TestCacheFailureWithNoEarlierReleaseHoldsOnlyTimeAndMark(t *testing.T) {
	c, _, _ := newCache(t)
	api := newCacheAPI(t, "v1.2.0")
	api.status.Store(http.StatusForbidden)
	e := c.Get(context.Background(), NewClient("v1.0.0", api.srv.URL))
	if e.Latest != "" || e.URL != "" || !e.Failed {
		t.Fatalf("entry %+v", e)
	}
	if m := rawCache(t, c); len(m) != 2 || m["failed"] != true || m["checked_at"] == nil {
		t.Fatalf("file: %v", m)
	}
}

// (c) A successful answer replaces the record and clears the mark.
func TestCacheSuccessClearsTheFailedMark(t *testing.T) {
	c, clk, _ := newCache(t)
	writeRaw(t, c, `{"checked_at":"2026-12-26T08:00:00Z","latest":"v1.1.0","url":"https://example.test/n","failed":true}`)
	api := newCacheAPI(t, "v1.2.0")
	e := c.Get(context.Background(), NewClient("v1.0.0", api.srv.URL))
	if want := (Entry{CheckedAt: clk.now, Latest: "v1.2.0", URL: "https://example.test/notes/v1.2.0"}); e != want {
		t.Fatalf("entry %+v, want %+v", e, want)
	}
	if m := rawCache(t, c); len(m) != 3 || m["failed"] != nil {
		t.Fatalf("file: %v", m)
	}
}

// (d) The old format (no failed, maybe no latest) is read as before: no latest
// is a failed check kept for an hour, a latest is kept for a day.
func TestCacheOldFormatIsReadAsBefore(t *testing.T) {
	c, clk, _ := newCache(t)
	writeRaw(t, c, `{"checked_at":"2026-12-26T09:30:00Z"}`)
	e, ok := c.Read()
	if !ok || e.Latest != "" || !e.Fresh(clk.now) || e.Fresh(clk.now.Add(31*time.Minute)) {
		t.Fatalf("old failed record: %+v %v", e, ok)
	}
	writeRaw(t, c, `{"checked_at":"2026-12-26T09:30:00Z","latest":"v1.2.0","url":"https://example.test/n"}`)
	e, ok = c.Read()
	if !ok || e.Latest != "v1.2.0" || e.Failed || !e.Fresh(clk.now.Add(23*time.Hour)) || e.Fresh(clk.now.Add(25*time.Hour)) {
		t.Fatalf("old success record: %+v %v", e, ok)
	}
	// An old failed record is retried after the hour; the refresh then writes the new format.
	writeRaw(t, c, `{"checked_at":"2026-12-26T08:00:00Z"}`)
	api := newCacheAPI(t, "v1.2.0")
	if e := c.Get(context.Background(), NewClient("v1.0.0", api.srv.URL)); e.Latest != "v1.2.0" || api.hits.Load() != 1 {
		t.Fatalf("%+v hits %d", e, api.hits.Load())
	}
}

// A failed that is not a bool is not believed: the file is stale.
func TestCacheReadRejectsAFailedThatIsNotABool(t *testing.T) {
	c, _, _ := newCache(t)
	for _, v := range []string{`"yes"`, `1`, `{}`, `[true]`} {
		writeRaw(t, c, `{"checked_at":"2026-12-26T09:00:00Z","latest":"v1.0.0","failed":`+v+`}`)
		if e, ok := c.Read(); ok {
			t.Errorf("failed=%s accepted: %+v", v, e)
		}
	}
	writeRaw(t, c, `{"checked_at":"2026-12-26T09:00:00Z","latest":"v1.0.0","failed":true}`)
	if e, ok := c.Read(); !ok || !e.Failed || e.Latest != "v1.0.0" {
		t.Fatalf("%+v %v", e, ok)
	}
}
