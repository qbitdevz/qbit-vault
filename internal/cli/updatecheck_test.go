package cli

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/qbitdevz/qbit-vault/internal/exitcode"
	"github.com/qbitdevz/qbit-vault/internal/tui"
)

// Tests of the cached release check (odd/tasks/update-notice.md S2-S4): the
// answer of the releases API is kept in <home>/update-check.json and asked
// again only when it is stale.

const (
	cacheFile    = "update-check.json"
	cachedNotes  = "https://example.test/releases/v1.2.0"
	updateNotice = "update available v1.0.0 -> v1.1.0 (qbit-vault update)"
)

// apiStub is a releases API that counts its requests.
type apiStub struct {
	srv    *httptest.Server
	hits   atomic.Int32
	status atomic.Int32
	latest string
}

func newAPIStub(t *testing.T, latest string) *apiStub {
	t.Helper()
	a := &apiStub{latest: latest}
	a.srv = httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) {
		a.hits.Add(1)
		if st := a.status.Load(); st != 0 {
			http.Error(rw, "no", int(st))
			return
		}
		body, _ := json.Marshal(map[string]any{"tag_name": a.latest, "draft": false, "prerelease": false,
			"published_at": "2026-02-01T00:00:00Z", "html_url": a.srv.URL + "/notes", "assets": []any{}})
		rw.Write(body)
	}))
	t.Cleanup(a.srv.Close)
	return a
}

func (a *apiStub) env(extra ...string) map[string]string {
	env := map[string]string{"QBIT_VAULT_RELEASES_API": a.srv.URL}
	for i := 0; i+1 < len(extra); i += 2 {
		env[extra[i]] = extra[i+1]
	}
	return env
}

func setVersion(t *testing.T, v string) {
	t.Helper()
	old := Version
	Version = v
	t.Cleanup(func() { Version = old })
}

func stamp(at time.Time) string { return at.UTC().Format(time.RFC3339) }

func writeCache(t *testing.T, home string, at time.Time, latest, url string) {
	t.Helper()
	writeCacheMark(t, home, at, latest, url, false)
}

// writeCacheMark is writeCache with the failed mark (S8.2) when failed is set.
func writeCacheMark(t *testing.T, home string, at time.Time, latest, url string, failed bool) {
	t.Helper()
	m := map[string]any{"checked_at": stamp(at)}
	if failed {
		m["failed"] = true
	}
	if latest != "" {
		m["latest"] = latest
	}
	if url != "" {
		m["url"] = url
	}
	b, _ := json.Marshal(m)
	if err := os.WriteFile(filepath.Join(home, cacheFile), b, 0o600); err != nil {
		t.Fatal(err)
	}
}

func readCache(t *testing.T, home string) map[string]any {
	t.Helper()
	b, err := os.ReadFile(filepath.Join(home, cacheFile))
	if err != nil {
		t.Fatalf("no cache file: %v", err)
	}
	var m map[string]any
	if err := json.Unmarshal(b, &m); err != nil {
		t.Fatalf("cache is not JSON: %v: %s", err, b)
	}
	return m
}

func cachedCheck(t *testing.T, env map[string]string, home string, extra ...string) (int, string, string) {
	t.Helper()
	args := append([]string{"--home", home, "update", "--check", "--json", "--cached"}, extra...)
	return run(t, env, args...)
}

func recent(t *testing.T, s string) {
	t.Helper()
	at, err := time.Parse(time.RFC3339, s)
	if err != nil || time.Since(at) > time.Minute || time.Until(at) > time.Minute {
		t.Fatalf("checked_at %q is not now (%v)", s, err)
	}
}

// S2/S3: a fresh cache answers without a request, in the exact JSON shape.
func TestUpdateCachedHitMakesNoRequest(t *testing.T) {
	setVersion(t, "v1.0.0")
	api, home := newAPIStub(t, "v1.1.0"), t.TempDir()
	at := time.Now().Add(-time.Hour).Truncate(time.Second)
	writeCache(t, home, at, "v1.2.0", cachedNotes)
	code, out, errs := cachedCheck(t, api.env(), home)
	want := `{"current":"v1.0.0","latest":"v1.2.0","update_available":true,"checked_at":"` + stamp(at) + `","url":"` + cachedNotes + `"}` + "\n"
	if code != exitcode.OK || out != want || errs != "" {
		t.Fatalf("code=%d out=%q want=%q err=%q", code, out, want, errs)
	}
	if api.hits.Load() != 0 {
		t.Fatalf("a fresh cache still made %d request(s)", api.hits.Load())
	}
}

// S3: the cache says the latest release is the running one.
func TestUpdateCachedUpToDateShape(t *testing.T) {
	setVersion(t, "v1.2.0")
	api, home := newAPIStub(t, "v9.9.9"), t.TempDir()
	at := time.Now().Add(-time.Hour).Truncate(time.Second)
	writeCache(t, home, at, "v1.2.0", cachedNotes)
	_, out, _ := cachedCheck(t, api.env(), home)
	want := `{"current":"v1.2.0","latest":"v1.2.0","update_available":false,"checked_at":"` + stamp(at) + `","url":"` + cachedNotes + `"}` + "\n"
	if out != want || api.hits.Load() != 0 {
		t.Fatalf("out=%q want=%q hits=%d", out, want, api.hits.Load())
	}
}

// S2: a stale cache (older than 24 hours) is refreshed, atomically and owner-only.
func TestUpdateCachedStaleRefreshes(t *testing.T) {
	setVersion(t, "v1.0.0")
	api, home := newAPIStub(t, "v1.1.0"), t.TempDir()
	writeCache(t, home, time.Now().Add(-25*time.Hour), "v1.0.5", cachedNotes)
	code, out, errs := cachedCheck(t, api.env(), home)
	if code != exitcode.OK || errs != "" || api.hits.Load() != 1 {
		t.Fatalf("code=%d err=%q hits=%d", code, errs, api.hits.Load())
	}
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil || got["latest"] != "v1.1.0" || got["update_available"] != true || got["url"] != api.srv.URL+"/notes" {
		t.Fatalf("out=%q err=%v", out, err)
	}
	recent(t, got["checked_at"].(string))
	c := readCache(t, home)
	if len(c) != 3 || c["latest"] != "v1.1.0" || c["url"] != api.srv.URL+"/notes" {
		t.Fatalf("cache = %v: it holds only checked_at, latest and url", c)
	}
	recent(t, c["checked_at"].(string))
	if runtime.GOOS != "windows" {
		if st, _ := os.Stat(filepath.Join(home, cacheFile)); st.Mode().Perm() != 0o600 {
			t.Fatalf("cache mode %v, want owner-only", st.Mode().Perm())
		}
	}
	es, _ := os.ReadDir(home)
	if len(es) != 1 {
		t.Fatalf("temp files left in the home: %v", es)
	}
	// And the next call, now fresh, makes no request.
	cachedCheck(t, api.env(), home)
	if api.hits.Load() != 1 {
		t.Fatalf("the refreshed cache was not used: %d requests", api.hits.Load())
	}
}

// S2: a failed check is remembered as checked_at, so a failing network is not retried for 1 hour.
func TestUpdateCachedFailureIsRememberedForAnHour(t *testing.T) {
	setVersion(t, "v1.0.0")
	api, home := newAPIStub(t, "v1.1.0"), t.TempDir()
	api.status.Store(http.StatusForbidden)
	code, out, errs := cachedCheck(t, api.env(), home)
	if code != exitcode.OK || out != `{"current":"v1.0.0","update_available":false}`+"\n" || errs != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	c := readCache(t, home)
	if len(c) != 2 || c["failed"] != true {
		t.Fatalf("cache of a failed check = %v, want checked_at and failed only", c)
	}
	recent(t, c["checked_at"].(string))
	cachedCheck(t, api.env(), home)
	if api.hits.Load() != 1 {
		t.Fatalf("a failed check was retried at once: %d requests", api.hits.Load())
	}
	// 59 minutes later: still remembered. 61 minutes later: asked again.
	writeCache(t, home, time.Now().Add(-59*time.Minute), "", "")
	cachedCheck(t, api.env(), home)
	if api.hits.Load() != 1 {
		t.Fatalf("retried after 59 minutes: %d requests", api.hits.Load())
	}
	writeCache(t, home, time.Now().Add(-61*time.Minute), "", "")
	api.status.Store(0)
	_, out, _ = cachedCheck(t, api.env(), home)
	if api.hits.Load() != 2 || !strings.Contains(out, `"latest":"v1.1.0"`) {
		t.Fatalf("hits=%d out=%q: not asked again after an hour", api.hits.Load(), out)
	}
}

// S8.2: a failed refresh does not hide a release already found: the notice
// stays, the file keeps latest and url and marks the attempt, and the next
// refresh waits one hour (not a day) from the failed attempt.
func TestUpdateCachedFailedRefreshKeepsTheKnownRelease(t *testing.T) {
	setVersion(t, "v1.0.0")
	api, home := newAPIStub(t, "v1.1.0"), t.TempDir()
	api.status.Store(http.StatusForbidden)
	writeCache(t, home, time.Now().Add(-25*time.Hour), "v1.2.0", cachedNotes)
	code, out, errs := cachedCheck(t, api.env(), home)
	var got map[string]any
	if err := json.Unmarshal([]byte(out), &got); err != nil || code != exitcode.OK || errs != "" ||
		got["latest"] != "v1.2.0" || got["update_available"] != true || got["url"] != cachedNotes {
		t.Fatalf("code=%d out=%q err=%q (%v)", code, out, errs, err)
	}
	c := readCache(t, home)
	if len(c) != 4 || c["latest"] != "v1.2.0" || c["url"] != cachedNotes || c["failed"] != true {
		t.Fatalf("cache = %v: the failed attempt must keep latest and url and add failed", c)
	}
	recent(t, c["checked_at"].(string))
	// Within the hour: no new request, same notice.
	writeCacheMark(t, home, time.Now().Add(-59*time.Minute), "v1.2.0", cachedNotes, true)
	if _, out, _ = cachedCheck(t, api.env(), home); api.hits.Load() != 1 || !strings.Contains(out, `"update_available":true`) {
		t.Fatalf("hits=%d out=%q: asked again within the hour", api.hits.Load(), out)
	}
	// After the hour (not 24): asked again, and a success clears the mark.
	writeCacheMark(t, home, time.Now().Add(-61*time.Minute), "v1.2.0", cachedNotes, true)
	api.status.Store(0)
	_, out, _ = cachedCheck(t, api.env(), home)
	c = readCache(t, home)
	if api.hits.Load() != 2 || !strings.Contains(out, `"latest":"v1.1.0"`) || len(c) != 3 || c["failed"] != nil || c["latest"] != "v1.1.0" {
		t.Fatalf("hits=%d out=%q cache=%v: not asked again after an hour, or the mark stayed", api.hits.Load(), out, c)
	}
}

// S8.2: the cache of the old format (no failed, no latest) keeps meaning a failed check.
func TestUpdateCachedOldFormatFailureStillBacksOffAnHour(t *testing.T) {
	setVersion(t, "v1.0.0")
	api, home := newAPIStub(t, "v1.1.0"), t.TempDir()
	os.WriteFile(filepath.Join(home, cacheFile), []byte(`{"checked_at":"`+stamp(time.Now().Add(-59*time.Minute))+`"}`), 0o600)
	_, out, _ := cachedCheck(t, api.env(), home)
	if api.hits.Load() != 0 || out != `{"current":"v1.0.0","update_available":false}`+"\n" {
		t.Fatalf("hits=%d out=%q", api.hits.Load(), out)
	}
	os.WriteFile(filepath.Join(home, cacheFile), []byte(`{"checked_at":"`+stamp(time.Now().Add(-61*time.Minute))+`"}`), 0o600)
	cachedCheck(t, api.env(), home)
	if api.hits.Load() != 1 {
		t.Fatalf("hits=%d: not asked again after an hour", api.hits.Load())
	}
}

// S2: the check gives up after 5 seconds.
func TestUpdateCachedTimesOutAfterFiveSeconds(t *testing.T) {
	setVersion(t, "v1.0.0")
	block := make(chan struct{})
	slow := httptest.NewServer(http.HandlerFunc(func(rw http.ResponseWriter, r *http.Request) { <-block }))
	t.Cleanup(func() { close(block); slow.Close() })
	home := t.TempDir()
	start := time.Now()
	code, out, _ := cachedCheck(t, map[string]string{"QBIT_VAULT_RELEASES_API": slow.URL}, home)
	took := time.Since(start)
	if code != exitcode.OK || out != `{"current":"v1.0.0","update_available":false}`+"\n" {
		t.Fatalf("code=%d out=%q", code, out)
	}
	if took < 4*time.Second || took > 8*time.Second {
		t.Fatalf("gave up after %v, want about 5s", took)
	}
	if c := readCache(t, home); len(c) != 2 || c["failed"] != true {
		t.Fatalf("a timeout is not remembered: %v", c)
	}
}

// S2/S3: QBIT_VAULT_NO_UPDATE_CHECK=1 turns every automatic check off: no
// request, the cache neither read for a notice nor refreshed.
func TestUpdateCachedOptOutMakesNoRequestAndLeavesTheCache(t *testing.T) {
	setVersion(t, "v1.0.0")
	api, home := newAPIStub(t, "v1.1.0"), t.TempDir()
	env := api.env("QBIT_VAULT_NO_UPDATE_CHECK", "1")
	want := `{"current":"v1.0.0","update_available":false}` + "\n"
	// No cache at all: nothing is created.
	if code, out, errs := cachedCheck(t, env, home); code != exitcode.OK || out != want || errs != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	if _, err := os.Stat(filepath.Join(home, cacheFile)); !os.IsNotExist(err) {
		t.Fatalf("the opt-out wrote a cache: %v", err)
	}
	// A fresh cache that knows a newer release gives no notice, a stale one is not refreshed.
	for _, age := range []time.Duration{time.Hour, 48 * time.Hour} {
		writeCache(t, home, time.Now().Add(-age), "v1.5.0", cachedNotes)
		before, _ := os.ReadFile(filepath.Join(home, cacheFile))
		if _, out, _ := cachedCheck(t, env, home); out != want {
			t.Fatalf("age %v: out=%q, want no notice", age, out)
		}
		if after, _ := os.ReadFile(filepath.Join(home, cacheFile)); string(after) != string(before) {
			t.Fatalf("age %v: the opt-out refreshed the cache", age)
		}
	}
	if api.hits.Load() != 0 {
		t.Fatalf("the opt-out made %d request(s)", api.hits.Load())
	}
	// The explicit command always asks the API.
	code, out, _ := run(t, env, "--home", home, "update", "--check")
	if code != exitcode.OK || out != "update available: v1.0.0 -> v1.1.0\n" || api.hits.Load() != 1 {
		t.Fatalf("code=%d out=%q hits=%d: the explicit check must ask the API", code, out, api.hits.Load())
	}
}

// S2: a build that is not a release never shows a notice and never asks.
func TestUpdateCachedNonReleaseBuildMakesNoRequest(t *testing.T) {
	for _, v := range []string{"dev", "v1.0.0+dirty", ""} {
		setVersion(t, v)
		api, home := newAPIStub(t, "v1.1.0"), t.TempDir()
		code, out, errs := cachedCheck(t, api.env(), home)
		want := fmt.Sprintf(`{"current":%q,"update_available":false}`+"\n", v)
		if code != exitcode.OK || out != want || errs != "" || api.hits.Load() != 0 {
			t.Fatalf("version %q: code=%d out=%q err=%q hits=%d", v, code, out, errs, api.hits.Load())
		}
		if _, err := os.Stat(filepath.Join(home, cacheFile)); !os.IsNotExist(err) {
			t.Fatalf("version %q: a cache was written", v)
		}
	}
}

// S2: the cache is only ever kept in an existing home, and the API is asked
// only after the attempt could be recorded: with no home there is no request,
// no notice and nothing created.
func TestUpdateCachedWithoutAHomeCreatesNothingAndMakesNoRequest(t *testing.T) {
	setVersion(t, "v1.0.0")
	api := newAPIStub(t, "v1.1.0")
	home := filepath.Join(t.TempDir(), "no-vault-here")
	code, out, errs := cachedCheck(t, api.env(), home)
	if code != exitcode.OK || out != `{"current":"v1.0.0","update_available":false}`+"\n" || errs != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	if api.hits.Load() != 0 {
		t.Fatalf("%d request(s) made without a home to record them in", api.hits.Load())
	}
	if _, err := os.Stat(home); !os.IsNotExist(err) {
		t.Fatalf("the vault home was created: %v", err)
	}
}

// S2: a cache that cannot be trusted counts as stale.
func TestUpdateCachedUnusableCacheIsRefreshed(t *testing.T) {
	for name, content := range map[string]string{
		"corrupt":         "{not json",
		"future":          `{"checked_at":"` + stamp(time.Now().Add(3*time.Hour)) + `","latest":"v7.0.0"}`,
		"latest is junk":  `{"checked_at":"` + stamp(time.Now()) + `","latest":"<script>"}`,
		"no checked_at":   `{"latest":"v7.0.0"}`,
		"url is not http": `{"checked_at":"` + stamp(time.Now().Add(-time.Hour)) + `","latest":"v1.1.0","url":"javascript:alert(1)"}`,
	} {
		t.Run(name, func(t *testing.T) {
			setVersion(t, "v1.0.0")
			api, home := newAPIStub(t, "v1.1.0"), t.TempDir()
			os.WriteFile(filepath.Join(home, cacheFile), []byte(content), 0o600)
			_, out, _ := cachedCheck(t, api.env(), home)
			if api.hits.Load() != 1 || strings.Contains(out, "v7.0.0") || strings.Contains(out, "script") || strings.Contains(out, "javascript") {
				t.Fatalf("hits=%d out=%q", api.hits.Load(), out)
			}
		})
	}
}

// S3: --cached belongs to --check.
func TestUpdateCachedNeedsCheck(t *testing.T) {
	setVersion(t, "v1.0.0")
	api := newAPIStub(t, "v1.1.0")
	code, out, errs := run(t, api.env(), "--home", t.TempDir(), "update", "--cached")
	if code != exitcode.Usage || out != "" || errs != "error: --cached needs --check\n"+helpHint || api.hits.Load() != 0 {
		t.Fatalf("code=%d out=%q err=%q hits=%d", code, out, errs, api.hits.Load())
	}
}

// S3: --check --cached without --json prints the same two sentences as update --check.
func TestUpdateCachedHumanText(t *testing.T) {
	setVersion(t, "v1.0.0")
	api, home := newAPIStub(t, "v1.1.0"), t.TempDir()
	writeCache(t, home, time.Now().Add(-time.Minute), "v1.3.0", cachedNotes)
	code, out, errs := run(t, api.env(), "--home", home, "update", "--check", "--cached")
	if code != exitcode.OK || out != "update available: v1.0.0 -> v1.3.0\n" || errs != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	writeCache(t, home, time.Now().Add(-time.Minute), "v1.0.0", cachedNotes)
	if _, out, _ = run(t, api.env(), "--home", home, "update", "--check", "--cached"); out != "qbit-vault v1.0.0 is up to date\n" {
		t.Fatalf("out=%q", out)
	}
	if api.hits.Load() != 0 {
		t.Fatal("the cached check made a request")
	}
}

// PRESERVE (S3): the human `update --check` and its JSON ask the API every time
// and print what they always did, whatever the cache holds; they leave it alone.
func TestUpdateCheckWithoutCachedIgnoresTheCache(t *testing.T) {
	setVersion(t, "v1.0.0")
	api, home := newAPIStub(t, "v1.1.0"), t.TempDir()
	writeCache(t, home, time.Now().Add(-time.Minute), "v9.9.9", cachedNotes)
	before, _ := os.ReadFile(filepath.Join(home, cacheFile))
	code, out, errs := run(t, api.env(), "--home", home, "update", "--check")
	if code != exitcode.OK || out != "update available: v1.0.0 -> v1.1.0\n" || errs != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	code, out, errs = run(t, api.env(), "--home", home, "update", "--check", "--json")
	want := `{"ok":true,"current":"v1.0.0","latest":"v1.1.0","update_available":true}` + "\n"
	if code != exitcode.OK || out != want || errs != "" || api.hits.Load() != 2 {
		t.Fatalf("code=%d out=%q err=%q hits=%d", code, out, errs, api.hits.Load())
	}
	if after, _ := os.ReadFile(filepath.Join(home, cacheFile)); string(after) != string(before) {
		t.Fatal("the explicit check rewrote the cache")
	}
}

// ---- doctor (S4) ----

func doctorUpdateCheck(t *testing.T, out string) (status, detail string, found bool) {
	t.Helper()
	for _, l := range strings.Split(out, "\n") {
		f := strings.Fields(l)
		if len(f) >= 3 && f[1] == "update" {
			return f[0], strings.Join(f[2:], " "), true
		}
	}
	return "", "", false
}

func TestDoctorShowsAnAvailableUpdateAsAWarningThatKeepsItHealthy(t *testing.T) {
	setVersion(t, "v1.0.0")
	api, w := newAPIStub(t, "v1.1.0"), newWorld(t)
	code, out, errs := w.runEnv(api.env(), "", "doctor")
	st, detail, ok := doctorUpdateCheck(t, out)
	if !ok || st != "warn" || detail != updateNotice {
		t.Fatalf("update line: %q %q %v in %q", st, detail, ok, out)
	}
	if code != exitcode.OK || errs != "" || !strings.HasSuffix(out, "healthy\n") {
		t.Fatalf("a newer release made the report unhealthy: code=%d err=%q out=%q", code, errs, out)
	}
	code, out, _ = w.runEnv(api.env(), "", "--json", "doctor")
	var rep struct {
		OK     bool
		Checks []struct{ Name, Status, Detail string }
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil || code != exitcode.OK || !rep.OK {
		t.Fatalf("json: code=%d err=%v out=%q", code, err, out)
	}
	if last := rep.Checks[len(rep.Checks)-1]; last.Name != "update" || last.Status != "warn" || last.Detail != updateNotice {
		t.Fatalf("json update check: %+v", last)
	}
	if api.hits.Load() != 1 {
		t.Fatalf("doctor asked the API %d times; the second run reads the cache", api.hits.Load())
	}
}

func TestDoctorUpToDateLine(t *testing.T) {
	setVersion(t, "v1.0.0")
	api, w := newAPIStub(t, "v1.0.0"), newWorld(t)
	code, out, _ := w.runEnv(api.env(), "", "doctor")
	st, detail, ok := doctorUpdateCheck(t, out)
	if code != exitcode.OK || !ok || st != "ok" || detail != "up to date" {
		t.Fatalf("code=%d line: %q %q %v in %q", code, st, detail, ok, out)
	}
}

// A failed check says nothing: it is not a problem of this machine.
func TestDoctorSaysNothingWhenTheCheckFails(t *testing.T) {
	setVersion(t, "v1.0.0")
	api, w := newAPIStub(t, "v1.1.0"), newWorld(t)
	api.status.Store(http.StatusForbidden)
	code, out, _ := w.runEnv(api.env(), "", "doctor")
	if _, _, ok := doctorUpdateCheck(t, out); ok || code != exitcode.OK {
		t.Fatalf("code=%d out=%q", code, out)
	}
}

// S8.2: during the backoff of a failed refresh doctor keeps saying a newer release exists.
func TestDoctorKeepsTheNoticeWhileARefreshBacksOff(t *testing.T) {
	setVersion(t, "v1.0.0")
	api, w := newAPIStub(t, "v1.1.0"), newWorld(t)
	api.status.Store(http.StatusForbidden)
	writeCache(t, w.home, time.Now().Add(-25*time.Hour), "v1.1.0", "")
	for i := 0; i < 2; i++ {
		code, out, _ := w.runEnv(api.env(), "", "doctor")
		st, detail, ok := doctorUpdateCheck(t, out)
		if code != exitcode.OK || !ok || st != "warn" || detail != updateNotice {
			t.Fatalf("doctor %d: code=%d line %q %q %v in %q", i, code, st, detail, ok, out)
		}
	}
	if api.hits.Load() != 1 {
		t.Fatalf("%d requests: the second doctor must stay within the backoff", api.hits.Load())
	}
}

func TestDoctorOptOutAndNonReleaseHaveNoUpdateLine(t *testing.T) {
	api := newAPIStub(t, "v1.1.0")
	for name, c := range map[string]struct {
		version string
		env     map[string]string
	}{
		"opt-out":     {"v1.0.0", api.env("QBIT_VAULT_NO_UPDATE_CHECK", "1")},
		"non-release": {"dev", api.env()},
	} {
		t.Run(name, func(t *testing.T) {
			setVersion(t, c.version)
			w := newWorld(t)
			code, out, _ := w.runEnv(c.env, "", "doctor")
			if _, _, ok := doctorUpdateCheck(t, out); ok || code != exitcode.OK || api.hits.Load() != 0 {
				t.Fatalf("code=%d hits=%d out=%q", code, api.hits.Load(), out)
			}
		})
	}
}

// Doctor is the only report that checks: init and sync print the same report
// through the same code and must not reach the network.
func TestInitAndSyncMakeNoUpdateCheck(t *testing.T) {
	setVersion(t, "v1.0.0")
	api, w := newAPIStub(t, "v1.1.0"), newBareWorld(t)
	for _, args := range [][]string{{"init"}, {"sync"}} {
		if code, _, errs := w.runEnv(api.env(), "", args...); code != exitcode.OK {
			t.Fatalf("%v: code=%d err=%q", args, code, errs)
		}
	}
	if api.hits.Load() != 0 {
		t.Fatalf("init/sync made %d update request(s)", api.hits.Load())
	}
}

// ---- TUI (S4) ----

func cachedBackend(w *updWorld) *tuiBackend {
	os.MkdirAll(w.home, 0o700)
	return updBackend(w)
}

func TestTUICheckUpdateUsesTheCache(t *testing.T) {
	w := newUpdWorld(t, "v1.0.0", "v1.1.0")
	b := cachedBackend(w)
	first, err := b.CheckUpdate()
	if err != nil || !first.Available || first.Latest != "v1.1.0" {
		t.Fatalf("first = %+v, %v", first, err)
	}
	second, err := b.CheckUpdate()
	if err != nil || second != first || w.apiHits.Load() != 1 {
		t.Fatalf("second = %+v, %v after %d API requests; the cache answers", second, err, w.apiHits.Load())
	}
	// Stale: asked again.
	writeCache(t, w.home, time.Now().Add(-25*time.Hour), "v1.0.1", "")
	if got, _ := b.CheckUpdate(); got.Latest != "v1.1.0" || w.apiHits.Load() != 2 {
		t.Fatalf("stale cache: %+v after %d requests", got, w.apiHits.Load())
	}
}

// S8.2: the TUI header keeps the known newer release when the refresh fails.
func TestTUICheckUpdateKeepsTheKnownReleaseWhenTheRefreshFails(t *testing.T) {
	w := newUpdWorld(t, "v1.0.0", "v1.1.0")
	b := cachedBackend(w)
	w.apiStatus.Store(http.StatusForbidden)
	writeCache(t, w.home, time.Now().Add(-25*time.Hour), "v1.1.0", cachedNotes)
	for i := 0; i < 2; i++ {
		got, err := b.CheckUpdate()
		if err != nil || !got.Available || got.Latest != "v1.1.0" || got.URL != cachedNotes {
			t.Fatalf("call %d: %+v, %v", i, got, err)
		}
	}
	if w.apiHits.Load() != 1 {
		t.Fatalf("%d requests; the failed refresh backs off an hour", w.apiHits.Load())
	}
}

func TestTUICheckUpdateRemembersAFailure(t *testing.T) {
	w := newUpdWorld(t, "v1.0.0", "v1.1.0")
	b := cachedBackend(w)
	w.apiStatus.Store(http.StatusForbidden)
	for i := 0; i < 2; i++ {
		if _, err := b.CheckUpdate(); err == nil || err.Error() != "could not check for updates" {
			t.Fatalf("call %d: err = %v", i, err)
		}
	}
	if w.apiHits.Load() != 1 {
		t.Fatalf("a failed check was retried at once: %d requests", w.apiHits.Load())
	}
}

// The check never runs from a command an agent calls (S2): only update,
// doctor and the TUI reach the cache or the releases API.
func TestOnlyUpdateDoctorAndTheTUIReachTheReleasesCheck(t *testing.T) {
	allowed := map[string]bool{"update.go": true, "updatecache.go": true, "doctor.go": true, "tuibackend.go": true, "tuicmd.go": true, "doctorupdate.go": true}
	files, _ := filepath.Glob("*.go")
	for _, f := range files {
		if strings.HasSuffix(f, "_test.go") || allowed[f] {
			continue
		}
		b, _ := os.ReadFile(f)
		for _, banned := range []string{"selfupdate.", "cachedUpdate(", "updateAPI("} {
			if strings.Contains(string(b), banned) {
				t.Errorf("%s uses %s: the release check must not run from here", f, banned)
			}
		}
	}
}

// ---- a check that cannot be recorded makes no request (S2) ----

// The cache path is a directory, so no write can succeed, whoever runs the test.
func unwritableCacheHome(t *testing.T, home string) {
	t.Helper()
	if err := os.Mkdir(filepath.Join(home, cacheFile), 0o700); err != nil {
		t.Fatal(err)
	}
}

func TestAutomaticCheckThatCannotRecordItsAttemptMakesNoRequest(t *testing.T) {
	setVersion(t, "v1.0.0")
	api, w := newAPIStub(t, "v1.1.0"), newWorld(t)
	unwritableCacheHome(t, w.home)
	for i := 0; i < 3; i++ {
		code, out, errs := w.runEnv(api.env(), "", "doctor")
		if _, _, ok := doctorUpdateCheck(t, out); ok || code != exitcode.OK || errs != "" {
			t.Fatalf("doctor %d: code=%d err=%q out=%q", i, code, errs, out)
		}
	}
	for i := 0; i < 2; i++ {
		code, out, errs := cachedCheck(t, api.env(), w.home)
		if code != exitcode.OK || out != `{"current":"v1.0.0","update_available":false}`+"\n" || errs != "" {
			t.Fatalf("--cached %d: code=%d out=%q err=%q", i, code, out, errs)
		}
	}
	if api.hits.Load() != 0 {
		t.Fatalf("a cache that cannot be written still made %d request(s)", api.hits.Load())
	}
}

// The TUI's open-time check is the same: no notice, no request.
func TestTUICheckUpdateThatCannotRecordItsAttemptMakesNoRequest(t *testing.T) {
	w := newUpdWorld(t, "v1.0.0", "v1.1.0")
	b := cachedBackend(w)
	unwritableCacheHome(t, w.home)
	for i := 0; i < 2; i++ {
		if _, err := b.CheckUpdate(); err == nil || err.Error() != "could not check for updates" {
			t.Fatalf("call %d: err = %v", i, err)
		}
	}
	if w.apiHits.Load() != 0 {
		t.Fatalf("%d request(s) made", w.apiHits.Load())
	}
}

// ---- the TUI's `c` key (CheckUpdateNow) ----

// It asks the API whatever the cache holds and leaves the cache file as it was.
func TestTUICheckUpdateNowAsksTheAPIDespiteAFreshCacheAndLeavesItAlone(t *testing.T) {
	w := newUpdWorld(t, "v1.0.0", "v1.1.0")
	b := cachedBackend(w)
	writeCache(t, w.home, time.Now().Add(-time.Minute), "v1.0.0", cachedNotes)
	path := filepath.Join(w.home, cacheFile)
	old := time.Now().Add(-2 * time.Hour)
	if err := os.Chtimes(path, old, old); err != nil {
		t.Fatal(err)
	}
	before, _ := os.ReadFile(path)
	beforeStat, _ := os.Stat(path)
	got, err := b.CheckUpdateNow()
	want := tui.UpdateInfo{Current: "v1.0.0", Latest: "v1.1.0", URL: w.srv.URL + "/notes", Available: true}
	if err != nil || got != want || w.apiHits.Load() != 1 {
		t.Fatalf("got %+v, %v after %d request(s); want %+v and one request", got, err, w.apiHits.Load(), want)
	}
	after, _ := os.ReadFile(path)
	afterStat, _ := os.Stat(path)
	if string(after) != string(before) || !afterStat.ModTime().Equal(beforeStat.ModTime()) {
		t.Fatalf("the cache file was touched: %q -> %q", before, after)
	}
	if _, err := b.CheckUpdateNow(); err != nil || w.apiHits.Load() != 2 {
		t.Fatalf("a second `c` must ask again: err=%v hits=%d", err, w.apiHits.Load())
	}
}

func TestTUICheckUpdateNowWritesNoCacheWhenThereIsNone(t *testing.T) {
	w := newUpdWorld(t, "v1.0.0", "v1.1.0")
	b := cachedBackend(w)
	if _, err := b.CheckUpdateNow(); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(w.home, cacheFile)); !os.IsNotExist(err) {
		t.Fatalf("a cache was written: %v", err)
	}
}

// A failure is one fixed line: no URL, no status, no response text.
func TestTUICheckUpdateNowFailureIsAFixedLine(t *testing.T) {
	w := newUpdWorld(t, "v1.0.0", "v1.1.0")
	b := cachedBackend(w)
	w.apiStatus.Store(http.StatusForbidden)
	_, err := b.CheckUpdateNow()
	if err == nil || err.Error() != "could not check for updates" {
		t.Fatalf("err = %v", err)
	}
	w.apiStatus.Store(0)
	w.srv.Close()
	if _, err := b.CheckUpdateNow(); err == nil || err.Error() != "could not check for updates" {
		t.Fatalf("closed server: err = %v", err)
	}
}
