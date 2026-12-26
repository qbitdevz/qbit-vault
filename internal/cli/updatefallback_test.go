package cli

import (
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/qbitdevz/qbit-vault/internal/exitcode"
	"github.com/qbitdevz/qbit-vault/internal/selfupdate"
)

// Tests of odd/tasks/update-notice.md S9: with the releases API rate-limited
// (403 or 429), `update`, `update --check` (human and --json) and the cached
// check find the release through the redirect of
// <web>/qbitdevz/qbit-vault/releases/latest and download its assets from
// <web>/qbitdevz/qbit-vault/releases/download/<tag>/<asset>. The web base is
// QBIT_VAULT_RELEASES_WEB in tests.

const (
	webReleasesPath = "/qbitdevz/qbit-vault/releases"
	apiLimitedErr   = "error: could not query the releases: "
	limitSentence   = "GitHub's release API limit for this network is used up; try again"
)

// webSide is GitHub's web side served by the world's test server.
type webSide struct {
	latest   atomic.Int32 // requests to /releases/latest
	tagPage  atomic.Int32 // requests to /releases/tag/ (a followed redirect)
	mu       sync.Mutex
	paths    []string
	location func(base, tag string) (string, bool)
	status   int // when set, /releases/latest answers with it instead of redirecting
}

// enableWeb adds the web side to w's server and points the client at it.
func (w *updWorld) enableWeb() *webSide {
	w.t.Helper()
	web := &webSide{}
	web.location = func(base, tag string) (string, bool) { return base + webReleasesPath + "/tag/" + tag, true }
	assets := w.srv.Config.Handler
	mux := http.NewServeMux()
	mux.Handle("/", assets)
	mux.HandleFunc(webReleasesPath+"/latest", func(rw http.ResponseWriter, r *http.Request) {
		web.latest.Add(1)
		if web.status != 0 {
			rw.WriteHeader(web.status)
			return
		}
		if loc, ok := web.location(w.srv.URL, w.latest); ok {
			rw.Header().Set("Location", loc)
		}
		rw.WriteHeader(http.StatusFound)
	})
	mux.HandleFunc(webReleasesPath+"/tag/", func(rw http.ResponseWriter, r *http.Request) {
		web.tagPage.Add(1)
	})
	mux.HandleFunc(webReleasesPath+"/download/", func(rw http.ResponseWriter, r *http.Request) {
		web.mu.Lock()
		web.paths = append(web.paths, r.URL.Path)
		web.mu.Unlock()
		// Served by the asset handler of the world, as GitHub's own redirect would.
		r.URL.Path = "/dl/" + r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:]
		assets.ServeHTTP(rw, r)
	})
	w.srv.Config.Handler = mux
	w.env["QBIT_VAULT_RELEASES_WEB"] = w.srv.URL
	return web
}

func (web *webSide) downloaded() []string {
	web.mu.Lock()
	defer web.mu.Unlock()
	return append([]string(nil), web.paths...)
}

// limited makes the world's API answer like GitHub's when the limit is used up.
func (w *updWorld) limited(status int, reset time.Duration) {
	w.apiStatus.Store(int32(status))
	w.apiHeader = http.Header{"X-RateLimit-Remaining": {"0"}}
	if reset != 0 {
		w.apiHeader.Set("X-RateLimit-Reset", strconv.FormatInt(time.Now().Add(reset).Unix(), 10))
	}
}

func TestUpdateCheckFindsTheReleaseThroughTheRedirectWhenTheAPIIsLimited(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusTooManyRequests} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			w := newUpdWorld(t, "v1.0.0", "v1.1.0")
			web := w.enableWeb()
			w.limited(status, 10*time.Minute)

			code, out, errs := w.run("--check")
			if code != exitcode.OK || out != "update available: v1.0.0 -> v1.1.0\n" || errs != "" {
				t.Fatalf("human: code=%d out=%q err=%q", code, out, errs)
			}
			code, out, errs = run(t, w.env, "update", "--check", "--json")
			if code != exitcode.OK || errs != "" ||
				out != `{"ok":true,"current":"v1.0.0","latest":"v1.1.0","update_available":true}`+"\n" {
				t.Fatalf("json: code=%d out=%q err=%q", code, out, errs)
			}
			if w.apiHits.Load() != 2 || web.latest.Load() != 2 || web.tagPage.Load() != 0 || w.hits.Load() != 0 {
				t.Fatalf("api=%d latest=%d tag page=%d downloads=%d", w.apiHits.Load(), web.latest.Load(), web.tagPage.Load(), w.hits.Load())
			}
			w.noVault()
		})
	}
}

func TestUpdateUpToDateThroughTheRedirect(t *testing.T) {
	w := newUpdWorld(t, "v1.1.0", "v1.1.0")
	w.enableWeb()
	w.limited(http.StatusForbidden, time.Minute)
	code, out, errs := w.run("--check")
	if code != exitcode.OK || out != "qbit-vault v1.1.0 is up to date\n" || errs != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
}

func TestUpdateDownloadsAndVerifiesThroughTheWebURLs(t *testing.T) {
	w := newUpdWorld(t, "v1.0.0", "v1.1.0")
	web := w.enableWeb()
	w.limited(http.StatusForbidden, 10*time.Minute)
	f := withBackend(t, answers(yes()))
	code, out, errs := w.run()
	want := "updated qbit-vault v1.0.0 -> v1.1.0; restart your agents so they load the new version\n"
	if code != exitcode.OK || out != want || errs != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	if len(f.Calls) != 1 || f.Calls[0].Q != "Update QBit Vault v1.0.0 to v1.1.0?" {
		t.Fatalf("prompt calls: %+v", f.Calls)
	}
	if w.binary() != updNew {
		t.Fatal("binary not replaced")
	}
	base := webReleasesPath + "/download/v1.1.0/"
	got := strings.Join(web.downloaded(), "\n")
	if got != strings.Join([]string{base + "qbit-vault_linux_amd64.tar.gz", base + "checksums.txt", base + "checksums.txt.minisig"}, "\n") {
		t.Fatalf("downloaded:\n%s", got)
	}
	w.onlyBinary()
}

// Verification is unchanged: the SHA-256 and the Minisign signature are
// checked on what the web URLs served.
func TestUpdateThroughTheWebURLsStillVerifies(t *testing.T) {
	for name, mutate := range map[string]func(w *updWorld){
		"no signature":      func(w *updWorld) { w.sig = nil },
		"checksum mismatch": func(w *updWorld) { w.checksums = strings.Repeat("b", 64) + "  qbit-vault_linux_amd64.tar.gz\n" },
	} {
		t.Run(name, func(t *testing.T) {
			w := newUpdWorld(t, "v1.0.0", "v1.1.0")
			w.enableWeb()
			w.limited(http.StatusForbidden, time.Minute)
			mutate(w)
			withBackend(t, answers(yes()))
			code, out, errs := w.run()
			if code != exitcode.Failure || out != "" || !strings.HasPrefix(errs, "error: ") {
				t.Fatalf("code=%d out=%q err=%q", code, out, errs)
			}
			if name == "no signature" && errs != updNotSigned {
				t.Fatalf("err=%q", errs)
			}
			if w.binary() != updOld || len(w.resyncs) != 0 {
				t.Fatal("the installed binary must stay byte-identical")
			}
			w.onlyBinary()
		})
	}
}

func TestUpdateRefusesAnyOtherRedirectTarget(t *testing.T) {
	cases := map[string]func(base, tag string) (string, bool){
		"another repository": func(base, tag string) (string, bool) { return base + "/evil/qbit-vault/releases/tag/" + tag, true },
		"another host": func(base, tag string) (string, bool) {
			return "https://evil.example/qbitdevz/qbit-vault/releases/tag/" + tag, true
		},
		"another scheme": func(base, tag string) (string, bool) {
			return "https" + strings.TrimPrefix(base, "http") + webReleasesPath + "/tag/" + tag, true
		},
		"a tag that is not a release": func(base, tag string) (string, bool) { return base + webReleasesPath + "/tag/latest", true },
		"no Location":                 func(base, tag string) (string, bool) { return "", false },
	}
	for name, loc := range cases {
		t.Run(name, func(t *testing.T) {
			w := newUpdWorld(t, "v1.0.0", "v1.1.0")
			web := w.enableWeb()
			web.location = loc
			w.apiStatus.Store(http.StatusForbidden) // no rate-limit headers
			code, out, errs := w.run("--check")
			if code != exitcode.Failure || out != "" || errs != apiLimitedErr+"server answered 403\n" {
				t.Fatalf("code=%d out=%q err=%q", code, out, errs)
			}
			if web.tagPage.Load() != 0 || w.hits.Load() != 0 {
				t.Fatal("the redirect was followed")
			}
		})
	}
	t.Run("a 200", func(t *testing.T) {
		w := newUpdWorld(t, "v1.0.0", "v1.1.0")
		web := w.enableWeb()
		web.status = http.StatusOK
		w.apiStatus.Store(http.StatusForbidden)
		code, out, errs := w.run("--check")
		if code != exitcode.Failure || out != "" || errs != apiLimitedErr+"server answered 403\n" {
			t.Fatalf("code=%d out=%q err=%q", code, out, errs)
		}
	})
}

func TestUpdateOtherAPIFailuresDoNotAskTheWebSide(t *testing.T) {
	for _, status := range []int{404, 500, 503} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			w := newUpdWorld(t, "v1.0.0", "v1.1.0")
			web := w.enableWeb()
			w.apiStatus.Store(int32(status))
			code, out, errs := w.run("--check")
			if code != exitcode.Failure || out != "" || errs != apiLimitedErr+"server answered "+strconv.Itoa(status)+"\n" {
				t.Fatalf("code=%d out=%q err=%q", code, out, errs)
			}
			if web.latest.Load() != 0 {
				t.Fatal("the web side was asked")
			}
		})
	}
}

// S9.2: when neither way works and the API said its limit was reached, the
// error says so, with the minutes from X-RateLimit-Reset when it has them.
func TestUpdateSaysThatTheLimitIsUsedUpWhenNeitherWayWorks(t *testing.T) {
	t.Run("with the minutes", func(t *testing.T) {
		w := newUpdWorld(t, "v1.0.0", "v1.1.0")
		web := w.enableWeb()
		web.status = http.StatusInternalServerError
		w.limited(http.StatusForbidden, 5*time.Minute)
		code, out, errs := w.run("--check")
		if code != exitcode.Failure || out != "" || errs != apiLimitedErr+limitSentence+" in 5 minutes\n" {
			t.Fatalf("code=%d out=%q err=%q", code, out, errs)
		}
	})
	t.Run("without the minutes", func(t *testing.T) {
		w := newUpdWorld(t, "v1.0.0", "v1.1.0")
		web := w.enableWeb()
		web.status = http.StatusInternalServerError
		w.limited(http.StatusTooManyRequests, 0)
		code, out, errs := w.run("--check")
		if code != exitcode.Failure || out != "" || errs != apiLimitedErr+limitSentence+" later\n" {
			t.Fatalf("code=%d out=%q err=%q", code, out, errs)
		}
	})
	t.Run("the update command too, with nothing changed", func(t *testing.T) {
		w := newUpdWorld(t, "v1.0.0", "v1.1.0")
		web := w.enableWeb()
		web.status = http.StatusInternalServerError
		w.limited(http.StatusForbidden, 5*time.Minute)
		f := withBackend(t, answers(yes()))
		code, out, errs := w.run()
		if code != exitcode.Failure || out != "" || errs != apiLimitedErr+limitSentence+" in 5 minutes\n" {
			t.Fatalf("code=%d out=%q err=%q", code, out, errs)
		}
		if len(f.Calls) != 0 || w.binary() != updOld {
			t.Fatal("nothing may be asked or changed")
		}
		w.onlyBinary()
	})
	t.Run("a 403 that is not the limit keeps the status", func(t *testing.T) {
		w := newUpdWorld(t, "v1.0.0", "v1.1.0")
		web := w.enableWeb()
		web.status = http.StatusInternalServerError
		w.apiStatus.Store(http.StatusForbidden)
		w.apiHeader = http.Header{"X-RateLimit-Remaining": {"12"}}
		_, _, errs := w.run("--check")
		if errs != apiLimitedErr+"server answered 403\n" {
			t.Fatalf("err=%q", errs)
		}
	})
}

// With only the API override set (every existing test) the fallback must not
// reach the real github.com: it is used only when the web base is the real one
// or explicitly overridden.
func TestUpdateWebBase(t *testing.T) {
	cases := []struct {
		name string
		env  map[string]string
		want string
	}{
		{"nothing set: the real GitHub", nil, "https://github.com"},
		{"only the API overridden: no fallback", map[string]string{"QBIT_VAULT_RELEASES_API": "http://127.0.0.1:1/api"}, ""},
		{"the web base overridden", map[string]string{"QBIT_VAULT_RELEASES_WEB": "http://127.0.0.1:2"}, "http://127.0.0.1:2"},
		{"both overridden", map[string]string{"QBIT_VAULT_RELEASES_API": "http://127.0.0.1:1/api", "QBIT_VAULT_RELEASES_WEB": "http://127.0.0.1:2"}, "http://127.0.0.1:2"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			if got := updateWeb(envFrom(c.env)); got != c.want {
				t.Fatalf("updateWeb = %q, want %q", got, c.want)
			}
		})
	}
	if selfupdate.DefaultWeb != "https://github.com" {
		t.Fatalf("DefaultWeb = %q", selfupdate.DefaultWeb)
	}
}

func TestUpdateWithOnlyTheAPIOverrideNeverAsksAWebSide(t *testing.T) {
	w := newUpdWorld(t, "v1.0.0", "v1.1.0")
	web := w.enableWeb()
	delete(w.env, "QBIT_VAULT_RELEASES_WEB")
	w.limited(http.StatusForbidden, 5*time.Minute)
	code, out, errs := w.run("--check") // the guard transport panics on a request to github.com
	if code != exitcode.Failure || out != "" || errs != apiLimitedErr+limitSentence+" in 5 minutes\n" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	if web.latest.Load() != 0 {
		t.Fatal("the web side was asked")
	}
}

// The cached check uses the same lookup: a rate-limited API no longer records a
// failure when the redirect works.
func TestCachedCheckRecordsTheReleaseFoundThroughTheRedirect(t *testing.T) {
	w := newUpdWorld(t, "v1.0.0", "v1.1.0")
	web := w.enableWeb()
	w.limited(http.StatusForbidden, 10*time.Minute)
	home := t.TempDir()
	env := w.env
	code, out, errs := cachedCheck(t, env, home)
	if code != exitcode.OK || errs != "" ||
		!strings.Contains(out, `"latest":"v1.1.0"`) || !strings.Contains(out, `"update_available":true`) ||
		!strings.Contains(out, `"url":"`+w.srv.URL+webReleasesPath+`/tag/v1.1.0"`) {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	m := readCache(t, home)
	if m["latest"] != "v1.1.0" || m["url"] != w.srv.URL+webReleasesPath+"/tag/v1.1.0" || m["failed"] != nil || len(m) != 3 {
		t.Fatalf("cache = %v", m)
	}
	// A second call is answered from the cache.
	if code, _, _ := cachedCheck(t, env, home); code != exitcode.OK || w.apiHits.Load() != 1 || web.latest.Load() != 1 {
		t.Fatalf("code=%d api=%d latest=%d", code, w.apiHits.Load(), web.latest.Load())
	}
	if _, err := os.Stat(filepath.Join(home, cacheFile)); err != nil {
		t.Fatal(err)
	}
}

func TestCachedCheckStillRecordsAFailureWhenBothWaysFail(t *testing.T) {
	w := newUpdWorld(t, "v1.0.0", "v1.1.0")
	web := w.enableWeb()
	web.status = http.StatusInternalServerError
	w.limited(http.StatusForbidden, 10*time.Minute)
	home := t.TempDir()
	code, out, errs := cachedCheck(t, w.env, home)
	if code != exitcode.OK || errs != "" || strings.Contains(out, `"latest"`) {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	if m := readCache(t, home); m["failed"] != true || m["latest"] != nil {
		t.Fatalf("cache = %v", m)
	}
}

func TestTUICheckUpdateNowFindsTheReleaseThroughTheRedirect(t *testing.T) {
	w := newUpdWorld(t, "v1.0.0", "v1.1.0")
	w.enableWeb()
	w.limited(http.StatusForbidden, 10*time.Minute)
	got, err := updBackend(w).CheckUpdateNow()
	if err != nil || got.Latest != "v1.1.0" || !got.Available || got.URL != w.srv.URL+webReleasesPath+"/tag/v1.1.0" {
		t.Fatalf("got %+v, %v", got, err)
	}
}
