package selfupdate

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/qbitdevz/qbit-vault/internal/minisign/minisigntest"
)

var testSignerOther = minisigntest.New(2)

// Tests of odd/tasks/update-notice.md S9: when the releases API answers 403 or
// 429, the latest release is found without it, through the redirect of
// <web>/qbitdevz/qbit-vault/releases/latest, and its assets are downloaded
// from <web>/qbitdevz/qbit-vault/releases/download/<tag>/<asset>.

const (
	webRepo   = "/qbitdevz/qbit-vault/releases"
	webNow    = 1_800_000_000 // the clock of these tests, unix seconds
	rateLimit = "GitHub's release API limit for this network is used up; try again"
)

// webFake is a releases API plus GitHub's web side: the redirect of
// /releases/latest, the tag page and the assets (which redirect to a blob
// host, like GitHub's).
type webFake struct {
	srv *httptest.Server

	apiStatus atomic.Int32
	apiHeader http.Header
	apiHits   atomic.Int32
	latest    atomic.Int32 // requests to /releases/latest
	tagPage   atomic.Int32 // requests to /releases/tag/ (a followed redirect)

	mu         sync.Mutex
	paths      []string // asset paths requested under /releases/download/
	userAgents []string
	methods    []string

	tag          string
	location     func(base, tag string) (string, bool) // the Location header; false: none
	latestStatus int                                   // 0: 302
	assets       map[string][]byte
	checksums    string
	sign         func(sums string) []byte // nil: no checksums.txt.minisig
}

func newWebFake(t *testing.T) *webFake {
	t.Helper()
	f := &webFake{tag: "v1.1.0", assets: map[string][]byte{}, apiHeader: http.Header{}}
	f.location = func(base, tag string) (string, bool) { return base + webRepo + "/tag/" + tag, true }
	f.sign = func(sums string) []byte {
		return testSigner.Sign([]byte(sums), "timestamp:1 file:checksums.txt version:v1.1.0")
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/api", func(w http.ResponseWriter, r *http.Request) {
		f.apiHits.Add(1)
		for k, v := range f.apiHeader {
			w.Header()[k] = v
		}
		http.Error(w, "no", int(f.apiStatus.Load()))
	})
	mux.HandleFunc(webRepo+"/latest", func(w http.ResponseWriter, r *http.Request) {
		f.latest.Add(1)
		f.mu.Lock()
		f.userAgents = append(f.userAgents, r.Header.Get("User-Agent"))
		f.methods = append(f.methods, r.Method)
		f.mu.Unlock()
		if f.latestStatus != 0 {
			w.WriteHeader(f.latestStatus)
			return
		}
		if loc, ok := f.location(f.srv.URL, f.tag); ok {
			w.Header().Set("Location", loc)
		}
		w.WriteHeader(http.StatusFound)
	})
	mux.HandleFunc(webRepo+"/tag/", func(w http.ResponseWriter, r *http.Request) {
		f.tagPage.Add(1)
		fmt.Fprint(w, "<html>release notes</html>")
	})
	mux.HandleFunc(webRepo+"/download/", func(w http.ResponseWriter, r *http.Request) {
		f.mu.Lock()
		f.paths = append(f.paths, r.URL.Path)
		f.mu.Unlock()
		http.Redirect(w, r, "/blob/"+r.URL.Path[strings.LastIndex(r.URL.Path, "/")+1:], http.StatusFound)
	})
	mux.HandleFunc("/blob/", func(w http.ResponseWriter, r *http.Request) {
		name := strings.TrimPrefix(r.URL.Path, "/blob/")
		switch name {
		case "checksums.txt":
			fmt.Fprint(w, f.checksums)
		case "checksums.txt.minisig":
			if f.sign == nil {
				http.NotFound(w, r)
				return
			}
			w.Write(f.sign(f.checksums))
		default:
			b, ok := f.assets[name]
			if !ok {
				http.NotFound(w, r)
				return
			}
			w.Write(b)
		}
	})
	f.srv = httptest.NewServer(mux)
	t.Cleanup(f.srv.Close)
	f.apiStatus.Store(http.StatusForbidden)
	return f
}

func (f *webFake) client() *Client {
	c := NewClient("v1.0.0", f.srv.URL+"/api")
	c.Web = f.srv.URL
	c.Key = testSigner.Pub
	c.Now = func() time.Time { return time.Unix(webNow, 0) }
	return c
}

func (f *webFake) setLinux(t *testing.T, binary []byte) {
	a := tarGz(t, "qbit-vault", binary)
	f.assets["qbit-vault_linux_amd64.tar.gz"] = a
	f.checksums = sum(a) + "  qbit-vault_linux_amd64.tar.gz\n" + strings.Repeat("0", 64) + "  other.zip\n"
}

func (f *webFake) downloaded() []string {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]string(nil), f.paths...)
}

func TestLatestFallsBackToTheWebRedirectWhenTheAPIIsLimited(t *testing.T) {
	for _, status := range []int{http.StatusForbidden, http.StatusTooManyRequests} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			f := newWebFake(t)
			f.apiStatus.Store(int32(status))
			f.apiHeader.Set("X-RateLimit-Remaining", "0")
			rel, err := f.client().Latest(context.Background())
			if err != nil || rel.Tag != "v1.1.0" || rel.URL != f.srv.URL+webRepo+"/tag/v1.1.0" {
				t.Fatalf("%+v %v", rel, err)
			}
			if f.apiHits.Load() != 1 || f.latest.Load() != 1 {
				t.Fatalf("api=%d latest=%d", f.apiHits.Load(), f.latest.Load())
			}
			if f.tagPage.Load() != 0 {
				t.Fatal("the redirect was followed")
			}
			if len(f.methods) != 1 || f.methods[0] != http.MethodGet || f.userAgents[0] != "qbit-vault/v1.0.0" {
				t.Fatalf("methods=%v user agents=%v", f.methods, f.userAgents)
			}
		})
	}
}

// Only a 403 or a 429 asks the web side; every other failure keeps today's error.
func TestLatestOtherFailuresDoNotFallBack(t *testing.T) {
	for _, status := range []int{400, 401, 404, 500, 502, 503} {
		t.Run(strconv.Itoa(status), func(t *testing.T) {
			f := newWebFake(t)
			f.apiStatus.Store(int32(status))
			_, err := f.client().Latest(context.Background())
			want := fmt.Sprintf("could not query the releases: server answered %d", status)
			if err == nil || err.Error() != want {
				t.Fatalf("err = %v, want %q", err, want)
			}
			if f.latest.Load() != 0 {
				t.Fatal("the web side was asked")
			}
		})
	}
	t.Run("the API cannot be reached", func(t *testing.T) {
		f := newWebFake(t)
		c := f.client()
		c.API = "http://127.0.0.1:1/api"
		_, err := c.Latest(context.Background())
		if err == nil || err.Error() != "could not query the releases: request failed" || f.latest.Load() != 0 {
			t.Fatalf("err = %v, latest hits %d", err, f.latest.Load())
		}
	})
	t.Run("the API answers 200 with a body that is not a release", func(t *testing.T) {
		f := newFake(t)
		f.apiBody = func(string) string { return "{" }
		c := f.client()
		c.Web = f.srv.URL
		if _, err := c.Latest(context.Background()); err == nil || err.Error() != "the releases answer is not valid" {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestLatestFallbackAcceptsOnlyTheExactReleaseLocation(t *testing.T) {
	cases := map[string]func(base, tag string) (string, bool){
		"another repository": func(base, tag string) (string, bool) {
			return base + "/evil/qbit-vault/releases/tag/" + tag, true
		},
		"another owner": func(base, tag string) (string, bool) {
			return base + "/qbitdevz/other/releases/tag/" + tag, true
		},
		"another host": func(base, tag string) (string, bool) {
			return "https://evil.example/qbitdevz/qbit-vault/releases/tag/" + tag, true
		},
		"another scheme": func(base, tag string) (string, bool) {
			return "https" + strings.TrimPrefix(base, "http") + webRepo + "/tag/" + tag, true
		},
		"a relative location": func(base, tag string) (string, bool) { return webRepo + "/tag/" + tag, true },
		"no location":         func(base, tag string) (string, bool) { return "", false },
		"an empty location":   func(base, tag string) (string, bool) { return "", true },
		"not a tag page":      func(base, tag string) (string, bool) { return base + webRepo + "/download/" + tag, true },
		"a tag that is not a release": func(base, tag string) (string, bool) {
			return base + webRepo + "/tag/latest", true
		},
		"a tag that is not semver": func(base, tag string) (string, bool) { return base + webRepo + "/tag/v1.2", true },
		// The API path never picks a pre-release; the fallback must not either.
		"a pre-release tag": func(base, tag string) (string, bool) { return base + webRepo + "/tag/v1.1.0-rc1", true },
		"no v prefix":       func(base, tag string) (string, bool) { return base + webRepo + "/tag/1.1.0", true },
		"an empty tag":      func(base, tag string) (string, bool) { return base + webRepo + "/tag/", true },
		"a tag with a path": func(base, tag string) (string, bool) {
			return base + webRepo + "/tag/" + tag + "/../v9.9.9", true
		},
		"a tag with a query": func(base, tag string) (string, bool) {
			return base + webRepo + "/tag/" + tag + "?next=https://evil.example", true
		},
		"a tag with a fragment": func(base, tag string) (string, bool) {
			return base + webRepo + "/tag/" + tag + "#x", true
		},
		"a tag with a trailing slash": func(base, tag string) (string, bool) {
			return base + webRepo + "/tag/" + tag + "/", true
		},
		"credentials in the host": func(base, tag string) (string, bool) {
			return strings.Replace(base, "http://", "http://user:pw@", 1) + webRepo + "/tag/" + tag, true
		},
		"another case": func(base, tag string) (string, bool) {
			return base + strings.ToUpper(webRepo) + "/tag/" + tag, true
		},
	}
	for name, loc := range cases {
		t.Run(name, func(t *testing.T) {
			f := newWebFake(t)
			f.location = loc
			rel, err := f.client().Latest(context.Background())
			if err == nil {
				t.Fatalf("accepted: %+v", rel)
			}
			if err.Error() != "could not query the releases: server answered 403" {
				t.Fatalf("err = %v", err)
			}
			if f.tagPage.Load() != 0 {
				t.Fatal("the redirect was followed")
			}
		})
	}
	for _, status := range []int{200, 204, 404, 500} {
		t.Run("an answer of "+strconv.Itoa(status), func(t *testing.T) {
			f := newWebFake(t)
			f.latestStatus = status
			if rel, err := f.client().Latest(context.Background()); err == nil {
				t.Fatalf("accepted: %+v", rel)
			}
		})
	}
	// Every 3xx that carries the pinned Location is a redirect, not only 302.
	for _, status := range []int{301, 303, 307, 308} {
		t.Run("a redirect of "+strconv.Itoa(status), func(t *testing.T) {
			f := newWebFake(t)
			f.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				if r.URL.Path == "/api" {
					http.Error(w, "no", 403)
					return
				}
				w.Header().Set("Location", f.srv.URL+webRepo+"/tag/v1.1.0")
				w.WriteHeader(status)
			})
			if rel, err := f.client().Latest(context.Background()); err != nil || rel.Tag != "v1.1.0" {
				t.Fatalf("%+v %v", rel, err)
			}
		})
	}
}

func TestLatestFallbackHonorsTheWebBaseRules(t *testing.T) {
	t.Run("no web base: nothing is asked", func(t *testing.T) {
		f := newWebFake(t)
		c := f.client()
		c.Web = ""
		_, err := c.Latest(context.Background())
		if err == nil || err.Error() != "could not query the releases: server answered 403" || f.latest.Load() != 0 {
			t.Fatalf("err = %v, latest hits %d", err, f.latest.Load())
		}
	})
	t.Run("plain http to a host that is not loopback is refused before any request", func(t *testing.T) {
		f := newWebFake(t)
		c := f.client()
		c.Web = "http://example.com" // the guard transport panics if a request is made
		if _, err := c.Latest(context.Background()); err == nil || err.Error() != "could not query the releases: server answered 403" {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("a trailing slash in the base changes nothing", func(t *testing.T) {
		f := newWebFake(t)
		c := f.client()
		c.Web = f.srv.URL + "/"
		if rel, err := c.Latest(context.Background()); err != nil || rel.Tag != "v1.1.0" {
			t.Fatalf("%+v %v", rel, err)
		}
	})
}

func TestLatestFallbackStopsWithItsContext(t *testing.T) {
	f := newWebFake(t)
	f.srv.Config.Handler = http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api" {
			http.Error(w, "no", 403)
			return
		}
		<-r.Context().Done() // never answers
	})
	ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
	defer cancel()
	start := time.Now()
	_, err := f.client().Latest(ctx)
	if err == nil || time.Since(start) > 5*time.Second {
		t.Fatalf("err = %v after %v", err, time.Since(start))
	}
}

// S9.2: the plain sentence, only when the API said its limit was reached and
// the web side did not work either.
func TestLatestRateLimitMessage(t *testing.T) {
	reset := func(d time.Duration) string { return strconv.FormatInt(webNow+int64(d/time.Second), 10) }
	cases := []struct {
		name   string
		status int
		header map[string]string
		want   string
	}{
		{"403 with the limit reached and a reset in 450 s", 403, map[string]string{"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": reset(450 * time.Second)}, rateLimit + " in 8 minutes"},
		{"the minutes round up", 403, map[string]string{"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": reset(61 * time.Second)}, rateLimit + " in 2 minutes"},
		{"an exact number of minutes", 403, map[string]string{"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": reset(2 * time.Minute)}, rateLimit + " in 2 minutes"},
		{"an hour", 403, map[string]string{"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": reset(time.Hour)}, rateLimit + " in 60 minutes"},
		{"one second left is one minute", 403, map[string]string{"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": reset(time.Second)}, rateLimit + " in 1 minute"},
		{"429 with a reset", 429, map[string]string{"X-RateLimit-Reset": reset(120 * time.Second)}, rateLimit + " in 2 minutes"},
		{"429 with no headers", 429, nil, rateLimit + " later"},
		{"403 with the limit reached and no reset", 403, map[string]string{"X-RateLimit-Remaining": "0"}, rateLimit + " later"},
		{"a reset in the past", 403, map[string]string{"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": reset(-time.Minute)}, rateLimit + " later"},
		{"a reset that is now", 403, map[string]string{"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": reset(0)}, rateLimit + " later"},
		{"a reset that is not a number", 403, map[string]string{"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "soon"}, rateLimit + " later"},
		{"a reset more than a day away", 403, map[string]string{"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": reset(25 * time.Hour)}, rateLimit + " later"},
		{"a reset that is negative", 403, map[string]string{"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "-5"}, rateLimit + " later"},
		{"a reset beyond any limit", 403, map[string]string{"X-RateLimit-Remaining": "0", "X-RateLimit-Reset": "99999999999999999999"}, rateLimit + " later"},
		{"403 with requests left is not a limit", 403, map[string]string{"X-RateLimit-Remaining": "7", "X-RateLimit-Reset": reset(time.Minute)}, "server answered 403"},
		{"403 with no headers is not a limit", 403, nil, "server answered 403"},
	}
	for _, c := range cases {
		t.Run(c.name, func(t *testing.T) {
			f := newWebFake(t)
			f.apiStatus.Store(int32(c.status))
			for k, v := range c.header {
				f.apiHeader.Set(k, v)
			}
			f.latestStatus = http.StatusInternalServerError // the web side fails too
			_, err := f.client().Latest(context.Background())
			if err == nil || err.Error() != "could not query the releases: "+c.want {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
			if f.latest.Load() != 1 {
				t.Fatalf("the web side was asked %d times", f.latest.Load())
			}
		})
	}
	t.Run("the limit is said without a web side too", func(t *testing.T) {
		f := newWebFake(t)
		f.apiStatus.Store(429)
		c := f.client()
		c.Web = ""
		_, err := c.Latest(context.Background())
		if err == nil || err.Error() != "could not query the releases: "+rateLimit+" later" || f.latest.Load() != 0 {
			t.Fatalf("err = %v, latest hits %d", err, f.latest.Load())
		}
	})
	t.Run("a wrong redirect target is told as the limit", func(t *testing.T) {
		f := newWebFake(t)
		f.apiHeader.Set("X-RateLimit-Remaining", "0")
		f.location = func(base, tag string) (string, bool) { return "https://evil.example/x", true }
		_, err := f.client().Latest(context.Background())
		if err == nil || err.Error() != "could not query the releases: "+rateLimit+" later" {
			t.Fatalf("err = %v", err)
		}
	})
	t.Run("the real clock is used by default", func(t *testing.T) {
		f := newWebFake(t)
		f.apiHeader.Set("X-RateLimit-Remaining", "0")
		f.apiHeader.Set("X-RateLimit-Reset", strconv.FormatInt(time.Now().Add(5*time.Minute).Unix(), 10))
		f.latestStatus = 500
		c := f.client()
		c.Now = nil
		_, err := c.Latest(context.Background())
		if err == nil || err.Error() != "could not query the releases: "+rateLimit+" in 5 minutes" {
			t.Fatalf("err = %v", err)
		}
	})
}

func TestRateLimitErrorKeepsTheStatusDetail(t *testing.T) {
	f := newWebFake(t)
	f.apiHeader.Set("X-RateLimit-Remaining", "0")
	f.latestStatus = 500
	_, err := f.client().Latest(context.Background())
	if !errors.Is(err, ErrRateLimited) {
		t.Fatalf("errors.Is(ErrRateLimited) = false for %v", err)
	}
}

func TestDownloadThroughTheWebURLs(t *testing.T) {
	f := newWebFake(t)
	f.setLinux(t, []byte("NEWBIN"))
	c := f.client()
	rel, err := c.Latest(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	name, err := c.Download(context.Background(), rel, "linux", "amd64", dir)
	if err != nil {
		t.Fatal(err)
	}
	if b, _ := os.ReadFile(name); string(b) != "NEWBIN" {
		t.Fatalf("binary = %q", b)
	}
	base := webRepo + "/download/v1.1.0/"
	want := []string{base + "qbit-vault_linux_amd64.tar.gz", base + "checksums.txt", base + "checksums.txt.minisig"}
	if got := f.downloaded(); strings.Join(got, "\n") != strings.Join(want, "\n") {
		t.Fatalf("downloaded %v, want %v", got, want)
	}
	if f.apiHits.Load() != 1 {
		t.Fatalf("the API was asked %d times", f.apiHits.Load())
	}
}

func TestDownloadThroughTheWebURLsKeepsEveryCheck(t *testing.T) {
	other := testSignerOther
	cases := map[string]struct {
		mutate func(f *webFake)
		want   string
		signed bool // errors.Is ErrNotSigned
	}{
		"checksum mismatch": {func(f *webFake) {
			f.checksums = strings.Repeat("b", 64) + "  qbit-vault_linux_amd64.tar.gz\n"
		}, "checksum mismatch", false},
		"a line missing":     {func(f *webFake) { f.checksums = strings.Repeat("b", 64) + "  other.tar.gz\n" }, "is not listed in checksums.txt", false},
		"no signature (404)": {func(f *webFake) { f.sign = nil }, "not signed", true},
		"signed by another key": {func(f *webFake) {
			f.sign = func(sums string) []byte {
				return other.Sign([]byte(sums), "timestamp:1 file:checksums.txt version:v1.1.0")
			}
		}, "not signed", true},
		"a malformed signature": {func(f *webFake) { f.sign = func(string) []byte { return []byte("not a signature\n") } }, "not signed", true},
		"the archive is gone":   {func(f *webFake) { delete(f.assets, "qbit-vault_linux_amd64.tar.gz") }, "could not download qbit-vault_linux_amd64.tar.gz: server answered 404", false},
	}
	for name, c := range cases {
		t.Run(name, func(t *testing.T) {
			f := newWebFake(t)
			f.setLinux(t, []byte("NEWBIN"))
			cl := f.client()
			rel, err := cl.Latest(context.Background())
			if err != nil {
				t.Fatal(err)
			}
			c.mutate(f)
			dir := t.TempDir()
			_, err = cl.Download(context.Background(), rel, "linux", "amd64", dir)
			if err == nil || !strings.Contains(err.Error(), c.want) {
				t.Fatalf("err = %v, want %q", err, c.want)
			}
			if errors.Is(err, ErrNotSigned) != c.signed {
				t.Fatalf("ErrNotSigned = %v for %v", !c.signed, err)
			}
			empty(t, dir)
		})
	}
}

func TestDownloadOfAnAPIReleaseStillUsesItsAssetURLs(t *testing.T) {
	// A release that came from the API keeps the URLs the API listed, whatever
	// the web base is.
	f := newFake(t)
	f.setLinux(t, []byte("NEWBIN"))
	c := f.client()
	c.Web = "https://web.invalid"
	rel, err := c.Latest(context.Background())
	if err != nil {
		t.Fatal(err)
	}
	if _, err := c.Download(context.Background(), rel, "linux", "amd64", t.TempDir()); err != nil {
		t.Fatal(err)
	}
	if f.hits.Load() != 3 {
		t.Fatalf("asset downloads = %d", f.hits.Load())
	}
}

// The cached check uses the same lookup: a rate-limited API no longer records a
// failure when the web side works.
func TestCacheRecordsTheReleaseFoundThroughTheWebSide(t *testing.T) {
	f := newWebFake(t)
	f.apiHeader.Set("X-RateLimit-Remaining", "0")
	c, clk, _ := newCache(t)
	e := c.Get(context.Background(), f.client())
	if e.Latest != "v1.1.0" || e.Failed || e.URL != f.srv.URL+webRepo+"/tag/v1.1.0" {
		t.Fatalf("entry = %+v", e)
	}
	raw := rawCache(t, c)
	if raw["latest"] != "v1.1.0" || raw["url"] != e.URL || raw["failed"] != nil || len(raw) != 3 {
		t.Fatalf("cache file = %v", raw)
	}
	// A day's answer: no further request.
	clk.now = clk.now.Add(23 * time.Hour)
	if e := c.Get(context.Background(), f.client()); e.Latest != "v1.1.0" || f.apiHits.Load() != 1 || f.latest.Load() != 1 {
		t.Fatalf("entry %+v, api=%d latest=%d", e, f.apiHits.Load(), f.latest.Load())
	}
}

func TestCacheStillRecordsAFailureWhenTheWebSideFailsToo(t *testing.T) {
	f := newWebFake(t)
	f.latestStatus = http.StatusInternalServerError
	c, _, _ := newCache(t)
	e := c.Get(context.Background(), f.client())
	if e.Latest != "" || !e.Failed {
		t.Fatalf("entry = %+v", e)
	}
	raw := rawCache(t, c)
	if raw["failed"] != true || raw["latest"] != nil {
		t.Fatalf("cache file = %v", raw)
	}
}
