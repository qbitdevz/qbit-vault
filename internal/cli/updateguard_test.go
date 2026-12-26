package cli

import (
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync/atomic"
	"testing"
)

// guardProxy makes any request made through http.DefaultTransport by this
// package's tests to a host that is not loopback fail loudly: no test may reach
// the real github.com or api.github.com, not even the web fallback of S9.1 of
// odd/tasks/update-notice.md when only the API override is set. It is the
// transport's Proxy hook, which sees the request URL (the transport stays an
// *http.Transport, which other code clones). It panics, so a request whose
// error the code under test swallows (a failed check is remembered, not shown)
// still fails the run. It is installed before TestMain runs, and no proxy is
// ever used.
func guardProxy(r *http.Request) (*url.URL, error) {
	host := r.URL.Hostname()
	if ip := net.ParseIP(host); host != "localhost" && (ip == nil || !ip.IsLoopback()) {
		if !guardSelfTest.Load() {
			guardTripped.Store(&host)
		}
		panic("test guard: request to a non-loopback host: " + host)
	}
	return nil, nil
}

// guardTripped records the first non-loopback host a test reached; TestMain
// fails the run on it. guardSelfTest marks the guard's own test, which reaches
// such a host on purpose.
var (
	guardTripped  atomic.Pointer[string]
	guardSelfTest atomic.Bool
)

func init() { http.DefaultTransport.(*http.Transport).Proxy = guardProxy }

func TestGuardRefusesANonLoopbackRequest(t *testing.T) {
	guardSelfTest.Store(true)
	defer guardSelfTest.Store(false)
	for _, host := range []string{"github.com", "api.github.com"} {
		func() {
			defer func() {
				v := recover()
				if s, _ := v.(string); !strings.Contains(s, host) {
					t.Fatalf("%s: recovered %v", host, v)
				}
			}()
			req, _ := http.NewRequest(http.MethodGet, "https://"+host+"/", nil)
			http.DefaultClient.Do(req)
			t.Fatalf("%s: the guard let the request through", host)
		}()
	}
}
