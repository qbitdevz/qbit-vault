package runner

import (
	"context"
	"errors"
	"net"
	"os"
	"runtime"
	"testing"
	"time"

	"github.com/qbitdevz/qbit-vault/internal/secret"
)

// Regression tests of the verification of the agent's connection handling
// (odd/tasks/ssh-keys.md L12 N, L13 R).

// Eviction must not leak goroutines: whatever is held, evicted, turned away or
// closed by stop, the goroutine count comes back.
func TestAgentNoGoroutineLeakAcrossEvictions(t *testing.T) {
	skipNoAgent(t)
	oldE := agentEvictIdle
	agentEvictIdle = 5 * time.Millisecond
	t.Cleanup(func() { agentEvictIdle = oldE })
	base := runtime.NumGoroutine()
	for round := 0; round < 5; round++ {
		ag, _, _, rf := startVerifyAgent(t)
		var conns []net.Conn
		for i := 0; i < maxAgentConns+100; i++ {
			c, err := net.DialTimeout("unix", ag.path, 2*time.Second)
			if err != nil {
				t.Fatalf("round %d, dial %d: %v", round, i, err)
			}
			conns = append(conns, c)
			if i >= maxAgentConns {
				// The agent admits at accept time: the first dial over the
				// cap may be turned away, and a later one evicts a held
				// connection that has been idle for longer than
				// agentEvictIdle. Which connection goes, and the turn-away,
				// are pinned by TestAgentEvictsTheLongestIdleWhenFull and
				// TestAgentCapTurnsAwayTheThirtyThirdConnection; this test
				// only checks the cap and the goroutines.
				time.Sleep(6 * time.Millisecond)
				listOver(c)
			}
		}
		if got := ag.held(); got > maxAgentConns {
			t.Fatalf("round %d: the agent holds %d connections, cap %d", round, got, maxAgentConns)
		}
		ag.stop()
		rf.cleanup()
		for _, c := range conns {
			_ = c.Close()
		}
	}
	var now int
	for i := 0; i < 100; i++ {
		runtime.GC()
		if now = runtime.NumGoroutine(); now <= base {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	if now > base {
		t.Fatalf("goroutines: %d at the start, %d after five rounds of eviction", base, now)
	}
}

// Once the accept loop has given up, a new client must not be left waiting in
// the backlog of a listener nobody serves: it is refused at once.
func TestAgentGivenUpRefusesNewClients(t *testing.T) {
	ln, path, _ := listenerAt(t)
	v := newVerifyKeys(t)
	ag := serveAgent(&flakyListener{Listener: ln, errs: []error{errors.New("boom")}}, path, v.kr)
	t.Cleanup(func() { ag.stop() })
	for i := 0; i < 200 && !ag.acceptFailed(); i++ {
		time.Sleep(10 * time.Millisecond)
	}
	if !ag.acceptFailed() {
		t.Fatal("the failure was not recorded")
	}
	c, err := net.DialTimeout("unix", path, time.Second)
	if err != nil {
		return // refused: the listener is closed
	}
	defer c.Close()
	_ = c.SetReadDeadline(time.Now().Add(500 * time.Millisecond))
	if _, err := c.Read(make([]byte, 1)); err == nil || os.IsTimeout(err) {
		t.Fatalf("a client of a given-up agent was left waiting: %v", err)
	}
}

// failingListener fails every Accept with a permanent error.
type failingListener struct{ net.Listener }

func (failingListener) Accept() (net.Conn, error) { return nil, errors.New("boom") }

// Run reports SSHAgentFailed when the accept loop gave up during the command,
// and not after a normal run.
func TestRunReportsSSHAgentFailedOnlyAfterAFailure(t *testing.T) {
	skipNoAgent(t)
	key, _ := pemOf(t, "ed")
	run := func(fail bool) Result {
		home := shortHome(t)
		helper(t, "sleep", "")
		old := agentListen
		agentListen = func(path string) (net.Listener, error) {
			ln, err := old(path)
			if err == nil && fail {
				return failingListener{ln}, nil
			}
			return ln, err
		}
		t.Cleanup(func() { agentListen = old })
		s := agentSpec(t, home, map[string]secret.Secret{"DEPLOY_ED": key})
		s.Timeout = 300 * time.Millisecond
		res, err := Run(context.Background(), s)
		if err != nil {
			t.Fatal(err)
		}
		return res
	}
	if res := run(false); res.SSHAgentFailed {
		t.Fatal("a normal run reported a failed agent")
	}
	if res := run(true); !res.SSHAgentFailed {
		t.Fatal("a run whose accept loop failed did not report it")
	}
}
