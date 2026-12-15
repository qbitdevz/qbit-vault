package runner

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rsa"
	"encoding/binary"
	"io"
	"log"
	"math/rand/v2"
	"net"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// Regression tests from the independent verification of the SSH agent
// (odd/tasks/ssh-keys.md T1): the wire loop under hostile input, the signing
// rules, the socket under abuse, a large frame, the stale-socket sweep, and the
// idle deadline of a connection.

// verifyKeys is a keyring with one Ed25519 and one RSA key, and what a reply
// must never contain of them.
type verifyKeys struct {
	kr      *sshKeyring
	edPub   ssh.PublicKey
	rsaPub  ssh.PublicKey
	secrets [][]byte // seed, D, P, Q: raw bytes that must never appear in a reply
	lines   []string // the base64 lines of both PEM bodies
}

func newVerifyKeys(t *testing.T) *verifyKeys {
	t.Helper()
	v := &verifyKeys{}
	var keys []sshKey
	for _, kind := range []string{"ed", "rsa"} {
		val, text := pemOf(t, kind)
		signer, wipe, err := parseSSHKey("DEPLOY_"+strings.ToUpper(kind), val)
		if err != nil {
			t.Fatal(err)
		}
		keys = append(keys, sshKey{name: "DEPLOY_" + strings.ToUpper(kind), signer: signer, wipe: wipe})
		raw, err := ssh.ParseRawPrivateKey([]byte(text))
		if err != nil {
			t.Fatal(err)
		}
		switch k := raw.(type) {
		case *ed25519.PrivateKey:
			v.edPub = signer.PublicKey()
			v.secrets = append(v.secrets, k.Seed())
		case *rsa.PrivateKey:
			v.rsaPub = signer.PublicKey()
			v.secrets = append(v.secrets, k.D.Bytes(), k.Primes[0].Bytes(), k.Primes[1].Bytes())
		default:
			t.Fatalf("unexpected key type %T", raw)
		}
		for _, l := range strings.Split(text, "\n") {
			if len(l) >= 20 && !strings.HasPrefix(l, "-----") {
				v.lines = append(v.lines, l)
			}
		}
	}
	v.kr = newSSHKeyring(keys)
	t.Cleanup(v.kr.Wipe)
	return v
}

// leaks reports what of the key material a reply contains, "" when nothing.
func (v *verifyKeys) leaks(rep []byte) string {
	for _, s := range v.secrets {
		if len(s) >= 16 && bytes.Contains(rep, s) {
			return "raw key bytes"
		}
	}
	for _, l := range v.lines {
		if bytes.Contains(rep, []byte(l)) {
			return "a PEM body line"
		}
	}
	return ""
}

type signReq struct {
	KeyBlob []byte `sshtype:"13"`
	Data    []byte
	Flags   uint32
}

func signFrame(pub ssh.PublicKey, data []byte, flags uint32) []byte {
	return ssh.Marshal(signReq{KeyBlob: pub.Marshal(), Data: data, Flags: flags})
}

// A hundred thousand hostile frames: every reply is a failure, an identities
// answer or a sign response, none carries key material, and the process logger
// stays empty.
func TestAgentFuzzHandle(t *testing.T) {
	var logged strings.Builder
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	v := newVerifyKeys(t)
	n := 100_000
	if testing.Short() {
		n = 10_000
	}
	rng := rand.New(rand.NewPCG(7, 11))
	types := []byte{11, 13, 17, 18, 19, 22, 23, 25, 27}
	templates := [][]byte{
		signFrame(v.edPub, []byte("data to sign"), 0),
		signFrame(v.rsaPub, []byte("data to sign"), 0),
		signFrame(v.rsaPub, []byte("data to sign"), 2),
		signFrame(v.rsaPub, []byte("data to sign"), 4),
	}
	counts := map[byte]int{}
	for i := 0; i < n; i++ {
		var req []byte
		switch p := rng.IntN(100); {
		case p < 70: // random bytes behind a known or random request type
			req = make([]byte, rng.IntN(64))
			for j := range req {
				req[j] = byte(rng.IntN(256))
			}
			if len(req) > 0 {
				if rng.IntN(4) > 0 {
					req[0] = types[rng.IntN(len(types))]
				}
			}
		default: // a valid sign request, mutated; RSA is slow, so rare
			ti := rng.IntN(len(templates))
			if ti > 0 && rng.IntN(10) > 0 {
				ti = 0
			}
			req = bytes.Clone(templates[ti])
			switch rng.IntN(3) {
			case 0: // flip one to three bytes
				for k := 0; k <= rng.IntN(3); k++ {
					req[rng.IntN(len(req))] ^= byte(1 + rng.IntN(255))
				}
			case 1: // truncate, down to nothing
				req = req[:rng.IntN(len(req))]
			default: // extra bytes at the end
				for k := 0; k <= rng.IntN(3); k++ {
					req = append(req, byte(rng.IntN(256)))
				}
			}
		}
		rep := v.kr.handle(req)
		if len(rep) == 0 || (rep[0] != agentFailure && rep[0] != agentIdentitiesAnswer && rep[0] != agentSignResponse) {
			t.Fatalf("frame %d (% x): reply type %v", i, req, rep)
		}
		if what := v.leaks(rep); what != "" {
			t.Fatalf("frame %d (% x): the reply holds %s", i, req, what)
		}
		counts[rep[0]]++
	}
	if counts[agentFailure] == 0 || counts[agentSignResponse] == 0 {
		t.Errorf("the corpus did not reach both outcomes: %v", counts)
	}
	// The valid ones still work.
	if rep := v.kr.handle(templates[0]); rep[0] != agentSignResponse {
		t.Errorf("a valid ed25519 sign request failed: %v", rep[0])
	}
	if rep := v.kr.handle([]byte{agentRequestIdentities}); rep[0] != agentIdentitiesAnswer || v.leaks(rep) != "" {
		t.Errorf("list reply %v", rep[0])
	}
	if logged.Len() != 0 {
		t.Errorf("the agent wrote to the process logger: %q", logged.String())
	}
}

func TestAgentSignSemantics(t *testing.T) {
	v := newVerifyKeys(t)
	data := []byte("the data to sign")
	// A key the agent does not serve.
	other, _ := pemOf(t, "ed")
	osigner, owipe, err := parseSSHKey("OTHER", other)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(owipe)
	if _, err := v.kr.SignWithFlags(osigner.PublicKey(), data, 0); err == nil {
		t.Error("a key that is not served was signed with")
	}
	// Ed25519 has no rsa-sha2 algorithm.
	if _, err := v.kr.SignWithFlags(v.edPub, data, agent.SignatureFlagRsaSha256); err == nil {
		t.Error("ed25519 signed with the rsa-sha2-256 flag")
	}
	// RSA: no flag is ssh-rsa, 2 and 4 are rsa-sha2-256 and rsa-sha2-512, and
	// every verification passes; any other flag fails.
	for flags, format := range map[agent.SignatureFlags]string{0: ssh.KeyAlgoRSA, agent.SignatureFlagRsaSha256: ssh.KeyAlgoRSASHA256, agent.SignatureFlagRsaSha512: ssh.KeyAlgoRSASHA512} {
		sig, err := v.kr.SignWithFlags(v.rsaPub, data, flags)
		if err != nil {
			t.Fatalf("flags %d: %v", flags, err)
		}
		if sig.Format != format {
			t.Errorf("flags %d: format %q, want %q", flags, sig.Format, format)
		}
		if err := v.rsaPub.Verify(data, sig); err != nil {
			t.Errorf("flags %d: the signature does not verify: %v", flags, err)
		}
	}
	for _, flags := range []agent.SignatureFlags{1, 6, 8} {
		if _, err := v.kr.SignWithFlags(v.rsaPub, data, flags); err == nil {
			t.Errorf("flags %d signed", flags)
		}
	}
	if got := v.kr.Signatures(); got != 3 {
		t.Errorf("Signatures = %d, want 3 (failures are not counted)", got)
	}
	v.kr.Wipe()
	if _, err := v.kr.SignWithFlags(v.rsaPub, data, 0); err == nil {
		t.Error("a wiped keyring signed")
	}
	if keys, _ := v.kr.List(); len(keys) != 0 {
		t.Errorf("a wiped keyring lists %d keys", len(keys))
	}
}

// startVerifyAgent starts the agent on a real run directory under a short
// home and returns it with the keys; stopping it is the test's job.
func startVerifyAgent(t *testing.T) (*sshAgent, *verifyKeys, string, *runFiles) {
	t.Helper()
	skipNoAgent(t)
	home := shortHome(t)
	rf, err := newRunDir(home)
	if err != nil {
		t.Fatal(err)
	}
	v := newVerifyKeys(t)
	ag, err := startSSHAgent(rf.dir, v.kr)
	if err != nil {
		t.Fatal(err)
	}
	return ag, v, home, rf
}

func dialAgent(t *testing.T, path string) net.Conn {
	t.Helper()
	c, err := net.DialTimeout("unix", path, 2*time.Second)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	t.Cleanup(func() { _ = c.Close() })
	return c
}

// listOver sends one list request on c and reports whether an answer came.
func listOver(c net.Conn) bool {
	_ = c.SetDeadline(time.Now().Add(2 * time.Second))
	if _, err := c.Write([]byte{0, 0, 0, 1, agentRequestIdentities}); err != nil {
		return false
	}
	var hdr [4]byte
	if _, err := io.ReadFull(c, hdr[:]); err != nil {
		return false
	}
	rep := make([]byte, binary.BigEndian.Uint32(hdr[:]))
	_, err := io.ReadFull(c, rep)
	return err == nil && len(rep) > 0 && rep[0] == agentIdentitiesAnswer
}

func (a *sshAgent) held() int {
	a.mu.Lock()
	defer a.mu.Unlock()
	return len(a.conns)
}

func waitHeld(t *testing.T, a *sshAgent, want int) {
	t.Helper()
	for i := 0; i < 200; i++ {
		if a.held() == want {
			return
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("the agent holds %d connections, want %d", a.held(), want)
}

func TestAgentSocketStopUnderAbuse(t *testing.T) {
	ag, _, home, rf := startVerifyAgent(t)
	stopped := false
	t.Cleanup(func() {
		if !stopped {
			ag.stop()
		}
		rf.cleanup()
	})
	if fi, err := os.Lstat(ag.path); err != nil || fi.Mode()&os.ModeSocket == 0 || fi.Mode().Perm() != 0o600 {
		t.Fatalf("socket: %v %v", fi, err)
	}
	if fi, err := os.Stat(filepath.Dir(ag.path)); err != nil || fi.Mode().Perm() != 0o700 {
		t.Fatalf("directory: %v %v", fi, err)
	}

	// A partial header, a partial body, and a flooder that never reads.
	partialHdr := dialAgent(t, ag.path)
	_, _ = partialHdr.Write([]byte{0, 0})
	partialBody := dialAgent(t, ag.path)
	_, _ = partialBody.Write(append(binary.BigEndian.AppendUint32(nil, 100), 1, 2, 3))
	flooder := dialAgent(t, ag.path)
	flood := bytes.Repeat([]byte{0, 0, 0, 1, agentRequestIdentities}, 4096)
	floodDone := make(chan struct{})
	go func() {
		defer close(floodDone)
		for i := 0; i < 2000; i++ {
			_ = flooder.SetWriteDeadline(time.Now().Add(3 * time.Second))
			if _, err := flooder.Write(flood); err != nil {
				return
			}
		}
	}()
	waitHeld(t, ag, 3)

	// Eighty dialers at once: no more than the cap are served.
	var (
		wg     sync.WaitGroup
		mu     sync.Mutex
		served int
		conns  []net.Conn
	)
	for i := 0; i < 80; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c, err := net.DialTimeout("unix", ag.path, 2*time.Second)
			if err != nil {
				return
			}
			ok := listOver(c)
			mu.Lock()
			defer mu.Unlock()
			conns = append(conns, c) // held open until the end of the test
			if ok {
				served++
			}
		}()
	}
	wg.Wait()
	t.Cleanup(func() {
		for _, c := range conns {
			_ = c.Close()
		}
	})
	if served > maxAgentConns {
		t.Errorf("%d connections were served, the cap is %d", served, maxAgentConns)
	}
	if served == 0 {
		t.Error("no connection was served")
	}
	if got := ag.held(); got > maxAgentConns {
		t.Errorf("the agent holds %d connections, the cap is %d", got, maxAgentConns)
	}

	// Stopping returns although three clients are stuck and every slot is full.
	done := make(chan int, 1)
	go func() { done <- ag.stop() }()
	select {
	case <-done:
		stopped = true
	case <-time.After(5 * time.Second):
		t.Fatal("stop did not return within 5s")
	}
	<-floodDone
	if c, err := net.DialTimeout("unix", ag.path, time.Second); err == nil {
		_ = c.Close()
		t.Error("the socket accepted a connection after stop")
	}
	if !rf.cleanup() {
		t.Error("the run directory was not removed")
	}
	if _, err := os.Stat(rf.dir); !os.IsNotExist(err) {
		t.Errorf("the run directory is still there: %v", err)
	}
	assertAgentGone(t, home)
}

// A request just under the frame limit is served, and a real agent client
// lists both keys.
func TestAgentLargeFrame(t *testing.T) {
	ag, v, _, rf := startVerifyAgent(t)
	t.Cleanup(func() { ag.stop(); rf.cleanup() })
	cl := agent.NewClient(dialAgent(t, ag.path))
	keys, err := cl.List()
	if err != nil || len(keys) != 2 {
		t.Fatalf("List: %d keys, %v", len(keys), err)
	}
	// 1 type byte, the key blob, the data and the flags: stay a little under the limit.
	data := bytes.Repeat([]byte{'x'}, maxAgentRequest-len(v.edPub.Marshal())-64)
	sig, err := cl.Sign(v.edPub, data)
	if err != nil {
		t.Fatalf("Sign of %d bytes: %v", len(data), err)
	}
	if err := v.edPub.Verify(data, sig); err != nil {
		t.Errorf("the signature does not verify: %v", err)
	}
	// One byte over the limit is not served: the connection ends.
	if _, err := cl.Sign(v.edPub, append(data, bytes.Repeat([]byte{'y'}, 200)...)); err == nil {
		t.Error("a frame over the limit was served")
	}
}

// A stale run directory whose agent was never stopped (a crash) is swept, the
// listening socket with it.
func TestSweepStaleSocketDir(t *testing.T) {
	ag, _, home, rf := startVerifyAgent(t)
	t.Cleanup(func() { ag.stop(); rf.cleanup() })
	if _, err := os.Lstat(ag.path); err != nil {
		t.Fatal(err)
	}
	n, err := SweepRunDirs(home, time.Hour, time.Now().Add(24*time.Hour))
	if err != nil || n != 1 {
		t.Fatalf("SweepRunDirs = %d, %v", n, err)
	}
	if _, err := os.Stat(rf.dir); !os.IsNotExist(err) {
		t.Fatalf("the stale directory is still there: %v", err)
	}
	assertAgentGone(t, home)
}

// A client that holds connections without asking anything cannot keep others
// out for the whole run: a connection idle for agentIdleTimeout is closed.
func TestAgentIdleConnectionsAreClosed(t *testing.T) {
	skipNoAgent(t)
	old := agentIdleTimeout
	agentIdleTimeout = 300 * time.Millisecond
	t.Cleanup(func() { agentIdleTimeout = old })
	ag, _, _, rf := startVerifyAgent(t)
	t.Cleanup(func() { ag.stop(); rf.cleanup() })

	var idle []net.Conn
	for i := 0; i < maxAgentConns; i++ {
		idle = append(idle, dialAgent(t, ag.path))
	}
	waitHeld(t, ag, maxAgentConns)
	// Every slot is taken: a new client is turned away.
	if listOver(dialAgent(t, ag.path)) {
		t.Fatal("a client was served with every slot taken")
	}
	// After the idle window the held connections are closed by the agent...
	time.Sleep(3 * agentIdleTimeout)
	_ = idle[0].SetReadDeadline(time.Now().Add(time.Second))
	if _, err := idle[0].Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("an idle connection was not closed by the agent: %v", err)
	}
	waitHeld(t, ag, 0)
	// ...and a client is served again.
	if !listOver(dialAgent(t, ag.path)) {
		t.Fatal("a client was not served after the idle connections were closed")
	}
}

// A request that starts and never ends (a header with no body) is cut off by
// the same deadline, and a client that keeps asking is not.
func TestAgentDeadlineResetsOnEachRequest(t *testing.T) {
	skipNoAgent(t)
	old := agentIdleTimeout
	agentIdleTimeout = 400 * time.Millisecond
	t.Cleanup(func() { agentIdleTimeout = old })
	ag, _, _, rf := startVerifyAgent(t)
	t.Cleanup(func() { ag.stop(); rf.cleanup() })

	busy := dialAgent(t, ag.path)
	stuck := dialAgent(t, ag.path)
	_, _ = stuck.Write(append(binary.BigEndian.AppendUint32(nil, 100), 1))
	// The busy client asks every 150 ms for a full second, longer than the
	// idle window: each request resets it.
	for i := 0; i < 7; i++ {
		if !listOver(busy) {
			t.Fatalf("request %d of a busy client failed", i)
		}
		time.Sleep(150 * time.Millisecond)
	}
	_ = stuck.SetReadDeadline(time.Now().Add(time.Second))
	if _, err := stuck.Read(make([]byte, 1)); err != io.EOF {
		t.Fatalf("a half-sent request was not cut off: %v", err)
	}
}
