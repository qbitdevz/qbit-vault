package runner

import (
	"crypto/dsa"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"sort"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"

	"github.com/qbitdevz/qbit-vault/internal/secret"
)

// A per-command SSH agent (odd/tasks/ssh-keys.md S5). For the life of one
// child, qbit-vault listens on <home>/run/<32 hex>/agent, sets SSH_AUTH_SOCK
// in that child's environment and answers the two requests a client needs:
// list the public keys and sign. The private keys live in this process's
// memory only; the agent cannot add, remove, lock or unlock a key, and offers
// no extension. When the child ends the listener and every connection are
// closed, the parsed keys are wiped and the run directory is removed.

// MaxSSHAgentKeys is the most keys one command may lend, the same cap as
// secret files; it is the one definition of "8 keys" (the CLI and the broker
// take it from here).
const MaxSSHAgentKeys = MaxFiles

// MaxSSHSocketPath is the longest socket path accepted: sockaddr_un has 104
// bytes on macOS (108 on Linux), the last one for the terminating NUL.
const MaxSSHSocketPath = 103

// SSHAuthSock is the variable the child reads the agent's address from.
const SSHAuthSock = "SSH_AUTH_SOCK"

const (
	sshAgentSocket = "agent"
	// maxAgentConns bounds the connections one command may hold open.
	maxAgentConns = 32
)

// Connections of the agent. A client may hold a connection for the whole run
// (ssh -A, a tool that dials SSH_AUTH_SOCK once and signs minutes apart), so a
// quiet connection is never closed while a slot is free. Only when every slot
// is taken does a new connection evict the one idle the longest, and only if
// it has been idle for more than agentEvictIdle; otherwise the new one is
// turned away. A client that does not read its answer is cut off after
// agentWriteTimeout. Tests shorten the two.
var (
	agentWriteTimeout = 60 * time.Second
	agentEvictIdle    = 5 * time.Second
)

// Accept failures that pass (no file descriptors left, a connection reset
// before it was accepted) are retried after a pause that doubles up to this.
const (
	acceptBackoffMin = 5 * time.Millisecond
	acceptBackoffMax = time.Second
)

// Typed failures of the SSH agent. None contains a path or a value.
var (
	ErrTooManySSHKeys      = errors.New("runner: too many ssh-agent keys")
	ErrSSHSocketPath       = errors.New("the vault home path is too long for an SSH agent socket")
	ErrSSHAgentUnsupported = errors.New("ssh-agent is supported on Linux and macOS; use --secret-file")
	ErrSSHAgent            = errors.New("runner: cannot start the SSH agent")
)

// NotSSHKeyError says that the stored value Name is not an SSH private key
// that can be lent: it does not parse, or it needs a passphrase. It names the
// secret and nothing of the value.
type NotSSHKeyError struct{ Name string }

func (e *NotSSHKeyError) Error() string { return e.Name + " is not an SSH private key" }

// sshAgentSupported is false where the agent is not offered; tests override it.
var sshAgentSupported = runtime.GOOS != "windows"

// SSHAgentSupported reports whether this system offers the per-command agent.
func SSHAgentSupported() bool { return sshAgentSupported }

// sshSocketPathLen is the length of <home>/run/<32 hex>/agent.
func sshSocketPathLen(home string) (int, error) {
	base, err := filepath.Abs(filepath.Join(home, RunSubdir))
	if err != nil {
		return 0, ErrRunDir
	}
	return len(base) + 1 + 32 + 1 + len(sshAgentSocket), nil
}

// CheckSSHSocketPath refuses a vault home whose agent socket path would not
// fit a unix socket address. It creates nothing.
func CheckSSHSocketPath(home string) error {
	n, err := sshSocketPathLen(home)
	if err != nil {
		return err
	}
	if n > MaxSSHSocketPath {
		return ErrSSHSocketPath
	}
	return nil
}

// sshKey is one key lent to the child.
type sshKey struct {
	name   string
	signer ssh.Signer
	wipe   func()
}

// parseSSHKey parses a stored value as an unencrypted SSH private key. wipe
// zeroes what the parse produced, best effort (the standard library keeps
// derived values of an RSA key that cannot be reached).
func parseSSHKey(name string, v secret.Secret) (ssh.Signer, func(), error) {
	raw := v.Reveal()
	defer clear(raw)
	key, err := ssh.ParseRawPrivateKey(raw)
	if err != nil {
		return nil, nil, &NotSSHKeyError{Name: name}
	}
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		wipeKey(key)
		return nil, nil, &NotSSHKeyError{Name: name}
	}
	return signer, func() { wipeKey(key) }, nil
}

// CheckSSHKey reports whether value can be lent by the SSH agent: a
// *NotSSHKeyError naming name when it is not an unencrypted SSH private key.
// It keeps nothing: the parsed key is wiped before it returns.
func CheckSSHKey(name string, v secret.Secret) error {
	_, wipe, err := parseSSHKey(name, v)
	if err != nil {
		return err
	}
	wipe()
	return nil
}

// wipeKey zeroes the secret numbers of a parsed private key in place.
func wipeKey(key any) {
	zero := func(n *big.Int) {
		if n != nil {
			clear(n.Bits())
			n.SetInt64(0)
		}
	}
	switch k := key.(type) {
	case *ed25519.PrivateKey:
		clear(*k)
	case ed25519.PrivateKey:
		clear(k)
	case *rsa.PrivateKey:
		zero(k.D)
		for _, p := range k.Primes {
			zero(p)
		}
	case *ecdsa.PrivateKey:
		zero(k.D)
	case *dsa.PrivateKey:
		zero(k.X)
	}
}

// validateSSHAgent checks the agent request and parses the keys, before
// anything is created. On success the caller owns the keys and must wipe them.
func validateSSHAgent(s Spec) ([]sshKey, error) {
	if len(s.SSHAgent) == 0 {
		return nil, nil
	}
	if !sshAgentSupported {
		return nil, ErrSSHAgentUnsupported
	}
	if len(s.SSHAgent) > MaxSSHAgentKeys {
		return nil, ErrTooManySSHKeys
	}
	if s.Home == "" {
		return nil, ErrNoHome
	}
	names := make([]string, 0, len(s.SSHAgent))
	for n := range s.SSHAgent {
		if n == "" || strings.ContainsAny(n, "=\x00") {
			return nil, ErrBadEnv
		}
		names = append(names, n)
	}
	sort.Strings(names)
	for _, m := range []map[string]secret.Secret{s.Env, s.Files} {
		for n := range m {
			if envKey(n) == envKey(SSHAuthSock) {
				return nil, ErrDuplicateEnv
			}
		}
	}
	if err := CheckSSHSocketPath(s.Home); err != nil {
		return nil, err
	}
	keys := make([]sshKey, 0, len(names))
	for _, n := range names {
		signer, wipe, err := parseSSHKey(n, s.SSHAgent[n])
		if err != nil {
			wipeKeys(keys)
			return nil, err
		}
		keys = append(keys, sshKey{name: n, signer: signer, wipe: wipe})
	}
	return keys, nil
}

func wipeKeys(keys []sshKey) {
	for _, k := range keys {
		k.wipe()
	}
}

// errAgentRefused is what the keyring answers to every request that is not a
// list or a sign.
var errAgentRefused = errors.New("agent: only listing and signing are supported")

// sshKeyring is the agent a child talks to: the lent keys, list and sign
// only. Every other request is refused.
type sshKeyring struct {
	mu   sync.RWMutex
	keys []sshKey
	dead bool
	sigs atomic.Int64
}

var _ agent.ExtendedAgent = (*sshKeyring)(nil)

func newSSHKeyring(keys []sshKey) *sshKeyring { return &sshKeyring{keys: keys} }

// Signatures is how many signatures the agent has produced.
func (r *sshKeyring) Signatures() int { return int(r.sigs.Load()) }

// Wipe zeroes the keys and makes the keyring answer nothing from then on. It
// waits for a signature in progress.
func (r *sshKeyring) Wipe() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.dead = true
	wipeKeys(r.keys)
	r.keys = nil
}

// List returns the public keys, commented with the vault name of each (a
// name, never key material).
func (r *sshKeyring) List() ([]*agent.Key, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	var out []*agent.Key
	for _, k := range r.keys {
		pub := k.signer.PublicKey()
		out = append(out, &agent.Key{Format: pub.Type(), Blob: pub.Marshal(), Comment: k.name})
	}
	return out, nil
}

// Sign signs with the default algorithm of the key.
func (r *sshKeyring) Sign(key ssh.PublicKey, data []byte) (*ssh.Signature, error) {
	return r.SignWithFlags(key, data, 0)
}

// SignWithFlags signs, honouring the rsa-sha2 flags of an RSA key.
func (r *sshKeyring) SignWithFlags(key ssh.PublicKey, data []byte, flags agent.SignatureFlags) (*ssh.Signature, error) {
	r.mu.RLock()
	defer r.mu.RUnlock()
	if r.dead {
		return nil, errAgentRefused
	}
	wanted := key.Marshal()
	for _, k := range r.keys {
		if string(k.signer.PublicKey().Marshal()) != string(wanted) {
			continue
		}
		var (
			sig *ssh.Signature
			err error
		)
		if flags == 0 {
			sig, err = k.signer.Sign(rand.Reader, data)
		} else {
			as, ok := k.signer.(ssh.AlgorithmSigner)
			if !ok {
				return nil, errors.New("agent: the key does not support that signature algorithm")
			}
			switch flags {
			case agent.SignatureFlagRsaSha256:
				sig, err = as.SignWithAlgorithm(rand.Reader, data, ssh.KeyAlgoRSASHA256)
			case agent.SignatureFlagRsaSha512:
				sig, err = as.SignWithAlgorithm(rand.Reader, data, ssh.KeyAlgoRSASHA512)
			default:
				return nil, fmt.Errorf("agent: unsupported signature flags: %d", flags)
			}
		}
		if err == nil {
			r.sigs.Add(1)
		}
		return sig, err
	}
	return nil, errors.New("agent: key not found")
}

func (r *sshKeyring) Add(agent.AddedKey) error       { return errAgentRefused }
func (r *sshKeyring) Remove(ssh.PublicKey) error     { return errAgentRefused }
func (r *sshKeyring) RemoveAll() error               { return errAgentRefused }
func (r *sshKeyring) Lock([]byte) error              { return errAgentRefused }
func (r *sshKeyring) Unlock([]byte) error            { return errAgentRefused }
func (r *sshKeyring) Signers() ([]ssh.Signer, error) { return nil, errAgentRefused }
func (r *sshKeyring) Extension(string, []byte) ([]byte, error) {
	return nil, agent.ErrExtensionUnsupported
}

// Agent protocol message numbers (draft-miller-ssh-agent): the only two
// requests that are answered, and the replies.
const (
	agentFailure           = 5
	agentRequestIdentities = 11
	agentIdentitiesAnswer  = 12
	agentSignRequest       = 13
	agentSignResponse      = 14
	// maxAgentRequest bounds one request frame.
	maxAgentRequest = 1 << 20
)

// handle answers one request: the public keys, or a signature; anything else
// (add, remove, lock, unlock, extensions, a malformed message) is a failure.
// It is written here rather than taken from agent.ServeAgent because that
// parses add-key requests the agent never serves and logs through the global
// logger of the process.
func (r *sshKeyring) handle(req []byte) []byte {
	fail := []byte{agentFailure}
	if len(req) == 0 {
		return fail
	}
	switch req[0] {
	case agentRequestIdentities:
		keys, err := r.List()
		if err != nil {
			return fail
		}
		rep := binary.BigEndian.AppendUint32([]byte{agentIdentitiesAnswer}, uint32(len(keys)))
		for _, k := range keys {
			rep = appendString(rep, k.Blob)
			rep = appendString(rep, []byte(k.Comment))
		}
		return rep
	case agentSignRequest:
		var msg struct {
			KeyBlob []byte `sshtype:"13"`
			Data    []byte
			Flags   uint32
		}
		if ssh.Unmarshal(req, &msg) != nil {
			return fail
		}
		pub, err := ssh.ParsePublicKey(msg.KeyBlob)
		if err != nil {
			return fail
		}
		sig, err := r.SignWithFlags(pub, msg.Data, agent.SignatureFlags(msg.Flags))
		if err != nil {
			return fail
		}
		return appendString([]byte{agentSignResponse}, ssh.Marshal(sig))
	}
	return fail
}

func appendString(b, s []byte) []byte {
	return append(binary.BigEndian.AppendUint32(b, uint32(len(s))), s...)
}

// deadliner is what a network connection offers and a test pipe may not.
type deadliner interface{ SetWriteDeadline(time.Time) error }

// serveConn answers requests on c until it fails or is closed. A read waits
// for as long as the client likes (see agentWriteTimeout); an answer must be
// taken within agentWriteTimeout, so a client that never reads is cut off.
// active, when not nil, is called after each complete request and each answer:
// it is how the agent knows which connection has been idle the longest.
func serveConn(kr *sshKeyring, c io.ReadWriter, active func()) {
	dl, _ := c.(deadliner)
	touch := func() {
		if active != nil {
			active()
		}
	}
	var hdr [4]byte
	for {
		if _, err := io.ReadFull(c, hdr[:]); err != nil {
			return
		}
		n := binary.BigEndian.Uint32(hdr[:])
		if n == 0 || n > maxAgentRequest {
			return
		}
		req := make([]byte, n)
		if _, err := io.ReadFull(c, req); err != nil {
			return
		}
		touch()
		rep := kr.handle(req)
		if dl != nil {
			_ = dl.SetWriteDeadline(time.Now().Add(agentWriteTimeout))
		}
		if _, err := c.Write(binary.BigEndian.AppendUint32(nil, uint32(len(rep)))); err != nil {
			return
		}
		if _, err := c.Write(rep); err != nil {
			return
		}
		touch()
	}
}

// agentConn is one client connection and when it last did something. Times
// are offsets from base, a time.Time with a monotonic reading, so a change of
// the wall clock cannot make a connection look idle (or fresh).
type agentConn struct {
	c    net.Conn
	base time.Time
	last atomic.Int64 // offset from base of the last request, answer or accept
}

func (c *agentConn) touch() { c.last.Store(int64(time.Since(c.base))) }

// idle is how long the connection has done nothing.
func (c *agentConn) idle() time.Duration { return time.Since(c.base) - time.Duration(c.last.Load()) }

// sshAgent serves a keyring on a unix socket.
type sshAgent struct {
	ln   net.Listener
	kr   *sshKeyring
	path string
	done chan struct{} // closed by stop: ends a pause in the accept loop
	base time.Time     // monotonic origin of the connections' idle times
	once sync.Once

	mu     sync.Mutex
	conns  map[*agentConn]struct{}
	closed bool
	failed bool // the accept loop gave up on an error that does not pass
	wg     sync.WaitGroup
}

// agentListen opens the agent's socket; a seam for tests that make the
// listener fail.
var agentListen = func(path string) (net.Listener, error) { return net.Listen("unix", path) }

// startSSHAgent listens on <dir>/agent, owner-only, and serves kr until stop.
func startSSHAgent(dir string, kr *sshKeyring) (*sshAgent, error) {
	path := filepath.Join(dir, sshAgentSocket)
	if len(path) > MaxSSHSocketPath {
		return nil, ErrSSHSocketPath
	}
	ln, err := agentListen(path)
	if err != nil {
		return nil, ErrSSHAgent
	}
	if err := os.Chmod(path, 0o600); err != nil {
		_ = ln.Close()
		return nil, ErrSSHAgent
	}
	return serveAgent(ln, path, kr), nil
}

// serveAgent starts the accept loop on ln.
func serveAgent(ln net.Listener, path string, kr *sshKeyring) *sshAgent {
	a := &sshAgent{ln: ln, kr: kr, path: path, done: make(chan struct{}), base: time.Now(), conns: map[*agentConn]struct{}{}}
	a.wg.Add(1)
	go a.accept()
	return a
}

// passingAcceptError reports whether an Accept failure is one that goes away:
// out of file descriptors or buffers, a connection reset before it was
// accepted, a timeout.
func passingAcceptError(err error) bool {
	var ne net.Error
	if errors.As(err, &ne) && ne.Timeout() {
		return true
	}
	for _, e := range []error{syscall.EMFILE, syscall.ENFILE, syscall.ENOBUFS, syscall.ENOMEM, syscall.ECONNABORTED} {
		if errors.Is(err, e) {
			return true
		}
	}
	return false
}

// accept takes connections until the listener is closed. A failure that
// passes is retried after a pause; any other ends the loop, and the run goes on
// without new connections (failed says so, and the audit record of the exec
// notes it); the listener is closed and the socket removed, so new clients are
// refused rather than left waiting.
func (a *sshAgent) accept() {
	defer a.wg.Done()
	var pause time.Duration
	for {
		c, err := a.ln.Accept()
		if err != nil {
			if errors.Is(err, net.ErrClosed) {
				return
			}
			if !passingAcceptError(err) {
				a.mu.Lock()
				a.failed = !a.closed
				a.mu.Unlock()
				// Nobody serves the socket any more: close it, so that a
				// client fails at once (ECONNREFUSED, or no such file) instead
				// of waiting in the backlog of a listener that never accepts.
				// Connections already served go on until the command ends.
				_ = a.ln.Close()
				_ = os.Remove(a.path)
				return
			}
			pause = min(max(2*pause, acceptBackoffMin), acceptBackoffMax)
			select {
			case <-time.After(pause):
				continue
			case <-a.done:
				return
			}
		}
		pause = 0
		ac := a.admit(c)
		if ac == nil {
			_ = c.Close()
			continue
		}
		a.wg.Add(1)
		go func() {
			defer a.wg.Done()
			serveConn(a.kr, c, ac.touch)
			a.mu.Lock()
			delete(a.conns, ac)
			a.mu.Unlock()
			_ = c.Close()
		}()
	}
}

// admit registers a new connection, or returns nil when it must be turned
// away: the agent is stopping, or every slot is taken and none has been idle
// for more than agentEvictIdle. With every slot taken, the connection idle the
// longest is closed to make room.
func (a *sshAgent) admit(c net.Conn) *agentConn {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.closed {
		return nil
	}
	if len(a.conns) >= maxAgentConns {
		var victim *agentConn
		for k := range a.conns {
			if victim == nil || k.last.Load() < victim.last.Load() {
				victim = k
			}
		}
		if victim == nil || victim.idle() <= agentEvictIdle {
			return nil
		}
		delete(a.conns, victim)
		_ = victim.c.Close()
	}
	ac := &agentConn{c: c, base: a.base}
	ac.touch()
	a.conns[ac] = struct{}{}
	return ac
}

// acceptFailed reports whether the accept loop gave up before stop.
func (a *sshAgent) acceptFailed() bool {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.failed
}

// stop closes the listener and every connection, waits for the serving
// goroutines, wipes the keys and returns how many signatures were served. The
// socket file is removed with the run directory.
func (a *sshAgent) stop() int {
	a.mu.Lock()
	a.closed = true
	for k := range a.conns {
		_ = k.c.Close()
	}
	a.mu.Unlock()
	a.once.Do(func() { close(a.done) })
	_ = a.ln.Close()
	a.wg.Wait()
	a.kr.Wipe()
	return a.kr.Signatures()
}
