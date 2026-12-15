package runner

import (
	"context"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"encoding/binary"
	"encoding/pem"
	"errors"
	"fmt"
	"io"
	"log"
	"net"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/qbitdevz/qbit-vault/internal/perm"
	"github.com/qbitdevz/qbit-vault/internal/secret"
)

// SSH agent (odd/tasks/ssh-keys.md S5): Spec.SSHAgent lends keys to one child
// through a unix socket under the private run directory.

func skipNoAgent(t *testing.T) {
	t.Helper()
	if runtime.GOOS == "windows" {
		t.Skip("the SSH agent is not offered on Windows")
	}
}

// pemOf is the OpenSSH private key text of a new key of the given kind.
func pemOf(t *testing.T, kind string) (secret.Secret, string) {
	t.Helper()
	var key any
	switch kind {
	case "rsa":
		k, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			t.Fatal(err)
		}
		key = k
	default:
		_, k, err := ed25519.GenerateKey(rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		key = k
	}
	blk, err := ssh.MarshalPrivateKey(key, "")
	if err != nil {
		t.Fatal(err)
	}
	text := string(pem.EncodeToMemory(blk))
	return secret.New("KEY", []byte(text)), text
}

func agentSpec(t *testing.T, home string, keys map[string]secret.Secret) Spec {
	t.Helper()
	var list []secret.Secret
	for _, v := range keys {
		list = append(list, v)
	}
	return Spec{Command: self(t), SSHAgent: keys, Home: home, Redactor: redactorFor(t, list...), Timeout: time.Minute}
}

// shortHome is a fresh vault home whose agent socket path fits a unix socket
// address: a short fixed base (/tmp), because $TMPDIR is long on macOS (more
// than 103 bytes once <home>/run/<32 hex>/agent is added). The test is skipped
// where even that does not fit.
func shortHome(t *testing.T) string {
	t.Helper()
	base := "/tmp"
	if runtime.GOOS == "windows" {
		base = ""
	}
	d, err := os.MkdirTemp(base, "qbv")
	if err != nil {
		t.Fatal(err)
	}
	if err := CheckSSHSocketPath(d); err != nil && runtime.GOOS != "windows" {
		_ = os.RemoveAll(d)
		t.Skipf("no short directory for a socket here: %v", err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return d
}

func TestSSHAgentListsSignsAndRefusesTheRest(t *testing.T) {
	skipNoAgent(t)
	home := shortHome(t)
	helper(t, "agent", "")
	ed, edText := pemOf(t, "ed")
	rs, rsText := pemOf(t, "rsa")
	s := agentSpec(t, home, map[string]secret.Secret{"DEPLOY_ED": ed, "DEPLOY_RSA": rs})
	res, err := Run(context.Background(), s)
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("run: %v exit %d stderr %q out %q", err, res.ExitCode, res.Stderr, res.Stdout)
	}
	out := res.Stdout
	for _, want := range []string{
		"KEYS 2",
		"KEY ssh-ed25519 DEPLOY_ED", "SIGN-OK DEPLOY_ED ssh-ed25519",
		"KEY ssh-rsa DEPLOY_RSA", "SIGN-OK DEPLOY_RSA ssh-rsa",
		"RSA-FLAGS-OK rsa-sha2-256", "RSA-FLAGS-OK rsa-sha2-512",
		"ADD REFUSED", "REMOVE REFUSED", "REMOVEALL REFUSED", "LOCK REFUSED", "UNLOCK REFUSED",
		"EXTENSION REFUSED", "SIGNUNKNOWN REFUSED",
	} {
		if !strings.Contains(out, want) {
			t.Errorf("child output lacks %q:\n%s", want, out)
		}
	}
	for _, bad := range []string{"ALLOWED", "ERROR", "FAILED", "LIST-CHANGED"} {
		if strings.Contains(out, bad) {
			t.Errorf("child output has %q:\n%s", bad, out)
		}
	}
	// Four signatures: one each plus the two rsa-sha2 flags of the RSA key.
	if res.Signatures != 4 {
		t.Errorf("Signatures = %d, want 4", res.Signatures)
	}
	for _, text := range []string{edText, rsText} {
		for _, l := range strings.Split(text, "\n") {
			if len(l) >= 20 && !strings.HasPrefix(l, "-----") && strings.Contains(res.Stdout+res.Stderr, l) {
				t.Fatal("key material in the output")
			}
		}
	}
	assertAgentGone(t, home)
}

// assertAgentGone: no run directory, no socket and no key text left.
func assertAgentGone(t *testing.T, home string) {
	t.Helper()
	if left := runDirs(t, home); len(left) != 0 {
		t.Errorf("run directories left: %v", left)
	}
	_ = filepath.WalkDir(home, func(p string, d os.DirEntry, err error) error {
		if err == nil && !d.IsDir() {
			if b, _ := os.ReadFile(p); strings.Contains(string(b), "PRIVATE KEY") {
				t.Errorf("key text on disk: %s", d.Name())
			}
		}
		return nil
	})
}

func TestSSHAgentSocketLayoutAndEnvReplaced(t *testing.T) {
	skipNoAgent(t)
	home := shortHome(t)
	helper(t, "env", "SSH_AUTH_SOCK,QBV_OTHER")
	t.Setenv("SSH_AUTH_SOCK", "/inherited/agent.sock")
	t.Setenv("QBV_OTHER", "kept")
	ed, _ := pemOf(t, "ed")
	s := agentSpec(t, home, map[string]secret.Secret{"DEPLOY_ED": ed})
	var sock string
	s.OnStart = func() {
		dirs := runDirs(t, home)
		if len(dirs) != 1 || len(filepath.Base(dirs[0])) != 32 {
			t.Errorf("run dirs = %v", dirs)
			return
		}
		if ok, d := perm.Check(dirs[0]); !ok {
			t.Errorf("run dir not owner-only: %s", d)
		}
		sock = filepath.Join(dirs[0], "agent")
		fi, err := os.Lstat(sock)
		if err != nil || fi.Mode()&os.ModeSocket == 0 {
			t.Errorf("no socket at the agent path: %v", err)
			return
		}
		if m := fi.Mode().Perm(); m != 0o600 {
			t.Errorf("socket mode = %o, want 600", m)
		}
		if len(sock) > MaxSSHSocketPath {
			t.Errorf("socket path is %d bytes", len(sock))
		}
	}
	res, err := Run(context.Background(), s)
	if err != nil || res.ExitCode != 0 {
		t.Fatalf("run: %v exit %d", err, res.ExitCode)
	}
	if !strings.Contains(res.Stdout, "QBV_OTHER=kept") || strings.Contains(res.Stdout, "/inherited/agent.sock") {
		t.Fatalf("inherited SSH_AUTH_SOCK was not replaced or the rest of the environment changed:\n%s", res.Stdout)
	}
	if want := "SSH_AUTH_SOCK=" + sock; !strings.Contains(res.Stdout, want) {
		t.Fatalf("child did not get %s:\n%s", want, res.Stdout)
	}
	assertAgentGone(t, home)
}

func TestSSHAgentInheritedSockUntouchedWithoutKeys(t *testing.T) {
	home := shortHome(t)
	helper(t, "env", "SSH_AUTH_SOCK")
	// No leading slash: Git Bash on Windows rewrites a value that looks like a
	// POSIX path to a Windows one (C:/Program Files/Git/...), which would hide
	// whether the run left the variable alone.
	const inherited = "inherited-agent.sock"
	t.Setenv("SSH_AUTH_SOCK", inherited)
	// The home is passed to Run, so a run directory would be made in it if the
	// run created one for no key.
	sp := spec(t, map[string]secret.Secret{"QBV_A": secret.New("A", []byte(fixture))})
	sp.Home = home
	res, err := Run(context.Background(), sp)
	if err != nil || !strings.Contains(strings.ReplaceAll(res.Stdout, "\r\n", "\n"), "SSH_AUTH_SOCK="+inherited+"\n") {
		t.Fatalf("err=%v out=%q", err, res.Stdout)
	}
	if _, err := os.Stat(filepath.Join(home, RunSubdir)); err == nil {
		t.Fatal("a run directory exists with no keys")
	}
}

func TestSSHAgentWithFilesShareOneRunDir(t *testing.T) {
	skipNoAgent(t)
	home := shortHome(t)
	helper(t, "agent", "")
	ed, _ := pemOf(t, "ed")
	s := agentSpec(t, home, map[string]secret.Secret{"DEPLOY_ED": ed})
	s.Files = map[string]secret.Secret{"QBV_FILE": secret.New("F", []byte(fileFixture))}
	s.Redactor = redactorFor(t, ed, s.Files["QBV_FILE"])
	s.OnStart = func() {
		dirs := runDirs(t, home)
		if len(dirs) != 1 {
			t.Errorf("run dirs = %v", dirs)
			return
		}
		for _, n := range []string{"0", "agent"} {
			if _, err := os.Lstat(filepath.Join(dirs[0], n)); err != nil {
				t.Errorf("%s missing: %v", n, err)
			}
		}
	}
	res, err := Run(context.Background(), s)
	if err != nil || res.ExitCode != 0 || !strings.Contains(res.Stdout, "SIGN-OK") {
		t.Fatalf("run: %v exit %d out %q", err, res.ExitCode, res.Stdout)
	}
	assertGone(t, home)
}

func TestSSHAgentCleanupOnEveryEndPath(t *testing.T) {
	skipNoAgent(t)
	key, _ := pemOf(t, "ed")
	keys := map[string]secret.Secret{"DEPLOY_ED": key}
	t.Run("exit", func(t *testing.T) {
		home := shortHome(t)
		helper(t, "exit", "5")
		res, err := Run(context.Background(), agentSpec(t, home, keys))
		if err != nil || res.ExitCode != 5 {
			t.Fatalf("exit %d err %v", res.ExitCode, err)
		}
		assertAgentGone(t, home)
	})
	t.Run("timeout", func(t *testing.T) {
		home := shortHome(t)
		helper(t, "agent", "hold")
		s := agentSpec(t, home, keys)
		s.Timeout = 1500 * time.Millisecond
		res, err := Run(context.Background(), s)
		if err != nil || !res.TimedOut {
			t.Fatalf("timedOut=%v err=%v", res.TimedOut, err)
		}
		sock := strings.TrimPrefix(strings.SplitN(res.Stdout, "\n", 2)[0], "SOCK ")
		if _, err := net.Dial("unix", sock); err == nil {
			t.Error("the agent still accepts connections after the command ended")
		}
		assertAgentGone(t, home)
	})
	t.Run("cancel", func(t *testing.T) {
		home := shortHome(t)
		helper(t, "agent", "hold")
		s := agentSpec(t, home, keys)
		ctx, cancel := context.WithCancel(context.Background())
		s.OnStart = func() { time.AfterFunc(1500*time.Millisecond, cancel) }
		if _, err := Run(ctx, s); !errors.Is(err, context.Canceled) {
			t.Fatalf("err = %v", err)
		}
		assertAgentGone(t, home)
	})
	t.Run("start failure", func(t *testing.T) {
		home := shortHome(t)
		s := agentSpec(t, home, keys)
		s.Dir = filepath.Join(home, "no-such-dir")
		res, err := Run(context.Background(), s)
		if !errors.Is(err, ErrStart) || res.Started {
			t.Fatalf("started=%v err=%v", res.Started, err)
		}
		assertAgentGone(t, home)
	})
}

func TestSSHAgentConnectionsAreClosedWhenTheCommandEnds(t *testing.T) {
	skipNoAgent(t)
	home := shortHome(t)
	helper(t, "sleep", "")
	key, _ := pemOf(t, "ed")
	s := agentSpec(t, home, map[string]secret.Secret{"DEPLOY_ED": key})
	var conn net.Conn
	s.OnStart = func() {
		dirs := runDirs(t, home)
		if len(dirs) != 1 {
			t.Errorf("run dirs = %v", dirs)
			return
		}
		c, err := net.Dial("unix", filepath.Join(dirs[0], "agent"))
		if err != nil {
			t.Errorf("dial: %v", err)
			return
		}
		conn = c
	}
	s.Timeout = 500 * time.Millisecond
	if _, err := Run(context.Background(), s); err != nil {
		t.Fatal(err)
	}
	if conn == nil {
		t.Fatal("no connection")
	}
	_ = conn.SetReadDeadline(time.Now().Add(2 * time.Second))
	buf := make([]byte, 1)
	if _, err := conn.Read(buf); err == nil || strings.Contains(err.Error(), "timeout") {
		t.Fatalf("the open connection was not closed when the command ended: %v", err)
	}
	_ = conn.Close()
	assertAgentGone(t, home)
}

func TestSSHAgentValidationStartsNothing(t *testing.T) {
	skipNoAgent(t)
	ed, _ := pemOf(t, "ed")
	many := map[string]secret.Secret{}
	for i := 0; i < MaxSSHAgentKeys+1; i++ {
		many[fmt.Sprintf("K%d", i)] = ed
	}
	notKey := secret.New("NOTKEY", []byte("TESTSECRET_not_a_key"))
	tests := map[string]struct {
		mut  func(*Spec)
		want error
	}{
		"too many":      {func(s *Spec) { s.SSHAgent = many }, ErrTooManySSHKeys},
		"no home":       {func(s *Spec) { s.Home = "" }, ErrNoHome},
		"bad name":      {func(s *Spec) { s.SSHAgent = map[string]secret.Secret{"A=B": ed} }, ErrBadEnv},
		"sock in env":   {func(s *Spec) { s.Env = map[string]secret.Secret{"SSH_AUTH_SOCK": ed} }, ErrDuplicateEnv},
		"sock in files": {func(s *Spec) { s.Files = map[string]secret.Secret{"SSH_AUTH_SOCK": ed} }, ErrDuplicateEnv},
		"not a key":     {func(s *Spec) { s.SSHAgent = map[string]secret.Secret{"NOTKEY": notKey} }, nil},
		"home too long": {func(s *Spec) { s.Home = filepath.Join(s.Home, strings.Repeat("h", 80)) }, ErrSSHSocketPath},
	}
	for name, tc := range tests {
		t.Run(name, func(t *testing.T) {
			home := shortHome(t)
			s := agentSpec(t, home, map[string]secret.Secret{"DEPLOY_ED": ed})
			tc.mut(&s)
			_, err := Run(context.Background(), s)
			if tc.want == nil {
				var nk *NotSSHKeyError
				if !errors.As(err, &nk) || nk.Name != "NOTKEY" || err.Error() != "NOTKEY is not an SSH private key" {
					t.Fatalf("err = %v", err)
				}
			} else if !errors.Is(err, tc.want) {
				t.Fatalf("err = %v, want %v", err, tc.want)
			}
			if err != nil && strings.Contains(err.Error(), "TESTSECRET_") {
				t.Fatal("the error holds a value")
			}
			if _, err := os.Stat(filepath.Join(home, "run")); err == nil {
				t.Fatal("something was created before validation failed")
			}
			if _, err := os.Stat(filepath.Join(s.Home, "run")); err == nil {
				t.Fatal("something was created under the long home")
			}
		})
	}
	t.Run("eight is fine", func(t *testing.T) {
		home := shortHome(t)
		eight := map[string]secret.Secret{}
		for i := 0; i < MaxSSHAgentKeys; i++ {
			eight[fmt.Sprintf("K%d", i)] = ed
		}
		helper(t, "exit", "0")
		if _, err := Run(context.Background(), agentSpec(t, home, eight)); err != nil {
			t.Fatal(err)
		}
		assertAgentGone(t, home)
	})
}

func TestSSHSocketPathLimit(t *testing.T) {
	// On Windows filepath.Abs puts a drive and backslashes in the measured
	// path, so the byte counts below do not hold; the agent is not offered there.
	skipNoAgent(t)
	// <home>/run/<32 hex>/agent is len(home)+1+3+1+32+1+5 bytes.
	fit := strings.Repeat("h", MaxSSHSocketPath-len("/run/")-32-len("/agent"))
	if err := CheckSSHSocketPath("/" + fit[1:]); err != nil {
		t.Fatalf("a path of exactly %d bytes: %v", MaxSSHSocketPath, err)
	}
	if err := CheckSSHSocketPath("/" + fit); !errors.Is(err, ErrSSHSocketPath) {
		t.Fatalf("one byte over: %v", err)
	}
	if ErrSSHSocketPath.Error() != "the vault home path is too long for an SSH agent socket" {
		t.Fatalf("message = %q", ErrSSHSocketPath)
	}
}

func TestSSHAgentRestrictedKeyring(t *testing.T) {
	signer, wipe, err := parseSSHKey("DEPLOY_ED", mustKey(t))
	if err != nil {
		t.Fatal(err)
	}
	kr := newSSHKeyring([]sshKey{{name: "DEPLOY_ED", signer: signer, wipe: wipe}})
	keys, err := kr.List()
	if err != nil || len(keys) != 1 || keys[0].Comment != "DEPLOY_ED" {
		t.Fatalf("list = %v %v", keys, err)
	}
	if _, err := kr.Sign(signer.PublicKey(), []byte("x")); err != nil {
		t.Fatal(err)
	}
	if kr.Signatures() != 1 {
		t.Fatalf("signatures = %d", kr.Signatures())
	}
	if _, err := kr.Signers(); err == nil {
		t.Error("Signers must not hand out the signers")
	}
	// Wiping makes the key unusable.
	kr.Wipe()
	if _, err := kr.Sign(signer.PublicKey(), []byte("x")); err == nil {
		t.Error("a wiped keyring signed")
	}
	if keys, _ := kr.List(); len(keys) != 0 {
		t.Error("a wiped keyring lists keys")
	}
}

func mustKey(t *testing.T) secret.Secret {
	t.Helper()
	k, _ := pemOf(t, "ed")
	return k
}

func TestWipeKeyZeroesParsedKeys(t *testing.T) {
	_, ed, _ := ed25519.GenerateKey(rand.Reader)
	wipeKey(&ed)
	if strings.Trim(string(ed), "\x00") != "" {
		t.Error("ed25519 key not zeroed")
	}
	_, ed2, _ := ed25519.GenerateKey(rand.Reader)
	wipeKey(ed2)
	if strings.Trim(string(ed2), "\x00") != "" {
		t.Error("ed25519 key (value) not zeroed")
	}
	rk, _ := rsa.GenerateKey(rand.Reader, 2048)
	wipeKey(rk)
	if rk.D.Sign() != 0 || rk.Primes[0].Sign() != 0 || rk.Primes[1].Sign() != 0 {
		t.Error("rsa key not zeroed")
	}
	ek, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	wipeKey(ek)
	if ek.D.Sign() != 0 {
		t.Error("ecdsa key not zeroed")
	}
	wipeKey(nil) // an unknown kind is ignored
}

func TestSSHKeyKindsParse(t *testing.T) {
	for _, kind := range []string{"ed", "rsa"} {
		v, _ := pemOf(t, kind)
		if _, _, err := parseSSHKey("K", v); err != nil {
			t.Errorf("%s: %v", kind, err)
		}
	}
	for name, v := range map[string]string{
		"empty": "", "text": "TESTSECRET_text", "public": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOjunk x",
		// A PEM block of the right type with a body that is no key; built,
		// not written out, so the source holds no private key marker.
		"truncated": string(pem.EncodeToMemory(&pem.Block{Type: "OPENSSH PRIVATE KEY", Bytes: []byte{0, 0, 0}})),
	} {
		_, _, err := parseSSHKey("K", secret.New("K", []byte(v)))
		var nk *NotSSHKeyError
		if !errors.As(err, &nk) {
			t.Errorf("%s: err = %v", name, err)
		}
	}
	// A key with a passphrase cannot be lent.
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	blk, _ := ssh.MarshalPrivateKeyWithPassphrase(priv, "", []byte("pw"))
	_, _, err := parseSSHKey("K", secret.New("K", pem.EncodeToMemory(blk)))
	var nk *NotSSHKeyError
	if !errors.As(err, &nk) {
		t.Errorf("passphrase key: err = %v", err)
	}
}

// Where the agent is not offered (Windows) nothing is created.
func TestSSHAgentUnsupportedStartsNothing(t *testing.T) {
	old := sshAgentSupported
	sshAgentSupported = false
	t.Cleanup(func() { sshAgentSupported = old })
	home := shortHome(t)
	ed, _ := pemOf(t, "ed")
	res, err := Run(context.Background(), agentSpec(t, home, map[string]secret.Secret{"DEPLOY_ED": ed}))
	if !errors.Is(err, ErrSSHAgentUnsupported) || res.Started {
		t.Fatalf("started=%v err=%v", res.Started, err)
	}
	if err.Error() != "ssh-agent is supported on Linux and macOS; use --secret-file" {
		t.Fatalf("message = %q", err)
	}
	if _, err := os.Stat(filepath.Join(home, "run")); err == nil {
		t.Fatal("a run directory was created")
	}
	if SSHAgentSupported() {
		t.Fatal("SSHAgentSupported ignores the override")
	}
}

// The wire loop answers list and sign, fails everything else, drops a bad
// frame, and writes nothing to the process's logger.
func TestSSHAgentWireProtocol(t *testing.T) {
	var logged strings.Builder
	log.SetOutput(&logged)
	t.Cleanup(func() { log.SetOutput(os.Stderr) })
	signer, wipe, err := parseSSHKey("DEPLOY_ED", mustKey(t))
	if err != nil {
		t.Fatal(err)
	}
	kr := newSSHKeyring([]sshKey{{name: "DEPLOY_ED", signer: signer, wipe: wipe}})
	t.Cleanup(kr.Wipe)
	frame := func(payload ...byte) []byte {
		return append(binary.BigEndian.AppendUint32(nil, uint32(len(payload))), payload...)
	}
	exchange := func(in []byte) (reply []byte, closed bool) {
		cli, srv := net.Pipe()
		done := make(chan struct{})
		go func() { serveConn(kr, srv, nil); _ = srv.Close(); close(done) }()
		_ = cli.SetDeadline(time.Now().Add(5 * time.Second))
		_, _ = cli.Write(in)
		var hdr [4]byte
		if _, err := io.ReadFull(cli, hdr[:]); err == nil {
			reply = make([]byte, binary.BigEndian.Uint32(hdr[:]))
			_, _ = io.ReadFull(cli, reply)
		}
		_ = cli.Close()
		<-done
		return reply, reply == nil
	}
	// Everything but list (11) and sign (13): add (17, 25), remove (18),
	// remove all (19), lock (22), unlock (23), extension (27), unknown.
	for _, typ := range []byte{17, 25, 18, 19, 22, 23, 27, 99, 0} {
		if rep, _ := exchange(frame(typ, 0, 0, 0, 0)); len(rep) != 1 || rep[0] != agentFailure {
			t.Errorf("request %d: reply %v, want failure", typ, rep)
		}
	}
	// A truncated or garbage sign request fails; the connection survives it.
	if rep, _ := exchange(frame(agentSignRequest, 0, 0, 0, 9, 1)); len(rep) != 1 || rep[0] != agentFailure {
		t.Errorf("truncated sign: %v", rep)
	}
	// A list names the key.
	rep, _ := exchange(frame(agentRequestIdentities))
	if len(rep) < 5 || rep[0] != agentIdentitiesAnswer || binary.BigEndian.Uint32(rep[1:5]) != 1 || !strings.Contains(string(rep), "DEPLOY_ED") {
		t.Errorf("list reply: %v", rep)
	}
	// A zero-length or oversized frame ends the connection with no reply.
	for _, bad := range [][]byte{{0, 0, 0, 0}, binary.BigEndian.AppendUint32(nil, maxAgentRequest+1)} {
		if rep, closed := exchange(bad); !closed || rep != nil {
			t.Errorf("frame %v: reply %v closed=%v", bad, rep, closed)
		}
	}
	if logged.Len() != 0 {
		t.Errorf("the agent wrote to the process logger: %q", logged.String())
	}
}
