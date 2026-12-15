package cli

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"

	"github.com/qbitdevz/qbit-vault/internal/audit"
	"github.com/qbitdevz/qbit-vault/internal/broker"
	"github.com/qbitdevz/qbit-vault/internal/conformance"
	"github.com/qbitdevz/qbit-vault/internal/hosts/skill"
	"github.com/qbitdevz/qbit-vault/internal/refusal"
	"github.com/qbitdevz/qbit-vault/internal/runner"
)

// The SSH agent of exec (odd/tasks/ssh-keys.md S5): `exec --ssh-agent NAME` and
// `as: "ssh-agent"` lend a stored SSH key to one command through a socket.

const (
	agentKey   = "SSH_DEPLOY_KEY"
	msgNoAgent = "ssh-agent is supported on Linux and macOS; use --secret-file"
)

func skipNoAgentOS(t *testing.T) {
	t.Helper()
	if !sshAgentOffered() {
		t.Skip("the SSH agent is not offered on this system")
	}
}

// shortAgentHome is a vault home whose agent socket path fits a unix socket
// address (macOS allows 103 bytes): the default test temp directories do not.
func shortAgentHome(t *testing.T) string {
	t.Helper()
	dir := ""
	if fi, err := os.Stat("/tmp"); err == nil && fi.IsDir() {
		dir = "/tmp"
	}
	d, err := os.MkdirTemp(dir, "qbv")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = os.RemoveAll(d) })
	return filepath.Join(d, "h")
}

// newAgentWorld is an exec world with a short vault home and the SSH key
// SSH_DEPLOY_KEY stored by ssh-keygen and granted to sessA for the session.
func newAgentWorld(t *testing.T) *world {
	t.Helper()
	skipNoAgentOS(t)
	w := newBareWorld(t)
	w.home = shortAgentHome(t)
	w.mustRun("", "init")
	asTerminal(t, true)
	w.mustRun("", "ssh-keygen", agentKey, "--global")
	w.grantTo(sessA, agentKey, "session")
	return w
}

// agentArgs is execArgs with --ssh-agent entries before the extras.
func agentArgs(session string, agents []string, command string, extra ...string) []string {
	args := []string{}
	if session != "" {
		args = append(args, "--session", session)
	}
	args = append(args, "exec")
	for _, a := range agents {
		args = append(args, "--ssh-agent", a)
	}
	args = append(args, extra...)
	return append(args, "--", command)
}

func runEntries(t *testing.T, home string) int {
	t.Helper()
	ents, err := os.ReadDir(filepath.Join(home, "run"))
	if err != nil {
		return 0
	}
	return len(ents)
}

// keyLeak fails when any line of the stored private key's body is in s.
func keyLeak(t *testing.T, w *world, what, s string) {
	t.Helper()
	for _, l := range pemBody(t, w.value(agentKey)) {
		if strings.Contains(s, l) {
			t.Fatalf("%s holds key material", what)
		}
	}
	if strings.Contains(s, "PRIVATE KEY") {
		t.Fatalf("%s holds a PEM header", what)
	}
	noFixtures(t, what, s)
}

func finishedExec(t *testing.T, w *world) audit.Record {
	t.Helper()
	recs := w.auditEvents(audit.EventExec)
	for i := len(recs) - 1; i >= 0; i-- {
		if recs[i].Outcome == "finished" {
			return recs[i]
		}
	}
	t.Fatal("no finished exec record")
	return audit.Record{}
}

func TestSSHAgentExecListsSignsAndRefuses(t *testing.T) {
	w := newAgentWorld(t)
	t.Setenv("SSH_AUTH_SOCK", "/inherited/agent.sock")
	run := child(t, "agent", "", 0)
	code, out, errs := w.run("", agentArgs(sessA, []string{agentKey}, run)...)
	if code != 0 || errs != "" {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	for _, want := range []string{
		"KEYS 1", "KEY ssh-ed25519 " + agentKey, "SIGN-OK " + agentKey,
		"ADD REFUSED", "REMOVE REFUSED", "REMOVEALL REFUSED", "LOCK REFUSED", "UNLOCK REFUSED", "EXTENSION REFUSED",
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
	// The inherited SSH_AUTH_SOCK was replaced by the run directory's socket.
	if strings.Contains(out, "/inherited") || !strings.Contains(out, filepath.Join(w.home, "run")) || !strings.Contains(out, "/agent\n") {
		t.Errorf("SSH_AUTH_SOCK is not the agent socket:\n%s", out)
	}
	keyLeak(t, w, "stdout", out)
	keyLeak(t, w, "audit", w.auditText())
	if n := runEntries(t, w.home); n != 0 {
		t.Fatalf("run dir not empty: %d entries", n)
	}
	var started *audit.Record
	for _, r := range w.auditEvents(audit.EventExec) {
		r := r
		if r.Outcome == "started" {
			started = &r
		}
	}
	if started == nil || started.As[agentKey] != audit.AsSSHAgent || started.Signatures != 0 {
		t.Fatalf("audit start record = %+v", started)
	}
	if fin := finishedExec(t, w); fin.Signatures != 1 || fin.As != nil {
		t.Fatalf("audit finished record = %+v", fin)
	}
	// The signature count is in the log as a number and nothing else.
	if !strings.Contains(w.auditText(), `"signatures":1`) {
		t.Fatalf("no signatures in the audit log: %s", w.auditText())
	}
}

func TestSSHAgentExecWithSSHAdd(t *testing.T) {
	if _, err := exec.LookPath("ssh-add"); err != nil {
		t.Skip("ssh-add is not installed")
	}
	w := newAgentWorld(t)
	pub, _, _, _, err := ssh.ParseAuthorizedKey([]byte(w.value(agentKey + "_PUB")))
	if err != nil {
		t.Fatal(err)
	}
	code, out, errs := w.run("", agentArgs(sessA, []string{agentKey}, "ssh-add -l")...)
	if code != 0 || errs != "" || !strings.Contains(out, ssh.FingerprintSHA256(pub)) || !strings.Contains(out, agentKey) || !strings.Contains(out, "ED25519") {
		t.Fatalf("ssh-add -l: code=%d out=%q err=%q (want %s)", code, out, errs, ssh.FingerprintSHA256(pub))
	}
	// Outside the command the agent is gone: the next ssh-add finds no socket.
	if n := runEntries(t, w.home); n != 0 {
		t.Fatalf("run dir not empty: %d entries", n)
	}
}

func TestSSHAgentExecUsageErrors(t *testing.T) {
	skipNoAgentOS(t)
	nine := []string{"--session", sessA, "exec"}
	for _, n := range []string{"A", "B", "C", "D", "E", "F", "G", "H", "I"} {
		nine = append(nine, "--ssh-agent", "K_"+n)
	}
	nine = append(nine, "--", "x")
	sixteen := []string{"--session", sessA, "exec", "--ssh-agent", "K_A"}
	for i := 0; i < 16; i++ {
		sixteen = append(sixteen, "--secret", "S_"+string(rune('A'+i)))
	}
	sixteen = append(sixteen, "--", "x")
	const bad = "invalid --ssh-agent: use NAME with a valid name"
	for _, tt := range []struct {
		name string
		args []string
		msg  string
	}{
		{"lowercase", []string{"--session", sessA, "exec", "--ssh-agent", "deploy", "--", "x"}, bad},
		{"env form", []string{"--session", sessA, "exec", "--ssh-agent", "SSH_AUTH_SOCK=K", "--", "x"}, bad},
		{"empty", []string{"--session", sessA, "exec", "--ssh-agent", "", "--", "x"}, bad},
		{"twice", []string{"--session", sessA, "exec", "--ssh-agent", "K_A", "--ssh-agent", "K_A", "--", "x"}, "duplicate name in --ssh-agent"},
		{"nine keys", nine, "at most 8 --ssh-agent flags"},
		{"seventeen together", sixteen, "at most 16 --secret, --secret-file and --ssh-agent flags together"},
		{"no secrets at all", []string{"--session", sessA, "exec", "--", "x"}, "at least one --secret is required"},
	} {
		t.Run(tt.name, func(t *testing.T) {
			w := newExecWorld(t)
			code, out, errs := w.run("", tt.args...)
			if code != 2 || out != "" || errs != usageErr(tt.msg) {
				t.Fatalf("code=%d out=%q err=%q", code, out, errs)
			}
		})
	}
}

// On a system without the agent (Windows) the flag is a usage error before
// anything is opened, and the broker says so and does not advertise it.
func TestSSHAgentUnsupportedSystem(t *testing.T) {
	old := sshAgentOffered
	sshAgentOffered = func() bool { return false }
	t.Cleanup(func() { sshAgentOffered = old })
	w := newExecWorld(t)
	w.setSecret(agentKey, xv, "--global")
	w.grantTo(sessA, agentKey, "session")
	for _, args := range [][]string{
		{"--session", sessA, "exec", "--ssh-agent", agentKey, "--", "x"},
		{"--session", sessA, "exec", "--secret", "A_KEY", "--ssh-agent", agentKey, "--", "x"},
	} {
		code, out, errs := w.run("", args...)
		if code != 2 || out != "" || errs != usageErr(msgNoAgent) {
			t.Fatalf("code=%d out=%q err=%q", code, out, errs)
		}
	}
	if started := countStarted(w.auditEvents(audit.EventExec)); started != 0 || runEntries(t, w.home) != 0 {
		t.Fatalf("something started: %d, run entries %d", started, runEntries(t, w.home))
	}
	code, m, raw := w.broker("exec", envelope("exec", w.outside, `"command":"x","secrets":[{"name":"K","from":"`+agentKey+`","as":"ssh-agent"}]`))
	rf, _ := m["refusal"].(map[string]any)
	if code != 3 || rf == nil || rf["type"] != "internal" || rf["message"] != `ssh-agent is supported on Linux and macOS; use as "file"` {
		t.Fatalf("code=%d %s", code, raw)
	}
	if _, _, raw := w.broker("capabilities", envelope("capabilities", w.outside, "")); strings.Contains(raw, "ssh_agent") {
		t.Fatalf("capabilities advertise the agent: %s", raw)
	}
}

func TestSSHAgentExecGrantGateBinariesAndOnce(t *testing.T) {
	w := newAgentWorld(t)
	run := child(t, "agent", "", 0)
	// A key with no grant: grant_required (the answer for any credential),
	// and nothing starts.
	w.mustRun("", "ssh-keygen", "SSH_OTHER_KEY", "--global")
	w.wantRefusal(refusal.GrantRequired, "SSH_OTHER_KEY", agentArgs(sessA, []string{"SSH_OTHER_KEY"}, run)...)
	w.wantRefusal(refusal.GrantRequired, "SSH_OTHER_KEY", agentArgs(sessA, []string{agentKey, "SSH_OTHER_KEY"}, run)...)
	w.mustRun("", "edit", agentKey, "--binaries", "ssh")
	w.wantRefusal(refusal.ScopeBinary, agentKey, agentArgs(sessA, []string{agentKey}, "curl https://x.invalid")...)
	if n := runEntries(t, w.home); n != 0 {
		t.Fatalf("a refused command left %d run entries", n)
	}
	if started := countStarted(w.auditEvents(audit.EventExec)); started != 0 {
		t.Fatalf("%d refused commands were audited as started", started)
	}
}

func TestSSHAgentExecSensitiveIsOnceOnly(t *testing.T) {
	w := newAgentWorld(t)
	w.mustRun("", "edit", agentKey, "--sensitive")
	w.mustRun("", "--session", sessA, "revoke", "--all")
	w.grantTo(sessA, agentKey, "once")
	run := child(t, "agent", "", 0)
	if code, out, errs := w.run("", agentArgs(sessA, []string{agentKey}, run)...); code != 0 || !strings.Contains(out, "SIGN-OK") {
		t.Fatalf("first run: code=%d out=%q err=%q", code, out, errs)
	}
	w.wantRefusal(refusal.GrantRequired, agentKey, agentArgs(sessA, []string{agentKey}, run)...)
}

// A value that is not a private key is refused before the command exists and
// before a once grant is spent; the message names the secret and nothing else.
func TestSSHAgentExecRefusesAValueThatIsNotAKey(t *testing.T) {
	w := newAgentWorld(t)
	w.setSecret("NOT_A_KEY", xv, "--global", "--sensitive")
	w.grantTo(sessA, "NOT_A_KEY", "once")
	m := marker(t)
	rf := refusal.New(refusal.Internal, "NOT_A_KEY").WithMessage("NOT_A_KEY is not an SSH private key").WithHint(hintNotSSHKey)
	for i := 0; i < 2; i++ { // the once grant is still there the second time
		w.wantRefusalIs(rf, agentArgs(sessA, []string{"NOT_A_KEY"}, child(t, "mark", m, 0))...)
	}
	if ran(m) || runEntries(t, w.home) != 0 {
		t.Fatal("the command started or left a run directory")
	}
	noFixtures(t, "audit", w.auditText())
	if started := countStarted(w.auditEvents(audit.EventExec)); started != 0 {
		t.Fatalf("%d refused commands were audited as started", started)
	}
}

// The socket path must fit a unix socket address: a longer vault home is
// refused before anything starts, with no fallback to a file.
func TestSSHAgentExecRefusesALongVaultHome(t *testing.T) {
	skipNoAgentOS(t)
	w := newBareWorld(t)
	w.home = filepath.Join(filepath.Dir(shortAgentHome(t)), strings.Repeat("h", 80), "h")
	w.mustRun("", "init")
	asTerminal(t, true)
	w.mustRun("", "ssh-keygen", agentKey, "--global")
	w.mustRun("", "edit", agentKey, "--sensitive")
	w.grantTo(sessA, agentKey, "once")
	m := marker(t)
	rf := refusal.New(refusal.Internal, agentKey).WithMessage("the vault home path is too long for an SSH agent socket").WithHint(hintSocketPath)
	for i := 0; i < 2; i++ { // the once grant is not spent
		w.wantRefusalIs(rf, agentArgs(sessA, []string{agentKey}, child(t, "mark", m, 0))...)
	}
	if ran(m) || runEntries(t, w.home) != 0 {
		t.Fatal("the command started or left a run directory")
	}
}

func TestSSHAgentExecTimeoutRemovesTheSocket(t *testing.T) {
	w := newAgentWorld(t)
	sockFile := filepath.Join(t.TempDir(), "sock")
	run := child(t, "agent-hold", sockFile, 0)
	code, out, errs := w.run("", append([]string{"--json"}, agentArgs(sessA, []string{agentKey}, run, "--timeout", "2s")...)...)
	if code != 3 || !strings.Contains(out, `"timeout"`) {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	b, err := os.ReadFile(sockFile)
	if err != nil || len(b) == 0 {
		t.Fatalf("the child never saw a socket: %v", err)
	}
	if _, err := net.Dial("unix", string(b)); err == nil {
		t.Error("the agent still accepts connections after the timeout")
	}
	if _, err := os.Stat(filepath.Dir(string(b))); err == nil {
		t.Error("the run directory is still there")
	}
	if n := runEntries(t, w.home); n != 0 {
		t.Errorf("run dir not empty: %d entries", n)
	}
	if fin := finishedExec(t, w); fin.Detail != "timeout" {
		t.Errorf("audit finished = %+v", fin)
	}
}

func TestSSHAgentExecAuditNamesHowTheKeyWasGiven(t *testing.T) {
	w := newAgentWorld(t)
	run := child(t, "agent", "", 0)
	for _, tc := range []struct {
		args []string
		want string
	}{
		{agentArgs(sessA, []string{agentKey}, run, "--secret", agentKey), "env,ssh-agent"},
		{agentArgs(sessA, []string{agentKey}, run, "--secret-file", "KEYFILE="+agentKey), "file,ssh-agent"},
	} {
		if code, out, errs := w.run("", tc.args...); code != 0 {
			t.Fatalf("code=%d out=%q err=%q", code, out, errs)
		}
		recs := w.auditEvents(audit.EventExec)
		var last audit.Record
		for _, r := range recs {
			if r.Outcome == "started" {
				last = r
			}
		}
		if last.As[agentKey] != tc.want {
			t.Errorf("As = %v, want %q", last.As, tc.want)
		}
	}
}

// secret_exec over the broker with as: "ssh-agent": conformant request and
// response, the capability row, and the rules of a value.
func TestBrokerExecSSHAgentConforms(t *testing.T) {
	sch, err := conformance.Load(filepath.Join("..", "..", "contracts", "secrets-broker", "v1", "secrets-broker.v1.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	w := newAgentWorld(t)
	withBackend(t, answers(yes()))
	w.mustRun("", "--session", brokerSession, "grant", agentKey, "--scope", "session")
	exe := child(t, "agent", "", 0)
	nine := ""
	for i := 0; i < 9; i++ {
		nine += `,{"name":"K_` + string(rune('A'+i)) + `","from":"` + agentKey + `","as":"ssh-agent"}`
	}
	steps := []struct {
		name, extra, want string
		conformant        bool
	}{
		{"as ssh-agent", `"command":` + jsonString(exe) + `,"secrets":[{"name":"DEPLOY","from":"` + agentKey + `","as":"ssh-agent"}]`, "", true},
		{"name only", `"command":` + jsonString(exe) + `,"secrets":[{"name":"` + agentKey + `","as":"ssh-agent"}]`, "", true},
		{"cat the socket", `"command":"cat $SSH_AUTH_SOCK","secrets":[{"name":"DEPLOY","from":"` + agentKey + `","as":"ssh-agent"}]`, "", true},
		{"bad as", `"command":"x","secrets":[{"name":"DEPLOY","from":"` + agentKey + `","as":"ssh_agent"}]`, "internal", false},
		{"nine keys", `"command":"x","secrets":[` + nine[1:] + `]`, "internal", true},
		{"unknown key", `"command":"x","secrets":[{"name":"NOPE","as":"ssh-agent"}]`, "unknown_secret", true},
	}
	for _, s := range steps {
		req := envelope("exec", w.outside, s.extra)
		if err := sch.Request("exec", []byte(req)); (err == nil) != s.conformant {
			t.Errorf("%s: schema verdict on the request: %v (want valid=%v)", s.name, err, s.conformant)
		}
		_, out, errs := w.run(req, "broker", "--op", "exec")
		keyLeak(t, w, s.name, out+errs)
		def, err := sch.Response("exec", []byte(out))
		if err != nil {
			t.Errorf("%s: %v\n%s", s.name, err, out)
			continue
		}
		var m map[string]any
		_ = json.Unmarshal([]byte(out), &m)
		got := ""
		if def == "refusal" {
			got = m["refusal"].(map[string]any)["type"].(string)
		}
		if got != s.want {
			t.Errorf("%s: got %q want %q: %s", s.name, got, s.want, out)
		}
		if strings.HasPrefix(s.name, "as ") || s.name == "name only" {
			if !strings.Contains(out, "KEY ssh-ed25519 "+agentKey) || !strings.Contains(out, "SIGN-OK") {
				t.Errorf("%s: the child did not list and sign: %s", s.name, out)
			}
		}
	}
	_, m, raw := w.broker("capabilities", envelope("capabilities", w.outside, ""))
	if m["ssh_agent"] != float64(1) {
		t.Fatalf("capabilities: %s", raw)
	}
	if def, err := sch.Response("capabilities", []byte(raw)); err != nil || def == "refusal" {
		t.Fatalf("capabilities do not conform: %v %s", err, raw)
	}
}

// A job holds the agent for as long as it runs; stopping it closes the socket
// and removes the directory.
func TestMCPJobSSHAgentStoppedMidRun(t *testing.T) {
	w := newAgentWorld(t)
	w.mustRun("", "--session", mcpSession, "revoke", "--all")
	w.grantTo(mcpSession, agentKey, "session")
	sockFile := filepath.Join(t.TempDir(), "sock")
	s := w.startMCP()
	args := map[string]any{"command": child(t, "agent-hold", sockFile, 0), "secrets": []any{map[string]any{"name": "DEPLOY", "from": agentKey, "as": "ssh-agent"}}}
	m, isErr := s.call(10, "secret_exec_start", args)
	job, _ := m["job"].(string)
	if isErr || len(job) != 32 {
		t.Fatalf("start: %v", m)
	}
	waitForPath(t, sockFile)
	var sock string
	for i := 0; i < 100 && sock == ""; i++ {
		b, _ := os.ReadFile(sockFile)
		sock = string(b)
		time.Sleep(20 * time.Millisecond)
	}
	if c, err := net.Dial("unix", sock); err != nil {
		t.Fatalf("the agent does not accept connections while the job runs: %v", err)
	} else {
		_ = c.Close()
	}
	var seen strings.Builder
	st := s.jobStatus(11, job, 1000)
	b, _ := json.Marshal(st)
	seen.Write(b)
	stop, _ := s.call(12, "secret_exec_stop", map[string]any{"job": job})
	b, _ = json.Marshal(stop)
	seen.Write(b)
	if stop["state"] != "stopped" {
		t.Fatalf("stop = %v", stop)
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		_, derr := net.Dial("unix", sock)
		_, serr := os.Stat(filepath.Dir(sock))
		if derr != nil && serr != nil {
			break
		}
		if time.Now().After(deadline) {
			t.Fatalf("after the stop: dial err %v, dir err %v", derr, serr)
		}
		time.Sleep(20 * time.Millisecond)
	}
	out, errs := s.finish()
	seen.WriteString(out + errs + w.auditText())
	keyLeak(t, w, "job traffic, stderr and audit", seen.String())
	if n := runEntries(t, w.home); n != 0 {
		t.Errorf("run dir not empty: %d entries", n)
	}
	if fin := finishedExec(t, w); fin.Detail != "interrupted" {
		t.Errorf("audit finished = %+v", fin)
	}
}

// skipUnlessOpenSSHSignsThroughAgent skips only when the installed OpenSSH is
// known not to support `ssh-keygen -Y sign -U` (agent signing, OpenSSH 8.1): a
// missing tool or an older release. Every other failure of the test is a
// failure.
func skipUnlessOpenSSHSignsThroughAgent(t *testing.T) {
	t.Helper()
	if _, err := exec.LookPath("ssh-keygen"); err != nil {
		t.Skip("ssh-keygen is not installed")
	}
	out, err := exec.Command("ssh", "-V").CombinedOutput() // "OpenSSH_9.6p1 Ubuntu-..., OpenSSL ..."
	if err != nil {
		t.Skipf("cannot tell the OpenSSH version: %v", err)
	}
	var major, minor int
	i := strings.Index(string(out), "OpenSSH_")
	if i < 0 {
		t.Skipf("not OpenSSH: %q", out)
	}
	if n, _ := fmt.Sscanf(string(out)[i:], "OpenSSH_%d.%d", &major, &minor); n != 2 {
		t.Skipf("cannot read the OpenSSH version from %q", out)
	}
	if major < 8 || (major == 8 && minor < 1) {
		t.Skipf("OpenSSH %d.%d cannot sign through an agent (needs 8.1)", major, minor)
	}
}

// OpenSSH's own client signs through the agent: ssh-keygen -Y sign -U asks the
// agent at SSH_AUTH_SOCK for a signature, and the result verifies.
func TestSSHAgentExecSignsForOpenSSH(t *testing.T) {
	skipUnlessOpenSSHSignsThroughAgent(t)
	w := newAgentWorld(t)
	dir := t.TempDir()
	pubFile, msg := filepath.Join(dir, "key.pub"), filepath.Join(dir, "msg")
	if err := os.WriteFile(pubFile, []byte(w.value(agentKey+"_PUB")+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(msg, []byte("hello"), 0o600); err != nil {
		t.Fatal(err)
	}
	sign := `ssh-keygen -Y sign -U -f "` + pubFile + `" -n qbv "` + msg + `"`
	code, out, errs := w.run("", agentArgs(sessA, []string{agentKey}, sign)...)
	if code != 0 {
		t.Fatalf("ssh-keygen -Y sign through the agent failed: code=%d out=%q err=%q", code, out, errs)
	}
	if fin := finishedExec(t, w); fin.Signatures != 1 {
		t.Fatalf("signatures = %d, want 1 (out=%q err=%q)", fin.Signatures, out, errs)
	}
	check := exec.Command("ssh-keygen", "-Y", "check-novalidate", "-n", "qbv", "-s", msg+".sig")
	check.Stdin = strings.NewReader("hello")
	if b, err := check.CombinedOutput(); err != nil || !strings.Contains(string(b), "Good") {
		t.Fatalf("the signature does not verify: %v %s", err, b)
	}
	keyLeak(t, w, "output", out+errs)
}

// sshKeyNeedles are the forms of a stored private key a leak would carry: the
// whole text, each line of its body, and the encodings the redactor models.
func sshKeyNeedles(t *testing.T, pem string) map[string]string {
	t.Helper()
	j, _ := json.Marshal(pem)
	n := map[string]string{
		"pem":  strings.TrimSpace(pem),
		"b64":  base64.StdEncoding.EncodeToString([]byte(pem)),
		"b64u": base64.URLEncoding.EncodeToString([]byte(pem)),
		"pct":  url.QueryEscape(pem),
		"json": string(j[1 : len(j)-1]),
	}
	for i, l := range pemBody(t, pem) {
		n["line"+string(rune('0'+i))] = l
	}
	return n
}

// checkNoKey fails when data holds any needle.
func checkNoKey(t *testing.T, where string, needles map[string]string, data string) {
	t.Helper()
	for name, nd := range needles {
		if strings.Contains(data, nd) {
			t.Errorf("%s holds the private key (%s)", where, name)
		}
	}
}

// walkNoKey checks every file under home.
func walkNoKey(t *testing.T, home string, needles map[string]string) {
	t.Helper()
	err := filepath.WalkDir(home, func(p string, d os.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return err
		}
		b, err := os.ReadFile(p)
		checkNoKey(t, filepath.Base(p), needles, string(b))
		return err
	})
	if err != nil {
		t.Fatal(err)
	}
}

// sshAgentLeakLeg is the SSH agent part of the exec leak battery
// (docs/TESTING.md § Leak battery): the private key never appears in the output
// of exec in any mode, in a refusal, in the audit log or under the vault home,
// not even when the command carries it or the key is also injected as a value.
func sshAgentLeakLeg(t *testing.T) {
	w := newAgentWorld(t)
	pem := w.value(agentKey)
	needles := sshKeyNeedles(t, pem)
	body := pemBody(t, pem)
	var seen strings.Builder
	typed := " # " + body[0] + " " + base64.StdEncoding.EncodeToString([]byte(body[1]))
	run := child(t, "agent", "", 0)
	for _, asJSON := range []bool{false, true} {
		for _, extra := range [][]string{nil, {"--stream"}} {
			args := agentArgs(sessA, []string{agentKey}, run+typed, extra...)
			if asJSON {
				args = append([]string{"--json"}, args...)
			}
			code, out, errs := w.run("", args...)
			if code != 0 || !strings.Contains(out, "SIGN-OK") {
				t.Fatalf("run: code=%d out=%q err=%q", code, out, errs)
			}
			seen.WriteString(out + errs)
		}
	}
	// The key also injected as a value: the child prints it in every
	// encoding and the output holds redactions only.
	leaks := child(t, "leaks", agentKey, 0)
	_, out, errs := w.run("", agentArgs(sessA, []string{agentKey}, leaks+typed, "--secret", agentKey)...)
	if !strings.Contains(out, "[REDACTED:"+agentKey+"]") {
		t.Errorf("the key printed as a value was not redacted: %q", out)
	}
	seen.WriteString(out + errs)
	// Refusals with the key text in the command, in human and JSON form.
	w.setSecret("NOT_A_KEY", xv, "--global")
	w.grantTo(sessA, "NOT_A_KEY", "session")
	w.mustRun("", "ssh-keygen", "SSH_OTHER_KEY", "--global")
	for _, a := range []struct{ session, name string }{{sessA, "NOT_A_KEY"}, {sessA, "SSH_OTHER_KEY"}, {sessA, "NOT_STORED"}, {"pi:otherone", agentKey}} {
		for _, args := range [][]string{{}, {"--json"}} {
			_, out, errs := w.run("", append(args, agentArgs(a.session, []string{a.name}, "true"+typed)...)...)
			seen.WriteString(out + errs)
		}
	}
	_, out, errs = w.run("", "--json", "list", "--layer", "all")
	seen.WriteString(out + errs)
	// Over the contract, with as: "ssh-agent".
	withBackend(t, answers(yes()))
	w.mustRun("", "--session", brokerSession, "grant", agentKey, "--scope", "session")
	_, out, errs = w.run(envelope("exec", w.outside, `"command":`+jsonString(run+typed)+`,"secrets":[{"name":"DEPLOY","from":"`+agentKey+`","as":"ssh-agent"}]`), "broker", "--op", "exec")
	seen.WriteString(out + errs)
	seen.WriteString(w.auditText())
	checkNoKey(t, "captured output and audit log", needles, seen.String())
	if !strings.Contains(seen.String(), "SIGN-OK") {
		t.Error("the battery never saw a signature")
	}
	walkNoKey(t, w.home, needles)
	if n := runEntries(t, w.home); n != 0 {
		t.Errorf("run dir not empty: %d entries", n)
	}
}

// sshAgentJobLeakLeg is the SSH agent part of the MCP job leak battery: a job
// that holds the agent, polled to its end, a stopped one, and the refusals,
// with the key text typed into the commands.
func sshAgentJobLeakLeg(t *testing.T) {
	w := newAgentWorld(t)
	w.mustRun("", "--session", mcpSession, "revoke", "--all")
	w.grantTo(mcpSession, agentKey, "session")
	needles := sshKeyNeedles(t, w.value(agentKey))
	body := pemBody(t, w.value(agentKey))
	typed := " # " + body[0] + " " + base64.StdEncoding.EncodeToString([]byte(body[1]))
	s := w.startMCP()
	var seen strings.Builder
	record := func(m map[string]any) {
		b, _ := json.Marshal(m)
		seen.Write(b)
	}
	keyArgs := func(command string) map[string]any {
		return map[string]any{"command": command, "secrets": []any{map[string]any{"name": "DEPLOY", "from": agentKey, "as": "ssh-agent"}}}
	}
	m, isErr := s.call(10, "secret_exec_start", keyArgs(child(t, "agent", "", 0)+typed))
	record(m)
	job, _ := m["job"].(string)
	if isErr || len(job) != 32 {
		t.Fatalf("start: %v", m)
	}
	for i, done := 0, false; !done && i < 20; i++ {
		st := s.jobStatus(11+i, job, 20000)
		record(st)
		done = st["state"] != "running"
		if done && st["state"] != "exited" {
			t.Fatalf("state = %v", st["state"])
		}
	}
	// A job that is stopped mid-run.
	sockFile := filepath.Join(t.TempDir(), "sock")
	m, _ = s.call(50, "secret_exec_start", keyArgs(child(t, "agent-hold", sockFile, 0)+typed))
	record(m)
	held, _ := m["job"].(string)
	waitForPath(t, sockFile)
	stop, _ := s.call(51, "secret_exec_stop", map[string]any{"job": held})
	record(stop)
	// Refusals with the key text in the command: a value that is no key, an
	// unknown name, and the secret_exec form.
	w.setSecret("NOT_A_KEY", xv, "--global")
	w.grantTo(mcpSession, "NOT_A_KEY", "session")
	for i, name := range []string{"NOT_A_KEY", "NOT_STORED"} {
		m, _ = s.call(60+i, "secret_exec_start", map[string]any{"command": "true" + typed, "secrets": []any{map[string]any{"name": name, "as": "ssh-agent"}}})
		record(m)
	}
	m, _ = s.call(70, "secret_exec", keyArgs(child(t, "agent", "", 0)+typed))
	record(m)
	out, errs := s.finish()
	seen.WriteString(out + errs + w.auditText())
	checkNoKey(t, "job traffic, stderr and audit log", needles, seen.String())
	if !strings.Contains(seen.String(), "SIGN-OK") {
		t.Error("the battery never saw a signature")
	}
	if errs != "" {
		t.Errorf("stderr = %q", errs)
	}
	walkNoKey(t, w.home, needles)
	if n := runEntries(t, w.home); n != 0 {
		t.Errorf("run dir not empty: %d entries", n)
	}
}

// S7: the agent skill sends SSH to the agent: as: "ssh-agent", a plain ssh with
// no -i, the user stores the key, and the agent never asks for it.
func TestSkillTellsTheAgentToUseTheSSHAgent(t *testing.T) {
	text := string(skill.Content)
	for _, want := range []string{
		`as: "ssh-agent"`, "plain `ssh user@host`", "no `-i`", "SSH_AUTH_SOCK",
		"qbit-vault ssh-keygen", "qbit-vault ssh-import", "never generate, paste or ask for a private key",
		"is not an SSH private key", `as: "file"`,
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the skill does not say %q", want)
		}
	}
}

// S10, S11, S12 in the skill: the agent may ask the vault for a new SSH key
// (and gets only the public key), may propose to remove one, uses it through
// the agent, and never asks for, prints or exports a private key.
func TestSkillTellsTheAgentToAskForAndRemoveSSHKeys(t *testing.T) {
	text := string(skill.Content)
	for _, want := range []string{
		`generate: "ssh-ed25519"`, "`secret_request`", "`public_key`", "`fingerprint`", "never the private key",
		"give the public key to the user", "SSH_HOST_KEY_PUB", "no `public_key`", "already stored",
		"`secret_manage`", "action `remove`", "goes with it", "servers that trust it will stop accepting it",
		`as: "ssh-agent"`, "never generate, paste or ask for a private key in the chat, and never print, copy or export one",
		"you cannot import, export or copy a key",
	} {
		if !strings.Contains(text, want) {
			t.Errorf("the skill does not say %q", want)
		}
	}
	// Nothing in the skill tells the agent to handle a private key.
	for _, bad := range []string{"ssh-export", "--private", "BEGIN OPENSSH"} {
		if strings.Contains(text, bad) {
			t.Errorf("the skill mentions %q", bad)
		}
	}
}

// The cap of keys per command is one number: the runner's, the broker's (the
// contract) and the usage error the CLI prints all say 8.
func TestSSHAgentKeyCapIsOneNumber(t *testing.T) {
	if runner.MaxSSHAgentKeys != 8 || broker.MaxSSHAgentKeys != runner.MaxSSHAgentKeys {
		t.Fatalf("runner %d, broker %d", runner.MaxSSHAgentKeys, broker.MaxSSHAgentKeys)
	}
}

// A check with no keys has nothing to refuse and does not look at the home.
func TestCheckSSHAgentWithNoKeys(t *testing.T) {
	if err := checkSSHAgent("/a/home/that/does/not/exist", nil); err != nil {
		t.Fatalf("nil keys: %v", err)
	}
	if err := checkSSHAgent("", []sshAgentKey{}); err != nil {
		t.Fatalf("no keys: %v", err)
	}
}

// A failure of the check that is neither of the two known ones is still a
// typed refusal with a fixed message and a hint, never an empty message or the
// error's own text.
func TestSSHAgentCheckRefusalsAreFixedText(t *testing.T) {
	for name, tc := range map[string]struct {
		err       error
		msg, hint string
	}{
		"socket path": {runner.ErrSSHSocketPath, msgSSHSocketPath, hintSocketPath},
		"not a key":   {&runner.NotSSHKeyError{Name: agentKey}, agentKey + " is not an SSH private key", hintNotSSHKey},
		"other":       {runner.ErrRunDir, msgSSHAgentCheck, hintSSHAgentCheck},
		"unexpected":  {errors.New("open /home/someone/.secret: boom"), msgSSHAgentCheck, hintSSHAgentCheck},
	} {
		err := sshAgentCheckRefusal(agentKey, tc.err)
		var r refusal.Refusal
		if !errors.As(err, &r) {
			t.Fatalf("%s: %v is not a refusal", name, err)
		}
		if r.Type != refusal.Internal || r.Name == nil || *r.Name != agentKey || r.Message != tc.msg || r.Hint != tc.hint {
			t.Errorf("%s: %+v", name, r)
		}
		if strings.Contains(r.Message+r.Hint, "/home/") {
			t.Errorf("%s: the refusal repeats the error", name)
		}
	}
}

// An agent that stopped accepting connections mid-run is noted in the audit
// record of the exec; the command's exit and output are unchanged.
func TestSSHAgentExecAuditNotesAnAgentThatGaveUp(t *testing.T) {
	w := newAgentWorld(t)
	old := runCommand
	t.Cleanup(func() { runCommand = old })
	runCommand = func(_ context.Context, sp runner.Spec) (runner.Result, error) {
		if sp.OnStart != nil {
			sp.OnStart()
		}
		return runner.Result{Started: true, SSHAgentFailed: true}, nil
	}
	if code, out, errs := w.run("", agentArgs(sessA, []string{agentKey}, "true")...); code != 0 {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	if fin := finishedExec(t, w); fin.Detail != detailSSHAgentFailed || fin.Outcome != "finished" {
		t.Fatalf("audit finished = %+v", fin)
	}
}
