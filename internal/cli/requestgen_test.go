package cli

import (
	"encoding/json"
	"slices"
	"sort"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/qbitdevz/qbit-vault/internal/audit"
	"github.com/qbitdevz/qbit-vault/internal/exitcode"
	"github.com/qbitdevz/qbit-vault/internal/prompt/prompttest"
	"github.com/qbitdevz/qbit-vault/internal/refusal"
)

// secret_request with generate (odd/tasks/ssh-keys.md S10): the agent asks the
// vault to make an SSH key; it gets the public key and a grant, never the
// private key.

const (
	genKey    = "SSH_DEPLOY"
	genReason = "deploy the shop api to the staging server"
)

func genReq(cwd, name, extra string) string {
	return envelope("request", cwd, `"name":"`+name+`","generate":"ssh-ed25519","reason":"`+genReason+`"`+extra)
}

// newGenWorld is a world whose home is short enough for an agent socket, so a
// generated key can be used through exec --ssh-agent.
func newGenWorld(t *testing.T) *world {
	t.Helper()
	w := newBareWorld(t)
	w.home = shortAgentHome(t)
	w.mustRun("", "init")
	return w
}

// noKey fails when s holds any line of the stored private key NAME, or a PEM
// header, or a test secret.
func noKey(t *testing.T, w *world, name, what, s string) {
	t.Helper()
	for _, l := range pemBody(t, w.value(name)) {
		if strings.Contains(s, l) {
			t.Fatalf("%s holds private key material", what)
		}
	}
	if strings.Contains(s, "PRIVATE KEY") {
		t.Fatalf("%s holds a PEM header", what)
	}
	noFixtures(t, what, s)
}

func TestRequestGenerateApproved(t *testing.T) {
	w := newGenWorld(t)
	f := withBackend(t, answers(pick(0)))
	code, m, out := w.broker("request", genReq(w.outside, genKey, `,"suggested_scope":"session"`))
	if code != exitcode.OK || m["ok"] != true {
		t.Fatalf("code=%d out=%s", code, out)
	}
	// The usual fields of a single-name request, plus the public key.
	if m["ref"] != "secret://"+genKey || m["layer"] != "global" || m["grant"].(map[string]any)["scope"] != "once" {
		t.Fatalf("response %s", out)
	}
	refs := m["refs"].([]any)
	if len(refs) != 1 || refs[0].(map[string]any)["name"] != genKey {
		t.Fatalf("refs %v", refs)
	}
	line, _ := m["public_key"].(string)
	pub, comment, _, _, err := ssh.ParseAuthorizedKey([]byte(line))
	if err != nil || pub.Type() != ssh.KeyAlgoED25519 || comment != genKey+"@qbit-vault" {
		t.Fatalf("public_key %q: %v %q", line, err, comment)
	}
	if m["fingerprint"] != ssh.FingerprintSHA256(pub) {
		t.Fatalf("fingerprint %v, want %s", m["fingerprint"], ssh.FingerprintSHA256(pub))
	}
	// Exactly these fields, and nothing that could carry the private key.
	gotFields := make([]string, 0, len(m))
	for k := range m {
		gotFields = append(gotFields, k)
	}
	sort.Strings(gotFields)
	if want := []string{"fingerprint", "grant", "layer", "ok", "public_key", "ref", "refs"}; !slices.Equal(gotFields, want) {
		t.Fatalf("fields = %v, want %v (%s)", gotFields, want, out)
	}

	// One dialog: the generation request with the usual scope choices.
	if len(f.Calls) != 1 || f.Calls[0].Kind != "choose" {
		t.Fatalf("calls=%+v", f.Calls)
	}
	if want := "Pi asks to generate the SSH key " + genKey + " (all projects) for: " + genReason; f.Calls[0].Q != want {
		t.Fatalf("question %q, want %q", f.Calls[0].Q, want)
	}
	if f.Calls[0].Default != 0 || len(f.Calls[0].Options) < 3 || f.Calls[0].Options[0] != "Once: only the next command" {
		t.Fatalf("scope options %+v", f.Calls[0])
	}

	// The vault holds the pair, as ssh-keygen stores it.
	if got := w.value(genKey + "_PUB"); got != line {
		t.Fatalf("the vault holds %q as the public key, the response %q", got, line)
	}
	signer, err := ssh.ParsePrivateKey([]byte(w.value(genKey)))
	if err != nil || ssh.FingerprintSHA256(signer.PublicKey()) != m["fingerprint"] {
		t.Fatalf("the stored private key does not match: %v", err)
	}
	keys := slRun(t, w)
	if len(keys) != 1 || keys[0].Name != genKey || keys[0].Type != "ed25519" || keys[0].Comment != genKey+"@qbit-vault" ||
		keys[0].PublicName == nil || *keys[0].PublicName != genKey+"_PUB" || keys[0].Layer != "global" {
		t.Fatalf("ssh-list: %+v", keys)
	}
	var listed struct {
		Secrets []struct{ Name, Layer, Kind string }
	}
	all := w.mustRun("", "--json", "list", "--layer", "all")
	if err := json.Unmarshal([]byte(all), &listed); err != nil {
		t.Fatal(err)
	}
	kinds := map[string]string{}
	for _, e := range listed.Secrets {
		kinds[e.Layer+":"+e.Name] = e.Kind
	}
	if kinds["global:"+genKey] != "secret" || kinds["global:"+genKey+"_PUB"] != "text" {
		t.Fatalf("kinds = %v, want the key a secret and its public line text", kinds)
	}

	// The grant the user chose is stored for this session.
	g := w.mustRun("", "--json", "--session", brokerSession, "grants")
	if !strings.Contains(g, `"name":"`+genKey+`"`) || !strings.Contains(g, `"scope":"once"`) {
		t.Fatalf("grants=%s", g)
	}

	// And the key works through the agent, once.
	skipNoAgentOS(t)
	run := child(t, "agent", "", 0)
	if code, out, errs := w.run("", agentArgs(brokerSession, []string{genKey}, run)...); code != 0 || !strings.Contains(out, "SIGN-OK "+genKey) {
		t.Fatalf("exec --ssh-agent: code=%d out=%q err=%q", code, out, errs)
	}

	// Audit: ssh-keygen by the agent, with the reason and the fingerprint.
	recs := w.auditEvents(audit.EventSSHKeygen)
	if len(recs) != 1 || recs[0].By != "agent" || recs[0].Reason != genReason || strings.Join(recs[0].Names, ",") != genKey+","+genKey+"_PUB" ||
		recs[0].Detail != "ed25519 "+ssh.FingerprintSHA256(pub) || recs[0].Layer != "global" {
		t.Fatalf("ssh-keygen audit: %+v", recs)
	}
	if n := len(w.auditEvents(audit.EventCapture)); n != 0 {
		t.Fatalf("a generation was audited as %d captures", n)
	}
	if !w.auditHas(`"outcome":"issued"`) {
		t.Fatalf("no issued prompt record: %s", w.auditText())
	}

	// The private key is in no response, no audit record and no listing.
	noKey(t, w, genKey, "response", out)
	noKey(t, w, genKey, "audit", w.auditText())
	noKey(t, w, genKey, "list", all)
	noKey(t, w, genKey, "ssh-list", w.mustRun("", "ssh-list")+w.mustRun("", "--json", "ssh-list"))
	noKey(t, w, genKey, "grants", g)
}

func TestRequestGenerateInARepositoryAsksTheLayerFirst(t *testing.T) {
	w := newGenWorld(t)
	f := withBackend(t, answers(pick(1), pick(0)))
	code, m, out := w.broker("request", genReq(w.repo, genKey, `,"suggested_layer":"project"`))
	if code != exitcode.OK || m["layer"] != "project" || m["refs"].([]any)[0].(map[string]any)["layer"] != "project" {
		t.Fatalf("code=%d out=%s", code, out)
	}
	if len(f.Calls) != 2 || f.Calls[0].Q != "Where should "+genKey+" be saved?" || f.Calls[0].Default != 1 {
		t.Fatalf("layer question: %+v", f.Calls)
	}
	if want := "Pi asks to generate the SSH key " + genKey + " (project shop-api) for: " + genReason; f.Calls[1].Q != want {
		t.Fatalf("question %q, want %q", f.Calls[1].Q, want)
	}
	w.inRepo()
	keys := slRun(t, w, "--layer", "project")
	if len(keys) != 1 || keys[0].Name != genKey || keys[0].Layer != "project" {
		t.Fatalf("ssh-list: %+v", keys)
	}
	if got := w.value(genKey + "_PUB"); got != m["public_key"] {
		t.Fatal("the public key is not in the project layer")
	}
	noKey(t, w, genKey, "response", out)

	// The global answer stores the pair globally.
	w.outRepo()
	withBackend(t, answers(pick(0), pick(0)))
	code, m, _ = w.broker("request", genReq(w.repo, "SSH_OTHER", ""))
	if code != exitcode.OK || m["layer"] != "global" {
		t.Fatalf("global answer: code=%d m=%v", code, m)
	}
	// Outside a repository a project hint is refused before any dialog.
	f = withBackend(t, answers())
	code, m, _ = w.broker("request", genReq(w.outside, "SSH_THIRD", `,"suggested_layer":"project"`))
	if code != exitcode.Refusal || refusalType(m) != "no_project" || len(f.Calls) != 0 {
		t.Fatalf("no_project: code=%d m=%v calls=%d", code, m, len(f.Calls))
	}
}

func TestRequestGenerateDeclinedOrCancelledStoresNothing(t *testing.T) {
	for name, script := range map[string]func() *prompttest.Fake{
		"denied":    func() *prompttest.Fake { return answers(pick(2)) },
		"cancelled": func() *prompttest.Fake { return answers(cancel()) },
	} {
		t.Run(name, func(t *testing.T) {
			w := newGenWorld(t)
			before := w.snapshot()
			withBackend(t, script())
			code, m, _ := w.broker("request", genReq(w.outside, genKey, ""))
			if code != exitcode.Refusal || refusalType(m) != "user_declined" {
				t.Fatalf("code=%d m=%v", code, m)
			}
			if w.snapshot() != before || len(slRun(t, w)) != 0 {
				t.Fatal("a declined generation stored a key")
			}
			if n := len(w.auditEvents(audit.EventSSHKeygen)); n != 0 {
				t.Fatalf("%d ssh-keygen records for a declined request", n)
			}
			// The cooldown of any other decline.
			f := withBackend(t, answers())
			code, m, _ = w.broker("request", genReq(w.outside, genKey, ""))
			if code != exitcode.Refusal || refusalType(m) != "rate_limited" || len(f.Calls) != 0 {
				t.Fatalf("cooldown: code=%d m=%v calls=%d", code, m, len(f.Calls))
			}
		})
	}
}

// A dialog nobody can answer is the refusal a capture gets.
func TestRequestGenerateWithNoPromptBackend(t *testing.T) {
	w := newGenWorld(t)
	asTerminal(t, false)
	code, m, _ := w.broker("request", genReq(w.outside, genKey, ""))
	if code != exitcode.Refusal || refusalType(m) != "internal" || m["refusal"].(map[string]any)["message"] != msgNoPrompt {
		t.Fatalf("code=%d m=%v", code, m)
	}
	if len(slRun(t, w)) != 0 {
		t.Fatal("a key was stored")
	}
}

// A name that is stored is asked as for any capture of a stored name: a grant
// for what is there, never a new key, and no public_key in the answer.
func TestRequestGenerateOfAStoredNameOnlyGrants(t *testing.T) {
	for name, setup := range map[string]func(w *world){
		"an SSH key":   func(w *world) { w.mustRun("", "ssh-keygen", genKey) },
		"a plain name": func(w *world) { w.mustRun("TESTSECRET_plain\n", "set", genKey, "--stdin") },
	} {
		t.Run(name, func(t *testing.T) {
			w := newGenWorld(t)
			asTerminal(t, true)
			setup(w)
			before, beforePub := w.value(genKey), ""
			if name == "an SSH key" {
				beforePub = w.value(genKey + "_PUB")
			}
			f := withBackend(t, answers(pick(0)))
			code, m, out := w.broker("request", genReq(w.outside, genKey, ""))
			if code != exitcode.OK || m["ref"] != "secret://"+genKey || m["grant"].(map[string]any)["scope"] != "once" {
				t.Fatalf("code=%d out=%s", code, out)
			}
			if _, ok := m["public_key"]; ok || strings.Contains(out, "fingerprint") {
				t.Fatalf("an existing name was answered like a generation: %s", out)
			}
			if len(f.Calls) != 1 || strings.Contains(f.Calls[0].Q, "generate") {
				t.Fatalf("the dialog is not a grant-only dialog: %+v", f.Calls)
			}
			if w.value(genKey) != before {
				t.Fatal("the stored value changed")
			}
			if beforePub != "" && w.value(genKey+"_PUB") != beforePub {
				t.Fatal("the stored public key changed")
			}
			wantKeygen := 0 // the one made when the SSH key was set up, not by this request
			if name == "an SSH key" {
				wantKeygen = 1
			}
			if n := len(w.auditEvents(audit.EventSSHKeygen)); n != wantKeygen {
				t.Fatalf("%d ssh-keygen records, want %d", n, wantKeygen)
			}
		})
	}
}

// NAME_PUB taken while NAME is free: refused before any dialog, naming
// NAME_PUB, with the fixed hint.
func TestRequestGenerateRefusesATakenPublicName(t *testing.T) {
	for name, setup := range map[string]func(w *world){
		"a record": func(w *world) { w.mustRun("ssh-ed25519 AAAA\n", "set", genKey+"_PUB", "--stdin", "--kind", "text") },
		"an alias": func(w *world) {
			w.mustRun("TESTSECRET_x\n", "set", "OTHER_NAME", "--stdin")
			w.mustRun("", "alias", "OTHER_NAME", genKey+"_PUB")
		},
	} {
		t.Run(name, func(t *testing.T) {
			w := newGenWorld(t)
			setup(w)
			before := w.snapshot()
			f := withBackend(t, answers())
			code, m, out := w.broker("request", genReq(w.outside, genKey, ""))
			rf := m["refusal"].(map[string]any)
			want := refusal.New(refusal.Internal, genKey+"_PUB").WithMessage(genKey + "_PUB already exists; choose another name or ask the user to remove it").WithHint(hintPublicNameTaken)
			if code != exitcode.Refusal || rf["type"] != "internal" || rf["name"] != genKey+"_PUB" || rf["message"] != want.Message || rf["hint"] != want.Hint || rf["retryable"] != false {
				t.Fatalf("code=%d out=%s", code, out)
			}
			if len(f.Calls) != 0 || w.snapshot() != before || len(w.auditEvents(audit.EventSSHKeygen)) != 0 {
				t.Fatalf("something happened: calls=%d", len(f.Calls))
			}
		})
	}
}

func TestRequestGenerateBadRequestsNeverReachTheDialog(t *testing.T) {
	w := newGenWorld(t)
	for name, req := range map[string]string{
		"other algorithm": envelope("request", w.outside, `"name":"K","generate":"rsa","reason":"`+genReason+`"`),
		"with fields":     envelope("request", w.outside, `"fields":[{"name":"K"}],"generate":"ssh-ed25519","reason":"`+genReason+`"`),
		"empty":           envelope("request", w.outside, `"name":"K","generate":"","reason":"`+genReason+`"`),
	} {
		f := withBackend(t, answers())
		code, m, _ := w.broker("request", req)
		r := m["refusal"].(map[string]any)
		if code != exitcode.Refusal || r["type"] != "internal" || r["message"] != "invalid request: generate" || len(f.Calls) != 0 {
			t.Errorf("%s: code=%d m=%v calls=%d", name, code, m, len(f.Calls))
		}
	}
	if code, m, _ := w.broker("request", genReq(w.outside, strings.Repeat("A", 61), "")); code != exitcode.Refusal || refusalType(m) != "invalid_name" {
		t.Errorf("a name whose _PUB is too long: code=%d m=%v", code, m)
	}
}

// The request without generate keeps its answer: no key fields.
func TestRequestWithoutGenerateIsUnchanged(t *testing.T) {
	w := newWorld(t)
	withBackend(t, answers(val("TESTSECRET_request_value"), pick(0)))
	code, _, out := w.broker("request", reqFor(w.outside, ""))
	if code != exitcode.OK || strings.Contains(out, "public_key") || strings.Contains(out, "fingerprint") {
		t.Fatalf("code=%d out=%s", code, out)
	}
}

// capabilities: the CLI backend offers the generation on every system.
func TestBrokerCapabilitiesOfferSSHGenerate(t *testing.T) {
	w := newWorld(t)
	_, m, out := w.broker("capabilities", envelope("capabilities", w.outside, ""))
	if m["ssh_generate"] != float64(1) {
		t.Fatalf("no ssh_generate row: %s", out)
	}
	if i, j := strings.Index(out, `"ssh_generate"`), strings.Index(out, `"next_step_not_error"`); i < j {
		t.Fatalf("ssh_generate must follow next_step_not_error and ssh_agent: %s", out)
	}
}
