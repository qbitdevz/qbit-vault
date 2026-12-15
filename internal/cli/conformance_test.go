package cli

import (
	"encoding/json"
	"path/filepath"
	"reflect"
	"sort"
	"strings"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/conformance"
	"github.com/qbitdevz/qbit-vault/internal/prompt/prompttest"
	"github.com/qbitdevz/qbit-vault/internal/refusal"
)

// TestContractConformance drives every op through `broker --op` against a real
// vault and checks each request and response against the contract schema
// (TESTING.md § Contract conformance).
func TestContractConformance(t *testing.T) {
	sch, err := conformance.Load(filepath.Join("..", "..", "contracts", "secrets-broker", "v1", "secrets-broker.v1.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	w := newWorld(t)
	w.mustRun("TESTSECRET_conf_a\n", "set", "A", "--stdin", "--description", "conformance")
	w.inRepo()
	w.mustRun("TESTSECRET_conf_p\n", "set", "P", "--stdin", "--project", "--binaries", "gh")
	w.outRepo()
	withBackend(t, answers(yes()))
	w.mustRun("", "--session", brokerSession, "grant", "A", "--scope", "session")
	exe := child(t, "leaks", "TOKEN", 0)

	type step struct {
		name, op, extra, cwd string
		script               []prompttest.Answer
		want                 string // "" = ok, else the refusal type
	}
	steps := []step{
		{"capabilities", "capabilities", "", w.outside, nil, ""},
		{"list outside", "list", "", w.outside, nil, ""},
		{"list in repo", "list", "", w.repo, nil, ""},
		{"list with locale", "list", `"locale":"es-ES"`, w.outside, nil, ""},
		{"list with an unknown locale", "list", `"locale":"tlh-Kore-XX"`, w.outside, nil, ""},
		{"list with a locale of the wrong type", "list", `"locale":5`, w.outside, nil, "internal"},
		{"exec", "exec", `"command":` + jsonString(exe) + `,"secrets":[{"name":"TOKEN","from":"A"}],"timeout_ms":60000,"shell":"auto"`, w.outside, nil, ""},
		{"check", "check", `"names":["A"]`, w.outside, nil, ""},
		{"check with locale", "check", `"names":["A"],"locale":"es-ES"`, w.outside, nil, ""},
		{"check no grant", "check", `"names":["P"]`, w.repo, nil, "grant_required"},
		{"check unknown", "check", `"names":["NOPE"]`, w.outside, nil, "unknown_secret"},
		{"check bad name", "check", `"names":["bad"]`, w.outside, nil, "invalid_name"},
		{"check without names", "check", `"names":[]`, w.outside, nil, "internal"},
		{"exec no grant", "exec", `"command":"x","secrets":[{"name":"P"}]`, w.repo, nil, "grant_required"},
		{"exec unknown", "exec", `"command":"x","secrets":[{"name":"NOPE"}]`, w.outside, nil, "unknown_secret"},
		{"exec dump", "exec", `"command":"env","secrets":[{"name":"A"}]`, w.outside, nil, "dump_command"},
		{"request new", "request", `"name":"NEW_ONE","reason":"deploy the shop api now","suggested_scope":"once"`, w.outside, []prompttest.Answer{val("TESTSECRET_conf_new"), pick(0)}, ""},
		{"request fields", "request", `"fields":[{"name":"F_HOST","kind":"text","label":"Host"},{"name":"F_PASS"}],"reason":"run the migrations now"`, w.outside, []prompttest.Answer{val("h.internal"), val("TESTSECRET_conf_f"), pick(0)}, ""},
		{"request declined", "request", `"name":"DECL","reason":"deploy the shop api now"`, w.outside, []prompttest.Answer{val("TESTSECRET_conf_d"), pick(2)}, "user_declined"},
		{"request cooldown", "request", `"name":"DECL","reason":"deploy the shop api now"`, w.outside, nil, "rate_limited"},
		{"request with locale", "request", `"name":"LOC_ONE","reason":"deploy the shop api now","suggested_scope":"once","locale":"es"`, w.outside, []prompttest.Answer{val("TESTSECRET_conf_loc"), pick(0)}, ""},
		{"request generate", "request", `"name":"GEN_KEY","generate":"ssh-ed25519","reason":"deploy the shop api now","suggested_scope":"once"`, w.outside, []prompttest.Answer{pick(0)}, ""},
		{"request generate of a stored name", "request", `"name":"GEN_KEY","generate":"ssh-ed25519","reason":"deploy the shop api now"`, w.outside, []prompttest.Answer{pick(0)}, ""},
		{"request generate declined", "request", `"name":"GEN_DECL","generate":"ssh-ed25519","reason":"deploy the shop api now"`, w.outside, []prompttest.Answer{pick(2)}, "user_declined"},
		{"request generate other algorithm", "request", `"name":"GEN_RSA","generate":"rsa","reason":"deploy the shop api now"`, w.outside, nil, "internal"},
		{"request generate with fields", "request", `"fields":[{"name":"GEN_F"}],"generate":"ssh-ed25519","reason":"deploy the shop api now"`, w.outside, nil, "internal"},
		{"manage with locale", "manage", `"action":"remove","name":"LOC_ONE","layer":"global","reason":"no longer used by anything","locale":"es-AR"`, w.outside, []prompttest.Answer{yes()}, ""},
		{"request three words", "request", `"name":"A","reason":"need it now"`, w.outside, []prompttest.Answer{pick(0)}, ""},
		{"request too vague", "request", `"name":"A","reason":"needed!!"`, w.outside, nil, "reason_too_vague"},
		{"request bad name", "request", `"name":"bad","reason":"deploy the shop api now"`, w.outside, nil, "invalid_name"},
		{"request no project", "request", `"name":"Q","reason":"deploy the shop api now","suggested_layer":"project"`, w.outside, nil, "no_project"},
		{"manage edit", "manage", `"action":"edit","name":"A","layer":"global","reason":"tighten the allowlist please","changes":{"binaries":["gh"]}`, w.outside, []prompttest.Answer{yes()}, ""},
		{"manage declined", "manage", `"action":"remove","name":"NEW_ONE","layer":"global","reason":"no longer used by anything"`, w.outside, []prompttest.Answer{no()}, "user_declined"},
		{"manage unknown", "manage", `"action":"remove","name":"NOPE","layer":"global","reason":"no longer used by anything"`, w.outside, nil, "unknown_secret"},
		{"grant no token", "grant", `"name":"A","layer":"global","scope":"once"`, w.outside, nil, "not_model_callable"},
		{"revoke", "revoke", `"session_only":true`, w.outside, nil, ""},
		{"bad contract", "list", `"x":1`, w.outside, nil, "internal"},
	}
	seen := map[string]bool{}
	for _, s := range steps {
		withBackend(t, answers(s.script...))
		req := envelope(s.op, s.cwd, s.extra)
		if s.want == "" {
			if err := sch.Request(s.op, []byte(req)); err != nil {
				t.Errorf("%s: our own request is not conformant: %v", s.name, err)
			}
		}
		_, out, errs := w.run(req, "broker", "--op", s.op)
		noFixtures(t, s.name, out+errs)
		def, err := sch.Response(s.op, []byte(out))
		if err != nil {
			t.Errorf("%s: %v\n%s", s.name, err, out)
			continue
		}
		var m map[string]any
		_ = json.Unmarshal([]byte(out), &m)
		got := ""
		if def == "refusal" {
			rf := m["refusal"].(map[string]any)
			got = rf["type"].(string)
			seen[got] = true
			// S4 of odd/tasks/actionable-refusals.md: every refusal says what to do next.
			if h, _ := rf["hint"].(string); h == "" {
				t.Errorf("%s: %s has no hint: %s", s.name, got, out)
			}
		}
		if got != s.want {
			t.Errorf("%s: got %q want %q: %s", s.name, got, s.want, out)
		}
	}
	// Every refusal type of the schema is a refusal type of the code, and
	// the reverse (CONTRACT.md § Refusals).
	var code []string
	for _, ty := range refusal.Types() {
		code = append(code, string(ty))
	}
	schema := sch.RefusalTypes()
	sort.Strings(code)
	sort.Strings(schema)
	if !reflect.DeepEqual(code, schema) {
		t.Fatalf("refusal types drifted:\ncode   %v\nschema %v", code, schema)
	}
	// The same for the dump_command rules (CONTRACT.md § Refusals).
	var rules []string
	for _, r := range refusal.Rules() {
		rules = append(rules, string(r))
	}
	if got := sch.RefusalRules(); !reflect.DeepEqual(rules, got) {
		t.Fatalf("dump_command rules drifted:\ncode   %v\nschema %v", rules, got)
	}
	t.Logf("refusal types exercised: %s", strings.Join(keys(seen), ", "))
}

func keys(m map[string]bool) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// The wire schema states generate as the code does (S10): the one algorithm,
// only with name; a response carries the public key and its fingerprint
// together, in the shapes ssh-keygen prints.
func TestSchemaRequestGenerate(t *testing.T) {
	sch, err := conformance.Load(filepath.Join("..", "..", "contracts", "secrets-broker", "v1", "secrets-broker.v1.schema.json"))
	if err != nil {
		t.Fatal(err)
	}
	const cwd = "/work"
	for name, extra := range map[string]string{
		"ok":             `"name":"K","generate":"ssh-ed25519","reason":"deploy the shop api now"`,
		"with the hints": `"name":"K","generate":"ssh-ed25519","reason":"deploy the shop api now","suggested_scope":"once","suggested_layer":"global"`,
		"without":        `"name":"K","reason":"deploy the shop api now"`,
		"fields without": `"fields":[{"name":"K"}],"reason":"deploy the shop api now"`,
	} {
		if err := sch.Request("request", []byte(envelope("request", cwd, extra))); err != nil {
			t.Errorf("%s: %v", name, err)
		}
	}
	for name, extra := range map[string]string{
		"other algorithm": `"name":"K","generate":"rsa","reason":"deploy the shop api now"`,
		"empty":           `"name":"K","generate":"","reason":"deploy the shop api now"`,
		"with fields":     `"fields":[{"name":"K"}],"generate":"ssh-ed25519","reason":"deploy the shop api now"`,
	} {
		if err := sch.Request("request", []byte(envelope("request", cwd, extra))); err == nil {
			t.Errorf("%s: the schema accepted it", name)
		}
	}
	const refs = `"refs":[{"name":"K","ref":"secret://K","layer":"global"}],"grant":{"scope":"once","expires_at":null}`
	const pub = `ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIIx1/b+sEzkWH7r5WQYr4LEODX9pWGxu5IWPfL7R2B3T K@qbit-vault`
	const fp = `SHA256:31KgAYz7EWu5wwsfwxIs9p63uz/YbF5N5AfpZ9bBOIk`
	// A private key's PEM header where the public line goes; built, not written
	// out, so the source holds no private key marker.
	privHeader := "-----BEGIN " + "OPENSSH PRIVATE KEY-----"
	for name, tc := range map[string]struct {
		body string
		ok   bool
	}{
		"both":            {`{"ok":true,` + refs + `,"public_key":"` + pub + `","fingerprint":"` + fp + `"}`, true},
		"neither":         {`{"ok":true,` + refs + `}`, true},
		"key only":        {`{"ok":true,` + refs + `,"public_key":"` + pub + `"}`, false},
		"fingerprint":     {`{"ok":true,` + refs + `,"fingerprint":"` + fp + `"}`, false},
		"a private key":   {`{"ok":true,` + refs + `,"public_key":"` + privHeader + `","fingerprint":"` + fp + `"}`, false},
		"bad fingerprint": {`{"ok":true,` + refs + `,"public_key":"` + pub + `","fingerprint":"MD5:aa"}`, false},
	} {
		if err := sch.Validate("requestRes", []byte(tc.body)); (err == nil) != tc.ok {
			t.Errorf("%s: err=%v, want ok=%v", name, err, tc.ok)
		}
	}
}
