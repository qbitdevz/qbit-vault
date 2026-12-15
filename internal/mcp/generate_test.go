package mcp

import (
	"context"
	"strings"
	"testing"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/qbitdevz/qbit-vault/internal/broker"
)

// secret_request takes generate (odd/tasks/ssh-keys.md S10): the tool says so,
// the schema is the wire contract's, and the answer carries only the public
// key.

type genBackend struct {
	fake
	req broker.RequestRequest
}

func (f *genBackend) Request(_ context.Context, e broker.Envelope, r broker.RequestRequest) (broker.RequestResponse, error) {
	f.env, f.req = e, r
	return broker.RequestResponse{OK: true, Refs: []broker.Ref{{Name: r.Fields[0].Name, Ref: "secret://" + r.Fields[0].Name, Layer: "global"}},
		Ref: "secret://" + r.Fields[0].Name, Layer: "global", Grant: broker.GrantInfo{Scope: "once"},
		PublicKey: "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIGdpbmVyYWxseSBmYWtlIGtleSBmb3IgYSB0ZXN0 SSH_DEPLOY@qbit-vault", Fingerprint: "SHA256:abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOP"}, nil
}

func (f *genBackend) Info() broker.Info { return broker.Info{SSHGenerate: true} }

func TestRequestToolOffersGenerate(t *testing.T) {
	props := toolInputSchemas(t)["secret_request"]["properties"].(map[string]any)
	gen, ok := props["generate"].(map[string]any)
	if !ok {
		t.Fatalf("secret_request has no generate: %v", props)
	}
	if enum, _ := gen["enum"].([]any); len(enum) != 1 || enum[0] != "ssh-ed25519" {
		t.Errorf("generate enum = %v", gen["enum"])
	}
	for _, want := range []string{"SSH key", "public key", "never the private key"} {
		if d, _ := gen["description"].(string); !strings.Contains(d, want) {
			t.Errorf("the generate input does not say %q: %q", want, gen["description"])
		}
	}
	d := ToolDescriptions["secret_request"]
	for _, want := range []string{"generate: 'ssh-ed25519'", "public key", "never the private key"} {
		if !strings.Contains(d, want) {
			t.Errorf("the secret_request description lacks %q", want)
		}
	}
	if m := ToolDescriptions["secret_manage"]; !strings.Contains(m, "SSH key") || !strings.Contains(m, "public key") {
		t.Errorf("the secret_manage description does not say that removing an SSH key removes its public key: %q", m)
	}
}

func TestRequestGeneratePassesThroughAndAnswersThePublicKey(t *testing.T) {
	f := &genBackend{}
	cs := connect(t, f)
	m, isErr := callJSON(t, cs, "secret_request", map[string]any{"name": "SSH_DEPLOY", "generate": "ssh-ed25519", "reason": "deploy the shop api to the staging server", "suggested_scope": "once"})
	if isErr || m["ok"] != true {
		t.Fatalf("m=%v err=%v", m, isErr)
	}
	if f.req.Generate != "ssh-ed25519" || !f.req.Single || f.req.Fields[0].Name != "SSH_DEPLOY" {
		t.Fatalf("request=%+v", f.req)
	}
	if k, _ := m["public_key"].(string); !strings.HasPrefix(k, "ssh-ed25519 AAAA") || !strings.HasPrefix(m["fingerprint"].(string), "SHA256:") {
		t.Errorf("public_key / fingerprint: %v", m)
	}
	// An algorithm the vault does not make stops at the tool boundary or at the
	// broker, never at the backend.
	f.req = broker.RequestRequest{}
	res, err := cs.CallTool(context.Background(), &sdk.CallToolParams{Name: "secret_request", Arguments: map[string]any{"name": "SSH_DEPLOY", "generate": "rsa", "reason": "deploy the shop api to the staging server"}})
	if err == nil && !res.IsError {
		t.Error("generate rsa was accepted")
	}
	if f.req.Generate != "" {
		t.Errorf("the backend was reached: %+v", f.req)
	}
}
