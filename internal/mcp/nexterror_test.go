package mcp

import (
	"context"
	"slices"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/broker"
	"github.com/qbitdevz/qbit-vault/internal/refusal"
)

// refuser is a backend whose Check, Exec and Manage answer one fixed refusal.
type refuser struct {
	fake
	err error
}

func (r *refuser) Check(context.Context, broker.Envelope, broker.CheckRequest) (broker.CheckResponse, error) {
	return broker.CheckResponse{}, r.err
}
func (r *refuser) Exec(context.Context, broker.Envelope, broker.ExecRequest) (broker.ExecResponse, error) {
	return broker.ExecResponse{}, r.err
}

// S12: a refusal that names the next step (grant_required, unknown_secret) is
// not an error result; its text is the same ok:false answer as any refusal,
// and every other refusal stays an error result.
func TestNextStepRefusalsAreNotErrorResults(t *testing.T) {
	// The next-step set is read from the server's own list; the others are
	// the refusals that must stay errors.
	var cases []struct {
		typ     refusal.Type
		wantErr bool
	}
	for _, typ := range nextStepRefusals {
		cases = append(cases, struct {
			typ     refusal.Type
			wantErr bool
		}{typ, false})
	}
	for _, typ := range []refusal.Type{refusal.UserDeclined, refusal.VaultLocked, refusal.Internal, refusal.DumpCommand, refusal.RateLimited} {
		cases = append(cases, struct {
			typ     refusal.Type
			wantErr bool
		}{typ, true})
	}
	for _, c := range cases {
		for _, tool := range []string{"secret_check", "secret_exec"} {
			cs := connect(t, &refuser{err: refusal.New(c.typ, "TESTSECRET_NAME")})
			args := map[string]any{"names": []any{"TESTSECRET_NAME"}}
			if tool == "secret_exec" {
				args = map[string]any{"command": "true", "secrets": []any{map[string]any{"name": "TESTSECRET_NAME"}}}
			}
			m, isErr := callJSON(t, cs, tool, args)
			r := refusalOf(m)
			if m["ok"] != false || r == nil || r["type"] != string(c.typ) || r["name"] != "TESTSECRET_NAME" {
				t.Fatalf("%s %s: answer = %v", tool, c.typ, m)
			}
			if isErr != c.wantErr {
				t.Errorf("%s %s: IsError=%v, want %v", tool, c.typ, isErr, c.wantErr)
			}
		}
	}
}

// S12 names exactly these two: a change of the set is a change of the spec.
func TestNextStepRefusalSetIsTheSpecOne(t *testing.T) {
	if len(nextStepRefusals) != 2 || !slices.Contains(nextStepRefusals, refusal.GrantRequired) || !slices.Contains(nextStepRefusals, refusal.UnknownSecret) {
		t.Fatalf("nextStepRefusals = %v", nextStepRefusals)
	}
}

// The text of a next-step refusal is byte-identical to what the broker answers.
func TestNextStepRefusalTextIsTheBrokersAnswer(t *testing.T) {
	cs := connect(t, &refuser{err: refusal.New(refusal.GrantRequired, "A")})
	m, isErr := callJSON(t, cs, "secret_check", map[string]any{"names": []any{"A"}})
	r := refusalOf(m)
	if isErr || r == nil || r["hint"] != refusal.New(refusal.GrantRequired, "A").Hint || r["retryable"] != true {
		t.Fatalf("isErr=%v answer=%v", isErr, m)
	}
}

// An invalid request and a successful answer keep their result kind.
func TestInvalidRequestStaysAnErrorResult(t *testing.T) {
	cs := connect(t, &fake{})
	m, isErr := callJSON(t, cs, "secret_exec", map[string]any{"command": "   ", "secrets": []any{map[string]any{"name": "A"}}})
	if !isErr || m["ok"] != false {
		t.Fatalf("isErr=%v answer=%v", isErr, m)
	}
	if m, isErr := callJSON(t, cs, "secret_list", map[string]any{}); isErr || m["ok"] != true {
		t.Fatalf("isErr=%v answer=%v", isErr, m)
	}
}
