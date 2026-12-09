package mcp

import (
	"context"
	"strings"
	"testing"

	sdk "github.com/modelcontextprotocol/go-sdk/mcp"

	"github.com/qbitdevz/qbit-vault/internal/broker"
)

// The all_projects scope (odd/tasks/all-projects-grant.md S14): the model has
// no tool that creates a grant of any scope, and the scope is only ever a hint
// in a request.

type keepsRequest struct {
	fake
	req broker.RequestRequest
}

func (f *keepsRequest) Request(ctx context.Context, e broker.Envelope, r broker.RequestRequest) (broker.RequestResponse, error) {
	f.req = r
	return f.fake.Request(ctx, e, r)
}

func TestAllProjectsGrantCannotBeCreatedOverMCP(t *testing.T) {
	cs := connect(t, &fake{}) // its Grant panics: the backend must never be reached
	tools, err := cs.ListTools(context.Background(), nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, tool := range tools.Tools {
		if strings.Contains(tool.Name, "grant") && tool.Name != "secret_revoke" {
			t.Fatalf("a grant tool is offered: %s", tool.Name)
		}
	}
	res, err := cs.CallTool(context.Background(), &sdk.CallToolParams{Name: "secret_grant", Arguments: map[string]any{
		"name": "A", "layer": "global", "scope": "all_projects", "prompt_token": "tok_0123456789abcdef"}})
	if err == nil && (res == nil || !res.IsError) {
		t.Fatal("secret_grant answered")
	}
}

// suggested_scope all_projects is a hint the broker takes; the dialog never preselects it.
func TestAllProjectsIsAcceptedAsASuggestedScope(t *testing.T) {
	f := &keepsRequest{}
	cs := connect(t, f)
	callJSON(t, cs, "secret_request", map[string]any{"name": "A", "reason": "deploy the shop api now", "suggested_scope": "all_projects"})
	if f.req.SuggestedScope != "all_projects" {
		t.Fatalf("request = %+v", f.req)
	}
}
