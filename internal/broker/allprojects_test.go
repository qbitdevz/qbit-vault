package broker

import (
	"context"
	"reflect"
	"testing"
)

// seeingRequests is a fake that keeps the request it was handed.
type seeingRequests struct {
	fake
	req RequestRequest
}

func (f *seeingRequests) Request(ctx context.Context, e Envelope, r RequestRequest) (RequestResponse, error) {
	f.req = r
	return f.fake.Request(ctx, e, r)
}

// The all_projects scope (odd/tasks/all-projects-grant.md S9, S14): the
// contract's fourth scope, additive, with its capability row.

func TestAllProjectsIsAScopeOfGrantAndRequest(t *testing.T) {
	f := &fake{}
	m := call(t, f, TransportHost, env("grant", `"name":"A","layer":"global","scope":"all_projects","prompt_token":"tok_0123456789abcdef"`))
	if m["ok"] != true || f.grant.Scope != "all_projects" || f.grant.Layer != "global" {
		t.Fatalf("grant: m=%v grant=%+v", m, f.grant)
	}
	// suggested_scope is a hint the dialog never preselects.
	sr := &seeingRequests{}
	m = call(t, sr, TransportModel, env("request", `"name":"A","reason":"deploy the shop api now","suggested_scope":"all_projects"`))
	if sr.req.SuggestedScope != "all_projects" { // the fake's own answer is irrelevant
		t.Fatalf("request: m=%v req=%+v", m, sr.req)
	}
}

// ttl_ms is for session grants only, so all_projects with a ttl is invalid.
func TestAllProjectsRefusesATTL(t *testing.T) {
	for _, extra := range []string{`,"ttl_ms":120000`} {
		raw := env("grant", `"name":"A","layer":"global","scope":"all_projects","prompt_token":"tok_0123456789abcdef"`+extra)
		if typ, msg := refusalOf(t, call(t, &fake{}, TransportHost, raw)); typ != "internal" || msg != "invalid request: ttl_ms" {
			t.Fatalf("%s: %s", typ, msg)
		}
	}
}

// The scope is still never created by the model transport, with or without a token.
func TestAllProjectsGrantIsNotModelCallable(t *testing.T) {
	f := &fake{}
	for _, extra := range []string{``, `,"prompt_token":"tok_0123456789abcdef"`} {
		raw := env("grant", `"name":"A","layer":"global","scope":"all_projects"`+extra)
		if typ, _ := refusalOf(t, call(t, f, TransportModel, raw)); typ != "not_model_callable" {
			t.Fatalf("model transport%s: %s", extra, typ)
		}
	}
	if typ, _ := refusalOf(t, call(t, f, TransportHost, env("grant", `"name":"A","layer":"global","scope":"all_projects"`))); typ != "not_model_callable" {
		t.Fatalf("no token: %s", typ)
	}
	if len(f.calls) != 0 {
		t.Fatalf("backend reached: %v", f.calls)
	}
}

func TestAllProjectsStillRejectsOtherScopes(t *testing.T) {
	for _, s := range []string{"ALL_PROJECTS", "all-projects", "always", "global"} {
		raw := env("grant", `"name":"A","layer":"global","scope":"`+s+`","prompt_token":"tok_0123456789abcdef"`)
		if typ, msg := refusalOf(t, call(t, &fake{}, TransportHost, raw)); typ != "internal" || msg != "invalid request: scope" {
			t.Fatalf("%s: %s %s", s, typ, msg)
		}
	}
}

func TestCapabilitiesHasTheAllProjectsRow(t *testing.T) {
	m := call(t, &fake{}, TransportModel, env("capabilities", ""))
	if m["all_projects_scope"] != float64(1) || m["capabilities"] != "1.1" {
		t.Fatalf("capabilities: %v", m)
	}
}

func TestPolicyScopesListAllProjects(t *testing.T) {
	want := []string{"once", "session", "project", "all_projects"}
	if got := policy(true, nil).Scopes; !reflect.DeepEqual(got, want) {
		t.Fatalf("policy.scopes = %v", got)
	}
}
