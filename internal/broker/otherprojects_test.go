package broker

import (
	"context"
	"encoding/json"
	"strings"
	"testing"
)

// other_projects (odd/tasks/agent-guidance.md S4): the names stored in other
// projects' layers, additive on `list`, with its capability row.

func listOf(t *testing.T, f *fake) map[string]any {
	t.Helper()
	out := Handle(context.Background(), []byte(env("list", "")), f, TransportModel)
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil || m["ok"] != true {
		t.Fatalf("list: %v: %s", err, out)
	}
	return m
}

func TestListReportsOtherProjectsByNameOnly(t *testing.T) {
	f := &fake{list: ListResult{
		Project: &Project{Root: cwd, Label: "work"},
		OtherProjects: []OtherProject{
			{Name: "CF_API_TOKEN", Kind: "secret", Description: "Cloudflare API token", Project: "blog"},
		},
	}}
	m := listOf(t, f)
	op, ok := m["other_projects"].([]any)
	if !ok || len(op) != 1 {
		t.Fatalf("other_projects: %v", m["other_projects"])
	}
	e := op[0].(map[string]any)
	want := map[string]any{"name": "CF_API_TOKEN", "kind": "secret", "description": "Cloudflare API token", "project": "blog"}
	if len(e) != len(want) {
		t.Fatalf("entry has fields beyond %v: %v", want, e)
	}
	for k, v := range want {
		if e[k] != v {
			t.Fatalf("%s = %v, want %v", k, e[k], v)
		}
	}
	// Not a secret of this directory: it is not in secrets, so it carries no grant.
	if _, has := e["grant"]; has {
		t.Fatalf("an other-project entry carries a grant: %v", e)
	}
	if n := len(m["secrets"].([]any)); n != 0 {
		t.Fatalf("secrets: %v", m["secrets"])
	}
}

func TestListOmitsOtherProjectsWhenThereAreNone(t *testing.T) {
	for _, op := range [][]OtherProject{nil, {}} {
		m := listOf(t, &fake{list: ListResult{OtherProjects: op}})
		if _, has := m["other_projects"]; has {
			t.Fatalf("other_projects present with none: %v", m["other_projects"])
		}
	}
}

func TestCapabilitiesReportOtherProjectNames(t *testing.T) {
	out := Handle(context.Background(), []byte(env("capabilities", "")), &fake{}, TransportHost)
	var m map[string]any
	if err := json.Unmarshal(out, &m); err != nil {
		t.Fatal(err)
	}
	if m["other_project_names"] != float64(1) || m["capabilities"] != "1.1" {
		t.Fatalf("other_project_names=%v capabilities=%v", m["other_project_names"], m["capabilities"])
	}
	if !strings.Contains(string(out), `"next_step_not_error":1,"other_project_names":1`) {
		t.Fatalf("row order: %s", out)
	}
}
