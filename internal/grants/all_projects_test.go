package grants

import (
	"bytes"
	"encoding/json"
	"errors"
	"testing"
	"time"
)

// all_projects (odd/tasks/all-projects-grant.md, S1-S5, S14, S15): one grant of
// a global, non-sensitive record that covers every applicable repository.

func repo(parts ...string) Cwd { return Cwd{Dir: rootOf(parts...), Applicable: true} }

func allProjectsReq(name string) Request {
	return Request{Name: name, Layer: GlobalLayer, Scope: ScopeAllProjects, ProjectRoot: rootOf("shop")}
}

func checkAt(s *Store, name, session string, cwd Cwd) Decision {
	d, _ := CheckAt(s, name, GlobalLayer, testRec, false, session, cwd, t0)
	return d
}

func lookupAt(s *Store, name, session string, cwd Cwd) (*Grant, Why) {
	return LookupAt(s, name, GlobalLayer, testRec, false, session, cwd, t0)
}

func encoded(t *testing.T, s *Store) []byte {
	t.Helper()
	b, err := Encode(s)
	if err != nil {
		t.Fatal(err)
	}
	return b
}

// S1.
func TestAllProjectsScopeParses(t *testing.T) {
	if ScopeAllProjects != Scope("all_projects") {
		t.Fatalf("ScopeAllProjects = %q", ScopeAllProjects)
	}
	if got, ok := ParseScope("all_projects"); !ok || got != ScopeAllProjects {
		t.Fatalf("ParseScope(all_projects) = %q, %v", got, ok)
	}
	for _, in := range []string{"", "ALL_PROJECTS", "all-projects", "allprojects", "all", "forever", "team", "global", " all_projects"} {
		if got, ok := ParseScope(in); ok || got != "" {
			t.Fatalf("ParseScope(%q) = %q, %v", in, got, ok)
		}
	}
}

// S2: order and exact messages.
func TestAllProjectsValidate(t *testing.T) {
	shop := rootOf("shop")
	tests := []struct {
		name    string
		req     Request
		wantErr error
		message string
	}{
		{"global with a repository, no session", Request{Name: "K", Layer: GlobalLayer, Scope: ScopeAllProjects, ProjectRoot: shop}, nil, ""},
		{"global with a repository and a session", Request{Name: "K", Layer: GlobalLayer, Scope: ScopeAllProjects, ProjectRoot: shop, Session: sessA}, nil, ""},
		{"sensitive is the existing refusal", Request{Name: "K", Layer: GlobalLayer, Scope: ScopeAllProjects, ProjectRoot: shop, Sensitive: true}, ErrScopeNotAllowed, "scope_not_allowed"},
		{"sensitive wins over project layer", Request{Name: "K", Layer: projLayer("shop"), Scope: ScopeAllProjects, Sensitive: true}, ErrScopeNotAllowed, "scope_not_allowed"},
		{"project layer", Request{Name: "K", Layer: projLayer("shop"), Scope: ScopeAllProjects, ProjectRoot: shop}, ErrScopeNotAllowed, "scope_not_allowed: all_projects scope applies to global secrets only"},
		{"project layer wins over no repository", Request{Name: "K", Layer: projLayer("shop"), Scope: ScopeAllProjects}, ErrScopeNotAllowed, "scope_not_allowed: all_projects scope applies to global secrets only"},
		{"no repository", Request{Name: "K", Layer: GlobalLayer, Scope: ScopeAllProjects, Session: sessA}, ErrScopeNotAllowed, "scope_not_allowed: all_projects scope needs a git repository, and the current directory is not inside one: run it inside a repository, or use --scope session --session <host>:<id>"},
		{"ttl", Request{Name: "K", Layer: GlobalLayer, Scope: ScopeAllProjects, ProjectRoot: shop, TTL: time.Hour}, ErrInvalidTTL, "invalid_ttl"},
		{"no name", Request{Layer: GlobalLayer, Scope: ScopeAllProjects, ProjectRoot: shop}, ErrInvalidRequest, "invalid_grant_request"},
		{"bad layer", Request{Name: "K", Layer: "elsewhere", Scope: ScopeAllProjects, ProjectRoot: shop}, ErrInvalidRequest, "invalid_grant_request"},
	}
	for _, tc := range tests {
		err := Validate(tc.req)
		if tc.wantErr == nil {
			if err != nil {
				t.Errorf("%s: %v", tc.name, err)
			}
			continue
		}
		if !errors.Is(err, tc.wantErr) || err.Error() != tc.message {
			t.Errorf("%s: got %v, want %q", tc.name, err, tc.message)
		}
	}
}

// S2: a refusal changes nothing (not even the purge Add does on success).
func TestAllProjectsRefusalLeavesTheStoreUnchanged(t *testing.T) {
	s := &Store{}
	mustAdd(t, s, Request{Name: "OLD", Layer: GlobalLayer, Scope: ScopeSession, Session: sessA}, t0.Add(-48*time.Hour))
	mustAdd(t, s, Request{Name: "KEEP", Layer: GlobalLayer, Scope: ScopeProject, ProjectRoot: rootOf("shop")}, t0)
	before := encoded(t, s)
	shop := rootOf("shop")
	for _, req := range []Request{
		{Name: "K", Layer: GlobalLayer, Scope: ScopeAllProjects, ProjectRoot: shop, Sensitive: true, RecordID: testRec},
		{Name: "K", Layer: projLayer("shop"), Scope: ScopeAllProjects, ProjectRoot: shop, RecordID: testRec},
		{Name: "K", Layer: GlobalLayer, Scope: ScopeAllProjects, RecordID: testRec},
		{Name: "K", Layer: GlobalLayer, Scope: ScopeAllProjects, ProjectRoot: shop, TTL: time.Hour, RecordID: testRec},
	} {
		if g, err := Add(s, req, t0); err == nil || g.ID != "" {
			t.Fatalf("Add(%+v) = %+v, %v", req, g, err)
		}
		if after := encoded(t, s); !bytes.Equal(before, after) {
			t.Fatalf("store changed by a refused %+v", req)
		}
	}
}

// S3.
func TestAllProjectsAddStoresNoSessionExpiryOrRoot(t *testing.T) {
	s := &Store{}
	g := mustAdd(t, s, Request{Name: "K", Layer: GlobalLayer, Scope: ScopeAllProjects, ProjectRoot: rootOf("shop"), Session: sessA, PromptTokenHash: "h"}, t0)
	if g.Scope != ScopeAllProjects || g.Session != "" || g.ExpiresAt != nil || g.ProjectRoot != "" ||
		g.Name != "K" || g.Layer != GlobalLayer || g.RecordID != testRec || !g.CreatedAt.Equal(t0) || g.PromptTokenHash != "h" {
		t.Fatalf("stored %+v", g)
	}
	raw, err := json.Marshal(s.Grants[0])
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("shop")) || bytes.Contains(raw, []byte(sessA)) {
		t.Fatalf("grant body names the repository or the session: %s", raw)
	}
	// Still there a year later: no expiry.
	if d, _ := CheckAt(s, "K", GlobalLayer, testRec, false, "", repo("blog"), t0.Add(365*24*time.Hour)); !d.Allowed {
		t.Fatalf("expired: %+v", d)
	}
}

func TestAllProjectsIdenticalGrantReplacesTheFirst(t *testing.T) {
	s := &Store{}
	first := mustAdd(t, s, allProjectsReq("K"), t0)
	other := allProjectsReq("K")
	other.ProjectRoot = rootOf("blog") // where it was approved is not part of the grant
	second := mustAdd(t, s, other, t0.Add(time.Minute))
	if len(s.Grants) != 1 || s.Grants[0].ID != second.ID || second.ID == first.ID {
		t.Fatalf("grants: %+v", s.Grants)
	}
	// A different record id is another grant.
	mustAdd(t, s, Request{Name: "K", Layer: GlobalLayer, Scope: ScopeAllProjects, ProjectRoot: rootOf("shop"), RecordID: "rec-2"}, t0)
	if len(s.Grants) != 2 {
		t.Fatalf("grants: %+v", s.Grants)
	}
}

// S4.
func TestAllProjectsCoversAnyApplicableRepository(t *testing.T) {
	s := &Store{}
	mustAdd(t, s, allProjectsReq("K"), t0)
	for _, cwd := range []Cwd{repo("shop"), repo("blog"), repo("shop", "vendor", "lib"), repo("elsewhere", "deep", "er")} {
		for _, sess := range []string{"", sessA, sessB} {
			d := checkAt(s, "K", sess, cwd)
			if !d.Allowed || d.Scope != ScopeAllProjects || d.Once != nil {
				t.Fatalf("cwd %+v session %q: %+v", cwd, sess, d)
			}
			if g, why := lookupAt(s, "K", sess, cwd); g == nil || g.Scope != ScopeAllProjects || why != WhyNone {
				t.Fatalf("Lookup cwd %+v session %q: %v %q", cwd, sess, g, why)
			}
		}
	}
	// Using it spends nothing.
	if len(s.Grants) != 1 || s.Grants[0].Consumed {
		t.Fatalf("store: %+v", s.Grants)
	}
}

func TestAllProjectsNeverCoversWhereNoRepositoryApplies(t *testing.T) {
	s := &Store{}
	mustAdd(t, s, allProjectsReq("K"), t0)
	for _, cwd := range []Cwd{
		{Dir: rootOf("plain", "dir")},            // outside any repository
		{Dir: ""},                                // unknown directory
		{Dir: "<paused>"},                        // a repository whose project layer is paused
		{Dir: rootOf("shop"), Applicable: false}, // a repository root that is not applicable
	} {
		d := checkAt(s, "K", sessA, cwd)
		if d.Allowed || !errors.Is(d.Err, ErrGrantRequired) || d.Why != WhyNoRepository {
			t.Fatalf("Check cwd %+v: %+v", cwd, d)
		}
		if g, why := lookupAt(s, "K", sessA, cwd); g != nil || why != WhyNoRepository {
			t.Fatalf("Lookup cwd %+v: %v %q", cwd, g, why)
		}
	}
	// Check and Lookup know no repository: they never honor it.
	if d, _ := Check(s, "K", GlobalLayer, testRec, false, sessA, rootOf("shop"), t0); d.Allowed {
		t.Fatalf("Check with a bare directory: %+v", d)
	}
	if g, _ := Lookup(s, "K", GlobalLayer, testRec, false, sessA, rootOf("shop"), t0); g != nil {
		t.Fatalf("Lookup with a bare directory: %v", g)
	}
}

func TestAllProjectsNeverCoversASensitiveRecord(t *testing.T) {
	s := &Store{}
	mustAdd(t, s, allProjectsReq("K"), t0) // granted before the record became sensitive
	d, _ := CheckAt(s, "K", GlobalLayer, testRec, true, sessA, repo("shop"), t0)
	if d.Allowed || d.Why != WhyNone {
		t.Fatalf("Check: %+v", d)
	}
	if g, why := LookupAt(s, "K", GlobalLayer, testRec, true, sessA, repo("shop"), t0); g != nil || why != WhyNone {
		t.Fatalf("Lookup: %v %q", g, why)
	}
}

func TestAllProjectsNeverCoversAProjectLayerRecord(t *testing.T) {
	proj := projLayer("shop")
	// Not creatable through Add; a store written by hand must not cover either.
	s := &Store{Grants: []Grant{{ID: "g_x", Name: "K", Layer: proj, RecordID: testRec, Scope: ScopeAllProjects, CreatedAt: t0}}}
	cwd := Cwd{Dir: rootOf("shop"), Applicable: true}
	if d, _ := CheckAt(s, "K", proj, testRec, false, sessA, cwd, t0); d.Allowed {
		t.Fatalf("Check: %+v", d)
	}
	if g, _ := LookupAt(s, "K", proj, testRec, false, sessA, cwd, t0); g != nil {
		t.Fatalf("Lookup: %v", g)
	}
	// A global grant of the same name does not cover the project record either.
	s2 := &Store{}
	mustAdd(t, s2, allProjectsReq("K"), t0)
	if d, _ := CheckAt(s2, "K", proj, testRec, false, sessA, cwd, t0); d.Allowed {
		t.Fatalf("global grant allowed the project record: %+v", d)
	}
}

func TestAllProjectsOtherRecordIsInert(t *testing.T) {
	s := &Store{}
	mustAdd(t, s, Request{Name: "K", Layer: GlobalLayer, Scope: ScopeAllProjects, ProjectRoot: rootOf("shop"), RecordID: "old"}, t0)
	d := checkAt(s, "K", sessA, repo("shop"))
	if d.Allowed || d.Why != WhyOtherRecord {
		t.Fatalf("Check: %+v", d)
	}
}

func TestAllProjectsLookupRank(t *testing.T) {
	s := &Store{}
	mustAdd(t, s, Request{Name: "K", Layer: GlobalLayer, Scope: ScopeOnce, Session: sessA}, t0)
	mustAdd(t, s, Request{Name: "K", Layer: GlobalLayer, Scope: ScopeSession, Session: sessA}, t0)
	mustAdd(t, s, allProjectsReq("K"), t0)
	mustAdd(t, s, Request{Name: "K", Layer: GlobalLayer, Scope: ScopeProject, ProjectRoot: rootOf("shop")}, t0)
	want := func(scope Scope, cwd Cwd) {
		t.Helper()
		if g, _ := lookupAt(s, "K", sessA, cwd); g == nil || g.Scope != scope {
			t.Fatalf("cwd %+v: Lookup = %v, want %s", cwd, g, scope)
		}
	}
	want(ScopeProject, repo("shop"))     // project > all_projects
	want(ScopeAllProjects, repo("blog")) // all_projects > session > once
	removeWhere(s, func(g Grant) bool { return g.Scope == ScopeAllProjects })
	want(ScopeProject, repo("shop"))
	want(ScopeSession, repo("blog"))
	s2 := &Store{}
	mustAdd(t, s2, Request{Name: "K", Layer: GlobalLayer, Scope: ScopeOnce, Session: sessA}, t0)
	mustAdd(t, s2, Request{Name: "K", Layer: GlobalLayer, Scope: ScopeSession, Session: sessA}, t0)
	mustAdd(t, s2, allProjectsReq("K"), t0)
	if g, _ := lookupAt(s2, "K", sessA, repo("blog")); g == nil || g.Scope != ScopeAllProjects {
		t.Fatalf("all_projects over session and once: %v", g)
	}
	// Check does not spend a once grant while all_projects covers the call.
	d := checkAt(s2, "K", sessA, repo("blog"))
	if !d.Allowed || d.Once != nil {
		t.Fatalf("Check: %+v", d)
	}
	for _, g := range s2.Grants {
		if g.Consumed {
			t.Fatalf("a grant was consumed: %+v", g)
		}
	}
}

func TestAllProjectsOtherDirectoryProjectGrantKeepsItsWhy(t *testing.T) {
	s := &Store{}
	mustAdd(t, s, Request{Name: "K", Layer: GlobalLayer, Scope: ScopeProject, ProjectRoot: rootOf("shop")}, t0)
	mustAdd(t, s, allProjectsReq("K"), t0)
	// Paused: no all_projects, and the project grant explains itself as before.
	paused := Cwd{Dir: "<paused>"}
	if d := checkAt(s, "K", sessA, paused); d.Allowed || d.Why != WhyOtherDirectory {
		t.Fatalf("Check: %+v", d)
	}
	if g, why := lookupAt(s, "K", sessA, paused); g != nil || why != WhyOtherDirectory {
		t.Fatalf("Lookup: %v %q", g, why)
	}
}

// S5.
func TestAllProjectsCoexistsWithAProjectGrant(t *testing.T) {
	s := &Store{}
	mustAdd(t, s, Request{Name: "K", Layer: GlobalLayer, Scope: ScopeProject, ProjectRoot: rootOf("shop")}, t0)
	mustAdd(t, s, allProjectsReq("K"), t0)
	if len(s.Grants) != 2 {
		t.Fatalf("grants: %+v", s.Grants)
	}
	if got := ForRecord(s, "K", GlobalLayer, testRec, t0); len(got) != 2 {
		t.Fatalf("ForRecord: %+v", got)
	}
	// Adding either again replaces only itself.
	mustAdd(t, s, allProjectsReq("K"), t0)
	mustAdd(t, s, Request{Name: "K", Layer: GlobalLayer, Scope: ScopeProject, ProjectRoot: rootOf("shop")}, t0)
	if len(s.Grants) != 2 {
		t.Fatalf("grants: %+v", s.Grants)
	}
	// Revoking one leaves the other.
	removeWhere(s, func(g Grant) bool { return g.Scope == ScopeProject })
	if d := checkAt(s, "K", "", repo("blog")); !d.Allowed {
		t.Fatalf("all_projects after the project grant went: %+v", d)
	}
	mustAdd(t, s, Request{Name: "K", Layer: GlobalLayer, Scope: ScopeProject, ProjectRoot: rootOf("shop")}, t0)
	removeWhere(s, func(g Grant) bool { return g.Scope == ScopeAllProjects })
	if d := checkAt(s, "K", "", repo("shop")); !d.Allowed || d.Scope != ScopeProject {
		t.Fatalf("project grant after all_projects went: %+v", d)
	}
}

func TestAllProjectsIsRemovedByEveryDropAndRevoke(t *testing.T) {
	build := func() *Store {
		s := &Store{}
		mustAdd(t, s, allProjectsReq("K"), t0)
		mustAdd(t, s, allProjectsReq("OTHER"), t0)
		mustAdd(t, s, Request{Name: "K", Layer: GlobalLayer, Scope: ScopeOnce, Session: sessA}, t0)
		return s
	}
	count := func(s *Store, name string) int {
		n := 0
		for _, g := range s.Grants {
			if g.Name == name && g.Scope == ScopeAllProjects {
				n++
			}
		}
		return n
	}
	cases := []struct {
		name string
		do   func(*Store) int
	}{
		{"RevokeName", func(s *Store) int { return RevokeName(s, "K", "") }},
		{"RevokeName layer", func(s *Store) int { return RevokeName(s, "K", GlobalLayer) }},
		{"DropRecord", func(s *Store) int { return DropRecord(s, "K", GlobalLayer) }},
		{"DropNonOnce", func(s *Store) int { return DropNonOnce(s, "K", GlobalLayer, testRec) }},
		{"DropLayer", func(s *Store) int { return DropLayer(s, GlobalLayer) }},
		{"RevokeAll", func(s *Store) int { return RevokeAll(s) }},
	}
	for _, tc := range cases {
		s := build()
		if tc.do(s) == 0 || count(s, "K") != 0 {
			t.Errorf("%s left the all_projects grant: %+v", tc.name, s.Grants)
		}
	}
	// DropNonOnce keeps the once grant and another secret's grant.
	s := build()
	DropNonOnce(s, "K", GlobalLayer, testRec)
	if len(s.Grants) != 2 || count(s, "OTHER") != 1 {
		t.Fatalf("DropNonOnce: %+v", s.Grants)
	}
	// RevokeSession has no session to match: it keeps it, for any session.
	for _, sess := range []string{sessA, sessB, ""} {
		s := build()
		RevokeSession(s, sess)
		if count(s, "K") != 1 || count(s, "OTHER") != 1 {
			t.Fatalf("RevokeSession(%q) removed it: %+v", sess, s.Grants)
		}
	}
}

func TestAllProjectsGrantsEncodeAndDecodeUnchanged(t *testing.T) {
	s := &Store{}
	mustAdd(t, s, allProjectsReq("K"), t0)
	back, err := Decode(encoded(t, s))
	if err != nil {
		t.Fatal(err)
	}
	if d := checkAt(back, "K", "", repo("blog")); !d.Allowed {
		t.Fatalf("decoded grant: %+v", d)
	}
	var raw struct {
		Grants []map[string]any `json:"grants"`
	}
	if err := json.Unmarshal(encoded(t, s), &raw); err != nil {
		t.Fatal(err)
	}
	g := raw.Grants[0]
	if g["scope"] != "all_projects" || g["session"] != "" || g["expires_at"] != nil {
		t.Fatalf("wire form: %v", g)
	}
	if _, has := g["project_root"]; has {
		t.Fatalf("wire form has a root: %v", g)
	}
}

func TestOldGrantsBodyDecodesUnchanged(t *testing.T) {
	body := []byte(`{"grants":[` +
		`{"id":"g_1","name":"A","layer":"global","record_id":"rec-1","session":"` + sessA + `","scope":"session","created_at":"2026-11-03T12:00:00Z","expires_at":"2026-11-04T00:00:00Z","consumed":false},` +
		`{"id":"g_2","name":"B","layer":"global","record_id":"rec-1","session":"","scope":"project","created_at":"2026-11-03T12:00:00Z","expires_at":null,"consumed":false,"project_root":` + jsonString(t, rootOf("shop")) + `},` +
		`{"id":"g_3","name":"C","layer":"global","record_id":"rec-1","session":"` + sessA + `","scope":"once","created_at":"2026-11-03T12:00:00Z","expires_at":"2026-11-03T12:10:00Z","consumed":false}],` +
		`"tokens":[],"cooldowns":[]}`)
	s, err := Decode(body)
	if err != nil || len(s.Grants) != 3 {
		t.Fatalf("Decode: %v %+v", err, s)
	}
	for name, cwd := range map[string]Cwd{"A": repo("blog"), "B": repo("shop"), "C": repo("blog")} {
		if d := checkAt(s, name, sessA, cwd); !d.Allowed {
			t.Errorf("%s: %+v", name, d)
		}
	}
	// None of them is, or acts as, an all_projects grant.
	if d := checkAt(s, "B", sessA, repo("blog")); d.Allowed {
		t.Fatalf("project grant covered another repository: %+v", d)
	}
}

// S5 downgrade: a scope this binary does not know (written by a newer one)
// matches nothing, and survives a read-modify-write of the store.
func TestUnknownScopeFromANewerBinaryMatchesNothing(t *testing.T) {
	body := []byte(`{"grants":[{"id":"g_9","name":"K","layer":"global","record_id":"rec-1","session":"","scope":"team_wide","created_at":"2026-11-03T12:00:00Z","expires_at":null,"consumed":false}],"tokens":[],"cooldowns":[]}`)
	s, err := Decode(body)
	if err != nil {
		t.Fatal(err)
	}
	for _, sess := range []string{"", sessA} {
		for _, cwd := range []Cwd{repo("shop"), {Dir: rootOf("shop")}, {}} {
			if d := checkAt(s, "K", sess, cwd); d.Allowed || d.Why != WhyNone {
				t.Fatalf("Check session %q cwd %+v: %+v", sess, cwd, d)
			}
			if g, why := lookupAt(s, "K", sess, cwd); g != nil || why != WhyNone {
				t.Fatalf("Lookup session %q cwd %+v: %v %q", sess, cwd, g, why)
			}
		}
	}
	if len(s.Grants) != 1 || len(Active(s, t0)) != 1 {
		t.Fatalf("unknown grant dropped: %+v", s.Grants)
	}
}

// S14/S15 PRESERVE: the other scopes behave as before, also for a caller that
// reports an applicable repository.
func TestOnceSessionProjectUnchangedByAllProjects(t *testing.T) {
	shop := rootOf("shop")
	for _, applicable := range []bool{false, true} {
		at := func(dir string) Cwd { return Cwd{Dir: dir, Applicable: applicable} }
		// project grant of a global record: the exact root, no nested repository.
		s := &Store{}
		mustAdd(t, s, Request{Name: "P", Layer: GlobalLayer, Scope: ScopeProject, ProjectRoot: shop}, t0)
		if d := checkAt(s, "P", "", at(shop)); !d.Allowed || d.Scope != ScopeProject {
			t.Errorf("applicable=%v exact root: %+v", applicable, d)
		}
		for _, dir := range []string{rootOf("shop", "vendor", "lib"), rootOf("blog"), "<paused>", ""} {
			if d := checkAt(s, "P", "", at(dir)); d.Allowed || d.Why != WhyOtherDirectory {
				t.Errorf("applicable=%v cwd %q: %+v", applicable, dir, d)
			}
		}
		// project record: its repository and below.
		s = &Store{}
		mustAdd(t, s, Request{Name: "R", Layer: projLayer("shop"), Scope: ScopeProject}, t0)
		for _, dir := range []string{shop, rootOf("shop", "pkg")} {
			if d, _ := CheckAt(s, "R", projLayer("shop"), testRec, false, "", at(dir), t0); !d.Allowed {
				t.Errorf("applicable=%v project record in %q: %+v", applicable, dir, d)
			}
		}
		if d, _ := CheckAt(s, "R", projLayer("shop"), testRec, false, "", at(rootOf("blog")), t0); d.Allowed {
			t.Errorf("applicable=%v project record elsewhere: %+v", applicable, d)
		}
		// session and once need the session; once is spent.
		s = &Store{}
		mustAdd(t, s, Request{Name: "S", Layer: GlobalLayer, Scope: ScopeSession, Session: sessA}, t0)
		mustAdd(t, s, Request{Name: "O", Layer: GlobalLayer, Scope: ScopeOnce, Session: sessA}, t0)
		if !checkAt(s, "S", sessA, at("")).Allowed || checkAt(s, "S", sessB, at(shop)).Allowed || checkAt(s, "S", "", at(shop)).Allowed {
			t.Errorf("applicable=%v session grant", applicable)
		}
		if d := checkAt(s, "O", sessA, at("")); !d.Allowed || d.Once == nil {
			t.Errorf("applicable=%v once grant: %+v", applicable, d)
		}
		if checkAt(s, "O", sessA, at("")).Allowed {
			t.Errorf("applicable=%v once grant used twice", applicable)
		}
	}
}

func TestPreservedScopeRulesAndUnknownScopesStayRejected(t *testing.T) {
	shop := rootOf("shop")
	for _, tc := range []struct {
		name string
		req  Request
		want error
	}{
		{"once", Request{Name: "K", Layer: GlobalLayer, Scope: ScopeOnce, Session: sessA}, nil},
		{"once needs a session", Request{Name: "K", Layer: GlobalLayer, Scope: ScopeOnce}, ErrInvalidRequest},
		{"session sensitive", Request{Name: "K", Layer: GlobalLayer, Scope: ScopeSession, Session: sessA, Sensitive: true}, ErrScopeNotAllowed},
		{"project outside a repository", Request{Name: "K", Layer: GlobalLayer, Scope: ScopeProject}, ErrNeedsProject},
		{"project ttl", Request{Name: "K", Layer: GlobalLayer, Scope: ScopeProject, ProjectRoot: shop, TTL: time.Hour}, ErrInvalidTTL},
		{"unknown scope", Request{Name: "K", Layer: GlobalLayer, Scope: "forever", Session: sessA, ProjectRoot: shop}, ErrInvalidRequest},
		{"empty scope", Request{Name: "K", Layer: GlobalLayer, Session: sessA, ProjectRoot: shop}, ErrInvalidRequest},
		{"near miss", Request{Name: "K", Layer: GlobalLayer, Scope: "all-projects", Session: sessA, ProjectRoot: shop}, ErrInvalidRequest},
	} {
		err := Validate(tc.req)
		if tc.want == nil && err != nil || tc.want != nil && !errors.Is(err, tc.want) {
			t.Errorf("%s: %v, want %v", tc.name, err, tc.want)
		}
	}
	if ErrNeedsProject.Error() != "scope_not_allowed: project scope needs a git repository, and the current directory is not inside one: run it inside a repository, or use --scope session --session <host>:<id>" {
		t.Fatalf("ErrNeedsProject changed: %q", ErrNeedsProject)
	}
}

// jsonString is s as a JSON string literal: a Windows path has backslashes.
func jsonString(t *testing.T, s string) string {
	t.Helper()
	b, err := json.Marshal(s)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}
