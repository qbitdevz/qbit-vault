package cli

import (
	"fmt"
	"strings"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/exitcode"
	"github.com/qbitdevz/qbit-vault/internal/prompt/i18n"
)

// Issue #109: a new name whose last `_` token says it holds an identifier is
// text unless the user says otherwise; the Kind choice of the SAVE form and of
// `set` is the user's, the request's `kind` only a hint
// (odd/tasks/identifier-entries.md S6, S9).

const (
	kindQEN      = "What kind of value is %s?"
	kindSecretEN = "Secret (blocked in prompts)"
	kindTextEN   = "Not secret: user name, URL, email, ID (text)"
	kindQES      = "¿Qué tipo de valor es %s?"
	kindSecretES = "Secreto (se bloquea en los prompts)"
	kindTextES   = "No secreto: usuario, URL, email, ID (text)"
)

// storedKind is the kind `describe --json` reports for name.
func storedKind(t *testing.T, w *world, name string) string {
	t.Helper()
	_, out, errs := w.run("", "--json", "describe", name)
	for _, k := range []string{"secret", "text"} {
		if strings.Contains(out, `"kind":"`+k+`"`) {
			return k
		}
	}
	t.Fatalf("describe %s: out=%q err=%q", name, out, errs)
	return ""
}

func reqKind(cwd, name, extra string) string {
	return envelope("request", cwd, `"name":"`+name+`","reason":"`+reqReason+`"`+extra)
}

// The question is the first prompt of a new name, preselected by its name.
func TestRequestKindQuestionIsPreselectedByName(t *testing.T) {
	for name, want := range map[string]int{
		"SSH_USER": 1, "DOKPLOY_TEC5_URL": 1, "DB_HOST": 1, "AWS_REGION": 1, "ACCOUNT_ID": 1,
		"API_KEY": 0, "GITHUB_TOKEN": 0, "USER_TOKEN": 0, "HOSTING": 0, "SSHUSER": 0,
	} {
		t.Run(name, func(t *testing.T) {
			w := newWorld(t)
			f := withBackend(t, answers(pick(want), val("TESTSECRET_kind_new"), pick(0)))
			f.Skip = nil
			code, _, out := w.broker("request", reqKind(w.outside, name, ""))
			if code != exitcode.OK {
				t.Fatalf("code=%d out=%s", code, out)
			}
			q := f.Calls[0]
			if q.Kind != "choose" || q.Q != fmt.Sprintf(kindQEN, name) || q.Default != want ||
				strings.Join(q.Options, "|") != kindSecretEN+"|"+kindTextEN {
				t.Fatalf("kind question=%+v", q)
			}
			if f.Calls[1].Kind != "secret" || f.Calls[1].Request.Visible != (want == 1) {
				t.Fatalf("value box=%+v", f.Calls[1])
			}
			wantKind := map[int]string{0: "secret", 1: "text"}[want]
			if got := storedKind(t, w, name); got != wantKind {
				t.Fatalf("stored as %s, want %s", got, wantKind)
			}
			noFixtures(t, "dialog calls", fmt.Sprintf("%+v", f.Calls)+out)
		})
	}
}

// The user's answer wins over the name, both ways; nothing else decides.
func TestRequestKindAnswerOverridesTheName(t *testing.T) {
	for _, c := range []struct {
		name   string
		answer int
		want   string
	}{
		{"DB_USER", 0, "secret"}, // an identifier name the user keeps secret
		{"API_KEY", 1, "text"},   // a name that is not, marked text by the user
	} {
		t.Run(c.name, func(t *testing.T) {
			w := newWorld(t)
			f := withBackend(t, answers(pick(c.answer), val("TESTSECRET_kind_new"), pick(0)))
			f.Skip = nil
			if code, _, out := w.broker("request", reqKind(w.outside, c.name, "")); code != exitcode.OK {
				t.Fatalf("code=%d out=%s", code, out)
			}
			if got := storedKind(t, w, c.name); got != c.want {
				t.Fatalf("stored as %s, want %s", got, c.want)
			}
			if f.Calls[1].Request.Visible != (c.want == "text") {
				t.Fatalf("value box=%+v", f.Calls[1].Request)
			}
		})
	}
}

// The request's `kind` preselects, in both directions, and never forces.
func TestRequestKindHintPreselectsButNeverForces(t *testing.T) {
	for _, c := range []struct {
		name, hint string
		wantDef    int
		answer     int
		want       string
	}{
		{"API_KEY", "text", 0, 1, "text"},   // a credential name: the text hint does not preselect (T6)
		{"API_KEY", "text", 0, 0, "secret"}, // the user keeps secret
		{"DB_USER", "secret", 0, 0, "secret"},
		{"DB_USER", "secret", 0, 1, "text"},
		{"DB_USER", "text", 1, 1, "text"},
		{"API_KEY", "secret", 0, 0, "secret"},
	} {
		t.Run(fmt.Sprintf("%s hint %s answer %d", c.name, c.hint, c.answer), func(t *testing.T) {
			w := newWorld(t)
			f := withBackend(t, answers(pick(c.answer), val("TESTSECRET_kind_new"), pick(0)))
			f.Skip = nil
			req := envelope("request", w.outside, `"fields":[{"name":"`+c.name+`","kind":"`+c.hint+`"}],"reason":"`+reqReason+`"`)
			if code, _, out := w.broker("request", req); code != exitcode.OK {
				t.Fatalf("code=%d out=%s", code, out)
			}
			if f.Calls[0].Default != c.wantDef {
				t.Fatalf("preselected %d, want %d", f.Calls[0].Default, c.wantDef)
			}
			if got := storedKind(t, w, c.name); got != c.want {
				t.Fatalf("stored as %s, want %s", got, c.want)
			}
		})
	}
}

// Several new fields: one question each, in order, each with its own
// preselection; the form is shown after all of them.
func TestRequestKindQuestionPerNewField(t *testing.T) {
	w := newWorld(t)
	f := withBackend(t, answers(pick(1), pick(0), val("db.internal"), val("TESTSECRET_db_password"), pick(0)))
	f.Skip = nil
	req := envelope("request", w.outside, `"fields":[{"name":"DB_HOST"},{"name":"DB_PASSWORD"}],"reason":"`+reqReason+`"`)
	if code, _, out := w.broker("request", req); code != exitcode.OK {
		t.Fatalf("code=%d out=%s", code, out)
	}
	if len(f.Calls) != 5 || f.Calls[0].Q != fmt.Sprintf(kindQEN, "DB_HOST") || f.Calls[0].Default != 1 ||
		f.Calls[1].Q != fmt.Sprintf(kindQEN, "DB_PASSWORD") || f.Calls[1].Default != 0 {
		t.Fatalf("calls=%+v", f.Calls)
	}
	if !f.Calls[2].Request.Visible || f.Calls[3].Request.Visible {
		t.Fatalf("boxes=%+v / %+v", f.Calls[2].Request, f.Calls[3].Request)
	}
	if storedKind(t, w, "DB_HOST") != "text" || storedKind(t, w, "DB_PASSWORD") != "secret" {
		t.Fatal("kinds")
	}
}

// A name that resolves is never asked its kind and never changes it.
func TestRequestKindIsNotAskedForAStoredName(t *testing.T) {
	w := newWorld(t)
	w.setSecret("SSH_USER", "TESTSECRET_kind_old_0123456789", "--global") // secret, explicitly
	f := withBackend(t, answers(pick(0)))
	f.Skip = nil
	if code, _, out := w.broker("request", envelope("request", w.outside, `"fields":[{"name":"SSH_USER","kind":"text"}],"reason":"`+reqReason+`"`)); code != exitcode.OK {
		t.Fatalf("code=%d out=%s", code, out)
	}
	if len(f.Calls) != 1 || f.Calls[0].Kind != "choose" || strings.Contains(f.Calls[0].Q, "What kind") {
		t.Fatalf("calls=%+v", f.Calls)
	}
	if storedKind(t, w, "SSH_USER") != "secret" {
		t.Fatal("a request changed the kind of a stored name")
	}
}

// Declining the question is declining the request: nothing is stored.
func TestRequestKindCancelStoresNothing(t *testing.T) {
	w := newWorld(t)
	before := w.snapshot()
	f := withBackend(t, answers(cancel()))
	f.Skip = nil
	code, m, _ := w.broker("request", reqKind(w.outside, "DB_USER", ""))
	if code != exitcode.Refusal || refusalType(m) != "user_declined" {
		t.Fatalf("code=%d m=%v", code, m)
	}
	if w.snapshot() != before {
		t.Fatal("a cancelled request stored something")
	}
}

// S9: the question and its two answers in both languages.
func TestRequestKindQuestionInBothLanguages(t *testing.T) {
	for _, c := range []struct {
		loc        string
		q, s, text string
	}{
		{"en", kindQEN, kindSecretEN, kindTextEN},
		{"es-AR", kindQES, kindSecretES, kindTextES},
	} {
		t.Run(c.loc, func(t *testing.T) {
			w := newWorld(t)
			f := withBackend(t, answers(pick(1), val("TESTSECRET_kind_new"), pick(0)))
			f.Skip = nil
			if code, _, out := w.broker("request", reqKind(w.outside, "SSH_USER", `,"locale":"`+c.loc+`"`)); code != exitcode.OK {
				t.Fatalf("code=%d out=%s", code, out)
			}
			q := f.Calls[0]
			if q.Q != fmt.Sprintf(c.q, "SSH_USER") || strings.Join(q.Options, "|") != c.s+"|"+c.text || q.Default != 1 {
				t.Fatalf("question=%+v", q)
			}
			noFixtures(t, "dialog calls", fmt.Sprintf("%+v", f.Calls))
		})
	}
	for _, loc := range []i18n.Locale{i18n.En, i18n.Es} {
		if loc.T("q.kind", "X") == "" || loc.T("opt.kind_secret") == "opt.kind_secret" || loc.T("opt.kind_text") == "opt.kind_text" {
			t.Errorf("%s: missing catalog entry", loc)
		}
	}
}

// A kind that is neither secret nor text is refused before any dialog, as it
// always was; an absent one is no hint.
func TestRequestKindHintStaysValidated(t *testing.T) {
	w := newWorld(t)
	f := withBackend(t, answers())
	req := envelope("request", w.outside, `"fields":[{"name":"API_KEY","kind":"password"}],"reason":"`+reqReason+`"`)
	code, m, out := w.broker("request", req)
	if code != exitcode.Refusal && code != exitcode.Failure {
		t.Fatalf("code=%d out=%s", code, out)
	}
	if ref, _ := m["refusal"].(map[string]any); refusalType(m) != "internal" || ref["message"] != "invalid request: fields" {
		t.Fatalf("out=%s", out)
	}
	if len(f.Calls) != 0 {
		t.Fatalf("a dialog opened: %+v", f.Calls)
	}
}
