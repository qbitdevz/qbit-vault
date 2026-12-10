package cli

import (
	"context"
	"strings"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/audit"
	"github.com/qbitdevz/qbit-vault/internal/broker"
	"github.com/qbitdevz/qbit-vault/internal/prompt"
	"github.com/qbitdevz/qbit-vault/internal/prompt/prompttest"
	"github.com/qbitdevz/qbit-vault/internal/refusal"
	"github.com/qbitdevz/qbit-vault/internal/vault"
)

// S4: every refusal answered to an agent is audited with the operation in
// `detail` (`op: <op>`), and an `internal` one also with its cause
// (`op: <op>; cause: cancelled|no_dialog|busy|error`). Never a value, a path
// or the refusal's message.

func lastRefusal(t *testing.T, w *world) audit.Record {
	t.Helper()
	got := w.refusalsOf(brokerSession)
	if len(got) == 0 {
		t.Fatalf("no refusal record: %s", w.auditText())
	}
	return got[len(got)-1]
}

func TestRefusalRecordsCarryTheOp(t *testing.T) {
	w := newExecWorld(t)
	w.setSecret("A", xv, "--global")
	run := child(t, "mark", marker(t), 0)
	for _, c := range []struct{ op, req, typ, detail string }{
		{"exec", envelope("exec", w.outside, `"command":`+jsonString(run)+`,"secrets":[{"name":"NOPE"}]`), "unknown_secret", "op: exec"},
		{"exec", envelope("exec", w.outside, `"command":`+jsonString(run)+`,"secrets":[{"name":"A"}]`), "grant_required", "op: exec"},
		{"check", envelope("check", w.outside, `"names":["NOPE"]`), "unknown_secret", "op: check"},
		{"request", envelope("request", w.outside, `"name":"A","reason":"please help"`), "reason_too_vague", "op: request"},
		{"grant", envelope("grant", w.outside, `"name":"A","layer":"global","scope":"session"`), "not_model_callable", "op: grant"},
	} {
		w.broker(c.op, c.req)
		r := lastRefusal(t, w)
		if r.Refusal != c.typ || r.Detail != c.detail {
			t.Errorf("%s: record %+v, want %s with detail %q", c.op, r, c.typ, c.detail)
		}
	}
	noFixtures(t, "audit log", w.auditText())
}

func TestInternalRefusalRecordsCarryTheCause(t *testing.T) {
	t.Run("error", func(t *testing.T) {
		w := newExecWorld(t)
		w.broker("revoke", envelope("revoke", w.outside, ``))
		if r := lastRefusal(t, w); r.Refusal != "internal" || r.Detail != "op: revoke; cause: error" {
			t.Fatalf("record %+v", r)
		}
		noFixtures(t, "audit log", w.auditText())
	})
	t.Run("no_dialog", func(t *testing.T) {
		w := newWorld(t)
		withBackend(t, &prompttest.Fake{Unavailable: true})
		w.broker("request", reqFor(w.outside, ""))
		if r := lastRefusal(t, w); r.Refusal != "internal" || r.Detail != "op: request; cause: no_dialog" {
			t.Fatalf("record %+v", r)
		}
		noFixtures(t, "audit log", w.auditText())
	})
	t.Run("cancelled", func(t *testing.T) {
		w := newWorld(t)
		withBackend(t, answers(prompttest.Answer{Err: prompt.ErrCancelled}))
		// Another call holds the dialog, so this one, already cancelled,
		// can only give up its turn.
		release, err := prompt.AcquireDialog(context.Background())
		if err != nil {
			t.Fatal(err)
		}
		defer release()
		ctx, stop := context.WithCancel(context.Background())
		stop()
		b := &cliBackend{g: &globals{getenv: envFrom(nil), home: w.home}}
		out := broker.Handle(ctx, []byte(reqFor(w.outside, "")), b, broker.TransportModel)
		if !strings.Contains(string(out), "cancelled before the user answered") {
			t.Fatalf("answer: %s", out)
		}
		if r := lastRefusal(t, w); r.Refusal != "internal" || r.Detail != "op: request; cause: cancelled" {
			t.Fatalf("record %+v", r)
		}
		noFixtures(t, "audit log", w.auditText())
	})
	t.Run("busy", func(t *testing.T) {
		w := newWorld(t)
		b := &cliBackend{g: &globals{getenv: envFrom(nil), home: w.home}}
		b.Refused(broker.Envelope{Op: "list", Session: brokerSession}, asRefusal(mapErr(vault.ErrLocked, "")).(refusal.Refusal))
		if r := lastRefusal(t, w); r.Refusal != "internal" || r.Detail != "op: list; cause: busy" {
			t.Fatalf("record %+v", r)
		}
	})
}

// The reason a refusal gives is never copied into the audit: an internal
// refusal with a free message and no marker is recorded as `cause: error`,
// and neither the message nor the path in it appears in the record.
func TestRefusalRecordNeverCopiesTheMessage(t *testing.T) {
	w := newWorld(t)
	b := &cliBackend{g: &globals{getenv: envFrom(nil), home: w.home}}
	b.Refused(broker.Envelope{Op: "exec", Session: brokerSession}, refusal.New(refusal.Internal, "").WithMessage("TESTSECRET_msg /home/x/path"))
	r := lastRefusal(t, w)
	if r.Detail != "op: exec; cause: error" {
		t.Fatalf("record %+v", r)
	}
	noFixtures(t, "audit log", w.auditText())
}
