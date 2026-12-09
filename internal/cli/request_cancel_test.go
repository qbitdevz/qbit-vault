package cli

import (
	"context"
	"strings"
	"testing"
	"time"

	"github.com/qbitdevz/qbit-vault/internal/audit"
	"github.com/qbitdevz/qbit-vault/internal/broker"
	"github.com/qbitdevz/qbit-vault/internal/prompt"
)

// S5: when the client cancels `secret_request` while its SAVE form (the value
// capture of names that are not stored yet) is open, the form stays open. If
// the user submits it the values are stored (never replacing, no grant, no
// prompt token) and audited as a `capture` with the detail `stored after the
// call ended`; if the user cancels, nothing is stored. The call's own answer
// stays the cancelled `internal` refusal. S6: permission dialogs end with the
// call as before and no value reaches any output.

const storedAfterCall = "stored after the call ended"

// turnFree waits until no dialog holds the process-wide turn: the detached
// store releases it last, so what it did is visible afterwards.
func turnFree(t *testing.T) {
	t.Helper()
	ctx, stop := context.WithTimeout(context.Background(), 5*time.Second)
	defer stop()
	release, err := prompt.AcquireDialog(ctx)
	if err != nil {
		t.Fatal("the dialog turn was not released after the form ended")
	}
	release()
}

// captures are the captures the agent's calls made (a `set` by the user is
// audited as one too).
func (w *world) captures() []audit.Record {
	var out []audit.Record
	for _, r := range w.auditEvents(audit.EventCapture) {
		if r.By == "agent" {
			out = append(out, r)
		}
	}
	return out
}

func (w *world) waitCancelRefusal(t *testing.T) {
	t.Helper()
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		for _, r := range w.refusalsOf("claude:mcp12345") {
			if r.Refusal == "internal" && r.Detail == "op: request; cause: cancelled" {
				return
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t.Fatalf("the cancelled call was not answered with the cancelled refusal: %s", w.auditText())
}

func twoFields(id int) string {
	return `{"jsonrpc":"2.0","id":` + itoa(id) + `,"method":"tools/call","params":{"name":"secret_request","arguments":{"fields":[{"name":"A","kind":"secret"},{"name":"B","kind":"secret"}],"reason":"` + reqReason + `"}}}`
}

func TestCancelledCallKeepsTheSaveFormAndStoresWhatIsSubmitted(t *testing.T) {
	w := newWorld(t)
	t.Chdir(w.outside)
	grantsBefore := w.grantsState()
	b := newBlocking()
	useBlocking(t, b)
	s := w.startMCP()

	s.send(requestCall(10, "A", ""))
	if got := waitChan(t, b.st.opened, "the form"); got != "A" {
		t.Fatalf("form for %q", got)
	}
	s.send(cancelCall(10))
	w.waitCancelRefusal(t)
	notClosed(t, b.st.ended, "the cancelled call closed the SAVE form")
	if strings.Contains(w.snapshot(), `"name":"A"`) {
		t.Fatal("a value was stored before the user submitted the form")
	}

	close(b.st.release) // the user submits the form
	turnFree(t)

	if got := w.value("A"); got != "TESTSECRET_mcp_dialog_A" {
		t.Fatalf("the submitted value was not stored (got %d bytes)", len(got))
	}
	if w.grantsState() != grantsBefore {
		t.Fatal("a value stored after the call ended created a grant")
	}
	caps := w.captures()
	if len(caps) != 1 || caps[0].Detail != storedAfterCall || strings.Join(caps[0].Names, ",") != "A" ||
		caps[0].Layer != "global" || caps[0].By != "agent" || caps[0].Reason != "" || caps[0].Command != "" {
		t.Fatalf("capture records: %+v", caps)
	}
	if w.auditHas(`"event":"grant"`) || w.auditHas(`"outcome":"issued"`) || w.auditHas(`"event":"prompt"`) {
		t.Fatalf("a grant or prompt was audited after the call ended: %s", w.auditText())
	}

	// A later call finds it.
	s.send(`{"jsonrpc":"2.0","id":20,"method":"tools/call","params":{"name":"secret_list","arguments":{}}}`)
	s.waitFor(`"id":20,`)
	out, errs := s.finish()
	if !strings.Contains(out, `A`) || errs != "" {
		t.Fatalf("out=%q err=%q", out, errs)
	}
	listed := out[strings.Index(out, `"id":20,`):]
	if !strings.Contains(listed, `\"name\":\"A\"`) && !strings.Contains(listed, `"name":"A"`) {
		t.Fatalf("a later secret_list does not show A: %s", listed)
	}
	noFixtures(t, "mcp output", out+errs)
	noFixtures(t, "audit log", w.auditText())
}

func TestCancelledCallThenUserCancelsStoresNothing(t *testing.T) {
	w := newWorld(t)
	t.Chdir(w.outside)
	before := w.snapshot()
	grantsBefore := w.grantsState()
	b := newBlocking()
	b.st.userCancels = true
	useBlocking(t, b)
	s := w.startMCP()

	s.send(requestCall(10, "A", ""))
	waitChan(t, b.st.opened, "the form")
	s.send(cancelCall(10))
	w.waitCancelRefusal(t)
	notClosed(t, b.st.ended, "the cancelled call closed the SAVE form")
	close(b.st.release) // the user cancels the form
	turnFree(t)
	out, errs := s.finish()

	if w.snapshot() != before || w.grantsState() != grantsBefore {
		t.Fatal("a form the user cancelled changed the vault or the grants")
	}
	if len(w.captures()) != 0 || w.auditHas(`"event":"grant"`) {
		t.Fatalf("audit: %s", w.auditText())
	}
	noFixtures(t, "mcp output", out+errs)
	noFixtures(t, "audit log", w.auditText())
}

// A name stored while the form was open is never replaced; the other names of
// the form are still stored.
func TestCancelledCallNeverReplacesAndSkipsWhatAppearedMeanwhile(t *testing.T) {
	t.Run("the only name", func(t *testing.T) {
		w := newWorld(t)
		t.Chdir(w.outside)
		b := newBlocking()
		useBlocking(t, b)
		s := w.startMCP()
		s.send(requestCall(10, "A", ""))
		waitChan(t, b.st.opened, "the form")
		s.send(cancelCall(10))
		w.waitCancelRefusal(t)
		w.setSecret("A", "TESTSECRET_set_meanwhile", "--global")
		close(b.st.release)
		turnFree(t)
		out, errs := s.finish()
		if got := w.value("A"); got != "TESTSECRET_set_meanwhile" {
			t.Fatalf("the value stored meanwhile was replaced (got %d bytes)", len(got))
		}
		if len(w.captures()) != 0 {
			t.Fatalf("a capture was audited though nothing was stored: %+v", w.captures())
		}
		noFixtures(t, "mcp output", out+errs)
	})
	t.Run("one of two names", func(t *testing.T) {
		w := newWorld(t)
		t.Chdir(w.outside)
		grantsBefore := w.grantsState()
		b := newBlocking()
		useBlocking(t, b)
		s := w.startMCP()
		s.send(twoFields(10))
		waitChan(t, b.st.opened, "the form")
		s.send(cancelCall(10))
		w.waitCancelRefusal(t)
		w.setSecret("A", "TESTSECRET_set_meanwhile", "--global")
		close(b.st.release)
		turnFree(t)
		out, errs := s.finish()
		if got := w.value("A"); got != "TESTSECRET_set_meanwhile" {
			t.Fatalf("A was replaced (got %d bytes)", len(got))
		}
		if got := w.value("B"); got != "TESTSECRET_mcp_dialog_B" {
			t.Fatalf("B was not stored (got %d bytes)", len(got))
		}
		caps := w.captures()
		if len(caps) != 1 || strings.Join(caps[0].Names, ",") != "B" || caps[0].Detail != storedAfterCall {
			t.Fatalf("capture records: %+v", caps)
		}
		if w.grantsState() != grantsBefore {
			t.Fatal("a grant was created")
		}
		noFixtures(t, "mcp output", out+errs)
		noFixtures(t, "audit log", w.auditText())
	})
}

// A form the call outlived is left alone once the server itself stops: the
// host that asked is gone, so the form closes and nothing is stored.
func TestFormEndsWhenTheServerStops(t *testing.T) {
	w := newWorld(t)
	t.Chdir(w.outside)
	before := w.snapshot()
	b := newBlocking()
	useBlocking(t, b)
	s := w.startMCP()
	s.send(requestCall(10, "A", ""))
	waitChan(t, b.st.opened, "the form")
	out, errs := s.finish() // the host closes the stream
	waitChan(t, b.st.ended, "the form ending with the server")
	turnFree(t)
	if w.snapshot() != before || len(w.captures()) != 0 {
		t.Fatal("something was stored although the server stopped")
	}
	noFixtures(t, "mcp output", out+errs)
}

// The terminal backend shares the screen with the host, so a cancelled call
// still closes its form (today's behavior); so does a one-shot `broker`
// process, which cannot outlive its call.
func TestFormEndsWithTheCallWhereItCannotOutliveIt(t *testing.T) {
	t.Run("terminal backend over mcp", func(t *testing.T) {
		w := newWorld(t)
		t.Chdir(w.outside)
		before := w.snapshot()
		b := newBlocking()
		b.st.terminal = true
		useBlocking(t, b)
		s := w.startMCP()
		s.send(requestCall(10, "A", ""))
		waitChan(t, b.st.opened, "the form")
		s.send(cancelCall(10))
		waitChan(t, b.st.ended, "the form ending with the call")
		waitChan(t, b.st.returned, "the dialog call returning")
		s.barrier(11)
		out, errs := s.finish()
		turnFree(t)
		if w.snapshot() != before || len(w.captures()) != 0 {
			t.Fatal("a cancelled call stored a value")
		}
		noFixtures(t, "mcp output", out+errs)
	})
	t.Run("one-shot broker", func(t *testing.T) {
		w := newWorld(t)
		before := w.snapshot()
		b := newBlocking()
		useBlocking(t, b)
		ctx, stop := context.WithCancel(context.Background())
		defer stop()
		done := make(chan string, 1)
		go func() {
			cb := &cliBackend{g: &globals{getenv: envFrom(nil), home: w.home}}
			done <- string(broker.Handle(ctx, []byte(reqFor(w.outside, "")), cb, broker.TransportHost))
		}()
		waitChan(t, b.st.opened, "the form")
		stop()
		waitChan(t, b.st.ended, "the form ending with the call")
		out := waitChan(t, done, "the answer")
		if !strings.Contains(out, "cancelled before the user answered") {
			t.Fatalf("answer: %s", out)
		}
		turnFree(t)
		if w.snapshot() != before || len(w.captures()) != 0 {
			t.Fatal("a cancelled call stored a value")
		}
		noFixtures(t, "answer", out)
	})
}

// What the user submitted after the call ended is checked like any value: the
// same trimming, and an empty value stores nothing.
func TestCancelledCallStoresWithTheSameValidation(t *testing.T) {
	for _, tc := range []struct {
		name, typed, want string
	}{
		{"trimmed", "  TESTSECRET_typed_value \n", "TESTSECRET_typed_value"},
		{"empty", "   ", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			w := newWorld(t)
			t.Chdir(w.outside)
			before := w.snapshot()
			b := newBlocking()
			b.st.typed = &tc.typed
			useBlocking(t, b)
			s := w.startMCP()
			s.send(requestCall(10, "A", ""))
			waitChan(t, b.st.opened, "the form")
			s.send(cancelCall(10))
			w.waitCancelRefusal(t)
			close(b.st.release)
			turnFree(t)
			out, errs := s.finish()
			if tc.want == "" {
				if w.snapshot() != before || len(w.captures()) != 0 {
					t.Fatal("an empty value was stored")
				}
			} else if got := w.value("A"); got != tc.want {
				t.Fatalf("stored %d bytes, want the trimmed value", len(got))
			}
			noFixtures(t, "mcp output", out+errs)
			noFixtures(t, "audit log", w.auditText())
		})
	}
}
