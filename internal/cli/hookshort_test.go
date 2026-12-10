package cli

import (
	"encoding/base64"
	"encoding/json"
	"fmt"
	"testing"
	"time"

	"github.com/qbitdevz/qbit-vault/internal/vault"
)

// Issue #87: the user-prompt hook matches a stored value shorter than
// redact.ShortLen only as a whole word; output redaction and the pre-write
// guard keep matching it as a substring.

const shortAdmin = "admin" // 5 bytes: too short for a TESTSECRET_ fixture

func shortWorld(t *testing.T) *world {
	t.Helper()
	w := hookWorld(t)
	w.setSecret("PANEL_USER", shortAdmin)
	w.grantTo("claude:abcd1234", "PANEL_USER", "session")
	return w
}

func userPrompt(w *world, p string) (int, string, string) {
	ev, _ := json.Marshal(map[string]any{"hook_event_name": "UserPromptSubmit", "prompt": p})
	return w.run(string(ev), "hook", "user-prompt")
}

func TestHookUserPromptShortValueMatchesOnlyWholeWords(t *testing.T) {
	w := shortWorld(t)
	allow := []string{
		"¿cómo creo un usuario administrador?",
		"superadmins",
		"administrador",
		"admin_panel",
		"admin1",
		"1admin",
		"adminñ",
		"ñadmin",
		"Admin is not the stored case",
		"admi", // a cut value is not a match either
	}
	for _, p := range allow {
		if code, out, errs := userPrompt(w, p); code != 0 || errs != "" || out != "" {
			t.Errorf("allow %q: code=%d out=%q err=%q", p, code, out, errs)
		}
	}
	block := []string{
		"the user is admin.",
		"admin",
		"user=admin&x",
		"`admin`",
		"¿admin?",
		"él:admin",
		"line one\nadmin\nline three",
		"basic " + base64.StdEncoding.EncodeToString([]byte(shortAdmin)),
		// An escape before or after the value is punctuation, not a word:
		// pasted JSON, a query string, a percent-encoded value.
		`{"k":"line\nadmin"}`,
		`{"k":"\u00e9admin"}`,
		`{"k":"admin\tx"}`,
		"q=hello%20admin",
		"pw%3Aadmin&x",
	}
	for _, p := range block {
		code, out, errs := userPrompt(w, p)
		if code != 0 || errs != "" || out != fmt.Sprintf(wantHookBlockIdentFmt, "PANEL_USER") {
			t.Errorf("block %q: code=%d out=%q err=%q", p, code, out, errs)
		}
		noFixtures(t, "hook output", out+errs)
	}
}

func TestHookUserPromptShortValueWithoutGrantNeverBlocks(t *testing.T) {
	w := hookWorld(t)
	w.setSecret("PANEL_USER", shortAdmin)
	for _, p := range []string{"admin", "the user is admin."} {
		if code, out, errs := userPrompt(w, p); code != 0 || errs != "" || out != "" {
			t.Errorf("%q: code=%d out=%q err=%q", p, code, out, errs)
		}
	}
}

func TestHookUserPromptLongValueStillMatchesInsideAWord(t *testing.T) {
	w := shortWorld(t)
	for _, p := range []string{"xx" + hkA + "yy", "pre" + hkA, hkA + "post"} {
		code, out, errs := userPrompt(w, p)
		if code != 0 || errs != "" || out != fmt.Sprintf(wantHookBlockFmt, "API_KEY") {
			t.Errorf("%q: code=%d out=%q err=%q", p, code, out, errs)
		}
	}
	// A long value and a short one in the same prompt: both name only the standalone one.
	code, out, errs := userPrompt(w, "administrador "+hkA)
	if code != 0 || errs != "" || out != fmt.Sprintf(wantHookBlockFmt, "API_KEY") {
		t.Errorf("mixed: code=%d out=%q err=%q", code, out, errs)
	}
}

// S3: the post hooks and the pre-write guard keep matching a short granted
// value as a substring, inside a word or alone.
func TestHookShortValueSubstringBehaviorUnchangedOutsideThePrompt(t *testing.T) {
	w := shortWorld(t)
	for _, c := range []struct{ in, want string }{
		{"administrador", "[REDACTED:PANEL_USER]istrador"},
		{"superadmins", "super[REDACTED:PANEL_USER]s"},
		{"user=admin;x", "user=[REDACTED:PANEL_USER];x"},
	} {
		code, out, errs := w.run(postBashEvent(t, c.in), "hook", "post-bash")
		if code != 0 || errs != "" || out != postBashWant(t, c.want, 1) {
			t.Errorf("post-bash %q: code=%d out=%q err=%q", c.in, code, out, errs)
		}
		ev, _ := json.Marshal(map[string]any{
			"hook_event_name": "PostToolUse", "tool_name": "Read",
			"tool_input":    map[string]any{"file_path": "/p/x"},
			"tool_response": map[string]any{"type": "text", "file": map[string]any{"filePath": "/p/x", "content": c.in, "numLines": 1}},
		})
		wantRead, _ := json.Marshal(c.want)
		code, out, errs = w.run(string(ev), "hook", "post-read")
		want := `{"hookSpecificOutput":{"hookEventName":"PostToolUse","additionalContext":"qbit-vault redacted 1 occurrence(s) of stored secrets","updatedToolOutput":{"file":{"content":` + string(wantRead) + `,"filePath":"/p/x","numLines":1},"type":"text"}}}` + "\n"
		if code != 0 || errs != "" || out != want {
			t.Errorf("post-read %q: code=%d out=%q err=%q", c.in, code, out, errs)
		}
		code, out, errs = w.run(preWriteEvent(t, "Write", map[string]any{"file_path": "/p/x", "content": c.in}), "hook", "pre-write")
		if code != 0 || errs != "" || out != wantDeny(fmt.Sprintf(wantWriteOne, "PANEL_USER")) {
			t.Errorf("pre-write %q: code=%d out=%q err=%q", c.in, code, out, errs)
		}
	}
}

// S2: a previous value blocks a prompt while recoverable and never after
// previous_until.
func TestHookUserPromptExpiredPreviousValueNoLongerBlocks(t *testing.T) {
	set := pinVault(t)
	w := newExecWorld(t)
	w.setSecret("A", pvOld, "--global")
	w.setSecret("A", pvNew, "--global")

	block := fmt.Sprintf(wantHookBlockFmt, "A")
	for _, at := range []time.Time{pvT0, pvT0.Add(vaultRetentionMinusHour())} {
		set(at)
		if code, out, errs := userPrompt(w, "old: "+pvOld); code != 0 || errs != "" || out != block {
			t.Fatalf("at %s previous: code=%d out=%q err=%q", at, code, out, errs)
		}
	}
	set(pvT0.Add(vaultRetentionMinusHour() + 2*time.Hour))
	if code, out, errs := userPrompt(w, "old: "+pvOld); code != 0 || errs != "" || out != "" {
		t.Fatalf("expired previous: code=%d out=%q err=%q", code, out, errs)
	}
	// The expired value is not redacted from output either; the current one is.
	if code, out, errs := w.run(postBashEvent(t, pvOld), "hook", "post-bash"); code != 0 || errs != "" || out != "" {
		t.Fatalf("post-bash expired previous: code=%d out=%q err=%q", code, out, errs)
	}
	if code, out, errs := userPrompt(w, "new: "+pvNew); code != 0 || errs != "" || out != block {
		t.Fatalf("current value: code=%d out=%q err=%q", code, out, errs)
	}
}

// vaultRetentionMinusHour is one hour short of the previous-value window.
func vaultRetentionMinusHour() time.Duration { return vault.PreviousRetention - time.Hour }
