package prompt

import (
	"strings"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/prompt/i18n"
)

// zenity's --entry dialog reads its --text as a label with mnemonics: a single
// "_" marks the next letter as the keyboard shortcut and is not shown, so
// OPENAI_API_KEY read as OPENAIAPIKEY. The text of an entry doubles every "_";
// the other dialogs (question, list) do not use mnemonics and keep it as is.
func TestZenityEntryKeepsUnderscoresInNames(t *testing.T) {
	d := secretDialog(i18n.En, SecretRequest{Name: "OPENAI_API_KEY", Reason: "run the eval_script", Host: "claude", Session: "claude:abcd1234"})
	args := zenityTool{}.build("zenity", d).Args
	var text string
	for _, a := range args {
		if strings.HasPrefix(a, "--text=") {
			text = strings.TrimPrefix(a, "--text=")
		}
	}
	if !strings.Contains(text, "OPENAI__API__KEY") || !strings.Contains(text, "eval__script") {
		t.Fatalf("entry text does not double the underscores: %q", text)
	}
	if strings.Contains(strings.ReplaceAll(text, "__", ""), "_") {
		t.Fatalf("a single underscore is left in the entry text: %q", text)
	}
	// A yes/no question shows its text as is.
	q := zenityTool{}.build("zenity", confirmDialog(i18n.En, "Grant OPENAI_API_KEY?")).Args
	for _, a := range q {
		if strings.HasPrefix(a, "--text=") && !strings.Contains(a, "OPENAI_API_KEY") || strings.Contains(a, "OPENAI__API") {
			t.Fatalf("question text changed: %q", a)
		}
	}
}
