package prompt

import (
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/prompt/i18n"
)

// The SAVE form lists no similar stored names: the pick question of `request`
// (odd/tasks/agent-guidance.md S3) replaced that line.
func TestHeaderOfAPlainRequestIsUnchanged(t *testing.T) {
	req := SecretRequest{Name: "A", Reason: "deploy", Host: "pi", Session: "pi:abcd1234"}
	want := "QBit Vault: secret request\n" +
		"  Who:      Pi (session abcd1234)\n" +
		"  Secret:   A\n" +
		"  Why:      deploy\n" +
		"  Saved in: all projects\n" +
		"  Value:    new\n"
	if h := HeaderIn(i18n.En, req); h != want {
		t.Fatalf("header changed:\n%s", h)
	}
}
