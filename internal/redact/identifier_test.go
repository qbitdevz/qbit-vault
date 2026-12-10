package redact

import (
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/secret"
)

func TestIdentifierLike(t *testing.T) {
	for _, c := range []struct {
		name string
		n    int
		want bool
	}{
		{"SSH_USER", 40, true},
		{"USER", 40, true},
		{"DB_USERNAME", 40, true},
		{"A_LOGIN", 40, true},
		{"A_EMAIL", 40, true},
		{"A_EMAILS", 40, true},
		{"A_URL", 40, true},
		{"A_URI", 40, true},
		{"A_HOST", 40, true},
		{"A_HOSTNAME", 40, true},
		{"A_DOMAIN", 40, true},
		{"A_PORT", 40, true},
		{"A_ID", 40, true},
		{"A_ACCOUNT", 40, true},
		{"A_REGION", 40, true},
		{"A_ENDPOINT", 40, true},
		{"PIN", 7, true},      // shorter than 8 bytes
		{"PIN", 8, false},     // 8 bytes is not short
		{"API_KEY", 7, false}, // a credential name, however short (T6)
		{"API_KEY", 8, false}, // 8 bytes is not short
		{"API_KEY", 40, false},
		{"USER_TOKEN", 40, false}, // only the last token counts
		{"HOSTING", 40, false},    // a token, not a suffix
		{"SSHUSER", 40, false},    // no underscore: one token, not USER
		{"USER_", 40, false},
		{"", 40, false},
	} {
		if got := IdentifierLike(c.name, c.n); got != c.want {
			t.Errorf("IdentifierLike(%q, %d) = %v, want %v", c.name, c.n, got, c.want)
		}
	}
}

func TestRedactorKeepsTheIdentifierVerdictPerName(t *testing.T) {
	r, err := New([]secret.Secret{
		secret.New("SSH_USER", []byte("TESTSECRET_user_0123456789")),
		secret.New("API_KEY", []byte("TESTSECRET_key_0123456789")),
		secret.New("PIN", []byte("pin42")),
		secret.New("MIXED", []byte("pin42")),
		secret.New("MIXED", []byte("TESTSECRET_mixed_0123456789")),
	})
	if err != nil {
		t.Fatal(err)
	}
	for name, want := range map[string]bool{"SSH_USER": true, "API_KEY": false, "PIN": true, "MIXED": false, "UNKNOWN_USER": false} {
		if got := r.LooksLikeIdentifier(name); got != want {
			t.Errorf("LooksLikeIdentifier(%q) = %v, want %v", name, got, want)
		}
	}
	r.Wipe()
	if !r.LooksLikeIdentifier("SSH_USER") {
		t.Error("the verdict is a name and a bool: it survives Wipe")
	}
	if (*Redactor)(nil).LooksLikeIdentifier("SSH_USER") {
		t.Error("nil redactor")
	}
}

// IdentifierName is the name half of IdentifierLike: it needs no value, so a
// short or long value never changes the answer.
func TestIdentifierNameIgnoresTheValue(t *testing.T) {
	for _, c := range []struct {
		name string
		want bool
	}{
		{"SSH_USER", true}, {"APP_URL", true}, {"AWS_REGION", true}, {"USER", true},
		{"API_KEY", false}, {"USER_TOKEN", false}, {"HOSTING", false}, {"SSHUSER", false}, {"", false},
	} {
		if got := IdentifierName(c.name); got != c.want {
			t.Errorf("IdentifierName(%q) = %v, want %v", c.name, got, c.want)
		}
		if got := IdentifierLike(c.name, 40); got != c.want {
			t.Errorf("IdentifierLike(%q, 40) = %v, want %v", c.name, got, c.want)
		}
	}
}
