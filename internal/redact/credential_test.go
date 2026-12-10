package redact

import "testing"

// T6 (odd/tasks/identifier-entries.md S4): a name that says it holds a
// credential, or a value that carries one, never looks like an identifier.

func TestCredentialNameWinsOverTheIdentifierSuffix(t *testing.T) {
	for _, c := range []struct {
		name string
		want bool
	}{
		{"SLACK_WEBHOOK_URL", true},
		{"API_KEY_ID", true},
		{"DEPLOY_HOST_KEY", true},
		{"GITHUB_TOKEN", true},
		{"DB_PASSWORD_URL", true},
		{"SMTP_PASS_USER", true},
		{"OPENAI_APIKEY", true},
		{"ADMIN_PWD", true},
		{"APP_SECRET_ID", true},
		{"SSH_USER", false},
		{"DB_HOST", false},
		{"DATABASE_URL", false},
		{"KEYCLOAK_URL", false}, // tokens are whole: KEYCLOAK is not KEY
		{"PASSPORT_ID", false},
	} {
		if got := CredentialName(c.name); got != c.want {
			t.Errorf("CredentialName(%q) = %v, want %v", c.name, got, c.want)
		}
		if c.want && (IdentifierName(c.name) || IdentifierLike(c.name, 40) || IdentifierLike(c.name, 3)) {
			t.Errorf("%s is a credential name but looks like an identifier", c.name)
		}
	}
}

func TestCredentialValueSeesPasswordsAndTokensInURLs(t *testing.T) {
	for _, c := range []struct {
		value string
		want  bool
	}{
		{"postgres://admin:TESTSECRET_pw@db.example/app", true},
		{"https://user:TESTSECRET_p@h.example/x", true},
		{"https://h.example/x?access_token=TESTSECRET_t", true},
		{"https://h.example/x?a=1&API_KEY=TESTSECRET_k", true},
		{"https://h.example/x?sig=TESTSECRET_s", true},
		{"https://h.example/x?X-Amz-Signature=abc", true},
		{"https://h.example/x?client_secret=abc", true},
		{"https://h.example/x?auth=abc", true},
		{"https://h.example/x?credential=abc", true},
		{"redis://:TESTSECRET_pw@cache:6379/0", true},
		{"postgres://db.example/app", false},
		{"postgres://admin@db.example/app", false}, // a user name and no password
		{"https://h.example/x?page=2&lang=es", false},
		{"https://dokploy.example.com", false},
		{"admin", false},
		{"db.example.com:5432", false},
		{"", false},
	} {
		if got := CredentialValue([]byte(c.value)); got != c.want {
			t.Errorf("CredentialValue(%q) = %v, want %v", c.value, got, c.want)
		}
	}
}

func TestIdentifierValueNeedsBothANameOrShortValueAndNoCredential(t *testing.T) {
	for _, c := range []struct {
		name, value string
		want        bool
	}{
		{"DATABASE_URL", "postgres://db.example/app", true},
		{"DATABASE_URL", "postgres://admin:TESTSECRET_pw@db.example/app", false},
		{"API_URL", "https://h.example/x?access_token=TESTSECRET_t", false},
		{"SSH_USER", "deploy", true},
		{"PIN", "4821", true},
		{"API_KEY", "abc", false},
		{"SLACK_WEBHOOK_URL", "https://hooks.example/TESTSECRET_x", false},
		{"NOTES", "a long value that is not an identifier", false},
	} {
		if got := IdentifierValue(c.name, []byte(c.value)); got != c.want {
			t.Errorf("IdentifierValue(%q, %q) = %v, want %v", c.name, c.value, got, c.want)
		}
	}
}

// A credential URL that url.Parse cannot read, an opaque URL with user info,
// a second line, a fragment parameter or a key=value connection string with a
// password is still a credential (independent verifier of T6).
func TestCredentialValueOddURLsAndConnectionStrings(t *testing.T) {
	for _, v := range []string{
		"postgres://app:p#ss@db/x",
		"postgres://app:p/ss@db/x",
		"postgres://app:p%zz@db/x",
		"postgres://app:p?w@db/x",
		"jdbc:mysql://app:pw@db/x",
		"https://h.example.com/?page=1\nhttps://other.example.com/",
		"https://h.example.com/cb#access_token=t",
		"host=db user=app password=TESTSECRET_x dbname=app",
		"Server=db;Database=app;User Id=app;Password=TESTSECRET_x;",
		"https://h.example.com/x?Api%2DKey=k",
	} {
		if !CredentialValue([]byte(v)) {
			t.Errorf("CredentialValue(%q) = false, want true", v)
		}
		if IdentifierValue("DATABASE_URL", []byte(v)) {
			t.Errorf("IdentifierValue(DATABASE_URL, %q) = true", v)
		}
	}
	for _, v := range []string{"https://h.example.com/a/b?lang=es#section-2", "db.example.com", "https://h.example.com:8443/app"} {
		if CredentialValue([]byte(v)) {
			t.Errorf("CredentialValue(%q) = true, want false", v)
		}
	}
}

func TestCredentialNamePlurals(t *testing.T) {
	for _, n := range []string{"SECRETS_URL", "KEYS_URL", "WEBHOOKS_URL", "TOKENS_URL", "PASSWORDS_URL", "CREDENTIALS_URL", "APP_CREDENTIAL_ID"} {
		if !CredentialName(n) || IdentifierName(n) {
			t.Errorf("%s: CredentialName=%v IdentifierName=%v", n, CredentialName(n), IdentifierName(n))
		}
	}
}

// A DSN without a scheme that carries a password (Go MySQL style) is a
// credential too; a plain host:port or an email is not.
func TestCredentialValueSchemelessDSN(t *testing.T) {
	for _, c := range []struct {
		v    string
		want bool
	}{
		{"app:TESTSECRET_pw@tcp(db.example:3306)/app", true},
		{"app:TESTSECRET_pw@db.example/app", true},
		{"db.example.com:5432", false},
		{"ops@example.com", false},
		{"app@db.example", false},
	} {
		if got := CredentialValue([]byte(c.v)); got != c.want {
			t.Errorf("CredentialValue(%q) = %v, want %v", c.v, got, c.want)
		}
	}
}
