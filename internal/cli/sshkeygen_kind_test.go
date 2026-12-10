package cli

import "testing"

// Integration of identifier-entries S6 (default kind by name) and ssh-keygen S1:
// ssh-keygen sets its kinds explicitly, so a name whose last token is an
// identifier suffix (HOST) still stores the private key as secret.
func TestSSHKeygenKindsIgnoreTheNameDefault(t *testing.T) {
	w := newWorld(t)
	w.mustRun("", "ssh-keygen", "SSH_PROD_HOST")
	if k, _ := w.kindOf("SSH_PROD_HOST"); k != "secret" {
		t.Fatalf("private key kind = %q, want secret", k)
	}
	if k, _ := w.kindOf("SSH_PROD_HOST_PUB"); k != "text" {
		t.Fatalf("public key kind = %q, want text", k)
	}
}
