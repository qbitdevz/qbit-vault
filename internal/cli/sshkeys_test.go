package cli

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"
)

// Fixtures of the ssh-import, ssh-list and ssh-export tests (odd/tasks/ssh-keys.md
// S2-S4): private keys in every format the importer reads, written to files
// outside the vault home. The PEM headers come from pem.EncodeToMemory, so no
// source line carries a private key header that prompt guards block.

// skFile is a key fixture: the file's text and what a correct import stores.
type skFile struct {
	path        string
	text        string // the file's content, never to appear in any output
	fingerprint string // SHA256:... of the public key
	pub         string // the public key line without a comment
	typ         string // the type text used in the description (ed25519, rsa-2048, ...)
}

func skFingerprint(t *testing.T, key crypto.PrivateKey) (fp, pub string) {
	t.Helper()
	signer, err := ssh.NewSignerFromKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return ssh.FingerprintSHA256(signer.PublicKey()), strings.TrimSpace(string(ssh.MarshalAuthorizedKey(signer.PublicKey())))
}

// skWrite writes data as a 0600 file of a fresh directory and returns its path.
func skWrite(t *testing.T, name string, data []byte) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(p, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func skFixture(t *testing.T, name, typ string, key crypto.PrivateKey, pemBytes []byte) skFile {
	t.Helper()
	fp, pub := skFingerprint(t, key)
	return skFile{path: skWrite(t, name, pemBytes), text: string(pemBytes), fingerprint: fp, pub: pub, typ: typ}
}

func skEd25519(t *testing.T) ed25519.PrivateKey {
	t.Helper()
	_, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return priv
}

func skRSA(t *testing.T, bits int) *rsa.PrivateKey {
	t.Helper()
	k, err := rsa.GenerateKey(rand.Reader, bits)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

func skECDSA(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	k, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return k
}

// skOpenSSH is the OpenSSH format, with pass when it is not empty.
func skOpenSSH(t *testing.T, key crypto.PrivateKey, comment, pass string) []byte {
	t.Helper()
	var (
		block *pem.Block
		err   error
	)
	if pass == "" {
		block, err = ssh.MarshalPrivateKey(key, comment)
	} else {
		block, err = ssh.MarshalPrivateKeyWithPassphrase(key, comment, []byte(pass))
	}
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(block)
}

func skPEM(typ string, der []byte) []byte {
	return pem.EncodeToMemory(&pem.Block{Type: typ, Bytes: der})
}

func skPKCS8(t *testing.T, key crypto.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	return skPEM("PRIVATE KEY", der)
}

// skAll builds the file of every format the importer reads, keyed by a label.
func skAll(t *testing.T) map[string]skFile {
	t.Helper()
	ed, rk, ec := skEd25519(t), skRSA(t, 2048), skECDSA(t)
	ecDER, err := x509.MarshalECPrivateKey(ec)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]skFile{
		"openssh ed25519": skFixture(t, "id_ed25519", "ed25519", ed, skOpenSSH(t, ed, "me@laptop", "")),
		"openssh rsa":     skFixture(t, "id_rsa", "rsa-2048", rk, skOpenSSH(t, rk, "", "")),
		"openssh ecdsa":   skFixture(t, "id_ecdsa", "ecdsa-nistp256", ec, skOpenSSH(t, ec, "", "")),
		"pkcs8 ed25519":   skFixture(t, "ed.pem", "ed25519", ed, skPKCS8(t, ed)),
		"pkcs8 rsa":       skFixture(t, "rsa8.pem", "rsa-2048", rk, skPKCS8(t, rk)),
		"pkcs8 ecdsa":     skFixture(t, "ec8.pem", "ecdsa-nistp256", ec, skPKCS8(t, ec)),
		"pkcs1 rsa":       skFixture(t, "rsa1.pem", "rsa-2048", rk, skPEM("RSA PRIVATE KEY", x509.MarshalPKCS1PrivateKey(rk))),
		"sec1 ecdsa":      skFixture(t, "ec1.pem", "ecdsa-nistp256", ec, skPEM("EC PRIVATE KEY", ecDER)),
	}
}

// skBody is the base64 lines of a PEM text: what a leak would carry.
func skBody(t *testing.T, text string) []string {
	t.Helper()
	var lines []string
	for _, l := range strings.Split(strings.TrimSpace(text), "\n") {
		if !strings.HasPrefix(l, "-----") && len(l) >= 20 {
			lines = append(lines, l)
		}
	}
	if len(lines) == 0 {
		t.Fatal("not a PEM private key")
	}
	return lines
}

// skNew is a fresh Ed25519 key in an OpenSSH file.
func skNew(t *testing.T) skFile {
	t.Helper()
	ed := skEd25519(t)
	return skFixture(t, "id_ed25519", "ed25519", ed, skOpenSSH(t, ed, "me@laptop", ""))
}

// noKeyText fails when s holds a line of the private key text; it never prints
// s. A line that is part of the public key (a private key file embeds it) is not
// secret and is skipped: pub is the public key line.
func noKeyText(t *testing.T, what, text, s string, pub ...string) {
	t.Helper()
next:
	for _, l := range skBody(t, text) {
		for _, p := range pub {
			if strings.Contains(p, l) {
				continue next
			}
		}
		if strings.Contains(s, l) {
			t.Fatalf("a private key line reached %s", what)
		}
	}
}
