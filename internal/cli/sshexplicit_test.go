package cli

import (
	"bytes"
	"crypto/x509"
	"encoding/pem"
	"os"
	"os/exec"
	"strings"
	"testing"

	"golang.org/x/crypto/ssh"

	"github.com/qbitdevz/qbit-vault/internal/exitcode"
)

// An EC key whose curve is written as a full domain, as macOS ssh-keygen
// (LibreSSL) writes a PKCS#8 key (odd/tasks/ssh-keys.md S2, L15). The keys are
// made with openssl at run time; the expected public key is read from the same
// key converted by openssl to a named curve.

type explicitKey struct {
	text []byte // the key file
	want string // SHA256 fingerprint of the public key
}

func openssl(t *testing.T, stdin []byte, args ...string) []byte {
	t.Helper()
	bin, err := exec.LookPath("openssl")
	if err != nil {
		t.Skip("openssl is not on PATH")
	}
	cmd := exec.Command(bin, args...)
	cmd.Stdin = bytes.NewReader(stdin)
	out, err := cmd.Output()
	if err != nil {
		t.Skipf("openssl %s: %v", strings.Join(args, " "), err)
	}
	return out
}

func makeExplicit(t *testing.T, curve string, pkcs8 bool) explicitKey {
	t.Helper()
	sec1 := openssl(t, nil, "ecparam", "-name", curve, "-param_enc", "explicit", "-genkey", "-noout")
	named := openssl(t, sec1, "ec", "-param_enc", "named_curve")
	blk, _ := pem.Decode(named)
	if blk == nil {
		t.Skip("openssl wrote no PEM block")
	}
	ref, err := x509.ParseECPrivateKey(blk.Bytes)
	if err != nil {
		t.Fatalf("the named-curve copy is not readable: %v", err)
	}
	pub, err := ssh.NewPublicKey(&ref.PublicKey)
	if err != nil {
		t.Fatal(err)
	}
	k := explicitKey{text: sec1, want: ssh.FingerprintSHA256(pub)}
	if pkcs8 {
		k.text = openssl(t, sec1, "pkcs8", "-topk8", "-nocrypt")
	}
	return k
}

var explicitCurves = []string{"prime256v1", "secp384r1", "secp521r1"}

func explicitLabel(curve string, pkcs8 bool) string {
	if pkcs8 {
		return curve + " pkcs8"
	}
	return curve + " sec1"
}

func TestParseECWithDomain(t *testing.T) {
	for _, curve := range explicitCurves {
		for _, pkcs8 := range []bool{true, false} {
			t.Run(explicitLabel(curve, pkcs8), func(t *testing.T) {
				k := makeExplicit(t, curve, pkcs8)
				// The standard path refuses it (why the fallback exists).
				if _, err := ssh.ParseRawPrivateKey(k.text); err == nil {
					t.Skip("the standard parser reads this key; no fallback needed")
				}
				key, err := parseECWithDomain(k.text)
				if err != nil {
					t.Fatalf("parseECWithDomain: %v", err)
				}
				pub, err := ssh.NewPublicKey(&key.PublicKey)
				if err != nil || ssh.FingerprintSHA256(pub) != k.want {
					t.Fatalf("wrong public key (err=%v)", err)
				}
			})
		}
	}
}

func TestParseECWithDomainRefuses(t *testing.T) {
	good := makeExplicit(t, "prime256v1", true)
	blk, _ := pem.Decode(good.text)
	// A public point that is not the one of the private scalar: the last byte
	// of the DER is the last byte of the public key.
	bad := append([]byte(nil), blk.Bytes...)
	bad[len(bad)-1] ^= 1
	other := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: bad})
	// A curve that is not P-256/384/521, with explicit parameters.
	k1 := openssl(t, nil, "ecparam", "-name", "secp256k1", "-param_enc", "explicit", "-genkey", "-noout")
	k1p8 := openssl(t, k1, "pkcs8", "-topk8", "-nocrypt")
	for _, tt := range []struct {
		label string
		in    []byte
	}{
		{"public point does not match", other},
		{"other curve pkcs8", k1p8},
		{"other curve sec1", k1},
		{"not a key block", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: blk.Bytes})},
		{"truncated", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: blk.Bytes[:len(blk.Bytes)/2]})},
		{"no pem", []byte("hello")},
	} {
		t.Run(tt.label, func(t *testing.T) {
			key, err := parseECWithDomain(tt.in)
			if err == nil || key != nil {
				t.Fatalf("accepted: key=%v err=%v", key != nil, err)
			}
			if strings.Contains(err.Error(), "BEGIN") {
				t.Fatalf("the error carries key text: %v", err)
			}
		})
	}
}

func TestSSHImportReadsExplicitParameterECKeys(t *testing.T) {
	for _, curve := range explicitCurves {
		for _, pkcs8 := range []bool{true, false} {
			t.Run(explicitLabel(curve, pkcs8), func(t *testing.T) {
				k := makeExplicit(t, curve, pkcs8)
				file := skWrite(t, "k", k.text)
				w := newWorld(t)
				code, out, errs := w.run("", "--json", "ssh-import", skName, "--file", file, "--yes")
				if code != exitcode.OK || errs != "" || !strings.Contains(out, `"fingerprint":"`+k.want+`"`) {
					t.Fatalf("code=%d out=%q err=%q", code, out, errs)
				}
				// The stored key is the OpenSSH form of the same key.
				stored, err := ssh.ParseRawPrivateKey([]byte(w.value(skName) + "\n"))
				if err != nil {
					t.Fatalf("stored key: %v", err)
				}
				signer, err := ssh.NewSignerFromKey(stored)
				if err != nil || ssh.FingerprintSHA256(signer.PublicKey()) != k.want {
					t.Fatalf("stored key is not the original (err=%v)", err)
				}
			})
		}
	}
}

func TestSSHImportRefusesAnExplicitCurveItDoesNotKnow(t *testing.T) {
	k1 := openssl(t, nil, "ecparam", "-name", "secp256k1", "-param_enc", "explicit", "-genkey", "-noout")
	file := skWrite(t, "k", openssl(t, k1, "pkcs8", "-topk8", "-nocrypt"))
	w := newWorld(t)
	code, out, errs := w.run("", "ssh-import", skName, "--file", file, "--yes")
	if code != exitcode.Usage || !strings.Contains(errs, file+" is not an SSH private key") || strings.Contains(out+errs, "PRIVATE KEY-----") {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	if _, err := os.Stat(file); err != nil {
		t.Fatalf("the file is gone: %v", err)
	}
}
