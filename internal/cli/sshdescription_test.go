package cli

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"

	"golang.org/x/crypto/ssh"
)

// The description ssh-keygen and ssh-import give a private key is what
// `--force` may rewrite (sshAutoDescription). It is a regexp written apart
// from sshTypeText, so every type text the tool can produce must match it.
func TestEveryGeneratedSSHDescriptionIsRecognised(t *testing.T) {
	var pubs []ssh.PublicKey
	add := func(key any) {
		s, err := ssh.NewSignerFromKey(key)
		if err != nil {
			t.Fatal(err)
		}
		pubs = append(pubs, s.PublicKey())
	}
	add(skEd25519(t))
	add(skRSA(t, 2048))
	add(skRSA(t, 3072))
	for _, c := range []elliptic.Curve{elliptic.P256(), elliptic.P384(), elliptic.P521()} {
		k, err := ecdsa.GenerateKey(c, rand.Reader)
		if err != nil {
			t.Fatal(err)
		}
		add(k)
	}
	for _, pub := range pubs {
		d := "SSH private key (" + sshTypeText(pub) + ")"
		if !sshAutoDescription(d) {
			t.Errorf("%q is not recognised as a description this tool gives", d)
		}
	}
	// A description someone wrote is not one of ours.
	for _, d := range []string{"SSH private key (prod deploy)", "SSH private key (ed25519) of prod", "ssh private key (ed25519)", "SSH private key ()"} {
		if sshAutoDescription(d) {
			t.Errorf("%q was taken for an automatic description", d)
		}
	}
}
