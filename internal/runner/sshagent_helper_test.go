package runner

import (
	"crypto/ed25519"
	"crypto/rand"
	"fmt"
	"net"
	"os"
	"time"

	"golang.org/x/crypto/ssh"
	"golang.org/x/crypto/ssh/agent"
)

// agentChild is the child of the SSH agent tests: it talks to the agent at
// $SSH_AUTH_SOCK like ssh does and prints one line per observation, never a
// key. With arg "hold" it then stays alive until it is killed.
func agentChild(arg string) {
	sock := os.Getenv("SSH_AUTH_SOCK")
	fmt.Println("SOCK", sock)
	conn, err := net.Dial("unix", sock)
	if err != nil {
		fmt.Println("DIAL-ERROR")
		os.Exit(3)
	}
	defer conn.Close()
	c := agent.NewClient(conn)
	keys, err := c.List()
	if err != nil {
		fmt.Println("LIST-ERROR")
		os.Exit(3)
	}
	fmt.Println("KEYS", len(keys))
	for _, k := range keys {
		fmt.Println("KEY", k.Type(), k.Comment)
		pub, err := ssh.ParsePublicKey(k.Blob)
		if err != nil {
			fmt.Println("PARSE-ERROR")
			continue
		}
		data := []byte("sign me")
		sig, err := c.Sign(pub, data)
		switch {
		case err != nil:
			fmt.Println("SIGN-ERROR", k.Comment)
		case pub.Verify(data, sig) != nil:
			fmt.Println("VERIFY-FAILED", k.Comment)
		default:
			fmt.Println("SIGN-OK", k.Comment, sig.Format)
		}
		if pub.Type() == ssh.KeyAlgoRSA {
			for _, f := range []agent.SignatureFlags{agent.SignatureFlagRsaSha256, agent.SignatureFlagRsaSha512} {
				sig, err := c.SignWithFlags(pub, data, f)
				if err != nil || pub.Verify(data, sig) != nil {
					fmt.Println("RSA-FLAGS-ERROR", f)
					continue
				}
				fmt.Println("RSA-FLAGS-OK", sig.Format)
			}
		}
	}
	// Everything but list and sign is refused.
	_, other, _ := ed25519Key()
	refused := map[string]error{
		"ADD":       c.Add(agent.AddedKey{PrivateKey: other}),
		"REMOVEALL": c.RemoveAll(),
		"LOCK":      c.Lock([]byte("x")),
		"UNLOCK":    c.Unlock([]byte("x")),
	}
	if len(keys) > 0 {
		pub, _ := ssh.ParsePublicKey(keys[0].Blob)
		refused["REMOVE"] = c.Remove(pub)
	}
	_, refused["EXTENSION"] = c.Extension("query@openssh.com", nil)
	_, refused["SIGNUNKNOWN"] = c.Sign(unknownPub(), []byte("x"))
	for _, n := range []string{"ADD", "REMOVE", "REMOVEALL", "LOCK", "UNLOCK", "EXTENSION", "SIGNUNKNOWN"} {
		if err, ok := refused[n]; !ok {
			continue
		} else if err == nil {
			fmt.Println(n, "ALLOWED")
		} else {
			fmt.Println(n, "REFUSED")
		}
	}
	// The key list is unchanged after the refused changes.
	if after, err := c.List(); err != nil || len(after) != len(keys) {
		fmt.Println("LIST-CHANGED")
	}
	if arg == "hold" {
		time.Sleep(time.Minute)
	}
}

func unknownPub() ssh.PublicKey {
	pub, _, _ := ed25519Key()
	return pub
}

// ed25519Key makes a throwaway key pair.
func ed25519Key() (ssh.PublicKey, ed25519.PrivateKey, error) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	sp, err := ssh.NewPublicKey(pub)
	return sp, priv, err
}
