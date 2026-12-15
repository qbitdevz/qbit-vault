package cli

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

// agentChildMain is the child of the SSH agent tests: it talks to the agent at
// $SSH_AUTH_SOCK the way ssh does and prints one line per observation, never a
// key. In "agent-hold" mode arg is a file that gets the socket path, and the
// child then waits until it is killed.
func agentChildMain(mode, arg string) {
	sock := os.Getenv("SSH_AUTH_SOCK")
	if mode == "agent-hold" {
		_ = os.WriteFile(arg, []byte(sock), 0o600)
	} else {
		fmt.Println("SOCK", sock)
	}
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
		pub, err := ssh.ParsePublicKey(k.Blob)
		if err != nil {
			fmt.Println("PARSE-ERROR")
			continue
		}
		fmt.Println("KEY", k.Type(), k.Comment)
		data := []byte("sign me")
		sig, err := c.Sign(pub, data)
		switch {
		case err != nil:
			fmt.Println("SIGN-ERROR", k.Comment)
		case pub.Verify(data, sig) != nil:
			fmt.Println("VERIFY-FAILED", k.Comment)
		default:
			fmt.Println("SIGN-OK", k.Comment)
		}
	}
	if mode == "agent-hold" {
		time.Sleep(time.Minute)
		return
	}
	// Everything but list and sign is refused.
	other, priv, _ := ed25519.GenerateKey(rand.Reader)
	otherPub, _ := ssh.NewPublicKey(other)
	_, ext := c.Extension("query@openssh.com", nil)
	for n, err := range map[string]error{
		"ADD":       c.Add(agent.AddedKey{PrivateKey: priv}),
		"REMOVE":    c.Remove(otherPub),
		"REMOVEALL": c.RemoveAll(),
		"LOCK":      c.Lock([]byte("x")),
		"UNLOCK":    c.Unlock([]byte("x")),
		"EXTENSION": ext,
	} {
		if err == nil {
			fmt.Println(n, "ALLOWED")
		} else {
			fmt.Println(n, "REFUSED")
		}
	}
	if after, err := c.List(); err != nil || len(after) != len(keys) {
		fmt.Println("LIST-CHANGED")
	}
}
