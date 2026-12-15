package cli

import (
	"strings"
	"testing"
)

// Review follow-ups of the --force description rules (odd/tasks/ssh-keys.md
// S1, S2): the description follows the new type only when it is exactly the
// one this tool gave an SSH key.

func TestSSHAutoDescription(t *testing.T) {
	for d, want := range map[string]bool{
		"SSH private key (ed25519)":        true,
		"SSH private key (rsa-2048)":       true,
		"SSH private key (rsa-4096)":       true,
		"SSH private key (ecdsa-nistp256)": true,
		"SSH private key (ecdsa-nistp384)": true,
		"SSH private key (ecdsa-nistp521)": true,
		"SSH private key (prod deploy)":    false, // written by the user
		"SSH private key (rsa-)":           false,
		"SSH private key (rsa-20x8)":       false,
		"SSH private key (ed25519) of me":  false,
		"my SSH private key (ed25519)":     false,
		"SSH private key (ed25519))":       false,
		"SSH private key ()":               false,
		"":                                 false,
		"SSH public key of X_KEY":          false,
	} {
		if got := sshAutoDescription(d); got != want {
			t.Errorf("sshAutoDescription(%q) = %v, want %v", d, got, want)
		}
	}
}

func TestSSHForceKeepsADescriptionThatOnlyLooksLikeOurs(t *testing.T) {
	desc := func(w *world, name string) string { _, d := w.kindOf(name); return d }
	t.Run("an SSH key whose description the user wrote", func(t *testing.T) {
		w := newWorld(t)
		w.mustRun("", "ssh-keygen", skName)
		w.mustRun("", "edit", skName, "--description", "SSH private key (prod deploy)")
		withBackend(t, answers())
		w.mustRun("", "ssh-import", skName, "--file", skAll(t)["pkcs1 rsa"].path, "--force", "--yes")
		if d := desc(w, skName); d != "SSH private key (prod deploy)" {
			t.Fatalf("description = %q", d)
		}
	})
	t.Run("a record that is not an SSH key, whatever it says", func(t *testing.T) {
		w := newWorld(t)
		w.mustRun(fxVal+"\n", "set", skName, "--stdin", "--description", "SSH private key (ed25519)")
		withBackend(t, answers())
		w.mustRun("", "ssh-import", skName, "--file", skAll(t)["pkcs1 rsa"].path, "--force", "--yes")
		if d := desc(w, skName); d != "SSH private key (ed25519)" {
			t.Fatalf("description = %q", d)
		}
	})
}

// The previous value of a replaced key survives the redescribe callback (it
// gets a copy of the record and wipes it): after --force the way back works
// whether or not the description changed.
func TestSSHForceKeepsThePreviousValueForARevert(t *testing.T) {
	for name, custom := range map[string]string{"auto description": "", "custom description": "prod deploy key"} {
		t.Run(name, func(t *testing.T) {
			pinVault(t)
			w := newWorld(t)
			asTerminal(t, true)
			w.mustRun("", "ssh-keygen", skName)
			if custom != "" {
				w.mustRun("", "edit", skName, "--description", custom)
			}
			old, oldPub := w.value(skName), w.value(skPub)
			withBackend(t, answers())
			w.mustRun("", "ssh-import", skName, "--file", skAll(t)["pkcs1 rsa"].path, "--force", "--yes")
			if w.value(skName) == old {
				t.Fatal("the key was not replaced")
			}
			if v, ok := w.previous(skName); !ok || v != old {
				t.Fatalf("previous of the key: ok=%v same=%v", ok, v == old)
			}
			if v, ok := w.previous(skPub); !ok || v != oldPub {
				t.Fatalf("previous of the public key: ok=%v", ok)
			}
			w.mustRun("", "revert", skName, "--yes")
			if w.value(skName) != old {
				t.Fatal("revert did not bring the old key back")
			}
			if strings.Contains(w.auditText(), "TESTSECRET_") {
				t.Fatal("a fixture reached the audit")
			}
		})
	}
}
