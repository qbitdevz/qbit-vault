package cli

import (
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/exitcode"
	"github.com/qbitdevz/qbit-vault/internal/prompt/i18n"
)

// Every dialog the SSH key work adds reads in the dialog language
// (odd/tasks/ssh-keys.md): ssh-import (the key passphrase and its retry, the
// question about the original file), ssh-export (the confirmation), ssh-rm
// (both confirmations), and for the agent the generation request and the
// removal of a key with its public key.

var esEnv = map[string]string{i18n.EnvLocale: "es"}

func TestSSHImportDialogsFollowTheDialogLanguage(t *testing.T) {
	w := newWorld(t)
	ed := skEd25519(t)
	enc := skFixture(t, "enc", "ed25519", ed, skOpenSSH(t, ed, "c", siPass))

	// A wrong passphrase, then the right one, then the question about the file.
	fk := withBackend(t, answers(val("nope"), val(siPass), no()))
	code, out, errs := run(t, esEnv, "--home", w.home, "ssh-import", skName, "--file", enc.path)
	if code != exitcode.OK {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	if len(fk.Calls) != 3 {
		t.Fatalf("calls = %+v", fk.Calls)
	}
	// The request names the passphrase of qbit-vault's own and the file, so
	// every backend renders it in the dialog language (internal/prompt tests
	// the words); the retry notice is already Spanish.
	for i, c := range fk.Calls[:2] {
		if c.Kind != "passphrase" || c.Passphrase.ID != "sshkey" || c.Passphrase.Subject != enc.path || c.Confirm {
			t.Errorf("passphrase call %d = %+v", i, c)
		}
	}
	if fk.Calls[0].Passphrase.Reason != "" || fk.Calls[1].Passphrase.Reason != "Frase de contraseña incorrecta. Inténtalo de nuevo." {
		t.Errorf("reasons = %q, %q", fk.Calls[0].Passphrase.Reason, fk.Calls[1].Passphrase.Reason)
	}
	if want := "¿Eliminar el archivo original " + enc.path + "? La llave ahora vive solo en la bóveda."; fk.Calls[2].Q != want {
		t.Errorf("remove question = %q, want %q", fk.Calls[2].Q, want)
	}

	// English stays English.
	w = newWorld(t)
	enc = skFixture(t, "enc", "ed25519", ed, skOpenSSH(t, ed, "c", siPass))
	fk = withBackend(t, answers(val("nope"), val(siPass), no()))
	if code, out, errs := run(t, nil, "--home", w.home, "ssh-import", skName, "--file", enc.path); code != exitcode.OK {
		t.Fatalf("code=%d out=%q err=%q", code, out, errs)
	}
	if fk.Calls[1].Passphrase.Reason != siRetry || fk.Calls[2].Q != siRemoveQ(enc.path) {
		t.Errorf("English calls = %+v", fk.Calls)
	}
}

func TestSSHExportAndRmQuestionsFollowTheDialogLanguage(t *testing.T) {
	w := newWorld(t)
	w.mustRun("", "ssh-keygen", skName)
	p := seOut(t, "k")
	fk := withBackend(t, answers(val(sePass), yes()))
	if code, out, errs := run(t, esEnv, "--home", w.home, "ssh-export", skName, "--private", "--out", p); code != exitcode.OK {
		t.Fatalf("export: code=%d out=%q err=%q", code, out, errs)
	}
	if want := "¿Exportar la llave SSH privada " + skName + " (global) a " + p + "? Cualquiera con este archivo y su frase de contraseña puede usar la llave."; len(fk.Calls) != 2 || fk.Calls[1].Q != want {
		t.Errorf("export question: calls = %+v", fk.Calls)
	}

	// With and without the public key.
	fk = withBackend(t, answers(no()))
	if code, _, _ := run(t, esEnv, "--home", w.home, "ssh-rm", skName); code == exitcode.OK {
		t.Fatal("a declined removal succeeded")
	}
	if want := "¿Eliminar la llave SSH " + skName + " (global) y su llave pública " + skPub + "? Los servidores que confían en esta llave dejarán de aceptarla."; len(fk.Calls) != 1 || fk.Calls[0].Q != want {
		t.Errorf("ssh-rm question: calls = %+v", fk.Calls)
	}
	w.mustRun("", "edit", skPub, "--description", "my own note")
	fk = withBackend(t, answers(no()))
	run(t, esEnv, "--home", w.home, "ssh-rm", skName)
	if want := "¿Eliminar la llave SSH " + skName + " (global)? Los servidores que confían en esta llave dejarán de aceptarla."; len(fk.Calls) != 1 || fk.Calls[0].Q != want {
		t.Errorf("ssh-rm (key alone) question: calls = %+v", fk.Calls)
	}
}

func TestAgentSSHDialogsFollowTheDialogLanguage(t *testing.T) {
	w := newGenWorld(t)

	// The generation request an agent makes, with the conversation's language.
	fk := withBackend(t, answers(pick(0)))
	code, m, out := w.broker("request", envelope("request", w.outside, `"name":"`+genKey+`","generate":"ssh-ed25519","reason":"`+genReason+`","locale":"es-AR"`))
	if code != exitcode.OK || m["ok"] != true {
		t.Fatalf("code=%d out=%s", code, out)
	}
	if want := "Pi pide generar la llave SSH " + genKey + " (todos los proyectos) para: " + genReason; len(fk.Calls) != 1 || fk.Calls[0].Q != want {
		t.Fatalf("generate question: calls = %+v", fk.Calls)
	}
	g := fk.Calls[0].Grid
	if g == nil || len(g.Rows) != 4 || g.Rows[1].Label != "Llave SSH" || g.Rows[1].Value != genKey {
		t.Fatalf("generate grid: %+v", g)
	}
	if g.Tail != "¿Por cuánto tiempo puede usarla el agente? La llave privada se queda en la bóveda; el agente solo recibe la llave pública." {
		t.Errorf("tail = %q", g.Tail)
	}
	// In English the same request reads as the spec says.
	fk = withBackend(t, answers(pick(0)))
	w.broker("request", genReq(w.outside, "SSH_OTHER", `,"locale":"en"`))
	if want := "Pi asks to generate the SSH key SSH_OTHER (all projects) for: " + genReason; fk.Calls[0].Q != want || fk.Calls[0].Grid.Rows[1].Label != "SSH key" {
		t.Errorf("English question = %q", fk.Calls[0].Q)
	}

	// The removal of a key with its public key.
	fk = withBackend(t, answers(no()))
	w.broker("manage", manageReq(w.outside, `"action":"remove","name":"`+genKey+`","layer":"global","locale":"es"`))
	if want := "Pi quiere eliminar la llave SSH " + genKey + " (todos los proyectos) y su llave pública " + genKey + "_PUB.\nMotivo: " + manageReason; len(fk.Calls) != 1 || fk.Calls[0].Q != want {
		t.Errorf("manage remove question: calls = %+v", fk.Calls)
	}
}
