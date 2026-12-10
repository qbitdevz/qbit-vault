package cli

import (
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/exitcode"
	"github.com/qbitdevz/qbit-vault/internal/prompt/i18n"
)

// The ssh-keygen replace question follows the dialog language, like rename's
// (odd/tasks/ssh-keygen.md S2).
func TestSSHKeygenReplaceQuestionFollowsTheDialogLanguage(t *testing.T) {
	pinVault(t)
	w := newWorld(t)
	asTerminal(t, true)
	w.mustRun("", "ssh-keygen", skName)
	key := w.value(skName)
	env := map[string]string{i18n.EnvLocale: "es"}

	f := withBackend(t, answers(no()))
	if code, _, _ := run(t, env, "--home", w.home, "ssh-keygen", skName, "--force"); code == exitcode.OK {
		t.Fatal("a declined replace succeeded")
	}
	const wantES = "¿Reemplazar la llave SSH " + skName + " en todos los proyectos? La llave anterior deja de funcionar donde estaba instalada."
	if len(f.Calls) != 1 || f.Calls[0].Q != wantES {
		t.Errorf("Spanish question: calls=%+v", f.Calls)
	}

	f = withBackend(t, answers(no()))
	run(t, nil, "--home", w.home, "ssh-keygen", skName, "--force")
	const wantEN = "Replace the SSH key " + skName + " in all projects? The old key stops working where it was installed."
	if len(f.Calls) != 1 || f.Calls[0].Q != wantEN {
		t.Errorf("English question: calls=%+v", f.Calls)
	}

	w.inRepo()
	w.mustRun("", "ssh-keygen", "SSH_P_KEY", "--project")
	f = withBackend(t, answers(no()))
	run(t, env, "--home", w.home, "ssh-keygen", "SSH_P_KEY", "--project", "--force")
	const wantESProject = "¿Reemplazar la llave SSH SSH_P_KEY en proyecto shop-api? La llave anterior deja de funcionar donde estaba instalada."
	if len(f.Calls) != 1 || f.Calls[0].Q != wantESProject {
		t.Errorf("Spanish project question: calls=%+v", f.Calls)
	}
	if w.value(skName) != key {
		t.Fatal("a declined replace changed the vault")
	}
}
