package cli

import (
	"strings"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/prompt/i18n"
)

// Issue #109: the `identifiers` check of doctor follows the dialog language,
// like `unused` (odd/tasks/identifier-entries.md S9).

const diLong = "TESTSECRET_doctor_identifiers_0123456789"

func TestDoctorIdentifiersFollowsTheDialogLanguage(t *testing.T) {
	w := newWorld(t)
	w.setSecret("SSH_USER", diLong+"_u", "--global")
	w.setSecret("PIN", "pin42", "--global")
	w.setSecret("A_ID", diLong+"_a", "--global")
	w.setSecret("API_KEY", diLong+"_k", "--global")
	env := map[string]string{i18n.EnvLocale: "es"}
	_, out, _ := run(t, env, "--home", w.home, "--json", "doctor")
	want := `secretos que parecen identificadores (3): A_ID (global), PIN (global), SSH_USER (global); si alguno no es secreto, ejecutá 'qbit-vault edit NAME --kind text'`
	if !strings.Contains(out, want) {
		t.Fatalf("Spanish doctor:\n%s", out)
	}
	noFixtures(t, "doctor", out)
	for _, n := range []string{"SSH_USER", "PIN", "A_ID"} {
		w.mustRun("", "edit", n, "--kind", "text")
	}
	_, out, _ = run(t, env, "--home", w.home, "--json", "doctor")
	if !strings.Contains(out, `"name":"identifiers","status":"ok","detail":"ninguno"`) {
		t.Fatalf("Spanish doctor, none:\n%s", out)
	}
	_, out, _ = run(t, nil, "--home", w.home, "--json", "doctor")
	if !strings.Contains(out, `"name":"identifiers","status":"ok","detail":"none"`) {
		t.Fatalf("English doctor, none:\n%s", out)
	}
}

func TestDoctorIdentifiersSpanishSaysHowManyMore(t *testing.T) {
	w := newWorld(t)
	for i := 1; i <= 12; i++ {
		w.setSecret("H"+string(rune('A'+i))+"_HOST", diLong+"_"+string(rune('a'+i)), "--global")
	}
	_, out, _ := run(t, map[string]string{i18n.EnvLocale: "es"}, "--home", w.home, "--json", "doctor")
	if !strings.Contains(out, "(12): HB_HOST (global)") || !strings.Contains(out, ", y 2 más; si alguno no es secreto") {
		t.Fatalf("Spanish doctor:\n%s", out)
	}
	noFixtures(t, "doctor", out)
}
