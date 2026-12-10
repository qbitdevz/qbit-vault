package prompt

import (
	"strings"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/prompt/i18n"
)

const (
	namingLineEN = "This name does not follow the naming convention (SERVICE_INSTANCE_DATA, see docs/NAMING.md)."
	namingLineES = "Este nombre no sigue la convención de nombres (SERVICIO_INSTANCIA_DATO, ver docs/NAMING.md)."
)

func TestHeaderShowsNamingLine(t *testing.T) {
	req := SecretRequest{Name: "TOKEN", Reason: "deploy", Host: "pi", Session: "pi:abcd1234", OffConvention: true}
	for loc, want := range map[i18n.Locale]string{i18n.En: namingLineEN, i18n.Es: namingLineES} {
		if h := HeaderIn(loc, req); strings.Count(h, want+"\n") != 1 {
			t.Errorf("%s: header lacks %q:\n%s", loc, want, h)
		}
	}
	req.OffConvention = false
	if h := HeaderIn(i18n.En, req); strings.Contains(h, "naming") || strings.Contains(h, "Note") {
		t.Errorf("header changed:\n%s", h)
	}
}

func TestFormDialogShowsNamingLinePerField(t *testing.T) {
	reqs := []SecretRequest{
		{Name: "BAD__ONE", Reason: "deploy", Host: "pi", Session: "pi:abcd1234", OffConvention: true},
		{Name: "GOOD_NAME", Reason: "deploy", Host: "pi", Session: "pi:abcd1234"},
		{Name: "BAD", Reason: "deploy", Host: "pi", Session: "pi:abcd1234", OffConvention: true},
	}
	for loc, want := range map[i18n.Locale]string{i18n.En: namingLineEN, i18n.Es: namingLineES} {
		if d := formDialog(loc, reqs); strings.Count(d.text, want) != 2 {
			t.Errorf("%s: form text must have the line twice:\n%s", loc, d.text)
		}
	}
	plain := formDialog(i18n.En, formReqs)
	if strings.Contains(plain.text, "naming") || len(plain.rows) != 4 {
		t.Fatalf("a form of conforming names changed:\n%s", plain.text)
	}
}
