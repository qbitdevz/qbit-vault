package prompt

import (
	"strings"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/prompt/i18n"
)

const (
	similarLineEN = "Already stored with a similar name: DOKPLOY_URL (global). If it is the same credential, cancel and tell the agent to use that name."
	similarLineES = "Ya guardado con un nombre parecido: DOKPLOY_URL (global). Si es la misma credencial, cancelá y decile al agente que use ese nombre."
)

func TestHeaderShowsSimilarNames(t *testing.T) {
	req := SecretRequest{Name: "TEC5_DEV_DOKPLOY_URL", Reason: "deploy", Host: "pi", Session: "pi:abcd1234", Similar: []string{"DOKPLOY_URL (global)"}}
	for loc, want := range map[i18n.Locale]string{i18n.En: similarLineEN, i18n.Es: similarLineES} {
		h := HeaderIn(loc, req)
		if !strings.Contains(h, want+"\n") {
			t.Errorf("%s: header lacks %q:\n%s", loc, want, h)
		}
	}
	two := req
	two.Similar = []string{"DOKPLOY_URL (global)", "X_DOKPLOY_URL (project shop-api)"}
	want := "Already stored with a similar name: DOKPLOY_URL (global), X_DOKPLOY_URL (project shop-api). If it is the same credential, cancel and tell the agent to use that name."
	if h := HeaderIn(i18n.En, two); !strings.Contains(h, want+"\n") {
		t.Errorf("several names:\n%s", h)
	}
}

func TestHeaderWithoutSimilarNamesIsUnchanged(t *testing.T) {
	req := SecretRequest{Name: "A", Reason: "deploy", Host: "pi", Session: "pi:abcd1234"}
	want := "QBit Vault: secret request\n" +
		"  Who:      Pi (session abcd1234)\n" +
		"  Secret:   A\n" +
		"  Why:      deploy\n" +
		"  Saved in: all projects\n" +
		"  Value:    new\n"
	if h := HeaderIn(i18n.En, req); h != want {
		t.Fatalf("header changed:\n%s", h)
	}
}

func TestSimilarNamesAreEscaped(t *testing.T) {
	req := SecretRequest{Name: "A", Reason: "deploy", Similar: []string{"X\x1b[31m (global)"}}
	h := HeaderIn(i18n.En, req)
	if strings.Contains(h, "\x1b") || !strings.Contains(h, `X\x1b[31m (global)`) {
		t.Fatalf("not escaped: %q", h)
	}
}

func TestFormDialogShowsSimilarNamesOfEachField(t *testing.T) {
	reqs := []SecretRequest{
		{Name: "TEC5_DOKPLOY_URL", Reason: "deploy", Host: "pi", Session: "pi:abcd1234", Similar: []string{"DOKPLOY_URL (global)"}},
		{Name: "GITHUB_TOKEN", Reason: "deploy", Host: "pi", Session: "pi:abcd1234"},
		{Name: "TEC5_DOKPLOY_API_KEY", Reason: "deploy", Host: "pi", Session: "pi:abcd1234", Similar: []string{"DOKPLOY_API_KEY (project shop-api)"}},
	}
	d := formDialog(i18n.En, reqs)
	for _, want := range []string{
		similarLineEN,
		"Already stored with a similar name: DOKPLOY_API_KEY (project shop-api). If it is the same credential, cancel and tell the agent to use that name.",
	} {
		if strings.Count(d.text, want) != 1 {
			t.Errorf("form text lacks %q:\n%s", want, d.text)
		}
	}
	plain := formDialog(i18n.En, formReqs)
	if strings.Contains(plain.text, "similar") || strings.Contains(plain.text, "Note") || len(plain.rows) != 4 {
		t.Fatalf("a form without similar names changed:\n%s", plain.text)
	}
	if es := formDialog(i18n.Es, reqs); !strings.Contains(es.text, similarLineES) {
		t.Errorf("ES form lacks the line:\n%s", es.text)
	}
}
