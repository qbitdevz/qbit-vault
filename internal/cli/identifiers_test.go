package cli

import (
	"encoding/json"
	"fmt"
	"strings"
	"testing"

	"github.com/qbitdevz/qbit-vault/internal/exitcode"
)

// Issue #109: the kind of an entry is visible in describe and list, and
// doctor names the entries of kind secret that look like identifiers
// (odd/tasks/identifier-entries.md S1, S3, S4).

const (
	idLong  = "TESTSECRET_identifier_long_0123456789"
	idShort = "TESTSECRET_x" // 12 bytes: long enough, only the name decides
	idTiny  = "abc"
)

const editHint = "; if one is not secret, run 'qbit-vault edit NAME --kind text'"

func idWorld(t *testing.T) *world {
	t.Helper()
	w := newWorld(t)
	w.outRepo()
	w.setSecret("SSH_USER", idShort, "--global")
	w.setSecret("API_KEY", idLong, "--global")
	return w
}

func TestDescribeShowsTheKind(t *testing.T) {
	w := idWorld(t)
	_, out, errs := w.run("", "describe", "SSH_USER")
	want := "SSH_USER (global)\n  description: \n  sensitive:   no\n  kind:        secret\n  binaries:    -\n"
	if !strings.HasPrefix(out, want) || errs != "" {
		t.Fatalf("layout:\n%s\nerr=%q", out, errs)
	}
	noFixtures(t, "describe", out+errs)

	w.mustRun("", "edit", "SSH_USER", "--kind", "text")
	_, out, _ = w.run("", "describe", "SSH_USER")
	if !strings.Contains(out, "  kind:        text\n") {
		t.Fatalf("text: %q", out)
	}
	noFixtures(t, "describe text", out)

	_, js, errs := w.run("", "--json", "describe", "SSH_USER")
	if !strings.Contains(js, `"sensitive":false,"kind":"text","binaries"`) || errs != "" {
		t.Fatalf("json text: %q err=%q", js, errs)
	}
	_, js, _ = w.run("", "--json", "describe", "API_KEY")
	if !strings.Contains(js, `"sensitive":false,"kind":"secret","binaries"`) {
		t.Fatalf("json secret: %q", js)
	}
	noFixtures(t, "describe json", js)
}

func TestListMarksTextEntriesAndCarriesTheKind(t *testing.T) {
	w := idWorld(t)
	_, out, _ := w.run("", "list")
	if out != "global\n  API_KEY\n  SSH_USER\n" {
		t.Fatalf("secret entries carry no mark: %q", out)
	}
	w.mustRun("", "edit", "SSH_USER", "--kind", "text")
	_, out, errs := w.run("", "list")
	if out != "global\n  API_KEY\n  SSH_USER (text)\n" || errs != "" {
		t.Fatalf("human: out=%q err=%q", out, errs)
	}
	noFixtures(t, "list", out)

	_, js, errs := w.run("", "--json", "list")
	var body struct {
		Secrets []struct{ Name, Kind string }
	}
	if err := json.Unmarshal([]byte(js), &body); err != nil || errs != "" {
		t.Fatalf("json: %v %q err=%q", err, js, errs)
	}
	got := map[string]string{}
	for _, s := range body.Secrets {
		got[s.Name] = s.Kind
	}
	if len(got) != 2 || got["API_KEY"] != "secret" || got["SSH_USER"] != "text" {
		t.Fatalf("kinds = %v", got)
	}
	if !strings.Contains(js, `"sensitive":false,"kind":"text","binaries"`) {
		t.Fatalf("position: %s", js)
	}
	noFixtures(t, "list json", js)
}

func TestListTextMarkKeepsTheColumnAligned(t *testing.T) {
	w := newWorld(t)
	w.outRepo()
	w.setSecret("A_URL", idLong, "--global", "--description", "the url")
	w.setSecret("B_KEY", idLong+"_b", "--global", "--description", "the key")
	w.mustRun("", "edit", "A_URL", "--kind", "text")
	_, out, _ := w.run("", "list")
	if out != "global\n  A_URL (text)  the url\n  B_KEY         the key\n" {
		t.Fatalf("out=%q", out)
	}
}

// doctorIdentifiers reads the doctor check from --json.
func doctorIdentifiers(t *testing.T, w *world, env map[string]string) (code int, detail, status string) {
	t.Helper()
	code, out, _ := run(t, env, "--home", w.home, "--json", "doctor")
	var rep struct {
		Checks []struct{ Name, Status, Detail string }
	}
	if err := json.Unmarshal([]byte(out), &rep); err != nil {
		t.Fatalf("doctor json: %v\n%s", err, out)
	}
	noFixtures(t, "doctor json", out)
	for _, c := range rep.Checks {
		if c.Name == "identifiers" {
			return code, c.Detail, c.Status
		}
	}
	return code, "<absent>", ""
}

func TestDoctorIdentifiersNone(t *testing.T) {
	w := newWorld(t)
	w.outRepo()
	w.setSecret("API_KEY", idLong, "--global")
	code, detail, status := doctorIdentifiers(t, w, nil)
	if code != exitcode.OK || status != "ok" || detail != "none" {
		t.Fatalf("code=%d status=%q detail=%q", code, status, detail)
	}
	_, human, _ := run(t, nil, "--home", w.home, "doctor")
	if !strings.Contains(human, "ok    identifiers  none\n") {
		t.Fatalf("human:\n%s", human)
	}
}

func TestDoctorIdentifiersListsByNameAndLayer(t *testing.T) {
	w := idWorld(t)
	w.setSecret("PIN", idTiny, "--global") // short value
	w.setSecret("TEXT_USER", idShort+"t", "--global")
	w.mustRun("", "edit", "TEXT_USER", "--kind", "text") // text: not listed
	w.inRepo()
	w.setSecret("DB_HOST", idShort+"h", "--project")
	w.outRepo()

	code, detail, status := doctorIdentifiers(t, w, nil)
	want := "secrets that look like identifiers (3): DB_HOST (shop-api), PIN (global), SSH_USER (global)" + editHint
	if code != exitcode.OK || status != "ok" || detail != want {
		t.Fatalf("code=%d status=%q\ndetail=%q\nwant  =%q", code, status, detail, want)
	}
	_, human, _ := run(t, nil, "--home", w.home, "doctor")
	if !strings.Contains(human, "ok    identifiers  secrets that look like identifiers (3): DB_HOST") {
		t.Fatalf("human:\n%s", human)
	}
	noFixtures(t, "doctor", human)
}

func TestDoctorIdentifiersCapsAtTenAndSaysHowManyMore(t *testing.T) {
	w := newWorld(t)
	w.outRepo()
	var names []string
	for i := 1; i <= 12; i++ {
		n := fmt.Sprintf("H%02d_HOST", i)
		names = append(names, n)
		w.setSecret(n, fmt.Sprintf("%s_%02d", idLong, i), "--global")
	}
	code, detail, status := doctorIdentifiers(t, w, nil)
	var shown []string
	for _, n := range names[:10] {
		shown = append(shown, n+" (global)")
	}
	want := "secrets that look like identifiers (12): " + strings.Join(shown, ", ") + ", and 2 more" + editHint
	if code != exitcode.OK || status != "ok" || detail != want {
		t.Fatalf("code=%d detail=%q\nwant  =%q", code, detail, want)
	}
}

func TestIdentifierRuleDoesNotChangeWhatTheNameSuffixMeans(t *testing.T) {
	// Only the last `_` token counts: USER_TOKEN is not an identifier by
	// name, and a long value keeps it out.
	w := newWorld(t)
	w.outRepo()
	w.setSecret("USER_TOKEN", idLong, "--global")
	w.setSecret("HOSTING_KEY", idLong+"_h", "--global")
	if _, detail, _ := doctorIdentifiers(t, w, nil); detail != "none" {
		t.Fatalf("detail=%q", detail)
	}
}

func TestDoctorSaysNothingAboutIdentifiersWhenTheVaultIsLocked(t *testing.T) {
	w := passphraseWorld(t)
	code, detail, _ := doctorIdentifiers(t, w, nil)
	if code != exitcode.OK || detail != "<absent>" {
		t.Errorf("code=%d detail=%q", code, detail)
	}
}
