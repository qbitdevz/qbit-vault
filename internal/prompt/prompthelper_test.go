package prompt

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"io/fs"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/qbitdevz/qbit-vault/internal/prompt/i18n"
)

// The prompt helper backend (odd/tasks/issues-118-119.md S6, S7;
// docs/PROMPT_HELPER.md). Nothing here touches the real file system: the
// ownership of the helper and of its directories is a fake.

// fakeFiles is a file system of paths with facts; links maps a path to the
// path it points to.
type fakeFiles struct {
	links map[string]string
	facts map[string]fileFacts
}

func (f fakeFiles) resolve(p string) (string, error) {
	if t, ok := f.links[p]; ok {
		p = t
	}
	if _, ok := f.facts[p]; !ok {
		return "", &fs.PathError{Op: "lstat", Path: p, Err: fs.ErrNotExist}
	}
	return p, nil
}

func (f fakeFiles) readlink(p string) (string, error) {
	if t, ok := f.links[p]; ok {
		return t, nil
	}
	return "", &fs.PathError{Op: "readlink", Path: p, Err: fs.ErrInvalid}
}

func (f fakeFiles) stat(p string) (fileFacts, error) {
	if t, ok := f.links[p]; ok {
		p = t
	}
	ff, ok := f.facts[p]
	if !ok {
		return fileFacts{}, &fs.PathError{Op: "stat", Path: p, Err: fs.ErrNotExist}
	}
	return ff, nil
}

// withHelperAt installs a root-owned, executable helper at p, in root-owned
// directories nobody else can write.
func withHelperAt(f fakeFiles, p string) fakeFiles {
	if f.facts == nil {
		f.facts = map[string]fileFacts{}
		f.links = map[string]string{}
	}
	f.facts[p] = fileFacts{Mode: 0o755}
	for d := filepath.Dir(p); ; d = filepath.Dir(d) {
		f.facts[d] = fileFacts{Mode: fs.ModeDir | 0o755}
		if d == "/" {
			break
		}
	}
	return f
}

func helperEnvOf(goos string, vars map[string]string, f fakeFiles, onPath ...string) Env {
	e := envOf(goos, vars, onPath...)
	e.resolve, e.facts, e.readlink = f.resolve, f.stat, f.readlink
	return e
}

var firstHelper, secondHelper = helperPaths[0], helperPaths[1]

func TestHelperPathsAreFixed(t *testing.T) {
	want := []string{"/usr/local/libexec/qbit-vault/prompt-helper", "/usr/libexec/qbit-vault/prompt-helper"}
	if strings.Join(helperPaths, " ") != strings.Join(want, " ") {
		t.Fatalf("helperPaths = %v", helperPaths)
	}
}

// S6: with QBIT_VAULT_PROMPT unset the order is the desktop dialog, the
// helper when present and safe, the terminal.
func TestSelectionOrderWithTheHelper(t *testing.T) {
	desktop := map[string]string{"DISPLAY": ":0"}
	tests := []struct {
		name     string
		goos     string
		vars     map[string]string
		f        fakeFiles
		onPath   []string
		want     string
		wantPath string
	}{
		{"headless, helper first path", "linux", nil, withHelperAt(fakeFiles{}, firstHelper), nil, "helper", firstHelper},
		{"headless, helper second path", "linux", nil, withHelperAt(fakeFiles{}, secondHelper), nil, "helper", secondHelper},
		{"headless, both: first wins", "linux", nil, withHelperAt(withHelperAt(fakeFiles{}, secondHelper), firstHelper), nil, "helper", firstHelper},
		{"macOS over ssh, helper", "darwin", map[string]string{"SSH_CONNECTION": "1 2 3 4"}, withHelperAt(fakeFiles{}, firstHelper), []string{"osascript"}, "helper", firstHelper},
		{"desktop dialog wins over the helper", "linux", desktop, withHelperAt(fakeFiles{}, firstHelper), []string{"zenity"}, "zenity", ""},
		{"desktop without a dialog tool uses the helper", "linux", desktop, withHelperAt(fakeFiles{}, firstHelper), nil, "helper", firstHelper},
		{"no helper installed: terminal", "linux", nil, fakeFiles{}, nil, "tty", ""},
		{"tty forced: helper ignored", "linux", map[string]string{EnvBackend: "tty"}, withHelperAt(fakeFiles{}, firstHelper), nil, "tty", ""},
		{"zenity forced: helper ignored", "linux", map[string]string{EnvBackend: "zenity"}, withHelperAt(fakeFiles{}, firstHelper), []string{"zenity"}, "zenity", ""},
		{"helper forced", "linux", map[string]string{EnvBackend: "helper"}, withHelperAt(fakeFiles{}, firstHelper), []string{"zenity"}, "helper", firstHelper},
		{"helper forced on a desktop", "linux", map[string]string{EnvBackend: "helper", "DISPLAY": ":0"}, withHelperAt(fakeFiles{}, secondHelper), []string{"zenity"}, "helper", secondHelper},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			b, err := SelectWith(helperEnvOf(tt.goos, tt.vars, tt.f, tt.onPath...))
			if err != nil || b.Name() != tt.want {
				t.Fatalf("got %v, %v; want %s", b, err, tt.want)
			}
			if tt.wantPath != "" && b.(*native).path != tt.wantPath {
				t.Fatalf("path %q, want %q", b.(*native).path, tt.wantPath)
			}
		})
	}
}

// S6: a regular file, executable, owned by root and not writable by group or
// others, in directories of root all the way up. Anything else is not used.
func TestUnsafeHelperIsNotUsed(t *testing.T) {
	dir := filepath.Dir(firstHelper)
	mut := func(f func(fakeFiles) fakeFiles) fakeFiles { return f(withHelperAt(fakeFiles{}, firstHelper)) }
	setFile := func(m fs.FileMode, uid uint32) fakeFiles {
		return mut(func(f fakeFiles) fakeFiles { f.facts[firstHelper] = fileFacts{Mode: m, UID: uid}; return f })
	}
	setDir := func(d string, m fs.FileMode, uid uint32) fakeFiles {
		return mut(func(f fakeFiles) fakeFiles { f.facts[d] = fileFacts{Mode: m, UID: uid}; return f })
	}
	tests := []struct {
		name   string
		f      fakeFiles
		reason string
	}{
		{"not executable", setFile(0o644, 0), "not executable"},
		{"not a regular file", setFile(fs.ModeDir|0o755, 0), "not a regular file"},
		{"owned by a user", setFile(0o755, 1000), "owned by uid 1000"},
		{"group writable", setFile(0o775, 0), "writable by group or others"},
		{"other writable", setFile(0o757, 0), "writable by group or others"},
		{"directory owned by a user", setDir(dir, fs.ModeDir|0o755, 1000), "directory " + dir + " is owned by uid 1000"},
		{"directory group writable", setDir(dir, fs.ModeDir|0o775, 0), "directory " + dir + " is writable by group or others"},
		{"parent owned by a user", setDir("/usr/local", fs.ModeDir|0o755, 1000), "directory /usr/local is owned by uid 1000"},
		{"top directory other writable", setDir("/usr", fs.ModeDir|0o757, 0), "directory /usr is writable by group or others"},
		{"root directory writable", setDir("/", fs.ModeDir|0o777, 0), "directory / is writable by group or others"},
		{"symlink to a file of a user", mut(func(f fakeFiles) fakeFiles {
			f.links[firstHelper] = "/home/u/helper"
			f.facts["/home/u/helper"] = fileFacts{Mode: 0o755, UID: 1000}
			f.facts["/home/u"] = fileFacts{Mode: fs.ModeDir | 0o755, UID: 1000}
			f.facts["/home"] = fileFacts{Mode: fs.ModeDir | 0o755}
			return f
		}), "/home/u/helper is owned by uid 1000"},
		{"symlink into a directory a user can write", mut(func(f fakeFiles) fakeFiles {
			f.links[firstHelper] = "/opt/h/helper"
			f.facts["/opt/h/helper"] = fileFacts{Mode: 0o755}
			f.facts["/opt/h"] = fileFacts{Mode: fs.ModeDir | 0o777}
			f.facts["/opt"] = fileFacts{Mode: fs.ModeDir | 0o755}
			return f
		}), "directory /opt/h is writable by group or others"},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			vars := map[string]string{}
			// Unset: not used, the terminal answers, doctor can say why.
			e := helperEnvOf("linux", vars, tt.f)
			b, err := SelectWith(e)
			if err != nil || b.Name() != "tty" {
				t.Fatalf("unset: %v, %v", b, err)
			}
			want := "helper " + firstHelper + " is not used: "
			if got := helperProblemWith(e); !strings.HasPrefix(got, want) || !strings.Contains(got, tt.reason) {
				t.Fatalf("problem %q; want %q… %q", got, want, tt.reason)
			}
			// Forced: an error naming the path and the reason, never a fallback.
			vars[EnvBackend] = "helper"
			b, err = SelectWith(helperEnvOf("linux", vars, tt.f))
			if b != nil || !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), firstHelper) || !strings.Contains(err.Error(), tt.reason) {
				t.Fatalf("forced: %v, %v", b, err)
			}
		})
	}
}

func TestHelperProblemIsSilentWhenThereIsNothingToSay(t *testing.T) {
	safe := withHelperAt(fakeFiles{}, firstHelper)
	bad := withHelperAt(fakeFiles{}, firstHelper)
	bad.facts[firstHelper] = fileFacts{Mode: 0o777}
	for _, tt := range []struct {
		name string
		e    Env
	}{
		{"safe helper", helperEnvOf("linux", nil, safe)},
		{"no helper", helperEnvOf("linux", nil, fakeFiles{})},
		{"unsafe, another backend chosen", helperEnvOf("linux", map[string]string{EnvBackend: "tty"}, bad)},
		{"unsafe on Windows", helperEnvOf("windows", nil, bad)},
		{"no file system seam", envOf("linux", nil)},
	} {
		if got := helperProblemWith(tt.e); got != "" {
			t.Errorf("%s: %q", tt.name, got)
		}
	}
}

// S6: Linux and macOS only; the variable says so on any other OS.
func TestHelperIsNotAvailableOnOtherSystems(t *testing.T) {
	f := withHelperAt(fakeFiles{}, firstHelper)
	for _, goos := range []string{"windows", "freebsd"} {
		b, err := SelectWith(helperEnvOf(goos, map[string]string{EnvBackend: "helper"}, f))
		if b != nil || !errors.Is(err, ErrUnavailable) || !strings.Contains(err.Error(), "Linux and macOS only") {
			t.Errorf("%s forced: %v, %v", goos, b, err)
		}
		if b, err = SelectWith(helperEnvOf(goos, nil, f)); err != nil || b.Name() != "tty" {
			t.Errorf("%s unset: %v, %v", goos, b, err)
		}
	}
}

func TestForcedHelperMissingNamesTheFixedPaths(t *testing.T) {
	b, err := SelectWith(helperEnvOf("linux", map[string]string{EnvBackend: "helper"}, fakeFiles{}))
	if b != nil || !errors.Is(err, ErrUnavailable) {
		t.Fatalf("%v, %v", b, err)
	}
	for _, p := range helperPaths {
		if !strings.Contains(err.Error(), p) {
			t.Errorf("error %q lacks %s", err, p)
		}
	}
	if !strings.HasPrefix(err.Error(), "prompt backend helper is unavailable: ") {
		t.Errorf("error %q", err)
	}
}

// Without the seam (a test Env that does not set it) no helper exists, so a
// developer machine with a helper installed never changes a test.
func TestNoSeamNoHelper(t *testing.T) {
	b, err := SelectWith(envOf("linux", nil))
	if err != nil || b.Name() != "tty" {
		t.Fatalf("%v, %v", b, err)
	}
}

func TestDescribeNamesTheHelperWithItsPath(t *testing.T) {
	f := withHelperAt(fakeFiles{}, secondHelper)
	got, err := describeWith(helperEnvOf("linux", nil, f))
	if err != nil || got != "helper ("+secondHelper+")" {
		t.Fatalf("%q, %v", got, err)
	}
}

// With a usable helper the terminal is not the fallback, so doctor and init
// do not say that questions fall back to it.
func TestMissingHelperHintIsSilentWithAPromptHelper(t *testing.T) {
	desktop := map[string]string{"DISPLAY": ":0"}
	if !missingHelperWith(helperEnvOf("linux", desktop, fakeFiles{})) {
		t.Fatal("a desktop with nothing should still be reported")
	}
	if missingHelperWith(helperEnvOf("linux", desktop, withHelperAt(fakeFiles{}, firstHelper))) {
		t.Fatal("a desktop with a prompt helper was reported as missing a dialog")
	}
}

func TestUnknownBackendListsTheHelper(t *testing.T) {
	_, err := SelectWith(envOf("linux", map[string]string{EnvBackend: "bogus"}))
	if err == nil || !strings.Contains(err.Error(), `QBIT_VAULT_PROMPT="bogus"; use tty, osascript, powershell, zenity, kdialog or helper`) {
		t.Errorf("err = %v", err)
	}
}

// ---- the request ----

func helperBackend(f *fakeRun) Backend {
	return newNative(helperTool{}, firstHelper, f.run, time.Minute)
}

type helperReq struct {
	V       int      `json:"v"`
	Kind    string   `json:"kind"`
	Title   string   `json:"title"`
	Text    string   `json:"text"`
	Options []string `json:"options"`
	Default int      `json:"default"`
	Label   string   `json:"label"`
	Visible bool     `json:"visible"`
	Locale  string   `json:"locale"`
}

// decodeRequest reads the one JSON object on the helper's stdin, strictly:
// no unknown field, nothing after it.
func decodeRequest(t *testing.T, c command) helperReq {
	t.Helper()
	if c.Path != firstHelper || len(c.Args) != 0 || len(c.Env) != 0 {
		t.Fatalf("command %q %q env %d: the helper runs with no arguments and the caller's environment", c.Path, c.Args, len(c.Env))
	}
	if !bytes.HasSuffix(c.Stdin, []byte("}\n")) || bytes.Count(c.Stdin, []byte("\n")) != 1 {
		t.Fatalf("stdin is not one JSON line: %q", c.Stdin)
	}
	dec := json.NewDecoder(bytes.NewReader(c.Stdin))
	dec.DisallowUnknownFields()
	var r helperReq
	if err := dec.Decode(&r); err != nil {
		t.Fatalf("stdin %q: %v", c.Stdin, err)
	}
	var keys map[string]json.RawMessage
	_ = json.Unmarshal(c.Stdin, &keys)
	for _, k := range []string{"v", "kind", "title", "text", "options", "default", "label", "visible", "locale"} {
		if _, ok := keys[k]; !ok {
			t.Errorf("request lacks %q: %s", k, c.Stdin)
		}
	}
	if r.V != 1 || r.Title != "QBit Vault" {
		t.Errorf("v=%d title=%q", r.V, r.Title)
	}
	return r
}

func TestRequestKindsAndFields(t *testing.T) {
	f := &fakeRun{res: []result{ok(fxValue + "\n"), ok(fxValue + "\n"), ok("1\n"), {Exit: 0}, ok(fxPass + "\n")}}
	b := BindLocale(helperBackend(f), i18n.Es)
	vis := req
	vis.Visible = true
	if _, err := b.Secret(req); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Secret(vis); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Choose("Where?", []string{"here", "there", "nowhere"}, 2); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Confirm("Remove A?"); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Passphrase(VaultPassphrase); err != nil {
		t.Fatal(err)
	}
	if len(f.cmds) != 5 {
		t.Fatalf("%d commands", len(f.cmds))
	}
	secret, visible, choose, confirm, pass := decodeRequest(t, f.cmds[0]), decodeRequest(t, f.cmds[1]), decodeRequest(t, f.cmds[2]), decodeRequest(t, f.cmds[3]), decodeRequest(t, f.cmds[4])
	if secret.Kind != "secret" || secret.Visible || !strings.Contains(secret.Text, req.Name) || secret.Locale != "es" || secret.Label == "" {
		t.Errorf("secret %+v", secret)
	}
	if visible.Kind != "secret" || !visible.Visible {
		t.Errorf("visible %+v", visible)
	}
	if choose.Kind != "choose" || strings.Join(choose.Options, "|") != "here|there|nowhere" || choose.Default != 2 || !strings.Contains(choose.Text, "Where?") {
		t.Errorf("choose %+v", choose)
	}
	if confirm.Kind != "confirm" || len(confirm.Options) != 0 || !strings.Contains(confirm.Text, "Remove A?") {
		t.Errorf("confirm %+v", confirm)
	}
	if pass.Kind != "passphrase" || pass.Visible {
		t.Errorf("passphrase %+v", pass)
	}
	// An English dialog says "en", also with no locale bound.
	g := &fakeRun{res: []result{{Exit: 0}}}
	_, _ = helperBackend(g).Confirm("q")
	if got := decodeRequest(t, g.cmds[0]).Locale; got != "en" {
		t.Errorf("default locale %q", got)
	}
}

// S6: every text is already escaped, so a requester cannot put a control
// character, a bidi override or a second request line in front of the human
// or the helper.
func TestRequestTextIsEscaped(t *testing.T) {
	evil := "x\x1b[2J\r\n  Secret:   OTHER‮\x00 \xff"
	r := SecretRequest{Name: "A_KEY", Reason: evil, Host: "claude\n", Session: "s\x1b", Description: evil}
	f := &fakeRun{res: []result{ok("v\n"), {Exit: 0}, ok("0\n")}}
	b := helperBackend(f)
	if _, err := b.Secret(r); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Confirm("Remove " + evil + "?"); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Choose(evil, []string{evil, "b"}, 0); err != nil {
		t.Fatal(err)
	}
	for i, c := range f.cmds {
		q := decodeRequest(t, c)
		for _, s := range append([]string{q.Title, q.Text, q.Label}, q.Options...) {
			for _, bad := range []string{"\x1b", "\r", "\x00", "‮", "\xff"} {
				if strings.Contains(s, bad) {
					t.Errorf("request %d holds %q: %q", i, bad, s)
				}
			}
		}
		if q.Kind == "choose" && len(q.Options) != 2 || q.Kind == "choose" && strings.Contains(q.Options[0], "\n") {
			t.Errorf("choose options %q", q.Options)
		}
	}
	if q := decodeRequest(t, f.cmds[0]); !strings.Contains(q.Text, `\x1b[2J\r\n`) || !strings.Contains(q.Text, `\u202e`) || !strings.Contains(q.Text, `\x00`) {
		t.Errorf("the escapes are not visible: %q", q.Text)
	}
}

// S6: never a value in the request, the arguments or the environment.
func TestRequestNeverHoldsAValue(t *testing.T) {
	f := &fakeRun{res: []result{ok(fxValue + "\n"), ok(fxPass + "\n"), ok(fxPass + "\n")}}
	b := helperBackend(f)
	if _, err := b.Secret(req); err != nil {
		t.Fatal(err)
	}
	if _, err := b.Passphrase(VaultPassphrase.Twice()); err != nil {
		t.Fatal(err)
	}
	for _, c := range f.cmds {
		blob := c.Path + "\x00" + strings.Join(c.Args, "\x00") + "\x00" + strings.Join(c.Env, "\x00") + "\x00" + string(c.Stdin)
		if strings.Contains(blob, "TESTSECRET_") {
			t.Fatalf("a value is in the command: %q", blob)
		}
	}
}

// ---- the answers ----

func TestHelperSecretAnswers(t *testing.T) {
	out := []byte(fxValue + "\n")
	f := &fakeRun{res: []result{{Stdout: out}}}
	sec, err := helperBackend(f).Secret(req)
	if err != nil || string(sec.Reveal()) != fxValue || sec.Name() != req.Name {
		t.Fatalf("value %q name %q err %v", sec.Reveal(), sec.Name(), err)
	}
	if !bytes.Equal(out, make([]byte, len(out))) {
		t.Fatal("the helper's output buffer was not wiped")
	}
	// A passphrase keeps its spaces; only the line end goes.
	f = &fakeRun{res: []result{ok(" " + fxPass + " \r\n")}}
	sec, err = helperBackend(f).Passphrase(VaultPassphrase)
	if err != nil || string(sec.Reveal()) != " "+fxPass+" " {
		t.Fatalf("passphrase %q, %v", sec.Reveal(), err)
	}
}

func TestHelperExitCodes(t *testing.T) {
	tests := []struct {
		name    string
		res     result
		err     error
		wantErr error
	}{
		{"exit 1 is cancelled", result{Exit: 1}, nil, ErrCancelled},
		{"exit 1 with output is still cancelled", result{Exit: 1, Stdout: []byte(fxValue)}, nil, ErrCancelled},
		{"exit 2 is unavailable", result{Exit: 2, Stdout: []byte(fxValue), Stderr: []byte(fxValue)}, nil, ErrUnavailable},
		{"exit 255 is unavailable", result{Exit: 255}, nil, ErrUnavailable},
		{"cannot start", result{}, errors.New(fxValue), ErrUnavailable},
		{"too large", result{}, ErrTooLarge, ErrTooLarge},
		{"timeout", result{}, context.DeadlineExceeded, ErrTimeout},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			f := &fakeRun{err: tt.err}
			if tt.err == nil {
				f.res = []result{tt.res}
			}
			sec, err := helperBackend(f).Secret(req)
			if !errors.Is(err, tt.wantErr) || sec.Len() != 0 {
				t.Fatalf("err %v len %d", err, sec.Len())
			}
			// What the helper printed never comes back in an error.
			if strings.Contains(err.Error(), "TESTSECRET_") {
				t.Fatalf("the error holds a value: %v", err)
			}
		})
	}
}

func TestHelperConfirm(t *testing.T) {
	tests := []struct {
		name    string
		res     result
		want    bool
		wantErr error
	}{
		{"yes", result{Exit: 0}, true, nil},
		{"no", result{Exit: 1}, false, nil},
		{"failed", result{Exit: 2}, false, ErrUnavailable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := helperBackend(&fakeRun{res: []result{tt.res}}).Confirm("Remove X?")
			if !errors.Is(err, tt.wantErr) || got != tt.want {
				t.Fatalf("got %v, %v", got, err)
			}
		})
	}
}

// The answer to a choose is the index into options, from 0.
func TestHelperChoose(t *testing.T) {
	opts := []string{"once", "session", "deny"}
	tests := []struct {
		name    string
		res     result
		want    int
		wantErr error
	}{
		{"first", ok("0\n"), 0, nil},
		{"last", ok("2\n"), 2, nil},
		{"crlf", ok("1\r\n"), 1, nil},
		{"no line end", ok("1"), 1, nil},
		{"zero", ok("0"), 0, nil},
		{"leading space", ok(" 1\n"), 0, ErrUnavailable},
		{"trailing space", ok("1 \n"), 0, ErrUnavailable},
		{"leading zero", ok("01\n"), 0, ErrUnavailable},
		{"zero zero", ok("00\n"), 0, ErrUnavailable},
		{"plus sign", ok("+1\n"), 0, ErrUnavailable},
		{"two line ends", ok("1\n\n"), 0, ErrUnavailable},
		{"lone CR", ok("1\r"), 0, ErrUnavailable},
		{"tab", ok("1\t"), 0, ErrUnavailable},
		{"out of range", ok("3\n"), 0, ErrUnavailable},
		{"negative", ok("-1\n"), 0, ErrUnavailable},
		{"not a number", ok("deny\n"), 0, ErrUnavailable},
		{"number then text", ok("1 session\n"), 0, ErrUnavailable},
		{"empty", ok(""), 0, ErrUnavailable},
		{"cancel", result{Exit: 1}, 0, ErrCancelled},
		{"failure", result{Exit: 2, Stdout: []byte("1\n")}, 0, ErrUnavailable},
	}
	for _, tt := range tests {
		t.Run(tt.name, func(t *testing.T) {
			got, err := helperBackend(&fakeRun{res: []result{tt.res}}).Choose("Pick", opts, 0)
			if !errors.Is(err, tt.wantErr) || got != tt.want {
				t.Fatalf("got %d, %v", got, err)
			}
		})
	}
	if _, err := helperBackend(&fakeRun{}).Choose("Pick", opts, 3); err == nil {
		t.Error("a default out of range was accepted")
	}
}

func TestHelperPassphraseTwice(t *testing.T) {
	f := &fakeRun{res: []result{ok(fxPass + "\n"), ok(fxPass + "\n")}}
	sec, err := helperBackend(f).Passphrase(VaultPassphrase.Twice())
	if err != nil || string(sec.Reveal()) != fxPass || len(f.cmds) != 2 {
		t.Fatalf("matching: %v, %d asks", err, len(f.cmds))
	}
	if decodeRequest(t, f.cmds[0]).Text == decodeRequest(t, f.cmds[1]).Text {
		t.Error("the second question does not say it is the confirmation")
	}
	// Two different entries, three times: ErrMismatch, no more asks, all wiped.
	a, b := []byte(fxPass+"\n"), []byte(fxPass+"x\n")
	f = &fakeRun{res: []result{{Stdout: a}, {Stdout: b}, ok(fxPass + "\n"), ok(fxPass + "x\n"), ok(fxPass + "\n"), ok(fxPass + "x\n")}}
	sec, err = helperBackend(f).Passphrase(VaultPassphrase.Twice())
	if !errors.Is(err, ErrMismatch) || sec.Len() != 0 || len(f.cmds) != 6 {
		t.Fatalf("mismatch: %v, %d asks", err, len(f.cmds))
	}
	if !bytes.Equal(a, make([]byte, len(a))) || !bytes.Equal(b, make([]byte, len(b))) {
		t.Error("buffers not wiped after a mismatch")
	}
	// Cancelling the second entry cancels.
	f = &fakeRun{res: []result{ok(fxPass + "\n"), {Exit: 1}}}
	if _, err = helperBackend(f).Passphrase(VaultPassphrase.Twice()); !errors.Is(err, ErrCancelled) {
		t.Fatalf("cancel on confirm: %v", err)
	}
}

// The timeout and the cancel of the native dialogs apply: the helper runs
// under a context that ends with them.
func TestHelperTimeoutAndCancel(t *testing.T) {
	var dl time.Duration
	run := func(ctx context.Context, c command) (result, error) {
		d, _ := ctx.Deadline()
		dl = time.Until(d)
		<-ctx.Done()
		return result{}, ctx.Err()
	}
	b := newNative(helperTool{}, firstHelper, run, 90*time.Millisecond)
	if _, err := b.Secret(req); !errors.Is(err, ErrTimeout) || dl > 90*time.Millisecond {
		t.Fatalf("err %v, deadline in %s", err, dl)
	}
	ctx, cancel := context.WithCancel(context.Background())
	errc := make(chan error, 1)
	bound := Bind(ctx, newNative(helperTool{}, firstHelper, run, time.Hour))
	go func() { _, err := bound.Secret(req); errc <- err }()
	time.Sleep(50 * time.Millisecond)
	cancel()
	select {
	case err := <-errc:
		if !errors.Is(err, ErrCancelled) || errors.Is(err, ErrTimeout) {
			t.Errorf("err = %v, want ErrCancelled", err)
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the helper was not stopped by the cancel")
	}
}

// A helper that prints more than 64 KiB is refused, not truncated, through
// the real runner.
func TestHelperOutputOverTheLimitIsRefused(t *testing.T) {
	run := func(ctx context.Context, c command) (result, error) {
		return execRunner(ctx, helper("flood", string(c.Stdin)))
	}
	sec, err := newNative(helperTool{}, firstHelper, run, time.Minute).Secret(req)
	if !errors.Is(err, ErrTooLarge) || sec.Len() != 0 {
		t.Fatalf("err %v len %d", err, sec.Len())
	}
}

// The helper has no form and shows nothing by itself: the caller asks box by
// box, and a recovery key or confirmation code stays on the terminal.
func TestHelperHasNoForm(t *testing.T) {
	f, ok := helperBackend(&fakeRun{}).(Former)
	if !ok {
		t.Fatal("native backends are Formers")
	}
	if _, err := f.Form([]SecretRequest{req}); !errors.Is(err, ErrNoForm) {
		t.Fatalf("form: %v", err)
	}
}

// A grid question (a permission) is a choose or a confirm to the helper.
func TestHelperGridQuestions(t *testing.T) {
	g := Grid{Rows: []Row{{Label: "Who", Value: "x\x1b"}}, Tail: "Allow?"}
	f := &fakeRun{res: []result{{Exit: 0}, ok("1\n")}}
	b := helperBackend(f).(Gridder)
	if yes, err := b.ConfirmGrid("", g); err != nil || !yes {
		t.Fatalf("confirm grid: %v, %v", yes, err)
	}
	if i, err := b.ChooseGrid("", g, []string{"a", "b"}, 0); err != nil || i != 1 {
		t.Fatalf("choose grid: %d, %v", i, err)
	}
	if k := decodeRequest(t, f.cmds[0]).Kind; k != "confirm" {
		t.Errorf("kind %s", k)
	}
	if q := decodeRequest(t, f.cmds[1]); q.Kind != "choose" || strings.Contains(q.Text, "\x1b") {
		t.Errorf("request %+v", q)
	}
}

// The helper's stderr is not kept: it is sent nowhere, so a value it wrote
// there is in no buffer that outlives the question.
func TestHelperStderrIsDiscarded(t *testing.T) {
	c := helperTool{}.build("/h", dialog{kind: dialogConfirm})
	if !c.NoStderr {
		t.Fatal("the helper's stderr is kept")
	}
	run := helper("echo", "hello\r\n")
	run.NoStderr = true
	r, err := execRunner(context.Background(), run)
	if err != nil || r.Exit != 3 || len(r.Stderr) != 0 || string(r.Stdout) != "hello\r\n" {
		t.Fatalf("got %q %q %d, %v", r.Stdout, r.Stderr, r.Exit, err)
	}
}
