package prompt

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path/filepath"
	"strconv"
	"strings"
)

// The prompt helper is a program the user (root) installs on a machine that
// has no dialog to show, such as a server an agent runs on, so the question
// can be shown somewhere the agent's tools cannot reach (a window on the
// human's machine, a code on another device). The contract is
// docs/PROMPT_HELPER.md (odd/tasks/issues-118-119.md S6, S7).
//
// It is one more tool of the native framework, so the timeout, the cancel,
// the 64 KiB cap, the wiping and the escaping of every text are the ones of
// zenity and the others. What is different is where it lives and how it is
// trusted: only at a fixed path that root owns, in directories only root can
// write. It is never taken from PATH, an environment variable or a flag
// (L3): anything the agent could point qbit-vault at would be a program of its
// own that approves its own questions. The helper answers questions; it
// never mints, sees or redeems a prompt token (S7).

// HelperName is the name of the helper backend (QBIT_VAULT_PROMPT=helper).
const HelperName = "helper"

// helperPaths are the only places the helper is looked for, in order. The
// first one that exists decides: an unsafe file there is not skipped in
// favor of the second.
var helperPaths = []string{
	"/usr/local/libexec/qbit-vault/prompt-helper",
	"/usr/libexec/qbit-vault/prompt-helper",
}

// helperProtocol is the version of the request.
const helperProtocol = 1

// fileFacts is what the safety check reads of a file, from the system's own
// answer (stat after the symbolic links were followed).
type fileFacts struct {
	Mode fs.FileMode
	UID  uint32
}

// helperSupported reports whether the helper backend exists on goos.
func helperSupported(goos string) bool { return goos == "linux" || goos == "darwin" }

type helperState int

const (
	helperAbsent helperState = iota // nothing at the fixed paths, or not supported here
	helperSafe                      // there, and safe to run
	helperUnsafe                    // there, and not safe: never run
)

// helperProbe is what the fixed paths hold.
type helperProbe struct {
	path   string // the fixed path found (not the target of a link)
	state  helperState
	reason string // why it is unsafe
}

// notUsed is the sentence doctor and a forced selection give for an unsafe
// helper.
func (p helperProbe) notUsed() string {
	return "helper " + p.path + " is not used: " + p.reason
}

// probeHelper looks at the fixed paths through the seams of e. An Env without
// them (a test's) has no helper.
func probeHelper(e Env) helperProbe {
	if !helperSupported(e.GOOS) || e.resolve == nil || e.facts == nil {
		return helperProbe{}
	}
	for _, p := range helperPaths {
		resolved, err := e.resolve(p)
		if err != nil {
			if errors.Is(err, fs.ErrNotExist) {
				continue
			}
			return helperProbe{p, helperUnsafe, "it cannot be inspected: " + err.Error()}
		}
		if reason := helperUnsafeReason(e, p, resolved); reason != "" {
			return helperProbe{p, helperUnsafe, reason}
		}
		return helperProbe{path: p, state: helperSafe}
	}
	return helperProbe{}
}

// helperUnsafeReason is why the file at path (a link resolved to resolved)
// cannot be trusted, or "" when it can: a regular, executable file owned by
// root and not writable by group or others, and every directory from its
// parent up to / (the ones of the path as written and the ones of its
// target) owned by root and not writable by group or others. Whoever could
// write any of them could replace the program between this check and its
// start, or the link that points to it.
func helperUnsafeReason(e Env, path, resolved string) string {
	f, err := e.facts(resolved)
	if err != nil {
		return resolved + " cannot be inspected: " + err.Error()
	}
	switch {
	case !f.Mode.IsRegular():
		return resolved + " is not a regular file"
	case f.Mode.Perm()&0o111 == 0:
		return resolved + " is not executable"
	case f.UID != 0:
		return fmt.Sprintf("%s is owned by uid %d, not root", resolved, f.UID)
	case f.Mode.Perm()&0o022 != 0:
		return resolved + " is writable by group or others"
	}
	seen := map[string]bool{}
	for _, start := range []string{filepath.Dir(path), filepath.Dir(resolved)} {
		for d := start; ; d = filepath.Dir(d) {
			if !seen[d] {
				seen[d] = true
				if reason := helperDirReason(e, d); reason != "" {
					return reason
				}
			}
			if d == "/" || d == "." || d == filepath.Dir(d) {
				break
			}
		}
	}
	return ""
}

func helperDirReason(e Env, dir string) string {
	f, err := e.facts(dir)
	switch {
	case err != nil:
		return "directory " + dir + " cannot be inspected: " + err.Error()
	case !f.Mode.IsDir():
		return "directory " + dir + " is not a directory"
	case f.UID != 0:
		return fmt.Sprintf("directory %s is owned by uid %d, not root", dir, f.UID)
	case f.Mode.Perm()&0o022 != 0:
		return "directory " + dir + " is writable by group or others"
	}
	return ""
}

// forcedHelper resolves QBIT_VAULT_PROMPT=helper: an error that says why when
// the helper cannot be used, never a fall back to another backend.
func forcedHelper(e Env) (string, error) {
	if !helperSupported(e.GOOS) {
		return "", unavailableError{"prompt backend helper is unavailable: it is supported on Linux and macOS only"}
	}
	switch p := probeHelper(e); p.state {
	case helperSafe:
		return p.path, nil
	case helperUnsafe:
		return "", unavailableError{"prompt backend helper is unavailable: " + p.notUsed()}
	}
	return "", unavailableError{"prompt backend helper is unavailable: no prompt helper is installed at " + strings.Join(helperPaths, " or ")}
}

// HelperProblem is doctor's warning about a prompt helper that is installed
// but not safe, so it is not used: "helper <path> is not used: <reason>". It
// is "" when there is none, when QBIT_VAULT_PROMPT names a backend (a named
// helper that is unsafe is already the error of Describe), and where the
// helper does not exist. It starts nothing.
func HelperProblem(getenv func(string) string) string {
	return helperProblemWith(systemEnv(getenv))
}

func helperProblemWith(e Env) string {
	if e.Getenv(EnvBackend) != "" {
		return ""
	}
	if p := probeHelper(e); p.state == helperUnsafe {
		return p.notUsed()
	}
	return ""
}

// ---- the tool ----

type helperTool struct{}

func (helperTool) name() string    { return HelperName }
func (helperTool) program() string { return "prompt-helper" }

// helperRequest is the one JSON object a helper reads on its stdin. Every
// text in it went through escape, so it holds no control character; none of
// it is a value.
type helperRequest struct {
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

// helperKind is the name of what d asks for in the request.
func (d dialog) helperKind() string {
	switch d.kind {
	case dialogSecret:
		if d.passphrase {
			return "passphrase"
		}
		return "secret"
	case dialogChoose:
		return "choose"
	}
	// A form and a show dialog are never sent to a helper (it has neither);
	// a yes/no question is the only one that cannot hold a value.
	return "confirm"
}

// build gives the helper no argument: the request is on its stdin.
func (helperTool) build(path string, d dialog) command {
	opts := make([]string, len(d.options))
	copy(opts, d.options)
	ok, _ := d.buttons()
	loc := string(d.loc)
	if loc == "" {
		loc = "en"
	}
	var b bytes.Buffer
	enc := json.NewEncoder(&b)
	enc.SetEscapeHTML(false)
	_ = enc.Encode(helperRequest{V: helperProtocol, Kind: d.helperKind(), Title: d.title, Text: d.plain(), Options: opts, Default: d.def, Label: ok, Visible: d.visible, Locale: loc})
	return command{Path: path, Stdin: b.Bytes()}
}

// classify: 0 is an answer, 1 is no (a question) or cancelled (a value or a
// menu), anything else is the helper failing. A menu answer that is not an
// index of the options is a failure too.
func (t helperTool) classify(d dialog, r result) status {
	st := exitOneIsNo(d, r.Exit)
	if st == statusOK && d.kind == dialogChoose {
		if _, ok := t.parseChoice(r.Stdout, len(d.options)); !ok {
			return statusFail
		}
	}
	return st
}

// parseChoice reads the answer of a menu: the index of the option, from 0,
// as digits and nothing else but the line end.
func (helperTool) parseChoice(out []byte, n int) (int, bool) {
	out = bytes.TrimSpace(out)
	if len(out) == 0 || len(out) > 9 {
		return 0, false
	}
	for _, c := range out {
		if c < '0' || c > '9' {
			return 0, false
		}
	}
	i, err := strconv.Atoi(string(out))
	if err != nil || i >= n {
		return 0, false
	}
	return i, true
}
