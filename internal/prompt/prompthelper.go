package prompt

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"path"
	"strconv"
	"strings"
)

// The prompt helper is a program the user (root) installs on a machine that
// has no dialog to show, such as a server an agent runs on, so the question
// can be shown somewhere the agent's tools cannot reach (a window on the
// human's machine, a code on another device). The contract is
// docs/PROMPT_HELPER.md.
//
// It is one more tool of the native framework, so the timeout, the cancel,
// the 64 KiB cap, the wiping and the escaping of every text are the ones of
// zenity and the others. What is different is where it lives and how it is
// trusted: only at a fixed path that root owns, in directories only root can
// write, and what is started is the resolved file, never the path as written
// (a link of the chain could be repointed between the check and the start).
// It is never taken from PATH, an environment variable or a flag, because
// anything the agent could point qbit-vault at would be a program of its own
// that approves its own questions. The helper answers questions; it never
// mints, sees or redeems a prompt token.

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
// answer for that very entry (Lstat: a symbolic link is not followed, it
// shows as a link).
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
	path   string // the fixed path found, as written (what doctor and Describe say)
	exec   string // what is started: the real path the walk ended at (helperSafe only)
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
	if !helperSupported(e.GOOS) || e.facts == nil {
		return helperProbe{}
	}
	for _, p := range helperPaths {
		file, reason, missing := walkHelper(e, p)
		switch {
		case missing:
			continue
		case reason != "":
			return helperProbe{path: p, state: helperUnsafe, reason: reason}
		}
		return helperProbe{path: p, exec: file, state: helperSafe}
	}
	return helperProbe{}
}

// maxHelperLinks bounds the symbolic links one path may go through.
const maxHelperLinks = 40

// walkItem is one component still to be walked. via and target are the link
// (and what it says) the component came out of, "" for the path as written.
type walkItem struct{ name, via, target string }

// walkNames splits a path into the components to walk, in reverse (the last
// one first): the caller appends them to a stack that is popped from the end,
// so the walk visits them first to last. It holds the one rule about ".": a "." is
// kept, and a trailing "/" counts as one, because both make the system answer
// ENOTDIR when what precedes them is a file ("file/", "file/."), so the walk
// must still have something to walk after the file and refuse it. On a
// directory a "." does nothing, and walkHelper skips it there.
func walkNames(p string) []string {
	if strings.HasSuffix(p, "/") {
		p += "."
	}
	parts := strings.Split(p, "/")
	names := make([]string, 0, len(parts))
	for i := len(parts) - 1; i >= 0; i-- {
		if parts[i] != "" {
			names = append(names, parts[i])
		}
	}
	return names
}

// walkHelper resolves p and checks it in the same walk, from "/", the way
// the system resolves a path, so what was checked is what the path leads to
// and nothing is read twice:
//
//   - cur is always a real directory (no link in it). It starts at "/", and
//     a directory is entered only after its own facts were read: it must be
//     owned by root and not writable by group or others. Every entry is read
//     (Lstat) inside a directory that was already checked, so nobody but
//     root can swap what the next read finds; the path is never handed to
//     the system to resolve in one go (a resolve followed by a walk would
//     be two reads that someone can slip between).
//   - a link is read with Readlink: an absolute target restarts at "/", a
//     relative one continues from cur, and the components of the target are
//     walked before the rest of the path, so "..", after a link to a
//     directory, is the parent of where the link really points (the real
//     parent of cur), never of the link's own directory.
//   - the entry the walk ends at must be a regular, executable file owned by
//     root and not writable by group or others.
//
// It returns the real path of that file (what is run), or why it is not
// safe, or missing when there is nothing at p (a link to nothing is not
// missing: it decides). A directory that fails its check does not stop the
// walk, which still has to tell a helper that is not there from one that is
// unsafe, but the answer can no longer be "safe": the first such directory
// is the reason, unless the file itself is worse.
func walkHelper(e Env, p string) (file, reason string, missing bool) {
	if !path.IsAbs(p) {
		return "", p + " is not an absolute path", false
	}
	var todo []walkItem
	push := func(path, via, target string) {
		for _, name := range walkNames(path) {
			todo = append(todo, walkItem{name, via, target})
		}
	}
	push(p, "", "")

	cur, badDir := "/", ""
	if f, err := e.facts(cur); err != nil {
		badDir = "directory / cannot be inspected: " + err.Error()
	} else {
		badDir = helperDirReason(cur, f)
	}
	links := 0
	for len(todo) > 0 {
		it := todo[len(todo)-1]
		todo = todo[:len(todo)-1]
		if it.name == "." { // see walkNames
			continue
		}
		if it.name == ".." {
			cur = path.Dir(cur) // the parent of the real directory; "/" has none
			continue
		}
		child := path.Join(cur, it.name)
		f, err := e.facts(child)
		if err != nil {
			switch {
			case errors.Is(err, fs.ErrNotExist) && it.via != "":
				return "", it.via + " is a link to " + it.target + ", which does not exist", false
			case errors.Is(err, fs.ErrNotExist):
				return "", "", true
			}
			return "", child + " cannot be inspected: " + err.Error(), false
		}
		switch {
		case f.Mode&fs.ModeSymlink != 0:
			if links++; links > maxHelperLinks {
				return "", p + " goes through too many links", false
			}
			target, err := e.linkTarget(child)
			if err != nil {
				return "", child + " cannot be inspected: " + err.Error(), false
			}
			if path.IsAbs(target) {
				cur = "/"
			}
			push(target, child, target)
		case f.Mode.IsDir():
			if len(todo) == 0 {
				return "", child + " is not a regular file", false
			}
			cur = child
			if badDir == "" {
				badDir = helperDirReason(cur, f)
			}
		default:
			if len(todo) > 0 {
				return "", child + " is not a directory", false
			}
			if r := helperFileReason(child, f); r != "" {
				return "", r, false
			}
			if badDir != "" {
				return "", badDir, false
			}
			return child, "", false
		}
	}
	return "", cur + " is not a regular file", false
}

// helperFileReason is why the file at file cannot be trusted, or "": a
// regular, executable file owned by root and not writable by group or others.
func helperFileReason(file string, f fileFacts) string {
	switch {
	case !f.Mode.IsRegular():
		return file + " is not a regular file"
	case f.Mode.Perm()&0o111 == 0:
		return file + " is not executable"
	case f.UID != 0:
		return fmt.Sprintf("%s is owned by uid %d, not root", file, f.UID)
	case f.Mode.Perm()&0o022 != 0:
		return file + " is writable by group or others"
	}
	return ""
}

// helperDirReason is why the directory dir cannot be trusted, or "": whoever
// can write it can replace what it holds, or a link that points elsewhere.
func helperDirReason(dir string, f fileFacts) string {
	switch {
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
func forcedHelper(e Env) (helperProbe, error) {
	if !helperSupported(e.GOOS) {
		return helperProbe{}, unavailableError{"prompt backend helper is unavailable: it is supported on Linux and macOS only"}
	}
	switch p := probeHelper(e); p.state {
	case helperSafe:
		return p, nil
	case helperUnsafe:
		return helperProbe{}, unavailableError{"prompt backend helper is unavailable: " + p.notUsed()}
	}
	return helperProbe{}, unavailableError{"prompt backend helper is unavailable: no prompt helper is installed at " + strings.Join(helperPaths, " or ")}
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

// helperKind is the name of what d asks for in the request, and false for a
// dialog a helper cannot be asked. The mapping is explicit: a form and a show
// dialog (a recovery key, a confirmation code) are never sent to a helper,
// and a kind added later must be mapped here before a helper sees it, never
// become a yes/no question by default.
func (d dialog) helperKind() (string, bool) {
	switch d.kind {
	case dialogConfirm:
		return "confirm", true
	case dialogChoose:
		return "choose", true
	case dialogSecret:
		if d.passphrase {
			return "passphrase", true
		}
		return "secret", true
	}
	return "", false
}

// check refuses a dialog a helper cannot be asked (dialogChecker): the
// question fails closed, nothing is started.
func (helperTool) check(d dialog) error {
	if _, ok := d.helperKind(); !ok {
		return fmt.Errorf("dialog kind %d is not one a prompt helper answers", int(d.kind))
	}
	return nil
}

// helperEnv is the whole environment of the helper: nothing comes from the
// caller. An agent that runs qbit-vault itself sets that environment, so
// BASH_ENV, PATH, LD_PRELOAD or HOME would decide what the helper executes
// (approve a grant, copy a typed value). The helper reads any setting of its
// own from root-owned files (docs/PROMPT_HELPER.md).
var helperEnv = []string{"PATH=/usr/sbin:/usr/bin:/sbin:/bin", "LANG=C.UTF-8"}

// build gives the helper no argument and the fixed environment: the request
// is on its stdin. It fails closed on its own, whatever check did before: a
// dialog with no name for a helper gets a command with no program and no
// request (it cannot start), never a request with an empty or a guessed kind.
func (helperTool) build(program string, d dialog) command {
	kind, known := d.helperKind()
	if !known {
		return command{}
	}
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
	_ = enc.Encode(helperRequest{V: helperProtocol, Kind: kind, Title: d.title, Text: d.plain(), Options: opts, Default: d.def, Label: ok, Visible: d.visible, Locale: loc})
	return command{Path: program, Stdin: b.Bytes(), Env: append([]string(nil), helperEnv...), NoStderr: true}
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

// maxChoiceDigits bounds the digits of a menu answer: nine decimal digits
// always fit an int (even on 32 bits), so Atoi cannot overflow, and no menu
// has a billion options.
const maxChoiceDigits = 9

// parseChoice reads the answer of a menu: the index of the option, from 0,
// as ASCII digits without a leading zero (but "0" itself) and nothing else
// but one line end, "\n" or "\r\n".
func (helperTool) parseChoice(out []byte, n int) (int, bool) {
	if b, ok := bytes.CutSuffix(out, []byte("\r\n")); ok {
		out = b
	} else {
		out = bytes.TrimSuffix(out, []byte("\n"))
	}
	if len(out) == 0 || len(out) > maxChoiceDigits || len(out) > 1 && out[0] == '0' {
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
