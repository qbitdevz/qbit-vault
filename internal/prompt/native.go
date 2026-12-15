package prompt

import (
	"bytes"
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/qbitdevz/qbit-vault/internal/prompt/i18n"
	"github.com/qbitdevz/qbit-vault/internal/secret"
)

// The native backends ask in a dialog of the desktop session instead of the
// terminal, so an agent that owns the terminal (R9) cannot answer. Each one
// drives a helper program: PowerShell/WinForms, osascript, zenity or kdialog.
//
// What travels where: the helper script or argv holds the request text
// (name, reason, host, session, layer), never a value. The value comes back on
// the helper's own stdout, a private pipe between the two processes that the
// agent does not see; it is read as bytes and wiped after use. The helper's
// environment is the broker's own, with nothing added.

// dialogKind is what a dialog asks for.
type dialogKind int

const (
	dialogSecret dialogKind = iota
	dialogChoose
	dialogConfirm
)

// dialog is one question, as plain text safe to show: every piece of
// requester text went through escape, so it holds no control characters. The
// builders still encode it for their own language.
type dialog struct {
	kind    dialogKind
	title   string // the window title, always dialogTitle
	heading string // what the dialog is, inside the window
	text    string // lines separated by \n
	// rows and tail are text split for a grid: the request lines, then the
	// question. text holds both as plain lines.
	rows        []headerRow
	tail        string
	options     []string
	def         int
	visible     bool        // a secret dialog for a text field: no masking
	passphrase  bool        // a secret dialog that asks a passphrase, not a value
	fields      []formField // a form dialog's boxes
	okLabel     string      // the accept button, where the helper can set it
	cancelLabel string
	loc         i18n.Locale // the language of the texts above, for the builders
}

// command is a helper invocation. Stdin holds the script, when the helper
// reads one; it holds no secret. Env, when empty, is the caller's own.
type command struct {
	Path  string
	Args  []string
	Stdin []byte
	Env   []string
	// NoStderr sends the helper's stderr nowhere: nothing of it is kept.
	NoStderr bool
}

// result is what a helper did. Stdout may hold a secret: wipe it.
type result struct {
	Stdout, Stderr []byte
	Exit           int
}

// runner starts a helper and waits for it. It returns an error when the helper
// cannot start or ctx ends first; a helper that exits non-zero is a result.
type runner func(ctx context.Context, c command) (result, error)

// status is how a helper's exit reads for the question asked.
type status int

const (
	statusOK     status = iota // the user answered
	statusNo                   // the user declined a yes/no question
	statusCancel               // the user closed the dialog
	statusFail                 // the helper itself failed
)

// tool is one helper program.
type tool interface {
	name() string
	// program is the executable looked up on PATH.
	program() string
	// build is pure: path and the dialog in, the command out.
	build(path string, d dialog) command
	// classify reads a finished helper's exit.
	classify(d dialog, r result) status
}

func toolByName(name string) tool {
	switch name {
	case "osascript":
		return osascriptTool{}
	case "powershell":
		return powershellTool{}
	case "zenity":
		return zenityTool{}
	case "kdialog":
		return kdialogTool{}
	case HelperName:
		return helperTool{}
	}
	return nil
}

// Env is what SelectWith looks at, so tests can stand in for any platform.
type Env struct {
	GOOS     string
	Getenv   func(string) string
	LookPath func(string) (string, error)
	// Interactive reports whether this is a desktop session (Windows: not
	// session 0). Nil counts as true.
	Interactive func() bool
	// Exists reports whether a file is there (system helper locations).
	Exists func(string) bool
	// SystemRoot is the Windows directory from the system API; "" if unknown.
	SystemRoot func() string

	run runner // tests; nil means execRunner

	// facts reads the mode and owner of one entry without following it (a
	// link shows as a link) and readlink the target of one symbolic link,
	// as written in it: how the prompt helper's path is walked and checked
	// (walkHelper). Nil facts means no helper exists, so a test Env never
	// depends on the machine; nil readlink means the real one.
	facts    func(string) (fileFacts, error)
	readlink func(string) (string, error)
}

// linkTarget is the target of the link at p: the readlink seam, or the
// system's when a test did not set one.
func (e Env) linkTarget(p string) (string, error) {
	if e.readlink != nil {
		return e.readlink(p)
	}
	return osReadlink(p)
}

// nativeFor picks the native backend for the platform when a desktop session
// is available, or nil.
func nativeFor(e Env) (tool, string) {
	look := func(t tool) (tool, string) {
		if p, err := locate(e, t); err == nil {
			return t, p
		}
		return nil, ""
	}
	switch e.GOOS {
	case "windows":
		if e.Interactive != nil && !e.Interactive() {
			return nil, ""
		}
		return look(powershellTool{})
	case "darwin":
		// Over SSH there is no GUI to show a dialog on, unless the shell
		// runs inside a GUI app (Terminal, iTerm): those export
		// __CFBundleIdentifier or TERM_PROGRAM, and ssh does not forward them.
		ssh := e.Getenv("SSH_CONNECTION") != "" || e.Getenv("SSH_TTY") != ""
		gui := e.Getenv("__CFBundleIdentifier") != "" || e.Getenv("TERM_PROGRAM") != ""
		if ssh && !gui {
			return nil, ""
		}
		return look(osascriptTool{})
	case "linux":
		// Under WSL the dialog is the Windows one, whatever the Linux side
		// has: the user sits at the Windows desktop. The Windows
		// session check does not apply: powershell.exe starts in the
		// interactive session of the user who runs WSL.
		if isWSL(e) {
			if t, p := look(powershellTool{}); t != nil {
				return t, p
			}
		}
		if e.Getenv("DISPLAY") == "" && e.Getenv("WAYLAND_DISPLAY") == "" {
			return nil, ""
		}
		if t, p := look(zenityTool{}); t != nil {
			return t, p
		}
		return look(kdialogTool{})
	}
	return nil, ""
}

// isWSL reports whether this Linux process runs under WSL: the distribution
// name is exported, or Windows interop is registered.
func isWSL(e Env) bool {
	if e.Getenv("WSL_DISTRO_NAME") != "" {
		return true
	}
	if e.Exists != nil {
		return e.Exists(wslInteropPath)
	}
	_, err := os.Stat(wslInteropPath)
	return err == nil
}

// forced resolves a backend named by QBIT_VAULT_PROMPT. A named backend
// that cannot run is an error, never a quiet fall back to the terminal.
func forced(e Env, t tool) (string, error) {
	if t.name() == "powershell" && e.GOOS == "windows" && e.Interactive != nil && !e.Interactive() {
		return "", unavailableError{"prompt backend powershell is unavailable: this is not an interactive desktop session"}
	}
	p, err := locate(e, t)
	if err != nil {
		return "", unavailableError{fmt.Sprintf("prompt backend %s is unavailable: %v", t.name(), err)}
	}
	return p, nil
}

// Fixed locations of the system helpers. They are never looked up on PATH:
// anything that can put a file earlier on PATH could otherwise stand in for
// the dialog and receive the value. zenity and kdialog have no fixed
// location on Linux (distributions and package managers differ), so they
// are looked up on PATH.
const (
	winSystemRoot = `C:\Windows`
	winPowerShell = `\System32\WindowsPowerShell\v1.0\powershell.exe`
	wslPowerShell = "/mnt/c/Windows/System32/WindowsPowerShell/v1.0/powershell.exe"
	osascriptPath = "/usr/bin/osascript"
	// wslInteropPath exists when Windows interop is registered, which is how a
	// Linux process knows it runs under WSL.
	wslInteropPath = "/proc/sys/fs/binfmt_misc/WSLInterop"
)

// linuxHelperDirs are the only places zenity and kdialog are looked up, in
// order.
var linuxHelperDirs = []string{"/usr/bin", "/bin", "/usr/local/bin"}

// locate finds the helper of t, or says where it looked.
func locate(e Env, t tool) (string, error) {
	has := func(p string) bool {
		if e.Exists != nil {
			return e.Exists(p)
		}
		st, err := os.Stat(p)
		return err == nil && !st.IsDir()
	}
	var p string
	switch {
	case t.name() == "powershell" && e.GOOS == "windows":
		root := ""
		if e.SystemRoot != nil {
			root = e.SystemRoot()
		}
		if root == "" {
			root = winSystemRoot
		}
		p = strings.TrimRight(root, `\/`) + winPowerShell
	case t.name() == "powershell" && e.GOOS == "linux": // WSL
		p = wslPowerShell
	case t.name() == "osascript" && e.GOOS == "darwin":
		p = osascriptPath
	case t.name() == "powershell" || t.name() == "osascript":
		return "", fmt.Errorf("%s is not available on %s", t.program(), e.GOOS)
	default:
		// zenity and kdialog have no single fixed location on Linux, but they
		// are never taken from PATH either: a caller who controls PATH could
		// substitute a helper that answers by itself.
		for _, dir := range linuxHelperDirs {
			if c := dir + "/" + t.program(); has(c) {
				return c, nil
			}
		}
		return "", fmt.Errorf("%s not found in %s", t.program(), strings.Join(linuxHelperDirs, ", "))
	}
	if !has(p) {
		return "", fmt.Errorf("%s not found at %s", t.program(), p)
	}
	return p, nil
}

// newNative builds the backend over the helper at path. run is called for
// every dialog; each dialog is bounded by timeout.
func newNative(t tool, path string, run runner, timeout time.Duration) Backend {
	return &native{t: t, path: path, run: run, timeout: timeout, open: openConsole}
}

// newHelper builds the backend over a safe prompt helper: it starts the
// resolved file and says the path as written.
func newHelper(h helperProbe, run runner, timeout time.Duration) Backend {
	n := newNative(helperTool{}, h.exec, run, timeout).(*native)
	n.shown = h.path
	return n
}

type native struct {
	t       tool
	path    string // what is started
	shown   string // what is said of it: the path as written (helper only)
	run     runner
	timeout time.Duration
	open    func() (Terminal, error) // the terminal, for what a helper cannot show
	ctx     context.Context          // ends every dialog with it; nil is never
	loc     i18n.Locale              // the language of the texts the backend adds
}

// WithContext implements Contexter.
func (n *native) WithContext(ctx context.Context) Backend {
	c := *n
	c.ctx = ctx
	return &c
}

// WithLocale implements Localizer.
func (n *native) WithLocale(loc i18n.Locale) Backend {
	c := *n
	c.loc = loc
	return &c
}

func (n *native) Name() string { return n.t.name() }

// failed is the error of a dialog whose helper did not answer. A prompt
// helper is named by its path as written and by how it ended (its exit status
// or that it was killed), and by nothing it printed: its stdout and stderr
// can hold a value, so neither is ever put in an error. Any other dialog
// keeps its short message.
func (n *native) failed(r result) error {
	if n.t.name() != HelperName {
		return unavailableError{"the " + n.t.name() + " dialog failed"}
	}
	how := "gave an answer that is not valid"
	switch {
	case r.Exit < 0:
		how = "was killed"
	case r.Exit > 0:
		how = fmt.Sprintf("failed (exit status %d)", r.Exit)
	}
	return unavailableError{"the prompt helper " + n.where() + " " + how}
}

// cannotStart is the error of a dialog program that did not start; the
// system's own text is not repeated (it is not ours to vouch for).
func (n *native) cannotStart() error {
	if n.t.name() != HelperName {
		return unavailableError{"cannot start the " + n.t.name() + " dialog"}
	}
	return unavailableError{"cannot start the prompt helper " + n.where()}
}

// where is how the backend's program is named in a message: the path as
// written when there is one (a helper), else the path.
func (n *native) where() string {
	if n.shown != "" {
		return n.shown
	}
	return n.path
}

// ask runs one dialog. The caller wipes r.Stdout. A "no" to a question comes
// back as statusNo with a nil error.
func (n *native) ask(d dialog) (result, status, error) {
	return n.askWith(n.t.build(n.path, d), d)
}

// dialogChecker is implemented by a tool that accepts only some kinds of
// dialog: the others are refused before anything is started.
type dialogChecker interface {
	check(d dialog) error
}

// askWith runs a built helper command for dialog d.
func (n *native) askWith(c command, d dialog) (result, status, error) {
	if ck, ok := n.t.(dialogChecker); ok {
		if err := ck.check(d); err != nil {
			return result{}, statusFail, unavailableError{"the prompt helper " + n.where() + " cannot be asked this: " + err.Error()}
		}
	}
	ctx, cancel := context.WithTimeout(base(n.ctx), n.timeout)
	defer cancel()
	r, err := n.run(ctx, c)
	if err != nil {
		clear(r.Stdout)
		if errors.Is(err, context.DeadlineExceeded) {
			return result{}, statusFail, ErrTimeout
		}
		if errors.Is(err, context.Canceled) {
			return result{}, statusFail, ErrCancelled
		}
		if errors.Is(err, ErrTooLarge) {
			return result{}, statusFail, ErrTooLarge
		}
		return result{}, statusFail, n.cannotStart()
	}
	st := n.t.classify(d, r)
	switch st {
	case statusFail:
		clear(r.Stdout)
		return result{}, st, n.failed(r)
	case statusCancel:
		clear(r.Stdout)
		return result{}, st, ErrCancelled
	case statusNo:
		clear(r.Stdout)
		return result{}, st, nil
	}
	return r, st, nil
}

// read asks for a masked value and returns it as a secret named name.
func (n *native) read(name string, d dialog, kind inputKind) (secret.Secret, error) {
	r, st, err := n.ask(d)
	if err != nil {
		return secret.Secret{}, err
	}
	if st != statusOK {
		return secret.Secret{}, ErrCancelled
	}
	defer clear(r.Stdout)
	return secret.New(name, normalize(r.Stdout, kind)), nil
}

func (n *native) Secret(req SecretRequest) (secret.Secret, error) {
	return n.read(req.Name, secretDialog(n.loc, req), valueInput)
}

func (n *native) Passphrase(req PassphraseRequest) (secret.Secret, error) {
	for try := 1; ; try++ {
		d := passphraseDialog(n.loc, req, false)
		if try > 1 {
			d = retryDialog(n.loc, req)
		}
		first, err := n.read("passphrase", d, passphraseInput)
		if err != nil || !req.Confirm {
			return first, err
		}
		second, err := n.read("passphrase", passphraseDialog(n.loc, req, true), passphraseInput)
		if err != nil {
			first.Wipe()
			return secret.Secret{}, err
		}
		a, b := first.Reveal(), second.Reveal()
		same := subtle.ConstantTimeCompare(a, b) == 1
		clear(a)
		clear(b)
		second.Wipe()
		if same {
			return first, nil
		}
		first.Wipe()
		if try == maxPassphraseTries {
			return secret.Secret{}, ErrMismatch
		}
	}
}

func (n *native) Choose(q string, options []string, def int) (int, error) {
	if def < 0 || def >= len(options) {
		return 0, errors.New("prompt: default choice out of range")
	}
	return n.choose(chooseDialog(n.loc, q, options, def), len(options))
}

// choose asks d, a menu of count options, and returns the index chosen.
func (n *native) choose(d dialog, count int) (int, error) {
	r, st, err := n.ask(d)
	if err != nil {
		return 0, err
	}
	if st != statusOK {
		return 0, ErrCancelled
	}
	defer clear(r.Stdout)
	parse := parseChoice
	if p, ok := n.t.(choiceParser); ok {
		parse = p.parseChoice
	}
	i, ok := parse(r.Stdout, count)
	if !ok {
		return 0, ErrCancelled
	}
	return i, nil
}

// choiceParser is a tool whose menu answer is not the 1-based number of
// parseChoice (the prompt helper answers with the index from 0).
type choiceParser interface {
	parseChoice(out []byte, n int) (int, bool)
}

func (n *native) Confirm(q string) (bool, error) {
	return n.confirm(confirmDialog(n.loc, q))
}

// confirm asks d, a yes/no question; closing it is a no.
func (n *native) confirm(d dialog) (bool, error) {
	_, st, err := n.ask(d)
	if err != nil {
		if errors.Is(err, ErrCancelled) {
			return false, nil
		}
		return false, err
	}
	return st == statusOK, nil
}

// parseChoice reads the 1-based number a helper printed, at the start of its
// output, as a 0-based index into n options.
func parseChoice(out []byte, n int) (int, bool) {
	out = bytes.TrimSpace(out)
	end := 0
	for end < len(out) && out[end] >= '0' && out[end] <= '9' {
		end++
	}
	i, err := strconv.Atoi(string(out[:end]))
	if err != nil || i < 1 || i > n {
		return 0, false
	}
	return i - 1, true
}

// maxStderr bounds the helper stderr kept for classifying a failure.
const maxStderr = 4096

type capWriter struct{ b []byte }

func (w *capWriter) Write(p []byte) (int, error) {
	if room := maxStderr - len(w.b); room > 0 {
		w.b = append(w.b, p[:min(room, len(p))]...)
	}
	return len(p), nil
}

// detachCmd is detach; a test replaces it to fail the step after the start.
var detachCmd = detach

// execRunner runs the helper as a child process. Its stdout is read into one
// buffer sized up front, so the value is never copied by a growing buffer; the
// rest of an oversized output is discarded.
func execRunner(ctx context.Context, c command) (result, error) {
	cmd := exec.CommandContext(ctx, c.Path, c.Args...)
	if len(c.Env) > 0 {
		cmd.Env = c.Env
	}
	cmd.Stdin = bytes.NewReader(c.Stdin)
	cmd.WaitDelay = 2 * time.Second
	afterStart, release := detachCmd(cmd)
	defer release() // after the Wait of every path below
	var errOut capWriter
	if !c.NoStderr {
		cmd.Stderr = &errOut
	}
	pipe, err := cmd.StdoutPipe()
	if err != nil {
		return result{}, err
	}
	if err := cmd.Start(); err != nil {
		return result{}, err
	}
	// A cancel or a timeout that lands between Start and here has already
	// killed the process (with no job yet, on Windows): do not go on to set it
	// up, and report the end of the context, not the failure of a step on a
	// process that was already going away.
	err = ctx.Err()
	if err == nil {
		err = afterStart()
	}
	if err != nil {
		// Kill it the way the context does: the whole process group on
		// POSIX, the job (or the process when there is none) on Windows, so
		// a child forked in these first moments does not survive either.
		if cmd.Cancel != nil {
			_ = cmd.Cancel()
		} else {
			_ = cmd.Process.Kill()
		}
		_ = cmd.Wait()
		if ctx.Err() != nil {
			return result{}, ctx.Err()
		}
		return result{}, err
	}
	// The reading is its own goroutine so the call ends with the context
	// even when something still holds the pipe open (a child of the helper
	// that outlives it): the process is killed (the whole group, where there
	// is one), the read end is closed to free the reader, and only then is
	// buf touched again. Where closing does not free the reader (a console
	// pipe that is not pollable) the call still ends after WaitDelay and the
	// reader wipes buf itself when it returns.
	buf := make([]byte, maxInput)
	var n int
	var over bool
	read := make(chan struct{})
	go func() {
		defer close(read)
		n, _ = io.ReadFull(pipe, buf)
		if over = n == len(buf); over {
			_, _ = io.Copy(io.Discard, pipe)
		}
		if ctx.Err() != nil {
			clear(buf)
		}
	}()
	select {
	case <-read:
	case <-ctx.Done():
		_ = pipe.Close()
		select {
		case <-read:
		case <-time.After(cmd.WaitDelay):
			_ = cmd.Wait()
			return result{}, ctx.Err()
		}
	}
	werr := cmd.Wait()
	if ctx.Err() != nil {
		clear(buf)
		return result{}, ctx.Err()
	}
	if over {
		// Refuse rather than return a truncated value.
		clear(buf)
		return result{}, ErrTooLarge
	}
	res := result{Stdout: buf[:n], Stderr: errOut.b}
	var ee *exec.ExitError
	switch {
	case werr == nil:
	case errors.As(werr, &ee):
		res.Exit = ee.ExitCode()
	default:
		clear(buf)
		return result{}, werr
	}
	return res, nil
}
