// Package prompt asks the user for secret values, passphrases and
// confirmations out of band: from the controlling terminal, never from the
// process stdin or the model's output (docs/PRD.md § 5.2).
//
// A value is read as bytes with echo off and handed back as a secret.Secret;
// nothing the user types is ever written back to the terminal.
package prompt

import (
	"context"
	"crypto/subtle"
	"errors"
	"fmt"
	"io"
	"os"
	"os/exec"
	"runtime"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/qbitdevz/qbit-vault/internal/prompt/i18n"
	"github.com/qbitdevz/qbit-vault/internal/secret"
)

// EnvBackend is the environment variable that forces a prompt backend.
const EnvBackend = "QBIT_VAULT_PROMPT"

// EnvTimeout sets how long a prompt waits for the user, as a Go duration.
const EnvTimeout = "QBIT_VAULT_PROMPT_TIMEOUT"

// The prompt timeout when EnvTimeout is unset, and its bounds.
const (
	DefaultTimeout = 5 * time.Minute
	MinTimeout     = 10 * time.Second
	MaxTimeout     = time.Hour
)

var (
	// ErrCancelled means the user gave up (Ctrl-C, end of input).
	ErrCancelled = errors.New("cancelled")
	// ErrUnavailable means the backend cannot ask: there is no controlling
	// terminal, or the native helper is missing or failed.
	ErrUnavailable = errors.New("prompt backend unavailable")
	// ErrMismatch means the two passphrase entries differ.
	ErrMismatch = errors.New("passphrases do not match")
	// ErrUnknownBackend means QBIT_VAULT_PROMPT names no backend.
	ErrUnknownBackend = errors.New("unknown prompt backend")
	// ErrTimeout means the user did not answer in time.
	ErrTimeout = errors.New("No answer in time; nothing was saved.")
	// ErrBadTimeout means QBIT_VAULT_PROMPT_TIMEOUT is not a duration in bounds.
	ErrBadTimeout = errors.New("invalid prompt timeout")
	// ErrTrailingInput means more input followed Enter in a hidden read, as
	// with a multi-line paste. The extra text is discarded, not left for the
	// next program on the terminal.
	ErrTrailingInput = errors.New("the input continued after Enter; paste a single line, or use --stdin for multi-line values")
	// ErrTooLarge means the input exceeded the read bound; it is refused and
	// wiped, never truncated.
	ErrTooLarge = errors.New("the value is too large (over 64 KiB)")
)

// unavailableError is an ErrUnavailable with its own message.
type unavailableError struct{ msg string }

func (e unavailableError) Error() string        { return e.msg }
func (e unavailableError) Is(target error) bool { return target == ErrUnavailable }

// ErrNoTerminal is the ErrUnavailable of a process without a controlling
// terminal.
var ErrNoTerminal = unavailableError{"no controlling terminal available"}

// SecretRequest is what the capture prompt shows next to the input (R-CAP-02).
type SecretRequest struct {
	Name    string
	Reason  string // verbatim from the requester; escaped when shown
	Host    string
	Session string
	Project string // project label, "" for the global layer
	// Existing reports that a value is already stored under Name.
	Existing bool
	// Label names the field in a capture of several (default the name).
	Label string
	// Visible is a text field (R-CAP-09): shown while typed, not masked.
	Visible bool
	// Field and Fields place this box in a capture of several: "Field of
	// Fields". Fields <= 1 is a single capture.
	Field, Fields int
	// Description is the requester's description of the field (escaped
	// when shown).
	Description string
	// Stored names the other fields of the request that are already stored
	// and get no box (R-CAP-08).
	Stored []string
	// Similar lists stored names that look like Name, each already written
	// "NAME (layer)" (escaped when shown). Only names the requester's
	// directory can resolve; never a value. Empty adds no line.
	Similar []string
	// OffConvention reports that Name does not follow the naming convention
	// (docs/NAMING.md): the form adds a note line. False adds nothing.
	OffConvention bool
	// Heading turns the request into a plain question (the joiner's
	// confirmation code): the heading and Reason, none of the request lines
	// of a capture.
	Heading string
}

// PassphraseRequest says what a passphrase prompt protects, so the user does
// not type the wrong secret.
type PassphraseRequest struct {
	// ID names one of qbit-vault's own passphrases ("vault", "export",
	// "import", "sshkey"): its heading, label and second entry then come from the
	// catalogue in the dialog's language, and the three fields below hold the
	// English text of the same.
	ID string
	// Heading names the dialog (default Label).
	Heading string
	// Label is the question of the first entry.
	Label string
	// Again is the question of the second entry, when Confirm is set.
	Again string
	// Confirm asks twice and refuses two different entries.
	Confirm bool
	// Reason says who needs the passphrase and why, when the user did not
	// start the command (an agent call that finds the vault locked). It is
	// shown above the entry and never holds a value.
	Reason string
	// Subject is what the passphrase opens, for the ID that names it: the file
	// of an SSH key ("sshkey"). Shown as given, never a value.
	Subject string
	// Who and Needed let the dialog show the same facts as two rows instead
	// of the Reason sentence: who asks and the credential names the call needs
	// (already validated names, never a value). Needed empty means no
	// "Needed for" row.
	Who, Needed string
}

// The passphrases qbit-vault asks for.
var (
	// VaultPassphrase unlocks or creates the vault key (passphrase mode).
	VaultPassphrase = PassphraseRequest{ID: "vault", Heading: "Vault passphrase", Label: "Vault passphrase", Again: "Type the passphrase again"}
	// ExportPassphrase protects an export file; ask it Twice.
	ExportPassphrase = PassphraseRequest{ID: "export", Heading: "Export passphrase", Label: "Export passphrase (protects this backup file)", Again: "Type the export passphrase again"}
	// ImportPassphrase opens an export file.
	ImportPassphrase = PassphraseRequest{ID: "import", Heading: "Export passphrase", Label: "Passphrase of the export file"}
)

// SSHKeyPassphrase asks the passphrase of the SSH key file path, which
// ssh-import opens. Its texts come from the catalogue, so the dialog is in the
// dialog language like the other passphrases; the fields hold the English text.
func SSHKeyPassphrase(path string) PassphraseRequest {
	return PassphraseRequest{ID: "sshkey", Heading: "SSH key passphrase", Label: "Passphrase of the SSH key " + path, Subject: path}
}

// Twice is r asked twice.
func (r PassphraseRequest) Twice() PassphraseRequest {
	r.Confirm = true
	return r
}

// texts are the heading, the first question and the second question of r in
// loc: qbit-vault's own passphrases come from the catalogue, any other text
// is shown as given.
func (r PassphraseRequest) texts(loc i18n.Locale) (heading, label, again string) {
	switch r.ID {
	case "vault":
		heading = loc.T("pass.vault.heading")
		if r.Confirm {
			heading = loc.T("pass.vault.heading_create")
		}
		return heading, loc.T("pass.vault.label"), loc.T("pass.vault.again")
	case "export":
		return loc.T("pass.export.heading"), loc.T("pass.export.label"), loc.T("pass.export.again")
	case "import":
		return loc.T("pass.import.heading"), loc.T("pass.import.label"), loc.T("pass.again")
	case "sshkey":
		return loc.T("pass.sshkey.heading"), loc.T("pass.sshkey.label", r.Subject), loc.T("pass.again")
	}
	heading, label, again = r.Heading, r.Label, r.Again
	if again == "" {
		again = loc.T("pass.again")
	}
	if heading == "" {
		heading = label
	}
	return heading, label, again
}

// headingIn is the heading of the first entry of r in loc.
func (r PassphraseRequest) headingIn(loc i18n.Locale) string {
	h, _, _ := r.texts(loc)
	return h
}

// neededRows are the rows of an unlock asked for named credentials: who asks
// and what for. No names, no rows (the Reason sentence stays as it was).
func (r PassphraseRequest) neededRows(loc i18n.Locale) []headerRow {
	if r.Needed == "" {
		return nil
	}
	var rows []headerRow
	if r.Who != "" {
		rows = append(rows, headerRow{label: loc.T("row.who"), value: escape(r.Who)})
	}
	return append(rows, headerRow{label: loc.T("row.needed_for"), value: escape(r.Needed), mark: MarkKey})
}

// Backend asks the user. Every method blocks until the user answers.
type Backend interface {
	Name() string
	// Secret reads a masked value. The caller wipes it.
	Secret(req SecretRequest) (secret.Secret, error)
	// Choose shows a numbered menu and returns the chosen index; def is the
	// index taken on an empty answer.
	Choose(q string, options []string, def int) (int, error)
	// Confirm asks a yes/no question; only y or yes answers true.
	Confirm(q string) (bool, error)
	// Passphrase reads a masked passphrase, twice when req.Confirm is set.
	Passphrase(req PassphraseRequest) (secret.Secret, error)
}

// Localizer is a backend whose dialogs can be shown in another language than
// English: the texts the backend adds around a question (buttons, headings,
// labels) come from the catalogue in that language. The question itself is
// already text in the caller's language.
type Localizer interface {
	// WithLocale returns the backend showing its own texts in loc.
	WithLocale(loc i18n.Locale) Backend
}

// BindLocale shows b's dialogs in loc when b supports it. Any other backend is
// returned as it is.
func BindLocale(b Backend, loc i18n.Locale) Backend {
	if l, ok := b.(Localizer); ok {
		return l.WithLocale(loc)
	}
	return b
}

// Terminal is the seam under the tty backend: a console with an echoed line
// read and a hidden one. Reads return io.EOF at the end of input, ErrCancelled
// on Ctrl-C and ctx.Err() when ctx ends first (the terminal must be left as it
// was found); a hidden read that was followed by more input returns
// ErrTrailingInput. The line terminator is not part of the result.
type Terminal interface {
	io.Writer
	ReadLine(ctx context.Context) ([]byte, error)
	ReadHidden(ctx context.Context) ([]byte, error)
	Close() error
}

// Select picks the backend for this machine: QBIT_VAULT_PROMPT when it is
// set, else the platform's native dialog when a desktop session is available,
// else the prompt helper when a safe one is installed (docs/PROMPT_HELPER.md),
// else the terminal. The wait is bounded by QBIT_VAULT_PROMPT_TIMEOUT.
func Select(getenv func(string) string) (Backend, error) {
	return SelectWith(systemEnv(getenv))
}

// systemEnv is the Env of this machine.
func systemEnv(getenv func(string) string) Env {
	return Env{GOOS: runtime.GOOS, Getenv: getenv, LookPath: exec.LookPath, Interactive: interactiveSession, SystemRoot: systemRoot, facts: lstatFacts}
}

// ResolveTimeout is how long a prompt waits for the user: EnvTimeout when set
// (a duration within MinTimeout and MaxTimeout, else ErrBadTimeout), else
// DefaultTimeout.
func ResolveTimeout(getenv func(string) string) (time.Duration, error) {
	v := getenv(EnvTimeout)
	if v == "" {
		return DefaultTimeout, nil
	}
	d, err := time.ParseDuration(v)
	if err != nil || d < MinTimeout || d > MaxTimeout {
		return 0, fmt.Errorf("%w: %s must be a duration between %s and %s", ErrBadTimeout, EnvTimeout, MinTimeout, MaxTimeout)
	}
	return d, nil
}

// SelectWith is Select over an Env, for tests.
func SelectWith(e Env) (Backend, error) {
	timeout, err := ResolveTimeout(e.Getenv)
	if err != nil {
		return nil, err
	}
	run := e.run
	if run == nil {
		run = execRunner
	}
	switch name := e.Getenv(EnvBackend); name {
	case "":
		if t, path := nativeFor(e); t != nil {
			return newNative(t, path, run, timeout), nil
		}
		if h := probeHelper(e); h.state == helperSafe {
			return newHelper(h, run, timeout), nil
		}
		return New(openConsole, Timeout(timeout)), nil
	case TerminalName:
		return New(openConsole, Timeout(timeout)), nil
	case "osascript", "powershell", "zenity", "kdialog":
		t := toolByName(name)
		path, err := forced(e, t)
		if err != nil {
			return nil, err
		}
		return newNative(t, path, run, timeout), nil
	case HelperName:
		h, err := forcedHelper(e)
		if err != nil {
			return nil, err
		}
		return newHelper(h, run, timeout), nil
	default:
		if b, ok := testBackend(name, e); ok {
			return b, nil
		}
		return nil, fmt.Errorf("%w: %s=%q; use tty, osascript, powershell, zenity, kdialog or helper", ErrUnknownBackend, EnvBackend, name)
	}
}

// TerminalName is the name of the terminal backend (Backend.Name, Describe,
// QBIT_VAULT_PROMPT=tty).
const TerminalName = "tty"

// HelperHint is what doctor, init and the installer say on a Linux desktop
// where no dialog helper can run (MissingHelper).
const HelperHint = "no zenity or kdialog: questions fall back to the terminal, so an agent cannot ask you in a dialog; install zenity (Arch, Omarchy: sudo pacman -S zenity; Debian, Ubuntu: sudo apt install zenity; Fedora: sudo dnf install zenity)"

// MissingHelper reports a Linux desktop session (DISPLAY or WAYLAND_DISPLAY
// set, any desktop or compositor) where neither zenity nor kdialog can run
// and QBIT_VAULT_PROMPT names no backend: every question then goes to the
// terminal, and an agent started outside one has no way to ask. It starts
// no helper.
func MissingHelper(getenv func(string) string) bool {
	return missingHelperWith(systemEnv(getenv))
}

func missingHelperWith(e Env) bool {
	if e.GOOS != "linux" || e.Getenv(EnvBackend) != "" {
		return false
	}
	if e.Getenv("DISPLAY") == "" && e.Getenv("WAYLAND_DISPLAY") == "" {
		return false
	}
	t, _ := nativeFor(e)
	// A prompt helper is a way to ask that is not the terminal.
	return t == nil && probeHelper(e).state != helperSafe
}

// Describe names the backend Select would pick, for `doctor`: the backend
// name, with " (WSL)" for the Windows dialog reached from Linux. It starts
// no helper and shows nothing. A backend named by QBIT_VAULT_PROMPT that
// cannot run is an error, as it is for any command.
func Describe(getenv func(string) string) (string, error) {
	return describeWith(systemEnv(getenv))
}

func describeWith(e Env) (string, error) {
	b, err := SelectWith(e)
	if err != nil {
		return "", err
	}
	if n, ok := b.(*native); ok && e.GOOS == "linux" && n.t.name() == "powershell" {
		return n.t.name() + " (WSL)", nil
	}
	if n, ok := b.(*native); ok && n.t.name() == HelperName {
		return HelperName + " (" + n.shown + ")", nil
	}
	return b.Name(), nil
}

// New builds the terminal backend over open, which is called for every
// prompt and whose terminal is closed when the prompt ends.
func New(open func() (Terminal, error), opts ...Option) Backend {
	b := &tty{open: open, timeout: DefaultTimeout}
	for _, o := range opts {
		o(b)
	}
	return b
}

// Option configures New.
type Option func(*tty)

// Timeout bounds how long one prompt waits for the user (DefaultTimeout).
func Timeout(d time.Duration) Option { return func(b *tty) { b.timeout = d } }

type tty struct {
	open    func() (Terminal, error)
	timeout time.Duration
	ctx     context.Context // ends every prompt with it; nil is never
	loc     i18n.Locale     // the language of the texts the backend adds
}

// WithContext implements Contexter.
func (b *tty) WithContext(ctx context.Context) Backend {
	c := *b
	c.ctx = ctx
	return &c
}

// WithLocale implements Localizer.
func (b *tty) WithLocale(loc i18n.Locale) Backend {
	c := *b
	c.loc = loc
	return &c
}

func (*tty) Name() string { return TerminalName }

// Available reports whether a terminal can be opened to ask on, without
// asking anything.
func (b *tty) Available() bool {
	t, err := b.open()
	if err != nil {
		return false
	}
	_ = t.Close()
	return true
}

// styled reports whether the terminal takes ANSI bold: it says so itself (a
// real terminal that understands the sequences) and NO_COLOR is not set to a
// value (https://no-color.org).
func (*tty) styled(t Terminal) bool {
	a, ok := t.(interface{ ANSI() bool })
	return ok && a.ANSI() && os.Getenv("NO_COLOR") == ""
}

// with opens the terminal for one prompt.
func (b *tty) with(fn func(context.Context, Terminal) error) error {
	t, err := b.open()
	if err != nil {
		if errors.Is(err, ErrUnavailable) {
			return err
		}
		return ErrNoTerminal
	}
	defer t.Close()
	ctx, cancel := context.WithTimeout(base(b.ctx), b.timeout)
	defer cancel()
	return fn(ctx, t)
}

// readErr maps a terminal read failure.
func readErr(err error) error {
	switch {
	case errors.Is(err, io.EOF), errors.Is(err, ErrCancelled), errors.Is(err, context.Canceled):
		return ErrCancelled
	case errors.Is(err, context.DeadlineExceeded), errors.Is(err, ErrTimeout):
		return ErrTimeout
	case errors.Is(err, ErrTrailingInput):
		return ErrTrailingInput
	default:
		return unavailableError{"cannot read from the terminal"}
	}
}

func (b *tty) Secret(req SecretRequest) (secret.Secret, error) {
	var out secret.Secret
	err := b.with(func(ctx context.Context, t Terminal) error {
		label := b.loc.T("tty.value")
		if req.Heading != "" {
			_, _ = io.WriteString(t, dialogTitle+": "+escape(req.Heading)+"\n  "+escape(req.Reason)+"\n")
			label = b.loc.T("tty.answer")
		} else {
			_, _ = io.WriteString(t, headerStyled(b.loc, req, b.styled(t)))
		}
		read := t.ReadHidden
		if req.Visible {
			_, _ = io.WriteString(t, b.loc.T("tty.shown", label))
			read = t.ReadLine
		} else {
			_, _ = io.WriteString(t, b.loc.T("tty.hidden", label))
		}
		raw, err := read(ctx)
		if err != nil {
			return readErr(err)
		}
		defer clear(raw)
		out = secret.New(req.Name, normalize(raw, valueInput))
		return nil
	})
	return out, err
}

func (b *tty) Passphrase(req PassphraseRequest) (secret.Secret, error) {
	var out secret.Secret
	err := b.with(func(ctx context.Context, t Terminal) error {
		_, label, again := req.texts(b.loc)
		if rows := req.neededRows(b.loc); len(rows) > 0 {
			bold := b.styled(t)
			heading := escape(req.headingIn(b.loc))
			if bold {
				heading = ansiBold + heading + ansiBoldOff
			}
			_, _ = io.WriteString(t, heading+"\n"+rowsStyled(rows, bold))
		} else if req.Reason != "" {
			_, _ = io.WriteString(t, escape(req.Reason)+"\n")
		}
		for try := 1; ; try++ {
			_, _ = io.WriteString(t, label+": ")
			first, err := t.ReadHidden(ctx)
			if err != nil {
				return readErr(err)
			}
			defer clear(first)
			if !req.Confirm {
				out = secret.New("passphrase", first)
				return nil
			}
			_, _ = io.WriteString(t, again+": ")
			second, err := t.ReadHidden(ctx)
			if err != nil {
				return readErr(err)
			}
			defer clear(second)
			if subtle.ConstantTimeCompare(first, second) == 1 {
				out = secret.New("passphrase", first)
				return nil
			}
			_, _ = io.WriteString(t, b.loc.T("pass.mismatch")+"\n")
			if try == maxPassphraseTries {
				return ErrMismatch
			}
		}
	})
	return out, err
}

// maxPassphraseTries bounds how many times a new passphrase is asked twice
// when the two entries differ; the last mismatch is ErrMismatch.
const maxPassphraseTries = 3

// maxChoiceTries bounds how many invalid menu answers are tolerated.
const maxChoiceTries = 5

func (b *tty) Choose(q string, options []string, def int) (int, error) {
	return b.choose(func(Terminal) string { return escapeLines(q) }, options, def)
}

func (b *tty) Confirm(q string) (bool, error) {
	return b.confirm(func(Terminal) string { return escapeLines(q) })
}

// headerRow is one line of the request: a label and its text.
type headerRow struct {
	label, value string
	mark         RowMark
}

// RowMark says how much a row is emphasized (dialog-emphasis, 02 bold grid):
// the rows that name the credential and the destination are promoted. Only
// labels, names and fixed text are ever marked, never a value.
type RowMark int

const (
	MarkNone    RowMark = iota
	MarkKey             // the credential: bold, bright
	MarkProject         // a project destination: bold, blue glow
	MarkWide            // the all-projects destination: bold, amber, always with words
)

// headerRows are the lines of a capture request, every text escaped. The
// terminal prints them as text and the Windows dialog lays them out as a
// grid. withValue adds whether the value is new or replaces the saved one.
func headerRows(loc i18n.Locale, req SecretRequest, withValue bool) []headerRow {
	saved, savedMark := loc.T("val.all_projects"), MarkWide
	if req.Project != "" {
		saved, savedMark = loc.T("val.project", escape(req.Project)), MarkProject
	}
	rows := []headerRow{
		{label: loc.T("row.who"), value: RequesterIn(loc, req.Host, req.Session)},
		{label: loc.T("row.secret"), value: escape(req.Name), mark: MarkKey},
		{label: loc.T("row.why"), value: escape(req.Reason)},
		{label: loc.T("row.saved_in"), value: saved, mark: savedMark},
	}
	if req.Description != "" {
		rows = append(rows, headerRow{label: loc.T("row.about"), value: escape(req.Description)})
	}
	if len(req.Stored) > 0 {
		names := make([]string, len(req.Stored))
		for i, n := range req.Stored {
			names[i] = escape(n)
		}
		rows = append(rows, headerRow{label: loc.T("row.already_saved"), value: loc.T("val.not_asked", strings.Join(names, ", "))})
	}
	if row, ok := similarRow(loc, req.Similar); ok {
		rows = append(rows, row)
	}
	if row, ok := namingRow(loc, req.OffConvention); ok {
		rows = append(rows, row)
	}
	if req.Fields > 1 {
		label := req.Label
		if label == "" {
			label = req.Name
		}
		rows = append(rows, headerRow{label: loc.T("row.field"), value: loc.T("val.field_of", req.Field, req.Fields, escape(label))})
	}
	if withValue {
		value := loc.T("val.new")
		if req.Existing {
			value = loc.T("val.replaces")
		}
		rows = append(rows, headerRow{label: loc.T("row.value"), value: value})
	}
	return rows
}

// similarRow is the line that tells the user stored names look like the one
// asked for, so they can cancel and send the agent to the stored one. Items
// are names with their layer (never a value), escaped here. No items, no row.
func similarRow(loc i18n.Locale, similar []string) (headerRow, bool) {
	if len(similar) == 0 {
		return headerRow{}, false
	}
	items := make([]string, len(similar))
	for i, s := range similar {
		items[i] = escape(s)
	}
	return headerRow{label: loc.T("row.note"), value: loc.T("val.similar", strings.Join(items, ", "))}, true
}

// namingRow is the line that tells the user the name asked for does not follow
// the naming convention. No flag, no row.
func namingRow(loc i18n.Locale, off bool) (headerRow, bool) {
	if !off {
		return headerRow{}, false
	}
	return headerRow{label: loc.T("row.note"), value: loc.T("val.naming")}, true
}

// rowsText prints rows one per line, the values in a column.
func rowsText(rows []headerRow) string { return rowsStyled(rows, false) }

// ANSI bold on and off. Off is 22, not 0, so a terminal's own colors stay.
const (
	ansiBold    = "\x1b[1m"
	ansiBoldOff = "\x1b[22m"
)

// Widths of the label column, colon included, of the two plain-text layouts.
// The terminal indents a row by two spaces and pads its label to 10, so its
// value starts at column 12. The helpers (zenity, osascript) print no indent
// but a mark (`>> ` or three spaces) and pad to 11, so their value starts at
// column 14: one wider so the longest English label ("Needed for:", 11 runes)
// still fits; a longer label (some Spanish ones) is followed by one space, see
// padLabel. Change both together, and the tests that pin rows.
const (
	textLabelWidth   = 10
	markedLabelWidth = 11
)

// padLabel is label and its colon padded with spaces to width runes; a longer
// label keeps one space before its value. Both layouts share it so the
// padding cannot drift apart.
func padLabel(label string, width int) string {
	l := label + ":"
	if n := utf8.RuneCountInString(l); n < width {
		return l + strings.Repeat(" ", width-n)
	}
	return l + " "
}

// rowsStyled is rowsText with the emphasized rows in ANSI bold when bold is
// set. Only our own fixed sequences are added: every text in rows was
// escaped, so no requester text can carry one.
func rowsStyled(rows []headerRow, bold bool) string {
	var b strings.Builder
	for _, r := range rows {
		line := "  " + padLabel(r.label, textLabelWidth) + r.value
		if bold && r.mark != MarkNone {
			line = ansiBold + line + ansiBoldOff
		}
		b.WriteString(line + "\n")
	}
	return b.String()
}

// rowsMarked is rowsText for the helpers that cannot style text (zenity runs
// with --no-markup, osascript has no styling): an emphasized row starts with
// ">>" and its value is quoted, so the structure carries the emphasis.
func rowsMarked(rows []headerRow) string {
	var b strings.Builder
	for _, r := range rows {
		l := padLabel(r.label, markedLabelWidth)
		if r.mark != MarkNone {
			b.WriteString(">> " + l + `"` + r.value + `"` + "\n")
		} else {
			b.WriteString("   " + l + r.value + "\n")
		}
	}
	return b.String()
}

// Header renders what the capture prompt shows before the input, in plain
// words: who asks, the secret, why, where it is saved and whether the value
// is new. Every piece of text is escaped, so a reason cannot paint over the
// terminal or add a line of its own (R4).
func Header(req SecretRequest) string { return HeaderIn(i18n.En, req) }

// HeaderIn is Header in loc.
func HeaderIn(loc i18n.Locale, req SecretRequest) string { return headerStyled(loc, req, false) }

// headerStyled is HeaderIn with the title and the key rows in ANSI bold when
// bold is set (a terminal, NO_COLOR unset).
func headerStyled(loc i18n.Locale, req SecretRequest, bold bool) string {
	title := loc.T("tty.request_title")
	if bold {
		title = ansiBold + title + ansiBoldOff
	}
	return title + "\n" + rowsStyled(headerRows(loc, req, true), bold)
}

// Requester names who is asking, for a person: the agent by its product name
// and the first characters of the session, enough to match the audit log. It
// is English: the audit log records it.
func Requester(host, session string) string { return RequesterIn(i18n.En, host, session) }

// RequesterIn is Requester in loc. Product names (Claude Code, Codex, Pi) and
// the host and session text are the same in every language.
func RequesterIn(loc i18n.Locale, host, session string) string {
	var who string
	switch host {
	case "":
		who = loc.T("who.agent")
	case "claude", "claude-code":
		who = "Claude Code"
	case "codex":
		who = "Codex"
	case "pi":
		who = "Pi"
	case "mcp":
		who = loc.T("who.your_agent")
	case "cli":
		return loc.T("who.cli")
	default:
		who = escape(host)
	}
	_, id, found := strings.Cut(session, ":")
	if !found {
		id = session
	}
	if id == "" {
		return who
	}
	if r := []rune(id); len(r) > 8 {
		id = string(r[:8])
	}
	return loc.T("who.session", who, escape(id))
}

// Escape makes s safe to put in a question or dialog text: control
// characters, bidi overrides and invalid UTF-8 become visible escapes, and no
// line break is left, so text taken from an agent (its reason) stays on its
// own line.
func Escape(s string) string { return escape(s) }

// escapeLines escapes each line of s and keeps the line breaks: a question is
// laid out by its caller (who wants what, then the reason), and what the
// caller took from an agent was already made one line with Escape.
func escapeLines(s string) string {
	lines := strings.Split(s, "\n")
	for i, l := range lines {
		lines[i] = escape(l)
	}
	return strings.Join(lines, "\n")
}

// escape makes s safe to print on one terminal line: control characters,
// format characters (bidi overrides) and invalid UTF-8 become visible
// escapes.
func escape(s string) string {
	var b strings.Builder
	for i := 0; i < len(s); {
		r, n := utf8.DecodeRuneInString(s[i:])
		switch {
		case r == utf8.RuneError && n == 1:
			fmt.Fprintf(&b, `\x%02x`, s[i])
		case r == '\n':
			b.WriteString(`\n`)
		case r == '\r':
			b.WriteString(`\r`)
		case r == '\t':
			b.WriteString(`\t`)
		case unicode.IsControl(r) && r < 0x100:
			fmt.Fprintf(&b, `\x%02x`, r)
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r), unicode.Is(unicode.Zl, r), unicode.Is(unicode.Zp, r):
			if r > 0xffff {
				fmt.Fprintf(&b, `\U%08x`, r)
			} else {
				fmt.Fprintf(&b, `\u%04x`, r)
			}
		default:
			b.WriteRune(r)
		}
		i += n
	}
	return b.String()
}
