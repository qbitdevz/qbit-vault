package cli

import (
	"context"
	"errors"
	"io"
	"time"

	"github.com/spf13/cobra"

	"github.com/qbitdevz/qbit-vault/internal/grants"
	"github.com/qbitdevz/qbit-vault/internal/hook"
	"github.com/qbitdevz/qbit-vault/internal/prompt"
	"github.com/qbitdevz/qbit-vault/internal/redact"
	"github.com/qbitdevz/qbit-vault/internal/secret"
)

// newHookCmd is the parent of the host hook commands (docs/CLI.md § Host
// plumbing). Each subcommand reads one hook event as JSON on stdin and writes
// the protocol JSON on stdout, nothing on stderr; none uses the network and
// only the unlock dialog of a locked vault asks the user anything, and a broken hook fails open (exit 0 and a warning), so it does not
// go through the error reporting of the other commands, except that the post
// hooks withhold the output and pre-write denies the edit when the vault
// cannot be checked. Only post-bash, post-read, pre-write and user-prompt read
// the vault; a passphrase vault that is locked opens the unlock dialog the tools
// open (hookUnlockBudget), and a dialog that does not unlock leaves that
// answer. --host picks the output protocol. Only --unlock opens that dialog: an
// older registration (30 s host timeout, no flag) answers at once.
func newHookCmd(g *globals) *cobra.Command {
	cmd := &cobra.Command{
		Use:   "hook",
		Short: "Host hooks: read an event on stdin, answer on stdout (host plumbing)",
		Args:  noArgs,
		RunE:  func(cmd *cobra.Command, _ []string) error { return cmd.Help() },
	}
	var unlock bool
	add := func(use, short string, hasFlag bool, run func(in io.Reader, out, errOut io.Writer) int) {
		c := &cobra.Command{
			Use:   use,
			Short: short,
			Args:  noArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				if code := run(stdinOf(cmd), cmd.OutOrStdout(), cmd.ErrOrStderr()); code != 0 {
					return exitError{code: code}
				}
				return nil
			},
		}
		if hasFlag {
			c.Flags().BoolVar(&unlock, "unlock", false, "open the unlock dialog of a locked vault")
		}
		cmd.AddCommand(c)
	}
	add("pre-bash", "PreToolUse on Bash/PowerShell: refuse user-only qbit-vault commands", false, hook.RunPreBash)
	addHost := func(use, short string, run func(in io.Reader, out, errOut io.Writer, host hook.Host) int) {
		var host string
		c := &cobra.Command{
			Use:   use,
			Short: short,
			Args:  noArgs,
			RunE: func(cmd *cobra.Command, _ []string) error {
				h, ok := hook.ParseHost(host)
				if !ok {
					return usageError{msg: "--host must be claude, codex or pi"}
				}
				if code := run(stdinOf(cmd), cmd.OutOrStdout(), cmd.ErrOrStderr(), h); code != 0 {
					return exitError{code: code}
				}
				return nil
			},
		}
		c.Flags().StringVar(&host, "host", "claude", "output protocol: claude, codex or pi")
		c.Flags().BoolVar(&unlock, "unlock", false, "open the unlock dialog of a locked vault")
		cmd.AddCommand(c)
	}
	addHost("post-bash", "PostToolUse on Bash/PowerShell: redact stored secret values from the output",
		func(in io.Reader, out, errOut io.Writer, host hook.Host) int {
			return hook.RunPostWith(in, out, errOut, g.hookSource(host, unlock), host)
		})
	addHost("post-read", "PostToolUse on Read, Grep and Glob: redact stored secret values from the result",
		func(in io.Reader, out, errOut io.Writer, host hook.Host) int {
			return hook.RunPostWith(in, out, errOut, g.hookSource(host, unlock), host)
		})
	addHost("pre-write", "PreToolUse on file writes and edits: refuse content that carries a stored secret value",
		func(in io.Reader, out, errOut io.Writer, host hook.Host) int {
			return hook.RunPreWrite(in, out, errOut, g.promptSource(host, unlock), host)
		})
	add("user-prompt", "UserPromptSubmit: block a prompt that carries a secret", true,
		func(in io.Reader, out, errOut io.Writer) int {
			return hook.RunUserPrompt(in, out, errOut, g.userPromptSource(unlock))
		})
	return cmd
}

// The unlock dialog a hook may open must end before the host kills the hook:
// the hooks `sync` installs have a 180 s timeout (hookTimeoutSeconds of the
// Claude Code and Codex adapters, GUARD_TIMEOUT_MS of the Pi extension). The
// dialog itself waits hookDialogTimeout (never more than
// QBIT_VAULT_PROMPT_TIMEOUT), the whole unlock, including a wait behind
// another process's dialog, hookUnlockBudget. Variables for tests.
var (
	hookDialogTimeout = 120 * time.Second
	hookUnlockBudget  = 150 * time.Second
)

// errHookBudget is the cause of a hook whose unlock budget ran out, as opposed
// to a client that gave up (the cause the unlock cooldown tells apart).
var errHookBudget = errors.New("the hook ran out of time")

// hookBudgetEnded reports whether ctx ended because the budget of a hook's
// unlock ran out. A dialog it ended was open until the user let it time out,
// so it starts the cancel cooldown like a dialog that timed out on its own.
func hookBudgetEnded(ctx context.Context) bool {
	return ctx != nil && ctx.Err() != nil && errors.Is(context.Cause(ctx), errHookBudget)
}

// hostHook is the globals of one hook run (odd/tasks/agent-guidance.md S2): the
// agent unlock dialog names host as the one that needs the vault, the whole
// unlock is bounded by hookUnlockBudget and the dialog by hookDialogTimeout.
// The returned func releases the budget.
func (g *globals) hostHook(host hook.Host) (*globals, context.CancelFunc) {
	c := *g
	c.Session = string(host)
	c.unlock = agentUnlock{}
	parent := g.ctx
	if parent == nil {
		parent = context.Background()
	}
	ctx, cancel := context.WithTimeoutCause(parent, hookUnlockBudget, errHookBudget)
	c.ctx = ctx
	base := g.getenv
	c.getenv = func(k string) string {
		if k == prompt.EnvTimeout {
			if d, err := prompt.ResolveTimeout(base); err != nil || d > hookDialogTimeout {
				return hookDialogTimeout.String()
			}
		}
		return base(k)
	}
	return &c, cancel
}

// hookSource builds the redactor the post hooks use. It opens the vault the
// way `remote status` does, with one addition: a passphrase vault with no
// unlock cache opens the agent unlock dialog (openSessionHook); a dialog that
// does not unlock is hook.ErrLocked, and a home with no vault has
// nothing to redact. It redacts every stored value of at least
// redact.ShortLen bytes (a value the agent reads from a file or a log is a
// leak whether or not a grant covers it), plus shorter values that have an
// active grant, which `exec` redacts too; shorter values without a grant are
// left alone because redacting a few characters would mangle ordinary text.
// The values are wiped before it returns; the redactor holds its own copies.
func (g *globals) hookSource(host hook.Host, unlock bool) hook.Source {
	return func() (*redact.Redactor, error) { return g.buildHookRedactor(host, unlock, true, false) }
}

// promptSource is hookSource for the pre-write hook: it leaves out `text`
// entries. A visible value (a URL, a host, a region) is stored so commands
// can use it, not because it is secret, and the person types it in the chat;
// blocking it would block ordinary prompts. Output redaction keeps it.
//
// The pre-write guard matches every value as a substring.
func (g *globals) promptSource(host hook.Host, unlock bool) hook.Source {
	return func() (*redact.Redactor, error) { return g.buildHookRedactor(host, unlock, false, false) }
}

// userPromptSource is promptSource for the user-prompt hook alone: a value
// shorter than redact.ShortLen matches only as a whole word, so a short
// ordinary word stored as a secret does not block every prompt that contains
// it inside a longer word (issue #87). Longer values match as before. Only
// Claude Code installs this hook, which carries no --host.
func (g *globals) userPromptSource(unlock bool) hook.Source {
	return func() (*redact.Redactor, error) { return g.buildHookRedactor(hook.HostClaude, unlock, false, true) }
}

func (g *globals) buildHookRedactor(host hook.Host, unlock, withText, wholeWordShort bool) (*redact.Redactor, error) {
	hg, release := g.hostHook(host)
	defer release()
	return hg.hookRedactor(unlock, withText, wholeWordShort)
}

func (g *globals) hookRedactor(unlock, withText, wholeWordShort bool) (*redact.Redactor, error) {
	open := g.openSessionQuiet
	if unlock {
		open = g.openSessionHook
	}
	s, err := open()
	switch {
	case errors.Is(err, errSessionLocked):
		return nil, hook.ErrLocked
	case errors.Is(err, errNotInitialized):
		return nil, nil
	case err != nil:
		return nil, err
	}
	defer s.close()
	all, err := s.v.ListAll()
	if err != nil {
		return nil, mapErr(err, "")
	}
	defer wipeEntries(all)

	granted := map[[2]string]bool{}
	if _, err := s.v.ReadGrants(func(body []byte) error {
		st, err := grants.Decode(body)
		if err != nil {
			return err
		}
		for _, gr := range grants.Active(st, time.Now()) {
			granted[[2]string{gr.Name, gr.Layer}] = true
		}
		return nil
	}); err != nil {
		return nil, mapErr(err, "")
	}

	// A recoverable previous value is as much a stored value as a current one:
	// the agent could read it from a file or a log just the same.
	previous, err := s.v.PreviousValues()
	if err != nil {
		return nil, mapErr(err, "")
	}
	defer func() {
		for _, p := range previous {
			p.Value.Wipe()
		}
	}()

	var values []secret.Secret
	for _, p := range previous {
		if !withText && p.Kind == "text" {
			continue
		}
		if p.Value.Len() >= redact.ShortLen || granted[[2]string{p.Name, p.Layer.Key()}] {
			values = append(values, p.Value)
		}
	}
	for _, e := range all {
		if !withText && e.Record.Kind == "text" {
			continue
		}
		if e.Record.Value.Len() >= redact.ShortLen || granted[[2]string{e.Name, e.Layer.Key()}] {
			values = append(values, e.Record.Value)
		}
	}
	if wholeWordShort {
		return redact.NewWholeWordShort(values)
	}
	return redact.New(values)
}
