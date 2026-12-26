# Gentle Shell / Pi extension: `qbit-vault-pi`

**Status: built (Phase 4 v1), distributed as a git tag, not on npm.** The package lives in `packages/qbit-vault-pi`, is tested in CI (`pi-extension` job) and is published by the maintainer running the `pi-extension-release` workflow, which pushes the immutable tag `pi-v<version>`. The install commands below work once that tag exists. `qbit-vault init` and `sync` print them as a suggestion when the Pi host is registered, and never run them.

The extension adds what MCP cannot: commands the user runs without the model, a vault status in the footer, paste interception so a token typed or pasted into the chat never reaches the model, and (since 0.2.0) an output and write guard on the built-in tools. The MCP tools (`secret_request`, `secret_list`, `secret_exec`, `secret_manage`, `secret_check` and the job tools `secret_exec_start`, `secret_exec_status`, `secret_exec_stop`), the native dialogs and `exec` redaction stay exactly as they are; the extension does not register tools of its own.

It is written in TypeScript against the Pi extension API and peer-depends on `@earendil-works/pi-coding-agent`, `@earendil-works/pi-tui` and `typebox` (never bundled). Dev dependencies are `typescript`, `vitest` and the Pi packages (for types only).

## Install

The user installs it from the git tag (`init` never does: AGENTS.md invariant 8). The owner has no npm account, so the package is not on npm. A git source is installed as the repository root of that ref, and the tag `pi-v<version>` points to a commit that holds only the built package (`package.json`, `dist/`, `secret-patterns.yaml`, `README.md`, `LICENSE`):

- Gentle Shell (it passes everything after `--` to Pi): `gentle-shell -- install git:github.com/qbitdevz/qbit-vault@pi-v0.2.6`.
- Pi: `pi install git:github.com/qbitdevz/qbit-vault@pi-v0.2.6`.
- One run only, nothing installed: `gentle-shell -- -e git:github.com/qbitdevz/qbit-vault@pi-v0.2.6` or `pi -e git:github.com/qbitdevz/qbit-vault@pi-v0.2.6`.
- Update: install the newer tag, for example `@pi-v0.3.0`. Pi pins a tag and does not move a configured ref by itself.

What Pi does with a git package (Pi 1.5, `docs/packages.md` and its package manager): it clones the source, checks out the ref and runs `npm install --omit=dev --legacy-peer-deps` (pnpm and Bun have their own production flags) when the package has a `package.json`; it never installs peer dependencies for git packages. So the published `package.json` has no `devDependencies`, no `scripts` and only the three `peerDependencies` (`*`, provided by Pi), and nothing is built on the user's machine. `node packages/qbit-vault-pi/scripts/assemble-dist.mjs --out <empty dir>` builds that tree locally (after `npm run build`); the workflow commits it with no parent the first time and with the previous `pi-extension` head as parent afterwards, so the branch only moves forward, and pushes the annotated tag. The `v*` tags of the binary release are a different filter: a `pi-v*` tag does not start `release.yml`.

Requirements: the `qbit-vault` binary on `PATH` and a vault created with `qbit-vault init`.

## Try it from a checkout

```sh
cd packages/qbit-vault-pi
npm ci
npm run build
pi -e ./dist/index.js
```

`pi -e <path>` loads the extension for that run only and installs nothing. Pi can also load a local package path through its package sources, and an extension copied to `<agent dir>/extensions/` is picked up after `/reload`; see the Pi documentation for your version. `QBIT_VAULT_BIN` overrides the binary path (the tests point it at a fake).

## What it does

- **Commands** (the user's manual path; output goes to the terminal UI only, never to the model):
  - `/vault list [global|project|all]`: names, layers, descriptions and active grants.
  - `/vault set NAME [global|project]`: runs `qbit-vault set`, so the value is asked in QBit Vault's own dialog.
  - `/vault rm NAME [global|project]`, `/vault revoke NAME|--all`, `/vault audit [--tail N]`, `/vault doctor`.
  - A missing `NAME` or an unknown subcommand shows a one-line usage notice; subcommands complete with Tab.
- **Status** in the footer (`ctx.ui.setStatus`): `🔐 <n> grants`, `🔐 vault` with none, `🔒 locked`, `🔐 update qbit-vault` with a qbit-vault older than 1.4.0 (it does not know `grants --no-prompt`; reported once as `qbit-vault-pi needs qbit-vault 1.4.0 or newer; run 'qbit-vault update'`, since 0.2.3), or nothing without a vault. Refreshed on session start, after every `/vault` command and after a QBit Vault MCP tool result.
- **Paste interception** (`input` event, text the user typed or pasted only): the text is scanned with `secret-patterns.yaml`, a copy of `defaults/secret-patterns.yaml` that a Go test keeps identical. The generic high-entropy pattern ignores an absolute path (two or more segments of path characters, so no `+` or `=`) assigned to a name ending in `_HOME`, `_DIR`, `_PATH` or `_ROOT`. On a match the message is not sent as typed; the user is asked `This looks like a <kind>. Store it in QBit Vault?` and chooses `Store as NAME (all projects)`, `Store as NAME (this project)` (inside a repository), `Store under another name…` or `Don't store, drop the message`. A stored value is replaced by `secret://NAME` in the message the model gets; a drop or a refusal (name taken, vault locked) sends nothing. A session that cannot ask (no UI, or not the TUI: a subagent runs Pi with `--mode rpc`) is not asked and does not drop the message: every matched value is replaced in the text by the fixed placeholder `[withheld by QBit Vault: looks like a <kind>; store it with qbit-vault set and use secret://NAME]` (nothing of the value in it), the message continues, and a warning `a value that looks like a secret was withheld from the message` goes to the UI when there is one (issue #154). Storing runs `qbit-vault set NAME --global|--project --stdin --json` with the value on stdin and creates no grant. Several matches are handled one after another; text with no match passes through untouched, with no prompt and no child process.
- **Output and write guard** (0.2.0; `odd/tasks/output-guard.md` S6, the same rule Claude Code and Codex get through their hooks). A `tool_result` handler for the built-in `bash` and `powershell` (`hook post-bash --host pi`) and `read`, `grep`, `find` and `ls` (`hook post-read --host pi`) sends the text of the result, and its `structuredContent` when there is one, to the binary as a hook event on stdin (`tool_response`, `cwd`; the hook has no `--session` option). The binary redacts every stored value and its encodings; the handler replaces the text blocks with the answer, leaves images alone and returns no `structuredContent`, so Pi drops it (replacing `content` without it drops it, `dist/core/extensions/types.d.ts`; bash puts the full output there). A `tool_call` handler for `write` (`content`) and `edit` (every `edits[].newText`) runs `hook pre-write --host pi` and blocks with the binary's reason. The guard handler is registered before the footer handler, and a failure inside it never lets the output through. Fail mode (S2):
  - no `qbit-vault` binary, no vault, no active value to redact: the result and the edit pass unchanged, nothing is shown;
  - the binary is there but cannot check: the output becomes exactly `output withheld: qbit-vault could not check it for secrets (<reason>)` and the edit is blocked with exactly `qbit-vault could not check this edit for secrets (<reason>)`. For a locked vault the binary adds `; call secret_list now: it opens the unlock dialog for the user` after the parenthesis (and `, then write again` for an edit), so the agent opens the dialog instead of stopping. The reason is `vault locked`, `output too large` or `edit too large` when the binary says so, `timeout` after 180 s without an answer (a locked vault makes the hook open the unlock dialog for the user to type the passphrase, so the wait is long; the binary ends that dialog by itself after 150 s), and `internal error` for a crash, a start failure, no exit 0, or an answer the extension cannot read. A locked vault opens the unlock dialog from the hook itself (`Pi needs the vault. Unlock it to continue.`: the same dialog as the tools', one per vault home, the 60 s cooldown after a cancel and `QBIT_VAULT_NO_PROMPT_UNLOCK=1` as for the tools): when the user unlocks it, the output is redacted or the edit scanned as usual; when the dialog is cancelled, times out, is held back or is off, this case applies, the next QBit Vault tool call (or `/vault` command) opens the dialog, and the output of the commands after it is checked again;
  - a `qbit-vault` binary older than v1.16.0 does not know the `--unlock` flag the guard passes (0.2.5 and 0.2.6 withheld every output and blocked every edit with it; fixed in 0.2.7). The guard recognizes that binary by its exact answer (exit code 2, nothing on stdout, and `error: unknown flag; see 'qbit-vault hook <subcommand> --help'` as the first line of stderr, which is only matched and never shown or logged), repeats the same call once without `--unlock`, and calls without it for the rest of the session. The guard works then, but opens no unlock dialog: a locked vault is the `vault locked` case at once, and the next QBit Vault tool call opens the dialog. Update the binary (`qbit-vault update`) to get the dialog from the guard. Any other failure (another exit code or text, a crash, a timeout, an unreadable answer) is not retried and stays `internal error` or `timeout`;
  - a result without text and without `structuredContent`, and an empty write, are not sent.
  A value only travels over stdin to the binary; it is never an argument, a notification, a status, a log line or a message to the model, and the extension never calls `pi.sendMessage`. Residual, as for the other hosts: streaming partial output while a command runs is not covered, a value split across two results is not caught, and Pi's own temporary full-output file of a truncated `bash` result (the path is in `details`) is not touched.
- **Session end**: `qbit-vault revoke --session-only --session pi:<id>`, best effort and never blocking the exit; the grant TTL is the backstop.

## What it never does with a value

- It never opens the vault. Every operation runs the `qbit-vault` binary with `--json`, without a shell (an argument array), passing `--session pi:<id>` where the command takes it.
- A value only travels over stdin to `qbit-vault set --stdin` (or, in a tool result or an edit being checked, to `qbit-vault hook`), lives for that one call, and is never an argument, a log line, a notification, a status text, a session entry or a message to the model. The extension uses `ctx.ui` for output and never `pi.sendMessage` or `pi.appendEntry` for vault data.
- A `NAME` that is not a valid secret name is rejected before anything runs and is not echoed, in case it was a pasted value.
- Messages shown to the user are fixed texts or the binary's own error, which names secrets by name only.
- A missing binary is reported once with the fix (`qbit-vault init`); a locked vault is reported once as `vault is locked; QBit Vault asks for the passphrase when a tool or a /vault command needs it`, never as a command to run in a terminal. The footer refresh runs `qbit-vault grants --no-prompt --json`, which never opens the unlock dialog (a locked vault is `vault_locked` and the footer shows `🔒 locked`); a QBit Vault tool call or a `/vault` command the user runs may open it. Nothing else breaks.

The tests (vitest, a mocked `ExtensionAPI` and a fake `qbit-vault` script) assert this with a `TESTSECRET_` fixture that matches a pattern: the value never appears in any notification, status, transformed text, session entry, message or argv.

## SSH keys

SSH keys (QBit Vault 1.15.0) need no code in the extension: a key is two ordinary vault entries, `NAME` and `NAME_PUB`, and the extension only runs the `qbit-vault` binary. In a Pi session:

- The agent uses them through the MCP tools, as in any host: `secret_request` with `generate: "ssh-ed25519"` (you approve a dialog; it receives only the public key), `secret_exec` with `as: "ssh-agent"` (a per-command SSH agent, Linux and macOS) and `secret_manage` to propose removing a key.
- `/vault list` shows `NAME` and `NAME_PUB` like any other entries; it does not mark them as SSH keys (`qbit-vault ssh-list` does).
- The output and write guard redacts a stored private key like any stored value.
- `ssh-keygen`, `ssh-import`, `ssh-export` and `ssh-rm` are user-only commands you run in your own terminal; the extension has no `/vault ssh-…` command for them.
- A private key pasted into the chat matches the paste patterns (`-----BEGIN … PRIVATE KEY-----`), and the offer to store it keeps it as an ordinary secret, with no `NAME_PUB` entry. To bring a key you already have into the vault as an SSH key, run `qbit-vault ssh-import NAME --file PATH`.

## Not in v1

- **Capture inside the terminal.** `/vault set` and the paste flow use QBit Vault's native dialog. An extension cannot answer an MCP tool call: Pi's `tool_call` event can only block a call or change its input, so a `secret_request` from the agent is answered by the MCP server's own dialog, not by the extension. A masked in-terminal input for the user's own commands is possible but was deferred by the owner.
- **Bash override.** Injecting secrets into Pi's own `bash` tool by wrapping it. Agents use `secret_exec` instead.
- **Sidebar entry.** No Gentle Shell integrations or sidebar entry point for extensions was found in its documentation, so the footer status is the v1 indicator. Revisit if Gentle Shell exposes one.
- Also not built: extension-registered tools, the `policy` block in the system prompt, `/vault mv` and `/vault edit`, and the CLI pieces they assumed (`set --reason`, `set --stdin --fields`, `prompt --field`, `prompt --confirm`, a `redact` command).

See `docs/ROADMAP.md` § Phase 4 and `odd/tasks/pi-extension.md`.
