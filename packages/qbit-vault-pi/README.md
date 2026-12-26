# qbit-vault-pi

A [Pi](https://pi.dev) / Gentle Shell extension for [QBit Vault](https://github.com/qbitdevz/qbit-vault). It adds what the MCP tools cannot: commands you run yourself, without the model, and the vault state in the footer. Since 0.2.0 it also guards what the agent's built-in tools show and write.

- `/vault list [global|project|all]` — secret names, layers, descriptions and active grants.
- `/vault set NAME [global|project]` — stores a secret; the value is asked in QBit Vault's own dialog.
- `/vault rm NAME [global|project]`, `/vault revoke NAME|--all`, `/vault audit [--tail N]`, `/vault doctor`.
- `/vault update` — runs `qbit-vault update`; its own confirm dialog is the one click. The result is one line (`updated qbit-vault <current> -> <latest>; restart Gentle Shell so it loads the new version`, `qbit-vault <current> is up to date`, `update declined; nothing was changed`, or the binary's failure message; when the update succeeded but the answer's versions are unreadable, `updated qbit-vault; restart Gentle Shell so it loads the new version`). When the update could not install the matching extension, a second warning gives the exact command to run (`gentle-shell -- install git:github.com/qbitdevz/qbit-vault@pi-v<x.y.z>`, or the same with `pi install`), else a generic text that points to `qbit-vault init`. Restart Gentle Shell after an update.
- Footer status: `🔐 <n> grants`, `🔐 vault`, `🔒 locked`, or `🔐 update qbit-vault` when your qbit-vault is older than 1.4.0 (run `qbit-vault update`); nothing when there is no vault. When a newer qbit-vault release exists (read from the binary's 24-hour cache with `qbit-vault update --check --json --cached`, in the background at session start), the footer adds `🔐 qbit-vault <latest> available: /vault update` and the same text is notified once. A failed or timed-out check, an older binary or no vault shows nothing new (a release an earlier check found stays; only an answer that says nothing is newer removes it); the `🔐 update qbit-vault` footer keeps priority. `QBIT_VAULT_NO_UPDATE_CHECK=1` turns the check off.
- Paste interception: a message you type or paste into the chat that contains something shaped like a secret (GitHub, OpenAI, Anthropic, AWS, Slack, Stripe, Google, npm and Vercel tokens, JWTs, private keys, database URLs with a password, `KEY=<high-entropy value>`) is not sent as typed. You are asked `This looks like a <kind>. Store it in QBit Vault?` and choose `Store as NAME (all projects)`, `Store as NAME (this project)` (inside a repository), `Store under another name…` or `Don't store, drop the message`. A stored value is replaced by `secret://NAME` in the message the model gets; a drop or a refusal (name taken, vault locked) sends nothing. A session that cannot ask (no UI, or not the TUI: a subagent runs Pi with `--mode rpc`) is not asked and does not drop the message: every matched value is replaced in the text by the fixed placeholder `[withheld by QBit Vault: looks like a <kind>; store it with qbit-vault set and use secret://NAME]` (nothing of the value in it), the message continues, and a warning `a value that looks like a secret was withheld from the message` goes to the UI when there is one (issue #154). Storing runs `qbit-vault set NAME --global|--project --stdin --json` with the value on stdin and creates no grant. Only text you type is scanned (`source === "interactive"`); the patterns are `secret-patterns.yaml`, a copy of `defaults/secret-patterns.yaml` that a Go test keeps identical.
- Output and write guard (0.2.0): the result of the built-in `bash`, `powershell`, `read`, `grep`, `find` and `ls` tools goes to `qbit-vault hook post-bash|post-read --host pi` (over stdin), and every stored value in it is replaced by `[REDACTED:NAME]` before the model sees it; the structured copy of the result is dropped. A `write` whose `content`, or an `edit` whose `edits[].newText`, carries a stored value is blocked with `This edit would write the value of the stored secret NAME to a file, so qbit-vault blocked it. Give the value to the command that needs it with secret_exec instead.` With no `qbit-vault` binary, no vault or nothing to redact, everything passes unchanged and nothing is shown. If the binary is there but cannot check (timeout after 180 s, a locked vault the user did not unlock in the dialog the hook opens, a crash, an answer it cannot read), the output is replaced by `output withheld: qbit-vault could not check it for secrets (<reason>)` and the edit is blocked with `qbit-vault could not check this edit for secrets (<reason>)`, with the fixed reasons `vault locked`, `output too large`, `edit too large`, `timeout` or `internal error`. Unlock with `qbit-vault unlock`. With a `qbit-vault` binary older than v1.16.0 (it does not know the `--unlock` flag the guard passes) the extension repeats the call once without the flag and keeps doing so for the session: the guard works, but a locked vault answers `vault locked` at once and the guard opens no unlock dialog (the next QBit Vault tool call does); update the binary with `qbit-vault update` to get the dialog from the guard. Not covered: streaming partial output while a command runs, a value split across two results, and MCP tool output.
- When the Pi session ends, its `session` grants are revoked (best effort; the grant TTL is the backstop).

The agent keeps using QBit Vault through its MCP tools (`secret_request`, `secret_list`, `secret_exec`, `secret_manage`). This package does not replace them.

## SSH keys

SSH keys (QBit Vault 1.15.0) need nothing from this extension: a key is two ordinary vault entries, `NAME` and `NAME_PUB`. The agent asks for and uses one through the MCP tools (`secret_request` with `generate: "ssh-ed25519"`, `secret_exec` with `as: "ssh-agent"`), `/vault list` shows the entries like any other, and the output and write guard redacts a stored private key like any value. `ssh-keygen`, `ssh-import`, `ssh-export` and `ssh-rm` are user-only commands you run in your own terminal; there is no `/vault ssh-…` command. A private key pasted into the chat is offered for storage as an ordinary secret (no `NAME_PUB`); use `qbit-vault ssh-import NAME --file PATH` to store a key you already have as an SSH key.

## Requirements

The `qbit-vault` binary on `PATH` (see the [QBit Vault install guide](https://github.com/qbitdevz/qbit-vault)), and a vault created with `qbit-vault init`.

## Install

The package is not published to npm. It is distributed as an immutable git tag of the QBit Vault repository: `pi-v<version>` points to a commit that holds only this package, already built, so installing needs no build and pulls no dev dependency (Pi runs `npm install --omit=dev` for git packages, and never installs the peers).

In Gentle Shell (it passes everything after `--` to Pi):

```sh
gentle-shell -- install git:github.com/qbitdevz/qbit-vault@pi-v0.2.7
```

In plain Pi:

```sh
pi install git:github.com/qbitdevz/qbit-vault@pi-v0.2.7
```

To try it for one run without installing it, load the same source with `-e`:

```sh
gentle-shell -- -e git:github.com/qbitdevz/qbit-vault@pi-v0.2.7
pi -e git:github.com/qbitdevz/qbit-vault@pi-v0.2.7
```

To update, install the newer tag (for example `@pi-v0.3.0`): a tag is pinned, so Pi never moves a configured ref by itself. Tags are never moved or reused. `qbit-vault init` and `sync` print the install line for the version that matches your `qbit-vault` binary, for you to run.

To try a local build without installing anything:

```sh
npm install
npm run build
pi -e ./dist/index.js
```

## What it never does with a value

- It never opens the vault. Every operation runs the `qbit-vault` binary with `--json`, without a shell, with an argument array.
- A tool result or an edit goes to the binary over stdin only, for that one call; the extension keeps nothing.
- No secret value is ever an argument, a log line, a notification, a status text, a session entry or a message to the model. Output goes to the terminal UI only (`ctx.ui`), never through `pi.sendMessage` or `pi.appendEntry`.
- A `NAME` that is not a valid secret name is rejected before anything runs and is not echoed, in case it was a pasted value.
- Messages shown to you are fixed texts or the binary's own error message, which names secrets by name only.

## Development

```sh
npm run build       # tsc to dist/
npm test            # vitest, with a fake qbit-vault script
npm run typecheck   # src and tests
```

`QBIT_VAULT_BIN` overrides the binary path and must be absolute (the tests point it at a fake). A path ending in `.js`, `.mjs` or `.cjs` runs through the current Node. Without it the binary is looked up only in absolute `PATH` entries and the installers' default locations, never in the current directory, so a repository cannot plant its own `qbit-vault`.

## Publishing

The maintainer runs the `pi-extension-release` workflow (Actions tab, on `main`). It reads the version from `package.json`, stops if the tag `pi-v<version>` already exists, runs `npm ci`, the typecheck, the build and the tests, and assembles the tree with `node scripts/assemble-dist.mjs --out <empty dir>`: a `package.json` without `devDependencies` and `scripts`, `dist/`, `secret-patterns.yaml`, `README.md` and `LICENSE`. That tree is committed with no parent the first time, and with the previous head of the branch `pi-extension` as parent afterwards (fast-forward only, never forced), and the annotated tag `pi-v<version>` is pushed with it. To publish a new version, raise `version` in `package.json` and `ExtensionVersion` in `internal/hosts/pi` (a test keeps both equal). Run the script by hand after `npm run build` to see the tree before publishing.
