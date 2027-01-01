# Changelog

All notable changes to QBit Vault. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and versions follow [Semantic Versioning](https://semver.org/).

## [Unreleased]

## [1.18.0] - 2027-01-01

A permission can now last twelve hours: a middle answer between `Once` and `Always` for the work of one day (#177).

### Added

- The permission dialog offers `12 hours: in this project` (Spanish `12 horas (project): en este proyecto`) just before `Always: in this project`, wherever the latter is offered: inside a repository, for a record that is not `sensitive`, in `secret_request` (including `generate`), `secret_manage` `replace`, the `set` menu and `prompt`. It is a `project` grant with `expires_at` twelve hours ahead: fixed, not renewed by use, ended early by `revoke`, shown by `qbit-vault grants` and recorded in the audit log. `Once` stays preselected in the agent's dialogs, the new answer is never the default in any menu, an agent cannot ask for it, sensitive secrets stay once-only, and dialogs outside a repository are unchanged.
- `qbit-vault grant NAME --scope project --ttl D` makes a project grant that expires after `D` (1 minute to 24 hours); without `--ttl` it lasts until revoked, as before. The confirmation question states the expiry (`scope project, expires in 12h`). The latest choice replaces the previous grant for the same secret and repository, so a timed grant replaces an unlimited one and the reverse. Only the user can make one: the broker keeps `ttl_ms` for the session scope.
- `prompt` prints `"ttl":"12h"` when the 12-hour answer is chosen, and `set` accepts `--ttl` together with `--grant` and `--from-prompt-token`, so a host redeems that token with the lifetime the user saw. A token is bound to its lifetime: a timed one is refused as unlimited, for another lifetime or for another scope.

### Changed

- `grant --scope once --ttl` is refused with `--ttl applies to the session and project scopes only` (it said `session scope only`).

## [1.17.3] - 2026-12-26

A fresh install also works on a network that used up GitHub's releases API limit.

### Fixed

- The installers (`install.sh`, `install.ps1`) find the latest release without the GitHub API when it is rate-limited (403 or 429), through the `releases/latest` redirect (never followed; only this repository's stable tag page is accepted), with the same SHA-256 and Minisign checks; their errors now name `QBIT_VAULT_VERSION=vX.Y.Z` and say when the API limit is the likely cause. Under wget, a plain `http://` base is accepted only on this machine, as with curl and PowerShell.

## [1.17.2] - 2026-12-26

`qbit-vault update` works on a network that used up GitHub's releases API limit, such as a shared IP or WSL.

### Fixed

- `qbit-vault update` no longer fails with `server answered 403` when GitHub's releases API limit is used up (60 requests per hour per IP, easy to reach on a shared IP or WSL): `update`, `update --check`, the cached check, `doctor` and the TUI find the latest release through github.com's `releases/latest` redirect (its `Location` must be exactly this repository's tag page, and it is never followed) and download it from `releases/download`, with the same SHA-256 and Minisign checks. When neither way works the error says the limit is used up and in how many minutes it resets. New `QBIT_VAULT_RELEASES_WEB` override, for tests.

## [1.17.1] - 2026-12-26

A new release you were already told about stays visible when a later check fails or is cut short.

### Fixed

- A failed or interrupted check for a new release no longer hides one already found: `update-check.json` keeps `latest` and `url` and marks the attempt (`failed`), and `doctor`, the TUI and `update --check --cached` keep showing the notice during the one-hour backoff. The hosts e2e battery asserts its release-shaped binary reports `v0.0.1`, and a Windows-only test covers the extension install through `gentle-shell.cmd`.

## [1.17.0] - 2026-12-26

A new release now finds you: `qbit-vault doctor`, the TUI and the Gentle Shell footer say when one exists (checked at most once a day), and `qbit-vault update` (or `/vault update` in Gentle Shell) brings the binary and its Pi extension to the same release after one confirmation.

### Added

- A new release is shown without you looking for it: the check is cached once a day in `<home>/update-check.json` (a failed check is not retried for an hour) and shown as an `update` line in `qbit-vault doctor` (a warning that does not make the report unhealthy), in the TUI header and, with the Gentle Shell extension 0.2.8, in its footer with one notice per session. `qbit-vault update --check --json --cached` prints it for tools. `QBIT_VAULT_NO_UPDATE_CHECK=1` turns every automatic check off.
- `qbit-vault update` also installs the matching Pi extension when the Pi host is registered (named in the confirmation; a failure prints the exact command and does not fail the update; `QBIT_VAULT_NO_SYNC=1` skips it), so binary and extension stay on the same release. `qbit-vault version --json` gains `pi_extension`, and `update --json` reports the extension step in `pi_extension_install`; `/vault update` shows the exact install command when the extension could not be installed. The automatic check writes its attempt to `update-check.json` before it asks the releases API, and makes no request when that write fails.
- Gentle Shell extension 0.2.8: `/vault update` runs `qbit-vault update` (its confirmation is the one click) and tells you to restart Gentle Shell; nothing is sent to the model.

`init` and `sync` now suggest the Pi / Gentle Shell extension 0.2.8 (git tag `pi-v0.2.8`, pushed at release).

## [1.16.1] - 2026-12-26

The Pi / Gentle Shell extension is fixed in three places: a directory such as a JDK home is no longer taken for a secret, a subagent prompt is never dropped silently (the value is withheld and the message goes on), and the extension keeps working with a qbit-vault binary older than v1.16.0. Thanks to @MiguezPablo for the report and the fix (#154, #155).

`init` and `sync` now suggest the Pi / Gentle Shell extension 0.2.7 (git tag `pi-v0.2.7`, pushed at release): its guard works with a qbit-vault binary older than v1.16.0 (0.2.5 and 0.2.6 withheld every output with one), and a session that cannot ask withholds a matched value and sends the message on.

### Fixed

- The Pi extension 0.2.5 and 0.2.6 withheld every tool output and blocked every edit with a qbit-vault binary older than v1.16.0, which does not know the `--unlock` flag the guard passes; 0.2.7 falls back to the older call (once, without `--unlock`, then for the rest of the session). Any other failure of the hook still withholds the output or blocks the edit.
- The Pi extension no longer takes a directory for a secret: the generic high-entropy pattern skips an absolute path (two or more segments of path characters) assigned to a name ending in `_HOME`, `_DIR`, `_PATH` or `_ROOT` (a JDK home under `/usr/lib/jvm/`, for example), which dropped messages such as subagent prompts. The same value under any other name, a non-path value under those names and the specific token patterns still match.
- The Pi extension no longer drops a message silently when the session cannot ask (a subagent runs Pi with `--mode rpc`, or there is no UI): the matched value is replaced by a fixed placeholder and the message continues, so the model and the client see why (#154).

## [1.16.0] - 2026-12-23

The agent no longer stops at a locked vault or asks again for a credential you already stored: a hook or a tool opens the unlock dialog for you, `secret_list` names what you stored in your other projects, and before asking for a new value the dialog lets you pick the stored one (moving it to the global layer when it lives in another project) or say it is new.

`init` and `sync` now suggest the Pi / Gentle Shell extension 0.2.5 (git tag `pi-v0.2.5`, pushed at release): the output and write guard waits up to 180 s and passes `--unlock`, so a locked vault opens the unlock dialog from the guard too; 0.2.4 keeps working with this binary and answers at once.

### Fixed

- `uninstall --purge` refused to delete a vault home that had a `run` directory, which every vault gets once an unlock dialog has been shown.

### Changed

- A locked vault no longer makes the agent stop and wait for you. The `vault_locked` hint is now `Call secret_list now: it opens the unlock dialog for the user. Do not stop and do not ask the user to unlock; call this tool again once the vault is open.`, and the texts of a withheld output, a blocked edit and an unchecked prompt end with `call secret_list now: it opens the unlock dialog for the user` (`odd/tasks/agent-guidance.md` S1).
- Hooks open the unlock dialog of a locked passphrase vault instead of only withholding the output, denying the edit or letting the prompt through unchecked (`post-bash`, `post-read`, `pre-write`, `user-prompt`; `pre-bash` never asks). The dialog waits at most 120 s inside a 150 s hook budget, and `sync` raises the hook timeouts to 180 s (Claude Code and Codex hooks, the Pi extension guard; `pre-bash` stays at 10 s). One dialog per vault home, the 60-second cancel cooldown and `QBIT_VAULT_NO_PROMPT_UNLOCK=1` apply as for the tools (S2).
- `secret_list` names the secrets stored in your other projects under `other_projects` (name, kind, description and the repository's name; never a value, a grant or a path), so the agent can propose moving one to the global layer instead of asking for it again. Capability row `other_project_names: 1` (S4).
- `secret_request` asks, before asking for a new value, whether the name is one you already stored (a similar name here, a secret of another project, or an abbreviation its description spells out, such as `CF_API_TOKEN` for `CLOUDFLARE_API_TOKEN`) or new. Picking a stored one asks no value and the result carries `use` with the name to use; picking another project's secret moves it to the global layer once you confirm the request. The SAVE form no longer lists similar names, since the question replaced that line. A request that picks stored secrets from several projects moves them all, or none, together with the values it stores, and a pick that could not be moved is not offered. Capability row `request_pick: 1` (S3).
- The agent skill calls `secret_list` before every `secret_request`, matches a stored credential by its description and not only by its name, and asks you in the chat which stored one to use (or whether it is new, global or this project's) before it asks for a value (S5).

## [1.15.2] - 2026-12-19

With several agent sessions open, a locked vault now asks you to unlock it once, not once per session: only one unlock dialog is open per vault home at a time, and every caller waiting for it goes on when you answer.

### Fixed

- With several agent sessions open (each its own `qbit-vault mcp`), a locked passphrase vault opened one unlock dialog per process, and the extra dialogs stayed open after you had unlocked it. Now only one unlock dialog is open per vault home at a time: the other callers, agent or command, wait for it and use the key it unlocked (or get the usual `vault_locked` after a cancel). `qbit-vault unlock` run while a dialog is open says `an unlock dialog is already open; answer it` and waits for it. A lock the operating system releases when its holder dies, `<home>/run/<vault id>.unlocking`, keeps a crashed dialog from blocking anyone. A caller that waited for a dialog that was answered never reports a cancel (a long-expired cancel marker is removed by that unlock); a dialog you cancel at a terminal is not reopened at once by the calls that were waiting for it; one that waited too long is told the dialog was not answered in time, not that you cancelled it.

## [1.15.1] - 2026-12-15

On Linux, the dialogs where you type a value show secret names with their underscores again (`OPENAI_API_KEY`, not `OPENAIAPIKEY`). The upgrade test battery now fails loudly instead of hanging and checks more.

### Fixed

- On Linux with zenity, the value dialogs ("Save a secret", the passphrase and SSH key passphrase dialogs) showed names without their underscores (`OPENAI_API_KEY` read `OPENAIAPIKEY`): zenity reads the text of an entry dialog with keyboard mnemonics. The text now keeps every `_`.

## [1.15.0] - 2026-12-15

SSH keys live in the vault and your agents use them without ever seeing them: `qbit-vault exec --ssh-agent NAME` (and `as: "ssh-agent"` for agents) lends a stored key to one command through a per-command SSH agent that only lists and signs, so the key never touches the disk. You manage keys in the global layer or per project with `ssh-import`, `ssh-list`, `ssh-export` (the private key always encrypted with a passphrase) and `ssh-rm`, every question in the usual dialogs, in English or Spanish. An agent can ask for a new key (`secret_request` with `generate`) or for one to be removed, and you decide in a dialog; it only ever receives the public key.

### Added

- `exec --ssh-agent NAME` (repeatable, at most 8) and `as: "ssh-agent"` in `secret_exec` / `secret_exec_start` (capability row `ssh_agent: 1`, Linux and macOS): lend a stored SSH private key to one command through a per-command SSH agent. qbit-vault listens on `<home>/run/<random>/agent` (directory 0700, socket 0600), sets `SSH_AUTH_SOCK` for that child only and answers only *list* and *sign* from memory, so `ssh user@host`, `git` and `scp` work with no `-i` and no key file; add, remove, lock, unlock and extensions are refused. The socket is closed and removed when the command ends (exit, timeout, cancel, job stop).
- The agent of `exec --ssh-agent` follows the usual rules: grants, `sensitive` once grants, `binaries`, redaction and audit work as for any secret (the audit says `as: "ssh-agent"` and the finished record counts `signatures`). A value that is not an SSH private key is refused as `NAME is not an SSH private key`, a vault home whose socket path would exceed 103 bytes as `the vault home path is too long for an SSH agent socket`, and on Windows the flag is a usage error (`ssh-agent is supported on Linux and macOS; use --secret-file`). The agent skill now prefers it for SSH. THREAT_MODEL L49 states the residual risk: any process of the same user can ask the socket for signatures while the command runs.
- `qbit-vault ssh-import NAME --file PATH [--global|--project] [--comment TEXT] [--force] [--yes]` stores an existing SSH private key in the vault, in the global layer or in a project layer like any secret: it reads an OpenSSH, PKCS#1 or PKCS#8 key (Ed25519, RSA of 2048 bits or more, ECDSA), opens a passphrase-protected one with the passphrase asked in a dialog (three tries), re-encodes it without a passphrase and stores `NAME` (the private key) and `NAME_PUB` (the public key line) in one locked write, with the same clash and `--force` rules as `ssh-keygen`. A dialog then offers to remove the original file (`--yes` answers yes): it is overwritten with zeros, synced and deleted, and only a regular file is ever wiped. User-only; audited as `ssh-import` with the fingerprint; the key and the passphrase are never in an output, an error or the audit.
- `qbit-vault ssh-list [--layer here|global|project|all]` lists the stored SSH keys with their layer, type, `SHA256:` fingerprint, comment, public name and whether a grant exists, never a value; `--json` adds the public key line. The agent's shell may run it.
- `qbit-vault ssh-export NAME --public [--out PATH]` prints or writes the public key line; `ssh-export NAME --private --out PATH [--force]` writes the private key **encrypted** in the OpenSSH format (passphrase asked twice in the export dialog, an empty one refused, a confirmation first, atomic, mode 0600; `ssh -i` and `ssh-import` read it). The private key is never written to stdout or unencrypted, and an existing file is refused unless `--force`. User-only; audited as `ssh-export`.
- `qbit-vault ssh-rm NAME [--global|--project] [--yes]` removes an SSH key, its public key and all their grants in one locked write, after a confirmation dialog; a `NAME_PUB` that is not the public key made for `NAME` is left alone and the output says so. User-only; audited as `ssh-rm`.
- The agent can ask the vault for an SSH key: `secret_request` takes `generate: "ssh-ed25519"` with one `name` (capability row `ssh_generate: 1`, schema, MCP tool input and description, CONTRACT.md § Generating an SSH key). One dialog (`<agent> asks to generate the SSH key NAME (<layer>) for: <reason>`, English and Spanish) asks the layer, as for a new value, and the usual permission choices; on yes the vault makes the key pair exactly like `ssh-keygen` (`NAME` and `NAME_PUB`, one locked write), creates the permission chosen, and the answer carries `public_key` and `fingerprint`, never the private key. A name that is already stored is only a permission request (no key fields), a taken `NAME_PUB` is refused before any dialog (`internal`, hint in CONTRACT.md § Refusals), and a decline, cancel or timeout is a capture's (`user_declined`, the cooldown). Audited as `ssh-keygen` with `by: agent`. The agent skill explains it.
- `secret_manage` remove of an SSH key also removes its public key `NAME_PUB` (when its description is `SSH public key of NAME`) and both grants in one locked write; the confirmation says `… and its public key NAME_PUB`. Every other removal is unchanged. No MCP tool returns or writes private key material (tests over the CLI broker and the real MCP server).
- The SSH key dialogs read in Spanish: the `ssh-import` key passphrase dialog (heading, label, retry notice) now goes through the catalogue, and tests pin the Spanish text of the import, export, rm, generation and removal dialogs.
- `docs/STORAGE.md` (audit events `ssh-import`, `ssh-export`, `ssh-rm` and the agent's generation), `docs/REMOTE_SYNC.md` (the new mutating commands push), `docs/ARCHITECTURE.md` (Flow I), `docs/TESTING.md`, `docs/THREAT_MODEL.md` (L50 `ssh-import` and the limits of wiping the original, L51 `ssh-export`, L52 the agent's generation and removal) and the README describe the SSH key commands.

### Fixed

- `ssh-import` reads an EC private key whose curve is written as the full domain instead of its name, which is what macOS `ssh-keygen -t ecdsa -m PKCS8` (LibreSSL) writes, in a PKCS#8 or an `EC PRIVATE KEY` block: the domain must be exactly P-256, P-384 or P-521 and the public point must match the private scalar, otherwise the key is refused as `PATH is not an SSH private key`. (The Windows agent tests no longer depend on how Git Bash rewrites a path.)
- `ssh-import --force` (and `ssh-keygen --force`) over a key whose description is `SSH private key (<type>)` now follows the new type; a description the user wrote is kept. The original file of an import is wiped only when it has a single name and can be deleted (checked before the first byte is written): a file with other hard links, or in a directory that is not writable, is left intact with a warning. `ssh-list`'s `grant` is the grant that applies from the current directory and `--session`, not any live grant. An `EC PARAMETERS` block before an EC key (`openssl ecparam -genkey`) is skipped.
- The SSH agent's refusals (`NAME is not an SSH private key`, `the vault home path is too long for an SSH agent socket`) now carry the key's name in the refusal's `name` (it was `null`). The agent serves at most 32 connections and never closes a quiet one while a slot is free (`ssh -A` and tools that sign minutes apart keep working); only when all 32 are taken does a new connection evict the one idle the longest (if it has been idle for more than 5 seconds, else the new one is turned away), and a client whose unread answers fill the socket buffer is cut off after 60 seconds (an idle one is not, it is only evictable). A failure to accept a connection that passes (no file descriptors left) is retried after a short pause; any other ends the agent's accepting (its socket is closed, so a new client is refused at once instead of waiting), the command runs on, and the audit record of the exec says `ssh-agent stopped accepting connections`.
- `ssh-import` wipes the original file only if the path still is the file it read (same file, size, modification time and a hash of the bytes; hard links are checked again on the open handle and the path once more before the removal): a file that was replaced or rewritten while the dialog was open is kept with `warning: PATH changed since it was read; it was not removed`. The wipe is audited as a second `ssh-import` record with `detail` `source removed`. Any failure to open an encrypted key counts as a wrong passphrase (a legacy PEM sometimes fails with another error about once in 256 wrong tries); the retry notice stays the English `Wrong passphrase. Try again.` from the catalogue (`ssh-import` is not released, so no contract changes).
- `ssh-rm` and `secret_manage` remove check again, under the vault lock, that `NAME_PUB` is the key's own public key (`vault.RemoveOnlyIf`): one whose description you changed while the question was open is kept with its grants, one that went meanwhile is not an error, and the audit names only what was removed.
- `ssh-export` (and `export`) never replace a file that appears at the destination between the check and the end of the write: the temp file is linked into place, which fails if anything is there (`exportfile.Place`). The `--force` description of an SSH key follows the new type only when the old record is an SSH key and its description is exactly `SSH private key (<ed25519|rsa-N|ecdsa-nistpN>)` or empty: `SSH private key (prod deploy)` and plain secrets keep theirs.
- `secret_request` with `generate`: the permission is created for the record that was stored, in the layer the user chose (not what the working directory resolves the name to); a project layer paused while the layer question was open is refused before the permission question; and when the permission cannot be created after the pair was stored, the pair is rolled back in one write and the agent gets the refusal of the failed step (its own type and `retryable`, so a permanent fault is not retried in a loop of dialogs) or, when that step has none, the retryable `the SSH key could not be granted, so it was not kept; ask again` with the hint `Nothing was stored; call secret_request again.`; the rollback is audited as an `ssh-rm` record by the agent whose detail says so and names the cause (a refusal type), and when the rollback fails too the refusal tells the user to run `ssh-rm`, a `warning` is audited and the stored key is pushed (CONTRACT.md § Generating an SSH key). `suggested_scope` stays a hint, as for a capture: once is preselected.
- An accept error of the SSH agent that passes (no file descriptors left) is retried with a pause instead of ending the agent; any other ends the accepting, the command runs on and its audit record says `ssh-agent stopped accepting connections`. An unexpected failure of the agent check is a refusal with a fixed message and hint (it was an empty message).
- `ssh-import --file PATH` looks at the path before it opens it: a FIFO, a device or a directory is `PATH is not a regular file` instead of a command that waits for ever, and the open does not wait for a writer either. An OpenSSH-format encrypted key that fails to open for a reason other than its passphrase is `PATH holds an unsupported or damaged key` at once, not three passphrase dialogs (a legacy PEM still counts any failure as a wrong try, since a wrong passphrase can look like damage there).
- When the SSH agent's accept loop gives up, its socket is closed and removed, so a later client is refused at once instead of waiting; the idle time of a connection is measured on the monotonic clock. The write deadline is documented as what it is: a client whose unread answers fill the socket buffer is cut off after 60 seconds, an idle one is only evictable.
- `secret_request` with `generate`, when the permission cannot be created: the answer is the failed step's own refusal (type and `retryable` kept; a failure with none is the retryable `internal` refusal with the hint `Nothing was stored; call secret_request again.`); the rollback is audited as an `ssh-rm` by the agent with its own detail and the cause, and a rollback that fails too tells the user to run `ssh-rm`, writes a `warning` and pushes the stored key. CONTRACT.md lists the hints of `the SSH agent could not be prepared` and of the rollback among the replaced hints (nineteen).

## [1.14.1] - 2026-12-15

On Windows a dialog's child process no longer outlives the timeout or a cancel, and a cancel that lands while a dialog starts is reported as the cancel or the timeout, not as a dialog failure (issue #129).

### Changed

- Internal, no behavior change: the prompt helper walk keeps its rule about `.` (and a trailing `/`) in one function, `internal/prompt` comments say their reason instead of citing work-log labels, and the prompt helper follow-up tests are split by what they cover; every verdict of the walk is unchanged (issue #129).

### Fixed

- On Windows, a child process started by a dialog's process (the PowerShell dialog) could outlive `QBIT_VAULT_PROMPT_TIMEOUT` or a cancel: only the process was killed. The dialog's process now runs in a job object that is terminated with the timeout or the cancel, as the POSIX process group already was, so nothing it started keeps running; if the job cannot be assigned the process alone is killed and the dialog still opens (issue #129).

## [1.14.0] - 2026-12-14

Agents on a headless host can ask you for approval: a root-owned prompt helper shows qbit-vault's questions on your own machine, `qbit-vault session-id` gives a host with no integration a session id for `once` and `session` grants, and every refusal outside a git repository (or without a terminal) now says why and the way out. Also `--version`, the `prompt` line in `doctor` for every backend, `refusal=<type>` in the `audit` text view, and a native-dialog timeout that a helper's child could outlive (issues #118, #119, #123, #124).

### Added

- **Prompt helper for headless hosts (issue #118).** A root-owned program at `/usr/local/libexec/qbit-vault/prompt-helper` (or `/usr/libexec/qbit-vault/prompt-helper`; Linux and macOS) can answer qbit-vault's questions where there is no desktop dialog, so an agent on a server can ask the human on another machine, out of the agent's reach. It is used after the desktop dialog and before the terminal when it is safe (a regular executable file owned by root, in directories of root that group and others cannot write, never taken from `PATH`, an environment variable or a flag), and `QBIT_VAULT_PROMPT=helper` forces it. It gets no arguments and one JSON request on stdin (`v`, `kind` `confirm`/`choose`/`secret`/`passphrase`, `title`, `text`, `options`, `default`, `label`, `visible`, `locale`; every text escaped, never a value) and answers with the exit status (0 yes or answer, 1 no or cancel, else failure) and, for a value or a choice, its stdout. `doctor` shows `prompt: helper (<path>)` and warns `helper <path> is not used: <reason>` when one is installed but unsafe. The helper never sees or issues a prompt token. See [docs/PROMPT_HELPER.md](docs/PROMPT_HELPER.md).

- `qbit-vault session-id [--host NAME]` prints a new session id `<host>:<16 hex>` (host default `shell`) for a host with no qbit-vault integration: set it as `QBIT_VAULT_SESSION` in the agent's shell and `once` and `session` grants and `exec` work. It needs no vault, writes nothing and is not audited (`--json`: `{"ok":true,"session":"<id>"}`); the agent may run it (the session is a label, not a credential). See [docs/AGENT_INTEGRATIONS.md](docs/AGENT_INTEGRATIONS.md) § Generic hosts (issue #118).

### Changed

- `grant` that cannot show its question (no terminal, no dialog, no prompt helper) is still the refusal `not_model_callable` (exit 3, audited, nothing granted) but now says why and the way out: `cannot confirm the grant of NAME: no terminal or dialog is available here, so nothing was granted; run 'qbit-vault grant' in a terminal, or install a prompt helper (docs/PROMPT_HELPER.md)`. A bad prompt token and a `grant` sent through the broker keep the generic message (issue #118).
- Outside a git repository, `grant --scope project` and `--scope all_projects` still refuse (`scope_not_allowed`, nothing asked or stored) but now say why and the way out: `project scope needs a git repository, and the current directory is not inside one: run it inside a repository, or use --scope session --session <host>:<id>` (and the same with `all_projects scope`) (issue #119).
- `exec` without `--session`, outside a git repository, with no grant that applies, now says so: `grant_required` with the message `NAME has no grant that applies here: the current directory is not inside a git repository, so no project or all_projects grant can apply; a once or session grant needs --session <host>:<id>` and a hint with the way out. Inside a repository the message and hint are unchanged (issue #119).
- `doctor` always shows the `prompt` check: with the terminal as the backend and no dialog expected (a server with no display) it is `tty (questions are asked on the terminal that runs the command)`, so a human or an agent can confirm what it will get (issue #119).
- A project grant of a global secret that is refused wherever it runs (`grant --from-prompt-token`, `set --stdin --grant project`, `prompt --scopes project --layers global`, the broker `grant`: a prompt token never binds a global secret to a repository) no longer says `project scope needs a repository: run it inside one`, which was false inside a repository. It is still `scope_not_allowed` (nothing asked or stored) and now says `project scope of a global secret is only granted by running 'qbit-vault grant' inside the repository; use another scope here`, with its own hint. The interactive `grant` and `set --grant project` outside a repository keep the `project scope needs a git repository, and the current directory is not inside one: …` text (issue #119).
- `audit` text lines of a refusal end with `refusal=<type>` (the `refusal` field of `--json`, e.g. `refusal=grant_required`) (issue #119).
- Internal, no behavior change: every refusal sentence added for #118 and #119 now has one named constant (`grants.MsgNeedsProject`, `grants.MsgAllProjectsNeedsRepo` and the CLI ones the code, tests and docs refer to), `grantRefusalAt` names its outside-a-repository condition, `session-id` checks `--host` before minting the id, and the CONTRACT.md and `doctor` docs wording is clearer; all outputs are byte-identical (issue #124).

### Fixed

- Prompt helper follow-ups (issue #123): a helper that fails is now named in the error (`the prompt helper <path as written> failed (exit status N)`, `… was killed`, `… gave an answer that is not valid`, or `cannot start the prompt helper <path>`), still `prompt backend unavailable` for `errors.Is` and never with anything the helper wrote or the system's own text; a dialog kind the helper has no word for (anything but confirm, choose, secret, passphrase) is refused before the helper starts instead of becoming a yes/no request; a link target with a trailing slash or a trailing `.` that names a file (`real/`) is judged unsafe, as the system refuses it (`ENOTDIR`), instead of running `real`; a test pins that a recovery key or a confirmation code (`Show`) never reaches the helper. A native dialog helper (the prompt helper, zenity, kdialog, osascript) whose child kept its stdout open outlived `QBIT_VAULT_PROMPT_TIMEOUT` (a helper that started `sleep 5` in the background returned only after 5 s); the helper now runs in its own process group, which is killed with the timeout or the cancel, and the call returns when the context ends whoever holds the pipe. See [docs/PROMPT_HELPER.md](docs/PROMPT_HELPER.md).
- `qbit-vault --version` prints what `qbit-vault version` prints (also with `--json`) instead of failing as an unknown flag (issue #119).

## [1.13.0] - 2026-12-10

Identifiers stop blocking your prompts: user names, hosts, URLs and IDs are stored as `text` (still redacted in command output) while credentials stay `secret`, `qbit-vault reclassify` fixes the entries you already have, SSH keys can be generated inside the vault, and a cancelled unlock dialog no longer reopens in a loop.

### Added

- `qbit-vault ssh-keygen NAME [--global|--project] [--comment TEXT] [--force] [--yes]` generates an Ed25519 SSH key pair inside the vault, so the private key never exists as a plain file: `NAME` holds the private key (kind `secret`) and `NAME_PUB` the public key line (kind `text`), stored in one locked write. It prints the public key to add to the server's `authorized_keys` or to GitHub/Dokploy as a deploy key, and `--json` adds the SHA-256 fingerprint. An existing name is refused unless `--force`, which asks first, keeps the old key as the previous value for 7 days and drops its grants. Use the key with `qbit-vault exec --secret-file KEY=NAME -- ssh -i "$KEY" user@host` (a private, owner-only temporary file that is removed afterwards) or, for an agent, `as: "file"`. User-only like `set`: the pre-bash hook denies it and there is no MCP tool. Audited as `ssh-keygen` with the fingerprint; the private key is never in an output, an error or the audit. The agent skill asks the user to run it instead of handling a key in the chat (`odd/tasks/ssh-keygen.md`).
- `qbit-vault reclassify [--global|--project] [--yes]` marks the `secret` entries that look like identifiers as `text`, so they stop blocking prompts (issue #109): it asks `NAME (<layer>) looks like an identifier. Mark it as text (not checked in prompts, still redacted in output)? [y/N]` for each (in Spanish too), or marks all with `--yes`, in one locked write, each change audited like `edit --kind text`; it prints `marked N as text: A, B` or `nothing to reclassify` (`--json`: `{"ok":true,"marked":[{"name","layer"}],"skipped":N}`). It is user-only: the pre-bash hook denies it and there is no MCP tool.
- `describe` shows the kind of an entry (`kind: secret` or `kind: text`, and `"kind"` in `--json`), `list` marks `text` entries with `(text)` after the name (and carries `"kind"` on every entry in `--json`), and `doctor` has an informational `identifiers` check that names the `secret` entries that look like identifiers (a name ending in `USER`, `HOST`, `URL`, `ID`, … or a value shorter than 8 bytes), with the `qbit-vault edit NAME --kind text` command to run if one is not secret (issue #109). The check inspects each value only in memory and never shows it.

### Changed

- The `identifiers` check of `doctor` is now translated (English or Spanish, like `unused`). In the user-prompt block advice for a message that matched entries that do not all look like identifiers, the `edit … --kind text` hint now names the first matched entry that looks like one (`NAME` when none does) instead of the first entry matched.
- A new entry whose name ends in `USER`, `USERNAME`, `LOGIN`, `EMAIL`, `EMAILS`, `URL`, `URI`, `HOST`, `HOSTNAME`, `DOMAIN`, `PORT`, `ID`, `ACCOUNT`, `REGION` or `ENDPOINT` is stored as `text` (not checked in prompts, still redacted in command output) instead of `secret`, and any other name stays `secret` (issue #109). Credentials win: a name with `WEBHOOK`, `TOKEN`, `KEY`, `APIKEY`, `SECRET`, `PASS`, `PASSWORD`, `PASSWD` or `PWD` anywhere in it (`SLACK_WEBHOOK_URL`, `API_KEY_ID`) stays `secret`, and so does a value that carries a credential (a password in `user:password@`, a token parameter such as `?access_token=…` or `#token=…`, or `password=` in a connection string), at `set --stdin`, `reclassify` and `doctor`; a `"text"` hint from an agent on a credential name preselects `secret`. `secret_request`'s SAVE form asks the user the kind of each new name (`Secret (blocked in prompts)` / `Not secret: user name, URL, email, ID (text)`, in Spanish too), preselected by the field's `kind` hint and else by the name; the hint never forces it, and the value box is visible only for `text`. `set` gains `--kind secret|text` and, at the terminal, asks the same question. Existing entries never change kind by this rule. The skill tells agents to send `kind: "text"` for identifiers and never to ask the user to store one as a secret. `import` asks no Kind question, so it stores every new name as `secret`; `reclassify` marks identifiers afterwards.
- The user-prompt block no longer says a command printed the value when the matched entry looks like an identifier (a name ending in `USER`, `HOST`, `URL`, `ID`, … or a value shorter than 8 bytes). It now tells the user to run `qbit-vault edit NAME --kind text` if the entry is not secret (text entries are not checked in prompts but are still redacted in command output), and to refer to the entry by name and use `secret_exec` if it is. For other entries the advice drops the claim that a command printed the value and adds the same edit hint. A shape-based block keeps its advice. The agent skill tells the user the exact command (issue #109).

### Fixed

- A cancelled unlock dialog no longer reopens in a loop: after the user cancels (or lets time out) the vault unlock dialog an agent call opened, every agent call, from any qbit-vault process of the same vault, answers `vault_locked` ("the user cancelled the unlock dialog; it will not open again for 60 seconds. Ask the user before retrying.") for 60 seconds instead of opening another dialog. Commands you run yourself are never held back, and a successful unlock ends the wait.

## [1.12.0] - 2026-12-10

Agents stop asking you to store credentials you already gave: the save dialog shows the names you already have, secrets can be renamed and given aliases without retyping them, a naming convention (`docs/NAMING.md`) keeps names predictable, and a value typed into a dialog is kept when the agent's call is cut.

### Added

- `qbit-vault rename OLD NEW [--global|--project] [--yes]` renames a secret in its layer without retyping it: the value, description, metadata, previous value, aliases and the last-use history on this device (`describe`, the unused notice) stay, its permissions end because they are bound to the name, and other devices receive it as a change of the record. It asks `Rename OLD to NEW in <layer>? Its permissions end.` (also in Spanish) unless you pass `--yes`, refuses a NEW that already exists in the layer, and is user-only: an agent's shell cannot run it and there is no MCP tool.
- `qbit-vault alias NAME ALIAS` and `unalias ALIAS` give a secret another name in its layer, so an agent that asks for the name another skill uses (`TEC5_DEV_DOKPLOY_URL` for the `DOKPLOY_URL` you stored) finds your credential instead of opening a SAVE form. An alias works wherever a name does (`secret_request`, `secret_exec`, `secret_check`, `secret_manage`, `exec --secret`, `describe`, `edit`, `mv`, `revert`, `grant`, `revoke`), `exec` injects the value under the name that was asked, one permission covers every name of the secret (a request by alias grants under the secret's own name, so `revoke NAME` ends it, and the dialog reads `ALIAS (NAME)`), and `list`, `describe` and `secret_list` show the aliases. `rm ALIAS` is refused and says to use `unalias ALIAS` or `rm NAME`. Aliases travel with export, import, backup and sync; a merge that finds one alias given to two secrets removes it from both and says so (`note: alias ALIAS was removed: another device gave it to a different secret`). Only you create or remove one: the commands are user-only, and an alias that changes how a command starts (`LD_PRELOAD`, `PATH`, ...) is refused, also in an import.

### Changed

- `secret_request`'s SAVE form and `set` warn when a new name does not follow the naming convention (UPPER_SNAKE with at least two tokens, `docs/NAMING.md`); they never block. A retry sent while an earlier, cancelled call's form is still open now finds the stored value instead of opening a second form.
- MCP hosts no longer show a red "Failed" when the agent only has to ask for a permission or a name: a tool result whose answer is a `grant_required` or `unknown_secret` refusal carries `isError: false`. The text is unchanged (`ok: false` with the typed refusal and its hint); every other refusal, an invalid request and an internal failure stay error results. Capability row `next_step_not_error: 1` (`CONTRACT.md` § MCP tool results).
- Audit: every refusal answered to an agent records its operation (`detail: op: <op>`), and an `internal` one also its cause (`cancelled`, `no_dialog`, `busy`, `error`), so a failed call can be diagnosed without values.
- When an agent's `secret_request` opens the SAVE form for a name that is not stored, the form now lists the stored names that look like it, so you can cancel and tell the agent to use the one you already have (`Already stored with a similar name: DOKPLOY_URL (global). If it is the same credential, cancel and tell the agent to use that name.`; Spanish `Ya guardado con un nombre parecido: ...`). Two names look alike when, ignoring case, one's `_`-separated tokens end the other's (`DOKPLOY_URL` and `TEC5_DEV_DOKPLOY_URL`) or both end with the same two tokens (`DEV_DOKPLOY_URL` and `PROD_DOKPLOY_URL`); at most 3 per name, only from the global layer and this repository's layer, never another project's. If you cancel or decline, the `user_declined` message ends with `; similar stored names: DOKPLOY_API_KEY, DOKPLOY_URL` (names only), so the agent can ask you whether to use them instead of asking again. With no similar name the form and the refusal are exactly as before; no value is ever shown or sent.
- A value you type into the SAVE form of a `secret_request` is no longer lost when the agent's host cancels the call while the form is open (MCP server, desktop dialogs): the form stays open until you answer it or it times out, and if you submit it the values are stored without a grant (audited as a `capture` with the detail `stored after the call ended`; a name stored meanwhile is not replaced), so the agent's next call finds them. Cancelling the form stores nothing. The terminal backend and the one-shot `broker` still end the form with the call.

## [1.11.0] - 2026-12-09

A global secret can be allowed in every project, and a stored identifier can stop being treated as a secret without typing it again.

### Added

- Allow a global secret in every project (`odd/tasks/all-projects-grant.md`). A new grant scope, `all_projects`, lets one global, non-`sensitive` secret (`GITHUB_TOKEN`) be used from any repository on this device until you revoke it, so you no longer answer the same dialog again in each repository. You choose it yourself: `grant NAME --global --scope all_projects`, `set NAME --global --grant all_projects`, or `Always: in all projects, until you revoke it` in the agent's dialog (offered only for a secret with a `binaries` allowlist; the command only warns without one, and `once` stays preselected). It never applies outside a repository or in one whose project layer is paused, never to a project or `sensitive` secret, and `revoke NAME` removes it. `grants`, `list` and the TUI show it; grants never sync, so another device asks again. The model still cannot create it (`not_model_callable`). Capability row `all_projects_scope: 1` (additive, same contract major; the schema scope enum and `policy.scopes` gain `all_projects`; a host with a closed scope list reads the row first). It widens the exposure of that secret to an injected agent in any repository, limited only by `binaries` and the dump guard: `docs/THREAT_MODEL.md` R27.
- `qbit-vault edit NAME --kind secret|text` changes a stored record's kind in place, keeping its value, id, grants and previous value (#87). An identifier that is not secret (a user name, an address list) and was stored as a `secret`, so it blocked the prompts and file writes that contained it, becomes a `text` entry without removing it or typing the value again; the `user-prompt` hook and `pre-write` then skip it, while `post-bash`, `post-read` and `exec` still redact it. `--kind secret` restores the guards. It is a user action only: `secret_manage` edit still refuses `changes.kind` and the pre-bash hook denies `edit` in the agent's shell. An invalid value is the usage error `invalid --kind: must be secret or text`; the audit record notes `kind: secret -> text`.

## [1.10.2] - 2026-12-09

Short stored values no longer block ordinary prompts, and the replace dialog says where a new value applies.

### Changed

- The dialog an agent's `secret_manage` replace opens now says where the new value applies: `The new value is used in every project; the choice below only sets what the agent may do with it.` for a global secret, `... is used only in this project; ...` for a project one. For a global secret the project answer reads `Replace, always in this repository (other projects ask once)`, since the permission is bound to the repository while the value is shared. Only the text changes: same answers, order, default, grants and audit.

### Fixed

- The `user-prompt` hook no longer blocks a prompt because a short stored value (under 8 bytes, with an active grant) appears inside a longer word: a `secret` entry `admin` blocked every prompt, subagent task and completion notice containing `administrador` (#87). A short value now blocks only when it stands alone (no letter, digit or underscore touching a side where the value itself begins or ends with one); values of 8 bytes or more match as before. `post-bash`, `post-read`, `pre-write` and `secret_exec` output redaction are unchanged. Tests also pin that a previous value stops blocking prompts and being redacted once its 7 days are over, while still doing so within them.
- Docs: on KDE Plasma 6 the master key does not show in KWalletManager, which lists only entries of the older KWallet API, not Secret Service items such as qbit-vault's (1.10.1 said it could be found in KWallet). `docs/STORAGE.md` says so and points to `qbit-vault doctor` or Seahorse; the doctor examples show `KWallet (ksecretd)`, the Plasma 6 provider.

## [1.10.1] - 2026-12-07

The release of 1.10.0: the `v1.10.0` tag exists but its release workflow was disabled, so nothing was published; the tag is kept, not moved (published versions are never overridden). No change from 1.10.0, listed below.

## [1.10.0] - 2026-12-07

The master key can now be found in KWallet or Seahorse, and `doctor` says where it is.

### Added

- `doctor` has a `keychain` line saying where the master key is kept: on Linux the program that provides the Secret Service (KWallet, GNOME Keyring, KeePassXC), its collection and the item's name; on macOS and Windows the keychain item; in passphrase mode the `key.enc` path. It reads names only, never the key, and asks nothing to unlock.

### Changed

- On Linux the master key's Secret Service item is now named `qbit-vault master key (vault <id>)` instead of go-keyring's `Password for 'master:<id>' on 'qbit-vault'`, so it can be found in KWallet or Seahorse. The attributes and collection are unchanged, so existing vaults open as before; an existing entry is renamed the next time its key is written (`rekey`).

## [1.9.0] - 2026-12-04

Linux desktops without a dialog helper (a fresh Omarchy, Hyprland, Sway or i3 install) are now told how to get dialogs.

### Added

- On a Linux desktop with neither zenity nor kdialog (a fresh Omarchy, Hyprland, Sway or i3 install, for example), questions fall back to the terminal, so an agent cannot ask in a dialog. `doctor` now says so on its `prompt` line (`tty (no zenity or kdialog: … install zenity …)`, information, exit 0), and `init` and `install.sh` print the same hint with the install command for Arch/Omarchy, Debian/Ubuntu and Fedora. `docs/INSTALL.md` lists zenity as the Linux dialog requirement.

## [1.8.3] - 2026-12-04

The Windows installer works again when Windows PowerShell is started from a shell opened in PowerShell 7.

### Fixed

- `install.ps1` works in Windows PowerShell 5.1 started with PowerShell 7's module path inherited (for example from Git Bash opened in pwsh): it unpacks the archive through .NET instead of `Expand-Archive`, which failed with `Cannot find an overload for "ExtractToDirectory"` before installing anything. CI runs the installer test that way too.
- `docs/CLI.md` lists `--offline` in the `audit --verify` row.

## [1.8.2] - 2026-12-03

An agent working outside a repository can be allowed a secret for its session again, instead of asking before every command.

### Changed

- Outside a repository, where `Always: in this project` cannot apply, the agent's permission questions (`secret_request` and `secret_manage` replace) offer `Session: until the agent restarts (max 12h)` again, so a global secret is not asked for before every command of the same session. `Once` stays preselected; inside a repository and for sensitive secrets nothing changes.

## [1.8.1] - 2026-12-02

`init` and `sync` now suggest the Pi / Gentle Shell extension 0.2.4. The README says which option the permission dialog preselects (Session, when it is offered; it said Once).

### Security

- `qbit-vault-pi` 0.2.4 (`pi-v0.2.4`; `odd/tasks/audit-2026-12.md`): the paste interception also guards input from another Pi frontend (`source: "rpc"`, typed by the user in an IDE or desktop app); only text injected by other extensions stays unguarded. The write guard now checks every form of edit input Pi's edit tool accepts: `edits` as an array, as one object or as a JSON string (an unparseable string is checked as written text), and top-level `newText`; an unsupported shape blocks the edit as unchecked.

## [1.8.0] - 2026-12-02

The stable version after a full audit (`odd/tasks/audit-2026-12.md`): secrets handed to a command as a private file, a notice for secrets not used any more, and every audit finding fixed. **Upgrading a sync server behind a reverse proxy: set `QBV_SERVER_TRUST_PROXY=1`** (the compose files now default to 0).

### Security

Fixes from the full audit before the stable version (`odd/tasks/audit-2026-12.md`; no blocker found).

- `restore` no longer brings back a previous value that had expired in the snapshot (A1).
- The dump guard refuses every `/proc/<pid>/environ` form (`*`, `[0-9]*`, `$PPID`) (A3).
- More names that change how a child starts are refused as injection targets (`GIT_SSH_COMMAND`, `PYTHONPATH`, `NODE_PATH`, `JAVA_TOOL_OPTIONS`, `IFS`, the dynamic-loader `LD_*` variables and more), and the broker now refuses them too, like the CLI (A4).
- Sync server: a device id can belong to one account only, a device that logged out is reported as revoked, and a plain `http://` public origin for a non-loopback host is refused at startup (A6, A13, A14).
- `QBV_SERVER_TRUST_PROXY` defaults to 0 in the compose files: set it to 1 only behind a reverse proxy that sets `X-Forwarded-For` (A5). **Upgrading a server behind a proxy: set `QBV_SERVER_TRUST_PROXY=1`.**
- The server image `:latest` tag moves only on stable releases; base images are pinned by digest, and the image is built on every pull request (A2, A7, A8).

### Added

- Secrets as files (`odd/tasks/secret-files.md`). `exec --secret-file ENV=NAME` and `as: "file"` on a `secret_exec` / `secret_exec_start` secret hand the command the path of a private temporary file that holds the value, for tools that read a credential from a path (`ssh -i`, `KUBECONFIG`): owner-only under `<home>/run/`, written right before the command starts, overwritten and removed when it ends, a trailing newline added when the value has none. Every exec rule applies (grants, binaries, dump guard, redaction, audit with `as`); reading the file with `cat` and the like is refused. Leftovers of a crash are swept by the next command that opens the vault and shown by `doctor` (`run`). Capability row `secret_files: 1` (additive, same contract major). Details: `docs/CLI.md` § Exec, `docs/STORAGE.md` § Run directory, `docs/THREAT_MODEL.md` R26.
- Unused-secrets notice (`odd/tasks/stale-secrets.md`). A secret not used on this device for more than 90 days is marked in human `list` (`unused since <date>`, or `never used here, saved <date>` for one never used here and saved or changed that long ago) with a one-line count under the table, dimmed on a terminal and plain with `NO_COLOR`; `doctor` gains an informational `unused` check (always `ok`, at most 10 names); and the TUI Secrets detail shows `last used`. The threshold is `QBIT_VAULT_UNUSED_DAYS` (1 to 3650, default 90, `0` turns it off). It reads only the per-device usage file and shows names, layers and dates; `list --json` is unchanged.

## [1.7.0] - 2026-12-01

Dialogs that say at a glance what they ask for (`odd/tasks/dialog-emphasis.md`, PR #70): the action, the credential and where it is saved stand out in every dialog, in English and Spanish. No format, contract or security change: the same values stay out of the dialogs and the same refusals apply.

### Changed

- Dialogs say at a glance what they ask for (`odd/tasks/dialog-emphasis.md`, artboard `design/dialog-emphasis/02-bold-grid.html`). The heading is the action (`Save a secret`, `Save N secrets`, `Allow use of a secret`, `Unlock the vault`, `Create the vault passphrase`; Spanish too), and the rows that name the credential and where it is saved stand out: on Windows a 4 px bar and a larger Semibold value, a project in blue and `all projects` in amber, always with its words; the unlock dialog adds a `Needed for` row when an agent asked for a named credential. The terminal uses ANSI bold only on a terminal and when `NO_COLOR` is unset, kdialog bold, zenity and osascript a `>>` marker with the value in quotes. The Windows primary button is `#1C6E9E` (white text on the former `#2E9BE0` was about 3:1). Only names, labels and fixed text are emphasized; the requester's text stays escaped and no value is ever shown.
- The permission questions are the same grid in every backend: `Who`, `Secret` and `Saved in` emphasized (project blue, `all projects` amber), `Why`, then the question. This covers the agent's request (`How long may the agent use it?`), `grant` (`Scope`, `Grant it?`) and the question after `set --grant` (`Allow agents to use it right away?`); English and Spanish. A backend with no grid keeps the one-sentence question. On Windows the terminal prompt puts the console in virtual terminal mode only when bold is written (`NO_COLOR` unset) and restores the previous mode when it ends.
- Human `list` keeps two unlinked layers that share a label as two sections (they were merged into one): each section is keyed by the layer's id, which `vault.Entry` now carries and no JSON output shows. `--json`, the broker list and the TUI are unchanged.

## [1.6.0] - 2026-12-01

How credentials are tied to their repository (`odd/tasks/project-identity.md`, PRs #67 and #68): a project layer whose folder now holds another repository is paused instead of handing its secrets to it, `list` is grouped by layer, a moved folder gets a relink hint, and the same value stored in another layer is named when you save it. A vault written by 1.6.0 opens with 1.5.0 (no format change).

### Added

- **Origin pause** (`docs/PRD.md` R-LAYER-06, `docs/STORAGE.md` § Layers, THREAT_MODEL R18). A project layer remembers the origin remote its repository had when it was created. When the repository at that root now has another origin, or none, the layer is paused on this device: its names do not resolve and never fall back to the global value, nothing is written into or moved out of it (`set`, `request`, `manage`, `grant`, `revert`, `prompt` and `import` refuse before any question; `import --from-export` right after the passphrase opens the file), and the `project` grants bound to that root do not apply. Removing a secret is still allowed. `exec` and `check` answer `grant_required` with a fixed hint that tells the agent to ask the user to run `qbit-vault accept-origin` (contract v1 keeps its refusal types); the broker list's `grant_note`, human `list` (`(paused: repository changed)` and a stderr hint) and the TUI say the same. A layer without a stored origin, or whose repository folder is gone, is never paused.
- `qbit-vault accept-origin [DIR]`: use the project secrets of a paused layer again. User-only, confirmed through the prompt backend (`not_model_callable` without one); it drops the layer's grants before storing the new origin, and changes nothing when the origin changed again after the question. Audited as `relink` with `detail: "origin accepted"`.
- Relink hint: in a repository without a layer of its own, human `list` suggests `qbit-vault relink <old root> .` on stderr when exactly one layer with the same origin points at a folder whose `.git` is gone. It never relinks by itself.

### Changed

- Human `list` prints one section per layer: global, this repository (`project <label> (this repository)`), other projects by label, unlinked layers last, names sorted inside each; per-layer markers move to the section header. `--json`, the broker list and the TUI are unchanged.
- The same-value dialog (issue #62) also compares a typed value with the secrets of every other linked layer and names them with their layer (`NAME (global)`, `NAME (project <label>)`). When those are its only findings it closes with "Save it here too?" and "Save anyway" is preselected; otherwise "Cancel" stays preselected. Names only, never a value.

### Known limits

- The pause guards against another repository at a reused path, not against whoever can write the repository's `.git/config` (an agent can): writing the stored origin back makes the layer current again, and the per-record grants still apply. The origin travels with sync, so accepting it on one device can pause the layer on another whose checkout keeps the old remote; accept there too.

## [1.5.0] - 2026-11-24

Issues #60 to #65 and the dialog window (`odd/tasks/actionable-refusals.md`, `odd/tasks/issues-61-65-dialogs.md`): actionable refusals, tool input limits, progress while a locked vault waits, dialogs in English and Spanish with a minimize button and a Show/Hide toggle, long commands as background jobs, value-free diagnostics, a recoverable previous value and the last use of a secret. The security decisions do not change: the same commands are refused before any process starts. A vault written by 1.5.0 still opens with 1.4.1 (see the compatibility notes below).

### Added

- The Windows and WSL dialog (the one qbit-vault draws itself) has a minimize button and a reveal toggle. A minimized dialog stays in the taskbar and comes back in front with the focus in the input; the prompt timeout is unchanged. Every masked input (secret, passphrase, each secret field of a form) has a **Show** / **Hide** button that shows the typed value while it is on; it is off every time a dialog opens, visible fields have none, Enter and the initial focus are unchanged, and the value still leaves only through the private stdout pipe. zenity, kdialog and osascript are unchanged.
- Refusals carry fixed, value-free guidance (CONTRACT.md § Refusals): `hint` on every refusal type (what to do next), and on `dump_command` a `rule` (`environment_dump`, `value_print`, `value_encode`, `network_argument`, `encoded_script`, `custom_rule`) and, when known, the `segment` of the pipeline that matched. They never hold a value, the command, a pattern's text or a path. `grant_required` tells apart "no grant" from "a grant exists but does not apply here".
- Dialogs in the language of the agent's conversation (issue #63): English and Spanish, from qbit-vault's own catalogue (`internal/prompt/i18n`). `secret_request`, `secret_list`, `secret_exec` and `secret_manage` take an optional `locale` (BCP 47, such as `es-ES`); without it the language is `QBIT_VAULT_LOCALE`, then the system locale (`LC_ALL`, `LC_MESSAGES`, `LANG`; on Windows the user's first preferred display language), then English. The agent picks only the language and never supplies dialog text; secret names, scopes, layers and the agent's `reason` are never translated; an unknown or malformed tag is ignored and never shown. The `capabilities` response has a `dialog_locale: 1` row (version stays `1.1`), CONTRACT.md has a Dialog language section, and the agent skill asks the agent to send `locale` and write its reason in the same language. The commands you type follow `QBIT_VAULT_LOCALE` and the system locale.
- Background jobs for commands that outlast the host's request timeout (issue #64, `odd/tasks/issues-61-65-dialogs.md` L11). The MCP server has three more tools: `secret_exec_start` takes exactly the input of `secret_exec` and returns a job id as soon as the command has started; `secret_exec_status` takes the job and `wait_ms` (0 to 50000, a long poll that returns early when the job ends) and returns the state (`running`, `exited`, `timed_out`, `stopped`), the exit code, and the redacted `stdout` and `stderr` produced since the previous call, each output once; `secret_exec_stop` kills the job's whole process tree. The unlock dialog, grants (a `once` grant is spent at start), the dump guard, the binary rules, injection, redaction and the audit log are the code of `secret_exec`, not a copy. Jobs live in the memory of the `qbit-vault mcp` process (no daemon, no file) and end with it: the host closing stdin, SIGINT, SIGTERM and SIGHUP kill every job's tree first. At most 4 jobs run at once; an ended job's unread result is kept 10 minutes, and at most 8 unread results are kept. A server killed outright on POSIX leaves its jobs' children running (`timeout_ms` does not end them); every other way of ending the server kills them. A value cut short by the end of any command's output (stop, timeout, exit; also plain `exec` and the hooks) is now redacted when at least 4 bytes of it were written, and ordinary output is released at once instead of being held back. Output is redacted before it is buffered, so a value split across chunks or status calls never shows. New: the `capabilities` row `exec_jobs: 1` (only from the MCP server's backend; `broker --op` serves no job op), two fixed hints on `internal` (`too many running jobs`, `no such job`) and the job ops in the contract and its JSON schema. The skill's long-commands section is now: `secret_exec` for a short command, `secret_exec_start` and `secret_exec_status` for anything past about 30 s, the host background job through `qbit-vault exec` as the fallback.
- The `capabilities` response has a `refusal_hints: 1` row, so a host can detect the new fields. The `capabilities` version is now `1.1` (CONTRACT.md: additive changes after the first stable release are published as `capabilities: 1.1`, `1.2`, ...).
- The agent skill has a row per `dump_command` rule and says that an unlocked vault and a valid grant never override the dump guard and that filtering the output does not exempt an earlier pipeline segment; the `secret_exec` tool description mentions `rule` and `hint`.

- `secret_check`, a value-free diagnostic for a rejected credential (issue #62): the eighth MCP tool and the contract op `check` (`broker --op check` serves it too), with the capability row `secret_check: 1` (the version stays `1.1`). For 1 to 16 names, resolved from the working directory like `secret_exec`, it returns per name `layer`, `length` (characters), `empty`, `whitespace`, `multiline`, `placeholder` (a short fixed list: `change-me`, `todo`, `xxx`...), `looks_like` (`email`, `url`, `jwt`, `pem`, `uuid`, `hex`, `base64`, `number` or `text`, a guess from the shape only) and `same_as` (the other names of the call with an identical value). Never a value, a part of one, a hash or a checksum. It needs the grant `secret_exec` would accept for every name, evaluated without consuming anything (a `once` grant is not spent; a sensitive secret can be checked only while an unused `once` grant exists); one name without it makes the whole call `grant_required`, and equality is computed only after every name passed. One `check` audit record per call. The skill's "When a service rejects the credential" now runs it on every secret the failed call used, identifiers included, tells the user what it shows and replaces only the secret the evidence points to. THREAT_MODEL L44 and R23 state what a check discloses and why that is accepted.

- A warning before saving a suspicious value (issue #62): when the value the user types for `set`, a `secret_request` (the whole form) or a `secret_manage` replace equals the value it replaces, the value of another secret in the same layer or another field of the same form (visible text fields included), the user is asked once, naming the secrets and never showing a value or a length, whether to save anyway (`Cancel` is preselected). Declining stores nothing and is reported as any declined capture is (`user_declined` to the agent, with the usual cooldown); the agent is never told which secret matched. English and Spanish, from the catalogue. The quotes and invisible-characters question still comes first. Keeping the previous value of a replace and recording the last use are not part of this change.

- The previous value stays recoverable for 7 days (issue #62). Replacing a stored value (`set`, `secret_manage replace`, an import of a file) keeps the value it replaced inside the same encrypted record, one level, and `qbit-vault revert NAME` swaps it back (so it can be undone); the agent can only propose it with the new `secret_manage` action `revert`, which the user confirms in a dialog (English and Spanish) that names the secret and when it was replaced, never a value. `secret_list` and `list`/`describe` show `previous_until`; the capability row is `value_revert: 1`; the hooks' guards redact a recoverable previous value; a revert gives the record a new id and drops its grants. Additive, same schema: v1.4.1 opens the vault, backups and synced versions and drops the previous value of every record of the vault on any save, because it rewrites the whole body; the export file does not carry it. The skill proposes a revert when a replace did not fix a rejected credential.

- The last use of a secret on this device (issue #62): `secret_list`, `list` and `describe` show `last_used_at`, `last_exit_code` and `last_ok_at` (the last time a command that had it injected exited 0), so an agent can tell "worked before" from "never worked". It is kept in a new local, encrypted file, `usage.enc`, next to the vault: an `exec` still never writes `vault.enc`, and the file is not synced, exported or in backups. A failure to read or write it never changes a command's output or exit code. Known compatibility note: v1.4.1's `uninstall --purge` refuses a home that holds `usage.enc` (`it does not look like a vault home`; it fails safe): purge with the current version or delete `usage.enc` first. Capability row `last_use: 1`; `doctor` checks the file and `uninstall --purge` removes it.

### Changed

- `exec` says which layers it searched when a name is not found, on the terminal only: `error: NAME is not stored (searched: project <label>, global)` or `(searched: global; no project applies here)`. The JSON refusal keeps its fixed message and hint (no label, no path).
- The skill, `docs/AGENT_INTEGRATIONS.md` and `docs/CLI.md` state the real limit of a long `secret_exec` call (the client's own request timeout; `timeout_ms` only bounds the command) and the supported route for a longer job: `qbit-vault exec` as the host's background job under a project grant, with no `--session`. The skill no longer leaves agents to detach jobs with `setsid`/`nohup`.
- A linked Git worktree shares the project of its main clone (issue #64): `list`, `exec`, `grant`, `request`, `manage`, the broker's `cwd` and the MCP server see the main repository's project layer and project grants from a worktree. The link is followed only when it holds in both directions (the worktree's `.git` names `<main>/.git/worktrees/<id>` and that entry's `gitdir` names the worktree back); a planted `.git` file, a submodule, a bare repository or a moved worktree keeps its own project. Git is never run. `--cwd` keeps its meaning (the child's directory and the project that applies). A project layer stored from inside a worktree before this change is keyed by the worktree's path: move it with `qbit-vault relink <worktree> <main>`.
- `qbit-vault exec` no longer needs `--session` (issue #64). Without it only a project grant applies; a secret whose only grant is `once` or `session` is refused `grant_required` with a hint that says it needs `--session <host>:<id>` and that a project grant needs none (nothing is created, widened or consumed, and a sensitive secret still needs a `once` grant, so it cannot run without a session). The audit records such a run as session `cli`. A malformed `--session` is still a usage error, which now states the format; `exec --help` says where a host's id comes from.
- The `dump_command` message carries the rule phrase: `the command is refused while secrets are injected: <phrase>` (for example `it lists or reads the environment`).

### Fixed

- The MCP tool inputs advertise the limits the broker enforces (issue #61): `secret_exec` lists 1 to 16 names and is never `null`, `command` is 1 to 16384 characters, `timeout_ms` is 1000 to 3600000 and `shell` is one of `auto`, `sh`, `bash`, `cmd`, `pwsh`; `secret_request` takes 1 to 8 `fields`; `secret_manage` lists its four actions. A call outside them is answered at the tool boundary with an error naming the field and the limit. A test keeps the tool schemas equal to the wire schema. The broker's own refusals are unchanged.
- `secret_list` and `secret_exec` send `notifications/progress` while they wait, like `secret_request` and `secret_manage` already did, when the client gave a progress token (issue #65). A locked vault that asks its passphrase no longer lets a client that resets its timeout on progress give up at 60 s. Their texts are `Waiting for the vault to be unlocked.` and `Waiting for the vault to be unlocked or for the command to finish.`.

## [1.4.1] - 2026-11-12

Polish after 1.4.0 (`odd/tasks/polish-1.4.1.md`). Fixes only; no new feature. The Pi extension is `qbit-vault-pi` 0.2.3 (`pi-v0.2.3`).

### Fixed

- A release signature that cannot be downloaded is no longer reported as "not signed". `qbit-vault update` says `could not download the signature of the release <version>: <reason>; nothing was changed` and `install.sh` / `install.ps1` say `... nothing was installed`, with a fixed reason (`server answered <code>`, `timed out`, `request failed`; never the URL). A release with no `.minisig` (not listed, or 404) and a signature that does not verify keep their messages, and nothing falls back to the SHA-256 alone.
- `qbit-vault update` shows what the `sync` it runs printed (host lines, the Codex `/hooks` trust notice) after its `updated ...` line. A `sync` failure is still a stderr note with exit 0; `--json` is unchanged.
- `qbit-vault-pi` 0.2.3: with a qbit-vault older than 1.4.0 (which does not know `grants --no-prompt`) the footer shows `🔐 update qbit-vault` instead of nothing and the extension notifies once `qbit-vault-pi needs qbit-vault 1.4.0 or newer; run 'qbit-vault update'`. It never retries without `--no-prompt`, so it cannot open the unlock dialog.
- `scripts/install_test.ps1` passes under Windows PowerShell 5.1 started from PowerShell 7 with its module path inherited: the test runner no longer calls `Get-FileHash` (`install.ps1` already hashed through .NET).
- Tests: cancelling the unlock dialog of `secret_exec` and `secret_list` is the plain retryable `vault is locked`; the `install_test.sh` check of an older release without minisign now counts its result.
- Docs: the Codex section of `docs/AGENT_INTEGRATIONS.md` says plainly that the Windows hook shell (`commandWindows` through PowerShell) is not verified in a live Codex session.

## [1.4.0] - 2026-11-12

Signed releases: `checksums.txt` is signed with Minisign (key BAC5F0F9E8487D3C). `qbit-vault update` requires the signature; the one-line installers verify it when `minisign` is installed and print the command to verify it by hand when it is not.

### Changed

- `secret_exec` and `secret_list` open the unlock dialog too (`odd/tasks/unlock-zero-friction.md` S2). On a locked passphrase vault they ask the passphrase in the same `Vault passphrase` dialog as `secret_request` (`<Requester> wants to use <NAME>. Unlock the vault to continue.` for `secret_exec`, `<Requester> needs the vault. Unlock it to continue.` for `secret_list`), through the same one-dialog-at-a-time gate and the call's own cancel, audit the `unlock`, and then run as usual (unlocking never grants: `secret_exec` still needs its grant). A wrong passphrase or a cancel is the retryable `vault_locked` and the message no longer sends anyone to a terminal; only when no dialog could be shown (no prompt backend, or `QBIT_VAULT_NO_PROMPT_UNLOCK=1`) the message says so and names `qbit-vault unlock`. `secret_request` and `secret_manage` are unchanged and the hooks still never ask.
- No message tells you or the agent to run a command in a terminal for a locked vault unless no dialog could be shown (`odd/tasks/unlock-zero-friction.md` S3-S5). The agent skill says to call a QBit Vault tool (for example `secret_list`), which opens the unlock dialog, for `output withheld … (vault locked)` and for an edit that could not be checked; the `user-prompt` hook's locked warning now reads `qbit-vault could not check this prompt for secrets (vault locked); a QBit Vault tool call such as secret_list opens the unlock dialog` (the hooks themselves still never open a dialog). `qbit-vault-pi` 0.2.2 (tag `pi-v0.2.2`) reports a locked vault as `vault is locked; QBit Vault asks for the passphrase when a tool or a /vault command needs it`, and its footer refresh runs the new hidden `qbit-vault grants --no-prompt`, which never opens a dialog.

### Added

- Minisign-signed checksums, verifier side (`odd/tasks/minisign.md` S5, S6). `qbit-vault update` downloads `checksums.txt.minisig` after the SHA-256 check and verifies it with the release public key compiled into the binary before it extracts anything; a missing, malformed or non-matching signature stops with `the release <version> is not signed with the QBit Vault release key; nothing was changed` (exit 1), leaves the installed binary byte-identical and never falls back to the SHA-256 alone. `update --check` is unchanged. `install.sh` and `install.ps1` pin the same key: when `minisign` is on `PATH` they verify `checksums.txt.minisig` before writing anything (a release at or above `v1.4.0`, the first signed one, without it is refused; an older explicit version says it is unsigned), and when it is not they print `minisign not found: checksums.txt was checked with SHA-256 only. Verify the signature with: minisign -V -P <key> -m checksums.txt -x checksums.txt.minisig`. A test keeps the key in the binary and in both installers equal to `defaults/release-key.pub`.
- Minisign-signed checksums, release side (`odd/tasks/minisign.md` S4, S8). GoReleaser now publishes the release as a draft; a new `sign` job (environment `release-signing`, `contents: write` only, the only job that sees `QBIT_VAULT_SIGNING_KEY`) downloads the draft's assets, checks them against `checksums.txt`, signs it with `tools/release-sign`, verifies the signature with the pinned key, uploads `checksums.txt.minisig` and publishes; the server image runs after it, and a failing step leaves the release a draft. The release job's tests run with `QBIT_VAULT_RELEASE_CHECK=1`, so a release cannot be built while the test key is pinned. `release-sign verify <file>` checks `<file>.minisig` against the pinned key. The release notes show the `minisign -V` command next to `gh attestation verify`. Docs: how to verify a release and the one-time owner setup (`docs/INSTALL.md`). The signature itself is the authenticity proof and is not attested.

## [1.3.0] - 2026-11-11

An output and write guard for every agent host: Claude Code, Codex and the Pi / Gentle Shell extension (qbit-vault-pi 0.2.1) redact built-in tool output and block file writes that carry a stored value, and withhold the output when it cannot be checked.

### Added

- Output and write guard (`odd/tasks/output-guard.md`). `qbit-vault hook pre-write` denies a file write or edit whose input carries the value of a stored `secret` entry in any encoding (`This edit would write the value of the stored secret NAME to a file, so qbit-vault blocked it. Give the value to the command that needs it with secret_exec instead.`, names only). `post-bash`, `post-read` and `pre-write` take `--host claude|codex|pi` (default `claude`) to pick the output protocol; `codex` answers `{"decision":"block","reason":…}` for a changed or withheld output and a `permissionDecision: deny` for a write. Claude Code: `init` and `sync` now also register `post-read` on `Grep` and `Glob` and `pre-write` on `Write`, `Edit`, `MultiEdit` and `NotebookEdit` (snapshot first, removed by `uninstall`, reported by `doctor`). Codex: `init` and `sync` register `PostToolUse` on `Bash` (`hook post-bash --host codex`) and `PreToolUse` on `apply_patch` (`hook pre-write --host codex`) in `~/.codex/hooks.json`, merged next to the hooks of other tools with a snapshot and an atomic write, removed by `uninstall` and reported by `doctor` (`host.codex.hooks`). Codex skips a new hook until the user trusts it in `/hooks`, so `init` and `sync` print a reminder; qbit-vault never writes Codex's trust state. A redacted Codex block reason above 8,000 bytes is cut after the redaction with the line `[output truncated by qbit-vault]`, never inside a `[REDACTED:NAME]` marker. Pi: the extension `qbit-vault-pi` 0.2.1 (version bump; install tag `pi-v0.2.1`, published by the maintainer) sends the results of the built-in `bash`, `powershell`, `read`, `grep`, `find` and `ls` tools to `post-bash|post-read --host pi` and replaces the text with the redacted or withheld answer (images stay, `structuredContent` is dropped), and sends `write` content and `edit` `newText`s to `pre-write --host pi`, blocking with its reason. No binary: everything passes. A timeout (30 s), a crash or an unreadable answer withholds the output with `output withheld: qbit-vault could not check it for secrets (timeout|internal error)` and blocks the edit with `qbit-vault could not check this edit for secrets (<reason>)`. The install line `init` and `sync` print now names `pi-v0.2.1`.

### Fixed

- Codex output guard follow-ups (`odd/tasks/output-guard.md` S10). The Codex hook command now works for any executable path: `command` quotes it for sh (single quotes, so spaces, `"`, `$`, backticks, `%`, `&`, parentheses and non-ASCII are carried) and the new `commandWindows`, Codex' Windows-only override, calls it from PowerShell (`& '<path>'`). Before, a path with a quote, `$`, a backtick or `%` got no guard at all. The only path refused is one hooks.json cannot hold (not valid UTF-8); `init` and `sync` then print `Codex output guard not installed: the qbit-vault path cannot be written into a hook command …` under `host codex: failed at hooks`, and `doctor` warns on `host.codex.executable`. Every Codex hook entry gains `commandWindows`, so `sync` rewrites them once and Codex asks to trust the changed hooks again. Which shell runs a local hook is not documented by Codex; the choice follows its docs and binary strings (`docs/AGENT_INTEGRATIONS.md` § Codex).
- `hook pre-write` scans only the text a call adds to a file and the name of the file it writes, so removing a stored value from a file is allowed: `Write.content`, `Edit.new_string`, `MultiEdit.edits[].new_string`, `NotebookEdit.new_source`, Pi `write.content` and `edit.edits[].newText`, and for Codex `apply_patch` only the `+` lines (`*** Add File` and the hunks of `*** Update File`), never context or `-` lines. An unknown tool or input shape is still scanned whole.
- `qbit-vault-pi` 0.2.1 (tag `pi-v0.2.1`) sends the written file's `path` to `pre-write` and checks a write even when its content is empty, so a file named by a stored value is blocked. 0.2.0 (tag `pi-v0.2.0`, published before this fix) sent only the content; use 0.2.1 with qbit-vault 1.3.0.
- `sync` prints the Codex trust reminder when it writes the Codex hooks (the line was only printed by `init`).

### Changed

- The post hooks no longer fail open. With no vault, or nothing to redact, output passes unchanged and nothing is printed, as before. When a vault exists but cannot be checked (a locked passphrase vault, an unreadable vault, a panic, an event over 64 MiB) `post-bash` and `post-read` replace the whole output with `output withheld: qbit-vault could not check it for secrets (<reason>)` (`vault locked`, `output too large` or `internal error`; fixed strings), keeping the shape of the tool result, and `pre-write` denies the edit. Before, a locked passphrase vault let the output through unredacted with a warning. The `user-prompt` hook keeps its old behavior. The agent skill describes both messages and what to do.

## [1.2.1] - 2026-11-11

A visible `text` entry no longer blocks a prompt, and grant notes ignore other sessions.

### Fixed

- The `user-prompt` hook no longer blocks a message that carries the value of a `kind: text` entry (a URL, a host, a region captured as a visible field). Such a value is stored so commands can use it, not because it is secret, and every message that mentioned it was blocked (`This message contains the value of the stored secret DOKPLOY_URL ...`). It is still stored, injected by `exec` and redacted by `post-bash` / `post-read`; a message that also carries a `secret` entry is still blocked and names only that entry, and a well-known secret shape still blocks.
- A `session` or `once` grant of another session no longer makes `secret_list` and the `grant_required` message say the grant is for an earlier value of the entry: it would not apply even for the current value, so they say nothing about it. `secret_list` now refuses, as `secret_exec` does, when the working directory cannot be resolved, instead of comparing grants against the unresolved path.

## [1.2.0] - 2026-11-11

The Pi / Gentle Shell extension, and a blocked message that says what matched and what to do (#45).

### Fixed

- A message blocked by the `user-prompt` hook now says what matched and what to do (#45). The reason names every stored secret whose value is in the message (name only, sorted, at most 5 then `and N more`; a `[REDACTED:X]` already in the text is not reported) or the kind of well-known shape (GitHub token, AWS access key, Slack token, JWT, ...), never the text, and ends with fixed advice: store it with `qbit-vault set NAME`, or, when a background job or another agent's report printed it, run the command through `secret_exec`. The block itself stays: the host cannot rewrite a prompt, and letting it through would hand the value to the model. The agent skill now tells the model to run background jobs, scripts and subagent commands that use a credential through `secret_exec`, so their output and completion notice are redacted.

### Added

- `packages/qbit-vault-pi`, the Pi / Gentle Shell extension (distributed as a git tag, not on npm): `/vault list|set|rm|revoke|audit|doctor` commands the user runs without the model, a vault status in the footer (`🔐 <n> grants`, `🔐 vault`, `🔒 locked`), paste interception that asks to store a secret-shaped message in the vault and sends `secret://NAME` instead (or nothing), and a revoke of the session's grants when Pi exits. It never opens the vault and never keeps a value: it runs the `qbit-vault` binary and passes values over stdin only. A new `pi-extension` CI job typechecks, builds and tests it, and a Go test keeps its `secret-patterns.yaml` equal to `defaults/secret-patterns.yaml`. Terminal capture, a bash override, read/write guards and a sidebar entry are not in v1 (`docs/GENTLE_SHELL_EXTENSION.md`).
- Pi extension distribution without npm: a manual workflow `pi-extension-release` builds and tests the package, assembles a tree with a `package.json` that has no `devDependencies` or `scripts` (`packages/qbit-vault-pi/scripts/assemble-dist.mjs`), `dist/`, `secret-patterns.yaml`, `README.md` and `LICENSE`, commits it (no parent the first time, then the previous `pi-extension` head, never forced) and pushes the immutable tag `pi-v<version>`; it refuses a tag that exists. Install with `gentle-shell -- install git:github.com/qbitdevz/qbit-vault@pi-v0.1.0` or `pi install git:github.com/qbitdevz/qbit-vault@pi-v0.1.0`. `init` and `sync` now print that command, for the Pi host only and as a suggestion, and never run it.

## [1.1.0] - 2026-11-10

Self-update, Windows dialogs from WSL, the passphrase asked on demand, a sturdier MCP server, and the fix for #42.

### Fixed

- `secret_list` showed a project grant that `secret_exec` then refused with `grant_required` (#42). The listing matched a grant by record only, while `exec` also requires a project grant of a global secret to be for the exact repository it was approved in, so a grant approved in one repository showed as active from another directory. The listing now uses the same check as `exec` (without spending a `once` grant) for the caller's repository root; a grant that exists but does not apply is `"grant":null` with a new optional `grant_note` (contract 1.0 stays valid: the field is additive), and the `grant_required` message says when the grant is for another directory or for an earlier value of the secret. The agent skill says what to do.
- A tool call that waits for a dialog is no longer lost when the client gives up. The MCP call's context now reaches the dialog: when the client cancels, the native helper is killed (or the terminal prompt stops) and nothing is stored, granted or audited as a capture or grant, even if the user answered at that instant; the call ends with a retryable `internal` refusal and starts no cooldown. While a call with a progress token waits, the server sends `notifications/progress` every 15 s so clients keep waiting.
- Two concurrent `secret_request` / `secret_manage` calls no longer open two dialogs at once: the server shows one at a time, and a waiting call that is cancelled never shows its dialog.
- The agent skill now says what to do for every refusal type (`rate_limited`, `invalid_name`, `no_project`, `not_model_callable`, `vault_corrupt`, `timeout`, `contract_mismatch`, `internal`); a test fails when a refusal type has no row. The `vault_locked` row no longer says the terminal is the only way to unlock.
- Under WSL the capture, permission and passphrase dialogs are the Windows ones (`powershell.exe` at its fixed `/mnt/c/Windows/…` path) instead of sending the user to a terminal: WSL is detected by `WSL_DISTRO_NAME` or the WSLInterop registration, the helper is chosen before `zenity` and `kdialog` whether or not `DISPLAY` is set, and `QBIT_VAULT_PROMPT` still forces a backend. `doctor` names the backend (`prompt: powershell (WSL)`); it says nothing when the backend is the terminal.

### Added

- An agent no longer sends you to a terminal to unlock the vault. In passphrase mode, when `secret_request` or `secret_manage` (and the host transport's `request`, `manage`, `grant`, `revoke`) find the vault locked, they ask the passphrase in a dialog headed `Vault passphrase` that names the requester and the secret (`Claude Code wants to use GITHUB_TOKEN. Unlock the vault to continue.`). A right passphrase unlocks with the same cache and time as `qbit-vault unlock`, then the call asks for its own permission as usual (unlocking never grants); a wrong one answers the retryable `vault_locked`; cancelling is `user_declined`; with no prompt backend nothing changes. The unlock is audited (`unlock`: requester and names, never the passphrase). `secret_exec` and `secret_list` still never open a dialog: their `vault_locked` message now tells the agent to call `secret_request`, and the skill says so. `QBIT_VAULT_NO_PROMPT_UNLOCK=1` turns the dialog off for agent calls; commands you run are not affected.
- `qbit-vault update` and `qbit-vault update --check`: bring the installed binary to the latest stable release. It confirms through the out-of-band prompt (user-only; `not_model_callable` without one), downloads the archive for your system and `checksums.txt` over HTTPS, verifies the SHA-256, and swaps the binary atomically (on Windows the running `.exe` is renamed to `.old-<id>` and cleaned on a later run). Any failure leaves the installed binary untouched. It then runs `sync` of the new binary when the vault is set up (`QBIT_VAULT_NO_SYNC=1` skips it). `--check` only reports; `--json` is supported for both. A build that is not a release refuses to update itself. The new binary is flushed to disk before the swap (and the directory after it on POSIX). The vault, grants, audit log and sync state are never opened or written. In the TUI, `c` (check now) keeps the last known result until the new one arrives, and a failed re-check keeps a known newer release.
- The TUI tells you about a new version: every time it opens it checks for a newer release in the background (5 s timeout; the first screen never waits, and no network only shows `could not check for updates` in the Update section). A newer release puts `update available <version>` in the header and the Update section shows the current and latest versions, the release notes link and `u update now`, which runs `qbit-vault update` with the TUI suspended for the confirmation. `QBIT_VAULT_NO_UPDATE_CHECK=1` turns the open-time check off (the section offers `c check now`); a build that is not a release makes no check and does not offer `u`. The TUI still holds no secret value and creates no grant.

## [1.0.0] - 2026-11-10

The first stable release. QBit Vault now lives at `github.com/qbitdevz/qbit-vault`. Everything below is on top of 0.1.0-beta.17.

### Fixed

- A device the account revoked can join again (`remote join`, pairing or `--recovery`): it takes a new device id and its project roots move to it, so project secrets still resolve; the old id stays revoked. A refused join changes nothing.
- The joiner's confirmation code is asked as its own question, headed `Confirmation code`, without the `Saved in` / `Value` lines of a secret request.
- `remote devices` shows `last seen` from the server and `last sync` only when known, instead of `last sync: never` for a device that only pulls (`--json` adds `last_seen`).
- A new passphrase that does not match its confirmation (vault, export) is asked again, up to 3 times, before it fails with `passphrases do not match`.
- `request` names the field that was stored meanwhile when several are asked.
- `restore` reports an unreadable `keys/retired.enc` instead of "backup cannot be opened"; vault temp files are created with `O_EXCL`; promoting a staged key (`rekey`) and `key.enc` writes retry the transient sharing errors of Windows; `init --passphrase` stops when the OS keychain cannot be read instead of assuming it holds no key.
- Windows: `doctor` and `perm.Check` no longer call a file with an empty ACL (nobody can open it) or an unrelated owner private, and `EnsureFile` repairs the ACL.
- A stale lock is broken under a `.break` guard that re-checks its age, so two processes cannot delete a lock another one just took.
- `audit --verify` and `doctor` report a missing `audit.head` next to two or more audit records as `head_mismatch` (it was valid, so deleting the head hid a truncation); a log of one record without a head is still fine.
- A declined or cancelled `request` also blocks the same name and layer for every session for 30 s, so a new session cannot re-prompt it at once.
- `request` no longer overwrites a value that `set` stored while the prompt was open: it answers `internal` (retryable) `<NAME> changed while it was being asked; ask again` and stores nothing.
- `import` refuses names that change how a child starts (`LD_PRELOAD`, `PATH`, …), with the same message as `set` and `exec`.
- The dump guard inspects the script of `pwsh -c`, `-co`, `-com`, … (any prefix of `-Command`).

### Changed

- Documented limit: `keys/retired.enc` has no rollback counter in `state.json` (THREAT_MODEL R8, STORAGE § Retired keys).
- The project moved to `github.com/qbitdevz/qbit-vault` (the Go module path, the installers, the release links and the server image `ghcr.io/qbitdevz/qbit-vault-server` follow). Old links redirect; images up to 0.1.0-beta.17 stay at `ghcr.io/qubiit0/qbit-vault-server`.
- The README is rewritten for the first stable release, with a terminal GIF, a TUI screenshot and a TUI tour (`assets/demo/`, recorded from the real binary on a throwaway demo vault; `bash assets/demo/make.sh` regenerates them). Every document was checked against the binary's `--help` and behavior: text that called finished things planned, pending or unpublished (the server image, the installers, build provenance) is gone, and what is still not built (npm package, Homebrew formula, Pi extension, Minisign signatures, `qbit-vault update`) is stated plainly in `docs/ROADMAP.md`.

## [0.1.0-beta.17] - 2026-11-07

This release also carries the build provenance attestation and the `ghcr.io/qubiit0/qbit-vault-server` image that 0.1.0-beta.16 lacks: its attestation step failed on a transient error of the Sigstore transparency log after the release was published, so its server-image job did not run. The beta.16 binaries and checksums are unaffected.

### Fixed

- Dump guard and pre-bash hook: `pwsh -EncodedCommand` is refused after any valued option (`-WorkingDirectory /f`, `-ep:Bypass`, quoted values), as `-e:VALUE`, and with typographic dashes; `bash --rcfile FILE -c …` no longer hides its script. The hook's command scanner keeps non-ASCII bytes intact.
- The dump guard's compiled-pattern cache is capped (64 name sets).
- `remote rekey` and `remote revoke-device` print the unknown-device notice and audit the revocations as soon as the server accepted the rotation, so a later local failure cannot skip them.
- `install.sh` picks the newest release from minified (one-line) JSON too.
- The dialog that shows the confirmation code on the approving device is headed `Confirmation code`, not `Pairing code`.

### Security

- Docs: the pre-bash hook is best effort (the boundary is the prompt plus redaction), the POSIX tree kill reaches the process group only, and a project is identified by its path (`THREAT_MODEL.md` R17-R19, `STORAGE.md`).
- `exec` refuses to inject a secret under an environment name that changes how the child starts (`LD_PRELOAD`, `LD_LIBRARY_PATH`, `LD_AUDIT`, `DYLD_*`, `BASH_ENV`, `ENV`, `PATH`, `PATHEXT`, `PYTHONSTARTUP`, `NODE_OPTIONS`, `PERL5OPT`, `RUBYOPT`, `COMSPEC`, `PROMPT_COMMAND`); `set` refuses such a name. Usage error naming the variable, never a value.

## [0.1.0-beta.16] - 2026-11-07

### Fixed

- A device that joins by pairing starts with the version floor of the device that approved it (`last_version` inside the key envelope), so a server that serves it an older version on its first round is refused as `remote_rollback`. An envelope from an older approver still joins. A device running 0.1.0-beta.15 or older cannot join through an approver on this version (it stops with `the pairing could not be confirmed` and nothing is kept): install the latest version on the new device first.
- `remote rekey` and `remote revoke-device` no longer fail when the server lists a device the roster does not know (left by an interrupted approve): it is revoked in the same call (`unknown device <id> was revoked`).
- Conflicts dropped for age (30 days) or count (100) are no longer silent: the round audits `<n> old conflict(s) discarded` and `remote sync` says so on stderr.

### Changed

- Known limitation, documented: a revoked device cannot rejoin with its id. Export what only it holds (`qbit-vault export FILE`), then join from a fresh vault home as a new device (REMOTE_SYNC § 4.5).

## [0.1.0-beta.15] - 2026-11-07

### Fixed

- Sync URLs are compared as origins: case, a default port (`:443`/`:80`), a path or a trailing slash no longer make a login fail. When a login is still refused because the server is configured for another URL, the message names both (`the server is configured as <origin>; you used <url>. Use the same URL ...`). `/v1/info` gains an optional `origin` field.
- `remote register`: the check of the recovery key's last four characters no longer ends after 5 wrong answers; it repeats until it is right or you cancel, and a cancel says `run 'qbit-vault remote recovery-key --rotate' to get a new recovery key`.
- Server: creating a pairing for a code that is already pending is refused (409) instead of overwriting it; a refused `POST /v1/rekey` leaves no stored version; `POST /v1/auth/token` validates the device id like `challenge`.
- A recovery key whose body starts with `QVR1` is recognized with and without the `QVR1-` prefix.

### Changed

- `remote approve` asks two things, the pairing code and the device name. The name dialog is the consent (it says the device will be able to read every secret; Cancel refuses) and Enter takes `device <n>`.

## [0.1.0-beta.14] - 2026-11-07

### Added

- The release publishes the sync server image `ghcr.io/qubiit0/qbit-vault-server` (linux/amd64 and linux/arm64, tagged with the release version and `latest`, version baked in). `deploy/compose.image.yaml` runs it with the same hardening as `deploy/compose.yaml`: copy one file, set `QBV_SERVER_PUBLIC_URL`, `docker compose up -d`. `deploy/README.md` and `docs/INSTALL.md` show that path first.
- The server answers `GET /` with a small status page with the QBit Vault branding, its version and API version (no account or device information, no script, no external request, strict security headers). Secrets are still never managed on the web.
- README "First 5 minutes" with a screenshot of the real permission dialog (`assets/screenshots/permission-dialog.png`) and one line on `Once` versus `Always: in this project`.

## [0.1.0-beta.13] - 2026-11-07

### Changed

- The one-line installers are release assets: every release carries `install.sh` and `install.ps1` (listed in `checksums.txt`), releases are regular releases, and the README and docs use `https://github.com/QuBiit0/qbit-vault/releases/latest/download/install.sh` / `install.ps1`. The copies in `scripts/` stay. The release notes link that version's `CHANGELOG.md` section instead of listing commits.
- The installers end with one next step, `next: run 'qbit-vault init'`, and `init` ends with `Restart your coding agents so they load QBit Vault.` when it registered or changed an agent.
- `qbit-vault sync` ends with `(to sync secrets between devices: qbit-vault remote sync)` when the vault syncs with a server; the README and `docs/CLI.md` explain the two `sync` commands.
- Every GitHub Action in CI and the release workflow is pinned to a full commit SHA, and Dependabot updates them weekly.
- Clearer errors: an existing master key and failed host registrations point to `qbit-vault doctor`, and a mistyped flag adds `see 'qbit-vault <command> --help'`. The TUI Update screen says `Re-run the install command to upgrade`.
- Docs: where the installers put the binary and how to remove the Windows `PATH` entry, a copy-pasteable `set` / `grant` / `exec` example, what to do when the sync server is lost or wiped, and a bold line saying sync is optional.
- Dialogs speak with one voice on Windows, macOS, Linux and the terminal. Every window is titled `QBit Vault` and its heading says what it is (`Secret request`, `Permission request`, `Confirm`, `Recovery key`, `Pairing code`, `Vault passphrase`, `Export passphrase`); the `qbit-vault:` title prefix is gone.
- The permission question names who asks and puts the reason on its own line: `Claude Code wants to use GITHUB_TOKEN (all projects).` / `Why: <reason>`. Replacing a value at an agent's request offers `Replace, allow once`, `Replace, always in this project`, `Replace, but ask me before each use` and `Don't replace`.
- Passphrase prompts say what they protect: `Vault passphrase`, `Export passphrase (protects this backup file)` (asked again as `Type the export passphrase again`) and `Passphrase of the export file`. `Who:` reads `you (qbit-vault)` for a command you run.
- Buttons say the action (`Save`, `Continue`, `Done`; `Confirm` / `Decline` is unchanged), the Windows confirmation highlights `Decline`, and the request lines are a two-column grid. The several-fields form has no `Value:` line; each box says whether it is hidden.
- Shorter, consistent copy: `Paste or type the value. The agent never sees it:`, `Value (hidden): `, `Type a number from 1 to N, or press Enter for the default.`, `No answer in time; nothing was saved.`, `Save it, don't allow yet`, a plainer quotes check, and `all projects` / `Only this project (<label>)` for layers everywhere. The TUI says `asked in a secure prompt` and `hidden`.

### Fixed

- `install.ps1` compares `PATH` entries ignoring a trailing `\` (no duplicate entry on a re-run) and turns a GitHub API failure into `could not reach the GitHub API (rate limit or network); set QBIT_VAULT_VERSION=vX.Y.Z and try again`.
- Ctrl-C at a terminal menu, y/N question or Press-Enter screen cancels (exit 1) instead of killing the process mid-write.
- Linux with only kdialog shows the recovery key and the pairing code in the terminal instead of failing; zenity dialogs are 480 px wide and their lists have no `Pick` / `Index` headers; the macOS icon is `note`, and `caution` only for a removal.

## [0.1.0-beta.12] - 2026-11-06

### Fixed

- Dump guard: it reads the script of a shell called with options before `-c` (`bash -o pipefail -c 'printenv'`, `sh --login -c …`, `bash -O extglob -c env`), which it used to let through.
- `pwsh`/`powershell` with an encoded command (`-e`, `-ec`, `-enc`, `-EncodedCommand`) is refused as `dump_command` while a secret is injected, and by the pre-bash hook.
- Redaction also matches the value in UTF-16LE and UTF-16BE (Windows PowerShell 5.1 `Out-File`), in command output and in files read by the post-read hook.
- `prompt --value` for a name that already exists issues a token bound to that record, so it cannot be redeemed against a record that replaced it.
- A panic in an MCP tool handler or a broker op answers the typed `internal` refusal and the server keeps serving; no panic text or stack is printed.
- The backup of the previous vault files is written with `fsync` like the live files.
- Linux: the unlock cache is used only when `XDG_RUNTIME_DIR` is on tmpfs; otherwise the passphrase is asked each time and nothing is written.
- A lock file stamped more than the stale age in the future (clock skew, a copied home) is treated as stale instead of "vault is busy" forever.

## [0.1.0-beta.11] - 2026-11-06

### Fixed

- Server hardening (`qbit-vault-server`; the client is unchanged):
  - `QBV_SERVER_TRUST_PROXY` is now the number of trusted proxies, and the client IP for rate limits is the Nth `X-Forwarded-For` entry from the right (it was the leftmost, which anyone could forge). `1` keeps its meaning of one proxy; use `2` behind Cloudflare and Traefik. Unset or `0` ignores the header; any other value exits 2.
  - Request bodies are capped at 64 KiB on every route except `PUT /v1/vault`, `POST /v1/rekey` and `POST /v1/accounts` (9 MiB): 413 `too_large`, nothing stored.
  - `QBV_SERVER_BOOTSTRAP_INVITE` must have at least 12 different characters (and 24 in total); a restart no longer extends its 24 h expiry; account creation is limited to 10 per hour per IP.
  - An invite is claimed atomically: two simultaneous account creations with one invite make one account.
  - Expired nonces, tokens and pairings (including their files) are swept; at most 1000 pairings are pending at once (then 429); the rate limiter evicts only expired entries instead of resetting every counter.
- Windows: the recovery key and pairing code dialogs always show the whole code (it sits alone in the selectable box, sized to its content; the explanation is above it).
- Linux: pressing Enter on a yes/no confirmation now declines, as on macOS and Windows (zenity `--default-cancel`; kdialog shows the confirmation as a list with Decline preselected, so Enter, Escape and closing the window all decline).
- `init` and `sync` no longer print an install command for the Pi extension (it is not published yet), and `--json` no longer has `install_command`.
- `SECURITY.md`: the latest release is the supported version.
- Sync client: it never follows a redirect (a 3xx answer is `remote_unreachable`), so sealed data only goes to the configured server.
- `remote approve`: once the server accepted the approval, the confirmation code is shown first; a later roster or sync failure is a warning, not an error.
- Installers: without `QBIT_VAULT_VERSION` they installed the first release the GitHub API lists, which orders by tag text, so `v0.1.0-beta.10` lost to `v0.1.0-beta.9`. They now take the release with the latest publish date. The installers are served from `main`, so the fix applies as soon as it merges.

## [0.1.0-beta.10] - 2026-11-06

### Fixed

- `export`: a vault whose only secrets are project layers not linked on this device says so instead of "the vault is empty"; an export too large to import back (over 64 MiB) is refused instead of written; `import --from-export` refuses a header asking Argon2id for more than 512 MiB (was 1 GiB).

## [0.1.0-beta.9] - 2026-11-06

### Added

- `qbit-vault export FILE`: an encrypted, portable backup of the whole vault (every layer and secret with its metadata, no grants or keys) sealed under a passphrase you choose at export time (at least 12 characters; Argon2id 128 MiB, XChaCha20-Poly1305). It needs no server, no sync and no account. `qbit-vault import --from-export FILE` restores it on any machine, including an empty vault just created by `init`: secrets return to their own layer, those with a name that already exists are replaced after a question (`--yes` skips it), every other secret and grant is untouched.
- Audit event `export` (a count only).

## [0.1.0-beta.8] - 2026-11-06

### Changed

- Windows dialogs follow the QBit Vault look (dark background, clear heading, Segoe UI, primary button on the right), and a recovery key or pairing code sits in a read-only box you can select and copy instead of typing it by hand.
- Permission questions from an agent offer three answers: `Once: only the next command` (preselected), `Always: in this project, until you revoke it` (inside a repository) and `Don't allow`. The session answer is gone (a restarted agent is a new session, so it kept asking), and so is the 12-hour answer of 0.1.0-beta.7. A global secret approved "always" is approved for that repository; another repository asks once. Outside a repository only once or no. `grant --scope session`, `set --grant session` and the `prompt` command's `--scopes` are unchanged.

## [0.1.0-beta.7] - 2026-11-06

### Changed

- Permission dialogs inside a repository: the session answer becomes `12 hours: in this project, even if the agent restarts`. A session ended whenever the agent restarted (a restarted MCP server is a new session), so the same question came back; the new answer is a project grant that ends after 12 h. Outside a repository the session answer stays. The `prompt` command and `set --grant` are unchanged.

### Added

- `qbit-vault-server`: `QBV_SERVER_BOOTSTRAP_INVITE` gives a server with no account its first invite through the environment, for hosted platforms where `invite` cannot be run inside the shell-less container. Hash only, single use, 24 h, never logged, ignored once an account exists.

## [0.1.0-beta.6] - 2026-11-06

### Added

- A global secret can be granted `Project: always in this project, until you revoke it`: the permission is bound to the repository it was approved in, survives agent restarts and new conversations there, and never reaches another repository (a nested one included). Before, global secrets offered only `once` and `session`, so a restarted agent asked again.

### Changed

- The session choice reads `Session: until the agent restarts (max 12h)`, which is what it does: a restarted agent is a new session.

## [0.1.0-beta.5] - 2026-11-06

### Added

- Before saving a typed value, qbit-vault points out pasted surrounding quotes or invisible characters (zero-width spaces, BOM, no-break space) and offers to drop them, the usual reason a service rejects a token that looks right. A clean value asks nothing more.

### Changed

- The capture and permission dialogs use plain words: who asks (the agent's name and a short session id), the secret, why, where it is saved, and that the value stays hidden from the agent. Permission choices read `Once: only the next command`, `Session: this agent session, for 12h`, `Project: always in this project, until you revoke it` and `Don't allow`.
- The agent skill says what to do when a service rejects a credential: check presence with `${#NAME}` only, tell the user what the service expects, propose one replace, and stop if that fails too.
- Replacing a value at the agent's request (`secret_manage replace`) is one decision that also sets its permission (`Replace, then Session: ...`), so the agent's next command needs no second permission dialog.

## [0.1.0-beta.4] - 2026-11-06

### Changed

- `init` on a machine without an OS keychain (WSL, a headless Linux box) asks for a passphrase instead of failing with `vault is locked`, and says why; with no terminal to ask it names `--passphrase --passphrase-stdin`.

### Fixed

- `prompt --value` refuses a terminal on file descriptor 3 (the value would show on screen); `/dev/null` still works. On Linux the Go runtime's epoll descriptor is recognized by asking the kernel.

## [0.1.0-beta.3] - 2026-11-05

### Added

- The `qbit-vault` agent skill: `init` and `sync` install it for Claude Code (`~/.claude/skills`) and, as one shared file, for Codex and Pi (`~/.agents/skills`); it is rewritten only when a release changes it, `doctor` reports a stale copy, and `uninstall` removes it. A user's own `SKILL.md` at that path wins: it is never replaced, checked or removed.

### Fixed

- Registering a host whose config already held the qbit-vault entry (for example after `state.json` was lost) no longer fails with `vault: invalid host record`.

## [0.1.0-beta.2] - 2026-11-05

First public release. The `v0.1.0-beta.1` tag exists but its release job failed before publishing anything; it is kept, not moved (published versions are never overridden).

### Added

- One-line install: `scripts/install.sh` (Linux, macOS) and `scripts/install.ps1` (Windows) download a release archive and verify its SHA-256 before installing. Re-running them upgrades an existing install in place (also a `go install` copy), atomically and with agents running, and runs `qbit-vault sync` when the vault is already set up; GoReleaser release archives for linux, darwin and windows on amd64 and arm64 with `checksums.txt` and GitHub build provenance.
- `qbit-vault version` reports the module version of a `go install` build and the commit of a checkout build.
- Encrypted local vault (XChaCha20-Poly1305) with the master key in the OS keychain or behind a passphrase; global and per-project layers; snapshots and restore.
- Grants (once, session with a 12-hour default, project), approved only by the user in a native dialog or the terminal; revocation.
- Per-command injection with streaming redaction of every active value and its common encodings, and a guard against commands that would print a value.
- Hash-chained audit log with verification.
- MCP server with four tools for coding agents: `secret_list`, `secret_request`, `secret_exec`, `secret_manage`.
- Host registration for Claude Code (MCP, hooks, deny rules), Codex and Gentle Shell/Pi (MCP), with config snapshots and byte-exact uninstall.
- Zero-knowledge self-hosted sync with `qbit-vault-server` (Docker image): device pairing, three-way merge, conflicts, history and restore, account rekey and device revocation.
- Interactive TUI (`qbit-vault tui`, or `qbit-vault` with no arguments in a terminal): first-run wizard and a three-pane home for secrets, grants, hosts, audit, sync and doctor. It never holds a secret value.
- `doctor` health report.

### Changed

- The broker contract is `qbit-vault.secrets-broker/v1` (was `gentle-ai.secrets-broker/v1` before any release).

### Fixed

- Redaction now also catches the Go 1.26 JSON encoding of a value that contains invalid UTF-8.

[Unreleased]: https://github.com/qbitdevz/qbit-vault/compare/v1.18.0...HEAD
[1.18.0]: https://github.com/qbitdevz/qbit-vault/compare/v1.17.3...v1.18.0
[1.17.3]: https://github.com/qbitdevz/qbit-vault/compare/v1.17.2...v1.17.3
[1.17.2]: https://github.com/qbitdevz/qbit-vault/compare/v1.17.1...v1.17.2
[1.17.1]: https://github.com/qbitdevz/qbit-vault/compare/v1.17.0...v1.17.1
[1.17.0]: https://github.com/qbitdevz/qbit-vault/compare/v1.16.1...v1.17.0
[1.16.1]: https://github.com/qbitdevz/qbit-vault/compare/v1.16.0...v1.16.1
[1.16.0]: https://github.com/qbitdevz/qbit-vault/compare/v1.15.2...v1.16.0
[1.15.2]: https://github.com/qbitdevz/qbit-vault/compare/v1.15.1...v1.15.2
[1.15.1]: https://github.com/qbitdevz/qbit-vault/compare/v1.15.0...v1.15.1
[1.15.0]: https://github.com/qbitdevz/qbit-vault/compare/v1.14.1...v1.15.0
[1.14.1]: https://github.com/qbitdevz/qbit-vault/compare/v1.14.0...v1.14.1
[1.14.0]: https://github.com/qbitdevz/qbit-vault/compare/v1.13.0...v1.14.0
[1.13.0]: https://github.com/qbitdevz/qbit-vault/compare/v1.12.0...v1.13.0
[1.12.0]: https://github.com/qbitdevz/qbit-vault/compare/v1.11.0...v1.12.0
[1.11.0]: https://github.com/qbitdevz/qbit-vault/compare/v1.10.2...v1.11.0
[1.10.2]: https://github.com/qbitdevz/qbit-vault/compare/v1.10.1...v1.10.2
[1.10.1]: https://github.com/qbitdevz/qbit-vault/compare/v1.10.0...v1.10.1
[1.10.0]: https://github.com/qbitdevz/qbit-vault/compare/v1.9.0...v1.10.0
[1.9.0]: https://github.com/qbitdevz/qbit-vault/compare/v1.8.3...v1.9.0
[1.8.3]: https://github.com/qbitdevz/qbit-vault/compare/v1.8.2...v1.8.3
[1.8.2]: https://github.com/qbitdevz/qbit-vault/compare/v1.8.1...v1.8.2
[1.8.1]: https://github.com/qbitdevz/qbit-vault/compare/v1.8.0...v1.8.1
[1.8.0]: https://github.com/qbitdevz/qbit-vault/compare/v1.7.0...v1.8.0
[1.7.0]: https://github.com/qbitdevz/qbit-vault/compare/v1.6.0...v1.7.0
[1.6.0]: https://github.com/qbitdevz/qbit-vault/compare/v1.5.0...v1.6.0
[1.5.0]: https://github.com/qbitdevz/qbit-vault/compare/v1.4.1...v1.5.0
[1.4.1]: https://github.com/qbitdevz/qbit-vault/compare/v1.4.0...v1.4.1
[1.4.0]: https://github.com/qbitdevz/qbit-vault/compare/v1.3.0...v1.4.0
[1.3.0]: https://github.com/qbitdevz/qbit-vault/compare/v1.2.1...v1.3.0
[1.2.1]: https://github.com/qbitdevz/qbit-vault/compare/v1.2.0...v1.2.1
[1.2.0]: https://github.com/qbitdevz/qbit-vault/compare/v1.1.0...v1.2.0
[1.1.0]: https://github.com/qbitdevz/qbit-vault/compare/v1.0.0...v1.1.0
[1.0.0]: https://github.com/qbitdevz/qbit-vault/compare/v0.1.0-beta.17...v1.0.0
[0.1.0-beta.17]: https://github.com/qbitdevz/qbit-vault/compare/v0.1.0-beta.16...v0.1.0-beta.17
[0.1.0-beta.16]: https://github.com/qbitdevz/qbit-vault/compare/v0.1.0-beta.15...v0.1.0-beta.16
[0.1.0-beta.15]: https://github.com/qbitdevz/qbit-vault/compare/v0.1.0-beta.14...v0.1.0-beta.15
[0.1.0-beta.14]: https://github.com/qbitdevz/qbit-vault/compare/v0.1.0-beta.13...v0.1.0-beta.14
[0.1.0-beta.13]: https://github.com/qbitdevz/qbit-vault/compare/v0.1.0-beta.12...v0.1.0-beta.13
[0.1.0-beta.12]: https://github.com/qbitdevz/qbit-vault/compare/v0.1.0-beta.11...v0.1.0-beta.12
[0.1.0-beta.11]: https://github.com/qbitdevz/qbit-vault/compare/v0.1.0-beta.10...v0.1.0-beta.11
[0.1.0-beta.10]: https://github.com/qbitdevz/qbit-vault/compare/v0.1.0-beta.9...v0.1.0-beta.10
[0.1.0-beta.9]: https://github.com/qbitdevz/qbit-vault/compare/v0.1.0-beta.8...v0.1.0-beta.9
[0.1.0-beta.8]: https://github.com/qbitdevz/qbit-vault/compare/v0.1.0-beta.7...v0.1.0-beta.8
[0.1.0-beta.7]: https://github.com/qbitdevz/qbit-vault/compare/v0.1.0-beta.6...v0.1.0-beta.7
[0.1.0-beta.6]: https://github.com/qbitdevz/qbit-vault/compare/v0.1.0-beta.5...v0.1.0-beta.6
[0.1.0-beta.5]: https://github.com/qbitdevz/qbit-vault/compare/v0.1.0-beta.4...v0.1.0-beta.5
[0.1.0-beta.4]: https://github.com/qbitdevz/qbit-vault/compare/v0.1.0-beta.3...v0.1.0-beta.4
[0.1.0-beta.3]: https://github.com/qbitdevz/qbit-vault/compare/v0.1.0-beta.2...v0.1.0-beta.3
[0.1.0-beta.2]: https://github.com/qbitdevz/qbit-vault/releases/tag/v0.1.0-beta.2
