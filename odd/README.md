# odd/: development logs

`odd/tasks/` holds the work logs of QBit Vault: for each part of the product, how it was specified, built and tested, one file per feature. The specification itself is in [docs/](../docs/) and [contracts/](../contracts/secrets-broker/v1/CONTRACT.md); these logs are **not user documentation**. To use the tool, start at the [README](../README.md).

## What a task file holds

| Section | Content |
| --- | --- |
| Specs (`S1`, `S2`, ...) | What was asked, with the author's words quoted verbatim, and the requirements it maps to |
| Tasks | A table of task IDs, which specs they serve, how each was routed, its commit and its status |
| Log (`L1`, `L2`, ...) | Decisions, discoveries, test evidence (RED/GREEN), review outcomes and commit hashes |

## Why they are in the repository

- They are the evidence behind the statuses in [docs/ROADMAP.md](../docs/ROADMAP.md) (the commit hashes come from here).
- They record why a choice was made when the code alone does not say.
- They are history: a file keeps the wording of its time (branch names such as `feat/cli-skeleton`, the earlier product name in `rename-qbit.md`). When a task file and the code disagree, the code and `docs/` win.

## Index of `odd/tasks/`

Foundations (roadmap Phase 1):

| File | What it records |
| --- | --- |
| [cli-skeleton.md](tasks/cli-skeleton.md) | Repository skeleton: Go module, cobra CLI, `--json`, exit codes, the redacting `Secret` type, CI with the leak grep |
| [vault-core.md](tasks/vault-core.md) | Encrypted vault core: AEAD envelope, atomic writes, backups, rollback counter, global and project layers |
| [keychain.md](tasks/keychain.md) | Master key in the OS keychain, Argon2id passphrase fallback, unlock cache |
| [cli-secrets.md](tasks/cli-secrets.md) | `set`, `rm`, `list`, `describe`, `edit`, `mv`, `relink` and file permissions |
| [audit.md](tasks/audit.md) | The hash-chained audit log and `audit --verify` |
| [grants.md](tasks/grants.md) | Grants (`once`, `session`, `project`), prompt tokens, `grant` / `revoke` / `grants` |
| [redact.md](tasks/redact.md) | Streaming multi-encoding redaction |
| [exec.md](tasks/exec.md) | `exec`: injection into one child, dump guard, binary allowlist |
| [tty-prompt.md](tasks/tty-prompt.md) | The terminal prompt backend and the prompt token |
| [native-prompt.md](tasks/native-prompt.md) | Native dialogs: PowerShell, osascript, zenity, kdialog |
| [vault-ops.md](tasks/vault-ops.md) | `import`, `rekey`, `lock` / `unlock`, `restore` |
| [global-project-layers.md](tasks/global-project-layers.md) | Spec change: global and project layers, agent-managed vault, manual entry |

Contract, hosts and sync:

| File | What it records |
| --- | --- |
| [broker.md](tasks/broker.md) | Contract v1 as code: broker, `request`, `manage`, the MCP server |
| [hosts.md](tasks/hosts.md) | Registering Claude Code, Codex and Pi: `init`, `sync`, `doctor`, `uninstall`, hooks; OpenCode dropped |
| [agent-skill.md](tasks/agent-skill.md) | The `qbit-vault` agent skill, installed by `init` and kept current by `sync` |
| [remote-sync-spec.md](tasks/remote-sync-spec.md) | Spec change: zero-knowledge sync, multi-field requests, the audit anchor |
| [remote-sync.md](tasks/remote-sync.md) | The sync client and `qbit-vault-server`, slices S.1 to S.10 |
| [remote-sync-hardening.md](tasks/remote-sync-hardening.md) | Open minors closed after the sync review |
| [backup-recovery.md](tasks/backup-recovery.md) | The server on Dokploy and the encrypted offline `export` / `import --from-export` |

Product, interface and launch:

| File | What it records |
| --- | --- |
| [rename-qbit.md](tasks/rename-qbit.md) | The rename from gentle-vault to QBit Vault |
| [dogfood-1.md](tasks/dogfood-1.md) | Fixes from the first real use on Windows |
| [prompt-ux.md](tasks/prompt-ux.md) | Clearer capture dialogs, replace-and-grant in one decision, value checks |
| [polish.md](tasks/polish.md) | Repository polish, visual identity, README, TUI design |
| [tui.md](tasks/tui.md) | The interactive terminal app |
| [launch-prep.md](tasks/launch-prep.md) | Preparing the repository for a public launch |
| [public-launch.md](tasks/public-launch.md) | Going public: release binaries and the one-line installers |
| [pending-round.md](tasks/pending-round.md) | The round after the public beta: WSL friction at `init`, review follow-ups |
| [launch-polish.md](tasks/launch-polish.md) | The pre-launch audit and its step-by-step plan |
| [post-launch.md](tasks/post-launch.md) | Post-launch fixes, the full documentation pass, repository cleanup, demo assets and the 1.0.0 release |

After 1.0.0 (roughly in order of work; the release each shipped in is in CHANGELOG.md):

| File | What it records |
| --- | --- |
| [agent-prompts.md](tasks/agent-prompts.md) | Windows dialogs from WSL, the unlock dialog on demand and a robust MCP server (1.1.0) |
| [self-update.md](tasks/self-update.md) | `qbit-vault update` and the TUI update notice (1.1.0) |
| [minisign.md](tasks/minisign.md) | Minisign-signed `checksums.txt`, verified by `update` and the installers (1.4.0) |
| [pi-extension.md](tasks/pi-extension.md) | The Pi / Gentle Shell extension `qbit-vault-pi` v1: `/vault` commands, footer status, paste interception |
| [output-guard.md](tasks/output-guard.md) | The output and write guard for Claude Code, Codex and Pi: redact tool output, block writes that carry a value |
| [polish-1.4.1.md](tasks/polish-1.4.1.md) | Small defects closed for a stable 1.4.1: messages, the `sync` summary after `update`, a Pi footer on an older binary |
| [actionable-refusals.md](tasks/actionable-refusals.md) | Every refusal says which rule stopped the agent and what to do instead (issue #60) |
| [issues-61-65-dialogs.md](tasks/issues-61-65-dialogs.md) | Issues #61 to #65 (`secret_check`, previous value, last use, jobs) and the dialog minimize and reveal buttons |
| [dialog-emphasis.md](tasks/dialog-emphasis.md) | Dialogs show what they ask for, the secret's name and the layer, emphasized and first |
| [unlock-zero-friction.md](tasks/unlock-zero-friction.md) | Every agent tool opens the unlock dialog itself; no message sends the user to a terminal |
| [project-identity.md](tasks/project-identity.md) | How a project layer is tied to its repository, the relink hint, cross-layer duplicates, the grouped `list` |
| [repeat-requests.md](tasks/repeat-requests.md) | Stop asking the user to store a credential already given: similar names, the same-value warning |
| [stale-secrets.md](tasks/stale-secrets.md) | `list`, `doctor` and the TUI name secrets not used for a long time on this device |
| [hook-block-names.md](tasks/hook-block-names.md) | A blocked message names what matched and what to do (issue #45) |
| [hook-text-kind.md](tasks/hook-text-kind.md) | A visible `text` entry no longer blocks a prompt |
| [identifier-entries.md](tasks/identifier-entries.md) | Identifiers stored as secrets block ordinary prompts: `kind`, `reclassify`, `edit --kind` (issue #109) |
| [secret-files.md](tasks/secret-files.md) | Hand a secret to a command as the path of a private temporary file (`--secret-file`, 1.8.0) |
| [all-projects-grant.md](tasks/all-projects-grant.md) | The `all_projects` scope: one global secret allowed in every repository (1.11.0) |
| [audit-2026-12.md](tasks/audit-2026-12.md) | The full audit before the stable version (December 2026) and the fixes it led to |
| [ssh-keygen.md](tasks/ssh-keygen.md) | Generate an SSH key pair inside the vault (1.13.0) |
| [unlock-cooldown.md](tasks/unlock-cooldown.md) | A cancelled unlock dialog does not reopen in a loop: the 60-second cooldown (1.13.0) |
| [issues-118-119.md](tasks/issues-118-119.md) | Agents on a headless host and outside a repository: the prompt helper, `session-id`, clearer refusals (1.14.0) |
| [ssh-keys.md](tasks/ssh-keys.md) | SSH keys in the vault: import, list, export, remove, and the per-command SSH agent (1.15.0) |
| [unlock-dialog-once.md](tasks/unlock-dialog-once.md) | One unlock dialog per vault home, however many processes need the key (1.15.2) |
| [unlock-once-e2e.md](tasks/unlock-once-e2e.md) | The Docker battery that proves the one unlock dialog with the published release binaries |
| [docs-refresh-1.15.md](tasks/docs-refresh-1.15.md) | The audit and refresh of every document to v1.15.2 |

## Where to look

| If you want to know | Read |
| --- | --- |
| How the product works | [docs/ARCHITECTURE.md](../docs/ARCHITECTURE.md), [docs/CLI.md](../docs/CLI.md) |
| What is built and what is planned | [docs/ROADMAP.md](../docs/ROADMAP.md), [docs/PRD.md](../docs/PRD.md) § 0 |
| Why the sync design is what it is | `tasks/remote-sync-spec.md`, then [docs/REMOTE_SYNC.md](../docs/REMOTE_SYNC.md) |
| Why the product is called QBit Vault | `tasks/rename-qbit.md` |
| The latest work (TUI, polish, launch preparation) | `tasks/tui.md`, `tasks/polish.md`, `tasks/launch-prep.md` |

Contributors do not need to add a file here. A maintainer may open one for a larger feature.
