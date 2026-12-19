# Documentation index

One line per document, grouped by who reads it. The product overview is the [README](../README.md); this page is the map of everything else. The specification lives in these files and in the [wire contract](../contracts/secrets-broker/v1/CONTRACT.md); when code and a document disagree, one of them is a bug.

## Using QBit Vault

| Document | What it is for |
| --- | --- |
| [INSTALL.md](INSTALL.md) | Installing, upgrading and uninstalling; what `init` does step by step; a headless server; several machines; backup without a server; verifying a release. |
| [CLI.md](CLI.md) | The reference for every command, flag, exit code and environment variable, the SSH key commands, `exec`, and the terminal app (TUI) with its keys. |
| [NAMING.md](NAMING.md) | How to name secrets and SSH keys (`SERVICE_INSTANCE_DATA`) so every agent finds the same one instead of asking again. |
| [PROMPT_HELPER.md](PROMPT_HELPER.md) | For whoever runs an agent on a machine with no display: how a root-installed helper asks you somewhere the agent cannot reach. |

## Connecting agents

| Document | What it is for |
| --- | --- |
| [AGENT_INTEGRATIONS.md](AGENT_INTEGRATIONS.md) | Per host (Claude Code, Codex, Pi / Gentle Shell): the MCP server, the skill, hooks, deny rules, the dialogs, and how a host with no integration uses session ids. Read it to add or debug a host. |
| [GENTLE_SHELL_EXTENSION.md](GENTLE_SHELL_EXTENSION.md) | The `qbit-vault-pi` extension for Pi / Gentle Shell: install from a git tag, `/vault` commands, footer status, paste interception, output and write guard, and what is not built. |
| [../contracts/secrets-broker/v1/CONTRACT.md](../contracts/secrets-broker/v1/CONTRACT.md) | The wire contract between an agent host and the broker: tools, fields, typed refusals. Byte-pinned once released. |

## Running the sync server

| Document | What it is for |
| --- | --- |
| [REMOTE_SYNC.md](REMOTE_SYNC.md) | The multi-device protocol: keys, pairing, envelopes, rounds, failure modes and the self-hosted server. |
| [../deploy/README.md](../deploy/README.md) | Running the published server image (`compose.image.yaml`) or building it from the repository. |

## Reviewing the security

| Document | What it is for |
| --- | --- |
| [THREAT_MODEL.md](THREAT_MODEL.md) | Assets, attackers, every leak path, the control for each, and the residual risks (numbered `L…` and `R…`). Read it before judging a change that touches secrets. |
| [STORAGE.md](STORAGE.md) | The on-disk formats and crypto: vault file, keychain, grants, audit log, backups, state, sync files. |
| [../SECURITY.md](../SECURITY.md) | How to report a vulnerability (privately, never in a public issue). |

## Contributing

| Document | What it is for |
| --- | --- |
| [ARCHITECTURE.md](ARCHITECTURE.md) | Components, process model, data flows (Flow A to I), decisions and the layout of the vault home. |
| [PRD.md](PRD.md) | Requirements with stable IDs (`R-…`), scope, non-goals and the implementation status of each. |
| [TESTING.md](TESTING.md) | Test tiers, the leak battery that greps every captured byte, the Docker batteries and CI. |
| [ROADMAP.md](ROADMAP.md) | The delivery plan by phase and what is built, dropped or not built. |
| [../CONTRIBUTING.md](../CONTRIBUTING.md) and [../AGENTS.md](../AGENTS.md) | How to contribute, and the security invariants and conventions a change must keep. |
| [../CODE_OF_CONDUCT.md](../CODE_OF_CONDUCT.md) | The code of conduct (Contributor Covenant 2.1) and how to report a breach. |
| [../e2e/README.md](../e2e/README.md) | The Docker batteries (sync, hosts, install, upgrade, unlock once): what each one runs and how to run it. |
| [../CHANGELOG.md](../CHANGELOG.md) | What changed in each release. |
| [../design/system.md](../design/system.md) | Visual identity and design tokens. |
| [../assets/demo/README.md](../assets/demo/README.md) | How the README's GIFs and screenshots are recorded (`bash assets/demo/make.sh`). |
| [../assets/brand/README.md](../assets/brand/README.md) | The brand files (banner, mark, icon, terminal marks) and `term-mark.py`. |
| [../assets/promo/README.md](../assets/promo/README.md) | How the promo videos are made from the real binary (`bash assets/promo/make.sh`). |
| [../odd/README.md](../odd/README.md) | What `odd/tasks/` is: the development logs. They are history, not documentation. |

## History

| Document | What it is for |
| --- | --- |
| [PROPOSAL.md](PROPOSAL.md) | The original proposal, written under the name *gentle-vault*. Kept unchanged; the other documents are the authority. |
