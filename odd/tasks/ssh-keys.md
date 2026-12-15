# Feature: manage SSH keys in the vault and lend them to agents through a per-command SSH agent

Status: approved in principle 2026-12-15 (L1-L5); spec below pending the maintainer's read. Branch feat/ssh-keys.
Problem: keys can be generated in the vault (`ssh-keygen`, v1.13.0) but not imported, listed, exported or used without
a temporary key file on disk; an agent should ask for an SSH key exactly as it asks for any credential.

## Specs

- S1. Layers (L4): an SSH key lives in the global layer or in a project layer like every secret (`--global|--project`,
  else global outside a repository, else the layer question in a dialog); a name resolves project first, then global.
- S2. `qbit-vault ssh-import NAME --file PATH [--global|--project] [--comment TEXT] [--force] [--yes] [--json]`:
  user-only (the pre-bash hook denies it; no MCP tool). Reads an OpenSSH, PKCS#1 or PKCS#8 private key (Ed25519, RSA
  of 2048 bits or more, ECDSA); a key protected by a passphrase is opened with the passphrase asked in a dialog
  (prompt backend; three tries; a wrong one says `wrong passphrase`). Stores, in one locked write, NAME = the private
  key re-encoded in OpenSSH format without a passphrase (the vault encrypts it), kind `secret`, description `SSH
  private key (<type>)`, and NAME_PUB = its public line, kind `text`; same clash rules and `--force` replace question as
  `ssh-keygen` S2. Then a dialog offers `Remove the original file PATH? The key now lives only in the vault.` (yes
  wipes it: overwrite with zeros, fsync, remove; `--yes` answers yes). Output: `imported SSH key NAME (<layer>)`, the
  public line and `SHA256:` fingerprint; `--json` like `ssh-keygen` plus `"source_removed":bool`. A file that is not a
  private key: usage error `PATH is not an SSH private key` (never its content). Audit `ssh-import` names
  `[NAME, NAME_PUB]`, detail `<type> SHA256:<fp>`.
- S3. `qbit-vault ssh-list [--layer here|global|project|all] [--json]`: the stored SSH keys, never a value: NAME,
  layer, type, `SHA256:` fingerprint, comment, public name, and whether a grant applies here (as `list`). A record is an
  SSH key when its value parses as a private key. The agent may run it (names and fingerprints are not secret).
- S4. `qbit-vault ssh-export NAME --public [--out PATH]` and `qbit-vault ssh-export NAME --private --out PATH
  [--force]`: user-only. `--public` prints (or writes, 0644) the public line. `--private` is always encrypted (L5): the
  passphrase is asked twice in a dialog (the export passphrase dialog, `ExportPassphrase`), an empty one is refused
  (`an exported private key must be encrypted; type a passphrase`), and the key is written in OpenSSH format encrypted
  with it (bcrypt KDF, aes256-ctr, `ssh -i` and `ssh-import` read it), atomically, mode 0600, after a confirmation
  dialog `Export the private SSH key NAME (<layer>) to PATH? Anyone with this file and its passphrase can use the
  key.`. An existing PATH is refused before any question (`PATH exists; pass --force to overwrite`); `--out -` and
  stdout are refused for `--private`. Audit `ssh-export` names `[NAME]`, detail `public` or `private encrypted
  SHA256:<fp>`. No plaintext private key ever leaves the vault.
- S5. Agent use (L2): a new injection mode `as: "ssh-agent"` in `secret_exec` and `secret_exec_start` (and the broker
  contract enum, capability `ssh_agent`), and `qbit-vault exec --ssh-agent NAME` (repeatable, at most 8 keys). The
  grant gate, `sensitive` (once only), `binaries` allowlist, audit and redaction are those of every secret: an agent
  without a grant gets `grant_required` and asks the user with `secret_request`, whose dialog is the one it uses for
  any credential. For the run, qbit-vault listens on a socket `<home>/run/<32 hex>/agent` (directory 0700, socket
  0600), sets `SSH_AUTH_SOCK` for the child only (replacing any inherited one) and answers only `list` and `sign`
  (including the rsa-sha2 flags) from memory; add, remove, lock, unlock and extensions are refused. The socket closes and
  its directory is removed when the child ends (exit, kill, cancel, timeout, job stop). The key is never written to a
  file. A value that is not a private key: `invalid_request` with the message `NAME is not an SSH private key`. A socket
  path over 103 bytes: `internal` refusal `the vault home path is too long for an SSH agent socket` (no fallback to a
  file). Linux and macOS; on Windows `--ssh-agent` / `as: "ssh-agent"` is a usage error `ssh-agent is supported on
  Linux and macOS; use --secret-file` (capability false). The exec audit record says `as: "ssh-agent"` for the name and
  `signatures: N`.
- S6. The pre-bash hook denies `ssh-import` and `ssh-export` in the agent's shell and allows `ssh-list` and
  `exec --ssh-agent`.
- S7. SKILL.md: for SSH use `as: "ssh-agent"` and plain `ssh user@host` (no `-i`); to get a key, ask the user to run
  `qbit-vault ssh-keygen NAME` or `qbit-vault ssh-import NAME --file PATH`; never ask for, paste or print a key.
- S8. Docs and tests: CLI.md, CONTRACT.md (enum, capability, refusals), STORAGE.md (socket in `run/`), THREAT_MODEL
  (new row: the socket is reachable by any process of the same user while the command runs, R9 class; R26 note: keys
  no longer need a file), PRD (R-EXEC-10), AGENT_INTEGRATIONS, TESTING leak battery (the private key never in any output
  of import, list, export, exec), CHANGELOG.

## Tasks

- T1. S5 (agent mode) + S6/S7 for `exec`/skill. Risk: item 2. Commit: pending.
- T2. S1, S2, S3, S4 (import, list, export) + S6 for them. Risk: item 2. Commit: pending.
- T3. S8 docs completion, full suite, PRs. Commit: pending.

## Log

- L1. User (2026-12-15): "es viable y recomendado agregar una funcionalidad nueva de poder guardar y gestionar tambien
  las llaves ssh con esta app?"
- L2. User: "ok debe ser simple pero seguro y organizado para gestionar.. el agente cada vez que necesite debe
  solicitarlo como hace con las credenciales y secretos"
- L3. User: "tambien debe tener la opcion no solo de importar sino de exportar las mismas"
- L4. User: "debe guardarse bien organizado y permitirse para los diferentes proyectos o de manera global"
- L5. User: "la exportacion debe ser cifrada asi como se exportan los secretos con una passphrase . todo debe
  gestionarse con ventana de dialogos bien prolijas como los secretos"
- L6. Design (parent): per-command agent, not a daemon (PRD non-goal); explore map: grant gate runs before the runner
  spec (internal/cli/exec.go:647), `as` validated in internal/broker/broker.go:379, schema enum in
  contracts/secrets-broker/v1/secrets-broker.v1.schema.json:208,249, run dir layout internal/runner/runfiles.go,
  golang.org/x/crypto v0.58.0 has ssh/agent.
