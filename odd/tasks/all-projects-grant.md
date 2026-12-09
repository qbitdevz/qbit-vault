# Feature: an "all projects" permission for global secrets (design proposal)

**Status: proposal, not approved. Date: 2026-12-09. No code, spec or contract file is changed by this document.**

Problem: a secret in the global layer (`GITHUB_TOKEN`) is meant to be used from any repository, but the widest
permission the user can give is `project`, which for a global secret is bound to the one repository where the dialog
was answered. The user must answer the same dialog again in every other repository (or pick `once` every command).
The user asked for a permission "in all projects"; it widens what a grant means, so the spec, contract, threat model,
skill and dialogs change together and the maintainer decides first.

## Current model (evidence)

- Three scopes only: `once`, `session`, `project` (`internal/grants/grants.go:21-26`, `ParseScope` `:29-35`); the same
  enum is in the contract schema (`contracts/secrets-broker/v1/secrets-broker.v1.schema.json:9`), the broker
  (`internal/broker/broker.go:107`) and the `policy` block (`internal/broker/policy.go:39`, CONTRACT.md `scopes`, `:117`).
- A project grant of a **global** secret is bound to the repository root the user approved it in: `Request.ProjectRoot`
  (`grants.go:131-135`), set from `repoRoot()` (`internal/cli/capture.go:27-33`, `:39-56`), stored in `Grant.ProjectRoot`
  (`grants.go:196-201`), and matched by exact equality with the cwd's repository root, so a nested repository does not
  inherit it (`covers`, `grants.go:299-306`). Outside a repository `Validate` refuses it (`ErrNeedsProject`, `:155-157`).
- A paused project layer (origin remote changed, R-LAYER-06) makes `grantCwdOf` return `pausedCwd`, which no project
  grant covers (`internal/cli/exec.go:310-335`).
- No scope reaches several repositories. PRD non-goals say so on purpose: "the broadest v1 grant is 'this
  repository until revoked', chosen by the user in the prompt" (`docs/PRD.md:48`); R-GRANT-02 (`PRD.md:108`): "A global
  secret approved 'always' is approved for that one repository; another repository asks once."
- The agent's dialog offers `Once` (preselected), `Always: in this project, until you revoke it` and `Don't allow`
  (`agentScopes`, `capture.go:83-93`; labels `internal/prompt/i18n/catalog_cli_en.go:11-14`, ES `catalog_cli_es.go:5-8`);
  the `replace` dialog mirrors them (`manage.go:151-166`, `replaceOption` `:355-363`). `sensitive` records accept `once`
  only (`Validate`, `grants.go:152`; refusal `scope_not_allowed`, CONTRACT.md `:353`).
- Cost today: using one global secret in N repositories costs N dialogs for `project` (one per repository, the first use
  in each), or one dialog per command with `once`; outside a repository only `once`/`session` exist, so the dialog repeats
  every session. Grants never sync (`docs/REMOTE_SYNC.md:16`, R-SYNC-08 `PRD.md:181`), so the count is per device.
- Contract status: 1.0.0 is released (`ROADMAP.md:15`, tags up to `v1.9.0`) although `CONTRACT.md:3` still reads
  "draft 1.0.0-draft.2 ... frozen on the first stable release; afterwards only additive changes under the same major,
  published as capability rows". Precedent: `secret_files`, `dialog_locale`, `last_use`, `value_revert` (`CONTRACT.md:310-322`).
  A new enum value is additive on the wire but not for a client that validates `scope` against a closed enum (see
  Contract impact).

## Options

| | A. New scope `all_projects` | B. "Remember for all projects" box that writes N grants lazily | C. CLI-only policy: `grant NAME --global --scope all_projects`, never in the agent dialog | D. Do nothing, improve copy |
| --- | --- | --- | --- | --- |
| What | A fourth scope, valid for global-layer, non-sensitive records, one grant without root, until revoked. Offered next to `project` in the agent dialog and in `grant`/`set --grant`. | Dialog checkbox; the broker then creates a project grant in each repository on first use, without asking again. | Same scope as A, but only the user's own command (TTY or prompt token) can create it. The agent dialog is unchanged. | Keep three scopes; reword the dialog and the `grant_required` hint so the user knows it is per repository. |
| Contract | Additive: enum value in schema `:9`, broker `scopes`, `policy.scopes`, capability row `all_projects_scope: 1` (`capabilities` stays `1.1`). Clients with a closed enum break on `policy.scopes`/`grant.scope` unless they read the row first. | None on the wire, but `grant.scope` would lie (`project` for a repository the user never saw). | Same enum change as A (the scope shows in `list.grant`, `grants`, audit), but `suggested_scope` and the dialog never use it. | None. |
| Invariant 6 (every grant explicit; no "remember forever" unless the user chooses it in the prompt) | Kept: one explicit choice, its own labelled option, never preselected. | **Broken**: grants for repositories the user never approved are created without a user action at that moment (auto-approval). | Kept (explicit TTY confirmation or prompt token). Weaker only through R9 (an agent can fake a TTY). | Kept. |
| Invariant 4 (per-child injection) and 5 (redaction) | Unchanged: the grant only decides *whether* a child gets the value; injection and redaction paths are untouched. | Same. | Same. | Same. |
| Cross-repo exfiltration (L18, R18, T1) | **Weakens** the boundary: an injected agent in an untrusted repository can use a credential approved elsewhere, limited only by `binaries` and the dump guard (`hosts` is advisory, R1). Mitigations in the recommendation. | Same weakening, hidden, and not revocable as one decision. | Same weakening, but only after a deliberate command by the user; the agent cannot even ask. | None. |
| Revocation / listing | One grant, one row in `grants`; `revoke NAME` already removes every layer's grants (`RevokeName`, `grants.go:489`). Needs a display name (TUI scope column is 7 wide, `internal/tui/grants.go:102`). | N rows that look unrelated; revoking means finding each. | As A. | Unchanged. |
| Audit | `grant` event carries `scope: all_projects`; each `exec` still records its `cwd`, so cross-repository use is visible. | N `grant` events without a prompt. | As A. | Unchanged. |
| Sync | None: grants are per device and never sync. A new device asks again. | Same. | Same. | Same. |
| Skill / model-facing | `SKILL.md:30` scope list, `policy.scopes`, `suggested_scope` enum, refusal table; the model can only *suggest* the scope, the user chooses. | Skill must explain a behavior the model cannot see. | Skill gains one sentence (the user may allow it everywhere with `grant`); `suggested_scope` unchanged. | Copy only. |
| dumpguard / allowlist | Independent. `binaries` (R-EXEC-07) is the main remaining limit, so it matters more. | Same. | Same. | Same. |
| Fixes the user's problem | Yes, in the dialog. | Yes, but unsafe. | Yes, with a command instead of a click. | No. |

## Recommendation

**A, narrowed**, with C's CLI path as the same code (the CLI already shares `grants.Validate` with the dialog):

1. Scope name `all_projects`; global-layer, non-sensitive records only; never preselected; one extra labelled option.
2. It applies only **inside a repository whose layer is not paused**, the same places `project` applies. A paused
   repository (origin changed: the classic "same path, different repo" case, R18/R21) never gets it, and outside a
   repository the dialog is unchanged (`once`/`session`).
3. In the agent dialog it is offered **only when the secret has a non-empty `binaries` allowlist**; `grant` from the CLI
   may create it without one but prints a fixed warning. This keeps the cross-repository blast radius at "the approved
   programs", which is the one control that survives an injected agent.
4. Until revoked, like `project` (no TTL in v1; see Q1). `replace`, `mv`, `rm`, `edit --sensitive=true` drop it as they
   drop every non-once grant (`DropRecord`, `DropNonOnce`); a new record id never inherits it (R-GRANT-01, L19).
5. Rationale: the user's need is one decision for one credential; the wildcard is the only safe way to give it
   (B hides N decisions behind one and breaks invariant 6; D leaves the problem). The residual risk is recorded as a new
   threat-model residual (R25) and a note on L18 instead of being hidden.

Downgrade is safe: an older binary reading a grant with an unknown scope matches nothing (`covers` falls through to
`false`, `grants.go:293-309`), so the secret just asks again.

## Open questions for the maintainer

- Q1. Expiry: until revoked (recommended, consistent with `project`), or a default cap such as 30 days with `--ttl`?
- Q2. May the **agent dialog** offer it (recommended, with the `binaries` condition), or CLI/TUI only (option C)?
- Q3. Require a non-empty `binaries` allowlist for the dialog only (recommended), for the CLI too, or not at all?
- Q4. Outside a repository: keep refusing it (recommended; "all projects" means repositories) or allow anywhere?
- Q5. Name: `all_projects` (recommended; reads clearly in the audit log), `everywhere`, or `global`?
- Q6. `policy.scopes` and `list.grant.scope` return the new value to every client; is the capability row enough for hosts
  with a closed enum, or must `policy.scopes` hide it until the client sends `capabilities` first?
- Q7. Should `PRD.md:48` non-goal ("the broadest v1 grant is this repository") be rewritten, or kept with an exception?

## Specs

- S1. R-GRANT-02 gains: `all_projects` (every non-paused repository on this device until revoked; global, non-`sensitive`
  records only). `grants.ParseScope("all_projects")` returns `(ScopeAllProjects, true)`; any other unknown string
  stays `("", false)`.
- S2. `Validate` refuses, as `scope_not_allowed`: a `sensitive` record (existing rule), a project-layer record with
  `scope_not_allowed: all_projects scope applies to global secrets only`, and a call outside a repository with
  `scope_not_allowed: all_projects scope needs a repository: run it inside one`. No session is required; `--ttl`
  with it is `invalid_ttl`.
- S3. `Add` stores `Grant{Scope: "all_projects", Session: "", ExpiresAt: nil, ProjectRoot: ""}`, replacing an identical
  (name, layer, record id, scope) grant. `Check` and `Lookup` cover a record when the grant matches name, global
  layer and record id **and** the cwd is a repository root that is not `pausedCwd`; `Lookup` ranks
  `project > all_projects > session > once`. A repository whose layer is paused gets `grant_required` with the existing
  paused message, unchanged.
- S4. A project grant and an `all_projects` grant coexist; revoking one leaves the other. `revoke NAME`, `revoke --all`,
  `DropRecord`, `DropNonOnce`, `DropLayer` remove it as they remove any non-once grant; `revoke --session-only` does not
  (no session).
- S5. Dialog options (the new row sits between `project` and `Don't allow`; `once` stays preselected; `session` is
  still hidden when `project` is offered):
  - EN `Always: in all projects, until you revoke it`; ES `Siempre (all_projects): en todos los proyectos, hasta que lo revoques`.
  - `replace` variants: EN `Replace, always in all projects`; ES `Reemplazar y permitir siempre en todos los proyectos (all_projects)`.
  - Offered only if the record is global, not sensitive, the cwd is in a repository, and `len(binaries) > 0` (Q3).
  - Existing strings (`scope.once`, `scope.session`, `scope.project`, `opt.deny`, `opt.replace_*`) are byte-identical.
- S6. `qbit-vault grant NAME --global --scope all_projects` and `set --grant` accept it with the same confirmation rules
  as `project` (TTY y/N or `--from-prompt-token`); with an empty `binaries` list it first prints the fixed warning
  `warning: NAME has no binaries allowlist: any command in any repository can receive it`. `--scope` help lists
  `once|session|project|all_projects`.
- S7. Contract: schema `scope` enum, broker `scopes` and `policy.scopes` include `all_projects`; `capabilities` adds
  `"all_projects_scope": 1`, version string stays `1.1`; a broker without the row answers
  `invalid request: suggested_scope` / `invalid request: scope` for the value. `grant.expires_at` is `null` for it.
  `list.grant` for an applicable grant is `{ "scope": "all_projects", "expires_at": null }`. New `scope_not_allowed`
  messages of S2 are listed in § Refusals. `PRD.md` R-GRANT-02, the "approved for that one repository" sentence of R-GRANT-02
  and `PRD.md:48` are updated (Q7).
- S8. Audit: the `grant` record carries `scope: "all_projects"` and no root; each `exec started` record still names
  `cwd` and the layer (R-AUD-01), so use across repositories is readable with `qbit-vault audit`. No value, ever (inv. 1).
- S9. Threat model: L8 and L18 mention the new scope; new residual **R25** "A global secret allowed in all projects can be
  used by an injected agent in any repository on the device, limited by `binaries` and the dump guard; revoke with
  `revoke NAME`"; the checklist question "does the change add a way to create or widen a grant" is answered "no: the
  option is an explicit user choice, never created by MCP (L8)".
- S10. Skill (`internal/hosts/skill/SKILL.md`): scope list `once`, `session`, `project`, `all_projects`; one sentence that
  the user, not the agent, can allow a global secret in every repository and that the agent cannot suggest it as a default;
  the `scope_not_allowed` row adds "or the all-projects permission was asked for a project secret or outside a repository".
  The skill test that checks every tool and refusal stays green.
- S11. Sync: grants stay local; no change to `REMOTE_SYNC.md` except a sentence in the grants row of § what syncs.
- S12. Invariants kept and tested: the leak battery covers the new dialog and `grant` output (no value, `TESTSECRET_`
  fixtures); MCP cannot create the grant (`not_model_callable`); a replaced value, a moved record or a sensitive flag
  drops it; an `all_projects` grant never covers a project record of the same name (R-GRANT-01).
- S13. PRESERVE: `once`, `session` and `project` behave exactly as before (including the exact-root binding of a global
  project grant and the paused-layer rule); a stored `grants.enc` without the new scope decodes unchanged.

## Tasks (sketch; each PR ≤ 400 changed lines, code + tests + docs together)

| ID | Specs | Route | Change | Status |
| --- | --- | --- | --- | --- |
| T1 | S1-S4, S12, S13 | worker | `internal/grants`: `ScopeAllProjects`, `ParseScope`, `Validate`, `Add`, `covers`, `Lookup` rank, tests incl. paused cwd, sensitive, project layer, revoke/drop; no CLI yet (~250 lines) | todo |
| T2 | S7 | worker | broker and schema: enum, `scopes`, `policy.scopes`, capability row, conformance tests; CONTRACT.md § scopes, § capabilities, § Refusals (~200) | todo |
| T3 | S5, S6, S8 | worker | CLI/dialog: `agentScopes`/`scopeLabels`/`replaceOption`, `grant`/`set --grant`, EN/ES catalogs, `binaries` condition, warning, TUI scope column, leak test (~350) | todo |
| T4 | S9-S11 | inline | PRD R-GRANT-02 and non-goals, THREAT_MODEL L8/L18/R25, SKILL.md, REMOTE_SYNC.md sentence, CLI.md, ROADMAP, CHANGELOG (~150) | todo |

Order: T1, T2, T3, T4 (T4 may land with T3). Release as the next minor; no tag is moved.

## Log

- L1. User (Spanish, verbatim): "si el proyecto es global cual deberia usar para reemplazar esto que estaba mal y poder utilizarla en cualquier proyecto?" Chosen answer: "Agregar permiso 'en todos los proyectos': nuevo scope para secretos globales. Cambia el contrato, CONTRACT.md, PRD, threat model, skill y el diálogo; es un cambio de spec y de seguridad, a diseñar primero." Asked for the spec proposal first, to review before implementing.
- L2. Findings while writing: `CONTRACT.md:3` still says draft.2 although 1.0.0 shipped (the additive-capability-row rule is already used after it); the TUI scope column is 7 characters wide; a grant with an unknown scope is inert in older binaries (downgrade-safe).
