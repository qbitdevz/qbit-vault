# Feature: an "all projects" permission for global secrets

**Status: approved 2026-12-09 (option A, narrowed). Implementation specification. This document changes no code, spec or contract file; T1 changes the spec files first.**

Problem: a secret in the global layer (`GITHUB_TOKEN`) is meant to be used from any repository, but the widest
permission the user can give is `project`, which for a global secret is bound to the one repository where the dialog
was answered. The user must answer the same dialog again in every other repository (or pick `once` every command).
The user asked for a permission "in all projects"; it widens what a grant means, so the spec, contract, threat model,
skill and dialogs change together, and the maintainer decided first.

## Current model (evidence)

- Three scopes only: `once`, `session`, `project` (`internal/grants/grants.go:21-26`, `ParseScope` `:29-35`); the same
  enum is in the contract schema (`contracts/secrets-broker/v1/secrets-broker.v1.schema.json:9`), the broker
  (`internal/broker/broker.go:107`) and the `policy` block (`internal/broker/policy.go:39`, CONTRACT.md `scopes`, `:117`).
- A project grant of a **global** secret is bound to the repository root the user approved it in: `Request.ProjectRoot`
  (`grants.go:131-135`), set from `repoRoot()` (`internal/cli/capture.go:27-33`, `:39-56`), stored in `Grant.ProjectRoot`
  (`grants.go:196-201`), and matched by exact equality with the cwd's repository root, so a nested repository does not
  inherit it (`covers`, `grants.go:299-306`). Outside a repository `Validate` refuses it (`ErrNeedsProject`, `:155-157`;
  message `project scope needs a repository: run it inside one`, `internal/cli/grants.go:112`).
- A paused project layer (origin remote changed, R-LAYER-06) makes `grantCwdOf` return `pausedCwd`, which no project
  grant covers (`internal/cli/exec.go:310-335`).
- PRD today: "the broadest v1 grant is 'this repository until revoked'" (`docs/PRD.md:48`); R-GRANT-02 (`PRD.md:108`):
  "A global secret approved 'always' is approved for that one repository; another repository asks once."
- The agent's dialog offers `Once` (preselected), `Always: in this project, until you revoke it` and `Don't allow`
  (`agentScopes`, `capture.go:83-93`; labels `internal/prompt/i18n/catalog_cli_en.go:11-14`, ES `catalog_cli_es.go:5-8`);
  the `replace` dialog mirrors them (`manage.go:151-166`, `replaceOption` `:355-363`). `sensitive` records accept `once`
  only (`Validate`, `grants.go:152`; refusal `scope_not_allowed`, CONTRACT.md `:353`).
- Grants never sync (`docs/REMOTE_SYNC.md:16`, R-SYNC-08 `PRD.md:181`). The TUI grants pane lists and revokes grants,
  with a 7-wide scope column (`internal/tui/grants.go:102`); it has no create action.
- Contract status: 1.0.0 is released (`ROADMAP.md:15`) although `CONTRACT.md:3` still reads "draft 1.0.0-draft.2";
  additive changes after the release are published as capability rows (precedent: `secret_files`, `dialog_locale`,
  `last_use`, `value_revert`, `CONTRACT.md:310-322`).

## Options considered (decided: A, narrowed)

- **A. New scope `all_projects`** (chosen): one explicit grant, no root, global non-sensitive records, until revoked.
  Keeps invariant 6 (explicit, never preselected); weakens L18 (cross-repository use), recorded as residual R27.
- **B. "Remember for all projects" box that writes N project grants lazily**: rejected; it creates grants for
  repositories the user never saw (breaks invariant 6) and `grant.scope` would lie.
- **C. CLI-only**: folded into A; the CLI and the dialog share `grants.Validate`.
- **D. Do nothing, improve copy**: rejected; it does not fix the problem.
- Downgrade is safe: an older binary reading a grant with an unknown scope matches nothing (`covers` falls through to
  `false`, `grants.go:293-309`), so the secret just asks again.

## Decisions (maintainer, 2026-12-09; answers quoted from their form)

- D1. ¿Cuánto dura el permiso? "Hasta que lo revoques, como 'project' (recomendado)": no TTL, no expiry.
- D2. ¿Dónde se puede dar? "Diálogo del agente + CLI/TUI (recomendado)": the agent's dialogs and the user's commands;
  the TUI lists and revokes it (it has no create action today and gets none).
- D3. ¿Exige lista de binarios permitidos (`binaries`) en el secreto? "Solo para ofrecerlo en el diálogo; la CLI avisa
  sin exigir (recomendado)".
- D4. ¿Fuera de un repositorio? "No aplica fuera de un repo (recomendado)": refused on creation, not covering there.
- D5. Nombre del scope: "all_projects (recomendado)".
- D6. Clientes que validan scopes contra una lista cerrada: "Alcanza con una fila de capability (all_projects_scope: 1)".
- D7. Non-goal del PRD ("el permiso más amplio de v1 es este repositorio"): "Reescribirlo con el nuevo límite".

## Specs

Term: a cwd is *applicable* when it resolves to a repository root whose project layer is not paused.

- S1. Scope (D5). `internal/grants` gains `ScopeAllProjects Scope = "all_projects"`; `ParseScope("all_projects")` returns
  `(ScopeAllProjects, true)`; every other unknown string stays `("", false)`.
- S2. Records that accept it (D1, D4). `Validate`, after the existing name/layer/scope checks and in this order: a
  `sensitive` record is `scope_not_allowed` with the existing message (rule unchanged: only `once`); a project-layer
  record is `scope_not_allowed: all_projects scope applies to global secrets only`; a request with no repository
  (`ProjectRoot == ""`) is `scope_not_allowed: all_projects scope needs a repository: run it inside one` with the
  existing hint `Run it inside a repository, or ask for another scope.` Only a global, non-sensitive record with a
  repository passes. No session is required (as `project`). `--ttl` with it is `ErrInvalidTTL` (CLI: usage error
  `ttlHelp`, exit 2), as for `project`. Every refusal leaves `grants.enc` and its write counter unchanged.
- S3. `Add` stores `Grant{Scope: "all_projects", Session: "", ExpiresAt: nil, ProjectRoot: ""}` bound to (name, global
  layer, record id) (R-GRANT-01); an identical grant replaces the first (no duplicate row). The repository where it was
  approved is not stored.
- S4. Coverage. `covers` (the one predicate behind `Check`, `Lookup`, `list.grant` and `check`): an `all_projects` grant
  covers a non-sensitive global record when the cwd is applicable, whatever the repository (a nested repository too),
  with or without `--session` (`exec` without `--session` accepts it as it accepts `project`). It never covers: a
  project-layer record of the same name (R-GRANT-01); a paused repository (the existing paused `grant_required`
  message and hint are unchanged); a cwd outside any repository, where `exec` answers `grant_required` with message
  `NAME has an all_projects grant, but it applies only inside a repository; call secret_request` and `list` shows
  `grant: null` with `grant_note` `the all-projects grant applies only inside a repository; call secret_request`.
  `Lookup` ranks `project > all_projects > session > once`. `covers` must learn whether the cwd is a repository root;
  the parameter shape is the implementer's, the behavior is as written here.
- S5. Revocation, listing, sync, downgrade. A `project` and an `all_projects` grant of one secret coexist; revoking
  one leaves the other. `revoke NAME`, `revoke --all`, `DropRecord`, `DropNonOnce` and `DropLayer` (so `replace`, `mv`,
  `rm`, `edit --sensitive=true`, `revert`, `accept-origin`) remove it; `revoke --session-only` does not (no session).
  `grants` lists one row per grant: human `NAME  LAYER  SCOPE  SESSION ...` with `all_projects` in SCOPE and `-` for
  session, expiry and remaining; `--json` `{"name":…,"layer":"global","scope":"all_projects","session":null,"expires_at":null,"remaining":null}`
  with no root. Grants never sync (R-SYNC-08): a new device asks again; the grants row of `REMOTE_SYNC.md` § what syncs
  says "an `all_projects` grant too". An older binary ignores the grant (S1, downgrade rule); a `grants.enc` written
  without the new scope decodes unchanged.
- S6. CLI (D2, D3). `grant NAME --global --scope all_projects` and `set NAME --global --grant all_projects` accept it
  with the same confirmation as `project` (TTY y/N, or `--from-prompt-token`). Usage and flag help list
  `once|session|project|all_projects` (`internal/cli/grants.go:331,394`; `docs/CLI.md` rows `set`, `grant`; `expires_at` is
  `null` for `project` and `all_projects`). When the record's `binaries` list is empty the command prints, on stderr
  and before the confirmation, `warning: NAME has no binaries allowlist: any command in any repository can receive it`
  (NAME is the secret name) and proceeds normally: it warns, never requires; exit code unchanged. `prompt --scopes`
  does not accept it (the unknown-scope error is unchanged).
- S7. Agent dialogs (D2, D3), `request` and `manage` replace. A new option sits between `project` and `Don't allow`;
  `once` stays preselected; `session` stays hidden when `project` is offered; the new option is never preselected.
  Catalog keys `scope.all_projects`, `opt.replace_all_projects`:
  - EN `Always: in all projects, until you revoke it`; ES `Siempre (all_projects): en todos los proyectos, hasta que lo revoques`.
  - `replace`: EN `Replace, always in all projects`; ES `Reemplazar y permitir siempre en todos los proyectos (all_projects)`.
  - Offered only when the record is global, not `sensitive`, the cwd is applicable (S4) and `len(binaries) > 0`;
    otherwise the dialog is byte-identical to today's.
  - Existing strings (`scope.once`, `scope.session`, `scope.project`, `opt.deny`, `opt.replace_*`) are unchanged; the
    EN/ES parity test and the L38 same-arguments test cover the new keys.
  - `suggested_scope: "all_projects"` is a hint only: the dialog never preselects it.
- S8. TUI (D2). `scopeW` in `internal/tui/grants.go:102` becomes 12 (was 7) so `all_projects` shows whole and `nameW`
  shrinks by 5 (the name truncates first); the detail line `scope` shows `all_projects`; revoke (one, all) works as for
  any grant; no create action. The 80-column golden screens still fit.
- S9. Contract (D6), additive, same major, `CONTRACT.md:3` untouched. Schema `$defs/scope` enum becomes
  `["once","session","project","all_projects"]` (it serves `suggested_scope`, `grant.scope`, `list.grant.scope` and the
  `grant` op); broker `scopes` and `policy.scopes` list `"all_projects"` (`CONTRACT.md:117`, `policy.go:39`);
  `capabilities` adds the row `"all_projects_scope": 1` (version string stays `1.1`), with this paragraph after the
  `dialog_locale` one: `all_projects_scope: 1` is a capability row (additive, same major): the scope `all_projects`
  exists (`grant`, `list.grant`, `policy.scopes`). A host that does not find the row must not send it (an older broker
  answers `invalid request: scope` or `invalid request: suggested_scope`). The `capabilities` version string stays `1.1`.
  `policy.scopes` is not filtered per client: a host with a closed enum reads the row first. `list.grant` for an
  applicable grant is `{ "scope": "all_projects", "expires_at": null }`. § Refusals, `scope_not_allowed` row: `project`/`session`
  asked for a `sensitive` secret, or `all_projects` asked for a project secret or outside a repository`; the repository
  case reuses the hint `Run it inside a repository, or ask for another scope.` The capabilities example response and the
  conformance fixtures gain the row.
- S10. PRD (D7). The non-goal at `docs/PRD.md:48` becomes `Auto-approval policies ("always allow X without asking"). Grants are explicit; the broadest v1 grant is "all projects on this device until revoked", for a global, non-sensitive secret, chosen by the user in the prompt or with their own command.`
  R-GRANT-02 adds `all_projects` (every repository whose project layer is not paused, on this device, until revoked; global,
  non-`sensitive` records only; never outside a repository) and its sentence `A global secret approved "always" is approved for that one repository; another repository asks once.`
  becomes `A global secret approved "always: in this project" is approved for that one repository; another repository asks once; approved "always: in all projects" it is approved for every repository on this device.`
- S11. Audit. The `grant` record is `Event: grant, Names: [NAME], Layer: global, Scope: all_projects`: no root, no
  expiry; `revoke` records are unchanged; each `exec` `started` record keeps `cwd` and layer, so use across repositories
  is readable with `qbit-vault audit`. Never a value (invariant 1). R-AUD-01 needs no change.
- S12. Threat model. L8 and L18 mention the new scope; R18 gains one clause: an `all_projects` grant is tied to no path,
  so path reuse does not change it. New residual **R27** (R25 and R26 are taken): `R27. A global secret allowed in all projects.`
  An injected agent in any repository on the device can use it, limited only by `binaries` and the dump guard (`hosts`
  is advisory, R1), until the user runs `revoke NAME`; the dialog offers it only with a `binaries` allowlist, the CLI
  only warns without one. The checklist answer to "does the change add a way to create or widen a grant" stays "no: an
  explicit user choice, never created by MCP (L8)".
- S13. Skill (`internal/hosts/skill/SKILL.md`, scope list at line 30, refusal row at line 91): scopes `once`, `session`,
  `project`, `all_projects`; one added sentence `The user, not you, can allow a global secret in every repository ("all_projects"); never suggest it as a default: the dialog offers it only for a secret with a binaries allowlist.`;
  the `scope_not_allowed` row becomes `The secret is sensitive (only a one-time (once) grant is possible), or the all-projects permission was asked for a project secret or outside a repository.`
  The skill test that checks every tool and handled refusal stays green; the skill ships in the same release.
- S14. Unchanged and tested: MCP cannot create the grant (`not_model_callable`); the leak battery (`TESTSECRET_`
  fixtures) covers the new dialog options, the warning, `grant`, `grants` and `list` output; the dump guard, redaction,
  per-child injection and the `binaries` check (R-EXEC-07) behave exactly as for `project`; a replaced value, a moved
  or removed record or `--sensitive=true` drops the grant and a new record id never inherits it (R-GRANT-01, L19).
- S15. PRESERVE: `once`, `session`, `project` behave exactly as before (the exact-root binding of a global project
  grant, no inheritance by a nested repository, the paused-layer rule, `session` hidden next to `project`, dialog
  strings byte-identical when `all_projects` is not offered); other unknown scopes are still rejected.

## Tasks

Each task is one reviewable slice (about 400 changed lines or less, code + tests + docs together), ordered by
dependency. Risk: AGENTS.md definition-of-done item **2** (security: grant semantics, threat model, leak battery) and
item **3** (contract: schema, CONTRACT.md, capability row).

| ID | Title | Specs | Route | Risk item | Commit |
| --- | --- | --- | --- | --- | --- |
| T1 | Spec docs: PRD R-GRANT-02 and non-goal, CONTRACT.md (scopes, capability row, Refusals), THREAT_MODEL L8/L18/R18/R27, REMOTE_SYNC, CLI.md | S5 (sync), S9 (text), S10, S12 | worker (backstop) | 2, 3 | 731284a |
| T2 | `internal/grants`: scope, `ParseScope`, `Validate`, `Add`, `covers` (repo/paused aware), `Lookup` rank, drop/revoke and PRESERVE tests | S1-S5, S14, S15 | worker | 2 | 37ff69f |
| T3 | CLI: `grant`/`set --grant`, warning, help, `grantErr`, `grants` output, `exec`/`list` messages and note, audit | S4 (messages), S5, S6, S11 | worker | 2 | 1149dd4 |
| T4 | Agent and replace dialogs: `agentScopes`/`scopeLabels`/`replaceOption`, EN/ES catalogs, `binaries` condition, SKILL.md, dialog leak test | S7, S13, S14 | worker | 2 | 493a8b2 |
| T5 | TUI: scope column 12 wide, detail line, golden screens | S8 | worker | none | c61bd38 |
| T6 | Broker and schema enum, `scopes`/`policy.scopes`, capability row, conformance fixtures, e2e (two repositories, paused, outside a repository), CHANGELOG, ROADMAP | S9, S14 | worker | 3 | a9dc328 |

Order: T1, T2, T3, T4; T5 and T6 follow T2 in either order. T4 and T6 ship in the same release, so a host never sees
the scope without its capability row. Release as the next minor; no tag is moved.

## Log

- L1. User (Spanish, verbatim): "si el proyecto es global cual deberia usar para reemplazar esto que estaba mal y poder utilizarla en cualquier proyecto?" Chosen answer: "Agregar permiso 'en todos los proyectos': nuevo scope para secretos globales. Cambia el contrato, CONTRACT.md, PRD, threat model, skill y el diálogo; es un cambio de spec y de seguridad, a diseñar primero." Asked for the spec proposal first, to review before implementing.
- L2. 2026-12-09. Maintainer's answers (Spanish, verbatim from their form): 1. ¿Cuánto dura el permiso?: "Hasta que lo revoques, como 'project' (recomendado)". 2. ¿Dónde se puede dar?: "Diálogo del agente + CLI/TUI (recomendado)". 3. ¿Exige lista de binarios permitidos (binaries) en el secreto?: "Solo para ofrecerlo en el diálogo; la CLI avisa sin exigir (recomendado)". 4. ¿Fuera de un repositorio?: "No aplica fuera de un repo (recomendado)". 5. Nombre del scope: "all_projects (recomendado)". 6. Clientes que validan scopes contra una lista cerrada: "Alcanza con una fila de capability (all_projects_scope: 1)". 7. Non-goal del PRD ("el permiso más amplio de v1 es este repositorio"): "Reescribirlo con el nuevo límite". Notas: none.
- L3. 2026-12-09. T1 done in 731284a (docs only). Left for T4: the replace option text in CONTRACT.md and the dialog descriptions in CLI.md (S7); whether the interactive `set` menu offers `all_projects` is unspecified by S6 (default: not offered, CLI flag only).
- L4. 2026-12-09. T2 done in 37ff69f; independent verifier: S1-S5, S14, S15 met, no blockers. Advisories handed to T3: map WhyNoRepository in grantRefusal/listedGrant and keep the paused message for a paused cwd; a hand-crafted all_projects grant ignores its Session/ProjectRoot fields (needs the vault key, not realistic).
- L5. 2026-12-09. T3 done in 1149dd4. Interactive `set --grant all_projects` has no menu entry yet (asks grant's question after the value); T4 adds the menu entry. The unknown-scope usage errors now list all_projects. Open for T6: `Backend.Grant` (brokercmd.go) sets no root, so the broker grant op refuses all_projects as needs-a-repository; the list response schema enum lacks all_projects (tests use listRaw).
- L6. 2026-12-09. Independent verifier on T3 (1149dd4): S2, S4, S5, S6, S11, S14 (T3 part), S15 met, no blockers. Accepted: the unknown-scope usage errors now list all_projects. Applied: R27 says 'only inside a repository' is a usability rule (a `.git` entry makes a repository). Follow-up, not in this feature: the --json refusal `all_projects scope applies to global secrets only` carries the default scope_not_allowed hint (`Ask for scope once; a sensitive secret allows only a one-time grant.`), which mentions sensitivity; a dedicated hint needs a refusal-hint change.
- L7. 2026-12-09. T5 c61bd38, T6 a9dc328 (Docker battery 104 passed), T4 493a8b2 (also edits internal/cli/request.go, where the request dialog's scopes are built; approved). Follow-ups outside this feature: broker grant op with scope project for a global secret sets no root (pre-existing); MCP suggested_scope description still lists once/session/project (consistent with 'never suggest all_projects'); docs/TESTING.md Tier 2 does not list the new battery step; T3 tests use listRaw instead of the schema-checked helper.
- L8. 2026-12-09. Independent verifier on T4 (493a8b2) and T6 (a9dc328): S7, S9, S13, S14 met, no blockers; 24 non-offered dialogs byte-identical to c3ffa18; no path for the model to obtain the grant. Applied: CLI.md `set` row no longer says the menu never offers all_projects. Follow-up (separate contract change): the schema puts every capability row in `capabilitiesRes.required`, so a client validating an older broker's answer fails, which conflicts with CONTRACT.md 'a host that does not find the row must not send it'; same pattern as secret_files/last_use/value_revert.
- L9. 2026-12-09. Native-review advisories A1-A4 applied on feat/all-projects-5-dialogs (not committed). A1: docs/CLI.md states one rule: `--from-prompt-token` redeems only a token issued for exactly the scope `all_projects` (a `once`, `session` or `project` token is `not_model_callable` and burned; test extended with a `once` token); `prompt --scopes` cannot issue it and the dialogs (request, replace, the `set` menu) redeem their own token in the same step, so a typed `grant` is confirmed by the TTY question. A2: comments reworded (the root is only passed so Validate can refuse outside a repository, never stored); `listedGrant` merges the paused branch for `WhyOtherDirectory` and `WhyNoRepository`; **changes S2**: `--ttl` with `all_projects` is the usage error `--ttl does not apply to the all_projects scope: it lasts until revoked` (exit 2) instead of `ttlHelp` (CLI.md and its test updated); test cleanups. A3: the TUI scope column is 7 wide and grows to the longest listed scope (12 only with an `all_projects` row), so the layout without such a grant is unchanged (**refines S8**: `scopeW` is no longer fixed at 12). A4: the e2e post-revoke step now asserts exit 3, `grant_required`, the message `NAME has no (project|active) grant` and that the injected value's marker is absent.
- L10. 2026-12-09. Shipped as chained PRs #96, #101 (replaced #97, closed when its base branch was deleted), #98, #99, #100 (replaced #91-#95 after a rebase on main without force-push); a Windows-only test fixture fix (JSON-escaped root) in #101. Released in 1.11.0.
