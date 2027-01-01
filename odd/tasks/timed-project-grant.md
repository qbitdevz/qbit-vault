# Feature: a time-limited project permission (issue #177)

A project grant may carry an expiry: from the CLI (`grant NAME --scope project --ttl 12h`) and as a dialog answer
("12 hours: in this project") between `Once` and `Always: in this project`. It reverses the 2026 decision that removed
the 12-hour answer (`31cdf7d`); the maintainer approved it again on 2027-01-01 (L2). Branches `feat/timed-project-grant-cli`
(T1) and `feat/timed-project-grant-dialog` (T2, stacked on T1).

## Specs

- S1 Request (user, verbatim): "tambien revisa todas las issues de https://github.com/qbitdevz/qbit-vault/issues/177 y
  arreglalas... y cuando este resuelto y aplicado todo envia un mensaje agradeciendo y deseandoles un buen año nuevo".
  #177 is the only open issue.
- S2 Scope (user choice, verbatim): "C + A: comando y respuesta en el diálogo (Recomendado)". From the issue:
  - C: "CLI only. Allow `--ttl` with the project scope: `qbit-vault grant NAME --scope project --ttl 12h`. The dialog
    doesn't change."
  - A: "A time-limited project answer in the dialog (my preference). For example, `Today: in this project` or
    `12 hours: in this project`. It would be a project grant with an expiry, so it survives agent restarts and doesn't
    reach other repositories."
- S3 Constraints (issue, verbatim):
  - S3.1 "`Once` stays preselected, and only the user can choose the longer option."
  - S3.2 "Sensitive secrets remain limited to `Once`."
  - S3.3 "The grant has a maximum duration (`--ttl` already caps at 24h), isn't renewed by use, and can be revoked early."
  - S3.4 "The expiry is visible in `qbit-vault grants` and recorded in the audit log."
- S4 CLI (C). `qbit-vault grant NAME --scope project --ttl D` creates a project grant that expires after `D`, with the
  same bounds as the session scope (1m to 24h; outside them the existing invalid-TTL refusal). Without `--ttl` a project
  grant stays unlimited, as today. `--scope all_projects --ttl` stays refused with its current message; `--scope once --ttl` stays
  refused and its message now names both scopes ("--ttl applies to the session and project scopes only", L5). The confirmation question the user answers states the expiry (today it states only the scope). The
  approved TTL is bound to the prompt token for the project scope as it is for the session scope. An expired project
  grant covers nothing and is purged like any expired grant; use never moves `ExpiresAt`; `revoke` removes it early.
- S5 Replacement rule. `Add` keeps its key (name, layer, record, session, scope, root): the latest explicit user choice
  replaces the previous grant for that key, so a timed project grant replaces an unlimited one and the reverse. Pinned
  by a test and stated in `docs/CLI.md`.
- S6 Agent boundary. The broker wire does not change: `ttl_ms` stays session-only, so an agent cannot ask for a timed
  project grant or choose its length. No new scope token: the grant's scope is `project` with `expires_at` set.
- S7 Dialog (A). Wherever `Always: in this project` is offered today (inside a repository, non-sensitive secret), the
  dialog also offers, immediately before it, a fixed 12-hour project answer: English "12 hours: in this project",
  Spanish "12 horas (project): en este proyecto" (follow the catalog's existing duration formatting). Order: Once, 12
  hours project, Always project, Always all projects (when offered), Don't allow. Once stays preselected. Choosing it
  creates a project grant with `ExpiresAt = now + 12h`. Sensitive secrets and dialogs outside a repository are
  unchanged. Every front end (PowerShell, zenity, kdialog, osascript, prompt helper, terminal) and every place that
  maps an answer index to a scope offers it consistently. The duration is fixed: no "Today" (midnight and time zones
  make it ambiguous; a grant given at 23:50 would last ten minutes).
- S8 Delivery (user choice, verbatim): "Publicar completo (Recomendado)": PRs merged to `main`, release `v1.18.0`,
  then a comment on #177 thanking the reporter and wishing a happy new year.
- S9 Repository rules apply (`AGENTS.md`, `CONTRIBUTING.md`): tests first, PR of at most 400 changed lines,
  Conventional Commits, docs and the agent skill updated in the same PR when what they describe changes, AI assistance
  disclosed in the PR body, the contract schema untouched. Where `README.md`, `docs/CLI.md`, `docs/PRD.md`,
  `docs/THREAT_MODEL.md`, `contracts/secrets-broker/v1/CONTRACT.md` or `internal/hosts/skill/SKILL.md` say a project
  grant lasts until revoked or that `--ttl` is session-only, the text is corrected following the procedure
  `odd/tasks/all-projects-grant.md` used for spec changes; a byte pin that forbids it is reported, not bypassed.

Evidence (main `0c04456`): `ExpiresAt` exists and is enforced generically (`internal/grants/grants.go` `purge` :257,
`CheckAt` :408, `LookupAt` :441, `Active` :505; `covers` :339 does not check expiry); project and all_projects leave
it nil (:227-231); `Validate` refuses a TTL outside session (:192-193); CLI gate `internal/cli/grants.go:173-191`,
confirmation question :248-256, audit :306-308, `grantsTable` :686 (already shows EXPIRES and REMAINING); `bindTTL`
returns 0 outside session (`internal/grants/token.go:35-42`); broker `ttl_ms` `internal/broker/broker.go:492-494`;
dialog options `internal/cli/capture.go:97,121,131`, index-to-scope mapping in `internal/cli/manage.go:199-215`,
`requestgen.go:183-198`, `request.go:396-411`; labels `internal/prompt/i18n/catalog_cli_en.go:11-16` and `_es.go`;
the removed implementation: `git show 0cf6eb3`.

## Tasks

- [x] T1 [S3,S4,S5,S6,S9] CLI `--ttl` for the project scope, grant model, token binding, confirmation text, docs — route: writer — Risk: item 2 (permissions) — commit: fed9182, PR #178 (verifier pass, native review review-112aa2be60d929e9 approved)
- [x] T2 [S3,S6,S7,S9] Dialog answer "12 hours: in this project" in every front end and mapping, both locales, docs and skill — route: writer, after T1 — Risk: item 2 (permissions) — commit: f0b8411, PR #179 (verifier pass, native review review-c6fc190fbed06cec approved after one correction); regression tests and doc sentences from the verifier in the follow-up PR (branch `test/timed-project-grant-pins`)
- [x] T3 [S8] PRs merged, CHANGELOG, release `v1.18.0` published and signed by the workflow (the signature and the published archives were not checked locally, L12) — route: inline — Risk: item 5 (release) — commit: 1c3f7cc, PR #181 (merge be828b7), tag `v1.18.0`
- [x] T4 [S1,S8] Comment on #177 (thanks, happy new year) — route: inline — commit: n/a (issue comment 8282436232)

Checks: `gofmt -l .` (empty), `go vet ./...`, `go test ./...` (the `internal/cli` package takes about 11 minutes).
Forecast: about 450 authored lines (T1 about 170, T2 about 280); one PR per task.

## Log

- L1 (user, 2027-01-01): "tambien revisa todas las issues de https://github.com/qbitdevz/qbit-vault/issues/177 y arreglalas... y cuando este resuelto y aplicado todo envia un mensaje agradeciendo y deseandoles un buen año nuevo"
- L2 (user answers, 2027-01-01): scope "C + A: comando y respuesta en el diálogo (Recomendado)"; delivery "Publicar completo (Recomendado)". The user was told that A reverses `31cdf7d` and their note "eso de las 12hs no me convence" (`odd/tasks/backup-recovery.md` L4-L5) before answering.
- L3 (decision): B rejected: no user-only setting exists and a config file or environment variable is writable by the agent. D rejected: it recreates the restart loop `31cdf7d` removed and a session grant is not bound to one repository.
- L4 (evidence, not in scope): a clock wound back extends any absolute `ExpiresAt` (session grants too); a new repository at the same path inherits project grants, now bounded by the expiry when one is set.
- L5 (decision, T1): the once-scope refusal said "--ttl applies to the session scope only", false once project accepts a TTL; reworded to "--ttl applies to the session and project scopes only". The all_projects refusal is unchanged.
- L6 (evidence, T1): independent verifier mycwvd70: S3-S6 pass, no agent path creates or lengthens a timed project grant, token binding holds (1h as unlimited, 1h as 12h, unlimited as 12h, session or once token for project: all refused), no reader honours an expired grant; 9 of 11 deliberate breakages caught. Three low findings fixed in the same commit: `docs/THREAT_MODEL.md` R18 names the expiry, `docs/CLI.md` pronoun, and `internal/cli/grants_timed_edges_test.go` closes the two missed breakages (sensitive secret with a timed project grant; `LookupAt` at the expiry instant). Not verified: macOS, Windows, the native dialogs, the Docker e2e batteries.
- L7 (evidence, T1): native review review-112aa2be60d929e9 approved fed9182 (lenses risk, reliability) with one suggestion, R3-001: the `list` assertion in `internal/cli/grants_timed_edges_test.go:36-38` checks only that `grant` is non-nil; assert the `expires_at` value. Done in T2.
- L8 (decision, T2): the dialog answer is the in-process identifier `project_timed` (`answerTimedProject`), turned into scope `project` plus a 12h TTL by `answerGrant` before any grant, token, audit record or output; a missed mapping site fails closed in `grants.Validate`. The prompt-token flow needed two additions so a token issued for the timed answer can be redeemed: `prompt` output carries `"ttl":"12h"` for that answer, and `set` accepts `--ttl` only together with `--grant` and `--from-prompt-token` (the token is bound to that TTL). No consumer of `prompt` exists in the Pi extension. Follow-up: `assets/screenshots/permission-dialog.png` (README) still shows the three old answers; it is a capture of the real Windows dialog and needs the maintainer.
- L9 (evidence, T2): independent verifier mycxq8wr: S3, S6, S7 pass; every answer index in every dialog variant grants what its label says; `project_timed` never leaves the process and is refused as input; 20 of 23 deliberate breakages caught. F1 (medium): the 12-hour answer was preselected in `prompt --scopes project`. Native review review-c6fc190fbed06cec raised the same point as R3-001 (CRITICAL: it also broke a redemption valid before, `grant --scope project --from-prompt-token` without `--ttl`); corrected in f0b8411 (`scopeLabels` never defaults to the timed answer; the default of that menu stays `Always`), validator approved. F2 (stale doc sentences) and F3 (three uncaught breakages) are fixed in the follow-up PR. Advisory, left for later: R2-001 (`scopes` holds dialog answers, not scopes, at `internal/cli/request.go:438`), R2-002 (one helper for the offered answers), R2-003 to R2-005 (test readability).
- L10 (merge, 2027-01-01): PR #178 merged to `main` as bb1f6ed after CI passed on Linux, macOS and Windows.
- L11 (merge, 2027-01-01): PR #179 merged as 325bd71 (closes #177) and PR #180 as ce1a99d, both after CI passed on Linux, macOS and Windows. Release notes for v1.18.0 on branch `release/v1.18.0`.
- L12 (release, 2027-01-01): PR #181 merged as be828b7; annotated tag `v1.18.0` pushed on it. The `release` job built a draft with the archives; the `sign` job waits in the `release-signing` environment for the maintainer's approval (reviewer `qbitdevz`): it sat 55 minutes until the maintainer approved it, and the maintainer had not been told beforehand. Published 13:48 UTC as Latest with `checksums.txt` and `checksums.txt.minisig`; `qbit-vault update --check` on v1.17.3 reports `update available: v1.17.3 -> v1.18.0`. Not done here: installing it and checking the Minisign signature locally (`qbit-vault update`).
- L13 (2027-01-01): comment posted on #177 (thanks, what shipped, happy new year). Open follow-ups: the README screenshot `assets/screenshots/permission-dialog.png` (old three answers) and the advisory R2-001 to R2-005 of L9.
- L14 (evidence, 2027-01-01): the correction of L9 shipped without an independent verifier, so one ran on tag `v1.18.0` afterwards (myd1ws2u): pass on all five items. 396 dialog cases on `v1.17.3` and `v1.18.0`: the timed answer is never the default, no default is out of range, and with the timed entry removed the two tags give identical defaults, exit codes, token scopes, redemptions and grants; 18 agent-reachable inputs refused with the stores byte-identical; the contract schema blob is identical on both tags; `go test ./...` passes on the tag. Two low findings, fixed here: the `[1.18.0]` changelog said `Once` stays preselected without saying in the agent's dialogs (the `set` and `prompt` menus keep their previous defaults), and `docs/CLI.md` did not state the default of the `prompt` scope question. Added `internal/cli/scope_labels_test.go` (every scope combination). Not verified: macOS, Windows, the real native dialogs, the Docker batteries, the published archives and their Minisign signature.
- L15 (evidence, 2027-01-01): verifier myd23937 on this docs-and-test change: pass; 72 `prompt` runs and 20 `set` menus match the two corrected sentences. Its findings: the `prompt` default is the first entry of the menu, not of `--scopes` (reworded); `TestPromptScopeMenuDefaults` added. Open, for a later code PR: `scopeLabels(menu, answerTimedProject, true)` would return the timed answer, against its own comment; unreachable today because `grants.ParseScope` refuses the name. Fix: `ok && userChose && proposed != answerTimedProject` at `internal/cli/capture.go:178`, and add the timed answer to the proposed scopes of `TestScopeLabelsNeverDefaultToTheTimedAnswer`.
