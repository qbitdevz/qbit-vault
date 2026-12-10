# Feature: stop asking the user to store credentials they already gave

Status: approved 2026-12-09 ("Plan completo"). Branch feat/repeat-requests.
Problem: agents ask the user to store a credential again. Evidence from the maintainer's vault: the agent asked for
`TEC5_DEV_DOKPLOY_URL`/`_API_KEY` (names from the tec5-infra skill) while `DOKPLOY_URL`/`DOKPLOY_API_KEY` were stored,
so the vault opened the SAVE form; `internal` refusals carry no op or cause, so they cannot be diagnosed.

## Specs

- S1. SAVE dialog shows similar stored names. When `secret_request` opens the form for names that do not resolve from
  the cwd, each such name lists the stored names visible from the cwd (global layer and this repository's layer only,
  never another project's) that look similar: compared case-insensitively on `_`-separated tokens, two names are
  similar when one name's tokens are a suffix of the other's (`DOKPLOY_URL` and `TEC5_DEV_DOKPLOY_URL`) or both end
  with the same two tokens (`DEV_DOKPLOY_URL` and `PROD_DOKPLOY_URL`); a name is never similar to itself; at most 3
  per name, sorted. The form adds one line per name that has any, exactly:
  EN `Already stored with a similar name: DOKPLOY_URL (global). If it is the same credential, cancel and tell the agent to use that name.`
  ES `Ya guardado con un nombre parecido: DOKPLOY_URL (global). Si es la misma credencial, cancelá y decile al agente que use ese nombre.`
  (several names joined with `, `, each with its layer label as `list` shows it). No line when there is none: the
  form is byte-identical to today's.
- S2. The agent learns it. When that form is cancelled or declined, the `user_declined` refusal message ends with
  `; similar stored names: DOKPLOY_URL, DOKPLOY_API_KEY` (names only, sorted, deduplicated). Without similar names the
  refusal is unchanged.
- S3. Skill (internal/hosts/skill/SKILL.md): before `secret_request`, call `secret_list` and reuse a stored name for
  the same credential even when another skill or document suggests a different name; if unsure, ask the user which
  stored name to use. After `internal` or `vault_locked`, call `secret_list` before asking the user to store anything:
  a failed or cancelled call never removes a stored value. On a `user_declined` that names similar stored names, ask
  the user whether to use them.
- S4. Diagnosis. Every refusal audit record carries the operation in `detail` as `op: <op>` (request, list, exec,
  check, manage, grant, ...), and an `internal` refusal also its cause: `op: request; cause: cancelled` with cause one
  of `cancelled` (the call ended before the user answered), `no_dialog`, `busy`, `error`. Never a value or a path.
- S5. Typed input is not lost. When the caller cancels `secret_request` while its SAVE form is open, the form stays
  open; if the user submits it, the values are stored (no grant is created) and audited as `capture` with detail
  `stored after the call ended`; the next call finds them. If the user cancels, nothing is stored. The call's own
  answer stays the existing cancelled `internal` refusal.
- S6. Unchanged: names that resolve get the permission grid as today; no value ever reaches the agent; leak battery
  covers the new dialog line, refusal text and audit detail.

- S7. Naming convention, `docs/NAMING.md` (linked from README, SKILL.md and CLI.md `set`): names are UPPER_SNAKE
  (`A-Z`, `0-9`, `_`). When a program reads a fixed variable, use that name (`GITHUB_TOKEN`, `AWS_ACCESS_KEY_ID`).
  Otherwise `SERVICE_INSTANCE_DATA`: the service first, then the instance only when there is more than one (an
  environment, organization or host written as one token: `DOKPLOY_TEC5DEV_URL`, `SSH_TEC5DEV_USER`), then the data
  from this list: `URL`, `HOST`, `PORT`, `USER`, `PASSWORD`, `TOKEN`, `API_KEY`, `KEY`, `SECRET`, `ID`, `EMAIL`.
  Every secret gets a description naming the service, the instance and the account (`Dokploy tec5 dev: API key of
  user deploy`). Examples include the maintainer's Dokploy and SSH cases.
- S8. Skill: build new names with S7 and always send a description in `secret_request`; S3 still wins (reuse a
  stored name before inventing one).
- S9. Save warning. The SAVE form adds one line per new name that is not UPPER_SNAKE with at least two tokens, exactly
  EN `This name does not follow the naming convention (SERVICE_INSTANCE_DATA, see docs/NAMING.md).`
  ES `Este nombre no sigue la convención de nombres (SERVICIO_INSTANCIA_DATO, ver docs/NAMING.md).`
  and `set` prints the EN line on stderr as `warning: …`; it never blocks. No line for a conforming name.
- S10. `qbit-vault rename OLD NEW [--global|--project] [--yes]`: user-only (pre-bash hook denies it; no MCP tool),
  renames a record in its layer keeping value, metadata, previous value and aliases; its grants are dropped (they
  are bound to the name) and the JSON carries `grants_dropped`; NEW must be a valid name not used by a secret or
  alias in that layer (`NEW already exists in <layer>`); asks `Rename OLD to NEW in <layer>? Its permissions end.`
  unless `--yes`; audited `rename` with detail `OLD -> NEW`; syncs as a change of the record; one locked write.
- S11. Aliases. `qbit-vault alias NAME ALIAS [--global|--project]` and `qbit-vault unalias ALIAS`: user-only. An
  alias is another name of one record in the same layer; it cannot equal a secret or alias name in that layer, and
  the name rules for injected variables apply to it. Everywhere a name is accepted (`secret_request`, `secret_exec`,
  `secret_check`, `list` resolve, `exec --secret`), an alias resolves to its record; `exec` injects the value under
  the name the caller asked for (the alias). Grants belong to the record, so a grant given through the alias or the
  name covers both. `list` and `describe` show a record's aliases; `rm` removes them; `rename` keeps them; export,
  import and sync carry them. Audit records name what the caller asked for and the record name.
- S12. MCP results of next-step refusals are not errors. A tool result whose broker answer is a refusal of type
  `grant_required` or `unknown_secret` carries `isError: false` (the text is unchanged: `ok:false` with the typed
  refusal and its hint); every other refusal, an invalid request and a panic keep `isError: true`. CONTRACT.md says so
  in the MCP section, with a capability row `next_step_not_error: 1`, so hosts stop showing these as failures.

## Tasks

| ID | Title | Specs | Route | Risk | Commit |
| --- | --- | --- | --- | --- | --- |
| T1 | Similar names in the SAVE form and the declined refusal, EN/ES, docs | S1, S2, S6 | worker | 2 | 752ad2d |
| T2 | Skill rules | S3 | inline | 3 | c3279ea |
| T3 | Refusal op/cause in the audit | S4 | worker | none | aa68f90 |
| T4 | Keep the SAVE form alive after a cancelled call | S5, S6 | worker | 1, 2 | 7e1336d |
| T5 | NAMING.md + skill convention rules | S7, S8 | inline | 3 | |
| T6 | `rename` command | S10 | worker | 1, 3 | |
| T7 | Save warning for non-conforming names | S9 | worker | none | |
| T8 | Aliases (vault body, resolve, exec name, list/describe, rm/rename, export/import/sync) | S11 | worker | 1, 2, 3 | |
| T9 | MCP isError false for grant_required and unknown_secret | S12 | worker | 3 | |
| T11 | Follow-ups of the native reviews (ambiguous project alias, similar names per layer, retry loop, rename grants step, MCP next-step set, skill, test sleep, set warning order, import clash origin, comments) | S1, S5, S10, S11, S12 | worker | 2 | 22383d9..9661f73 |
| T12 | Stabilization (flaky TestMCPOneDialogAtATime, paused by-name lookups, manage cooldown, two tests) | S5, S11 | worker | 1 | 1f3503d..864953d |

## Log

- L1. User (Spanish, verbatim): "algo que note y no puedo solucionar hace rato es que el agente se olvida y me vuelve a pedir para guardar en el vault credenciales que en su momento ya les pase. no se si es error del agente o del vault" and "es como que nunca le hubiese pasado. me vuelve a pedir para almacenarla. me paso con dokploy dev y credenciales ssh que ya se los habia pasado". Chosen: "Plan completo (recomendado)".
- L2. Evidence (audit, names only): vault created 2026-12-06 22:10; no SSH name ever stored in it; DOKPLOY_* stored 12-09 08:27, TEC5_DEV_DOKPLOY_* asked and stored 19:32; `internal` refusals at 12-07 23:12 (x3), 12-09 17:13, 19:29 without op. Claude Code has no per-request timer for stdio MCP servers, so the "longer timeout" option was dropped.
- L3. 2026-12-09. T1 752ad2d (similar names sorted; a one-token stored name such as `URL` counts as a suffix), T3 aa68f90 (no_dialog detected by message until a dedicated hint exists), T2 c3279ea inline.
- L4. 2026-12-09. User: "ok, lo de la mejora de los nombres de las variables me parece genial, deberia seguir una norma, criterio o convencion para evitar que el agente no encuentre o duplique credenciales. ya que que te vuelva a pedir credenciales o secretos que ya le pasaste es muy tedioso". Answers: format "SERVICIO_INSTANCIA_DATO (recomendado)"; enforcement "Regla en la skill, Aviso del vault al guardar, Alias de nombres, Documento de convención"; migration "Te paso los comandos y vos renombrás"; rename "Sí: `rename VIEJO NUEVO` (recomendado)"; alias injection "Con el nombre pedido (recomendado)"; Dokploy same instance: "No sé" — secret_check: DOKPLOY_URL (19 chars) and TEC5_DEV_DOKPLOY_URL (15) differ, API keys differ: two instances.
- L5. 2026-12-09. User (screenshot of a red "Failed" secret_check result with grant_required): "esto tambien quiero que lo soluciones, cada vez que ejecuta tira ese failed". Chosen: "Los que indican el próximo paso (recomendado)".
- L6. 2026-12-09. Independent verifier on T1-T4: S1, S2, S4, S6 met. S5 BLOCKER: request.go checks which names exist before taking the dialog turn, so a retry sent while a detached form is open opens a second SAVE form and then fails with internal 'changed while it was being asked'; fix by re-resolving after the turn. Latent hang: a failure building the detached backend (request.go ~279) returns without det.done(), so mcp never exits. Advisories: CLI (by user) refusals have no op; a failed detached store drops input silently; signals during shutdown are swallowed. Fix as T4b after T7 (same file).
- L7. 2026-12-09. User: "si son 2 instancias distintas dejala, porque hoy tec5 tiene 2 dokploy prod y dev. tambien yo tengo el mio qbitdev". Decision: no migration of the stored Dokploy names; three instances exist (tec5 prod, tec5 dev, qbitdev).
- L8. 2026-12-09. Independent verifier on T4b, T6, T7, T9 (a31e8b0): S5, S9, S10, S12 met. Blocker fixed in the next commit: e2e/hosts and e2e/install `refused()` required isError true for grant_required. Defect to fix after T8 (rename.go is in T8's surface): rename regenerates the record id and loses usage.enc last-use history; copy the usage entry. Advisories: rename question says 'all projects' where output says 'global' and is English-only (q.rename catalog); CLI.md does not document the set naming warning.
- L9. 2026-12-09. Independent verifier on T8 (0f1509a): S11 mostly met. Blockers handed to T10: B1 import --from-export accepts an alias (and a name) on the startup-env list (LD_PRELOAD, PATH); B2 mv reports the wrong name/message on an alias clash and ignores --yes; B3 exec does not strip aliases from the inherited environment (THREAT_MODEL L6). Unmet: request's grant/prompt audit lacks the record name. Advisories: the permission dialog names only the alias (show `ALIAS (NAME)`); broker list shows a global alias shadowed by a project secret without saying so.
- L10. 2026-12-10. Re-verifier on T10 (f26254e): B1, B2, B3, L8 and L9 items fixed. New blocker fixed inline: `revoke NAME` without a layer flag widened the record's other names to every layer, ending the grants of an unrelated record that shares a name in another layer (`sameRecordNames` now returns each name with its record's layer). Regression tests added for it and for the broker exec scrubbing aliases of every layer. Advisories kept for the stabilization pass: a request declined by alias cools down only the alias; `manage move` into an alias clash asks first then fails internal; `mv ALIAS` out of a paused layer and `rename ALIAS` say 'not stored' instead of paused/alias.
- L11. 2026-12-10. T11, follow-up of the native reviews, one commit per item group (22383d9..9661f73). (1) Security: a project-layer alias claimed by two records (unmerged body) stopped the lookup with `ErrNotFound` instead of falling through to a global secret of that name (`vault.lookupCount` tells 0 from 2+ claims); exec refuses, nothing injected; test seam `vault.SetAliasesForTesting`. (2) The similar-names line lists a name kept in both layers once per layer (global first); the declined refusal still names it once. (3) `storeAfterCall` retries through `putMissingRetrying`, which stops with the error when the ExistsError names nothing it can drop (cannot spin) and audits the failed store. (4) `rename` whose grants step fails after the vault write: `vault.GrantsStepError`; the command still audits `rename` and pushes, and exits 1 with `renamed OLD to NEW (<layer>), but ending the permissions of OLD failed; they are inert and cannot apply to NEW` (no cause text). (5) `mcp.nextStepRefusals` is the one list of next-step refusals; the test table derives from it. (6) SKILL.md step 2: the naming rule is a sub-bullet. (7) The 300ms sleep of the retry test is `prompt.DialogsWaiting` (calls queued in AcquireDialog); with the re-resolve after the turn removed the test fails. (8) `set` prints the naming warning after the grant step and the store, so a refused set prints no warning. (9) `ExistsError.InVault`: import says `NAME clashes with another name or alias already in the vault, not with the export; nothing was imported` when the clash predates the file. (10) Comments (internalCause, form.go, STORAGE.md refusal detail order, refusal_audit_test, similarTokens). Observed, not touched: `TestMCPOneDialogAtATime` fails about 1 run in 8 on the base commit 88b21bb too (the cancelled waiting call is stored: race between the cancellation and the detach), to fix in the stabilization pass; `internal/prompt` TestSelect fails under WSL.
- L12. 2026-12-10. T12, stabilization (1f3503d..864953d). (1) `TestMCPOneDialogAtATime` flake (19 of 200 runs failed before, 0 of 700 after): `prompt.AcquireDialog` selected between taking the free turn and `ctx.Done()`; with both ready Go picks at random, so a call cancelled while it waited won the turn as the holder released it, opened its SAVE form and handed it off to the detached store (S5: stored although cancelled). It now refuses an ended context before and after taking the turn (unit test with an ended context and a free turn, 300 rounds), and `Request` re-checks the call after the turn, before any form opens. (2) `findAsked` no longer tries `findEntry` first: a by-name lookup with a layer flag in a paused layer now gets the paused refusal as without the flag (`describe`, `edit`). `rm` and `manage remove` keep their documented allowance (`accept-origin`: removing only narrows access) through `findAskedToRemove`, which falls through to the alias lookup only on an unknown name and returns any other error. (3) `manage` starts the second cooldown only when the name asked is an alias. (4) Tests: `mv ALIAS --to project`; the merge that drops an alias is exercised in `remote sync` with `--json` before and after the command (the old test merged inside the alias command) and asserts the alias is gone.
- L13. 2026-12-10. T12 (e2e), final Docker verification of abef353. Baseline origin/main (a3eef30): `e2e/hosts-test.sh` failed (the `hosts-scenario` file is stored 100644 and the image's plain COPY kept it non-executable); after only that fix the hosts battery fails 2 of 162 at the baseline too (Codex pre-write patch built with a literal `\n`, which pre-write has scanned line by line since d5832d3; the scope question reworded by 5631041); `e2e/install-test.sh` 96 passed, 2 failed at the baseline (`4.1` expected "healthy" as the last output line, but init prints the Pi extension line and the restart notice after the doctor report; `4.4` expected 4 hooks, there are 5 since pre-write). Caused by this branch: `6.3` and `6.7` (and the same `refused()` in the hosts scenario): the MCP SDK omits `isError` when false, so `.result.isError == false` read null; now `(.result.isError // false)`. No product bug found: doctor is healthy after init and the hook set is as designed. One commit per cause (50a535d, acbc9ed, 191f58f, e74ad8a, 07f6f2e); failing `has` and hook-count checks now print what they found. Final counts on the last HEAD: see the report of the pass (sync 104/104, hosts 162/162, install 99/99).
