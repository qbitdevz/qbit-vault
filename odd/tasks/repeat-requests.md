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

## Tasks

| ID | Title | Specs | Route | Risk | Commit |
| --- | --- | --- | --- | --- | --- |
| T1 | Similar names in the SAVE form and the declined refusal, EN/ES, docs | S1, S2, S6 | worker | 2 | 752ad2d |
| T2 | Skill rules | S3 | inline | 3 | c3279ea |
| T3 | Refusal op/cause in the audit | S4 | worker | none | aa68f90 |
| T4 | Keep the SAVE form alive after a cancelled call | S5, S6 | worker | 1, 2 | |

## Log

- L1. User (Spanish, verbatim): "algo que note y no puedo solucionar hace rato es que el agente se olvida y me vuelve a pedir para guardar en el vault credenciales que en su momento ya les pase. no se si es error del agente o del vault" and "es como que nunca le hubiese pasado. me vuelve a pedir para almacenarla. me paso con dokploy dev y credenciales ssh que ya se los habia pasado". Chosen: "Plan completo (recomendado)".
- L2. Evidence (audit, names only): vault created 2026-12-06 22:10; no SSH name ever stored in it; DOKPLOY_* stored 12-09 08:27, TEC5_DEV_DOKPLOY_* asked and stored 19:32; `internal` refusals at 12-07 23:12 (x3), 12-09 17:13, 19:29 without op. Claude Code has no per-request timer for stdio MCP servers, so the "longer timeout" option was dropped.
- L3. 2026-12-09. T1 752ad2d (similar names sorted; a one-token stored name such as `URL` counts as a suffix), T3 aa68f90 (no_dialog detected by message until a dedicated hint exists), T2 c3279ea inline.
