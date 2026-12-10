# Feature: identifiers stored as secrets block ordinary prompts (issue #109)

Status: approved 2026-12-10. Branch fix/identifier-entries.
Problem: a short identifier stored as kind `secret` (`SSH_USER`, an everyday word) blocks prompts and subagent
reports that use the word on its own; the block message says a command printed the value, and the user cannot see
which entries are `secret` versus `text`, so cannot fix them with `edit --kind text`.

## Specs

- S1. Kind is visible. `describe NAME` prints a `kind` line (`secret` or `text`; an empty stored kind shows
  `secret`) and `describe --json` carries `"kind"`; `list` human output marks `text` entries with `(text)` after the
  name, and `list --json` carries `"kind"` on every secret. Additive fields only; nothing else in those outputs
  changes.
- S2. Block message. The user-prompt block keeps its first sentence (`This message contains the value of …, so
  qbit-vault blocked it.`). When every matched entry looks like an identifier (S4) the advice is, exactly:
  `If NAME is not secret (a user name, URL, email or ID), run 'qbit-vault edit NAME --kind text' in your own terminal; text entries are not checked in prompts but are still redacted in command output. If it is secret, it reached this message from a paste, a command output or another agent's report: refer to it by name and run commands through qbit-vault (secret_exec).`
  with NAME the matched name (several: the first, and the sentence says `these entries`). Otherwise the advice is:
  `If you typed or pasted it, store it with 'qbit-vault set NAME' in your own terminal and refer to it by name. If it came from a command output or another agent's report, run the command through qbit-vault (secret_exec), which redacts its output. If NAME is not secret (a user name, URL, email or ID), 'qbit-vault edit NAME --kind text' stops this check for it.`
  Shape-based blocks keep today's advice. Never a value in the message.
- S3. Doctor. An informational check `identifiers` (always `ok`, never changes the exit code) lists the `secret` entries
  that look like identifiers (S4), by name and layer, sorted, at most 10 then `and N more`, followed by
  `; if one is not secret, run 'qbit-vault edit NAME --kind text'`; `none` when there are none. It runs only when the
  vault opened without a prompt (like `unused`). `doctor --json` carries the same check.
- S4. Looks like an identifier: kind `secret` (or empty) and either the name's last `_` token is one of `USER`,
  `USERNAME`, `LOGIN`, `EMAIL`, `EMAILS`, `URL`, `URI`, `HOST`, `HOSTNAME`, `DOMAIN`, `PORT`, `ID`, `ACCOUNT`,
  `REGION`, `ENDPOINT`, or its value is shorter than 8 bytes; and (T6, L6) no `_` token of the name is a credential
  word (`WEBHOOK`, `TOKEN`, `KEY`, `APIKEY`, `SECRET`, `PASS`, `PASSWORD`, `PASSWD`, `PWD`) and the value, where it is
  at hand, carries no credential: a URL with a password in its user info (read from the text, so a URL that does not
  parse, an opaque `jdbc:` URL or a scheme-less DSN `user:pw@tcp(host)/db` counts), a query, fragment or `key=value` connection-string parameter whose name
  contains `token`, `key`, `secret`, `sig`, `pass`, `pwd`, `auth` or `credential`, or a URL with a second line. The
  credential words include their plurals and `CREDENTIAL(S)` (L8). The value is only inspected in memory;
  never print or log a value.
- S5. Docs: docs/CLI.md (describe, list, doctor rows), docs/AGENT_INTEGRATIONS.md user-prompt row, SKILL.md block
  handling (tell the user the exact edit command), CHANGELOG [Unreleased] `### Changed`/`### Added`.

- S6. Default kind at creation. A new name whose last `_` token is in the S4 suffix list, with no credential word
  in it and, where the value is already known (`set --stdin`), no credential in the value (S4), is stored
  as `text` unless told otherwise; any other name stays `secret`. A requester's `kind: "text"` hint on a credential
  name preselects `secret` (T6, L6). In the `secret_request` SAVE form each new field shows a
  `Kind` choice (EN `Secret (blocked in prompts)` / `Not secret: user name, URL, email, ID (text)`; ES
  `Secreto (se bloquea en los prompts)` / `No secreto: usuario, URL, email, ID (text)`), preselected by that rule,
  editable by the user; an explicit `kind` field in the request is a hint that preselects too, never forces. `set`
  gains `--kind secret|text` (default by the same rule; the interactive set shows the same choice). Existing records
  never change kind by this rule.
- S7. `qbit-vault reclassify [--global|--project] [--yes]`: user-only (pre-bash hook denies it; no MCP tool). Lists the
  `secret` entries that look like identifiers (S4) in the layers visible from the cwd (or the one named), and for each
  asks `NAME (<layer>) looks like an identifier. Mark it as text (not checked in prompts, still redacted in output)? [y/N]`
  on the controlling terminal or the prompt backend (a native dialog may show them as one checklist). `--yes` marks
  all without asking. Each change is an `edit --kind text` (same audit detail `kind: secret -> text`), one locked
  write per run. Output: `marked N as text: A, B` or `nothing to reclassify`; `--json`
  `{"ok":true,"marked":[{"name","layer"}],"skipped":N}`. Never a value.
- S8. In the general block advice (S2), the `edit … --kind text` hint names the first identifier-like matched name;
  when none is identifier-like it says `NAME`.
- S9. The doctor `identifiers` detail and the reclassify question are translated (EN/ES catalogs), like `unused`.
- S10. Regression battery: the Docker sync battery (e2e/docker-test.sh) or a Go integration test that runs the real
  `hook user-prompt` binary path gets a case: a short common-word `SSH_USER` stored as `secret`, a subagent-style
  report mentioning the word alone is blocked with the identifier advice (`qbit-vault edit SSH_USER --kind text`);
  after `edit --kind text` the same report passes; a name created after S6 (`DB_USER`) is `text` from the start and
  never blocks.

## Tasks

| ID | Title | Specs | Route | Risk | Commit |
| --- | --- | --- | --- | --- | --- |
| T1 | Kind visible in describe/list + identifier rule + doctor check | S1, S3, S4, S5 | worker | none | f9d387b |
| T2 | Block message advice | S2, S4, S5 | worker | 3 | 1345ea0 |
| T3 | Default kind by name at creation (SAVE form choice, set --kind) | S6, S9 | worker | 2 | 9333485, d08c157 |
| T4 | reclassify command + identifier hint wording + i18n | S7, S8, S9 | worker | 2 | 1ec778f, 6b0d1d1, 42d675d |
| T5 | Regression battery case | S10 | worker | none | f51c470 |
| T6 | Credential names and credential-bearing values stay secret; agent text hint never preselects text for a credential name | S4, S6 | worker | 2 | f60ed11, c530683 |

## Log

- L1. User (Spanish, verbatim): "ahi estoy viendoi que todavia bloquea cuando encuentra palabras como ssh user y demas y le dije al otro agente de la otra pc quie abra un issue asi lo revisas". Issue #109 (v1.12.0): a subagent report using the user name as a word was blocked and lost; the advice blamed a command; `kind` is not shown in describe/list/doctor.
- L2. T1 (f9d387b) and T2 (1345ea0) done on fix/identifier-entries. `redact.IdentifierLike(name, len)` is the one S4 rule; the redactor keeps a per-name verdict (`LooksLikeIdentifier`, names and a bool only) that the user-prompt hook reads, so the hook source needed no change; doctor's `identifiers` check (`IdentifiersDetail`) uses the same function and reads value lengths only. Decisions: the doctor text is English only (the i18n catalogs were outside the allowed surfaces); in the non-identifier advice `set NAME` stays a literal placeholder and the `edit` command names the first matched name (sorted), even when mixed matches make that an entry that does not look like an identifier. The shape-based block keeps `BlockAdvice`. Existing exact-text tests updated (doctor/sync/init reports gain `identifiers`, describe/list JSON gain `kind`, block fixtures).
- L3. 2026-12-10. User: "a futuro no quiero seguir teniendo estos problemas". Answers: default kind "Automático por nombre, editable (recomendado)"; existing entries "Comando para reclasificar en bloque"; prevention "Sí, e2e con reportes de subagentes (recomendado)". Added S6-S10, T3-T5.
- L4. T3-T5 done on fix/identifier-entries. Decisions: (1) the Kind choice is its own question per new field (`Choose`, asked after the layer question and before the value, so the value box is visible only for `text`), not a control inside the native form: every backend, the terminal and the fakes answer it the same way, and a cancel is the usual decline. (2) The broker no longer turns an absent field `kind` into `secret`: empty is "no hint", `secret` and `text` both preselect and neither forces; `set` uses the same `defaultKind`/`askKind`. (3) `prompttest.Fake.Skip` lets tests of other behavior leave the Kind question unscripted (`answers` and `withBackend` set it; tests of the question clear it); `setSecret` pins `--kind secret` so older tests keep their meaning. (4) `vault.SetKinds` is the one locked write of `reclassify`; nothing is written until every question is answered, a paused layer is skipped (or refused when named), `<layer>` in the question is `global` or the project label as doctor shows it. (5) S8: in the general advice the `who` and the `edit` hint name the first identifier-like matched entry (`NAME` when none), singular. Not done: `import` and the TUI still store new names as `secret` (outside S6); docs/THREAT_MODEL.md R9, docs/REMOTE_SYNC.md and docs/TESTING.md list user-only commands or batteries and were outside the allowed surfaces; the Docker battery has no hook cases, so S10 is the Go integration test only.
- L5. Integrated on feat/v1.13-integration with feat/ssh-keygen (both build and pass together). Follow-ups: `import --from-file`/`--from-env` store a new name with the default kind by name and keep the kind of an existing one, asking nothing (S6); the TUI add form has no kind control and gets none: it hands over to `set`, which asks the Kind question preselected by the name, and the detail pane now has a `kind` line (`secret` or `text, not blocked`); `set --kind` that changes a stored entry's kind also records an `edit` audit event `kind: secret -> text`; the plural identifier advice agrees (`If they are secret, they reached … refer to them by name`); a test pins that `reclassify --yes` across layers is one snapshot. ssh-keygen keeps its explicit kinds (private `secret`, public `text`) whatever the name says; because the S4 name rule looks at the last token, a key named like `DEPLOY_HOST` would be offered by `reclassify` and `doctor`. Docs: THREAT_MODEL R9, REMOTE_SYNC push list, TESTING sections and STORAGE audit events updated. Pending with the user: the S6 suffix list for credential-bearing URLs.
- L6. 2026-12-10. Independent verifier: `set DATABASE_URL --stdin` with `postgres://admin:<pw>@…` (and SLACK_WEBHOOK_URL) became `text` with no question, so the prompt guard stopped blocking it (origin/main blocked it); an agent `kind:"text"` hint on API_KEY preselected text. User choice (verbatim): "Regla que mira nombre y valor (recomendado)" — "Queda `secret` si el nombre dice WEBHOOK, TOKEN, KEY, SECRET, PASS o PWD, o si la URL trae usuario:clave@ o parámetros como token=, key=, sig=. Si no, `text`. Y si el agente sugiere text para un nombre de credencial, el diálogo preselecciona secret." Opens T6; S4 and S6 are rewritten by T6.
- L7. T6 done inline as f60ed11 (8c5cb69 before the rebase) after three worker launches stalled before their first model event (bridge); RED: 5 new cli tests and the redact credential tests failed, then green with the full suite.
- L8. Independent verifier of T6: a credential URL that url.Parse rejects (`p#ss`, `p/ss`, `p%zz`, `p?w` in the password), an opaque `jdbc:mysql://u:pw@db`, a two-line value, a `#access_token=` fragment, libpq and ADO `password=` strings, and plural tokens (`SECRETS_URL`) were treated as identifiers. Fixed in redact.CredentialValue/credentialWords; pinned by TestCredentialValueOddURLsAndConnectionStrings and TestCredentialNamePlurals.
- L9. Native review of the follow-ups (R1-import-name-only-kind, CRITICAL): `import` defaulted new identifier names to `text` with no question, so a dotenv `DATABASE_URL` with a password left the prompt guard. Correction: import stores every new name as `secret` again (L4's decision; it asks no Kind question), `reclassify` handles identifiers afterwards; pinned by TestImportStoresNewNamesAsSecret.
- L10. Follow-ups of the native review advisories: `reclassify` sorts its candidates by name (S7 says so; it relied on the vault's list order), a paused project layer is skipped without a flag and refused with `--project` (pinned), interactive `set` refuses an impossible grant before the Kind question, and doc wording (the `kind` field is on every entry; the user-prompt advice sentences; `list --json` notes).
- L11. Last native review advisories: a scheme-less DSN with a password (`user:pw@tcp(host)/db`) is a credential (pinned by TestCredentialValueSchemelessDSN); the doctor docs no longer say only the length is read. Known and accepted: in interactive `set` and the SAVE form the Kind question comes before the value, so the value check applies to `set --stdin` only (S6); the user's explicit choice stands.
