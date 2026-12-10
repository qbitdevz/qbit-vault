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
  `REGION`, `ENDPOINT`, or its value is shorter than 8 bytes. The name rule needs no value; the length rule reads the
  length only. Never print or log a value.
- S5. Docs: docs/CLI.md (describe, list, doctor rows), docs/AGENT_INTEGRATIONS.md user-prompt row, SKILL.md block
  handling (tell the user the exact edit command), CHANGELOG [Unreleased] `### Changed`/`### Added`.

## Tasks

| ID | Title | Specs | Route | Risk | Commit |
| --- | --- | --- | --- | --- | --- |
| T1 | Kind visible in describe/list + identifier rule + doctor check | S1, S3, S4, S5 | worker | none | f9d387b |
| T2 | Block message advice | S2, S4, S5 | worker | 3 | 1345ea0 |

## Log

- L1. User (Spanish, verbatim): "ahi estoy viendoi que todavia bloquea cuando encuentra palabras como ssh user y demas y le dije al otro agente de la otra pc quie abra un issue asi lo revisas". Issue #109 (v1.12.0): a subagent report using the user name as a word was blocked and lost; the advice blamed a command; `kind` is not shown in describe/list/doctor.
- L2. T1 (f9d387b) and T2 (1345ea0) done on fix/identifier-entries. `redact.IdentifierLike(name, len)` is the one S4 rule; the redactor keeps a per-name verdict (`LooksLikeIdentifier`, names and a bool only) that the user-prompt hook reads, so the hook source needed no change; doctor's `identifiers` check (`IdentifiersDetail`) uses the same function and reads value lengths only. Decisions: the doctor text is English only (the i18n catalogs were outside the allowed surfaces); in the non-identifier advice `set NAME` stays a literal placeholder and the `edit` command names the first matched name (sorted), even when mixed matches make that an entry that does not look like an identifier. The shape-based block keeps `BlockAdvice`. Existing exact-text tests updated (doctor/sync/init reports gain `identifiers`, describe/list JSON gain `kind`, block fixtures).
