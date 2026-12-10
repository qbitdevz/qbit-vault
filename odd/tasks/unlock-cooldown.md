# Feature: a cancelled unlock dialog does not reopen in a loop

Status: approved 2026-12-10, ships with v1.13.0. Branch feat/unlock-cooldown.
Problem: with several agent sessions (each its own `qbit-vault mcp` process) or calls in a row, cancelling the
vault unlock dialog makes the next call open another one at once; the user saw 10+ dialogs in a row.

## Specs

- S1. When the user cancels (or lets time out) the vault unlock dialog an agent call opened, every agent call that
  would open that dialog in the next 60 seconds, from any qbit-vault process of the same user and vault home, gets
  the `vault_locked` refusal without a dialog, message
  `the user cancelled the unlock dialog; it will not open again for 60 seconds. Ask the user before retrying.`
  The refusal is a next-step refusal like the other vault_locked ones (not flagged as a tool error where those are not).
- S2. The marker lives in the owner-only run dir of the vault home (`<home>/run`), shared by every process of that
  home whatever its runtime dir (L3), holds only a timestamp, is written atomically, and never holds a passphrase, name or value. A stale
  or unreadable marker counts as absent. A successful unlock by any path (dialog, terminal, `unlock` command) removes it.
- S3. Calls already waiting for the dialog turn when the first dialog is cancelled get the S1 refusal instead of
  opening a new dialog (the check happens after taking the turn).
- S4. Commands the user runs at a terminal are never held back by the marker; only agent-opened dialogs are.
- S5. Docs: docs/CLI.md (or wherever unlock dialogs are described), docs/AGENT_INTEGRATIONS.md, contracts CONTRACT.md
  if the vault_locked message list is enumerated there, SKILL.md rule (on this refusal stop and ask the user; never
  retry in a loop), CHANGELOG [Unreleased] `### Fixed`, EN/ES catalog for the message if refusal messages are
  translated.

## Tasks

| ID | Title | Specs | Route | Risk | Commit |
| --- | --- | --- | --- | --- | --- |
| T1 | Cross-process cooldown after a cancelled unlock dialog, tests, docs | S1-S5 | worker | 4 | 8236e1c (marker, hint, contract), 24117c8 (agent path, tests, docs), 0f09daf (skill, storage, changelog), 1df4bd5 (marker shared across runtime dirs, L3) |

## Log

- L1. User (Spanish, verbatim, with a screenshot of the "Unlock the vault" dialog): "me esta pidiendo mas de 10 veces y esta en bucle parece". The loop came from test probes, but the product reopens the dialog on every agent call after a cancel; fix approved as part of "asegurate que todo esto quede solucionado de una vez por favor".
- L2. T1 built. The marker is `<vault id>.cancelled` in the unlock cache's directory (or `<home>/run`), written by `agentPassphrase` after the dialog turn when an agent dialog is cancelled or times out, read after taking the turn (S3), cleared by `keychain.Unlock` and `Refresh`. The refusal is returned by the passphrase source as a typed `vault_locked` (so request and manage get it too; their first cancel stays `user_declined`), with a new hint. Over MCP every `vault_locked` is a tool error; the cooldown one is no different (spec S1 "where those are not": they are). `hints_test.go` and two tests of `agentunlock_test.go` moved the injectable clock a minute, since they cancel twice in a row on one vault.
- L3. Independent verifier: a process with XDG_RUNTIME_DIR cancelled and one without it opened a second dialog within 60 s (the marker was written only in the runtime dir), and an unlock in the process without it left the other held back. Fix: the marker is always `<home>/run/<vault id>.cancelled` (old cache-dir markers are still read and removed); pinned by TestCooldownIsSharedWhateverTheRuntimeDir.
- L4. Native review advisory: a marker that cannot be written fails open (no cooldown, nothing else breaks); pinned by TestCooldownMarkerWriteFailureFailsOpen.
