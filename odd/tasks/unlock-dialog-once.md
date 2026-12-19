# Feature: one unlock dialog per vault home, however many processes need the key

Status: approved 2026-12-19. Branch fix/unlock-dialog-once.
Problem: every agent session runs its own `qbit-vault mcp` process. While a passphrase-mode vault is locked, each
process that needs the key opened its own unlock dialog (plus CLI commands like `qbit-vault unlock`), and the extra
dialogs stayed open after the vault was unlocked. The cooldown (unlock-cooldown.md) only holds calls back after a
cancel; nothing coalesces dialogs that are open together. The in-process dialog turn (`prompt.AcquireDialog`) is
per process, so it cannot help across processes.

## Specs

- S1. At most one unlock dialog per vault home is open at a time, across processes. A process that needs the key
  while another process shows the unlock dialog opens none: it waits for that dialog's outcome, bounded by the
  prompt timeout (`QBIT_VAULT_PROMPT_TIMEOUT`, default 5 minutes), and then: the vault was unlocked → it proceeds
  with the cached key; the dialog was cancelled or the wait timed out → it gets the `vault_locked` refusal (an agent
  call: the cooldown refusal of unlock-cooldown S1, a terminal command: `cancelled`). The exclusion is a flock-style
  lock on `<home>/run/<vault-id>.unlocking`, which the OS releases when its holder dies, so a crashed or killed holder
  never blocks anyone. The file is empty, owner-only, never removed, and holds no passphrase.
- S2. It applies to agent calls (MCP, broker) and to every CLI command that would ask for the key. `qbit-vault unlock`
  (and any other command) run while a dialog is open prints `an unlock dialog is already open; answer it` on stderr,
  waits for it, and exits 0 when that dialog unlocked the vault (reporting the cached key's expiry), instead of
  opening a second dialog. `unlock` never trusts the cache, except to take the key of the dialog it waited for.
- S3. After a successful unlock by another process the waiting processes open no dialog. N concurrent callers
  (goroutines and separate processes) open exactly one dialog and all proceed after its one answer; on a cancel all
  of them get `vault_locked` and one dialog opened. Where the platform has no unlock cache (no memory-backed runtime
  dir) a waiter cannot take the key of the dialog it waited for: dialogs are then one at a time, not coalesced.
- S4. Nothing else changes: OS-keychain mode (no dialog) never touches the lock; the cooldown rules and marker are
  unchanged; no passphrase is written anywhere new; the audit log is unchanged (a waiting caller is audited for its
  own outcome as before); a lock that cannot be created fails open (the dialog opens as before).
- S5. Docs: docs/CLI.md (`unlock`), docs/STORAGE.md (run/ lock file), docs/THREAT_MODEL.md, CHANGELOG
  `[Unreleased]` `### Fixed`. The skill only if the agent-visible behavior changes (it does not).

## Tasks

| ID | Title | Specs | Route | Risk | Commit |
| --- | --- | --- | --- | --- | --- |
| T1 | flock primitive in internal/lockfile | S1 | worker | 3 | 5052d43 |
| T2 | keychain unlock gate, CLI wiring, tests, docs | S1-S5 | worker | 4 | 8ce7145 (gate), fc72ab1 (process tests), 53fdfc1 (CLI wiring), docs commit |

## Log

- L1. User (Spanish, verbatim): "revisa porque recien el vault me pidio desbloquearse como 4 veces.. no se porque".
- L2. Diagnosis: 4 `qbit-vault mcp` processes (one per agent session), prompt backend powershell (WSL), vault in
  `passphrase-file` mode. The audit showed vault_locked refusals from `cli` at 23:31 and 23:33 and an unlock by an
  agent at 23:35; the other dialogs stayed open after the unlock. Each process opened its own dialog.
- L3. Design: the gate lives in `keychain.Unlock` and `keychain.Refresh`, before the passphrase source is called, so
  every caller is covered and the agent's cooldown check (after the gate) sees a cancel that happened while it waited.
  The holder keeps the lock until the key is cached or the marker written; a waiter then re-reads the cache. A cancel
  is told from a crashed holder by the marker's content changing during the wait (no clock involved).
- L4. Existing test `TestUnlockCooldownWaitingCallsGetTheRefusal` counted calls waiting for the in-process dialog
  turn; they now wait at the gate first, so it also counts `keychain.DialogGateWaiting()`. Its checks are unchanged.
- L5. Known limit (S3): where there is no unlock cache (no memory-backed runtime dir) dialogs are serialised, not
  coalesced. A cancelled dialog of a terminal command writes no marker (cooldown rules unchanged), so an agent call
  that waited behind it opens its own dialog afterwards, one at a time.
- L6. Independent verifier (/tmp/qbv-unlock-fix.md). B1: a waiter treated the cooldown marker being REMOVED (every
  successful unlock removes it) as a cancel, so with no unlock cache a waiter behind an answered dialog got a false
  "cancelled"; now only a marker written or rewritten during the wait is a cancel (regression
  TestUnlockStaleMarkerNoCacheWaiterIsNotDeclined, RED before the fix). Item 1: `unlock` takes the cache after a wait
  only when its file changed during the wait. Item 2: `Stage` and `Staged` (rekey, remote key swap, finishRekey) ask
  under the same gate. Item 4: a wait that ends with the dialog still open is `ErrUnlockTimeout` (agent: `vault_locked`
  `the unlock dialog that was open was not answered in time`, with its own hint; terminal: the prompt timeout's
  outcome), not a cancel; the parent then documented that case in CONTRACT.md (bde41fb), where the text is now
  quoted. Item 5: with `Options.CanAsk` false the caller does not wait. Item 3 (no cache: dialogs
  serialised) stays documented in L5.
- L7. Native review advisories. (1) The marker, outcome and cache baselines are read BEFORE the first attempt on the
  lock (`baseline` in dialoglock.go), so a holder that finishes between that attempt and the wait is still seen (seam
  `afterBusy`; tests TestUnlockHolderCancelsBetweenTheFirstTryAndTheWait and the Refresh twin, RED before). (2) A
  cancel or timeout of ANY gated dialog, a terminal command's too, is left for the waiters as
  `<home>/run/<vault id>.unlock-outcome` (a time, written by the holder through `Options.Cancelled`, removed by a
  successful unlock; separate from the agent cooldown marker, whose rules are unchanged: a terminal's cancel still
  starts no cooldown). An agent waiter answers the documented cooldown `vault_locked`, a terminal waiter `cancelled`.
  Known wrinkle: after a TERMINAL cancel that message says the dialog will not open for 60 seconds, which only holds
  for the callers that waited. (3) No byte-pin or hash test of CONTRACT.md exists: the tests that read it
  (internal/refusal/refusal_test.go) check the refusal types, optional fields and hint rows by content, and they pass
  with bde41fb; nothing to update. (4) The process test no longer sleeps: the dialog stays open until the test has
  seen the dialog log and one notice per other process, then releases it through a file.
- L8. Second native review advisories (parent). The L7 wrinkle is fixed: an agent call that waited behind a dialog
  that a command at the terminal showed, and that was cancelled or timed out, now gets `vault_locked` with the message
  `the unlock dialog that was open was cancelled or not answered` and no 60-second promise (no cooldown starts then);
  the cooldown message stays for an agent dialog's cancel (the marker is active). CONTRACT.md documents the case
  (twenty-one hint cases). `TestUserGaveUp` covers the timeout branch of `userGaveUp` (cancel and timeout count,
  other failures do not); `TestUnlockCancelledAtTheTerminalDeclinesTheAgentThatWaited` asserts the new message and hint.
