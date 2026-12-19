# Unlock dialog once: end-to-end battery

Goal: prove with the published release binaries, end to end, that v1.15.2 opens exactly one unlock
dialog per vault home however many processes (agent MCP servers and terminal commands) need the key,
in every case of the feature (odd/tasks/unlock-dialog-once.md), and that older releases (v1.15.1,
v1.14.1) open one dialog per process (the user's report of 4 dialogs).

## T1. `e2e/unlock-once-test.sh` + `e2e/unlock-once/`

Docker battery like `e2e/upgrade-test.sh`: one throwaway container per release under test, nothing
mounted from the host, no access to the host's vault, Windows desktop or `powershell.exe`, so no
real dialog can ever open. Inside: install the release with its own `install.sh` (checksum checked),
a throwaway passphrase vault, and a fake GUI dialog program (a fake `zenity`, selected the way the
release selects zenity) that logs each dialog it shows (time, pid, kind; never the passphrase) and
answers per scenario (correct passphrase after a delay, cancel, never answer, wrong passphrase,
wait for a release file). Real separate processes: `qbit-vault mcp` servers driven over stdio
JSON-RPC (reuse e2e/mcpclient or e2e/upgrade/mcpsmoke.py) calling a tool that needs the key, and
terminal commands (`unlock`, `get`/`list`/`exec`, whichever needs the key).

Cases (each asserts the number of dialogs shown, every caller's outcome and exit code, and that
nothing hangs, with bounded timeouts):
- C1 4 MCP servers at once, user answers: 1 dialog, all 4 calls succeed.
- C2 mixed: 2 MCP + 2 commands + `unlock` at once: 1 dialog; terminal waiters print
  `an unlock dialog is already open; answer it`; `unlock` exits 0 with `vault unlocked until`.
- C3 already unlocked (cache valid): 0 dialogs. After `lock`, C1 again: 1 dialog.
- C4 agent dialog cancelled with agent waiters: 1 dialog; waiters get vault_locked with the
  60-second cooldown message; a new agent call within the cooldown opens no dialog; a terminal
  command does ask.
- C5 terminal `unlock` dialog cancelled with an agent waiter and a terminal waiter: 1 dialog; agent
  gets vault_locked `the unlock dialog that was open was cancelled or not answered`; terminal waiter
  `cancelled` exit 1.
- C6 dialog never answered, short QBIT_VAULT_PROMPT_TIMEOUT: waiters end within the bound; agent
  gets `the unlock dialog that was open was not answered in time`.
- C7 holder process SIGKILLed with its dialog open: the lock is released; one waiter opens the next
  dialog (2 dialogs total, sequential, never concurrent); nobody hangs.
- C8 wrong passphrase at the holder: the waiter asks for itself; ends unlocked.
- C9 a leftover `<home>/run/<id>.unlocking` (junk, 0644): never blocks; becomes 0600.
- C10 hygiene: the lock file is empty and 0600; the outcome stamp holds only a time; the passphrase
  appears in no file under the vault home, run dir, logs or transcripts; audit log has the expected
  entries; no process left behind.
- C11 the same C1 run against v1.15.1 and v1.14.1: expect 4 dialogs (reported, not a failure:
  it documents the old behavior).
Never concurrent dialogs in v1.15.2 in any case (the fake logs open/close times; assert no overlap).

Done when: `bash e2e/unlock-once-test.sh` passes every case for v1.15.2, reports the old-release
counts, and docs/TESTING.md lists it in Tier 2.

## Log

- L1. T1 built: `e2e/unlock-once-test.sh` (driver, one container per release, the pattern of `e2e/upgrade-test.sh`) and
  `e2e/unlock-once/` (Dockerfile, `scenario.sh`, `fakezenity.py`, `mcpcall.py`, `termcall.py`); docs/TESTING.md Tier 2 item 12.
- L2. Fake zenity: installed at `/usr/local/bin/zenity` (a place the release searches), selected by `DISPLAY` with no
  `QBIT_VAULT_PROMPT`. Its log (µs times, pid, parent pid) is how the battery counts dialogs, tells who opened one and asserts no
  overlap. The release's prompt timeout kills the dialog's process group with SIGKILL, which no program can log, so a detached
  monitor logs `killed` (the log is read after a short wait for it). Before every dialog-triggering step the scenario asserts
  `doctor` reports `ok prompt zenity` and aborts otherwise; only `init` and `set` name the backend.
- L3. Run (v1.15.2 `e130ba1`): 385 passed, 0 failed, four runs in a row (one more run in a different order of the C2 variants
  while it was built). v1.15.1 and v1.14.1, C11 only: both open 4 dialogs for 4 concurrent MCP servers, all four open at once
  (the user's report); every call still succeeds because the fake answers each. Negative control: the whole battery on v1.15.1
  fails 129 checks, so the checks separate a release with the gate from one without it.
- L4. No finding on v1.15.2: every case behaves as odd/tasks/unlock-dialog-once.md S1-S4 and docs/CLI.md say. Observations, not
  failures: (a) the lock file keeps whatever a leftover held, the product only fixes its mode (C9; it never writes to it, and a
  file it created is empty); (b) in C4 and C8 the caller whose own dialog was cancelled, or answered wrongly, gets the plain
  `vault is locked` refusal and only the callers that waited get the cooldown message; (c) C7 closes the SIGKILLed holder's
  dialog itself, as a real orphaned dialog would stay on screen (not covered); (d) the audit holds one `unlock` per dialog that
  was answered for an agent and one `refusal` per declined agent call, none per waiter that proceeded.
- L5. Not covered: Windows and macOS dialogs, OS-keychain mode, a platform with no unlock cache, a real orphaned dialog.
- L6. Review advisories applied (native review of 5110d17 approved). R3-001: from C2 on every case begins by asserting that
  `<run>/<id>.unlocking` exists, is empty, 0600 and has the inode recorded when C1 created it (so also before C9 overwrites it).
  R3-002: C7 no longer kills the holder's dialog: the zenity child stays open as an orphan, a waiter must take the lock and open
  the next dialog while it is alive (checked in /proc), then the test cleans it up; that single overlap is asserted exactly
  (dlg_check takes the expected overlap). R3-003: mcpcall's eof branch waits 10 s for the server to exit, else kills it and the
  state is `eof-no-exit` (a failed check). R3-004: the driver records each `docker run` exit code; a run passes only with exit 0
  and `N passed, 0 failed` (the summary prints the exit code). R2-002: C4's sub-steps set CASE to C4b/C4c/C4d. R2-003: the wrong
  passphrase is `QBV_FAKE_WRONG_PASSPHRASE`, set once in the Dockerfile and read by fakezenity.py and the leak scan (required, no
  default). R2-004: `next_action` is now `consume_next_action` with a docstring saying it pops the queue. R2-005: TESTING.md
  item 12 has one sub-bullet per case.
- L7. Re-run: v1.15.2 411 passed, 0 failed (docker run exit 0, twice); v1.15.1 and v1.14.1 C11: 4 dialogs for 4 processes each,
  15 passed, 0 failed.
