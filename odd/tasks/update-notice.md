# Feature: tell the user a new version exists and update binary and extension together

Status: decisions taken 2026-12-26 (ask_user_question, L2). Branch feat/update-notice.
Problem: only the TUI checks for a new release (no cache: every check spends one of GitHub's 60 unauthenticated
requests per hour per IP); nothing in Gentle Shell or `doctor` says a new version exists; binary and Pi extension are
updated separately, and on 2026-12-26 the extension 0.2.6 with binary 1.15.2 withheld every tool output.

## Specs

- S1. User (verbatim): "algo que se podria implementar y que no genere friccion es el metodo de actualizacion
  automatica de vault, cuando saquemos una release o haya una version nueva al usuario directamente le aparezca para
  actualizar". Decisions (verbatim answers): apply → "Aviso + un clic para confirmar (Recomendado)"; where →
  "Gentle Shell (footer + /vault update)", "doctor y la TUI"; extension → "Sí, siempre juntos (Recomendado)".
- S2. Cached check. The latest release is asked from the releases API (`QBIT_VAULT_RELEASES_API` honored) at most
  once every 24 hours; the answer is kept in `<home>/update-check.json` (written atomically, owner-only, holds only
  `checked_at`, `latest` and the release URL; no secret, no vault data). A check that fails (offline, 403, timeout of
  5 s) is remembered as `checked_at` too, so a failing network is not retried for 1 hour. `QBIT_VAULT_NO_UPDATE_CHECK=1`
  turns every automatic check off (cache neither read for a notice nor refreshed); the explicit `qbit-vault update`
  and `update --check` always ask the API. A build that is not a release never shows a notice. The check never runs
  in `exec`, the MCP server, a hook or any tool the agent calls; it never touches the vault, grants or audit log.
- S3. `qbit-vault update --check --json [--cached]`: prints one JSON object
  `{"current":"v1.16.1","latest":"v1.16.2","update_available":true,"checked_at":"2026-12-26T10:00:00Z","url":"..."}`
  (`latest`, `checked_at` and `url` are absent when unknown; `update_available` false then). `--cached` answers from
  the cache and refreshes it only when stale (S2), with the 5 s timeout, never prompting; without `--cached` it asks
  the API like `update --check`. With `QBIT_VAULT_NO_UPDATE_CHECK=1`, `--cached` answers `update_available: false`
  without any network call. Exit 0 in every case that printed the object. The human `update --check` output is
  unchanged. Documented in docs/CLI.md.
- S4. `doctor` shows one line `update  update available <current> -> <latest> (qbit-vault update)` (warn, does not
  make the report unhealthy) when the cache (refreshed when stale, S2) knows a newer release; `ok update  up to date`
  otherwise; nothing with `QBIT_VAULT_NO_UPDATE_CHECK=1` or a non-release build. The TUI's open-time check uses the
  same cache (S2) instead of calling the API every time it opens.
- S5. `qbit-vault update` installs the matching Pi extension too. After the binary swap and the `sync` it already runs
  (S3.6 of odd/tasks/self-update.md), when the Pi host is registered it runs the new binary's extension install
  command (`gentle-shell -- install git:github.com/qbitdevz/qbit-vault@pi-v<ExtensionVersion of the new binary>` when
  `gentle-shell` is on PATH, else `pi install ...@pi-v...`), named in the same confirm dialog
  (`Update QBit Vault <current> to <latest> and its Pi extension?`; only the new binary knows its extension version,
  so it is read after the swap from `<new binary> --json version`, field `pi_extension`, and named in the result line
  `installed the Pi extension <v>`; never the old binary's version). A failure of that step does not
  fail the update: it prints `the Pi extension could not be installed; run: <exact command>`. With no Pi host
  registered the dialog and the behavior are unchanged. `QBIT_VAULT_NO_SYNC=1` also skips it. The output ends with
  `restart your agents so they load the new version`.
- S6. Gentle Shell / Pi extension: at session start the extension runs `qbit-vault update --check --json --cached`
  (with its own timeout; any failure shows nothing). When `update_available` is true the footer shows
  `🔐 qbit-vault <latest> available: /vault update` and one notify per session says the same; the existing outdated
  footer for a binary too old for the extension keeps priority. A new `/vault update` command runs `qbit-vault update`
  (its confirm dialog is the one click; the extension adds no dialog of its own) and reports its result; on success it
  tells the user to restart Gentle Shell. Nothing of this reaches the model (no tool result, no message to the agent).
- S7. Docs and tests: docs/CLI.md (update row, `--json --cached`, doctor check, env table), docs/INSTALL.md
  (§ Self-update), docs/GENTLE_SHELL_EXTENSION.md, docs/THREAT_MODEL.md (the extension install runs a host program
  that fetches a pinned tag from GitHub, only after the user's confirm), docs/PRD.md, CHANGELOG. Tests RED first with
  an httptest releases API: cache hit (no request), stale cache refresh, failed check remembered 1 h, opt-out makes no
  request, non-release build, JSON shape, doctor line, TUI uses the cache, update with and without Pi host (fake
  installer on PATH, failure prints the exact command). Pi: footer and one notify, priority of the outdated footer,
  `/vault update` success and failure, no output to the model.
- S8. Follow-ups (user, verbatim): "vamos con las 3 mejoras chicas asi ya cerramos completo".
  - S8.1 The hosts e2e battery asserts that its release-shaped binary reports `v0.0.1`, so a wrong `-ldflags -X`
    path fails as a build problem, not as a missing `update-check.json` (native review R3-001 on c385787).
  - S8.2 An interrupted or failed refresh no longer hides a release already found: the record written before the
    request keeps the previous `latest` and `url` and marks the attempt (`failed: true`, 1 h backoff); a successful
    answer replaces it without the mark. The cache file then holds only `checked_at`, `latest`, `url` and `failed`.
    `doctor`, the TUI and `--cached` keep showing the known newer release during the backoff (native review
    R4-refresh-interrupted-wipes-notice on b76190b).
  - S8.3 On Windows, the extension install through a `gentle-shell.cmd` (npm shim) found on PATH runs with the exact
    arguments and its failure prints the exact command; covered by a Windows-only test that CI runs.

- S9. User (verbatim): "no puedo actualizar desde mi wsl" — `qbit-vault update` answered `error: could not query
  the releases: server answered 403` because GitHub's unauthenticated API limit (60 requests per hour per IP) was used
  up. Decision: "Sí, arreglalo y sacá v1.17.2".
  - S9.1 When the releases API answers 403 or 429, the latest release is found without the API: a request to
    `https://github.com/qbitdevz/qbit-vault/releases/latest` that does not follow the redirect, whose `Location` must
    be exactly `https://github.com/qbitdevz/qbit-vault/releases/tag/<tag>` with a release tag, and the assets are
    downloaded from `https://github.com/qbitdevz/qbit-vault/releases/download/<tag>/<asset>`. Verification is unchanged
    (SHA-256 of `checksums.txt` and its Minisign signature with the pinned key). It applies to `update`,
    `update --check` (human and `--json`) and the cached check. Any other `Location` or answer is a failure.
  - S9.2 When neither way works and the API said its limit was reached, the error says so in plain words:
    `GitHub's release API limit for this network is used up; try again in <N> minutes` (N from `X-RateLimit-Reset`
    when present, else without the minutes), instead of only `server answered 403`.
- S10. User (verbatim): "ok terminalo asi cerramos" (the installer follow-up of L10). `scripts/install.sh` and
  `scripts/install.ps1` find the version to install through the releases API when `QBIT_VAULT_VERSION` is unset; when
  that API answers 403 or 429 they find the latest release the way S9.1 does (a request to
  `https://github.com/qbitdevz/qbit-vault/releases/latest` that does not follow the redirect; only a `Location` exactly
  `https://github.com/qbitdevz/qbit-vault/releases/tag/vX.Y.Z` with a stable tag is accepted) and then use their
  existing download and verification path unchanged. Any other answer keeps today's error, which now also names the
  workaround `QBIT_VAULT_VERSION=vX.Y.Z` and says when the limit is the cause.

## Tasks

| ID | Title | Specs | Route | Risk | Commit |
| --- | --- | --- | --- | --- | --- |
| T1 | Go: cache, `update --check --json --cached`, doctor line, TUI uses cache, update installs the Pi extension | S2-S5, S7 | worker | 5 (installer runs a host program), 6 | 793b8f6, b3eb74f |
| T2 | Pi extension: footer + notify, `/vault update`, 0.2.8 | S6, S7 | worker | 2 (extension), 5 | efd8c60, 12b0b7d |
| T1b | Review and verifier fixes: installer race, WaitDelay, cache write first, CheckUpdateNow tests, sync hint, `pi_extension_install` + Pi warning | S2, S5, S6 | worker | 5, 4 | b76190b, 24fa1d7 |
| T5 | Follow-ups: e2e version assert, failed refresh keeps the release, Windows .cmd installer test | S8 | worker | 6 | 71abb5b, 3e74638, 07c0382 |
| T6 | Releases without the API when it is rate-limited; plain rate-limit error | S9 | worker | 5 | ca83d57 |
| T7 | Installers: latest release without the API when it is rate-limited | S10 | worker | 5 | 0e8ba24, wget scheme fix |
| T3 | Threat model, changelog, docs review, release | S7 | inline | none | |

## Log

- L1. 2026-12-26. User: "algo que se podria implementar y que no genere friccion es el metodo de actualizacion
  automatica de vault, cuando saquemos una release o haya una version nueva al usuario directamente le aparezca para
  actualizar"
- L2. 2026-12-26. Decisions: "Aviso + un clic para confirmar (Recomendado)"; "Gentle Shell (footer + /vault update)",
  "doctor y la TUI"; "Sí, siempre juntos (Recomendado)". Exploration: only the TUI checks
  (internal/tui/panes.go:376-387), no cache, opt-out `QBIT_VAULT_NO_UPDATE_CHECK` (internal/cli/tuicmd.go:18),
  post-update sync internal/cli/update.go:71-78, Pi footer internal state packages/qbit-vault-pi/src/status.ts:8,76,89.
- L3. 2026-12-26. T1 question: the dialog cannot name the new extension version before the confirm (only the new
  binary knows it, downloaded after the confirm). Decided: dialog without the version; `version --json` gains
  `pi_extension`; the update reads it from the new binary after the swap; no fallback to the old binary's version.
- L4. 2026-12-26. T1 793b8f6 (cache, --cached, doctor, TUI) + b3eb74f (update installs the Pi extension; `version
  --json` `pi_extension`). Accepted writer decisions: `update --check --json` without `--cached` keeps its old shape;
  the restart sentence comes before the sync and extension lines (existing order); the cache is written only into an
  existing home; a failed check keeps only `checked_at`; TUI `c` asks the API directly. T2 efd8c60 + 12b0b7d (footer +
  one notify, `/vault update`, 0.2.8). Parent: ExtensionVersion 0.2.8, INSTALL/PRD/THREAT_MODEL tag lines, THREAT_MODEL
  L57, CHANGELOG.
- L5. 2026-12-26. Native reviews approved: efd8c60 (findings → d49b15e), 793b8f6, b3eb74f (WARNING: installer
  buffer race, no WaitDelay, swallowed cache write), d49b15e. The first host run of the Pi suite executed the real
  `qbit-vault update --json` (update-timeout.test.ts had no fake; the maintainer's binary went 1.16.0 → 1.16.1) →
  d49b15e makes the suite hermetic (setup file, unresolvable binary, temp HOME, PATH filter, guard; canary empty).
  Independent verify at 4a4badf: S2, S3, S5 met, S4 met (TUI by unit tests), S6 partial (`/vault update` hid an
  extension install failure). T1b b76190b + 24fa1d7 fix all of them (`go test -race` ok, Pi 354 passed).
- L6. 2026-12-26. Native reviews approved: b76190b (WARNING R3-waitdelay-success-exit: an installer that succeeds
  but leaves a background child was reported failed → fixed: Stdout/Stderr nil, the null device, no pipe; RED test
  TestUpdatePiInstallerThatSucceedsLeavingAChildIsInstalled; WARNING R4-refresh-interrupted-wipes-notice accepted:
  an interrupted refresh hides the notice for at most the 1 h failure backoff, the price of record-before-request)
  and 24fa1d7 (no findings).
- L7. 2026-12-26. Released v1.17.0 (#166-#170) and pi-v0.2.8, artifact verified; the user updated (binary v1.17.0,
  extension 0.2.8, doctor healthy, update-check.json 600 with checked_at/latest/url). User: "vamos con las 3 mejoras
  chicas asi ya cerramos completo" → S8, T5 on branch fix/update-notice-followups.
- L8. 2026-12-26. T5: S8.1 71abb5b (hosts battery 170/0 with the v0.0.1 assertion), S8.2 3e74638 (RED: 5 selfupdate +
  5 cli tests; `failed` mark, the previous release kept during the 1 h backoff, old format read as before), S8.3 07c0382
  (`runPiInstaller` seam; Windows-only `gentle-shell.cmd` tests, run only in CI). Native reviews approved; WARNING
  R3-refresh-failure-contract refuted: the TUI `c` path (CheckUpdateNow) calls Latest directly, not Refresh, and its
  `could not re-check` text is tested (internal/tui/update_test.go:174).
- L9. 2026-12-26. User: "no puedo actualizar desde mi wsl". `qbit-vault update --check`: `error: could not query the
  releases: server answered 403`; GitHub core rate limit for the IP: 0 of 60. Decision: fix and release v1.17.2 → S9,
  T6 on branch fix/update-rate-limit. (The S8 edit had dropped the `## Tasks` heading; restored.)
- L10. 2026-12-26. T6 ca83d57: fallback through the non-followed `releases/latest` redirect with a pinned Location;
  `QBIT_VAULT_RELEASES_WEB` (only the API override set → no fallback, so a test server never sends the client to
  github.com); plain message `GitHub's release API limit for this network is used up; try again in N minutes`
  (`1 minute`, `try again later` without a usable reset). RED: 7 selfupdate + 8 cli tests. Native review approved, no
  findings. Installers (scripts/install.sh:136, install.ps1:90) hit the API only without QBIT_VAULT_VERSION; same
  fallback possible there (follow-up, not done).
- L11. 2026-12-26. Independent verify of ca83d57: S9.1 and S9.2 met (the user's 403 reproduced at the base; 20 hostile
  Locations refused with no download; 404/500/timeout unchanged; only the API override set → no other request).
  Advisories fixed: A1 the fallback accepted a pre-release or v-less tag → only `vX.Y.Z` (RED: 2 cases); A2 the cli
  test guard's panic became exit 1 → TestMain fails the run when any test reached a non-loopback host (proved with a
  temporary test that swallowed the panic). A3 (the message names GitHub with a mirror API override) left: test-only.
- L12. 2026-12-26. The user updated to v1.17.2 (doctor healthy, `update up to date`). User: "ok terminalo asi
  cerramos" → S10, T7 on branch fix/installer-rate-limit.
- L13. 2026-12-26. T7 0e8ba24: install.sh (curl and wget) and install.ps1 (HttpWebRequest with AllowAutoRedirect off:
  `-MaximumRedirection 0` loses the Location on Windows PowerShell 5.1) fall back through the non-followed redirect;
  RED sh 51, ps1 27; GREEN sh 171, ps1 151 on PowerShell 5.1 (pwsh 7 only in CI). Native review approved; WARNING the
  wget branch had no scheme rule → fixed (RED: the run hung on a TEST-NET http base; GREEN 173 ok); WARNING
  "install_test.ps1 now needs Go" refuted: it already built its fakes with `go build`.
