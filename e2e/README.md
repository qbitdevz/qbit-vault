# e2e/: Docker batteries

End-to-end checks that run the real binaries inside Docker, on Linux. They complement `go test ./...` (see [../docs/TESTING.md](../docs/TESTING.md) § Tier 2 for every step each one asserts). They are not part of CI: run them locally before a change that touches sync, host registration or the install path.

## Run

Needs Docker (with Compose v2) and bash (Git Bash works on Windows). Run from anywhere; each script changes to the repository root. The binary never runs on your machine and no real home directory is mounted.

| Battery | Command | Proves |
| --- | --- | --- |
| Sync | `bash e2e/docker-test.sh` | One `qbit-vault-server` behind a recording TLS proxy and three clients: register, pair, recover, conflicts, revoke, rollback refusal. Then every byte the server stored and every recorded HTTP exchange is scanned for secrets (R-SYNC-02) |
| Hosts | `bash e2e/hosts-test.sh` | `init`, `sync`, hooks, an MCP session and `uninstall` against fake Claude Code, Codex and Pi configs: the user's own entries survive, a second run changes nothing, leak scan |
| Install from scratch | `bash e2e/install-test.sh` | A clean `golang:1.26` container, empty `HOME`, non-root user: `go install`, `init`, `set`, an MCP agent session, `audit --verify`, `doctor`, `uninstall`, `uninstall --purge`, then a leak scan |
| Upgrade | `bash e2e/upgrade-test.sh` | Installs each published release (default `v1.0.0 v1.4.1 v1.8.3 v1.10.2 v1.13.0 v1.14.1`) with its own `install.sh`, builds a user (passphrase or keychain vault, secrets, grants, alias, host configs with other tools' entries), upgrades to this checkout in eight ways (`QBV_UPGRADE_MODES`) and asserts nothing stale or in conflict is left: same secrets, values, grants and audit chain; one entry per host on the new binary; files equal a fresh install; receipts and backups kept; a second `sync` is a no-op. Needs network. `QBV_UPGRADE_FROM`, `QBV_UPGRADE_JOBS` |
| Unlock once | `bash e2e/unlock-once-test.sh` | One throwaway container per release (a clean `debian:bookworm-slim`, no desktop, nothing mounted from the host) installs a published release with its own `install.sh`, creates a passphrase vault and runs real separate processes (`qbit-vault mcp` servers over stdio and commands at the terminal) against a fake `zenity` that logs every dialog: one unlock dialog per vault home however many processes need the key, the cancel and timeout outcomes of the waiters, the cooldown, and a killed holder (cases C1 to C11). The default release (`v1.15.2`) gets every case; older ones (`v1.15.1 v1.14.1`) only the C1 burst, whose dialog count is reported. Needs network. `QBV_UNLOCK_RELEASES`, `QBV_UNLOCK_OLD`, `QBV_UNLOCK_JOBS`, `QBV_UNLOCK_RUN_TIMEOUT`, `QBV_UNLOCK_IMAGE`, `QBV_UNLOCK_PREFIX` |

Each script prints PASS or FAIL per check, ends with `N passed, M failed`, exits non-zero on any failure, and removes its own containers (and the install, upgrade and unlock-once images) when it ends. Expect the first run to be slow: it builds images.

## Layout

| Path | Role |
| --- | --- |
| `Dockerfile`, `compose.yaml` | Sync battery images (`client`) and the `hosts` image target |
| `hosts/` | `compose.yaml` and `scenario.sh` of the hosts battery |
| `install/` | `Dockerfile` and `scenario.sh` of the install battery |
| `upgrade/` | `Dockerfile`, `scenario.sh` (the assertions), `ptyrun.py` (runs a release binary on a pseudo-terminal and types each answer only after its prompt appears) and `mcpsmoke.py` (starts a registered MCP entry and lists its tools) of the upgrade battery |
| `unlock-once/` | `Dockerfile`, `scenario.sh` (the cases and assertions), `fakezenity.py` (the only dialog program: logs every dialog, never the passphrase, and answers as scripted), `mcpcall.py` (one MCP server process making one `secret_list` call) and `termcall.py` (one terminal command with a time limit) of the unlock-once battery |
| `leakscan/` | Go tool that searches files for the `TESTSECRET_` fixtures in every modeled encoding |
| `mcpclient/` | Small MCP client (official Go SDK) that drives `qbit-vault mcp` over stdio from a JSON script |
| `proxy/` | TLS proxy that records every exchange and can replay an older response |

## Test builds

The client images build qbit-vault with `-tags e2eprompt`, which adds a `scripted` prompt backend that answers from a file. Release builds do not contain it, and a unit test proves that. **Never push these images.** Details: [../docs/TESTING.md](../docs/TESTING.md).
