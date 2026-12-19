# Docs refresh to v1.15.2

Goal: every user- and contributor-facing document describes the product as released in v1.15.2,
accurately, consistently and without stale or duplicated content, so the repo is "al día".

## T1. Audit and refresh

Scope: README.md, docs/*.md (index docs/README.md, INSTALL, CLI, AGENT_INTEGRATIONS, ARCHITECTURE,
STORAGE, THREAT_MODEL, REMOTE_SYNC, PROMPT_HELPER, GENTLE_SHELL_EXTENSION, TESTING, ROADMAP, PRD,
PROPOSAL, NAMING), CONTRIBUTING.md, SECURITY.md, AGENTS.md, CHANGELOG.md (only link refs / formatting,
never rewriting released entries), the agent skill text under defaults/ or packages/ that ships with
the binary (only if stale), assets/README or promo docs if present, odd/tasks/ (add an index only if
one exists already).

Check against the code and CHANGELOG (truth = code at main + CHANGELOG through 1.15.2):
- version mentions, install commands, supported platforms, feature lists (SSH keys v1.15, one unlock
  dialog v1.15.2, all-projects grants, remote sync, TUI, Pi extension, prompt helper, cooldown);
- every CLI command and flag in docs/CLI.md exists in the binary's help and vice versa;
- every MCP tool / contract mention matches contracts/secrets-broker/v1/CONTRACT.md;
- broken relative links and anchors, missing images/GIFs referenced, dead sections;
- ROADMAP: shipped items marked shipped with version, no "planned" for done work;
- SECURITY.md supported versions; README badges/links; docs/README.md index lists every doc;
- duplicated or contradictory statements between docs; tone and English consistency.
Fix what is stale. Do not invent features; when unsure, cite the code. Do not change product code.

Done when: a link checker over all markdown passes (relative links and anchors), `go test ./...`
still passes (some tests read docs), and the report lists every change with its reason.

## Log

- L1. Method. Truth was the binary's `--help` (built to read help only, never run against a vault), the code at this tree, CHANGELOG.md through 1.15.2 and the files of main after PR #150. Checks run: a link and anchor checker over every tracked `*.md` (relative links, images, `#anchors` with GitHub's slug rules; kept outside the repository), every `--flag` in the docs against the flags of every command, every command and flag of the help against a row of `docs/CLI.md`, every backticked repository path, every `qbit-vault <word>`, the version mentions, and every `odd/tasks` file against `odd/README.md`. The 1.15.0 pass (8a78a62) and the 1.15.2 doc commits had left most things right, so the changes below are the gaps found.
- L2. README.md: the permission dialog also offers `Always: in all projects` for a global secret with a `binaries` allowlist (1.11.0; it was not mentioned); the `unlock` row says an agent opens the same dialog and only one is open at a time (1.15.2); the pin example is `v1.15.2`.
- L3. docs/CLI.md: `doctor` lists the `run` check (always shown once a vault exists) and the `usage` warning, which the code prints (`internal/doctor/doctor.go`) and the page did not; `lock` / `unlock` no longer says "neither writes an audit record" next to the `unlock` record an agent call writes.
- L4. docs/ROADMAP.md: current release is 1.15.2 (was 1.15.0); a row for unlocking from an agent call (1.1.0, 1.4.0, 1.13.0, 1.15.2); the Docker batteries are five, not three. SECURITY.md: the supported version is "the latest" and points at the CHANGELOG, so the page does not need a bump each release.
- L5. Cross-doc: AGENT_INTEGRATIONS said the unlock cooldown marker sits "next to the unlock cache"; it is `<home>/run/<vault id>.cancelled` (`internal/keychain/cooldown.go`, STORAGE.md). ARCHITECTURE's vault-home listing now names the three unlock files in `run/`. INSTALL.md and PRD.md said "no `packages/` directory" while `packages/qbit-vault-pi` exists (the npm launcher directory is what is missing). Version examples in INSTALL.md are 1.15.2. TESTING.md lists the upgrade battery in its "built today" line (merged with the unlock-once battery of PR #150). docs/README.md lists e2e/README.md, assets/brand, assets/promo and CODE_OF_CONDUCT.md; AGENTS.md layout lists `upgrade-test.sh`, `unlock-once-test.sh`, `assets/promo/` and the unlock lock in `keychain` / `lockfile`; CONTRIBUTING.md lists both batteries and links the code of conduct.
- L6. CHANGELOG.md: only the link references at the end (`[Unreleased]` and every version, compare links, the oldest a release link); no entry was edited.
- L7. Merge of origin/main (PR #150): the only conflict was line 3 of docs/TESTING.md (both sides added a battery); resolved by listing both. The new `e2e/unlock-once*` files and `odd/tasks/unlock-once-e2e.md` are in the link check.
- L8. Not changed, outside the allowed surfaces: `odd/README.md` does not index 26 task files (25 older ones plus `unlock-once-e2e.md`), `e2e/README.md` lacks the unlock-once battery and still says the upgrade default runs "six" releases up to v1.14.1 (correct for the script), `contracts/secrets-broker/v1/CONTRACT.md` header says `draft 1.0.0-draft.2` although the contract is released. Not changed on purpose: `docs/PROPOSAL.md` (history), the "planned" markers for `set --fields`, `prompt --field`, `prompt --confirm`, `bindings.yaml` and `config.yaml` (none exist in the code), and the version stamps `v1.15.0` in TESTING.md, `assets/demo` and `assets/promo` (they quote the defaults of `e2e/upgrade-test.sh`, `assets/demo/make.sh` and `assets/promo/make.sh`).
- L9. Result: link checker 91 files, 0 problems; `gofmt -l .` empty; `TMPDIR=/tmp go test ./... -count=1` all packages ok.
- L10. Follow-up, with the edit surfaces extended to `odd/README.md` and `e2e/README.md`. `odd/README.md`: a fourth table, "After 1.0.0", indexes the 26 task files that were missing (every file in `odd/tasks/` is now indexed and every row points to an existing file; the one-line descriptions come from each file's title and goal). `e2e/README.md`: the Run table has the unlock-once battery (what it proves, its six `QBV_UNLOCK_*` variables, network), the Layout table has `unlock-once/`, and the upgrade row lists its real default releases (`v1.0.0 v1.4.1 v1.8.3 v1.10.2 v1.13.0 v1.14.1`; "six of them from v1.0.0 to v1.14.1" was loose, not wrong). `contracts/.../CONTRACT.md` left as is on purpose (byte-pinned; its `draft 1.0.0-draft.2` status line is still stale).
- L11. L8's "not changed" list for odd/README.md and e2e/README.md is superseded by L10, which changed both. After L10 the link
  checker was re-run (91 files, 0 problems, exit 0) and `go test ./internal/... -count=1` passed (exit 0).
