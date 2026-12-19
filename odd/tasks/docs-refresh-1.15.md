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
