#!/usr/bin/env bash
# Runs INSIDE the upgrade container (e2e/upgrade/Dockerfile), driven by
# e2e/upgrade-test.sh:
#
#   upgrade-scenario FROM_VERSION MODE
#
# FROM_VERSION is a published release (v1.0.0, v1.4.1, ...). MODE is how the
# current code replaces it:
#   replace    what `qbit-vault update` does: swap the binary at its installed
#              path (copy beside it, rename over it), then run `sync` of the NEW
#              binary (internal/cli/update.go: resyncWithNewBinary)
#   installer  scripts/install.sh of this tree over the old install, reading a
#              release-like directory (QBIT_VAULT_RELEASE_URL=file://...), which
#              also runs `sync`
#   moved      the old binary lived in ~/go/bin (go install); the new one is put
#              in ~/.local/bin (the installer's default directory) and its
#              `sync` must repoint every registration, leaving none at the old path
#   shadowed   the old binary sits first on PATH in a directory the user cannot
#              write (like /usr/local/bin owned by root): scripts/install.sh puts
#              the new one in ~/.local/bin and warns; its `sync` must repoint every
#              registration to it and leave the old binary alone
#   customhome the vault lives in a custom QBIT_VAULT_HOME for the whole run
#   bare       the host directories exist but hold no config of the user's (a user
#              who never configured them): qbit-vault creates every file, and
#              uninstall must remove them again
#   keychain   the master key is in the OS keychain (a D-Bus session with an
#              unlocked gnome-keyring) instead of a passphrase
#   nosync     the binary is swapped and `sync` is never run: nothing breaks,
#              doctor says what to run, and `uninstall` with the new binary still
#              removes what the old one wrote (the run ends there, after step 11
#              and the leak scan)
#
# It installs FROM_VERSION from its GitHub release with that release's own
# install.sh, builds a realistic user (passphrase vault, global and project
# secrets, a grant of every scope that version has, an alias, host configs that
# already hold other tools' entries), records the state, upgrades, and asserts
# the result is exactly what a fresh install of the current version gives, with
# the user's data intact. Prints PASS or FAIL per check and "N passed, M failed";
# exits non-zero on any failure. Values are TESTSECRET_ fixtures and never
# printed: values are compared by SHA-256, computed inside an exec child.
#
# Prompts are answered the way a person does: ptyrun types an answer only after
# the prompt it belongs to has appeared (the P_* patterns below), and fails with
# the name of the missing prompt when it does not.
set -uo pipefail

FROM=${1:?usage: upgrade-scenario FROM_VERSION replace|installer|moved|shadowed|customhome|bare|keychain|nosync}
MODE=${2:-replace}
mkdir -p -m 700 "$XDG_RUNTIME_DIR"
if [[ $MODE == keychain && -z ${QBV_IN_BUS:-} ]]; then
  # a session bus with a created and unlocked login keyring, as a desktop session has
  exec env QBV_IN_BUS=1 dbus-run-session -- bash -c 'printf pw | gnome-keyring-daemon --login --components=secrets >/dev/null 2>&1; sleep 1; exec "$0" "$@"' "$0" "$@"
fi
TO=${QBV_UPGRADE_TO:-v1.15.0}
RELEASE_URL=${QBV_UPGRADE_RELEASE_URL:-https://github.com/qbitdevz/qbit-vault/releases/download}

HOME_REAL=$HOME
BIN=$HOME/.local/bin/qbit-vault
INSTALL_DIR=$HOME/.local/bin
OLD_BIN=
if [[ $MODE == moved ]]; then
  BIN=$HOME/go/bin/qbit-vault
  INSTALL_DIR=$HOME/go/bin
fi
BARE=0
[[ $MODE == bare ]] && BARE=1
# `shadowed`: the directory of the old binary, first on PATH and read-only (stands for /usr/local/bin)
SHADOW_NAME=rob
SHADOW_DIR=$HOME/$SHADOW_NAME
if [[ $MODE == shadowed ]]; then
  BIN=$SHADOW_DIR/qbit-vault
  INSTALL_DIR=$SHADOW_DIR
fi
CUSTOM_HOME=0
if [[ $MODE == customhome ]]; then
  CUSTOM_HOME=1
  export QBIT_VAULT_HOME=$HOME/vaults/main
fi
VAULT=${QBIT_VAULT_HOME:-$HOME/.qbit-vault}
PROJ=$HOME/proj
PASSPHRASE=TESTSECRET_passphrase_upgrade_77c1
SESS=claude-code:upgsess0001
OTHER_SESS=claude-code:othersess01
WORK=$(mktemp -d)
LOG=$WORK/captured.log
: >"$LOG"
export TERM=dumb PATH="$HOME/.local/bin:$HOME/go/bin:$PATH"
# the old binary of the `shadowed` mode is first on PATH, as /usr/local/bin is
[[ $MODE == shadowed ]] && export PATH="$SHADOW_DIR:$PATH"

PASSES=0
FAILS=0
pass() { PASSES=$((PASSES + 1)); printf 'PASS  %s\n' "$1"; }
fail() {
  FAILS=$((FAILS + 1))
  printf 'FAIL  %s\n' "$1"
  [[ -n "${2:-}" ]] && printf '      %s\n' "$2"
  return 0
}
note() { printf 'NOTE  %s\n' "$1"; }
step() { printf '\n== %s\n' "$1"; }
snippet() { printf '%s' "$1" | tr '\n' ' ' | cut -c1-500; }
eq() { if [[ "$2" == "$3" ]]; then pass "$1"; else fail "$1" "got [$(snippet "$2")], want [$(snippet "$3")]"; fi; }

RC=0 OUT='' ERR=''
# run CMD...: RC, OUT and ERR of one command (stdin is /dev/null); both streams go to the log.
run() {
  RC=0
  "$@" >"$WORK/o" 2>"$WORK/e" </dev/null || RC=$?
  OUT=$(cat "$WORK/o")
  ERR=$(cat "$WORK/e")
  cat "$WORK/o" "$WORK/e" >>"$LOG"
}
# The prompts a person waits for (regular expressions; the text is the same in every release since v1.0.0).
P_PASS='Vault passphrase'              # init, rekey, unlock
P_AGAIN='Type the .*passphrase again'   # init and export ask twice
P_EXPORT='(Export passphrase|Passphrase of the export file)' # export, import --from-export
P_YN='\[y/N\]'                          # grant, uninstall, revert: a yes/no question
# inside DIR CMD...: CMD run in DIR, in this shell (a ( cd ... ) subshell would lose RC, OUT and ERR of pty and run).
inside() {
  local d=$1 rc
  shift
  pushd "$d" >/dev/null || return 1
  "$@"
  rc=$?
  popd >/dev/null || true
  return $rc
}
# pty [PROMPT ANSWER]... -- CMD...: the command on a terminal (a user at a keyboard); each ANSWER is typed
# only after its PROMPT (a regex) has appeared, in order. A prompt that never shows fails the run and names it
# (RC 125), an answer the command never asked for too: nothing is typed on silence.
pty() {
  local a=()
  while [[ $1 != -- ]]; do a+=(-e "$1" "$2"); shift 2; done
  shift
  RC=0
  ptyrun --timeout 90 --prompt-timeout 30 ${a[@]+"${a[@]}"} -- "$@" >"$WORK/o" 2>"$WORK/e" || RC=$?
  OUT=$(cat "$WORK/o")
  ERR=$(cat "$WORK/e")
  cat "$WORK/o" "$WORK/e" >>"$LOG"
  # ptyrun's own failures (a prompt that never showed, a timeout) name the prompt: say so where the run is read
  if [[ $RC -eq 124 || $RC -eq 125 ]]; then printf '      %s\n' "$(snippet "$ERR")"; fi
}
# has_cmd CMD / has_flag CMD FLAG / has_scope SCOPE: what this version of qbit-vault supports.
# A command that does not exist makes cobra print the ROOT help for it (usage line
# "qbit-vault [command]"), while a real one prints its own "Usage:" block.
has_cmd() {
  local help
  help=$("$BIN" "$1" --help 2>&1 </dev/null) || true
  grep -q "^Usage:" <<<"$help" && ! grep -q "^  qbit-vault \[command\]" <<<"$help"
}
# ptyrun's fail-loud exits are what keep a missing prompt from passing as
# typed blind: check them once per run, before the scenario relies on them.
ptyrun_selfcheck() {
  local rc=0
  ptyrun --timeout 10 --prompt-timeout 2 -e 'never-printed' x -- true >"$WORK/self" 2>&1 || rc=$?
  eq "ptyrun fails (125) when an expected prompt never appears" "$rc" 125
  [[ $rc -eq 125 ]] || note "ptyrun said: $(snippet "$(cat "$WORK/self")")"
  rc=0
  ptyrun --timeout 2 --prompt-timeout 30 -- sleep 30 >"$WORK/self" 2>&1 || rc=$?
  eq "ptyrun fails (124) when the whole run takes too long" "$rc" 124
  [[ $rc -eq 124 ]] || note "ptyrun said: $(snippet "$(cat "$WORK/self")")"
}
has_flag() { "$BIN" "$1" --help 2>&1 </dev/null | grep -qF -- "$2"; }
has_scope() { "$BIN" grant --help 2>&1 </dev/null | grep -qF "$1"; }
sha() { sha256sum "$1" | cut -d' ' -f1; }
fixture() { printf 'TESTSECRET_value_%s_%s' "$1" "$FROM"; }
fixhash() { printf '%s' "$(fixture "$1")" | sha256sum | cut -d' ' -f1; }

# setsecret NAME LAYER [set flags...]: store the fixture value through `set --stdin`.
setsecret() {
  local n=$1 layer=$2
  shift 2
  V=$(fixture "${SECRET_FIXTURE:-$n}") inside "$PROJ" pty -- sh -c "printf %s \"\$V\" | \"$BIN\" set $n --$layer --stdin $*"
  [[ $RC -eq 0 ]] || fail "setup: set $n --$layer" "exit $RC: $(snippet "$OUT")"
}
# grantsecret NAME LAYER SCOPE [SESSION]: the user confirms on the terminal.
grantsecret() {
  local n=$1 layer=$2 scope=$3 sess=${4:-}
  local s=()
  [[ -n $sess ]] && s=(--session "$sess")
  inside "$PROJ" pty "$P_YN" y -- "$BIN" ${s[@]+"${s[@]}"} grant "$n" --"$layer" --scope "$scope"
  [[ $RC -eq 0 ]] || fail "setup: grant $n $scope" "exit $RC: $(snippet "$OUT")"
}
# xhash SESSION NAME [ENVNAME]: SHA-256 of the value as an exec child sees it, from the project.
cat >"$WORK/hash.sh" <<'EOS'
#!/bin/sh
printenv "$1" | tr -d '\n' | sha256sum | cut -d' ' -f1
EOS
xhash() {
  local sess=$1 name=$2 env=${3:-$2}
  local j
  j=$(cd "$PROJ" && "$BIN" --json exec --session "$sess" --secret "$name" -- sh "$WORK/hash.sh" "$env" 2>>"$LOG" </dev/null)
  if [[ $(jq -r '.ok' <<<"$j" 2>/dev/null) == true ]]; then
    jq -r '.stdout' <<<"$j" | tr -d '\n'
  else
    printf 'REFUSED:%s' "$(jq -r '.refusal.type // .error.code // "unknown"' <<<"$j" 2>/dev/null)"
  fi
}
# hostfiles DIR: copy what the hosts and the vault home hold to DIR.
hostfiles() {
  local d=$1
  mkdir -p "$d"
  for f in .claude.json .claude/settings.json .codex/config.toml .codex/hooks.json .pi/agent/mcp.json \
    .claude/skills/qbit-vault/SKILL.md .agents/skills/qbit-vault/SKILL.md; do
    if [[ -f $HOME/$f ]]; then
      mkdir -p "$d/$(dirname "$f")"
      cp -p "$HOME/$f" "$d/$f"
    fi
  done
}
# inventory ROOT: sorted relative file paths, timestamps in backup names replaced.
inventory() { (cd "$1" && find . -type f | sed -E 's#[0-9]{8}T[0-9]{6}\.[0-9]+Z#<ts>#g' | sort); }

step "0. the machine: clean HOME ($HOME), fresh non-root user, FROM=$FROM MODE=$MODE"
[[ $(id -u) -ne 0 ]] && pass "running as non-root uid $(id -u)" || fail "running as non-root"
# (the session bus of the keychain mode keeps its keyring under ~/.local/share)
LEFT0=$(ls -A "$HOME" | { [[ $MODE == keychain ]] && grep -v -e '^\.local$' -e '^\.cache$' -e '^\.config$' || cat; })
[[ -z $LEFT0 ]] && pass "HOME starts empty" || fail "HOME starts empty" "$(tr '\n' ' ' <<<"$LEFT0")"
command -v qbit-vault >/dev/null && fail "no qbit-vault yet" "$(command -v qbit-vault)" || pass "no qbit-vault yet"

# ---------------------------------------------------------------- step 1: the user's own configs

ptyrun_selfcheck

step "1. the user's own host configs, before qbit-vault: other tools' MCP servers, hooks, deny rules, skills"
mkdir -p "$HOME/.claude" "$HOME/.codex" "$HOME/.pi/agent" "$INSTALL_DIR"
if [[ $BARE -eq 0 ]]; then
mkdir -p "$HOME/.claude/skills/other-skill" "$HOME/.agents/skills/other-skill"
[[ $CUSTOM_HOME -eq 1 ]] && mkdir -p "$HOME/vaults"
printf '{\n  "numStartups": 42,\n  "theme": "dark",\n  "mcpServers": {\n    "other-mcp": { "command": "npx", "args": ["-y", "other-mcp"] }\n  }\n}\n' >"$HOME/.claude.json"
cat >"$HOME/.claude/settings.json" <<'EOS'
{
  "model": "opus",
  "permissions": { "deny": ["Read(./.env)"], "allow": ["Bash(git status)"] },
  "hooks": {
    "Stop": [ { "hooks": [ { "type": "command", "command": "notify-send done" } ] } ],
    "PreToolUse": [ { "matcher": "Bash", "hooks": [ { "type": "command", "command": "/usr/local/bin/gentle-ai-guard", "statusMessage": "gentle-ai guard" } ] } ]
  }
}
EOS
printf '# my codex config\nmodel = "gpt-5"   # keep me\n\n[mcp_servers.x]\ncommand = "x-server"\n' >"$HOME/.codex/config.toml"
cat >"$HOME/.codex/hooks.json" <<'EOS'
{"hooks": {"PostToolUse": [{"matcher": "Bash", "hooks": [{"type": "command", "command": "/opt/orca/orca-hook post", "timeout": 20, "statusMessage": "orca post"}]}]}}
EOS
printf '{\n  "mcpServers": {\n    "pi-other": { "command": "pi-other", "args": [] }\n  }\n}\n' >"$HOME/.pi/agent/mcp.json"
printf -- '---\nname: other-skill\ndescription: the user own skill\n---\nmine\n' | tee "$HOME/.claude/skills/other-skill/SKILL.md" >"$HOME/.agents/skills/other-skill/SKILL.md"
hostfiles "$WORK/pristine"
cp -p "$HOME/.claude/skills/other-skill/SKILL.md" "$WORK/other-skill.md"
fi
if [[ $BARE -eq 1 ]]; then pass "host directories exist and hold no config yet (a user who never configured them)"; else pass "host directories and the user's own entries are in place"; fi

# ---------------------------------------------------------------- step 2: install the old release

step "2. install $FROM from its GitHub release with that release's own install.sh"
if ! curl -fsSL --max-time 120 --retry 2 "$RELEASE_URL/$FROM/install.sh" -o "$WORK/install-old.sh" 2>>"$LOG"; then
  fail "download the install.sh of $FROM" "curl failed"
  printf '\n%d passed, %d failed\n' "$PASSES" "$FAILS"
  exit 1
fi
RC=0
QBIT_VAULT_VERSION=$FROM QBIT_VAULT_INSTALL_DIR=$INSTALL_DIR QBIT_VAULT_RELEASE_URL=$RELEASE_URL PATH=/opt/minisign:$PATH timeout 300 sh "$WORK/install-old.sh" >"$WORK/o" 2>"$WORK/e" || RC=$?
cat "$WORK/o" "$WORK/e" >>"$LOG"
[[ $RC -eq 0 ]] && pass "install.sh of $FROM exits 0 ($(tail -n 1 "$WORK/o" | cut -c1-80))" || fail "install.sh of $FROM exits 0" "$(snippet "$(cat "$WORK/e")")"
run "$BIN" version
if grep -q "^qbit-vault $FROM " <<<"$OUT"; then pass "the installed binary is $FROM: $OUT"; else fail "the installed binary is $FROM" "$OUT"; fi
OLD_SHA=$(sha "$BIN")

# ---------------------------------------------------------------- step 3: build the user

step "3. init --passphrase (the way $FROM does it), a project, secrets, grants, an alias, audit records"
if [[ $MODE == keychain ]]; then
  pty -- "$BIN" init
  [[ $RC -eq 0 ]] && pass "init exits 0 (master key in the OS keychain)" || fail "init exits 0" "$(snippet "$OUT")"
else
  pty "$P_PASS" "$PASSPHRASE" "$P_AGAIN" "$PASSPHRASE" -- "$BIN" init --passphrase
  [[ $RC -eq 0 ]] && pass "init --passphrase exits 0" || fail "init --passphrase exits 0" "$(snippet "$OUT")"
fi
for h in claude-code codex pi; do
  grep -q "^host $h: registered" <<<"$OUT" && pass "init registered $h: $(grep "^host $h:" <<<"$OUT" | cut -c1-70)" || fail "init registered $h" "$(snippet "$OUT")"
done
HAS_ALIAS=0 HAS_KIND=0 HAS_ALL=0 HAS_LAYERFLAG=0 HAS_REVERT=0
has_cmd alias && HAS_ALIAS=1
has_flag set --kind && HAS_KIND=1
has_scope all_projects && HAS_ALL=1
has_flag list --layer && HAS_LAYERFLAG=1
has_cmd revert && HAS_REVERT=1
note "capabilities of $FROM: alias=$HAS_ALIAS kind=$HAS_KIND all_projects=$HAS_ALL list--layer=$HAS_LAYERFLAG revert=$HAS_REVERT"
# The detection above reads --help; if a help text ever changed it would silently skip the setup of a feature
# (no alias, no all_projects grant, no revert) and the battery would pass without testing it. So each capability
# is pinned to the release that introduced it: a release at or after it must report it, an earlier one must not.
# (ssh-import is not detected: it is new in the tree under test, and step 9 always runs it on the new binary.)
since() { [[ $(printf '%s\n' "$1" "$FROM" | sort -V | head -n1) == "$1" ]]; } # FROM is the release $1 or a later one
expect_cap() { # expect_cap NAME DETECTED INTRODUCED_IN
  local want=0
  since "$3" && want=1
  eq "capability $1 is detected in $FROM exactly when it exists there (introduced in $3)" "$2" "$want"
}
expect_cap "alias" "$HAS_ALIAS" v1.12.0
expect_cap "set --kind" "$HAS_KIND" v1.13.0
expect_cap "grant --scope all_projects" "$HAS_ALL" v1.11.0
expect_cap "list --layer" "$HAS_LAYERFLAG" v1.0.0
expect_cap "revert" "$HAS_REVERT" v1.5.0

mkdir -p "$PROJ" && (cd "$PROJ" && git init -q . && git remote add origin git@github.com:acme/widgets.git && git config user.email t@example.com && git config user.name t && git commit -q --allow-empty -m init)
[[ -d $PROJ/.git ]] && pass "a project in a git repository ($PROJ, origin acme/widgets)" || fail "project repo"

# global and project secrets (names follow docs/NAMING.md)
setsecret GITHUB_TOKEN global --description "'GitHub token for acme'" --binaries sh,git,gh
setsecret DEPLOY_SESSION_KEY global
setsecret ONE_SHOT_TOKEN global
setsecret NO_GRANT_TOKEN global
setsecret SENSITIVE_TOKEN global --sensitive
setsecret ALLPROJ_TOKEN global
setsecret NPM_TOKEN global
setsecret NPM_TOKEN project
setsecret PROJ_API_KEY project --description "'widgets api'"
if [[ $HAS_KIND -eq 1 ]]; then setsecret PROJ_DB_HOST project --kind text; else setsecret PROJ_DB_HOST project; fi
# a second `set` keeps the first value as the previous one (versions that have it): the two values must differ,
# or reverting could not be told from not reverting
SECRET_FIXTURE=REPLACED_KEY_OLD setsecret REPLACED_KEY global
setsecret REPLACED_KEY global
[[ $(fixhash REPLACED_KEY_OLD) != "$(fixhash REPLACED_KEY)" ]] && pass "REPLACED_KEY was set twice with two different values" || fail "REPLACED_KEY was set twice with two different values"
if [[ $HAS_REVERT -eq 1 ]]; then
  PU=$(cd "$PROJ" && "$BIN" --json list --layer all 2>>"$LOG" </dev/null | jq -r '[.secrets[] | select(.name == "REPLACED_KEY") | .previous_until // ""] | first // ""')
  [[ -n $PU ]] && pass "before: REPLACED_KEY carries the previous value ($FROM lists it recoverable until $PU)" || fail "before: REPLACED_KEY carries the previous value" "no previous_until in the list"
fi
grantsecret GITHUB_TOKEN global project
grantsecret NPM_TOKEN global project
grantsecret NPM_TOKEN project project
grantsecret PROJ_API_KEY project project
grantsecret PROJ_DB_HOST project project
grantsecret REPLACED_KEY global project
grantsecret DEPLOY_SESSION_KEY global session "$SESS"
grantsecret ONE_SHOT_TOKEN global once "$SESS"
[[ $HAS_ALL -eq 1 ]] && grantsecret ALLPROJ_TOKEN global all_projects
if [[ $HAS_ALIAS -eq 1 ]]; then
  inside "$PROJ" pty -- "$BIN" alias GITHUB_TOKEN GH_TOKEN --global
  [[ $RC -eq 0 ]] && pass "alias GH_TOKEN -> GITHUB_TOKEN" || fail "alias GH_TOKEN" "$(snippet "$OUT")"
fi
# the project secrets of this repository belong to it; a second repository gets its own layer
mkdir -p "$HOME/proj2" && (cd "$HOME/proj2" && git init -q . && git remote add origin git@github.com:acme/other.git)
V=$(fixture OTHER_PROJ_KEY) inside "$HOME/proj2" pty -- sh -c "printf %s \"\$V\" | \"$BIN\" set OTHER_PROJ_KEY --project --stdin"
[[ $RC -eq 0 ]] && pass "a second repository has its own project secret" || fail "second repository secret" "$(snippet "$OUT")"

# the master key is rotated once: older backups are sealed under a retired key, which keys/retired.enc keeps
if [[ $MODE == keychain ]]; then pty -- "$BIN" rekey; else pty "$P_PASS" "$PASSPHRASE" -- "$BIN" rekey; fi # the OS keychain holds the key: no passphrase to ask
[[ $RC -eq 0 ]] && pass "rekey rotated the master key (keys/retired.enc: $([[ -f $VAULT/keys/retired.enc ]] && echo present || echo absent))" || fail "rekey" "exit $RC: $(snippet "$OUT")"
# the user's own dump-guard rule (docs/STORAGE.md: dumpguard.yaml extends the guard, nothing removes it)
printf 'format: qbit-vault-dumpguard/1\npatterns:\n  - '"'"'^my-dump-tool(\\s|$)'"'"'\n' >"$VAULT/dumpguard.yaml"
chmod 600 "$VAULT/dumpguard.yaml"
customrule() { local j; j=$(cd "$PROJ" && "$BIN" --json exec --session "$SESS" --secret NPM_TOKEN -- my-dump-tool --all 2>>"$LOG" </dev/null); jq -r '.refusal.type // .error.code // "ran"' <<<"$j"; }
eq "before: the user's own dumpguard.yaml rule refuses its command" "$(customrule)" dump_command
# sanity of the setup itself, on the OLD binary: the values are what was stored
for n in GITHUB_TOKEN NPM_TOKEN PROJ_API_KEY PROJ_DB_HOST REPLACED_KEY; do
  h=$(xhash "$SESS" "$n")
  eq "before: $n value hash (exec child, no value printed)" "$h" "$(fixhash "$n")"
done
eq "before: DEPLOY_SESSION_KEY value hash (session grant)" "$(xhash "$SESS" DEPLOY_SESSION_KEY)" "$(fixhash DEPLOY_SESSION_KEY)"
[[ $HAS_ALL -eq 1 ]] && eq "before: ALLPROJ_TOKEN value hash (all_projects grant)" "$(xhash "$SESS" ALLPROJ_TOKEN)" "$(fixhash ALLPROJ_TOKEN)"
[[ $(xhash "$OTHER_SESS" NO_GRANT_TOKEN) == REFUSED:grant_required ]] && pass "before: NO_GRANT_TOKEN is refused (no grant)" || fail "before: NO_GRANT_TOKEN is refused" "$(xhash "$OTHER_SESS" NO_GRANT_TOKEN)"

# ---------------------------------------------------------------- step 4: the before state

step "4. the before state: list, grants, host files, vault home inventory, audit, receipts"
# a backup the user keeps: the encrypted export file the OLD version writes (docs/INSTALL.md § Backup without a server)
EXPORT_PASS=TESTSECRET_export_passphrase_9d2e41
pty "$P_EXPORT" "$EXPORT_PASS" "$P_AGAIN" "$EXPORT_PASS" -- "$BIN" export "$WORK/old.qvx"
[[ $RC -eq 0 && -s $WORK/old.qvx ]] && pass "before: export wrote an encrypted file ($(stat -c %s "$WORK/old.qvx") bytes)" || fail "before: export" "exit $RC: $(snippet "$OUT")"
mkdir -p "$WORK/before"
if [[ $HAS_LAYERFLAG -eq 1 ]]; then (cd "$PROJ" && "$BIN" --json list --layer all >"$WORK/before/list.json" 2>>"$LOG"); else (cd "$PROJ" && "$BIN" --json list >"$WORK/before/list.json" 2>>"$LOG"); fi
(cd "$PROJ" && "$BIN" --json grants >"$WORK/before/grants.json" 2>>"$LOG")
(cd "$HOME/proj2" && "$BIN" --json list >"$WORK/before/list-proj2.json" 2>>"$LOG")
hostfiles "$WORK/before/hosts"
inventory "$VAULT" >"$WORK/before/inventory.txt"
cp -p "$VAULT/state.json" "$WORK/before/state.json"
cp -p "$VAULT/audit.jsonl" "$WORK/before/audit.jsonl"
(cd "$VAULT" && find backups -type f -exec sha256sum {} + | sort -k2) >"$WORK/before/backups.sha"
(cd "$VAULT" && sha256sum key.enc vault.enc grants.enc keys/retired.enc 2>/dev/null) >"$WORK/before/files.sha"
BEFORE_SECRETS=$(jq -r '.secrets | length' "$WORK/before/list.json")
BEFORE_GRANTS=$(jq -r '.grants | length' "$WORK/before/grants.json")
[[ $BEFORE_SECRETS -ge 10 ]] && pass "before: $BEFORE_SECRETS secrets listed, $BEFORE_GRANTS grants, $(wc -l <"$VAULT/audit.jsonl") audit records, $(wc -l <"$WORK/before/backups.sha") backup files" || fail "before: the setup stored the secrets" "$(snippet "$(cat "$WORK/before/list.json")")"
eq "before: doctor is healthy" "$("$BIN" doctor 2>&1 </dev/null | tail -n 1)" healthy
run "$BIN" audit --verify
[[ $RC -eq 0 ]] && pass "before: audit --verify ok" || fail "before: audit --verify" "$ERR $OUT"
# a snapshot of every account the old install wrote, for the receipts check
RECEIPT_PATHS=$(jq -r '[.hosts[].receipts[] | (.path, (.snapshot.backup // empty))] | unique[]' "$WORK/before/state.json" 2>/dev/null)

# ---------------------------------------------------------------- step 5: upgrade

# make_reference HOMEDIR BINARY: what a fresh `init` of BINARY writes in a clean home that starts from the host
# configs the user had before qbit-vault (the pristine copy). Sets REF_HOME, REF_BIN, REF_VAULT, and REF_RC and
# REF_OUT (the exit status and output of that init).
make_reference() {
  REF_HOME=$1 REF_BIN=$2
  mkdir -p "$REF_HOME"
  [[ -d $WORK/pristine ]] && cp -a "$WORK/pristine/." "$REF_HOME/"
  mkdir -p "$REF_HOME/.claude" "$REF_HOME/.codex" "$REF_HOME/.pi/agent"
  if [[ $BARE -eq 0 ]]; then
    mkdir -p "$REF_HOME/.claude/skills/other-skill" "$REF_HOME/.agents/skills/other-skill"
    cp -p "$WORK/other-skill.md" "$REF_HOME/.claude/skills/other-skill/SKILL.md"
    cp -p "$WORK/other-skill.md" "$REF_HOME/.agents/skills/other-skill/SKILL.md"
  fi
  REF_VAULT=$REF_HOME/.qbit-vault
  [[ $CUSTOM_HOME -eq 1 ]] && REF_VAULT=$REF_HOME/vaults/main && mkdir -p "$REF_HOME/vaults"
  local initflag=--passphrase answers=("$P_PASS" "$PASSPHRASE" "$P_AGAIN" "$PASSPHRASE")
  if [[ $MODE == keychain ]]; then initflag='' answers=(); fi
  pushd "$REF_HOME" >/dev/null || return 1
  local homeenv=()
  [[ $CUSTOM_HOME -eq 1 ]] && homeenv=("QBIT_VAULT_HOME=$REF_VAULT")
  pty ${answers[@]+"${answers[@]}"} -- env "HOME=$REF_HOME" ${homeenv[@]+"${homeenv[@]}"} "$REF_BIN" init $initflag
  popd >/dev/null || true
  REF_RC=$RC REF_OUT=$OUT
}
# norm and jnorm: a file of the reference with its paths read as the real home's and the real binary's
# (jnorm: JSON, keys and arrays sorted, so only content is compared)
norm() { sed -e "s#$REF_HOME#$HOME_REAL#g" -e "s#$REF_BIN#$BIN#g" "$1"; }
jnorm() { norm "$1" | jq -S 'walk(if type == "array" then sort_by(tojson) else . end)'; }
# registrations_differ: true when the host files under HOME are not what the reference (REF_*) wrote:
# any JSON config, the Codex config, or a skill that is not byte-equal to the embedded one.
registrations_differ() {
  local f
  for f in .claude.json .claude/settings.json .codex/hooks.json .pi/agent/mcp.json; do
    cmp -s <(jnorm "$REF_HOME/$f") <(jq -S 'walk(if type == "array" then sort_by(tojson) else . end)' "$HOME/$f") || return 0
  done
  cmp -s <(norm "$REF_HOME/.codex/config.toml") "$HOME/.codex/config.toml" || return 0
  for f in .claude/skills/qbit-vault/SKILL.md .agents/skills/qbit-vault/SKILL.md; do
    cmp -s "$HOME/$f" /opt/embedded-skill.md || return 0
  done
  return 1
}

# between_swap_and_sync: the new binary runs over the old registrations. Nothing breaks, and doctor says what to run
# when (and only when) a registration is not what the new version would write: that depends on the release being
# upgraded from, not on how this tree differs from it, so the expectation comes from a fresh init of the new binary.
between_swap_and_sync() {
  make_reference "$WORK/ref-pre" /opt/current/qbit-vault
  [[ $REF_RC -eq 0 ]] || fail "setup: a fresh init of the new binary, the reference for the drift" "exit $REF_RC: $(snippet "$REF_OUT")"
  run "$BIN" doctor
  if registrations_differ; then
    note "the registrations of $FROM differ from a fresh $TO init's: doctor must report the drift"
    if [[ $RC -eq 1 ]] && grep -q "run 'qbit-vault sync'" <<<"$OUT"; then
      pass "before sync, doctor exits 1 and says: run 'qbit-vault sync' ($(grep -c "run 'qbit-vault sync'" <<<"$OUT") drifted checks)"
    else
      fail "before sync, doctor reports the drift and the fix" "exit $RC: $(snippet "$OUT")"
    fi
  else
    note "the registrations of $FROM equal a fresh $TO init's: doctor must report nothing to do"
    if [[ $RC -eq 0 && $(tail -n 1 <<<"$OUT") == healthy ]]; then
      pass "before sync, the registrations need no change and doctor exits 0 (healthy)"
    else
      fail "before sync, doctor is healthy when no registration differs" "exit $RC: $(snippet "$OUT")"
    fi
  fi
  eq "before sync, doctor reports no check that is neither ok nor drift" "$(grep -E '^(warn|fail)' <<<"$OUT" | grep -vc "run 'qbit-vault sync'")" 0
  local c
  c=$(jq -r '.mcpServers["qbit-vault"].command' "$HOME/.claude.json")
  RC=0
  python3 -I /usr/local/bin/mcpsmoke "$c" mcp >"$WORK/o" 2>"$WORK/e" || RC=$?
  if [[ $RC -eq 0 ]] && head -n1 "$WORK/o" | grep -q "$TO"; then pass "before sync, the registered MCP entry already runs the new binary ($(head -n1 "$WORK/o"))"; else fail "before sync, the MCP entry runs" "exit $RC $(snippet "$(cat "$WORK/o" "$WORK/e")")"; fi
  run "$BIN" --json list
  [[ $RC -eq 0 ]] && pass "before sync, the new binary lists the old vault" || fail "before sync, list" "$(snippet "$OUT")"
}

uninstall_and_check() {
step "11. uninstall after the upgrade restores what the user had and leaves nothing of qbit-vault"
pty "$P_YN" y -- "$BIN" uninstall
[[ $RC -eq 0 ]] && pass "uninstall exits 0" || fail "uninstall exits 0" "exit $RC: $(snippet "$OUT")"
LEFTQ=$(grep -rlE 'qbit-vault' "$HOME/.claude.json" "$HOME/.claude/settings.json" "$HOME/.codex" "$HOME/.pi" "$HOME/.agents" "$HOME/.claude/skills" 2>/dev/null || true)
[[ -z $LEFTQ ]] && pass "no file of any host mentions qbit-vault any more" || fail "no file of any host mentions qbit-vault" "$LEFTQ"
if [[ $BARE -eq 0 ]]; then
for f in .claude.json .claude/settings.json .codex/hooks.json .pi/agent/mcp.json; do
  if diff <(jq -S . "$WORK/pristine/$f") <(jq -S . "$HOME/$f") >"$WORK/d.txt" 2>&1; then pass "$f is what the user had before qbit-vault (same content)"; else fail "$f is what the user had before qbit-vault" "$(snippet "$(head -n 20 "$WORK/d.txt")")"; fi
done
cmp -s "$WORK/pristine/.codex/config.toml" "$HOME/.codex/config.toml" && pass ".codex/config.toml is byte-identical to the one the user had" || fail ".codex/config.toml is what the user had" "$(snippet "$(diff "$WORK/pristine/.codex/config.toml" "$HOME/.codex/config.toml" | head -n 10)")"
else
for f in .claude.json .claude/settings.json .codex/config.toml .codex/hooks.json .pi/agent/mcp.json; do
  if [[ ! -e $HOME/$f ]]; then pass "$f was created by qbit-vault and is gone with it (the user had none)"; else fail "$f was created by qbit-vault and is gone with it" "$(snippet "$(cat "$HOME/$f")")"; fi
done
fi
[[ ! -e $HOME/.claude/skills/qbit-vault && ! -e $HOME/.agents/skills/qbit-vault ]] && pass "both skill directories are gone" || fail "both skill directories are gone"
if [[ $BARE -eq 0 ]]; then cmp -s "$HOME/.claude/skills/other-skill/SKILL.md" "$WORK/other-skill.md" && pass "the user's own skill is untouched" || fail "the user's own skill is untouched"; fi
[[ -f $VAULT/vault.enc ]] && pass "the vault is kept by uninstall" || fail "the vault is kept by uninstall"

}

finish() {
# ---------------------------------------------------------------- step 12: leak scan

step "12. leak scan: no fixture value or passphrase in any file under HOME or any captured output"
LEAK=$(grep -rlaF -e TESTSECRET_value_ -e "$PASSPHRASE" "$HOME" "$LOG" 2>/dev/null || true)
[[ -z $LEAK ]] && pass "no fixture value or passphrase in $(find "$HOME" -type f | wc -l | tr -d ' ') files under HOME or in $(wc -c <"$LOG" | tr -d ' ') captured bytes" || fail "no leak" "$LEAK"

rm -rf "$WORK" "${FRESH_HOME:-/nonexistent}" 2>/dev/null || true
printf '\n%d passed, %d failed\n' "$PASSES" "$FAILS"
[[ $FAILS -eq 0 ]]
exit $?
}

step "5. upgrade to the current code ($TO), mode $MODE"
case $MODE in
replace | customhome | bare | keychain)
  # what selfupdate.Replace does: write beside the target, then rename over it
  cp /opt/current/qbit-vault "$BIN.new" && chmod 755 "$BIN.new" && mv -f "$BIN.new" "$BIN"
  [[ $? -eq 0 ]] && pass "the binary at $BIN was replaced atomically" || fail "replace the binary"
  # the window between the swap and sync (an agent open, a user who has not run it yet)
  between_swap_and_sync
  run "$BIN" --home "$VAULT" sync
  UPGRADE_OUT=$OUT
  [[ $RC -eq 0 ]] && pass "sync of the new binary exits 0" || fail "sync of the new binary exits 0" "exit $RC: $(snippet "$OUT") $(snippet "$ERR")"
  ;;
nosync)
  # the user swaps the binary and never runs sync; later they uninstall with the new binary
  cp /opt/current/qbit-vault "$BIN.new" && chmod 755 "$BIN.new" && mv -f "$BIN.new" "$BIN"
  [[ $? -eq 0 ]] && pass "the binary at $BIN was replaced and sync was never run" || fail "replace the binary"
  between_swap_and_sync
  uninstall_and_check
  finish
  ;;
moved)
  OLD_BIN=$BIN
  BIN=$HOME/.local/bin/qbit-vault
  mkdir -p "$HOME/.local/bin" && cp /opt/current/qbit-vault "$BIN.new" && chmod 755 "$BIN.new" && mv -f "$BIN.new" "$BIN"
  [[ $? -eq 0 ]] && pass "the new binary is installed in $HOME/.local/bin; the old one stays in $INSTALL_DIR" || fail "install the new binary elsewhere"
  run "$BIN" sync
  UPGRADE_OUT=$OUT
  [[ $RC -eq 0 ]] && pass "sync of the new binary (at another path) exits 0" || fail "sync of the new binary exits 0" "exit $RC: $(snippet "$OUT") $(snippet "$ERR")"
  run "$OLD_BIN" version
  grep -q "^qbit-vault $FROM " <<<"$OUT" && pass "the old binary is untouched ($FROM): the user's own copy is never deleted" || fail "the old binary is untouched" "$OUT"
  ;;
shadowed)
  OLD_BIN=$BIN
  chmod 555 "$INSTALL_DIR"
  [[ ! -w $INSTALL_DIR ]] && pass "the directory of the old binary ($INSTALL_DIR) is not writable by the user" || fail "the old directory is read-only"
  BIN=$HOME/.local/bin/qbit-vault
  RC=0
  QBIT_VAULT_VERSION=$TO QBIT_VAULT_RELEASE_URL=file:///opt/release sh /opt/install-current.sh >"$WORK/o" 2>"$WORK/e" </dev/null || RC=$?
  cat "$WORK/o" "$WORK/e" >>"$LOG"
  OUT=$(cat "$WORK/o") ERR=$(cat "$WORK/e")
  UPGRADE_OUT=$OUT
  [[ $RC -eq 0 ]] && pass "install.sh of this tree exits 0" || fail "install.sh exits 0" "exit $RC: $(snippet "$OUT") $(snippet "$ERR")"
  grep -qF "installed $BIN" <<<"$OUT" && pass "install.sh installed to its default directory: $BIN" || fail "install.sh installed to ~/.local/bin" "$(snippet "$OUT")"
  grep -qF "another qbit-vault at $OLD_BIN comes first on your PATH" <<<"$OUT" && pass "install.sh warned that the old binary comes first on PATH" || fail "install.sh warns about the shadowing binary" "$(snippet "$OUT")"
  grep -qF "agent registrations are up to date" <<<"$OUT" && pass "install.sh ran sync with the new binary" || fail "install.sh ran sync" "$(snippet "$OUT")"
  run "$OLD_BIN" version
  grep -q "^qbit-vault $FROM " <<<"$OUT" && pass "the old binary is untouched ($FROM)" || fail "the old binary is untouched" "$OUT"
  ;;
installer)
  RC=0
  QBIT_VAULT_VERSION=$TO QBIT_VAULT_RELEASE_URL=file:///opt/release sh /opt/install-current.sh >"$WORK/o" 2>"$WORK/e" </dev/null || RC=$?
  cat "$WORK/o" "$WORK/e" >>"$LOG"
  OUT=$(cat "$WORK/o") ERR=$(cat "$WORK/e")
  UPGRADE_OUT=$OUT
  [[ $RC -eq 0 ]] && pass "install.sh of this tree over $FROM exits 0" || fail "install.sh over $FROM exits 0" "exit $RC: $(snippet "$OUT") $(snippet "$ERR")"
  grep -qF "upgrading qbit-vault $FROM -> $TO" <<<"$OUT" && pass "install.sh says: upgrading qbit-vault $FROM -> $TO" || fail "install.sh says upgrading" "$(snippet "$OUT")"
  grep -qF "$BIN" <<<"$OUT" && pass "install.sh replaced the binary where it was ($BIN)" || fail "install.sh replaced the binary where it was" "$(snippet "$OUT")"
  grep -qF "agent registrations are up to date" <<<"$OUT" && pass "install.sh ran sync and says the registrations are up to date" || fail "install.sh ran sync" "$(snippet "$OUT")"
  ;;
*) fail "mode: replace, installer, moved, shadowed, customhome, bare, keychain or nosync" "$MODE" ;;
esac
run "$BIN" version
grep -q "^qbit-vault $TO " <<<"$OUT" && pass "the binary at $BIN is now $TO" || fail "the binary is $TO" "$OUT"
[[ $(sha "$BIN") != "$OLD_SHA" ]] && pass "the installed binary changed" || fail "the installed binary changed"
printf '%s\n' "$UPGRADE_OUT" | sed 's/^/      | /' | head -n 12

# ---------------------------------------------------------------- step 6: after

step "6. after: doctor, secrets, values, grants, audit"
run "$BIN" doctor
[[ $RC -eq 0 ]] && pass "doctor exits 0" || fail "doctor exits 0" "exit $RC: $(snippet "$OUT")"
eq "doctor says healthy" "$(tail -n 1 <<<"$OUT")" healthy
BAD=$(grep -E '^(warn|fail)' <<<"$OUT" || true)
[[ -z $BAD ]] && pass "doctor has no warn or fail line" || fail "doctor has no warn or fail line" "$(snippet "$BAD")"
run "$BIN" --json doctor
eq "doctor --json: every check ok" "$(jq -r '[.checks[] | select(.status != "ok")] | length' <<<"$OUT")" 0

# an old unlock cache must not be an obstacle; if the new binary does not read it, the user unlocks once
run "$BIN" --json list
if [[ $RC -ne 0 ]]; then
  note "the passphrase cache of $FROM is not read by $TO: unlocking once ($(jq -r '.error.code // .refusal.type' <<<"$OUT" 2>/dev/null))"
  pty "$P_PASS" "$PASSPHRASE" -- "$BIN" unlock
  [[ $RC -eq 0 ]] && pass "unlock with the same passphrase works" || fail "unlock with the same passphrase" "$(snippet "$OUT")"
else
  pass "the unlock cache of $FROM is still honoured (no passphrase asked)"
fi

if [[ $HAS_LAYERFLAG -eq 1 ]]; then (cd "$PROJ" && "$BIN" --json list --layer all >"$WORK/after-list.json" 2>>"$LOG"); else (cd "$PROJ" && "$BIN" --json list >"$WORK/after-list.json" 2>>"$LOG"); fi
(cd "$PROJ" && "$BIN" --json grants >"$WORK/after-grants.json" 2>>"$LOG")
(cd "$HOME/proj2" && "$BIN" --json list >"$WORK/after-list-proj2.json" 2>>"$LOG")
eq "list: the same $BEFORE_SECRETS secrets (name, layer)" \
  "$(jq -c '[.secrets[] | [.layer, .name]] | sort' "$WORK/after-list.json")" "$(jq -c '[.secrets[] | [.layer, .name]] | sort' "$WORK/before/list.json")"
# every field the old version listed keeps its value; the new version may add fields (kind, aliases, ...)
CHANGED=$(jq -n --slurpfile a "$WORK/after-list.json" --slurpfile b "$WORK/before/list.json" '
  [$b[0].secrets[] as $o | ($a[0].secrets[] | select(.name == $o.name and .layer == $o.layer)) as $n
   | $o | to_entries[] | select($n[.key] != .value) | "\($o.layer)/\($o.name).\(.key): \(.value|tojson) -> \($n[.key]|tojson)"]')
eq "list: no field of any secret changed (created_at, updated_at, description, binaries, sensitive, ...)" "$CHANGED" "[]"
eq "list: the kinds are 'secret' except the text one" "$(jq -c '[.secrets[] | select((.kind // "secret") == "text") | .name] | sort' "$WORK/after-list.json")" "$([[ $HAS_KIND -eq 1 ]] && echo '["PROJ_DB_HOST"]' || echo '[]')"
eq "list of the second repository: unchanged" "$(jq -c '[.secrets[] | [.layer, .name]]' "$WORK/after-list-proj2.json")" "$(jq -c '[.secrets[] | [.layer, .name]]' "$WORK/before/list-proj2.json")"
[[ $HAS_ALIAS -eq 1 ]] && eq "alias GH_TOKEN of GITHUB_TOKEN kept" "$(jq -c '[.secrets[] | select(.name == "GITHUB_TOKEN") | .aliases] | .[0]' "$WORK/after-list.json")" '["GH_TOKEN"]'
[[ $HAS_KIND -eq 0 ]] && eq "list: an old secret gets the kind secret by default" "$(jq -c '[.secrets[].kind] | unique' "$WORK/after-list.json")" '["secret"]'

# grants: each one that existed still applies and nothing wider appeared
NEWGRANTS=$(jq -n --slurpfile a "$WORK/after-grants.json" --slurpfile b "$WORK/before/grants.json" '
  [$b[0].grants[] as $o | select([$a[0].grants[] | select(.name == $o.name and .layer == $o.layer and .scope == $o.scope and .session == $o.session and .expires_at == $o.expires_at)] | length != 1) | "\($o.layer)/\($o.name) \($o.scope)"]')
eq "grants: every grant of $FROM is still there with the same scope, session and expiry" "$NEWGRANTS" "[]"
eq "grants: no grant appeared that the user never gave" "$(jq -r '.grants | length' "$WORK/after-grants.json")" "$BEFORE_GRANTS"

# nothing above wrote the vault: the swap, sync, doctor, list, grants and audit --verify are read-only for the encrypted files
BM=$(cd "$VAULT" && sha256sum -c "$WORK/before/files.sha" 2>&1 | grep -v ': OK$' || true)
[[ -z $BM ]] && pass "vault.enc, key.enc, grants.enc and keys/retired.enc are byte-identical after the swap, sync and the read-only commands" || fail "the encrypted files are untouched by the upgrade and by read-only commands" "$(snippet "$BM")"

for n in GITHUB_TOKEN NPM_TOKEN PROJ_API_KEY PROJ_DB_HOST REPLACED_KEY; do
  eq "after: $n value hash equals what was stored, under its project grant" "$(xhash "$SESS" "$n")" "$(fixhash "$n")"
done
eq "after: DEPLOY_SESSION_KEY value hash, under its session grant" "$(xhash "$SESS" DEPLOY_SESSION_KEY)" "$(fixhash DEPLOY_SESSION_KEY)"
eq "after: DEPLOY_SESSION_KEY is refused for another session" "$(xhash "$OTHER_SESS" DEPLOY_SESSION_KEY)" "REFUSED:grant_required"
[[ $HAS_ALL -eq 1 ]] && eq "after: ALLPROJ_TOKEN value hash, under its all_projects grant" "$(xhash "$OTHER_SESS" ALLPROJ_TOKEN)" "$(fixhash ALLPROJ_TOKEN)"
[[ $HAS_ALIAS -eq 1 ]] && eq "after: the alias injects the value of GITHUB_TOKEN" "$(xhash "$SESS" GH_TOKEN)" "$(fixhash GITHUB_TOKEN)"
eq "after: ONE_SHOT_TOKEN's once grant is still unspent: first exec runs" "$(xhash "$SESS" ONE_SHOT_TOKEN)" "$(fixhash ONE_SHOT_TOKEN)"
eq "after: ...and the second is refused (the once grant is spent)" "$(xhash "$SESS" ONE_SHOT_TOKEN)" "REFUSED:grant_required"
eq "after: NO_GRANT_TOKEN is still refused (nothing was granted by the upgrade)" "$(xhash "$OTHER_SESS" NO_GRANT_TOKEN)" "REFUSED:grant_required"
eq "after: SENSITIVE_TOKEN is still refused" "$(xhash "$OTHER_SESS" SENSITIVE_TOKEN)" "REFUSED:grant_required"
# a new grant on the new binary, for the secrets that had none: the value is the stored one
grantsecret NO_GRANT_TOKEN global session "$OTHER_SESS"
eq "after: NO_GRANT_TOKEN value hash after a new grant" "$(xhash "$OTHER_SESS" NO_GRANT_TOKEN)" "$(fixhash NO_GRANT_TOKEN)"
grantsecret SENSITIVE_TOKEN global once "$OTHER_SESS"
eq "after: SENSITIVE_TOKEN value hash after a once grant" "$(xhash "$OTHER_SESS" SENSITIVE_TOKEN)" "$(fixhash SENSITIVE_TOKEN)"

eq "after: the user's own dumpguard.yaml rule still refuses its command (the guard was extended, not replaced)" "$(customrule)" dump_command
run "$BIN" audit --verify
[[ $RC -eq 0 ]] && pass "audit --verify exits 0 (the chain of $FROM continues in $TO)" || fail "audit --verify" "exit $RC: $(snippet "$OUT") $(snippet "$ERR")"
B=$(wc -l <"$WORK/before/audit.jsonl")
cmp -s "$WORK/before/audit.jsonl" <(head -n "$B" "$VAULT/audit.jsonl") && pass "audit: the first $B records are byte-identical" || fail "audit: the first $B records are byte-identical"
[[ $(wc -l <"$VAULT/audit.jsonl") -ge $B ]] && pass "audit: $(wc -l <"$VAULT/audit.jsonl") records now (grew by the new work)" || fail "audit shrank"

# ---------------------------------------------------------------- step 7: hosts

step "7. hosts: one entry each, pointing at the new binary, hooks once, deny current, skill current"
CJ=$HOME/.claude.json ST=$HOME/.claude/settings.json CX=$HOME/.codex/config.toml CH=$HOME/.codex/hooks.json PI=$HOME/.pi/agent/mcp.json
eq "claude.json: exactly one qbit-vault MCP entry" "$(jq -r '[.mcpServers | to_entries[] | select(.key | test("qbit"; "i"))] | length' "$CJ")" 1
eq "claude.json: it points at the installed binary, args [mcp]" "$(jq -c '.mcpServers["qbit-vault"] | [.command, .args]' "$CJ")" "[\"$BIN\",[\"mcp\"]]"
if [[ $BARE -eq 0 ]]; then eq "claude.json: any other server is untouched" "$(jq -c '[.mcpServers["other-mcp"], .numStartups, .theme]' "$CJ")" '[{"command":"npx","args":["-y","other-mcp"]},42,"dark"]'; fi
eq "settings.json: the qbit-vault hooks, each once (statusMessage)" \
  "$(jq -r '[.hooks[][] | .hooks[] | .statusMessage? // empty | select(startswith("qbit-vault "))] | sort | .[]' "$ST" | tr '\n' ',')" \
  "qbit-vault hook post-bash,qbit-vault hook post-read,qbit-vault hook pre-bash,qbit-vault hook pre-write,qbit-vault hook user-prompt,qbit-vault search output guard,"
eq "settings.json: every qbit-vault hook runs the installed binary" "$(jq -r --arg b "$BIN" '[.hooks[][] | .hooks[] | select((.statusMessage? // "") | startswith("qbit-vault ")) | .command] | unique | if . == [$b] then "ok" else tostring end' "$ST")" ok
eq "settings.json: deny rules are the current two for this vault home, once each" "$(jq -c --arg v "$VAULT" '[.permissions.deny[] | select(contains($v))] | sort' "$ST")" "[\"Edit(/$VAULT/**)\",\"Read(/$VAULT/**)\"]"
if [[ $BARE -eq 0 ]]; then eq "settings.json: the user's own entries intact (deny, allow, model, Stop hook, another tool's hook)" \
  "$(jq -c '[.permissions.deny[0], .permissions.allow, .model, .hooks.Stop, ([.hooks.PreToolUse[] | select(.matcher == "Bash") | .hooks[] | select(.command == "/usr/local/bin/gentle-ai-guard")] | length)]' "$ST")" \
  '["Read(./.env)",["Bash(git status)"],"opus",[{"hooks":[{"type":"command","command":"notify-send done"}]}],1]'; fi
eq "codex config.toml: exactly one [mcp_servers.qbit-vault] table" "$(grep -c '^\[mcp_servers.qbit-vault\]' "$CX")" 1
eq "codex config.toml: the table points at the installed binary" "$(awk '/^\[mcp_servers.qbit-vault\]/{f=1;next} /^\[/{f=0} f && /^command/' "$CX")" "command = \"$BIN\""
if [[ $BARE -eq 0 ]]; then grep -q 'model = "gpt-5"   # keep me' "$CX" && grep -q '^\[mcp_servers.x\]' "$CX" && pass "codex config.toml: the user's lines and [mcp_servers.x] intact" || fail "codex config.toml: the user's lines intact" "$(snippet "$(cat "$CX")")"; fi
eq "codex hooks.json: our two hooks once each" "$(jq -r '[.hooks[][] | .hooks[] | select((.statusMessage // "") | startswith("qbit-vault hook ")) | .statusMessage] | sort | join(",")' "$CH")" "qbit-vault hook post-bash,qbit-vault hook pre-write"
eq "codex hooks.json: every hook of ours runs the installed binary" "$(jq -r --arg b "$BIN" '[.hooks[][] | .hooks[] | select((.statusMessage // "") | startswith("qbit-vault hook ")) | .command | startswith($b + " hook ")] | all' "$CH")" true
if [[ $BARE -eq 0 ]]; then eq "codex hooks.json: the other tool's hook is intact" "$(jq -c '[.hooks.PostToolUse[] | .hooks[] | select(.command == "/opt/orca/orca-hook post") | .timeout]' "$CH")" "[20]"; fi
if [[ $BARE -eq 0 ]]; then eq "pi mcp.json: exactly one qbit-vault MCP entry, current binary, and the user's server" "$(jq -c '[(.mcpServers | to_entries | map(select(.key | test("qbit"; "i"))) | length), .mcpServers["qbit-vault"].command, .mcpServers["qbit-vault"].args, .mcpServers["pi-other"].command]' "$PI")" "[1,\"$BIN\",[\"mcp\"],\"pi-other\"]"; fi
if [[ $BARE -eq 1 ]]; then eq "pi mcp.json: exactly one qbit-vault MCP entry, current binary" "$(jq -c '[(.mcpServers | to_entries | map(select(.key | test("qbit"; "i"))) | length), .mcpServers["qbit-vault"].command, .mcpServers["qbit-vault"].args]' "$PI")" "[1,\"$BIN\",[\"mcp\"]]"; fi
for s in "$HOME/.claude/skills/qbit-vault/SKILL.md" "$HOME/.agents/skills/qbit-vault/SKILL.md"; do
  cmp -s "$s" /opt/embedded-skill.md && pass "skill $s is byte-equal to the embedded $TO skill" || fail "skill $s is byte-equal to the embedded skill"
done
STALE=$(grep -rlF 'Managed by qbit-vault' "$HOME" --include='*.md' --include='*.mdc' 2>/dev/null | grep -v -e "^$HOME/.claude/skills/qbit-vault/SKILL.md$" -e "^$HOME/.agents/skills/qbit-vault/SKILL.md$" -e '^'"$VAULT"'/backups/' || true)
[[ -z $STALE ]] && pass "no other managed skill copy anywhere under HOME" || fail "no stale skill copy" "$STALE"
STALEDIR=$(find "$HOME" -path "$VAULT" -prune -o \( -path '*/skills/*' -o -path '*/commands/*' \) -iname '*qbit*' -print 2>/dev/null | grep -v -e "^$HOME/.claude/skills/qbit-vault$" -e "^$HOME/.agents/skills/qbit-vault$" -e "^$HOME/.claude/skills/qbit-vault/SKILL.md$" -e "^$HOME/.agents/skills/qbit-vault/SKILL.md$" || true)
[[ -z $STALEDIR ]] && pass "no other qbit-vault skill or command directory under HOME" || fail "no stale skill directory" "$STALEDIR"
if [[ $BARE -eq 0 ]]; then cmp -s "$HOME/.claude/skills/other-skill/SKILL.md" "$WORK/other-skill.md" && cmp -s "$HOME/.agents/skills/other-skill/SKILL.md" "$WORK/other-skill.md" && pass "the user's own skills are untouched" || fail "the user's own skills are untouched"; fi

# the registered entries actually run the new binary
CMD=$(jq -r '.mcpServers["qbit-vault"].command' "$CJ")
RC=0
python3 -I /usr/local/bin/mcpsmoke "$CMD" mcp >"$WORK/o" 2>"$WORK/e" || RC=$?
cat "$WORK/o" "$WORK/e" >>"$LOG"
OUT=$(cat "$WORK/o")
[[ $RC -eq 0 ]] && pass "the claude.json MCP entry starts: $(head -n1 <<<"$OUT" | cut -c1-80)" || fail "the claude.json MCP entry starts" "exit $RC: $(snippet "$OUT") $(snippet "$(cat "$WORK/e")")"
eq "the MCP server of the entry serves the eight tools" "$(sed -n 2p <<<"$OUT")" "secret_check,secret_exec,secret_exec_start,secret_exec_status,secret_exec_stop,secret_list,secret_manage,secret_request"
grep -q "$TO" <<<"$(head -n1 <<<"$OUT")" && pass "the MCP server reports version $TO" || fail "the MCP server reports $TO" "$(head -n1 <<<"$OUT")"
EV='{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"ls"},"cwd":"/tmp","session_id":"abc123"}'
EVBAD='{"hook_event_name":"PreToolUse","tool_name":"Bash","tool_input":{"command":"qbit-vault set X"},"cwd":"/tmp","session_id":"abc123"}'
for k in pre-bash post-bash post-read pre-write user-prompt; do
  C=$(jq -r --arg k "$k" '[.hooks[][] | .hooks[] | select(.statusMessage == "qbit-vault hook \($k)") | .command][0]' "$ST")
  A=$(jq -c --arg k "$k" '[.hooks[][] | .hooks[] | select(.statusMessage == "qbit-vault hook \($k)") | .args][0]' "$ST")
  RC=0
  printf '%s' "$EV" | "$C" $(jq -r '.[]' <<<"$A") >"$WORK/o" 2>"$WORK/e" || RC=$?
  [[ $RC -eq 0 ]] && pass "claude hook $k runs (exit 0)" || fail "claude hook $k runs" "exit $RC $(snippet "$(cat "$WORK/e")")"
done
OUT=$(printf '%s' "$EVBAD" | "$BIN" hook pre-bash 2>&1)
grep -q 'user-only' <<<"$OUT" && pass "pre-bash hook denies a user-only command with the current text" || fail "pre-bash hook denies a user-only command" "$(snippet "$OUT")"
CC=$(jq -r '[.hooks[][] | .hooks[] | select(.statusMessage == "qbit-vault hook post-bash") | .command][0]' "$CH")
RC=0
printf '%s' '{"hook_event_name":"PostToolUse","tool_name":"Bash","tool_input":{"command":"ls"},"tool_response":{"stdout":"hi"}}' | sh -c "$CC" >"$WORK/o" 2>"$WORK/e" || RC=$?
[[ $RC -eq 0 ]] && pass "codex hook post-bash runs (exit 0)" || fail "codex hook post-bash runs" "exit $RC $(snippet "$(cat "$WORK/e")")"

# ---------------------------------------------------------------- step 8: receipts, backups, files

step "8. receipts and backups are kept; nothing from $FROM is left that $TO does not use"
MISS=""
while IFS= read -r p; do [[ -z $p ]] && continue; [[ -e $p ]] || MISS+="$p "; done <<<"$RECEIPT_PATHS"
[[ -z $MISS ]] && pass "every path in the receipts of $FROM (configs and snapshot backups) still exists" || fail "receipts: paths still exist" "$MISS"
BM=$(cd "$VAULT" && sha256sum -c "$WORK/before/backups.sha" 2>&1 | grep -v ': OK$' || true)
[[ -z $BM ]] && pass "every backup snapshot of $FROM is byte-identical ($(wc -l <"$WORK/before/backups.sha") files)" || fail "backups kept byte-identical" "$(snippet "$BM")"
LOSTR=$(jq -n --slurpfile a "$VAULT/state.json" --slurpfile b "$WORK/before/state.json" '
  [$b[0].hosts | to_entries[] | .key as $h | .value.receipts | to_entries[] | select(($a[0].hosts[$h].receipts[.key] // null) == null) | "\($h).\(.key)"]')
eq "state.json: every host step receipt of $FROM is still recorded" "$LOSTR" "[]"
eq "state.json: the first snapshot of every step is kept (the 'original' it can revert to)" \
  "$(jq -n --slurpfile a "$VAULT/state.json" --slurpfile b "$WORK/before/state.json" '[$b[0].hosts | to_entries[] | .key as $h | .value.receipts | to_entries[] | select(($a[0].hosts[$h].receipts[.key].snapshot.backup // null) != (.value.snapshot.backup // null) and ($a[0].hosts[$h].receipts[.key].original.backup // null) != (.value.snapshot.backup // null)) | "\($h).\(.key)"]')" "[]"
eq "state.json: same vault_id and device_id" "$(jq -c '[.vault_id, .device_id]' "$VAULT/state.json")" "$(jq -c '[.vault_id, .device_id]' "$WORK/before/state.json")"
[[ $(sha "$VAULT/key.enc") == $(grep ' key.enc$' "$WORK/before/files.sha" | cut -d' ' -f1) ]] && pass "key.enc is byte-identical (the master key was not re-wrapped)" || fail "key.enc unchanged"
# the home of a fresh install of the current version, for the comparison
export FRESH_HOME=/home/qbv/ref
make_reference "$FRESH_HOME" "$BIN"
FRESH_VAULT=$REF_VAULT
[[ $REF_RC -eq 0 ]] && pass "a fresh $TO init in a clean home (the reference)" || fail "a fresh $TO init" "exit $REF_RC: $(snippet "$REF_OUT")"
for f in .claude.json .claude/settings.json .codex/hooks.json .pi/agent/mcp.json; do
  if diff <(jnorm "$FRESH_HOME/$f") <(jq -S 'walk(if type == "array" then sort_by(tojson) else . end)' "$HOME/$f") >"$WORK/d.txt" 2>&1; then pass "$f equals a fresh $TO install's (same content, order aside)"; else fail "$f equals a fresh $TO install's" "$(snippet "$(head -n 30 "$WORK/d.txt")")"; fi
done
if diff <(norm "$FRESH_HOME/.codex/config.toml") "$HOME/.codex/config.toml" >"$WORK/d.txt" 2>&1; then pass ".codex/config.toml equals a fresh $TO install's"; else fail ".codex/config.toml equals a fresh $TO install's" "$(snippet "$(head -n 30 "$WORK/d.txt")")"; fi
# the order of the user's own hooks relative to each other is the one they had
if [[ $BARE -eq 0 ]]; then eq "settings.json: the user's hooks keep their order (PreToolUse starts with the other tool's)" "$(jq -r '.hooks.PreToolUse[0].hooks[0].command' "$ST")" "/usr/local/bin/gentle-ai-guard"; fi

# receipts: for every file they name, the last step that wrote it recorded the hash of the bytes there now
# (an earlier step on the same file, hooks before deny, is superseded by design)
UNMATCHED=$(jq -r '[.hosts[].receipts[].path] | unique[]' "$VAULT/state.json" 2>/dev/null | while read -r path; do
  have=$(sha "$path" 2>/dev/null || echo missing)
  jq -e --arg p "$path" --arg h "$have" '[.hosts[].receipts[] | select(.path == $p and .sha256 == $h)] | length > 0' "$VAULT/state.json" >/dev/null || printf '%s ' "$path"
done)
[[ -z $UNMATCHED ]] && pass "state.json: every file the receipts name has a receipt with the hash of its bytes now" || fail "state.json: a receipt matches the current bytes of every file" "$UNMATCHED"
# what each receipt says about the file BEFORE qbit-vault touched it (created, and the original: the first snapshot,
# which a fresh receipt keeps in snapshot and a re-applied one in original) is what a fresh install records
shape() { jq -S '[.hosts | to_entries[] | .key as $h | .value | {host: $h, registered: (.registered | sort), steps: (.receipts | to_entries | map({step: .key, created: .value.created, original_existed: (if .value.original.path != "" then .value.original.existed else .value.snapshot.existed end)}))}]' "$1"; }
if diff -U9 <(shape "$FRESH_VAULT/state.json") <(shape "$VAULT/state.json") >"$WORK/d.txt" 2>&1; then pass "state.json: hosts, steps, what each receipt says qbit-vault created and what the file was before equal a fresh $TO install's"; else fail "state.json receipt shapes equal a fresh install's" "$(snippet "$(head -n 40 "$WORK/d.txt")")"; fi
# no field of state.json that a fresh install does not write (a stale field of an old format); counters of use excepted
fieldpaths() { jq -r '[paths | map(select(type == "string")) | join(".")] | map(gsub("receipts\\.[a-z]+\\."; "receipts.STEP.") | gsub("hosts\\.[a-z-]+\\."; "hosts.HOST.")) | unique[]' "$1"; }
EXTRAF=$(comm -23 <(fieldpaths "$VAULT/state.json") <(fieldpaths "$FRESH_VAULT/state.json") | grep -v -e '^grants_writes$' -e '^usage_writes$' -e 'original\.backup$' -e '^roots' -e '^remote' | tr '\n' ' ')
[[ -z $EXTRAF ]] && pass "state.json: no field a fresh $TO install does not write" || fail "state.json: fields a fresh install does not write" "$EXTRAF"
inventory "$VAULT" | grep -v '^\./backups/' >"$WORK/inv-up.txt"
inventory "$FRESH_VAULT" | grep -v '^\./backups/' >"$WORK/inv-fresh.txt"
EXTRA=$(comm -23 "$WORK/inv-up.txt" "$WORK/inv-fresh.txt" | grep -v -e '^\./usage' -e '^\./grants.enc$' -e '^\./dumpguard.yaml$' -e '^\./keys/retired.enc$' || true)
MISSING=$(comm -13 "$WORK/inv-up.txt" "$WORK/inv-fresh.txt" | grep -v -e '^\./usage' -e '^\./grants.enc$' -e '^\./dumpguard.yaml$' -e '^\./keys/retired.enc$' || true)
[[ -z $EXTRA ]] && pass "vault home: no file a fresh $TO install does not have" || fail "vault home: files a fresh $TO install does not have" "$(snippet "$EXTRA")"
note "vault home: in a fresh install only (created on first use, not left over): $(snippet "${MISSING:-none}")"
inventory "$HOME" | grep -v -e '^\./\.qbit-vault/' -e '^\./vaults/' -e '^\./proj' -e '^\./\.local/' -e '^\./go/' -e "^\./$SHADOW_NAME/" -e '^\./\.cache/' >"$WORK/inv-home-up.txt"
inventory "$FRESH_HOME" | grep -v -e '^\./\.qbit-vault/' -e '^\./vaults/' -e '^\./\.local/' >"$WORK/inv-home-fresh.txt"
HX=$(diff "$WORK/inv-home-up.txt" "$WORK/inv-home-fresh.txt" || true)
[[ -z $HX ]] && pass "HOME outside the vault: the same files as a fresh install (hosts, skills, configs)" || fail "HOME outside the vault: same files as a fresh install" "$(snippet "$HX")"
OLDBIN=$(find "$HOME" -name 'qbit-vault*' -type f -not -path "$VAULT/*" -not -path "$HOME/.claude/skills/*" -not -path "$HOME/.agents/skills/*" 2>/dev/null | sort | tr '\n' ' ')
eq "no stray binary or copy of qbit-vault under HOME (the old one stays only where the user put it)" "$OLDBIN" "$(printf '%s\n' "$BIN" ${OLD_BIN:+"$OLD_BIN"} | sort | tr '\n' ' ')"
if [[ -n $OLD_BIN ]]; then
  OLDREF=$(grep -rlF "$OLD_BIN" "$HOME/.claude.json" "$HOME/.claude/settings.json" "$HOME/.codex" "$HOME/.pi" "$VAULT/state.json" 2>/dev/null || true)
  [[ -z $OLDREF ]] && pass "no host config and no receipt names the old binary path $OLD_BIN" || fail "no file names the old binary path" "$OLDREF"
fi
if [[ $CUSTOM_HOME -eq 1 ]]; then
  eq "custom vault home: the MCP entries carry QBIT_VAULT_HOME=$VAULT" "$(jq -c '[.mcpServers["qbit-vault"].env.QBIT_VAULT_HOME]' "$CJ")" "[\"$VAULT\"]"
  eq "custom vault home: the default home was never created" "$([[ -e $HOME/.qbit-vault ]] && echo created || echo absent)" absent
fi
LEFT=$(ls -A "$VAULT/run" 2>/dev/null | head -n 5 || true)
[[ -z $LEFT ]] && pass "run/: no leftover exec or agent directory" || fail "run/: leftovers" "$LEFT"
eq "permissions: vault home is owner-only" "$(stat -c %a "$VAULT")" 700

# the encrypted backups the old version took are still usable: restore the oldest one in a copy of the vault (before more saves rotate it out: the vault keeps 20)
REAL_N=$("$BIN" --json list --layer all 2>>"$LOG" </dev/null | jq -r '.secrets | length')
cp -a "$VAULT" "$WORK/vcopy"
run "$BIN" --home "$WORK/vcopy" --json restore --list
OLDEST=$(jq -r '[.backups[]? | .id] | last // empty' <<<"$OUT")
if [[ -n $OLDEST ]]; then pass "restore --list shows $(jq -r '.backups | length' <<<"$OUT") backups, the oldest is $OLDEST"; else fail "restore --list shows the backups" "$(snippet "$OUT")"; fi
run "$BIN" --home "$WORK/vcopy" --json restore --from "$OLDEST" --yes
[[ $RC -eq 0 ]] && pass "restore --from $OLDEST (a backup of $FROM) exits 0 on the copy" || fail "restore of an old backup" "exit $RC: $(snippet "$OUT") $(snippet "$ERR")"
run "$BIN" --home "$WORK/vcopy" --json list --layer all
[[ $RC -eq 0 && $(jq -r '.ok' <<<"$OUT") == true ]] && pass "the restored copy opens and lists ($(jq -r '.secrets | length' <<<"$OUT") secrets)" || fail "the restored copy opens" "exit $RC: $(snippet "$OUT")"
# the newest backup of the old version holds nearly everything: restore it in a second copy
cp -a "$VAULT" "$WORK/vcopy2"
run "$BIN" --home "$WORK/vcopy2" --json restore --list
NEWEST=$(jq -r '[.backups[]? | .id] | first // empty' <<<"$OUT")
run "$BIN" --home "$WORK/vcopy2" --json restore --from "$NEWEST" --yes
[[ $RC -eq 0 ]] && pass "restore --from $NEWEST (the newest backup of $FROM) exits 0 on a second copy" || fail "restore of the newest old backup" "exit $RC: $(snippet "$OUT") $(snippet "$ERR")"
run "$BIN" --home "$WORK/vcopy2" --json list --layer all
[[ $(jq -r '.secrets | length' <<<"$OUT") -ge 10 ]] && pass "it lists $(jq -r '.secrets | length' <<<"$OUT") secrets, as the old vault had when that backup was taken" || fail "the newest old backup holds the secrets" "$(snippet "$OUT")"
run "$BIN" --home "$VAULT" --json list --layer all
eq "the real vault was not touched by the restore of the copy" "$(jq -r '.secrets | length' <<<"$OUT")" "$REAL_N"

# ---------------------------------------------------------------- step 9: features of the new version on the old vault

step "9. the new version's features on the old vault: ssh agent, TUI, list of everything"
# The vault prunes its own snapshots (backups/<ts>/vault.enc + state.json, files only) to the newest 20; the snapshots of
# host configs (backups/<ts>/<mirrored absolute path>/..., a directory tree) are never pruned: a receipt needs them.
# The files of $FROM's backups are listed by sha256 in before/backups.sha; the vault ones are two levels deep.
grep -E '^[0-9a-f]+  backups/[^/]+/[^/]+$' "$WORK/before/backups.sha" >"$WORK/before/backups-vault.sha" || true
grep -vE '^[0-9a-f]+  backups/[^/]+/[^/]+$' "$WORK/before/backups.sha" >"$WORK/before/backups-host.sha" || true
vault_snapshots() { local n=0 d; for d in "$VAULT"/backups/*/; do [[ -z $(find "$d" -mindepth 1 -type d -print -quit) ]] && n=$((n + 1)); done; echo "$n"; }
SNAPS_BEFORE=$(vault_snapshots)
for i in $(seq 1 25); do setsecret "STRESS_KEY_$i" global; done
MISS=""
while IFS= read -r p; do [[ -z $p ]] && continue; [[ -e $p ]] || MISS+="$p "; done <<<"$RECEIPT_PATHS"
[[ -z $MISS ]] && pass "25 more vault saves: the host snapshots of $FROM's receipts are still all there" || fail "host snapshots survive the pruning of vault backups" "$MISS"
eq "25 more vault saves prune the vault's own snapshots to exactly 20 (it had $SNAPS_BEFORE)" "$(vault_snapshots)" 20
STILL=$(cd "$VAULT" && awk '{print $2}' "$WORK/before/backups-vault.sha" | while read -r f; do [[ -e $f ]] && echo "$f"; done)
eq "...and the $(wc -l <"$WORK/before/backups-vault.sha") files of $FROM's vault snapshots were the ones pruned (the oldest go first)" "$STILL" ""
BM=$(cd "$VAULT" && sha256sum -c "$WORK/before/backups-host.sha" 2>&1 | grep -v ': OK$' || true)
[[ -z $BM ]] && pass "...and the $(wc -l <"$WORK/before/backups-host.sha") host config snapshot files of $FROM are still there, byte for byte" || fail "host config snapshots of $FROM kept byte for byte" "$(snippet "$BM")"
BM=$(cd "$VAULT" && sha256sum -c --ignore-missing "$WORK/before/backups.sha" 2>&1 | grep -v ': OK$' || true)
[[ -z $BM ]] && pass "...and no file of $FROM's backups that is still there was changed" || fail "no remaining backup of $FROM was changed" "$(snippet "$BM")"
# previous value (STORAGE.md § Previous value): the value $FROM replaced is still the previous one, and revert
# returns exactly it (a different value from the current one), then undoes itself; each revert ends the grants
if [[ $HAS_REVERT -eq 1 ]]; then
  PU=$(cd "$PROJ" && "$BIN" --json list --layer all 2>>"$LOG" </dev/null | jq -r '[.secrets[] | select(.name == "REPLACED_KEY") | .previous_until // ""] | first // ""')
  [[ -n $PU ]] && pass "REPLACED_KEY still carries its previous value after the upgrade (recoverable until $PU)" || fail "REPLACED_KEY still carries its previous value" "no previous_until in the list"
  inside "$PROJ" pty "$P_YN" y -- "$BIN" revert REPLACED_KEY --global
  [[ $RC -eq 0 ]] && pass "revert REPLACED_KEY exits 0" || fail "revert REPLACED_KEY" "exit $RC: $(snippet "$OUT") $(snippet "$ERR")"
  eq "revert ended the grants of REPLACED_KEY (as any replacement does)" "$(xhash "$SESS" REPLACED_KEY)" "REFUSED:grant_required"
  grantsecret REPLACED_KEY global project
  eq "revert returned the value $FROM had replaced (not the current one)" "$(xhash "$SESS" REPLACED_KEY)" "$(fixhash REPLACED_KEY_OLD)"
  inside "$PROJ" pty "$P_YN" y -- "$BIN" revert REPLACED_KEY --global
  grantsecret REPLACED_KEY global project
  eq "a second revert undoes the first: the current value is back" "$(xhash "$SESS" REPLACED_KEY)" "$(fixhash REPLACED_KEY)"
fi
ssh-keygen -q -t ed25519 -N '' -C upgrade-test -f "$WORK/id_upg" >/dev/null 2>&1
PUB=$(cut -d' ' -f1,2 "$WORK/id_upg.pub")
inside "$PROJ" pty -- "$BIN" ssh-import UPG_SSH_KEY --file "$WORK/id_upg" --global --yes
[[ $RC -eq 0 ]] && pass "ssh-import of a key made after the upgrade" || fail "ssh-import" "exit $RC: $(snippet "$OUT")"
grantsecret UPG_SSH_KEY global session "$SESS"
RC=0
J=$(cd "$PROJ" && "$BIN" --json exec --session "$SESS" --ssh-agent UPG_SSH_KEY -- ssh-add -L 2>>"$LOG" </dev/null) || RC=$?
if [[ $(jq -r '.ok' <<<"$J" 2>/dev/null) == true ]] && [[ $(jq -r '.stdout' <<<"$J" | cut -d' ' -f1,2) == "$PUB" ]]; then pass "exec --ssh-agent lends the key: ssh-add -L shows its public key"; else fail "exec --ssh-agent" "rc=$RC $(snippet "$J")"; fi
RC=0
timeout 60 ptyrun --timeout 40 --settle 3 -e '(?i)vault' q -- env TERM=xterm "$BIN" >"$WORK/tui.out" 2>&1 || RC=$?
[[ $RC -eq 0 ]] && pass "the TUI starts on the upgraded vault and quits with q (exit 0)" || fail "the TUI starts and quits" "exit $RC: $(snippet "$(head -c 400 "$WORK/tui.out")")"
grep -qiE 'qbit|vault' "$WORK/tui.out" && pass "the TUI drew its screen" || fail "the TUI drew its screen" "$(snippet "$(head -c 300 "$WORK/tui.out")")"
run "$BIN" --json list
eq "list after all of that: ok" "$(jq -r '.ok' <<<"$OUT")" true

# ---------------------------------------------------------------- step 10: second sync is a no-op

step "10. a second sync changes nothing"
snapshot_tree() { find "$HOME" -type f -not -path "$HOME/.cache/*" -not -path "$VAULT/run/*" -not -name vault.lock -not -path "$VAULT/audit.*" -print0 | sort -z | xargs -0 sha256sum; }
snapshot_tree >"$WORK/tree1.txt"
AUDIT1=$(wc -l <"$VAULT/audit.jsonl")
run "$BIN" sync
[[ $RC -eq 0 ]] && pass "second sync exits 0" || fail "second sync exits 0" "exit $RC $(snippet "$OUT")"
for h in claude-code codex pi; do
  grep -q "^host $h: up to date" <<<"$OUT" && pass "second sync: host $h up to date (nothing rewritten)" || fail "second sync: host $h up to date" "$(snippet "$OUT")"
done
snapshot_tree >"$WORK/tree2.txt"
if diff "$WORK/tree1.txt" "$WORK/tree2.txt" >"$WORK/d.txt"; then pass "second sync wrote no file (every file under HOME has the same hash, no new backup)"; else fail "second sync wrote no file" "$(snippet "$(head -n 10 "$WORK/d.txt")")"; fi
eq "second sync wrote no audit record" "$(wc -l <"$VAULT/audit.jsonl")" "$AUDIT1"
RC=0
(cd "$PROJ" && "$BIN" --json exec --session "$SESS" --secret NPM_TOKEN -- true >/dev/null 2>&1 </dev/null) || RC=$?
[[ $RC -eq 0 ]] && pass "exec works after the second sync" || fail "exec works after the second sync"

# ---------------------------------------------------------------- step 10b: old files, new binary

step "10b. what the old version left for the user to keep: its export file and its encrypted backups"
FV() { env "HOME=$FRESH_HOME" "QBIT_VAULT_HOME=$FRESH_VAULT" "$@"; }
inside "$PROJ" pty "$P_EXPORT" "$EXPORT_PASS" -- env "HOME=$FRESH_HOME" "QBIT_VAULT_HOME=$FRESH_VAULT" "$BIN" import --from-export "$WORK/old.qvx" --yes
[[ $RC -eq 0 ]] && pass "import --from-export of the file $FROM wrote loads into a fresh vault of $TO" || fail "import --from-export of the old file" "exit $RC: $(snippet "$OUT")"
(cd "$PROJ" && FV "$BIN" --json list --layer all >"$WORK/imported.json" 2>>"$LOG")
eq "the import brought every secret back to its own layer" "$(jq -c '[.secrets[] | [.layer, .name]] | sort' "$WORK/imported.json")" "$(jq -c '[.secrets[] | [.layer, .name]] | sort' "$WORK/before/list.json")"
for pair in "GITHUB_TOKEN global" "PROJ_API_KEY project"; do
  set -- $pair
  inside "$PROJ" pty "$P_YN" y -- env "HOME=$FRESH_HOME" "QBIT_VAULT_HOME=$FRESH_VAULT" "$BIN" --session "$SESS" grant "$1" --"$2" --scope session
  J=$(cd "$PROJ" && FV "$BIN" --json exec --session "$SESS" --secret "$1" -- sh "$WORK/hash.sh" "$1" 2>>"$LOG" </dev/null)
  eq "imported $1 has the value that was stored under $FROM" "$(jq -r '.stdout // "no"' <<<"$J" | tr -d '\n')" "$(fixhash "$1")"
done

# ---------------------------------------------------------------- step 11: uninstall leaves nothing of ours

uninstall_and_check
finish
