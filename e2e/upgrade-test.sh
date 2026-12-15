#!/usr/bin/env bash
# Upgrade-path e2e battery (docs/TESTING.md § Tier 2 item 11).
#
#   bash e2e/upgrade-test.sh
#
# For each published release in FROM (default v1.0.0 v1.4.1 v1.8.3 v1.10.2
# v1.13.0 v1.14.1) and each way of upgrading in MODES (default: all eight, below),
# one fresh container installs that release with its own install.sh from GitHub,
# builds a user (passphrase vault, secrets, grants of every scope the release
# has, an alias, host configs that hold other tools' entries), upgrades to the
# code of this tree and asserts nothing stale or conflicting is left:
# e2e/upgrade/scenario.sh (its header describes each mode in detail).
#
#   replace     swap the binary and run `sync` (what `qbit-vault update` does)
#   installer   scripts/install.sh of this tree over the old install
#   moved       the new binary lands in another directory than the old one
#   shadowed    the old binary stays first on PATH in a read-only directory
#   customhome  the vault lives in a custom QBIT_VAULT_HOME
#   bare        host directories exist but hold no config of the user's
#   keychain    the master key lives in the OS keychain (a session bus with
#               gnome-keyring) instead of a passphrase
#   nosync      swap the binary, never run `sync`, then `uninstall`
#
# Needs Docker and network (the old releases are downloaded inside the
# containers; nothing is mounted from the host). The image and every container
# are linux/amd64 (the release-like archive is named for that arch; on another
# host Docker emulates it). Environment:
#   QBV_UPGRADE_FROM         space-separated tags to upgrade from
#   QBV_UPGRADE_MODES        any of the modes above (default: all eight)
#   QBV_UPGRADE_JOBS         containers at once (default 3)
#   QBV_UPGRADE_TO           version stamped on the current build (default v1.15.0)
#   QBV_UPGRADE_RUN_TIMEOUT  seconds one container may run before it is killed and
#                            reported as failed (default 1200; 0 = no limit)
#   QBV_UPGRADE_IMAGE, QBV_UPGRADE_PREFIX  image tag and container name prefix
#                            (default qbit-vault-e2e-upgrade:local, qbv-e2e-upgrade;
#                            change them to run two batteries on one Docker host)
# Prints PASS or FAIL per check inside each run, a summary line per run, exits
# non-zero on any failure, and always removes its containers and image.
set -euo pipefail

# Git Bash would rewrite container paths into C:/Program Files/...
export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*'

cd "$(dirname "$0")/.."
IMAGE=${QBV_UPGRADE_IMAGE:-qbit-vault-e2e-upgrade:local}
PREFIX=${QBV_UPGRADE_PREFIX:-qbv-e2e-upgrade}
PLATFORM=linux/amd64
RUN_TIMEOUT=${QBV_UPGRADE_RUN_TIMEOUT:-1200}
# The per-container limit needs timeout(1) (coreutils; `brew install coreutils`
# on macOS gives it as gtimeout). Refuse to run without it rather than run with
# no limit: a hung prompt or server would hold the battery forever.
if ((RUN_TIMEOUT > 0)) && ! command -v timeout >/dev/null 2>&1; then
  if command -v gtimeout >/dev/null 2>&1; then
    timeout() { gtimeout "$@"; }
  else
    echo "upgrade-test: timeout(1) is needed for QBV_UPGRADE_RUN_TIMEOUT (install coreutils, or set QBV_UPGRADE_RUN_TIMEOUT=0 to run with no limit)" >&2
    exit 2
  fi
fi
FROM=${QBV_UPGRADE_FROM:-"v1.0.0 v1.4.1 v1.8.3 v1.10.2 v1.13.0 v1.14.1"}
MODES=${QBV_UPGRADE_MODES:-"replace installer moved shadowed customhome bare keychain nosync"}
JOBS=${QBV_UPGRADE_JOBS:-3}
TO=${QBV_UPGRADE_TO:-v1.15.0}
COMMIT=$(git rev-parse --short HEAD 2>/dev/null || echo unknown)
WORK=$(mktemp -d)

teardown() {
  local rc=$?
  docker ps -aq --filter "name=^${PREFIX}-" | xargs -r docker rm -f >/dev/null 2>&1 || true
  docker rmi -f "$IMAGE" >/dev/null 2>&1 || true
  rm -rf "$WORK"
  exit "$rc"
}
trap teardown EXIT

printf '== build the image (current tree as %s from %s, clean machine, no qbit-vault in it)\n' "$TO" "$COMMIT"
if ! docker build -q --platform "$PLATFORM" -t "$IMAGE" --build-arg "TO_VERSION=$TO" --build-arg "TO_COMMIT=$COMMIT" -f e2e/upgrade/Dockerfile . >"$WORK/build.log" 2>&1; then
  printf 'FAIL  image build\n      %s\n' "$(tail -n 15 "$WORK/build.log" | tr '\n' ' ')"
  printf '\n0 passed, 1 failed\nFAIL: upgrade e2e battery\n'
  exit 1
fi
printf 'PASS  image built\n'

runs=()
for v in $FROM; do
  for m in $MODES; do runs+=("$v:$m"); done
done

# One container, with an overall time limit: a hung download, prompt or server
# is killed (the container too, by name) and the run is reported as failed with
# its output so far, instead of holding the battery forever.
run_one() { # run_one FROM:MODE
  local v=${1%%:*} m=${1##*:} name rc=0
  name="$PREFIX-$v-$m"
  local limit=()
  if ((RUN_TIMEOUT > 0)); then limit=(timeout -k 15 "$RUN_TIMEOUT"); fi
  ${limit[@]+"${limit[@]}"} docker run --rm --init --platform "$PLATFORM" --name "$name" --cap-drop ALL --security-opt no-new-privileges:true \
    -e "QBV_UPGRADE_TO=$TO" "$IMAGE" "$v" "$m" >"$WORK/$v-$m.log" 2>&1 || rc=$?
  if [[ $rc -eq 124 ]]; then
    docker rm -f "$name" >/dev/null 2>&1 || true
    printf '\nFAIL  run killed after %ss (QBV_UPGRADE_RUN_TIMEOUT)\n' "$RUN_TIMEOUT" >>"$WORK/$v-$m.log"
  elif [[ $rc -eq 137 ]]; then
    # timeout's -k SIGKILL, or the container killed by something else (OOM).
    docker rm -f "$name" >/dev/null 2>&1 || true
    printf '\nFAIL  run killed (exit 137: the time limit of %ss or the container was killed, e.g. out of memory)\n' "$RUN_TIMEOUT" >>"$WORK/$v-$m.log"
  fi
}

pids=()
for r in "${runs[@]}"; do
  while ((${#pids[@]} >= JOBS)); do
    wait "${pids[0]}" || true
    pids=("${pids[@]:1}")
  done
  run_one "$r" &
  pids+=($!)
done
wait

FAILED=0
for r in "${runs[@]}"; do
  v=${r%%:*} m=${r##*:}
  log=$WORK/$v-$m.log
  printf '\n######## upgrade from %s, mode %s\n' "$v" "$m"
  cat "$log"
  if grep -qE '^[0-9]+ passed, 0 failed$' "$log" && ! grep -qF 'TESTSECRET_value_' "$log"; then
    SUMMARY+=("PASS  $v ($m): $(grep -E '^[0-9]+ passed' "$log")")
  else
    SUMMARY+=("FAIL  $v ($m): $(grep -E '^[0-9]+ passed' "$log" || echo 'no result line')")
    FAILED=1
  fi
done
printf '\n======== summary\n'
printf '%s\n' "${SUMMARY[@]}"
if [[ $FAILED -ne 0 ]]; then
  printf 'FAIL: upgrade e2e battery\n'
  exit 1
fi
printf 'PASS: upgrade e2e battery\n'
