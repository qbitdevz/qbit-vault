#!/usr/bin/env bash
# Upgrade-path e2e battery (docs/TESTING.md § Tier 2 item 11).
#
#   bash e2e/upgrade-test.sh
#
# For each published release in FROM (default v1.0.0 v1.4.1 v1.8.3 v1.10.2
# v1.13.0 v1.14.1) and each way of upgrading in MODES (default `replace`: swap
# the binary and run `sync`, what `qbit-vault update` does; and `installer`:
# scripts/install.sh of this tree over the old install), one fresh container
# installs that release with its own install.sh from GitHub, builds a user
# (passphrase vault, secrets, grants of every scope the release has, an alias,
# host configs that hold other tools' entries), upgrades to the code of this
# tree and asserts nothing stale or conflicting is left: e2e/upgrade/scenario.sh.
#
# Needs Docker and network (the old releases are downloaded inside the
# containers; nothing is mounted from the host). Environment:
#   QBV_UPGRADE_FROM   space-separated tags to upgrade from
#   QBV_UPGRADE_MODES  `replace`, `installer`, `moved`, `shadowed`, `customhome`, `bare`, `keychain`, `nosync` (default: all eight)
#   QBV_UPGRADE_JOBS   containers at once (default 3)
#   QBV_UPGRADE_TO     version stamped on the current build (default v1.15.0)
# Prints PASS or FAIL per check inside each run, a summary line per run, exits
# non-zero on any failure, and always removes its containers and image.
set -euo pipefail

# Git Bash would rewrite container paths into C:/Program Files/...
export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*'

cd "$(dirname "$0")/.."
IMAGE=qbit-vault-e2e-upgrade:local
PREFIX=qbv-e2e-upgrade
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
if ! docker build -q -t "$IMAGE" --build-arg "TO_VERSION=$TO" --build-arg "TO_COMMIT=$COMMIT" -f e2e/upgrade/Dockerfile . >"$WORK/build.log" 2>&1; then
  printf 'FAIL  image build\n      %s\n' "$(tail -n 15 "$WORK/build.log" | tr '\n' ' ')"
  printf '\n0 passed, 1 failed\nFAIL: upgrade e2e battery\n'
  exit 1
fi
printf 'PASS  image built\n'

runs=()
for v in $FROM; do
  for m in $MODES; do runs+=("$v:$m"); done
done

run_one() { # run_one FROM:MODE
  local v=${1%%:*} m=${1##*:}
  docker run --rm --init --name "$PREFIX-$v-$m" --cap-drop ALL --security-opt no-new-privileges:true \
    -e "QBV_UPGRADE_TO=$TO" "$IMAGE" "$v" "$m" >"$WORK/$v-$m.log" 2>&1 || true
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
