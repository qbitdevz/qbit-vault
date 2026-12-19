#!/usr/bin/env bash
# One unlock dialog per vault home, end to end, with the published release
# binaries (odd/tasks/unlock-dialog-once.md, odd/tasks/unlock-once-e2e.md):
#
#   bash e2e/unlock-once-test.sh
#
# One throwaway container per release (the image of e2e/unlock-once/Dockerfile: a
# clean debian machine with no desktop, no powershell.exe, nothing mounted from
# the host). Inside, scenario.sh installs the release with its own install.sh from
# GitHub, creates a passphrase vault and runs real separate processes (`qbit-vault
# mcp` servers over stdio JSON-RPC and commands at the terminal) against a fake
# zenity that logs every dialog it shows:
#
#   RELEASES (default v1.15.2)       cases C1..C10, all asserted: ONE dialog per vault home
#   OLD      (default v1.15.1 v1.14.1)   case C11 only: the C1 burst, whose dialog count is
#                                    reported (old releases open one dialog per process)
#
# The host never runs qbit-vault and never opens a dialog. Needs Docker and network
# (the releases are downloaded inside the containers). Environment:
#   QBV_UNLOCK_RELEASES      space-separated tags that get the full battery
#   QBV_UNLOCK_OLD           space-separated tags that get C11 only ("" for none)
#   QBV_UNLOCK_JOBS          containers at once (default 3)
#   QBV_UNLOCK_RUN_TIMEOUT   seconds one container may run before it is killed and
#                            reported as failed (default 900; 0 = no limit)
#   QBV_UNLOCK_IMAGE, QBV_UNLOCK_PREFIX  image tag and container name prefix
#                            (default qbit-vault-e2e-unlock-once:local, qbv-e2e-unlock-once)
# Prints PASS or FAIL per check, a per-case table and a summary, exits non-zero on
# any failure, and always removes its containers and image.
set -euo pipefail

# Git Bash would rewrite container paths into C:/Program Files/...
export MSYS_NO_PATHCONV=1 MSYS2_ARG_CONV_EXCL='*'

cd "$(dirname "$0")/.."
IMAGE=${QBV_UNLOCK_IMAGE:-qbit-vault-e2e-unlock-once:local}
PREFIX=${QBV_UNLOCK_PREFIX:-qbv-e2e-unlock-once}
PLATFORM=linux/amd64
RUN_TIMEOUT=${QBV_UNLOCK_RUN_TIMEOUT:-900}
if ((RUN_TIMEOUT > 0)) && ! command -v timeout >/dev/null 2>&1; then
  if command -v gtimeout >/dev/null 2>&1; then
    timeout() { gtimeout "$@"; }
  else
    echo "unlock-once-test: timeout(1) is needed for QBV_UNLOCK_RUN_TIMEOUT (install coreutils, or set QBV_UNLOCK_RUN_TIMEOUT=0 to run with no limit)" >&2
    exit 2
  fi
fi
RELEASES=${QBV_UNLOCK_RELEASES-"v1.15.2"}
OLD=${QBV_UNLOCK_OLD-"v1.15.1 v1.14.1"}
JOBS=${QBV_UNLOCK_JOBS:-3}
WORK=$(mktemp -d)

teardown() {
  local rc=$?
  docker ps -aq --filter "name=^${PREFIX}-" | xargs -r docker rm -f >/dev/null 2>&1 || true
  docker rmi -f "$IMAGE" >/dev/null 2>&1 || true
  rm -rf "$WORK"
  exit "$rc"
}
trap teardown EXIT

printf '== build the image (clean machine, no desktop, a fake zenity, no qbit-vault in it)\n'
if ! docker build -q --platform "$PLATFORM" -t "$IMAGE" -f e2e/unlock-once/Dockerfile . >"$WORK/build.log" 2>&1; then
  printf 'FAIL  image build\n      %s\n' "$(tail -n 15 "$WORK/build.log" | tr '\n' ' ')"
  printf '\n0 passed, 1 failed\nFAIL: unlock-once e2e battery\n'
  exit 1
fi
printf 'PASS  image built\n'

runs=()
for v in $RELEASES; do runs+=("$v:full"); done
for v in $OLD; do runs+=("$v:c11"); done

# One container with an overall time limit: a hung download or prompt is killed
# (the container too, by name) and reported as failed with its output so far.
run_one() { # run_one RELEASE:MODE
  local v=${1%%:*} m=${1##*:} name rc=0
  name="$PREFIX-$v-$m"
  local limit=()
  if ((RUN_TIMEOUT > 0)); then limit=(timeout -k 15 "$RUN_TIMEOUT"); fi
  ${limit[@]+"${limit[@]}"} docker run --rm --init --platform "$PLATFORM" --name "$name" --cap-drop ALL --security-opt no-new-privileges:true \
    "$IMAGE" "$v" "$m" >"$WORK/$v-$m.log" 2>&1 || rc=$?
  printf '%s' "$rc" >"$WORK/$v-$m.rc"
  if [[ $rc -eq 124 ]]; then
    docker rm -f "$name" >/dev/null 2>&1 || true
    printf '\nFAIL  run killed after %ss (QBV_UNLOCK_RUN_TIMEOUT)\n' "$RUN_TIMEOUT" >>"$WORK/$v-$m.log"
  elif [[ $rc -eq 137 ]]; then
    docker rm -f "$name" >/dev/null 2>&1 || true
    printf '\nFAIL  run killed (exit 137: the time limit of %ss or the container was killed)\n' "$RUN_TIMEOUT" >>"$WORK/$v-$m.log"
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
SUMMARY=()
for r in "${runs[@]}"; do
  v=${r%%:*} m=${r##*:}
  log=$WORK/$v-$m.log
  printf '\n######## %s, %s\n' "$v" "$m"
  cat "$log"
  # a leaked fixture passphrase in the container output fails the run
  # a run passes only when the container exited 0 AND the log says 0 failed
  rc=$(cat "$WORK/$v-$m.rc" 2>/dev/null || echo missing)
  if [[ $rc == 0 ]] && grep -qE '^[0-9]+ passed, 0 failed$' "$log" && ! grep -qF 'TESTSECRET_passphrase_' "$log"; then
    SUMMARY+=("PASS  $v ($m): $(grep -E '^[0-9]+ passed' "$log") (docker run exit $rc)")
  else
    SUMMARY+=("FAIL  $v ($m): $(grep -E '^[0-9]+ passed' "$log" || echo 'no result line') (docker run exit $rc)")
    FAILED=1
  fi
done
printf '\n======== per case (case | release | unlock dialogs | what each caller got | how the dialogs ended)\n'
for r in "${runs[@]}"; do
  grep -h '^TABLE|' "$WORK/${r%%:*}-${r##*:}.log" | sed 's/^TABLE|//' || true
done
printf '\n======== summary\n'
printf '%s\n' "${SUMMARY[@]}"
if [[ $FAILED -ne 0 ]]; then
  printf 'FAIL: unlock-once e2e battery\n'
  exit 1
fi
printf 'PASS: unlock-once e2e battery\n'
