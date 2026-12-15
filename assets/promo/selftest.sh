#!/usr/bin/env bash
# Tests the failure paths of the recording helpers and of the stand-in agent in the demo
# image (a missed dialog, a click with no button, a failed command, a dead recorder, an
# agent with no output must all fail): bash assets/promo/selftest.sh   (Docker only)
set -euo pipefail
PROMO=$(cd "$(dirname "$0")" && pwd)
IMAGE=${PROMO_IMAGE:-qbv-promo-desktop}
docker build -q -t "$IMAGE" "$PROMO/docker" >/dev/null
docker run --rm --shm-size=1g -v "$PROMO":/promo:ro "$IMAGE" bash /promo/desktop/selftest.sh
