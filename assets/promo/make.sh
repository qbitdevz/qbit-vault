#!/usr/bin/env bash
# Rebuilds the four promo videos of QBit Vault (EN/ES x 9:16/16:9) into assets/promo/out/.
#
#   bash assets/promo/make.sh
#
# Needs on the host: Go, Docker, ffmpeg 7+ and ffprobe, Node 22+, Google Chrome or Chromium
# (CHROME=/path to pick one), Python 3. Nothing is installed on the host and nothing is
# read from your vault or your home: the recordings happen in throwaway containers.
# See assets/promo/README.md.
set -euo pipefail

cd "$(dirname "$0")/../.."
ROOT=$(pwd)
# compose.py hands the filter graph to ffmpeg as a file (`-/filter_complex`),
# a syntax that exists from ffmpeg 7.0: fail now, not after the recordings.
ffv=$(ffmpeg -version 2>/dev/null | sed -n '1s/^ffmpeg version n\{0,1\}\([0-9]*\).*/\1/p')
if [ -z "$ffv" ] || [ "$ffv" -lt 7 ]; then
  echo "make.sh: ffmpeg 7.0 or newer is needed (found: ${ffv:-none})" >&2
  exit 2
fi
PROMO=$ROOT/assets/promo
OUT=$PROMO/out
IMAGE=${PROMO_IMAGE:-qbv-promo-desktop}
DEMO_VERSION=${DEMO_VERSION:-v1.15.0}
LANGS=${PROMO_LANGS:-"en es"}
FORMATS=${PROMO_FORMATS:-"916 169"}
# PROMO_WORK=/some/dir keeps the work files (recordings, graphics) there instead of a
# temp directory that is removed at the end, and a recording that is already there is
# reused: handy to tune the cut or the graphics without recording again.
# With the temp directory, the recordings are removed only when everything worked: if a
# step fails, they are kept and their place is printed, so the (slow) recording is not lost.
TEMP_WORK=
if [ -n "${PROMO_WORK:-}" ]; then
  WORK=$PROMO_WORK; mkdir -p "$WORK"
else
  WORK=$(mktemp -d); TEMP_WORK=1
fi
# The recordings and graphics are big: stop now, not halfway, when the disk is short. This
# comes BEFORE the cleanup trap below: nothing was recorded yet, so there are no "work
# files kept" to announce; the (empty) temp directory is simply removed.
MIN_FREE_MB=${PROMO_MIN_FREE_MB:-2048}
free_mb=$(df -Pm "$WORK" | awk 'NR==2{print $4}')
if [ "${free_mb:-0}" -lt "$MIN_FREE_MB" ]; then
  [ -z "$TEMP_WORK" ] || rmdir "$WORK" 2>/dev/null || true
  echo "make.sh: only ${free_mb:-?} MB free where the work files go ($WORK); at least $MIN_FREE_MB MB are needed (PROMO_MIN_FREE_MB, PROMO_WORK=/other/dir)" >&2
  exit 2
fi
# cleanup: the EXIT trap of a run with a temp directory. Everything worked: the work files
# go. Anything failed: they stay, and the message says where and how to reuse them.
cleanup() {
  local rc=$?
  if [ "$rc" -eq 0 ]; then
    rm -rf "$WORK"
  else
    echo "make.sh: failed (exit $rc); the work files are kept in $WORK (reuse them with PROMO_WORK=$WORK)" >&2
  fi
}
[ -z "$TEMP_WORK" ] || trap cleanup EXIT
mkdir -p "$OUT" "$WORK/bin"
name_of() { case $1 in 916) echo 9x16 ;; 169) echo 16x9 ;; esac; }

echo "== 1/6 binaries (linux/amd64, real prompts: no e2eprompt tag), version $DEMO_VERSION"
LDFLAGS="-s -w -X github.com/qbitdevz/qbit-vault/internal/cli.Version=$DEMO_VERSION -X github.com/qbitdevz/qbit-vault/internal/cli.Commit=release"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$LDFLAGS" -o "$WORK/bin/qbit-vault" ./cmd/qbit-vault
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$WORK/bin/mcpclient" ./e2e/mcpclient

echo "== 2/6 desktop image ($IMAGE)"
docker build -q -t "$IMAGE" "$PROMO/docker" >/dev/null

# A recording counts only when its scenario said "ok": every dialog answered, every
# command exited 0, the agent printed something (see desktop/scenario.sh, `finish`).
recording_ok() { # DIR
  [ -s "$1/desktop.mkv" ] && grep -q tui_end "$1/marks.txt" 2>/dev/null && [ "$(cat "$1/status.txt" 2>/dev/null)" = ok ]
}
fail_recording() { # DIR
  echo "make.sh: recording $(basename "$1") failed. What the scenario reported:" >&2
  if [ -s "$1/failures.txt" ]; then sed 's/^/  /' "$1/failures.txt" >&2; else echo "  (nothing in failures.txt: the container itself failed)" >&2; fi
  echo "  (full log: $1/log.txt)" >&2
  tail -n 15 "$1/log.txt" 2>/dev/null | sed 's/^/  | /' >&2 || true
}

echo "== 3/6 recording the real app in a real desktop (one throwaway container per variant)"
pids=(); dirs=()
for lang in $LANGS; do
  for fmt in $FORMATS; do
    d=$WORK/rec-$lang-$fmt; mkdir -p "$d"
    if [ -n "${PROMO_WORK:-}" ] && recording_ok "$d"; then echo "   reusing $d"; continue; fi
    # The image runs as uid 1000 (user `ubuntu`), not as the host user: the folder it
    # writes the recording to must be writable by it, whoever runs make.sh (CI hosts too).
    rm -f "$d"/status.txt "$d"/failures.txt "$d"/marks.txt
    chmod a+rwx "$d"
    docker run --rm --shm-size=1g \
      -v "$WORK/bin":/opt/bin:ro -v "$PROMO":/promo:ro -v "$d":/out \
      "$IMAGE" bash /promo/desktop/scenario.sh "$lang" "$fmt" >"$d/log.txt" 2>&1 &
    pids+=($!); dirs+=("$d")
  done
done
bad=0
for (( i = 0; i < ${#pids[@]}; i++ )); do
  wait "${pids[$i]}" || { echo "make.sh: the container of ${dirs[$i]##*/} exited with an error" >&2; bad=1; }
  recording_ok "${dirs[$i]}" || { fail_recording "${dirs[$i]}"; bad=1; }
done
[ "$bad" -eq 0 ] || { echo "make.sh: a recording failed; work files kept in $WORK" >&2; exit 1; }

echo "== 4/6 timeline and music (synthesized, original: music/synth.py; its length and cues come from the timeline)"
pids=()
for lang in $LANGS; do
  for fmt in $FORMATS; do
    v=$lang-$fmt
    python3 -I "$PROMO/compose.py" timeline "$WORK/rec-$v" "$fmt" "$WORK/tl-$v.json" >/dev/null
    python3 -I "$PROMO/music/synth.py" "$WORK/music-$v.wav" "$WORK/tl-$v.json" &
    pids+=($!)
  done
done
for p in ${pids[@]+"${pids[@]}"}; do wait "$p" || { echo "make.sh: the music failed" >&2; exit 1; }; done

echo "== 5/6 motion graphics"
pids=()
for lang in $LANGS; do
  for fmt in $FORMATS; do
    v=$lang-$fmt
    node "$PROMO/motion/render.mjs" --lang "$lang" --fmt "$fmt" --tl "$WORK/tl-$v.json" --out "$WORK/gfx-$v.mkv" &
    pids+=($!)
  done
done
for p in ${pids[@]+"${pids[@]}"}; do wait "$p" || { echo "make.sh: a graphics render failed" >&2; exit 1; }; done

echo "== 6/6 encoding"
for lang in $LANGS; do
  for fmt in $FORMATS; do
    v=$lang-$fmt; f=$OUT/promo-$lang-$(name_of "$fmt").mp4
    python3 -I "$PROMO/compose.py" encode "$WORK/rec-$v" "$fmt" "$lang" "$WORK/tl-$v.json" "$WORK/gfx-$v.mkv" "$WORK/music-$v.wav" "$f"
    # contact sheet: frame 0 (the cover) and then one frame every 5 s
    if [ "$fmt" = 916 ]; then tile=6x2; w=300; else tile=4x3; w=480; fi
    ffmpeg -loglevel error -y -i "$f" -vf "select='isnan(prev_selected_t)+gte(t-prev_selected_t,4.99)',scale=$w:-1,tile=$tile:padding=6:color=0x202020" -fps_mode passthrough -frames:v 1 -update 1 "$OUT/contact-$lang-$(name_of "$fmt").png"
  done
done

echo "== checks (ffprobe: duration, resolution, h264/yuv420p, 30 fps, one AAC stream, size; frame 0 carries the hook)"
for lang in $LANGS; do
  for fmt in $FORMATS; do
    python3 -I "$PROMO/compose.py" verify "$fmt" "$OUT/promo-$lang-$(name_of "$fmt").mp4"
  done
done
ls -l "$OUT"
