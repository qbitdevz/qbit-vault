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
if [ -n "${PROMO_WORK:-}" ]; then WORK=$PROMO_WORK; mkdir -p "$WORK"; else WORK=$(mktemp -d); trap 'rm -rf "$WORK"' EXIT; fi
mkdir -p "$OUT" "$WORK/bin"
name_of() { case $1 in 916) echo 9x16 ;; 169) echo 16x9 ;; esac; }

echo "== 1/6 binaries (linux/amd64, real prompts: no e2eprompt tag), version $DEMO_VERSION"
LDFLAGS="-s -w -X github.com/qbitdevz/qbit-vault/internal/cli.Version=$DEMO_VERSION -X github.com/qbitdevz/qbit-vault/internal/cli.Commit=release"
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$LDFLAGS" -o "$WORK/bin/qbit-vault" ./cmd/qbit-vault
CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -trimpath -o "$WORK/bin/mcpclient" ./e2e/mcpclient

echo "== 2/6 desktop image ($IMAGE)"
docker build -q -t "$IMAGE" "$PROMO/docker" >/dev/null

echo "== 3/6 recording the real app in a real desktop (one throwaway container per variant)"
pids=()
for lang in $LANGS; do
  for fmt in $FORMATS; do
    d=$WORK/rec-$lang-$fmt; mkdir -p "$d"
    if [ -n "${PROMO_WORK:-}" ] && grep -q tui_end "$d/marks.txt" 2>/dev/null; then echo "   reusing $d"; continue; fi
    docker run --rm --shm-size=1g \
      -v "$WORK/bin":/opt/bin:ro -v "$PROMO":/promo:ro -v "$d":/out \
      "$IMAGE" bash /promo/desktop/scenario.sh "$lang" "$fmt" >"$d/log.txt" 2>&1 &
    pids+=($!)
  done
done
for p in ${pids[@]+"${pids[@]}"}; do wait "$p" || { echo "a recording failed; see the log.txt files in $WORK" >&2; trap - EXIT; exit 1; }; done
for lang in $LANGS; do for fmt in $FORMATS; do
  [ -s "$WORK/rec-$lang-$fmt/desktop.mkv" ] && grep -q tui_end "$WORK/rec-$lang-$fmt/marks.txt" || { echo "recording $lang-$fmt is incomplete (logs in $WORK)" >&2; trap - EXIT; exit 1; }
done; done

echo "== 4/6 music (synthesized, original: music/synth.py)"
python3 -I "$PROMO/music/synth.py" "$WORK/music.wav"

echo "== 5/6 timeline and motion graphics"
pids=()
for lang in $LANGS; do
  for fmt in $FORMATS; do
    v=$lang-$fmt
    python3 -I "$PROMO/compose.py" timeline "$WORK/rec-$v" "$fmt" "$WORK/tl-$v.json" >/dev/null
    node "$PROMO/motion/render.mjs" --lang "$lang" --fmt "$fmt" --tl "$WORK/tl-$v.json" --out "$WORK/gfx-$v.mkv" &
    pids+=($!)
  done
done
for p in "${pids[@]}"; do wait "$p"; done

echo "== 6/6 encoding"
for lang in $LANGS; do
  for fmt in $FORMATS; do
    v=$lang-$fmt; f=$OUT/promo-$lang-$(name_of "$fmt").mp4
    python3 -I "$PROMO/compose.py" encode "$WORK/rec-$v" "$fmt" "$lang" "$WORK/tl-$v.json" "$WORK/gfx-$v.mkv" "$WORK/music.wav" "$f"
    # contact sheet: one frame every 5 s
    if [ "$fmt" = 916 ]; then tile=6x2; w=300; else tile=4x3; w=480; fi
    ffmpeg -loglevel error -y -i "$f" -vf "fps=1/5,scale=$w:-1,tile=$tile:padding=6:color=0x202020" -frames:v 1 "$OUT/contact-$lang-$(name_of "$fmt").png"
  done
done

echo "== checks"
for f in "$OUT"/promo-*.mp4; do
  ffprobe -v error -show_entries stream=codec_type,codec_name,width,height,pix_fmt,r_frame_rate,sample_rate:format=duration,size -of compact "$f" | tr '\n' ' '
  echo "  <- $(basename "$f")"
  size=$(stat -c %s "$f" 2>/dev/null || stat -f %z "$f")
  [ "$size" -lt 100000000 ] || { echo "$f is over 100 MB" >&2; exit 1; }
done
ls -l "$OUT"
