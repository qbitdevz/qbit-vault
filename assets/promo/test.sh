#!/usr/bin/env bash
# Fast tests of the promo tooling that need no Docker, no Chrome and no recording
# (about 10 s; the Docker tests of the recording helpers are selftest.sh):
#
#   bash assets/promo/test.sh
#
#   - compose.py verify: every gate of the final file fails with a non-zero exit and says
#     why (black frame 0, wrong resolution, no audio, wrong frame rate, too short), and a
#     good file passes; the fixtures are tiny lavfi-generated MP4s (a white box on black);
#   - compose.py timeline: the bounds (a recording that is too long or too short for a ~60 s
#     video is refused, a good one is accepted and its cues are in order);
#   - compose.py encode: refuses a music track shorter than the timeline;
#   - music/synth.py load_cues: cues out of order, or too close to the end, are refused;
#   - make.sh: the low-disk exit (status 2, with its message) prints no "work files are kept"
#     and leaves no temp dir; it runs with a stub ffmpeg, so it does not depend on the tools
#     make.sh checks before the disk.
# Needs python3, ffmpeg and ffprobe on the PATH.
set -u
PROMO=$(cd "$(dirname "$0")" && pwd)
SCRATCH=$(mktemp -d)
trap 'rm -rf "$SCRATCH"' EXIT
fails=0 passes=0

# expect NAME WANT_STATUS TEXT CMD...: CMD must end with exactly the status WANT_STATUS (so a
# crash that happens to exit with another status is a failure of the test) and, if TEXT
# is not empty, print it (a grep pattern) on stdout or stderr.
expect() {
  local name=$1 want=$2 text=$3 rc out; shift 3
  out=$("$@" 2>&1); rc=$?
  if [ "$rc" -eq "$want" ]; then
    if [ -z "$text" ] || grep -q -- "$text" <<<"$out"; then echo "ok   $name"; passes=$((passes + 1)); return; fi
  fi
  echo "FAIL $name: exit $rc (want $want), wanted text '$text'"
  sed 's/^/     | /' <<<"$out" | head -20; fails=$((fails + 1))
}
py() { python3 -I "$@"; }
compose() { py "$PROMO/compose.py" "$@"; }

# ---- compose.py verify -------------------------------------------------------------
# mkvideo FILE SIZE FPS SECONDS AUDIO(1|0) BOX_FROM: a black picture with a white box (stands
# in for the hook text, which is what makes frame 0 not blank) that shows from BOX_FROM
# seconds on: 0 puts it on frame 0; 0.5 leaves frame 0 black.
mkvideo() {
  local out=$1 size=$2 fps=$3 dur=$4 audio=$5 box=$6
  local args=(-f lavfi -i "color=c=black:s=$size:r=$fps:d=$dur,drawbox=x=100:y=100:w=400:h=200:color=white:t=fill:enable='gte(t,$box)'")
  local codec=(-c:v libx264 -preset ultrafast -crf 30 -pix_fmt yuv420p)
  if [ "$audio" -eq 1 ]; then
    args+=(-f lavfi -i "sine=frequency=440:sample_rate=48000:duration=$dur"); codec+=(-c:a aac -b:a 64k -ar 48000)
  fi
  ffmpeg -nostdin -loglevel error -y "${args[@]}" "${codec[@]}" -movflags +faststart "$out" || { echo "test.sh: cannot make the fixture $out" >&2; exit 2; }
}
V=$SCRATCH/v; mkdir -p "$V"
mkvideo "$V/good.mp4"      1080x1920 30 56 1 0
mkvideo "$V/black0.mp4"    1080x1920 30 56 1 0.5
mkvideo "$V/noaudio.mp4"   1080x1920 30 56 0 0
mkvideo "$V/fps25.mp4"     1080x1920 25 56 1 0
mkvideo "$V/short.mp4"     1080x1920 30 10 1 0
expect "verify: a good 9:16 file passes"                 0 "ok good.mp4: 1080x1920 h264/yuv420p 30/1 fps" compose verify 916 "$V/good.mp4"
expect "verify: a black frame 0 fails"                   1 "frame 0 looks blank"     compose verify 916 "$V/black0.mp4"
expect "verify: the wrong resolution fails (9:16 as 16:9)" 1 "resolution 1080x1920, expected 1920x1080" compose verify 169 "$V/good.mp4"
expect "verify: no audio stream fails"                   1 "expected one video and one audio stream" compose verify 916 "$V/noaudio.mp4"
expect "verify: the wrong frame rate fails"              1 "frame rate 25/1, expected 30" compose verify 916 "$V/fps25.mp4"
expect "verify: a video that is too short fails"         1 "duration 10"             compose verify 916 "$V/short.mp4"
expect "verify: a file that is not there fails"          1 "nothing.mp4"                                         compose verify 916 "$V/nothing.mp4"

# ---- compose.py timeline ------------------------------------------------------------
# mkrec DIR S3 S4 S5 TUI: a marks.txt with scenes of those lengths (seconds); the marks
# are what desktop/scenario.sh logs, in the order it logs them.
mkrec() {
  local d=$1; mkdir -p "$d"
  awk -v s3="$2" -v s4="$3" -v s5="$4" -v tui="$5" 'BEGIN {
    t = 1;       printf "%.3f s3_start\n", t; printf "%.3f s3_agent\n", t + s3 / 2; t += s3; printf "%.3f s3_end\n", t
    t += 1;      printf "%.3f s4_start\n", t; t += s4; printf "%.3f s4_end\n", t
    t += 1;      printf "%.3f s5_start\n", t; printf "%.3f s5_result\n", t + s5 / 2; printf "%.3f s5_export\n", t + s5 * 0.8; t += s5; printf "%.3f s5_end\n", t
    t += 1;      printf "%.3f tui_start\n", t; t += tui; printf "%.3f tui_end\n", t }' >"$d/marks.txt"
}
mkrec "$SCRATCH/rec-good"  11 14 17 6
mkrec "$SCRATCH/rec-long"  40 40 40 6
mkrec "$SCRATCH/rec-short"  3  3  3 2
expect "timeline: a recording that fits is accepted"     0 '"end"'                   compose timeline "$SCRATCH/rec-good" 916 "$SCRATCH/tl-good.json"
expect "timeline: a recording that is too long fails"    1 "outside 55.0-62.0 s"     compose timeline "$SCRATCH/rec-long" 916 "$SCRATCH/tl-long.json"
expect "timeline: a recording that is too short fails"   1 "outside 55.0-62.0 s"     compose timeline "$SCRATCH/rec-short" 916 "$SCRATCH/tl-short.json"
expect "timeline: no timeline file is written on a refusal" 1 "" test -e "$SCRATCH/tl-long.json"
expect "timeline: the good one lasts 55-62 s and the music outlasts it" 0 "" py -c '
import json, sys
tl = json.load(open(sys.argv[1]))
assert 55.0 <= tl["end"] <= 62.0, tl["end"]
assert tl["music"]["duration"] > tl["end"], tl["music"]
' "$SCRATCH/tl-good.json"

# ---- compose.py encode: the music must not be shorter than the video ----------------
# The check runs before anything is read from the recording or the graphics: the fixtures
# need only marks.txt and the timeline.
ffmpeg -nostdin -loglevel error -y -f lavfi -i "sine=frequency=220:sample_rate=44100:duration=10" "$SCRATCH/music-short.wav"
total=$(py -c 'import json,sys; print(json.load(open(sys.argv[1]))["end"] + 1)' "$SCRATCH/tl-good.json")
ffmpeg -nostdin -loglevel error -y -f lavfi -i "sine=frequency=220:sample_rate=44100:duration=$total" "$SCRATCH/music-long.wav"
expect "encode: music shorter than the video is refused" 1 "is shorter than the video" \
  compose encode "$SCRATCH/rec-good" 916 en "$SCRATCH/tl-good.json" "$SCRATCH/nogfx.mkv" "$SCRATCH/music-short.wav" "$SCRATCH/out.mp4"
nolong() { ! grep -q "shorter than the video" <<<"$("$@" 2>&1)"; }
expect "encode: music as long as the video passes that check" 0 "" nolong \
  compose encode "$SCRATCH/rec-good" 916 en "$SCRATCH/tl-good.json" "$SCRATCH/nogfx.mkv" "$SCRATCH/music-long.wav" "$SCRATCH/out.mp4"

# ---- music/synth.py load_cues -------------------------------------------------------
# cues DURATION PROBLEM INTRO DEMO BULLETS BELL: a timeline file with only the music entry.
cues() {
  local f=$SCRATCH/cues-$RANDOM.json
  printf '{"music":{"duration":%s,"cues":{"problem":%s,"intro":%s,"demo":%s,"bullets":%s,"bell":%s}}}' "$@" >"$f"; echo "$f"
}
load_cues() { # TIMELINE: prints "duration problem intro demo bullets bell" or exits with the guard's message
  py -c '
import importlib.util, sys
spec = importlib.util.spec_from_file_location("synth", sys.argv[1] + "/music/synth.py")
m = importlib.util.module_from_spec(spec); spec.loader.exec_module(m)
d, c = m.load_cues(sys.argv[2])
print(d, c["problem"], c["intro"], c["demo"], c["bullets"], c["bell"])
' "$PROMO" "$1"
}
expect "load_cues: cues in order are returned, in order" 0 "^60.8 2.8 6.2 10.2 46 53.8$" load_cues "$(cues 60.8 2.8 6.2 10.2 46 53.8)"
expect "load_cues: the cues of a real timeline are accepted" 0 "" py -c '
import json, sys
json.dump({"music": json.load(open(sys.argv[1]))["music"]}, open(sys.argv[2], "w"))
' "$SCRATCH/tl-good.json" "$SCRATCH/tl-music.json"
expect "load_cues: ... and returned" 0 "" load_cues "$SCRATCH/tl-music.json"
expect "load_cues: intro before problem is refused"      1 "out of order" load_cues "$(cues 60.8 6.2 2.8 10.2 46 53.8)"
expect "load_cues: demo before intro is refused"         1 "out of order" load_cues "$(cues 60.8 2.8 10.2 6.2 46 53.8)"
expect "load_cues: bullets before demo is refused"       1 "out of order" load_cues "$(cues 60.8 2.8 6.2 46 10.2 53.8)"
expect "load_cues: bell before bullets is refused"       1 "out of order" load_cues "$(cues 60.8 2.8 6.2 10.2 53.8 46)"
expect "load_cues: two cues at the same time are refused" 1 "out of order" load_cues "$(cues 60.8 2.8 6.2 6.2 46 53.8)"
expect "load_cues: a cue at 0 is refused"                1 "out of order" load_cues "$(cues 60.8 0 6.2 10.2 46 53.8)"
# The tail: the plucks fade from DURATION - 2 s (the bell must come before), the bass from
# DURATION - 3 s (the demo must come before): synth.py PLUCK_FADE and BASS_FADE.
expect "load_cues: a bell between end-3 s and end-2 s is accepted (the plucks' last point is end-2 s)" 0 "^60.8 .* 58.5$" load_cues "$(cues 60.8 2.8 6.2 10.2 46 58.5)"
expect "load_cues: a bell after end-2 s is refused"      1 "out of order" load_cues "$(cues 60.8 2.8 6.2 10.2 46 58.9)"
expect "load_cues: a bell at end-2 s is refused"         1 "out of order" load_cues "$(cues 60.8 2.8 6.2 10.2 46 58.8)"
expect "load_cues: a bell past the end is refused"       1 "out of order" load_cues "$(cues 60.8 2.8 6.2 10.2 46 61)"
expect "load_cues: a demo after end-3 s is refused (the bass curve would be out of order)" 1 "not before the bass fade" load_cues "$(cues 60.8 2.8 6.2 58 58.2 58.5)"

# ---- make.sh: the low-disk exit -------------------------------------------------------
# It runs before the cleanup trap exists: no "work files are kept" and no empty temp dir.
# The only tool make.sh looks at before the disk is ffmpeg's version, so a stub ffmpeg
# that reports 8.0 makes this test independent of the machine (ffmpeg 7+, Go, Docker and
# Node are not needed; nothing is built or run after the disk check).
STUB=$SCRATCH/stub; mkdir -p "$STUB"
printf '#!/bin/sh\necho "ffmpeg version 8.0 (stub of test.sh)"\n' >"$STUB/ffmpeg"; chmod +x "$STUB/ffmpeg"
# lowdisk [PROMO_WORK]: runs make.sh asking for more free MB than any disk has, then checks
# the exit status (2), the message itself (so a make.sh that stops earlier, for another
# reason, is not mistaken for this exit), that "work files are kept" is not printed and
# that nothing is left in its TMPDIR. Prints "lowdisk ok" or what went wrong.
lowdisk() {
  local t=$SCRATCH/tmp-lowdisk out rc left problems=
  mkdir -p "$t"
  out=$(PATH=$STUB:$PATH TMPDIR=$t PROMO_WORK= PROMO_MIN_FREE_MB=999999999 bash "$PROMO/make.sh" 2>&1); rc=$?
  left=$(ls -A "$t")
  [ "$rc" -eq 2 ] || problems="$problems exit $rc (want 2);"
  grep -q "MB free where the work files go" <<<"$out" || problems="$problems no low-disk message;"
  ! grep -q "work files are kept" <<<"$out" || problems="$problems says the work files are kept;"
  [ -z "$left" ] || problems="$problems left in TMPDIR: $left;"
  if [ -z "$problems" ]; then echo "lowdisk ok"; return 0; fi
  echo "lowdisk:$problems"; echo "$out"; return 1
}
expect "make.sh: low disk exits 2 with its message, no 'kept' message, no temp dir left" 0 "^lowdisk ok$" lowdisk

echo "test.sh: $passes passed, $fails failed"
[ "$fails" -eq 0 ]
