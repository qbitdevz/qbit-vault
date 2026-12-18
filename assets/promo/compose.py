#!/usr/bin/env python3
"""Cuts the desktop recording of one variant (language x format) into the video.

  compose.py timeline REC_DIR FMT OUT_TIMELINE.json
      Reads REC_DIR/marks.txt (what the recording script logged) and decides how long
      every scene lasts; writes the timeline motion/render.mjs needs.

  compose.py encode REC_DIR FMT LANG TIMELINE.json GFX.mkv MUSIC.wav OUT.mp4
      Puts the real recording (scaled into the desk of the frame), the motion graphics
      (alpha) and the music together and encodes H.264 yuv420p + AAC, 30 fps, faststart.
      Refuses a music track shorter than the timeline.

  compose.py verify FMT FILE.mp4
      Asserts with ffprobe that the render is what was promised (duration, resolution,
      H.264 yuv420p at 30 fps, one AAC stream, size) and that frame 0 is not blank.

Standard library only; it runs ffmpeg.
"""
import json
import os
import re
import subprocess
import sys

HERE = os.path.dirname(os.path.abspath(__file__))
FPS = 30
FIXED = {"hook": 2.2, "problem": 4.8, "intro": 4.0, "outro": 5.0}   # seconds, motion scenes
BULLETS_MIN = 5.4
TARGET_TOTAL = 59.8
MAX_SPEED = 1.35
MIN_TOTAL, MAX_TOTAL = 55.0, 62.0   # what a timeline (and so a video) may last, seconds
MUSIC_TAIL = 1.0                    # the music runs this long past the end of the video
BASS_LEAD = 0.8                     # the bass comes in this long after the problem scene starts
BELL_LEAD = 0.2                     # the bell and the end of the pulse come this early before the outro
# The caption "It only gets the public key" (s5b) is put up this long BEFORE the agent's
# answer shows on screen: the answer arrives with the mark s5_result, and the caption has
# to be readable by the time the eye gets to the output.
S5B_LEAD = 0.6
MAX_SIZE = 100_000_000
# What `verify` asserts per format: (width, height).
FORMATS = {"916": (1080, 1920), "169": (1920, 1080)}


def read_marks(rec):
    marks = {}
    for line in open(os.path.join(rec, "marks.txt")):
        t, name = line.split()
        marks[name] = float(t)
    return marks


def geometry(fmt):
    """DESK_W, DESK_H (ints) and TUI_RECT (list of ints) from desktop/geometry-FMT.sh:
    NAME=VALUE pairs, several per line allowed, quoted or not."""
    g = {}
    for line in open(os.path.join(HERE, "desktop", f"geometry-{fmt}.sh")):
        line = line.split("#", 1)[0]
        for name, val in re.findall(r'\b(DESK_W|DESK_H|TUI_RECT)=("[^"]*"|\S+)', line):
            nums = [int(x) for x in val.strip('"').split()]
            g[name] = nums if name == "TUI_RECT" else nums[0]
    for k in ("DESK_W", "DESK_H", "TUI_RECT"):
        if k not in g:
            sys.exit(f"compose.py: {k} not found in geometry-{fmt}.sh")
    return g


def plan(rec):
    """Segments of the recording and the speed each one is played at."""
    m = read_marks(rec)
    segs = {
        "s3": (m["s3_start"] - 0.2, m["s3_end"]),
        "s4": (m["s4_start"] - 0.1, m["s4_end"]),
        "s5": (m["s5_start"] - 0.1, m["s5_end"]),
        "tui": (m["tui_start"], m["tui_end"]),
    }
    d = {k: b - a for k, (a, b) in segs.items()}
    bullets = max(BULLETS_MIN, d["tui"])
    avail = TARGET_TOTAL - sum(FIXED.values()) - bullets
    # s3 keeps close to real time (it is the explanation); the rest takes the squeeze.
    s3_speed = 1.05
    rest = avail - d["s3"] / s3_speed
    k = (d["s4"] + d["s5"]) / rest
    speeds = {"s3": s3_speed, "s4": max(1.0, min(MAX_SPEED, k)), "s5": max(1.0, min(MAX_SPEED, k)), "tui": 1.0}
    return m, segs, d, speeds, bullets


def timeline(rec, fmt, out):
    m, segs, d, speeds, bullets = plan(rec)
    t = 0.0
    tl = {}
    for k in ("hook", "problem", "intro"):
        tl[k] = [round(t, 3), round(t + FIXED[k], 3)]
        t += FIXED[k]
    for k in ("s3", "s4", "s5"):
        dur = d[k] / speeds[k]
        tl[k] = [round(t, 3), round(t + dur, 3)]
        t += dur
    tl["bullets"] = [round(t, 3), round(t + bullets, 3)]
    t += bullets
    tl["outro"] = [round(t, 3), round(t + FIXED["outro"], 3)]
    t += FIXED["outro"]
    tl["end"] = round(t, 3)
    if not MIN_TOTAL <= tl["end"] <= MAX_TOTAL:
        sys.exit(f"compose.py: the timeline of {rec} lasts {tl['end']} s, outside {MIN_TOTAL}-{MAX_TOTAL} s "
                 f"(scenes: {json.dumps({k: tl[k] for k in ('s3', 's4', 's5', 'bullets')})}); "
                 "the recording is too long or too short to cut into a ~60 s video")
    # caption switches follow what is on screen
    tl["cap"] = {
        "s3b": round(tl["s3"][0] + (m["s3_agent"] - segs["s3"][0]) / speeds["s3"], 3),
        "s5b": round(tl["s5"][0] + (m["s5_result"] - segs["s5"][0]) / speeds["s5"] - S5B_LEAD, 3),
        "s5c": round(tl["s5"][0] + (m["s5_export"] - segs["s5"][0]) / speeds["s5"], 3),
    }
    tl["speeds"] = {k: round(v, 3) for k, v in speeds.items()}
    # The music is made from the timeline (music/synth.py): never shorter than the video,
    # and its pulse, bell and levels follow the scenes as they really fall.
    tl["music"] = {
        "duration": round(tl["end"] + MUSIC_TAIL, 3),
        "cues": {
            "problem": round(tl["problem"][0] + BASS_LEAD, 3),   # the bass comes in under the problem
            "intro": tl["intro"][0],
            "demo": tl["s3"][0],                                 # the pulse starts with the first real demo
            "bullets": tl["bullets"][0],
            "bell": round(tl["outro"][0] - BELL_LEAD, 3),        # the pulse ends and the bell rings
        },
    }
    json.dump(tl, open(out, "w"), indent=1)
    print(json.dumps(tl))


def probe(path):
    r = subprocess.run(
        ["ffprobe", "-v", "error", "-show_streams", "-show_format", "-of", "json", path],
        check=True, capture_output=True, text=True)
    return json.loads(r.stdout)


def verify(fmt, path):
    """ffprobe asserts on the final file; exits with every problem found."""
    info = probe(path)
    st, bad = info["streams"], []
    vids = [x for x in st if x["codec_type"] == "video"]
    auds = [x for x in st if x["codec_type"] == "audio"]
    if len(vids) != 1 or len(auds) != 1 or len(st) != 2:
        sys.exit(f"compose.py verify: {os.path.basename(path)}: expected one video and one audio stream, found {[x['codec_type'] for x in st]}")
    v, a = vids[0], auds[0]
    w, h = FORMATS[fmt]
    if (v.get("width"), v.get("height")) != (w, h):
        bad.append(f"resolution {v.get('width')}x{v.get('height')}, expected {w}x{h}")
    if v.get("codec_name") != "h264" or v.get("pix_fmt") != "yuv420p":
        bad.append(f"video is {v.get('codec_name')}/{v.get('pix_fmt')}, expected h264/yuv420p")
    num, den = (int(x) for x in v["r_frame_rate"].split("/"))
    if den == 0 or num / den != FPS:
        bad.append(f"frame rate {v['r_frame_rate']}, expected {FPS}")
    if a.get("codec_name") != "aac":
        bad.append(f"audio is {a.get('codec_name')}, expected aac")
    dur = float(info["format"]["duration"])
    if not MIN_TOTAL <= dur <= MAX_TOTAL:
        bad.append(f"duration {dur:.2f} s, expected {MIN_TOTAL}-{MAX_TOTAL} s")
    size = int(info["format"]["size"])
    if size >= MAX_SIZE:
        bad.append(f"size {size} bytes, expected under {MAX_SIZE}")
    # frame 0 is the cover/thumbnail of the post: it must carry the hook, not a blank
    # frame. The background is #04070D (luma ~6); the hook text is near white.
    r = subprocess.run(
        ["ffmpeg", "-v", "error", "-i", path, "-frames:v", "1", "-vf", "signalstats,metadata=print:file=-", "-f", "null", "-"],
        check=True, capture_output=True, text=True)
    m = re.search(r"lavfi\.signalstats\.YMAX=(\d+)", r.stdout)
    if not m or int(m.group(1)) < 200:
        bad.append(f"frame 0 looks blank (max luma {m.group(1) if m else '?'}): the hook must be on from the first frame")
    if bad:
        sys.exit(f"compose.py verify: {os.path.basename(path)}: " + "; ".join(bad))
    print(f"ok {os.path.basename(path)}: {w}x{h} {v['codec_name']}/{v['pix_fmt']} {v['r_frame_rate']} fps, "
          f"{a['codec_name']} {a.get('sample_rate')} Hz, {dur:.2f} s, {size} bytes")


def encode(rec, fmt, lang, tlfile, gfx, music, out):
    m, segs, d, speeds, bullets = plan(rec)
    tl = json.load(open(tlfile))
    g = geometry(fmt)
    layout = json.load(open(os.path.join(HERE, "motion", "layout.json")))[fmt]
    W, H = layout["canvas"]
    dx, dy, dw, dh = layout["desk"]
    tx, ty, tw, th = layout["tui"]
    rx, ry, rw, rh = g["TUI_RECT"]
    total = tl["end"]
    mdur = probe(music)["format"]["duration"]
    if float(mdur) < total:
        sys.exit(f"compose.py: the music ({mdur} s) is shorter than the video ({total} s)")

    f = []
    f.append(f"color=c=0x04070D:s={W}x{H}:r={FPS}:d={total}[base0]")
    n_in = 3  # inputs: 0 recording, 1 graphics, 2 music
    chain = "base0"
    for i, k in enumerate(("s3", "s4", "s5")):
        a, b = segs[k]
        t0, t1 = tl[k]
        scale = f"scale={dw}:{dh}:flags=lanczos"
        f.append(
            f"[0:v]trim=start={a:.3f}:end={b:.3f},setpts=(PTS-STARTPTS)/{speeds[k]:.4f}+{t0:.3f}/TB,"
            f"fps={FPS},{scale}[v{k}]"
        )
        f.append(f"[{chain}][v{k}]overlay={dx}:{dy}:eof_action=pass:enable='between(t,{t0:.3f},{t1:.3f})'[o{i}]")
        chain = f"o{i}"
    a, b = segs["tui"]
    t0, t1 = tl["bullets"]
    f.append(
        f"[0:v]trim=start={a:.3f}:end={b:.3f},setpts=PTS-STARTPTS+{t0:.3f}/TB,fps={FPS},"
        f"crop={rw}:{rh}:{rx}:{ry},scale={tw}:{th}:flags=lanczos,tpad=stop_mode=clone:stop_duration=3[vtui]"
    )
    f.append(f"[{chain}][vtui]overlay={tx}:{ty}:eof_action=pass:enable='between(t,{t0:.3f},{t1:.3f})'[o3]")
    f.append(f"[o3][1:v]overlay=0:0:format=auto:eof_action=pass,format=yuv420p[vout]")
    # audio: music, a little warmth, normalised to about -16 LUFS, faded in and out
    f.append(
        f"[2:a]atrim=0:{total},asetpts=PTS-STARTPTS,highpass=f=35,lowpass=f=9000,"
        f"loudnorm=I=-16:TP=-1.5:LRA=11,afade=t=in:st=0:d=0.6,afade=t=out:st={total - 2.4:.2f}:d=2.4,"
        f"aresample=48000,aformat=channel_layouts=stereo[aout]"
    )
    script = out + ".filters.txt"
    open(script, "w").write(";\n".join(f))
    cmd = [
        "ffmpeg", "-y", "-loglevel", "error",
        "-i", os.path.join(rec, "desktop.mkv"), "-i", gfx, "-i", music,
        "-/filter_complex", script,
        "-map", "[vout]", "-map", "[aout]",
        "-c:v", "libx264", "-preset", "slow", "-crf", "17", "-profile:v", "high", "-pix_fmt", "yuv420p", "-r", str(FPS),
        "-c:a", "aac", "-b:a", "160k", "-ar", "48000",
        "-t", str(total), "-movflags", "+faststart", out,
    ]
    subprocess.run(cmd, check=True)
    os.remove(script)


if __name__ == "__main__":
    if sys.argv[1] == "timeline":
        timeline(sys.argv[2], sys.argv[3], sys.argv[4])
    elif sys.argv[1] == "encode":
        encode(*sys.argv[2:9])
    elif sys.argv[1] == "verify" and len(sys.argv) == 4:
        verify(sys.argv[2], sys.argv[3])
    else:
        sys.exit(__doc__)
