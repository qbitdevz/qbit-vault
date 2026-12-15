#!/usr/bin/env python3
"""Cuts the desktop recording of one variant (language x format) into the video.

  compose.py timeline REC_DIR FMT OUT_TIMELINE.json
      Reads REC_DIR/marks.txt (what the recording script logged) and decides how long
      every scene lasts; writes the timeline motion/render.mjs needs.

  compose.py encode REC_DIR FMT LANG TIMELINE.json GFX.mkv MUSIC.wav OUT.mp4
      Puts the real recording (scaled into the desk of the frame), the motion graphics
      (alpha) and the music together and encodes H.264 yuv420p + AAC, 30 fps, faststart.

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


def read_marks(rec):
    marks = {}
    for line in open(os.path.join(rec, "marks.txt")):
        t, name = line.split()
        marks[name] = float(t)
    return marks


def geometry(fmt):
    g = {}
    for line in open(os.path.join(HERE, "desktop", f"geometry-{fmt}.sh")):
        m = re.match(r'^(DESK_W|DESK_H)=(\d+)', line.strip())
        if m:
            g[m.group(1)] = int(m.group(2))
        for m in re.finditer(r'(DESK_W|DESK_H)=(\d+)', line):
            g[m.group(1)] = int(m.group(2))
        m = re.match(r'^TUI_RECT="([\d ]+)"', line.strip())
        if m:
            g["TUI_RECT"] = [int(x) for x in m.group(1).split()]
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


def read_dialogs(rec):
    """(open, close, x, y, w, h): when each dialog was up and where (desktop pixels)."""
    out = []
    p = os.path.join(rec, "dialogs.txt")
    if os.path.exists(p):
        for line in open(p):
            v = [float(x) for x in line.split()]
            if len(v) == 6 and v[1] > v[0] and v[4] > 0:
                out.append(tuple(v))
    return out


def zoom_filter(dialogs, seg, speed, t0, rec_w, rec_h, dw, dh):
    """Scale+crop filters that glide in on every dialog of this segment (vertical format
    only: its dialogs would otherwise be small on a phone) and glide back out."""
    s = dw / rec_w
    a_seg, b_seg = seg
    zs, xs, ys = [], [], []
    for (o, c, x, y, w, h) in dialogs:
        if o < a_seg or c > b_seg:
            continue
        z = max(1.0, min(1.75, dw * 0.96 / (w * s)))
        if z < 1.08:
            continue
        a = t0 + (o - a_seg) / speed
        b = t0 + (c - a_seg) / speed
        vw, vh = rec_w / z, rec_h / z
        x0 = min(max(x + w / 2 - vw / 2, 0), rec_w - vw)
        y0 = min(max(y + h / 2 - vh / 2, 0), rec_h - vh)
        k = f"clip((t-{a:.3f})/0.45,0,1)*clip(({b + 0.25:.3f}-t)/0.4,0,1)"
        k = f"(pow({k},2)*(3-2*({k})))"
        zs.append(f"{z - 1:.4f}*{k}")
        xs.append(f"{x0:.2f}*{k}")
        ys.append(f"{y0:.2f}*{k}")
    if not zs:
        return f"scale={dw}:{dh}:flags=lanczos"
    z = "1+" + "+".join(zs)
    return (f"scale=w='trunc({dw}*({z})/2)*2':h='trunc({dh}*({z})/2)*2':eval=frame:flags=bicubic,"
            f"crop={dw}:{dh}:x='min(max(({'+'.join(xs)})*{s:.6f}*({z}),0),iw-ow)':y='min(max(({'+'.join(ys)})*{s:.6f}*({z}),0),ih-oh)'")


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
    # caption switches follow what is on screen
    tl["cap"] = {
        "s3b": round(tl["s3"][0] + (m["s3_agent"] - segs["s3"][0]) / speeds["s3"], 3),
        "s5b": round(tl["s5"][0] + (m["s5_result"] - segs["s5"][0]) / speeds["s5"] - 0.6, 3),
        "s5c": round(tl["s5"][0] + (m["s5_export"] - segs["s5"][0]) / speeds["s5"], 3),
    }
    tl["speeds"] = {k: round(v, 3) for k, v in speeds.items()}
    json.dump(tl, open(out, "w"), indent=1)
    print(json.dumps(tl))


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
    dialogs = read_dialogs(rec)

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
    else:
        sys.exit(__doc__)
