#!/usr/bin/env python3
"""Synthesizes the background track of the promo videos: a soft ambient / electronic
loop in A minor (Am - F - C - G, 96 BPM), stereo, 44.1 kHz.

Everything is generated here from sine waves and noise (Python standard library plus
the `ffmpeg` binary for the pad), so there is no sample, no download and no
third-party license: the track is original to this repository and is released under
the same license as the repository (see README.md, "Music").

    python3 synth.py OUT.wav TIMELINE.json

TIMELINE.json is the one compose.py writes for the video (see `compose.py timeline`): its
"music" entry holds the length of the track (never shorter than the video) and the cues
(when the intro, the demos, the bullets and the outro start), so the pulse, the bell and
the level automation follow the real scenes instead of fixed times.

The mix is deliberately quiet and sparse (pad, bass, plucks, a very light pulse): it
sits under the screen recordings and is normalized to about -16 LUFS by make.sh.
"""
import array
import json
import math
import random
import subprocess
import sys
import tempfile
import wave
import os

SR = 44100
BPM = 96
BEAT = 60.0 / BPM            # 0.625 s
BAR = 4 * BEAT               # 2.5 s
CHORD = 2 * BAR              # 5.0 s

# MIDI notes of each chord (pad), its root (bass) and the arpeggio pattern.
CHORDS = [
    ([57, 60, 64, 67], 45),  # Am7
    ([53, 57, 60, 64], 41),  # Fmaj7
    ([55, 60, 64, 67], 48),  # C
    ([55, 59, 62, 66], 43),  # Gmaj7 (G B D F#)
]
ARP = [0, 2, 1, 3, 2, 1, 3, 2]  # which chord tone, per eighth note

# The tail of the track, in seconds BEFORE its end (DURATION). The level automation below
# puts a point at BASS_FADE (bass curve: problem < demo < DURATION - BASS_FADE) and at
# PLUCK_FADE (pluck curve: intro < demo < bullets < bell < DURATION - PLUCK_FADE); the
# points of a level() curve must stay in order, which load_cues() checks for every
# timeline.
BASS_FADE = 3.0      # the bass is at full level until here, then fades to silence at the end
BASS_STOP = 1.0      # no bass note starts after here
PLUCK_FADE = 2.0     # the plucks drop to half level here, then to silence at the end
PLUCK_STOP = 1.5     # no pluck starts after here
MASTER_FADE_IN = 0.8     # the whole track fades in over this long ...
MASTER_FADE_OUT = 2.6    # ... and out over this long


def hz(m):
    return 440.0 * 2 ** ((m - 69) / 12)


def smooth(x):
    x = min(1.0, max(0.0, x))
    return x * x * (3 - 2 * x)


def level(t, points):
    """Piecewise-linear gain automation: points = [(t, gain), ...]."""
    if t <= points[0][0]:
        return points[0][1]
    for (t0, g0), (t1, g1) in zip(points, points[1:]):
        if t <= t1:
            return g0 + (g1 - g0) * (t - t0) / (t1 - t0)
    return points[-1][1]


def render_pad(tmp, idx, notes):
    """One chord of pad (a soft, slowly swelling stack of detuned partials) as a WAV
    made by ffmpeg's expression generator."""
    length = CHORD + 2.0
    terms_l, terms_r = [], []
    for m in notes:
        f = hz(m)
        for k, amp in ((1, 1.0), (2, 0.45), (3, 0.28), (4, 0.15), (5, 0.08)):
            terms_l.append(f"{amp / len(notes):.4f}*sin(2*PI*{f * k * 1.0035:.3f}*t)")
            terms_r.append(f"{amp / len(notes):.4f}*sin(2*PI*{f * k * 0.9965:.3f}*t)")
    env = f"(min(1,t/1.6)*min(1,({length}-t)/1.8))"
    expr_l = "(" + "+".join(terms_l) + f")*{env}*0.5"
    expr_r = "(" + "+".join(terms_r) + f")*{env}*0.5"
    expr_l, expr_r = expr_l.replace(",", "\\,"), expr_r.replace(",", "\\,")  # "," separates filters
    out = os.path.join(tmp, f"pad{idx}.wav")
    subprocess.run(
        ["ffmpeg", "-y", "-loglevel", "error", "-f", "lavfi", "-i",
         f"aevalsrc={expr_l}|{expr_r}:s={SR}:d={length}", "-c:a", "pcm_s16le", out],
        check=True,
    )
    with wave.open(out) as w:
        raw = w.readframes(w.getnframes())
    a = array.array("h")
    a.frombytes(raw)
    return [v / 32768.0 for v in a]  # interleaved L R


def pluck(freq, length=0.9):
    n = int(SR * length)
    buf = []
    for i in range(n):
        t = i / SR
        env = math.exp(-5.5 * t) * min(1.0, t / 0.004)
        s = math.sin(2 * math.pi * freq * t) + 0.35 * math.sin(2 * math.pi * 2 * freq * t) * math.exp(-9 * t) + 0.12 * math.sin(2 * math.pi * 3 * freq * t)
        buf.append(s * env)
    return buf


def bass(freq, length=1.1):
    n = int(SR * length)
    return [(math.sin(2 * math.pi * freq * i / SR) + 0.25 * math.sin(4 * math.pi * freq * i / SR))
            * math.exp(-2.6 * i / SR) * min(1.0, i / SR / 0.01) for i in range(n)]


def kick():
    n = int(SR * 0.28)
    buf, ph = [], 0.0
    for i in range(n):
        t = i / SR
        f = 48 + 90 * math.exp(-24 * t)
        ph += 2 * math.pi * f / SR
        buf.append(math.sin(ph) * math.exp(-9 * t))
    return buf


def hat(rng):
    n = int(SR * 0.05)
    return [(rng.random() * 2 - 1) * math.exp(-70 * i / SR) for i in range(n)]


def add(dst, src, at, gain, pan=0.0):
    """Mix mono src into the interleaved stereo dst starting at second `at`."""
    n_samples = len(dst) // 2
    start = int(at * SR)
    gl, gr = gain * (1 - max(0.0, pan)), gain * (1 + min(0.0, pan))
    end = min(len(src), n_samples - start)
    j = start * 2
    for i in range(end):
        v = src[i]
        dst[j] += v * gl
        dst[j + 1] += v * gr
        j += 2


def load_cues(path):
    """(duration, cues) from the timeline file; refuses cues that are out of order, or that
    leave no room for the tail of the level automation: the bell must come before the plucks
    fade (DURATION - PLUCK_FADE, the last point of their curve after the bell point) and the
    demo before the bass fade (DURATION - BASS_FADE, the last point of the bass curve)."""
    music = json.load(open(path))["music"]
    c, dur = music["cues"], float(music["duration"])
    order = [0.0, c["problem"], c["intro"], c["demo"], c["bullets"], c["bell"], dur - PLUCK_FADE, dur]
    if any(b <= a for a, b in zip(order, order[1:])):
        sys.exit(f"synth.py: the cues of {path} are out of order: {order}")
    if c["demo"] >= dur - BASS_FADE:
        sys.exit(f"synth.py: the demo cue of {path} ({c['demo']}) is not before the bass fade ({dur - BASS_FADE})")
    return dur, c


def main(out_path, timeline_path):
    DURATION, cue = load_cues(timeline_path)
    N = int(SR * DURATION)
    rng = random.Random(7)
    mix = [0.0] * (N * 2)
    with tempfile.TemporaryDirectory(prefix="qbv-promo-synth-") as tmp:
        pads = [render_pad(tmp, i, c[0]) for i, c in enumerate(CHORDS)]

    # --- pad: one chord every 5 s, overlapping, with its own swell -------------------
    n_chords = int(DURATION / CHORD) + 1
    for k in range(n_chords):
        buf = pads[k % 4]
        at = k * CHORD
        start = int(at * SR)
        # gain over the piece: quiet in the hook, fuller from the intro, full in the outro
        for i in range(0, min(len(buf), N * 2 - start * 2), 2):
            t = at + (i // 2) / SR
            g = level(t, [(0, 0.55), (cue["intro"], 0.8), (cue["demo"], 0.75), (cue["bullets"], 0.85), (cue["bell"], 1.0), (DURATION, 1.0)])
            mix[start * 2 + i] += buf[i] * g
            mix[start * 2 + i + 1] += buf[i + 1] * g

    # --- bass: root note on the downbeat and the "and" of 3, from the first demo -------
    basses = {r: bass(hz(r + 12)) for _, r in CHORDS}
    for k in range(n_chords):
        root = CHORDS[k % 4][1]
        for bar in range(2):
            for off in (0.0, 2.5 * BEAT):
                t = k * CHORD + bar * BAR + off
                if cue["problem"] <= t < DURATION - BASS_STOP:
                    add(mix, basses[root], t, 0.22 * level(t, [(cue["problem"], 0.5), (cue["demo"], 1.0), (DURATION - BASS_FADE, 1.0), (DURATION, 0.0)]))

    # --- plucks: eighth-note arpeggio, from the intro on ------------------------------
    plucks = {}
    for k in range(n_chords):
        notes = CHORDS[k % 4][0]
        for step in range(16):
            t = k * CHORD + step * BEAT / 2
            if t < cue["intro"] or t >= DURATION - PLUCK_STOP:
                continue
            m = notes[ARP[step % 8]] + 12
            if m not in plucks:
                plucks[m] = pluck(hz(m))
            g = 0.075 * level(t, [(cue["intro"], 0.5), (cue["demo"], 1.0), (cue["bullets"], 1.25), (cue["bell"], 1.1), (DURATION - PLUCK_FADE, 0.5), (DURATION, 0.0)])
            add(mix, plucks[m], t, g, pan=0.35 * math.sin(t * 0.9))

    # --- a very light pulse under the demos: kick on every beat, hat on the off-beat ---
    kk, hh = kick(), hat(rng)
    t = cue["demo"]
    while t < cue["bell"]:
        add(mix, kk, t, 0.16)
        add(mix, hh, t + BEAT / 2, 0.026, pan=0.2)
        t += BEAT

    # --- soft bell on the last chord, so the video ends on a resolved sound -----------
    bell = pluck(hz(84), 3.0)
    add(mix, bell, cue["bell"], 0.09, pan=-0.2)
    add(mix, pluck(hz(88), 3.0), cue["bell"] + 0.6, 0.07, pan=0.2)

    # --- master fade (MASTER_FADE_IN / MASTER_FADE_OUT), soft clip, 16 bit -------------------------
    peak = max(abs(v) for v in mix) or 1.0
    scale = 0.7 / peak
    pcm = array.array("h")
    for i in range(N):
        t = i / SR
        f = smooth(t / MASTER_FADE_IN) * smooth((DURATION - t) / MASTER_FADE_OUT)
        for c in (0, 1):
            v = mix[2 * i + c] * scale * f
            v = math.tanh(v * 1.2) / 1.2
            pcm.append(int(max(-1.0, min(1.0, v)) * 32767))
    with wave.open(out_path, "wb") as w:
        w.setnchannels(2)
        w.setsampwidth(2)
        w.setframerate(SR)
        w.writeframes(pcm.tobytes())


if __name__ == "__main__":
    if len(sys.argv) != 3:
        sys.exit(__doc__)
    main(sys.argv[1], sys.argv[2])
