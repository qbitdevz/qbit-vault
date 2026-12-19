#!/usr/bin/env python3
"""A command at the terminal, run as a separate process with a time limit.

    termcall --dir DIR --tag TAG [--timeout SECONDS] -- COMMAND [ARG...]

Runs COMMAND with stdin on /dev/null (a terminal command of a person, who is not
typing: the dialog is the only way to answer), stdout and stderr to
DIR/TAG.out and DIR/TAG.err, its pid to DIR/TAG.pid as soon as it started, and
when it ends DIR/TAG.json: {"tag","pid","rc","t_start","t_done" (µs),"state"}
with state "exited" or "timeout" (killed after --timeout; default 90). Exit 0
when COMMAND ended by itself, whatever its own exit code, else 1.
"""
import json
import os
import subprocess
import sys
import time


def main() -> int:
    argv = sys.argv[1:]
    opt = {"dir": "", "tag": "", "timeout": "90"}
    while argv and argv[0].startswith("--") and argv[0] != "--":
        k = argv[0][2:]
        if k not in opt or len(argv) < 2:
            sys.stderr.write(f"termcall: bad option {argv[0]}\n")
            return 2
        opt[k] = argv[1]
        argv = argv[2:]
    if argv[:1] == ["--"]:
        argv = argv[1:]
    if not argv or not opt["dir"] or not opt["tag"]:
        sys.stderr.write("usage: termcall --dir DIR --tag TAG [--timeout S] -- COMMAND [ARG...]\n")
        return 2
    base = os.path.join(opt["dir"], opt["tag"])
    t0 = time.time_ns() // 1000
    with open(base + ".out", "wb") as out, open(base + ".err", "wb") as err:
        p = subprocess.Popen(argv, stdin=subprocess.DEVNULL, stdout=out, stderr=err)
        with open(base + ".pid", "w") as f:
            f.write(str(p.pid))
        state = "exited"
        try:
            rc = p.wait(timeout=float(opt["timeout"]))
        except subprocess.TimeoutExpired:
            p.kill()
            rc = p.wait()
            state = "timeout"
    with open(base + ".json", "w") as f:
        json.dump({"tag": opt["tag"], "pid": p.pid, "rc": rc, "t_start": t0, "t_done": time.time_ns() // 1000, "state": state}, f)
    return 0 if state == "exited" else 1


if __name__ == "__main__":
    sys.exit(main())
