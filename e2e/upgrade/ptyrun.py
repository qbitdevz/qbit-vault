#!/usr/bin/env python3
"""Run a command on a pseudo-terminal and answer its prompts as they appear.

    ptyrun [--timeout SECONDS] [--prompt-timeout SECONDS] [--settle SECONDS]
           [-e PATTERN ANSWER]... -- CMD [ARG...]

The child gets the pty as its controlling terminal, so a release binary opens
/dev/tty (echo off for a secret) exactly as it does for a person at a
keyboard. Each -e names the prompt a person would wait for (a regular
expression searched in what the child printed since the previous answer) and
the answer typed, plus Enter, once that text has appeared and the output has
been quiet for --settle seconds (so a hidden prompt has switched echo off).
Answers go out in the order given, never earlier than their prompt.

It fails loudly instead of typing blind:
  * the prompt does not appear within --prompt-timeout seconds (default 30):
    the child is killed, the error names the pattern and its position, exit 125;
  * the child ends while an answer is left: the error names the prompt that
    never appeared, exit 125 (the child's own status when it was not 0);
  * the whole run exceeds --timeout seconds (default 60): exit 124.
What the child printed goes to stdout, with the terminal's own escape queries
answered (a hidden prompt never echoes its answer; a visible one shows only its
own text). Otherwise the exit status is the child's.
"""
import argparse
import os
import pty
import re
import select
import signal
import sys
import time


def tail(out: bytearray, n: int = 200) -> str:
    return bytes(out[-n:]).decode("utf-8", "replace").replace("\x1b", "^[").replace("\r", "").replace("\n", " | ")


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--timeout", type=float, default=60.0, help="whole run")
    ap.add_argument("--prompt-timeout", type=float, default=30.0, help="wait for each prompt")
    ap.add_argument("--settle", type=float, default=0.2, help="quiet time after the prompt text, before the answer")
    ap.add_argument("-e", "--expect", nargs=2, action="append", default=[], metavar=("PATTERN", "ANSWER"))
    ap.add_argument("cmd", nargs=argparse.REMAINDER)
    args = ap.parse_args()
    cmd = args.cmd[1:] if args.cmd[:1] == ["--"] else args.cmd
    if not cmd:
        ap.error("no command")
    try:
        steps = [(re.compile(p), p, a) for p, a in args.expect]
    except re.error as e:
        ap.error(f"bad prompt pattern: {e}")

    pid, fd = pty.fork()
    if pid == 0:
        os.execvp(cmd[0], cmd)
    out = bytearray()
    start = time.time()
    deadline = start + args.timeout
    mark = 0  # where the output after the last answer begins
    step = 0
    seen_at = None  # when the current prompt's text was first seen
    last = start  # last output
    asked = start  # last answer (or start): the prompt timeout runs from here

    def kill() -> None:
        try:
            os.kill(pid, signal.SIGKILL)
        except ProcessLookupError:
            pass
        os.waitpid(pid, 0)

    def missing(why: str) -> str:
        p = steps[step][1]
        return f"{why}: prompt /{p}/ (answer {step + 1} of {len(steps)}) did not appear; output since the last answer: [{tail(out[mark:])}]"

    while True:
        now = time.time()
        if now > deadline:
            kill()
            sys.stdout.buffer.write(bytes(out))
            sys.stderr.write("ptyrun: timeout after %gs" % args.timeout + (f", still waiting: {missing('waiting')}" if step < len(steps) else "") + "\n")
            return 124
        if step < len(steps) and now - asked > args.prompt_timeout:
            kill()
            sys.stdout.buffer.write(bytes(out))
            sys.stderr.write("ptyrun: " + missing(f"no prompt within {args.prompt_timeout:g}s") + "\n")
            return 125
        r, _, _ = select.select([fd], [], [], 0.05)
        if r:
            try:
                data = os.read(fd, 4096)
            except OSError:
                data = b""
            if not data:
                break
            out += data
            last = time.time()
            # A terminal library may ask the terminal for its colour and the
            # cursor position and wait for the answer; a real terminal gives it.
            if b"\x1b[6n" in data:
                os.write(fd, b"\x1b[1;1R")
            if b"\x1b]11;?" in data:
                os.write(fd, b"\x1b]11;rgb:0000/0000/0000\x07")
        if step < len(steps):
            if seen_at is None and steps[step][0].search(bytes(out[mark:]).decode("utf-8", "replace")):
                seen_at = time.time()
            if seen_at is not None and time.time() - last >= args.settle:
                os.write(fd, steps[step][2].encode() + b"\n")
                step += 1
                mark = len(out)
                seen_at = None
                asked = time.time()
    _, status = os.waitpid(pid, 0)
    sys.stdout.buffer.write(bytes(out))
    rc = os.WEXITSTATUS(status) if os.WIFEXITED(status) else 128 + os.WTERMSIG(status)
    if step < len(steps):
        sys.stderr.write("ptyrun: " + missing(f"the command ended with {len(steps) - step} answer(s) unused") + "\n")
        return rc if rc != 0 else 125
    return rc


if __name__ == "__main__":
    sys.exit(main())
