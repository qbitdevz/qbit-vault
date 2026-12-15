#!/usr/bin/env python3
"""Run a command on a pseudo-terminal and answer its prompts from a list.

    ptyrun [--quiet SECONDS] [--timeout SECONDS] [-a ANSWER]... -- CMD [ARG...]

The child gets the pty as its controlling terminal, so a release binary opens
/dev/tty (echo off for a secret) exactly as it does for a person at a
keyboard. Every time the child has printed nothing for --quiet seconds and an
answer is left, the next answer is typed (plus Enter). What the child printed
goes to stdout, with the terminal's own escape queries answered (a hidden prompt never echoes its answer; a visible one shows
only its own text). The exit status is the child's.
"""
import argparse
import os
import pty
import select
import sys
import time


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--quiet", type=float, default=0.6)
    ap.add_argument("--timeout", type=float, default=60.0)
    ap.add_argument("-a", "--answer", action="append", default=[])
    ap.add_argument("cmd", nargs=argparse.REMAINDER)
    args = ap.parse_args()
    cmd = args.cmd[1:] if args.cmd[:1] == ["--"] else args.cmd
    if not cmd:
        ap.error("no command")
    answers = list(args.answer)

    pid, fd = pty.fork()
    if pid == 0:
        os.execvp(cmd[0], cmd)
    out = bytearray()
    deadline = time.time() + args.timeout
    last = time.time()
    while True:
        if time.time() > deadline:
            os.kill(pid, 9)
            os.waitpid(pid, 0)
            sys.stdout.buffer.write(bytes(out))
            sys.stderr.write("ptyrun: timeout\n")
            return 124
        r, _, _ = select.select([fd], [], [], 0.1)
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
        elif answers and time.time() - last >= args.quiet:
            os.write(fd, answers.pop(0).encode() + b"\n")
            last = time.time()
    _, status = os.waitpid(pid, 0)
    sys.stdout.buffer.write(bytes(out))
    if os.WIFEXITED(status):
        return os.WEXITSTATUS(status)
    return 128 + os.WTERMSIG(status)


if __name__ == "__main__":
    sys.exit(main())
