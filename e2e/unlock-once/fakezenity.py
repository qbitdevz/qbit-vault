#!/usr/bin/env python3
"""A fake zenity: the only dialog program of the unlock-once battery.

The release finds zenity in /usr/local/bin (internal/prompt/native.go) and runs
it with --entry (a passphrase), --question or --list. This program logs every
dialog it shows and answers as the scenario scripted, never opening a window.

State lives in /home/qbv/fake, outside HOME and the vault home, so the leak scan
of those never meets the correct passphrase kept in `passphrase`:

  queue      one action per line, consumed in order, one per dialog
  default    the action used when the queue is empty (default: unscripted cancel)
  log        JSON lines: {"ev":"open"|"close", "id", "t" (µs), "pid", "ppid", ...}
  passphrase the correct passphrase; it never goes in the log

The wrong passphrase of `do=wrong` is $QBV_FAKE_WRONG_PASSPHRASE (set once in the Dockerfile, read by
scenario.sh for its leak scan; the variable is required, there is no default).

An action is comma-separated key=value pairs, in this order of effect:
  wait=FILE   keep the dialog open until FILE exists (at most 120 s)
  sleep=SEC   keep it open that long (decimals ok; default 0)
  do=answer   print the correct passphrase, exit 0
     do=wrong    print a wrong passphrase, exit 0
     do=cancel   exit 1 (the user closed the dialog)
     do=hang     never answer: stay open (at most 600 s, then exit 1)
A dialog that is killed (the release's own timeout kills the whole process group
with SIGKILL, which no program can log) is logged `killed` by a monitor that
outlives it.
"""
import fcntl
import json
import os
import signal
import sys
import time

D = "/home/qbv/fake"
LOG = os.path.join(D, "log")


def now() -> int:
    """Microseconds since the epoch."""
    return time.time_ns() // 1000


def logline(rec: dict) -> None:
    data = (json.dumps(rec, separators=(",", ":")) + "\n").encode()
    fd = os.open(LOG, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
    try:
        os.write(fd, data)  # one write on an O_APPEND file: atomic across processes
    finally:
        os.close(fd)


def consume_next_action() -> tuple[int, str]:
    """Take the next dialog's number and its scripted action, REMOVING that action from the queue.

    Each call is one dialog: it increments `seq` and pops the first line of `queue` (or reads
    `default` when the queue is empty). Serialised across processes by flock on `lock`."""
    with open(os.path.join(D, "lock"), "a+") as lk:
        fcntl.flock(lk, fcntl.LOCK_EX)
        try:
            seq = os.path.join(D, "seq")
            n = int(open(seq).read()) + 1 if os.path.exists(seq) else 1
            open(seq, "w").write(str(n))
            q = os.path.join(D, "queue")
            lines = open(q).read().splitlines() if os.path.exists(q) else []
            lines = [x for x in lines if x.strip()]
            if lines:
                act, rest = lines[0], lines[1:]
                open(q, "w").write("".join(x + "\n" for x in rest))
                return n, act
            d = os.path.join(D, "default")
            if os.path.exists(d):
                return n, open(d).read().strip()
            return n, "do=cancel,unscripted=1"
        finally:
            fcntl.flock(lk, fcntl.LOCK_UN)


def parse(act: str) -> dict:
    out = {}
    for part in act.split(","):
        if "=" in part:
            k, v = part.split("=", 1)
            out[k.strip()] = v.strip()
    return out


def zombie_or_gone(pid: int) -> bool:
    try:
        stat = open(f"/proc/{pid}/stat").read()
    except OSError:
        return True
    return stat.rsplit(") ", 1)[-1][:1] == "Z"


def monitor(dialog_id: int, pid: int) -> None:
    """A detached watcher: when the dialog's process is gone without a close line, it was killed."""
    if os.fork() != 0:
        return
    os.setsid()
    if os.fork() != 0:
        os._exit(0)
    devnull = os.open(os.devnull, os.O_RDWR)
    for fd in (0, 1, 2):
        os.dup2(devnull, fd)
    while not zombie_or_gone(pid):
        time.sleep(0.02)
    time.sleep(0.1)
    closed = False
    try:
        for line in open(LOG):
            r = json.loads(line)
            if r.get("ev") == "close" and r.get("id") == dialog_id:
                closed = True
    except OSError:
        pass
    if not closed:
        logline({"ev": "close", "id": dialog_id, "t": now(), "pid": pid, "result": "killed"})
    os._exit(0)


def main() -> int:
    argv = sys.argv[1:]
    kind = "other"
    for a, k in (("--entry", "entry"), ("--question", "question"), ("--list", "list")):
        if a in argv:
            kind = k
    text = next((a[len("--text="):] for a in argv if a.startswith("--text=")), "")
    dialog_id, act = consume_next_action()
    spec = parse(act)
    me = os.getpid()
    logline({"ev": "open", "id": dialog_id, "t": now(), "pid": me, "ppid": os.getppid(), "kind": kind,
             "hidden": "--hide-text" in argv, "action": act, "text": text})
    monitor(dialog_id, me)

    def closed(result: str) -> None:
        logline({"ev": "close", "id": dialog_id, "t": now(), "pid": me, "result": result})

    def on_term(_sig, _frm):
        closed("terminated")
        os._exit(1)

    signal.signal(signal.SIGTERM, on_term)
    signal.signal(signal.SIGHUP, on_term)

    wf = spec.get("wait")
    if wf:
        end = time.time() + 120
        while not os.path.exists(wf) and time.time() < end:
            time.sleep(0.02)
    time.sleep(float(spec.get("sleep", "0")))
    do = spec.get("do", "cancel")
    if do == "hang":
        time.sleep(600)
        closed("hang-expired")
        return 1
    if do == "cancel":
        closed("cancelled")
        return 1
    if do == "wrong":
        sys.stdout.write(os.environ["QBV_FAKE_WRONG_PASSPHRASE"] + "\n")
        sys.stdout.flush()
        closed("answered-wrong")
        return 0
    if do == "answer":
        sys.stdout.write(open(os.path.join(D, "passphrase")).read().strip() + "\n")
        sys.stdout.flush()
        closed("answered")
        return 0
    closed("bad-action")
    return 1


if __name__ == "__main__":
    sys.exit(main())
