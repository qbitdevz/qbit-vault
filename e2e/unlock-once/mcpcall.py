#!/usr/bin/env python3
"""One real `qbit-vault mcp` server over stdio, one tool call, one result line.

    mcpcall [--timeout SECONDS] [--ready-file F] [--start-file F] [--pid-file F]
            [--tag TAG] [--tool NAME] [--args JSON] -- COMMAND [ARG...]

Starts COMMAND (a newline-delimited JSON-RPC MCP server, the framing of the Go
SDK), runs initialize, then touches --ready-file and waits for --start-file to
exist (so several clients can fire their call at the same moment). Then it calls
the tool and prints ONE JSON line on stdout:

  {"tag", "server_pid", "t_call" (µs), "t_done" (µs), "state", "result"|"error", "stderr"}

state is "answered" (a result came back, a refusal is an answer), "timeout"
(no answer within --timeout seconds: the server is killed) or "eof" (the server
ended without answering). --pid-file gets the server's pid as soon as it started.
Exit code 0 for "answered", 1 otherwise. The server's stderr goes in the line's
"stderr" field (the tail). Values: only TESTSECRET_ fixtures are ever involved.
"""
import json
import os
import select
import subprocess
import sys
import tempfile
import time


def main() -> int:
    argv = sys.argv[1:]
    opt = {"timeout": "90", "ready-file": "", "start-file": "", "pid-file": "", "tag": "", "tool": "secret_list", "args": "{}"}
    while argv and argv[0].startswith("--") and argv[0] != "--":
        k = argv[0][2:]
        if k not in opt or len(argv) < 2:
            sys.stderr.write(f"mcpcall: bad option {argv[0]}\n")
            return 2
        opt[k] = argv[1]
        argv = argv[2:]
    if argv[:1] == ["--"]:
        argv = argv[1:]
    if not argv:
        sys.stderr.write("usage: mcpcall [options] -- COMMAND [ARG...]\n")
        return 2
    timeout = float(opt["timeout"])
    with tempfile.TemporaryFile() as errf:
        p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errf)
        if opt["pid-file"]:
            with open(opt["pid-file"], "w") as f:
                f.write(str(p.pid))
        line = {"tag": opt["tag"], "server_pid": p.pid, "t_call": 0, "t_done": 0, "state": "eof"}

        def stderr_tail() -> str:
            errf.seek(0)
            return errf.read()[-400:].decode("utf-8", "replace")

        def emit(code: int) -> int:
            line["stderr"] = stderr_tail()
            print(json.dumps(line, separators=(",", ":")))
            sys.stdout.flush()
            return code

        fd = p.stdout.fileno()
        buf = bytearray()

        def send(msg):
            p.stdin.write((json.dumps(msg) + "\n").encode())
            p.stdin.flush()

        def recv(want, limit):
            end = time.time() + limit
            while True:
                while b"\n" in buf:
                    raw, _, rest = bytes(buf).partition(b"\n")
                    buf[:] = rest
                    if not raw.strip():
                        continue
                    msg = json.loads(raw)
                    if msg.get("id") == want:
                        return msg
                left = end - time.time()
                if left <= 0:
                    return "timeout"
                if not select.select([fd], [], [], left)[0]:
                    return "timeout"
                data = os.read(fd, 65536)
                if not data:
                    return "eof"
                buf.extend(data)

        def stop() -> None:
            try:
                p.stdin.close()
            except OSError:
                pass
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                p.kill()
                p.wait()

        try:
            send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "unlock-once", "version": "0"}}})
            r = recv(1, 30)
            if not isinstance(r, dict):
                line["state"] = "init-" + r
                p.kill()
                p.wait()
                return emit(1)
            send({"jsonrpc": "2.0", "method": "notifications/initialized"})
            if opt["ready-file"]:
                open(opt["ready-file"], "w").close()
            if opt["start-file"]:
                end = time.time() + 120
                while not os.path.exists(opt["start-file"]) and time.time() < end:
                    time.sleep(0.005)
            line["t_call"] = time.time_ns() // 1000
            send({"jsonrpc": "2.0", "id": 2, "method": "tools/call",
                  "params": {"name": opt["tool"], "arguments": json.loads(opt["args"])}})
            r = recv(2, timeout)
            line["t_done"] = time.time_ns() // 1000
        except (BrokenPipeError, ValueError) as e:
            line["t_done"] = time.time_ns() // 1000
            line["error"] = f"{type(e).__name__}: {e}"
            p.kill()
            p.wait()
            return emit(1)
        if r == "timeout":
            line["state"] = "timeout"
            p.kill()
            p.wait()
            return emit(1)
        if r == "eof":
            line["state"] = "eof"
            try:
                p.wait(timeout=10)
            except subprocess.TimeoutExpired:
                line["state"] = "eof-no-exit"  # closed its output but did not exit: a failed check
                p.kill()
                p.wait()
            return emit(1)
        line["state"] = "answered"
        if "error" in r:
            line["error"] = r["error"]
        else:
            line["result"] = r["result"]
        stop()
        return emit(0)


if __name__ == "__main__":
    sys.exit(main())
