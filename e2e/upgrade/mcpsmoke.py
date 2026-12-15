#!/usr/bin/env python3
"""Start an MCP server over stdio and list its tools.

    mcpsmoke [--timeout SECONDS] COMMAND [ARG...]

Sends initialize, notifications/initialized and tools/list as newline-delimited
JSON-RPC (the framing of the Go MCP SDK) and prints two lines: the server's
"name version" and the sorted, comma-joined tool names. Exit 1 on any failure,
with the reason and the tail of the server's stderr on stderr; a server that
does not answer within --timeout seconds (default 30) is killed. It calls no
tool, so no secret is read.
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
    timeout = 30.0
    if argv[:1] == ["--timeout"] and len(argv) > 2:
        timeout = float(argv[1])
        argv = argv[2:]
    if not argv:
        sys.stderr.write("usage: mcpsmoke [--timeout SECONDS] COMMAND [ARG...]\n")
        return 2
    with tempfile.TemporaryFile() as errf:
        p = subprocess.Popen(argv, stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=errf)

        def server_stderr() -> str:
            errf.seek(0)
            return errf.read()[-600:].decode("utf-8", "replace").replace("\n", " | ")

        def fail(msg: str) -> int:
            p.kill()
            p.wait()
            sys.stderr.write(f"mcpsmoke: {msg}; server stderr: [{server_stderr()}]\n")
            return 1

        def send(msg):
            p.stdin.write((json.dumps(msg) + "\n").encode())
            p.stdin.flush()

        fd = p.stdout.fileno()
        buf = bytearray()

        def recv(want):
            """The response with id `want`, or None after the timeout or when the server closed."""
            end = time.time() + timeout
            while True:
                while b"\n" in buf:
                    line, _, rest = bytes(buf).partition(b"\n")
                    buf[:] = rest
                    if not line.strip():
                        continue
                    msg = json.loads(line)
                    if msg.get("id") == want:
                        return msg
                left = end - time.time()
                if left <= 0:
                    return None
                if not select.select([fd], [], [], left)[0]:
                    return None
                data = os.read(fd, 65536)
                if not data:
                    return None
                buf.extend(data)

        try:
            send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
                "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "upgrade-test", "version": "0"}}})
            r = recv(1)
            if r is None:
                return fail(f"no answer to initialize (timeout {timeout:g}s, or the server closed)")
            init = r["result"]["serverInfo"]
            send({"jsonrpc": "2.0", "method": "notifications/initialized"})
            send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
            r = recv(2)
            if r is None:
                return fail(f"no answer to tools/list (timeout {timeout:g}s, or the server closed)")
            tools = sorted(t["name"] for t in r["result"]["tools"])
        except (BrokenPipeError, KeyError, ValueError) as e:
            return fail(f"{type(e).__name__}: {e}")
        print(f'{init["name"]} {init["version"]}')
        print(",".join(tools))
        p.stdin.close()
        try:
            p.wait(timeout=10)
        except subprocess.TimeoutExpired:
            return fail("the server did not exit after its input closed (10s)")
    return 0


if __name__ == "__main__":
    sys.exit(main())
