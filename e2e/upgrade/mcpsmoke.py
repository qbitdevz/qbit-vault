#!/usr/bin/env python3
"""Start an MCP server over stdio and list its tools.

    mcpsmoke COMMAND [ARG...]

Sends initialize, notifications/initialized and tools/list as newline-delimited
JSON-RPC (the framing of the Go MCP SDK) and prints two lines: the server's
"name version" and the sorted, comma-joined tool names. Exit 1 on any failure.
It calls no tool, so no secret is read.
"""
import json
import subprocess
import sys


def main() -> int:
    p = subprocess.Popen(sys.argv[1:], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL)

    def send(msg):
        p.stdin.write((json.dumps(msg) + "\n").encode())
        p.stdin.flush()

    def recv(want):
        while True:
            line = p.stdout.readline()
            if not line:
                raise SystemExit("mcpsmoke: server closed before answering")
            msg = json.loads(line)
            if msg.get("id") == want:
                return msg

    send({"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {
        "protocolVersion": "2025-06-18", "capabilities": {}, "clientInfo": {"name": "upgrade-test", "version": "0"}}})
    init = recv(1)["result"]["serverInfo"]
    send({"jsonrpc": "2.0", "method": "notifications/initialized"})
    send({"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}})
    tools = sorted(t["name"] for t in recv(2)["result"]["tools"])
    print(f'{init["name"]} {init["version"]}')
    print(",".join(tools))
    p.stdin.close()
    p.wait(timeout=10)
    return 0


if __name__ == "__main__":
    sys.exit(main())
