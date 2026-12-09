#!/usr/bin/env python3
"""Call one in-network MCP server through a local port and print the answer.

Usage: mcp_client.py HOST PORT PATH

Sends initialize and tools/list as JSON-RPC 2.0 over the streamable-HTTP
transport, then prints one JSON object: {"ok": bool, "tools": [...], "error": ...}.
The fixture uses it to prove that the MCP server answers through the forward, not
just on its own loopback. Standard library only.
"""

import json
import sys
import urllib.request

MAX_BODY = 1024 * 1024


def post(url, payload):
    body = json.dumps(payload).encode()
    request = urllib.request.Request(
        url, data=body,
        headers={"Content-Type": "application/json", "Accept": "application/json"})
    with urllib.request.urlopen(request, timeout=15) as response:
        raw = response.read(MAX_BODY + 1)
        if len(raw) > MAX_BODY:
            raise ValueError("the answer is too large")
        return json.loads(raw)


def main(argv):
    if len(argv) != 4:
        print(json.dumps({"ok": False, "error": "usage: mcp_client.py HOST PORT PATH"}))
        return 2
    host, port, path = argv[1], argv[2], argv[3]
    url = "http://" + host + ":" + port + path
    answers = [
        post(url, {"jsonrpc": "2.0", "id": 1, "method": "initialize",
                   "params": {"protocolVersion": "2025-06-18",
                              "capabilities": {},
                              "clientInfo": {"name": "agent-kit-fixture", "version": "1.0"}}}),
        post(url, {"jsonrpc": "2.0", "id": 2, "method": "tools/list", "params": {}}),
    ]
    tools = []
    for answer in answers:
        result = answer.get("result") or {}
        for tool in result.get("tools") or []:
            if tool.get("name") not in tools:
                tools.append(tool.get("name"))
    print(json.dumps({"ok": bool(tools), "tools": tools}))
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
