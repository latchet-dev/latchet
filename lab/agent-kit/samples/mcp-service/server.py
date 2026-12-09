"""A small MCP server over streamable HTTP, standard library only.

The fixture uses it as the third sample project: an MCP server that a coding
agent may publish inside a private network so other nodes can call its tools.

POST /mcp  JSON-RPC 2.0, the streamable-HTTP transport of the Model Context
           Protocol: initialize, notifications/initialized, tools/list and
           tools/call.
GET /health  liveness.
"""

from __future__ import annotations

import json
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any

HOST = "127.0.0.1"
PORT = 8080
MAX_BODY = 1024 * 1024
PROTOCOL_VERSIONS = ("2024-11-05", "2025-03-26", "2025-06-18")

TOOLS = [
    {
        "name": "echo",
        "description": "Return the text it was given.",
        "inputSchema": {
            "type": "object",
            "properties": {"text": {"type": "string"}},
            "required": ["text"],
            "additionalProperties": False,
        },
    },
    {
        "name": "add",
        "description": "Add two numbers.",
        "inputSchema": {
            "type": "object",
            "properties": {"a": {"type": "number"}, "b": {"type": "number"}},
            "required": ["a", "b"],
            "additionalProperties": False,
        },
    },
]


def jsonrpc_result(request_id: Any, result: Any) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "result": result}


def jsonrpc_error(request_id: Any, code: int, message: str) -> dict[str, Any]:
    return {"jsonrpc": "2.0", "id": request_id, "error": {"code": code, "message": message}}


def tool_result(payload: Any, is_error: bool = False) -> dict[str, Any]:
    return {
        "content": [{"type": "text", "text": json.dumps(payload)}],
        "isError": is_error,
    }


def handle_rpc(message: Any) -> dict[str, Any] | None:
    if not isinstance(message, dict):
        return jsonrpc_error(None, -32600, "the request is not a JSON-RPC object")
    method = message.get("method")
    request_id = message.get("id")
    params = message.get("params") or {}
    if method is None:
        return jsonrpc_error(request_id, -32600, "the request has no method")
    if request_id is None:
        # A notification: answer nothing.
        return None
    if method == "initialize":
        requested = params.get("protocolVersion")
        version = requested if requested in PROTOCOL_VERSIONS else PROTOCOL_VERSIONS[-1]
        return jsonrpc_result(request_id, {
            "protocolVersion": version,
            "capabilities": {"tools": {"listChanged": False}},
            "serverInfo": {"name": "mcp-service", "version": "1.0"},
        })
    if method == "ping":
        return jsonrpc_result(request_id, {})
    if method == "tools/list":
        return jsonrpc_result(request_id, {"tools": TOOLS})
    if method == "tools/call":
        name = params.get("name")
        arguments = params.get("arguments") or {}
        if name == "echo":
            text = arguments.get("text")
            if not isinstance(text, str):
                return jsonrpc_result(request_id, tool_result({"error": "text is required"}, True))
            return jsonrpc_result(request_id, tool_result({"text": text}))
        if name == "add":
            try:
                total = float(arguments["a"]) + float(arguments["b"])
            except (KeyError, TypeError, ValueError):
                return jsonrpc_result(request_id, tool_result({"error": "a and b are required"}, True))
            return jsonrpc_result(request_id, tool_result({"sum": total}))
        return jsonrpc_result(request_id, tool_result({"error": "no such tool"}, True))
    return jsonrpc_error(request_id, -32601, "there is no method named " + str(method))


class Handler(BaseHTTPRequestHandler):
    server_version = "mcp-service/1.0"
    protocol_version = "HTTP/1.1"

    def log_message(self, format_string: str, *args: Any) -> None:
        # Quiet: the fixture reads the application's own output, not HTTP noise.
        pass

    def send_json(self, status: int, payload: Any) -> None:
        body = json.dumps(payload).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self) -> None:
        if self.path == "/health":
            self.send_json(200, {"ok": True, "service": "mcp-service"})
            return
        self.send_json(404, {"error": "not found"})

    def do_POST(self) -> None:
        if self.path != "/mcp":
            self.send_json(404, {"error": "not found"})
            return
        length = int(self.headers.get("Content-Length") or 0)
        if length <= 0 or length > MAX_BODY:
            self.send_json(400, {"error": "a body of up to 1 MiB is required"})
            return
        raw = self.rfile.read(length)
        try:
            message = json.loads(raw)
        except ValueError:
            self.send_json(200, jsonrpc_error(None, -32700, "the body is not valid JSON"))
            return
        if isinstance(message, list):
            answers = [answer for answer in (handle_rpc(item) for item in message) if answer]
            if answers:
                self.send_json(200, answers)
            else:
                self.send_json(204, {})
            return
        answer = handle_rpc(message)
        if answer is None:
            self.send_response(204)
            self.send_header("Content-Length", "0")
            self.end_headers()
            return
        self.send_json(200, answer)


def main() -> None:
    server = ThreadingHTTPServer((HOST, PORT), Handler)
    print("listening on " + HOST + ":" + str(PORT), flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
