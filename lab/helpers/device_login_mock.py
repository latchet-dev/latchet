#!/usr/bin/env python3
"""A stand-in for the hosted sign-in calls, for the installer scenario.

Usage: device_login_mock.py HOST PORT KEY_FILE NODE_NAME approve|deny

It answers the two device sign-in requests the way the hosted service does:
the first poll is "pending", the next one approves (handing out the join key
read from KEY_FILE) or refuses. A device code works once. Requests that do not
carry the expected fields are rejected, so the scenario also proves what the
command sends.
"""
import json
import secrets
import sys
from http.server import BaseHTTPRequestHandler, HTTPServer

host, port, key_file, node_name, mode = sys.argv[1], int(sys.argv[2]), sys.argv[3], sys.argv[4], sys.argv[5]
state = {"device_code": None, "polls": 0, "done": False}


def error(code):
    return {"error": {"code": code, "message": code, "hint": code}}


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def log_message(self, *_args):
        return

    def reply(self, status, body):
        data = json.dumps(body).encode()
        self.send_response(status)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(data)

    def do_POST(self):
        length = int(self.headers.get("Content-Length", "0"))
        try:
            request = json.loads(self.rfile.read(length))
        except ValueError:
            return self.reply(400, error("invalid_request"))
        if self.path == "/api/v1/device/authorize":
            limits = {"hostname": 100, "os": 32, "arch": 32, "version": 64}
            for name, limit in limits.items():
                value = request.get(name)
                if not isinstance(value, str) or not value or len(value) > limit:
                    return self.reply(400, error("invalid_request"))
            # The installer passes --network through; the stand-in records it so the
            # scenario can prove it arrived.
            network = request.get("network")
            if network is not None:
                if not isinstance(network, str) or not network or len(network) > 64:
                    return self.reply(400, error("invalid_request"))
                with open("/tmp/login-mock.network", "w") as handle:
                    handle.write(network)
            kind = request.get("kind")
            if kind is not None:
                if not isinstance(kind, str) or kind not in ("computer", "server"):
                    return self.reply(400, error("invalid_request"))
                with open("/tmp/login-mock.kind", "w") as handle:
                    handle.write(kind)
            state["device_code"] = secrets.token_urlsafe(32)
            state["polls"] = 0
            base = f"http://{host}:{port}/device"
            return self.reply(200, {
                "device_code": state["device_code"],
                "user_code": "BCDF-GHJK",
                "verification_uri": base,
                "verification_uri_complete": base + "?code=BCDF-GHJK",
                "interval": 1,
                "expires_in": 600,
            })
        if self.path == "/api/v1/device/token":
            if request.get("device_code") != state["device_code"] or state["done"]:
                return self.reply(400, error("expired_token"))
            state["polls"] += 1
            if state["polls"] < 2:
                return self.reply(400, error("authorization_pending"))
            state["done"] = True
            if mode == "deny":
                return self.reply(400, error("access_denied"))
            with open(key_file) as handle:
                key = handle.read().strip()
            return self.reply(200, {"join_key": key, "network": "lab net", "node_name": node_name})
        self.reply(404, error("not_found"))


HTTPServer((host, port), Handler).serve_forever()
