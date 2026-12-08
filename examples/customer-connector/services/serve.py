#!/usr/bin/env python3
"""The customer's internal HTTP service.

It answers with a fixed body that names the service, so a verification script can
tell that a response really came from inside the customer network.
"""

import json
import sys
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer


class Handler(BaseHTTPRequestHandler):
    server_version = "customer-http/1"

    def do_GET(self):  # noqa: N802 - the standard library names it this way
        body = json.dumps(
            {"service": "customer-http", "path": self.path, "internal": True}
        ).encode("utf-8")
        self.send_response(200)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_args):
        # The verification script reads the responses, not the access log.
        pass


def main():
    port = int(sys.argv[1]) if len(sys.argv) > 1 else 8080
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    print(f"customer http listening on {port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
