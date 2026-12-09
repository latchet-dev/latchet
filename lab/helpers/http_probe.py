#!/usr/bin/env python3
"""Tiny HTTP server for lab scenarios.

Serves one endpoint and appends every request's source address to a log file so
a scenario can check which address a peer or a NAT actually used.

Usage: http_probe.py PORT LOGFILE
"""
import http.server
import socketserver
import sys


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):  # noqa: N802 - required by the base class
        with open(LOG, "a", encoding="utf-8") as log:
            print(self.client_address[0], flush=True, file=log)
        body = b"ok\n"
        self.send_response(200)
        self.send_header("content-length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


if __name__ == "__main__":
    port = int(sys.argv[1])
    LOG = sys.argv[2]
    socketserver.TCPServer.allow_reuse_address = True
    with socketserver.TCPServer(("0.0.0.0", port), Handler) as server:
        server.serve_forever()
