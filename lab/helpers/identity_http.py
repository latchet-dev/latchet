#!/usr/bin/env python3
"""A tiny HTTP server whose every answer is its own name.

Usage: identity_http.py NAME PORT

The lab's name scenarios use it to see which node a connection landed on: the
body of any GET is NAME. It listens on all addresses of the container so the
published overlay port can be forwarded to it over loopback.
"""

import http.server
import sys

NAME = sys.argv[1]
PORT = int(sys.argv[2])


class Handler(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        body = (NAME + "\n").encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Connection", "close")
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *_):
        pass


http.server.ThreadingHTTPServer(("127.0.0.1", PORT), Handler).serve_forever()
