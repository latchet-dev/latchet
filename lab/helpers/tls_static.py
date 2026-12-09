#!/usr/bin/env python3
"""A small HTTPS file server for the lab's "public internet".

Usage: tls_static.py CERT KEY PORT DIRECTORY

Serves DIRECTORY over HTTPS on 0.0.0.0:PORT. A bare git repository inside it
that went through `git update-server-info` can be cloned from it, which is how
the lab proves that git reaches a public host through the local proxy.
"""
import functools
import http.server
import ssl
import sys

cert, key, port, directory = sys.argv[1:5]
handler = functools.partial(http.server.SimpleHTTPRequestHandler, directory=directory)
handler.log_message = lambda *args: None
server = http.server.ThreadingHTTPServer(("0.0.0.0", int(port)), handler)
context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(cert, key)
server.socket = context.wrap_socket(server.socket, server_side=True)
print("listening", flush=True)
server.serve_forever()
