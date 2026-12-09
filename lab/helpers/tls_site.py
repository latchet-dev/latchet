#!/usr/bin/env python3
"""A small HTTPS and HTTP site that says what it was asked for.

Usage: tls_site.py NAME CERT KEY TLS_PORT PLAIN_PORT

Both servers listen on 127.0.0.1 and answer every GET with one line:
"NAME host=<Host header> sni=<server name the client sent>". The lab uses it to
prove that a browser-style client reached the service under the name it asked
for, with the service's own certificate.
"""
import http.server
import socketserver
import ssl
import sys
import threading

name, cert, key, tls_port, plain_port = sys.argv[1:6]


class Handler(http.server.BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"

    def do_GET(self):
        sni = getattr(self.connection, "sni", None)
        body = f"{name} host={self.headers.get('Host')} sni={sni}\n".encode()
        self.send_response(200)
        self.send_header("Content-Type", "text/plain")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def log_message(self, *args):
        pass


class Server(socketserver.ThreadingMixIn, http.server.HTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def remember_name(sock, server_name, _context):
    sock.sni = server_name


context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
context.load_cert_chain(cert, key)
context.sni_callback = remember_name

tls = Server(("127.0.0.1", int(tls_port)), Handler)
tls.socket = context.wrap_socket(tls.socket, server_side=True)
plain = Server(("127.0.0.1", int(plain_port)), Handler)
threading.Thread(target=plain.serve_forever, daemon=True).start()
print("listening", flush=True)
tls.serve_forever()
