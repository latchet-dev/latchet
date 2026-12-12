#!/usr/bin/env python3
"""Tiny TCP service that reads a PROXY protocol v2 header.

Every connection must start with a version 2 PROXY header. The header is
parsed, one JSON line describing it is appended to LOGFILE, and the rest of the
connection is answered with a minimal HTTP response whose body is that same
JSON. A connection without a valid header is answered with 400 and logged as an
error, so a scenario can tell a service that understands the header from one
that does not.

Usage: proxy_protocol_sink.py PORT LOGFILE
"""
import json
import socket
import socketserver
import struct
import sys
import threading

SIGNATURE = b"\r\n\r\n\x00\r\nQUIT\n"
LOG = ""
LOCK = threading.Lock()


def read_exactly(conn, length):
    data = b""
    while len(data) < length:
        chunk = conn.recv(length - len(data))
        if not chunk:
            raise ValueError("the connection ended inside the header")
        data += chunk
    return data


def parse_header(conn):
    fixed = read_exactly(conn, 16)
    if fixed[:12] != SIGNATURE:
        raise ValueError("no PROXY protocol v2 signature")
    if fixed[12] != 0x21:
        raise ValueError("not a version 2 PROXY command")
    if fixed[13] != 0x21:
        raise ValueError("not TCP over IPv6")
    length = struct.unpack("!H", fixed[14:16])[0]
    if length < 36:
        raise ValueError("the address block is too short")
    body = read_exactly(conn, length)
    info = {
        "src": socket.inet_ntop(socket.AF_INET6, body[0:16]),
        "dst": socket.inet_ntop(socket.AF_INET6, body[16:32]),
        "sport": struct.unpack("!H", body[32:34])[0],
        "dport": struct.unpack("!H", body[34:36])[0],
        "name": "",
        "tags": [],
        "header_bytes": 16 + length,
    }
    at = 36
    while at + 3 <= len(body):
        kind, size = struct.unpack_from("!BH", body, at)
        at += 3
        value = body[at:at + size]
        if len(value) != size:
            raise ValueError("a TLV is truncated")
        at += size
        if kind == 0xE0:
            info["name"] = value.decode("utf-8", "replace")
        elif kind == 0xE1:
            info["tags"].append(value.decode("utf-8", "replace"))
    if at != len(body):
        raise ValueError("trailing bytes after the last TLV")
    return info


def log(row):
    line = json.dumps(row, sort_keys=True)
    with LOCK:
        with open(LOG, "a", encoding="utf-8") as handle:
            print(line, flush=True, file=handle)


def reply(conn, status, row):
    body = json.dumps(row, sort_keys=True).encode()
    head = (
        "HTTP/1.1 %d %s\r\ncontent-type: application/json\r\n"
        "content-length: %d\r\nconnection: close\r\n\r\n"
        % (status, "OK" if status == 200 else "Bad Request", len(body))
    ).encode()
    conn.sendall(head + body)


class Handler(socketserver.BaseRequestHandler):
    def handle(self):
        conn = self.request
        conn.settimeout(10)
        try:
            info = parse_header(conn)
        except (ValueError, OSError) as error:
            log({"error": str(error)})
            try:
                reply(conn, 400, {"error": str(error)})
            except OSError:
                pass
            return
        log(info)
        # Consume the request the forwarder relays after the header; the answer
        # does not depend on it, but reading it keeps the client from seeing a
        # reset instead of a response.
        try:
            conn.recv(65536)
        except OSError:
            pass
        try:
            reply(conn, 200, info)
        except OSError:
            pass


if __name__ == "__main__":
    LOG = sys.argv[2]
    socketserver.TCPServer.allow_reuse_address = True
    socketserver.ThreadingTCPServer.allow_reuse_address = True
    with socketserver.ThreadingTCPServer(("0.0.0.0", int(sys.argv[1])), Handler) as server:
        server.serve_forever()
