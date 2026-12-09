#!/usr/bin/env python3
"""Lab proxy: HTTP CONNECT, SOCKS5 and a TLS-terminating proxy.

The restricted-network scenarios need three behaviours from one host:

* 3128: an HTTP CONNECT tunnel, optionally requiring Basic credentials
  (PROXY_BASIC_AUTH=user:pass in the environment);
* 1080: a SOCKS5 CONNECT proxy, optionally requiring a user name and password
  (PROXY_SOCKS_AUTH=user:pass);
* 8118: a TLS-terminating proxy. It answers CONNECT and then speaks TLS with a
  fixture certificate, which is what a proxy that decrypts traffic does; Latchet
  pins the far end's key and must refuse it, and `latchet doctor` must say so.

Nothing here is part of the product: the lab runs it on the WAN so a node can be
offered only proxied egress.
"""

import argparse
import base64
import os
from pathlib import Path
import select
import socket
import ssl
import struct
import subprocess
import tempfile
import threading

BUFFER = 65536
MAX_HEADER = 16384
METHOD_NO_AUTH = 0x00
METHOD_USER_PASS = 0x02


def recv_exact(conn, count):
    data = b""
    while len(data) < count:
        chunk = conn.recv(count - len(data))
        if not chunk:
            raise ConnectionError("closed")
        data += chunk
    return data


def relay(left, right):
    """Copies bytes both ways until one side closes."""
    peers = {left: right, right: left}
    open_sockets = [left, right]
    try:
        while True:
            readable, _, errored = select.select(open_sockets, [], open_sockets, 60)
            if errored or not readable:
                return
            for source in readable:
                data = source.recv(BUFFER)
                if not data:
                    return
                peers[source].sendall(data)
    finally:
        for sock in open_sockets:
            try:
                sock.close()
            except OSError:
                pass


def read_http_head(conn):
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = conn.recv(4096)
        if not chunk:
            raise ConnectionError("closed")
        data += chunk
        if len(data) > MAX_HEADER:
            raise ConnectionError("header too large")
    head, _, rest = data.partition(b"\r\n\r\n")
    return head.decode("latin1"), rest


def connect_target(target):
    host, _, port = target.rpartition(":")
    host = host.strip("[]")
    return socket.create_connection((host, int(port)), timeout=10)


def handle_http(conn):
    try:
        head, rest = read_http_head(conn)
    except (ConnectionError, OSError):
        conn.close()
        return
    lines = head.split("\r\n")
    parts = lines[0].split(" ")
    if len(parts) < 2 or parts[0] != "CONNECT":
        conn.sendall(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
        conn.close()
        return
    if REQUIRED_BASIC:
        expected = "Basic " + base64.b64encode(REQUIRED_BASIC.encode()).decode()
        provided = ""
        for line in lines[1:]:
            name, _, value = line.partition(":")
            if name.lower() == "proxy-authorization":
                provided = value.strip()
        if provided != expected:
            conn.sendall(b"HTTP/1.1 407 Proxy Authentication Required\r\n\r\n")
            conn.close()
            return
    try:
        upstream = connect_target(parts[1])
    except OSError:
        conn.sendall(b"HTTP/1.1 502 Bad Gateway\r\n\r\n")
        conn.close()
        return
    conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
    if rest:
        upstream.sendall(rest)
    relay(conn, upstream)


def handle_socks5(conn):
    try:
        version, count = recv_exact(conn, 2)
        if version != 5:
            conn.close()
            return
        methods = recv_exact(conn, count)
        if REQUIRED_SOCKS and METHOD_USER_PASS in methods:
            conn.sendall(bytes([5, METHOD_USER_PASS]))
            _, name_length = recv_exact(conn, 2)
            user = recv_exact(conn, name_length).decode()
            (password_length,) = recv_exact(conn, 1)
            password = recv_exact(conn, password_length).decode()
            if f"{user}:{password}" != REQUIRED_SOCKS:
                conn.sendall(bytes([1, 1]))
                conn.close()
                return
            conn.sendall(bytes([1, 0]))
        elif METHOD_NO_AUTH in methods:
            conn.sendall(bytes([5, METHOD_NO_AUTH]))
        else:
            conn.sendall(bytes([5, 0xFF]))
            conn.close()
            return
        _, command, _, address_type = recv_exact(conn, 4)
        if address_type == 1:
            host = socket.inet_ntoa(recv_exact(conn, 4))
        elif address_type == 4:
            host = socket.inet_ntop(socket.AF_INET6, recv_exact(conn, 16))
        elif address_type == 3:
            (length,) = recv_exact(conn, 1)
            host = recv_exact(conn, length).decode()
        else:
            conn.sendall(bytes([5, 8, 0, 1, 0, 0, 0, 0, 0, 0]))
            conn.close()
            return
        (port,) = struct.unpack("!H", recv_exact(conn, 2))
        if command != 1:
            conn.sendall(bytes([5, 7, 0, 1, 0, 0, 0, 0, 0, 0]))
            conn.close()
            return
        try:
            upstream = socket.create_connection((host, port), timeout=10)
        except OSError:
            conn.sendall(bytes([5, 5, 0, 1, 0, 0, 0, 0, 0, 0]))
            conn.close()
            return
        conn.sendall(bytes([5, 0, 0, 1, 0, 0, 0, 0, 0, 0]))
        relay(conn, upstream)
    except (ConnectionError, OSError):
        conn.close()


def handle_intercept(conn):
    """Answers CONNECT and then terminates TLS with the fixture certificate."""
    try:
        head, rest = read_http_head(conn)
    except (ConnectionError, OSError):
        conn.close()
        return
    parts = head.split("\r\n")[0].split(" ")
    if len(parts) < 2 or parts[0] != "CONNECT":
        conn.sendall(b"HTTP/1.1 405 Method Not Allowed\r\n\r\n")
        conn.close()
        return
    conn.sendall(b"HTTP/1.1 200 Connection established\r\n\r\n")
    context = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
    context.load_cert_chain(*CERTIFICATE)
    try:
        tls = context.wrap_socket(conn, server_side=True)
    except (ssl.SSLError, OSError):
        conn.close()
        return
    try:
        # A decrypting proxy would read the request and forward it to the
        # origin without TLS. Reading once is enough for the doctor check.
        tls.recv(BUFFER)
    except OSError:
        pass
    finally:
        try:
            tls.close()
        except OSError:
            pass


def serve(port, handler):
    listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("0.0.0.0", port))
    listener.listen(128)
    while True:
        conn, _ = listener.accept()
        threading.Thread(target=handler, args=(conn,), daemon=True).start()


def main():
    global CERTIFICATE, REQUIRED_BASIC, REQUIRED_SOCKS
    argparse.ArgumentParser(description=__doc__).parse_args()
    REQUIRED_BASIC = os.environ.get("PROXY_BASIC_AUTH", "")
    REQUIRED_SOCKS = os.environ.get("PROXY_SOCKS_AUTH", "")
    with tempfile.TemporaryDirectory(prefix="latchet-test-proxy-") as directory:
        cert, key = Path(directory) / "cert.pem", Path(directory) / "key.pem"
        subprocess.run(
            ["openssl", "req", "-x509", "-newkey", "rsa:2048", "-nodes", "-days", "1",
             "-subj", "/CN=latchet-test-proxy", "-out", str(cert), "-keyout", str(key)],
            check=True, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        CERTIFICATE = (cert, key)
        threading.Thread(target=serve, args=(3128, handle_http), daemon=True).start()
        threading.Thread(target=serve, args=(1080, handle_socks5), daemon=True).start()
        serve(8118, handle_intercept)


if __name__ == "__main__":
    main()
