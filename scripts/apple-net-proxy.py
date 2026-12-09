#!/usr/bin/env python3
"""Userspace TCP/UDP proxy for Mac runner network isolation and fault injection.

Forwards client control TCP and relay UDP/TCP traffic to a loopback IPv6
backend while excluding the companion rustecho process (identified via lsof)
from both packet counters and fault injection.
"""

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import os
import socket
import struct
import subprocess
import sys
import threading
import time
from urllib.parse import parse_qs, urlparse


def close_quiet(sock):
    try:
        sock.close()
    except OSError:
        pass


def rst_close(sock):
    try:
        sock.setsockopt(socket.SOL_SOCKET, socket.SO_LINGER, struct.pack("ii", 1, 0))
    except OSError:
        pass
    close_quiet(sock)


def split_host_port(spec):
    if spec.startswith("["):
        host, port = spec[1:].split("]:", 1)
        return host, int(port)
    host, port = spec.rsplit(":", 1)
    return host, int(port)


def query_pid_endpoints(pid):
    """Returns local (ip, port) tuples and local ports owned by pid."""
    if not pid:
        return set(), set()
    try:
        res = subprocess.run(
            ["lsof", "-w", "-nP", "-a", "-p", str(pid), "-iTCP", "-iUDP", "-Fn"],
            stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL,
            text=True,
            check=False,
        )
        out = res.stdout or ""
    except OSError:
        return set(), set()

    endpoints = set()
    wildcard_ports = set()
    for line in out.splitlines():
        if not line.startswith("n"):
            continue
        local = line[1:].split("->", 1)[0]
        if ":" not in local:
            continue
        host, port_text = local.rsplit(":", 1)
        if not port_text.isdigit():
            continue
        port = int(port_text)
        host = host.strip("[]")
        if host in ("*", "0.0.0.0", "::"):
            wildcard_ports.add(port)
        else:
            endpoints.add((host, port))
    return endpoints, wildcard_ports


class ActiveTcpConn:
    def __init__(self, tag, client_sock, backend_sock, excluded):
        self.tag = tag
        self.client_sock = client_sock
        self.backend_sock = backend_sock
        self.excluded = excluded


class ProxyState:
    def __init__(self, exclude_pid_file, local_ips):
        self.exclude_pid_file = exclude_pid_file
        self.local_ips = set(local_ips) | {"127.0.0.1", "::1"}
        self.lock = threading.Lock()
        self.fault_mode = "pass"
        self.udp_out = 0
        self.udp_in = 0
        self.tcp_out = 0
        self.tcp_in = 0
        self.bytes_out = 0
        self.bytes_in = 0
        self.started_at = time.monotonic()
        self.active_seconds = 0
        self.wakeups = 0
        self.radio_on_seconds = 0
        self.quiet = 99
        self.prev_sample = (0, 0, 0, 0)
        self.active_tcp = set()
        self.exclude_pid = None
        self.excluded_endpoints = set()
        self.excluded_wildcard_ports = set()

    def refresh_excluded(self):
        pid = None
        if self.exclude_pid_file and os.path.exists(self.exclude_pid_file):
            try:
                text = open(self.exclude_pid_file, encoding="utf-8").read().strip()
                if text.isdigit():
                    pid = int(text)
            except OSError:
                pid = None
        endpoints, wildcards = query_pid_endpoints(pid)
        with self.lock:
            self.exclude_pid = pid
            self.excluded_endpoints = endpoints
            self.excluded_wildcard_ports = wildcards

    def is_excluded_peer(self, ip, port, refresh=False):
        if refresh:
            self.refresh_excluded()
        with self.lock:
            if (ip, port) in self.excluded_endpoints:
                return True
            if port in self.excluded_wildcard_ports and ip in self.local_ips:
                return True
            return False

    def current_fault(self):
        with self.lock:
            return self.fault_mode

    def should_block_tag(self, tag):
        mode = self.current_fault()
        if mode == "drop":
            return True
        if mode == "cut_primary" and tag == "control_primary":
            return True
        if mode == "cut_secondary" and tag == "control_secondary":
            return True
        return False

    def set_fault(self, mode):
        to_close = []
        with self.lock:
            self.fault_mode = mode
            for conn in list(self.active_tcp):
                if conn.excluded:
                    continue
                if mode == "drop" or (
                    mode == "cut_primary" and conn.tag == "control_primary"
                ) or (
                    mode == "cut_secondary" and conn.tag == "control_secondary"
                ):
                    to_close.append(conn)
                    self.active_tcp.discard(conn)
        for conn in to_close:
            rst_close(conn.client_sock)
            close_quiet(conn.backend_sock)

    def register_tcp(self, conn):
        with self.lock:
            self.active_tcp.add(conn)

    def unregister_tcp(self, conn):
        with self.lock:
            self.active_tcp.discard(conn)

    def add_stat(self, kind, byte_count, excluded):
        if excluded:
            return
        with self.lock:
            if kind == "udp_out":
                self.udp_out += 1
                self.bytes_out += byte_count
            elif kind == "udp_in":
                self.udp_in += 1
                self.bytes_in += byte_count
            elif kind == "tcp_out":
                self.tcp_out += 1
                self.bytes_out += byte_count
            elif kind == "tcp_in":
                self.tcp_in += 1
                self.bytes_in += byte_count

    def tick_second(self):
        with self.lock:
            curr = (self.udp_in, self.udp_out, self.tcp_in, self.tcp_out)
            moved = curr != self.prev_sample
            if moved:
                self.active_seconds += 1
                if self.quiet >= 10:
                    self.wakeups += 1
                self.quiet = 0
            else:
                self.quiet += 1
            if self.quiet < 10:
                self.radio_on_seconds += 1
            self.prev_sample = curr

    def reset(self):
        self.refresh_excluded()
        with self.lock:
            self.udp_out = 0
            self.udp_in = 0
            self.tcp_out = 0
            self.tcp_in = 0
            self.bytes_out = 0
            self.bytes_in = 0
            self.started_at = time.monotonic()
            self.active_seconds = 0
            self.wakeups = 0
            self.radio_on_seconds = 0
            self.quiet = 99
            self.prev_sample = (0, 0, 0, 0)

    def snapshot(self):
        with self.lock:
            curr = (self.udp_in, self.udp_out, self.tcp_in, self.tcp_out)
            extra_active = 1 if curr != self.prev_sample else 0
            extra_wake = 1 if (extra_active and self.quiet >= 10) else 0
            return {
                "mode": self.fault_mode,
                "window_s": round(time.monotonic() - self.started_at, 3),
                "udp_out": self.udp_out,
                "udp_in": self.udp_in,
                "tcp_out": self.tcp_out,
                "tcp_in": self.tcp_in,
                "packets_out": self.udp_out + self.tcp_out,
                "packets_in": self.udp_in + self.tcp_in,
                "bytes_out": self.bytes_out,
                "bytes_in": self.bytes_in,
                "active_seconds": self.active_seconds + extra_active,
                "wakeups": self.wakeups + extra_wake,
                "radio_on_seconds": self.radio_on_seconds,
                "exclude_pid": self.exclude_pid,
                "excluded_count": len(self.excluded_endpoints),
            }


def pipe_tcp(src, dst, stat_kind, state, excluded, on_done):
    buf = bytearray(65536)
    view = memoryview(buf)
    try:
        while True:
            n = src.recv_into(view)
            if n <= 0:
                break
            dst.sendall(view[:n])
            state.add_stat(stat_kind, n, excluded)
    except OSError:
        pass
    finally:
        on_done()


def handle_tcp_client(client_sock, peer, tag, target_host, target_port, state):
    peer_ip, peer_port = peer[0], peer[1]
    excluded = state.is_excluded_peer(peer_ip, peer_port, refresh=True)
    if not excluded and state.should_block_tag(tag):
        rst_close(client_sock)
        return
    try:
        backend_sock = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
        backend_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        client_sock.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
        backend_sock.connect((target_host, target_port, 0, 0))
    except OSError:
        rst_close(client_sock)
        return

    conn = ActiveTcpConn(tag, client_sock, backend_sock, excluded)
    state.register_tcp(conn)
    if not excluded and state.should_block_tag(tag):
        state.unregister_tcp(conn)
        rst_close(client_sock)
        close_quiet(backend_sock)
        return

    done_lock = threading.Lock()
    done = [False]

    def finish():
        with done_lock:
            if done[0]:
                return
            done[0] = True
        state.unregister_tcp(conn)
        close_quiet(client_sock)
        close_quiet(backend_sock)

    t1 = threading.Thread(
        target=pipe_tcp,
        args=(client_sock, backend_sock, "tcp_out", state, excluded, finish),
        daemon=True,
    )
    t2 = threading.Thread(
        target=pipe_tcp,
        args=(backend_sock, client_sock, "tcp_in", state, excluded, finish),
        daemon=True,
    )
    t1.start()
    t2.start()


def run_tcp_listener(bind_host, bind_port, tag, target_host, target_port, state):
    srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((bind_host, bind_port))
    srv.listen(128)
    while True:
        client_sock, peer = srv.accept()
        t = threading.Thread(
            target=handle_tcp_client,
            args=(client_sock, peer, tag, target_host, target_port, state),
            daemon=True,
        )
        t.start()


def run_udp_listener(bind_host, bind_port, target_host, target_port, state):
    srv = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    srv.bind((bind_host, bind_port))
    sessions = {}
    sessions_lock = threading.Lock()

    def pump_backend(client_addr, backend_sock, excluded):
        try:
            while True:
                data, _ = backend_sock.recvfrom(65535)
                if not excluded and state.current_fault() == "drop":
                    continue
                try:
                    srv.sendto(data, client_addr)
                    state.add_stat("udp_in", len(data), excluded)
                except OSError:
                    break
        except OSError:
            pass
        finally:
            with sessions_lock:
                sessions.pop(client_addr, None)
            close_quiet(backend_sock)

    while True:
        data, client_addr = srv.recvfrom(65535)
        with sessions_lock:
            entry = sessions.get(client_addr)
        if entry is None:
            excluded = state.is_excluded_peer(client_addr[0], client_addr[1], refresh=True)
            backend_sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
            backend_sock.connect((target_host, target_port, 0, 0))
            with sessions_lock:
                sessions[client_addr] = (backend_sock, excluded)
            t = threading.Thread(
                target=pump_backend,
                args=(client_addr, backend_sock, excluded),
                daemon=True,
            )
            t.start()
        else:
            backend_sock, excluded = entry
        if not excluded and state.current_fault() == "drop":
            continue
        try:
            backend_sock.send(data)
            state.add_stat("udp_out", len(data), excluded)
        except OSError:
            pass


def run_sampler(state):
    next_tick = time.monotonic() + 1.0
    while True:
        delay = next_tick - time.monotonic()
        if delay > 0:
            time.sleep(delay)
        state.tick_second()
        next_tick += 1.0


def make_admin_handler(state):
    class AdminHandler(BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format, *args):
            return

        def send_json(self, code, obj):
            body = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(body)))
            self.send_header("Connection", "close")
            self.end_headers()
            self.wfile.write(body)

        def do_GET(self):
            parsed = urlparse(self.path)
            if parsed.path == "/ping":
                self.send_json(200, {"ok": True})
                return
            if parsed.path == "/reset":
                state.reset()
                self.send_json(200, state.snapshot())
                return
            if parsed.path == "/stats":
                self.send_json(200, state.snapshot())
                return
            if parsed.path == "/fault":
                params = parse_qs(parsed.query)
                mode = (params.get("mode") or [""])[0]
                if mode not in ("pass", "drop", "cut_primary", "cut_secondary"):
                    self.send_json(400, {"error": f"invalid mode: {mode}"})
                    return
                state.set_fault(mode)
                self.send_json(200, state.snapshot())
                return
            self.send_json(404, {"error": "not found"})

    return AdminHandler


class ReusableHTTPServer(ThreadingHTTPServer):
    allow_reuse_address = True


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--control-primary", required=True)
    parser.add_argument("--control-secondary", default="")
    parser.add_argument("--control-target", required=True)
    parser.add_argument("--relay-bind", action="append", default=[])
    parser.add_argument("--relay-target", required=True)
    parser.add_argument("--admin", default="127.0.0.1:17399")
    parser.add_argument("--exclude-pid-file", default="")
    parser.add_argument("--local-ip", action="append", default=[])
    args = parser.parse_args()

    state = ProxyState(args.exclude_pid_file or None, args.local_ip)

    c_tgt_host, c_tgt_port = split_host_port(args.control_target)
    r_tgt_host, r_tgt_port = split_host_port(args.relay_target)

    cp_host, cp_port = split_host_port(args.control_primary)
    threading.Thread(
        target=run_tcp_listener,
        args=(cp_host, cp_port, "control_primary", c_tgt_host, c_tgt_port, state),
        daemon=True,
    ).start()

    if args.control_secondary:
        cs_host, cs_port = split_host_port(args.control_secondary)
        threading.Thread(
            target=run_tcp_listener,
            args=(cs_host, cs_port, "control_secondary", c_tgt_host, c_tgt_port, state),
            daemon=True,
        ).start()

    for relay_spec in args.relay_bind:
        rb_host, rb_port = split_host_port(relay_spec)
        threading.Thread(
            target=run_tcp_listener,
            args=(rb_host, rb_port, "relay", r_tgt_host, r_tgt_port, state),
            daemon=True,
        ).start()
        threading.Thread(
            target=run_udp_listener,
            args=(rb_host, rb_port, r_tgt_host, r_tgt_port, state),
            daemon=True,
        ).start()

    threading.Thread(target=run_sampler, args=(state,), daemon=True).start()

    admin_host, admin_port = split_host_port(args.admin)
    server = ReusableHTTPServer((admin_host, admin_port), make_admin_handler(state))
    print(f"apple-net-proxy: listening on {args.admin}", flush=True)
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()


if __name__ == "__main__":
    main()
