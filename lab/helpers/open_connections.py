#!/usr/bin/env python3
"""Keeps sending on one IPv4 and one IPv6 connection, to see where it goes.

With SUBNET it also sends to that address behind a router: "n" over TCP to port
8080, and "u" over connected UDP to port 9000.

Every piece of data has a mark, such as "plain-4" or "plain-6". On Linux this program
also counts the packets with a mark on every interface but the TUN device; on
other systems run a packet capture beside it.

Usage: open_connections.py ADDRESS4 ADDRESS6 PORT OUT [SUBNET]
       open_connections.py serve SUBNET    (behind the router)
       open_connections.py late SUBNET GO [PORT]  (an idle connection that never
           reads: it sends once the file GO exists, and prints how many packets
           of it were seen outside the TUN device. On port 8081 the other side
           ends its half of the connection first)
OUT is rewritten all the time: "open=46 4=0 6=0" means that both connections
were opened and no packet of either was seen. "n" and "u" are added the same way.
"""
import os
import socket
import sys
import threading
import time

seen = {"4": 0, "6": 0}
opened = set()


def send(host, port, mark):
    while True:
        try:
            conn = socket.create_connection((host, port), 5)
            break
        except OSError:
            time.sleep(0.5)
    opened.add(mark)
    conn.setblocking(False)
    while True:
        try:
            conn.send(b"plain-" + mark.encode() + b" ")
        except OSError:
            pass
        time.sleep(0.05)


def send_udp(host, port, mark):
    # The TCP connection shows that the address is routed into the device.
    while "n" not in opened:
        time.sleep(0.1)
    conn = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    conn.connect((host, port))
    conn.setblocking(False)
    while True:
        try:
            conn.send(b"plain-" + mark.encode() + b" ")
        except OSError:
            pass
        try:
            if conn.recv(100):
                opened.add(mark)
        except OSError:
            pass
        time.sleep(0.05)


def look():
    raw = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    while True:
        packet, address = raw.recvfrom(65535)
        if address[0].startswith("latchet"):
            continue
        for mark in seen:
            if b"plain-" + mark.encode() in packet:
                seen[mark] += 1


def serve(address):
    listener = socket.create_server((address, 8080))
    half = socket.create_server((address, 8081))
    echo = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    echo.bind((address, 9000))

    def answer():
        while True:
            echo.sendto(*echo.recvfrom(100))

    def drain(conn):
        while conn.recv(65536):
            pass

    def end():
        while True:
            conn = half.accept()[0]
            conn.shutdown(socket.SHUT_WR)
            threading.Thread(target=drain, args=[conn], daemon=True).start()

    threading.Thread(target=answer, daemon=True).start()
    threading.Thread(target=end, daemon=True).start()
    while True:
        threading.Thread(target=drain, args=listener.accept()[:1], daemon=True).start()


def late(address, go, port="8080"):
    # Its own mark: another one can run beside it.
    seen[port] = 0
    threading.Thread(target=look, daemon=True).start()
    conn = socket.create_connection((address, int(port)), 10)
    if port == "8081":
        conn.recv(1)
    print("is open", flush=True)
    while not os.path.exists(go):
        time.sleep(0.01)
    for _ in range(10):
        try:
            conn.send(b"plain-" + port.encode() + b" ")
        except OSError:
            pass
        time.sleep(0.1)
    print(f"clear={seen[port]}", flush=True)


def main():
    if sys.argv[1] == "late":
        return late(*sys.argv[2:])
    if sys.argv[1] == "serve":
        serve(sys.argv[2])
    address4, address6, port, out = sys.argv[1:5]
    flows = [(send, address4, int(port), "4"), (send, address6, int(port), "6")]
    for subnet in sys.argv[5:]:
        flows += [(send, subnet, 8080, "n"), (send_udp, subnet, 9000, "u")]
        seen.update(n=0, u=0)
    if hasattr(socket, "AF_PACKET"):
        threading.Thread(target=look, daemon=True).start()
    for target, *flow in flows:
        threading.Thread(target=target, args=flow, daemon=True).start()
    while True:
        time.sleep(0.5)
        with open(out, "w") as file:
            counts = " ".join(f"{mark}={count}" for mark, count in seen.items())
            file.write(f"open={''.join(sorted(opened))} {counts}\n")


if __name__ == "__main__":
    main()
