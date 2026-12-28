#!/usr/bin/env python3
"""Keeps sending on one IPv4 and one IPv6 connection, to see where it goes.

Every piece of data has a mark, "plain-4" or "plain-6". On Linux this program
also counts the packets with a mark on every interface but the TUN device; on
other systems run a packet capture beside it.

Usage: open_connections.py ADDRESS4 ADDRESS6 PORT OUT
OUT is rewritten all the time: "open=46 4=0 6=0" means that both connections
were opened and no packet of either was seen.
"""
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


def look():
    raw = socket.socket(socket.AF_PACKET, socket.SOCK_RAW, socket.htons(3))
    while True:
        packet, address = raw.recvfrom(65535)
        if address[0].startswith("latchet"):
            continue
        for mark in seen:
            if b"plain-" + mark.encode() in packet:
                seen[mark] += 1


def main():
    address4, address6, port, out = sys.argv[1:]
    if hasattr(socket, "AF_PACKET"):
        threading.Thread(target=look, daemon=True).start()
    for host, mark in ((address4, "4"), (address6, "6")):
        threading.Thread(target=send, args=(host, int(port), mark), daemon=True).start()
    while True:
        time.sleep(0.5)
        with open(out, "w") as file:
            file.write(f"open={''.join(sorted(opened))} 4={seen['4']} 6={seen['6']}\n")


if __name__ == "__main__":
    main()
