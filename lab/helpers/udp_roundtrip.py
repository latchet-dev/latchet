#!/usr/bin/env python3
"""Sends one UDP datagram and checks that the same bytes come back.

Usage: udp_roundtrip.py HOST PORT [TIMEOUT_SECONDS]
Exits 0 on a matching reply, 1 on a mismatch and 2 on a timeout. The printed
line is OK, MISMATCH or TIMEOUT so a scenario can log why it failed.
"""
import socket
import sys

host = sys.argv[1]
port = int(sys.argv[2])
timeout = float(sys.argv[3]) if len(sys.argv) > 3 else 5.0
payload = b"latchet-tun-udp-probe"

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.settimeout(timeout)
sock.sendto(payload, (host, port))
try:
    data, _address = sock.recvfrom(2048)
except TimeoutError:
    print("TIMEOUT")
    sys.exit(2)
if data == payload:
    print("OK")
    sys.exit(0)
print("MISMATCH", data)
sys.exit(1)
