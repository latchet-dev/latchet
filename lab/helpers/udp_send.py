#!/usr/bin/env python3
"""Sends a few UDP packets to an address."""
import socket
import sys
import time

target = sys.argv[1]
port = int(sys.argv[2])
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
for _ in range(5):
    sock.sendto(b'probe', (target, port))
    time.sleep(0.2)
