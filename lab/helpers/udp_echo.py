#!/usr/bin/env python3
"""Echoes every UDP datagram back to its sender, for TUN mode scenarios.

Usage: udp_echo.py PORT
"""
import socket
import sys

port = int(sys.argv[1])
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("127.0.0.1", port))
while True:
    data, address = sock.recvfrom(2048)
    print("echo", len(data), flush=True)
    sock.sendto(data, address)
