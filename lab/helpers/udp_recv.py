#!/usr/bin/env python3
"""Receives one UDP packet after sending a probe that creates a NAT mapping."""
import socket
import sys

port = int(sys.argv[1])
target = sys.argv[2]
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(('0.0.0.0', port))
sock.sendto(b'hi', (target, 7301))
sock.settimeout(8)
try:
    data, addr = sock.recvfrom(2048)
    print('GOT', data, addr)
except TimeoutError:
    print('TIMEOUT')
