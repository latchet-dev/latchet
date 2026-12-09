#!/usr/bin/env python3
"""Two-sided hole punch probe: bind, map via the relay, exchange probes."""
import socket
import sys
import time

bind_port = int(sys.argv[1])
relay = sys.argv[2]
peer_public = sys.argv[3]
peer_port = int(sys.argv[4])

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(('0.0.0.0', bind_port))
sock.sendto(b'map', (relay, 7301))
sock.settimeout(0.5)
got = 0
for _ in range(30):
    try:
        sock.sendto(b'probe', (peer_public, peer_port))
    except OSError:
        pass
    try:
        data, addr = sock.recvfrom(2048)
        print('GOT', data, addr)
        got += 1
        if got >= 2:
            break
    except TimeoutError:
        pass
print('done got', got)
