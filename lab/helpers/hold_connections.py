#!/usr/bin/env python3
# Hold TCP connections open so a scenario can sample the daemon's memory while
# the connections are alive.
#
# Usage: hold_connections.py <host> <port> <count> <seconds>
# Writes the number of established sockets to /tmp/hold.ready and removes the
# file when it closes them.
import socket
import sys
import time

host, port, count, hold = sys.argv[1], int(sys.argv[2]), int(sys.argv[3]), float(sys.argv[4])
sockets = []
for _ in range(count):
    try:
        sockets.append(socket.create_connection((host, port), timeout=10))
    except OSError:
        break
with open("/tmp/hold.ready", "w", encoding="utf-8") as ready:
    ready.write(str(len(sockets)))
time.sleep(hold)
for sock in sockets:
    try:
        sock.close()
    except OSError:
        pass
try:
    import os

    os.unlink("/tmp/hold.ready")
except OSError:
    pass
