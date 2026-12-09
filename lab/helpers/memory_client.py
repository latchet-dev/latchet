#!/usr/bin/env python3
# Client for measuring the CLI daemon's memory: it connects to a forwarded local
# port, which the daemon carries to an echo service, in the same steps the SDK
# memory probes take. The scenario reads the daemon's memory between the steps;
# each step starts when it creates the matching file in the control directory.
#
# Usage: memory_client.py PORT CTL_DIR [CONNECTIONS] [BYTES]
# Prints one JSON line per step: connections-open, closed.
import json
import os
import socket
import sys
import threading
import time

port, ctl = int(sys.argv[1]), sys.argv[2]
connections = int(sys.argv[3]) if len(sys.argv) > 3 else 100
total = int(sys.argv[4]) if len(sys.argv) > 4 else 100 * 1024 * 1024
CHUNK = 64 * 1024


def wait_for(name):
    while not os.path.exists(os.path.join(ctl, name)):
        time.sleep(0.1)


def emit(row):
    print(json.dumps(row), flush=True)


def open_echo():
    sock = socket.create_connection(("127.0.0.1", port), timeout=120)
    sock.sendall(b"x")
    if sock.recv(1) != b"x":
        raise SystemExit("the echo service did not answer")
    return sock


wait_for("conns")
held = [open_echo() for _ in range(connections)]
emit({"event": "connections-open", "count": len(held)})

wait_for("transfer")
sock = open_echo()
chunk = bytes(CHUNK)


def send():
    sent = 0
    while sent < total:
        size = min(CHUNK, total - sent)
        sock.sendall(chunk[:size])
        sent += size


sender = threading.Thread(target=send)
sender.start()
received = 0
while received < total:
    data = sock.recv(CHUNK)
    if not data:
        break
    received += len(data)
sender.join()
sock.close()
for other in held:
    other.close()
emit({"event": "closed", "echoed_bytes": received})
wait_for("quit")
sys.exit(0 if received == total else 1)
