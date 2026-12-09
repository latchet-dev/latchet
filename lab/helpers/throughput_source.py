#!/usr/bin/env python3
# Send a fixed number of megabytes to a sink and print the measured throughput.
#
# Usage: throughput_source.py <host> <port> <megabytes>
import socket
import sys
import time

host, port, megabytes = sys.argv[1], int(sys.argv[2]), int(sys.argv[3])
target = megabytes * 1024 * 1024
chunk = b"x" * 65536
started = time.time()
connection = socket.create_connection((host, port), timeout=30)
sent = 0
while sent < target:
    piece = chunk[: min(len(chunk), target - sent)]
    connection.sendall(piece)
    sent += len(piece)
connection.shutdown(socket.SHUT_WR)
while connection.recv(65536):
    pass
connection.close()
elapsed = time.time() - started
print(f"THROUGHPUT mbps={target * 8 / elapsed / 1e6:.2f} seconds={elapsed:.3f}")
