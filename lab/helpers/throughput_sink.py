#!/usr/bin/env python3
# Read and discard one TCP stream per connection, so a client can measure how
# fast a path carries bytes.
#
# Usage: throughput_sink.py <port>
import socket
import sys

port = int(sys.argv[1])
server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("127.0.0.1", port))
server.listen(64)
while True:
    connection, _ = server.accept()
    total = 0
    while True:
        chunk = connection.recv(65536)
        if not chunk:
            break
        total += len(chunk)
    connection.close()
    print(total, flush=True)
