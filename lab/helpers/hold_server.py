#!/usr/bin/env python3
# A TCP listener with a large backlog that never accepts: memory measurements
# need many established connections without a busy application behind them.
#
# Usage: hold_server.py <port>
import socket
import sys
import time

port = int(sys.argv[1])
server = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("127.0.0.1", port))
server.listen(256)
time.sleep(600)
