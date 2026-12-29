#!/usr/bin/env python3
"""Checks a TCP echo, once or for as long as the connection lasts.

Usage: tcp_hold.py once|hold HOST PORT

once exits 0 when its payload comes back. hold sends a payload twice a second
and prints "ok TIME" for each answer, then one "closed TIME" (the other end
ended or reset the connection) or "stalled TIME" (no answer for three seconds).
TIME is the wall clock, which every lab container shares with the host.
"""
import socket
import sys
import time

PAYLOAD = b"latchet-sharing-probe"


def exchange(sock):
    sock.sendall(PAYLOAD)
    received = b""
    while len(received) < len(PAYLOAD):
        data = sock.recv(len(PAYLOAD) - len(received))
        if not data:
            raise ConnectionError("closed")
        received += data
    if received != PAYLOAD:
        raise ConnectionError("wrong bytes")


def main():
    mode, host, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
    try:
        sock = socket.create_connection((host, port), timeout=3)
        sock.settimeout(3)
        exchange(sock)
        while mode == "hold":
            print("ok", time.time(), flush=True)
            time.sleep(0.5)
            exchange(sock)
    except TimeoutError:
        print("stalled", time.time(), flush=True)
        return 1
    except OSError:
        print("closed", time.time(), flush=True)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
