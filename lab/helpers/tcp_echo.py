#!/usr/bin/env python3
"""Bare TCP echo used as the throughput baseline in lab/bench.sh.

Usage:
  tcp_echo.py server PORT
  tcp_echo.py client HOST PORT BYTES

The client prints one JSON line with the bytes, the elapsed time and the
throughput it measured. Both directions carry application bytes because the
server echoes, which makes the number comparable with the SDK echo transfer in
node-bench.
"""

import json
import socket
import sys
import threading
import time

BUFFER = 1 << 16


def echo(connection):
    with connection:
        try:
            while True:
                data = connection.recv(BUFFER)
                if not data:
                    return
                connection.sendall(data)
        except OSError:
            return


def serve(port):
    listener = socket.socket()
    listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    listener.bind(("0.0.0.0", port))
    listener.listen(256)
    while True:
        connection, _ = listener.accept()
        threading.Thread(target=echo, args=(connection,), daemon=True).start()


def client(host, port, total):
    sock = socket.create_connection((host, port))
    received = 0

    def send():
        payload = b"b" * BUFFER
        left = total
        while left:
            chunk = min(BUFFER, left)
            sock.sendall(payload[:chunk])
            left -= chunk
        sock.shutdown(socket.SHUT_WR)

    started = time.perf_counter()
    sender = threading.Thread(target=send)
    sender.start()
    while received < total:
        data = sock.recv(BUFFER)
        if not data:
            break
        received += len(data)
    sender.join()
    elapsed = time.perf_counter() - started
    sock.close()
    mbit = (total + received) * 8.0 / elapsed / 1_000_000.0
    print(json.dumps({
        "event": "baseline",
        "sent_bytes": total,
        "received_bytes": received,
        "elapsed_secs": round(elapsed, 6),
        "mbit_per_sec": round(mbit, 3),
    }, separators=(",", ":")))


def main():
    if len(sys.argv) < 3:
        print("usage: tcp_echo.py server PORT | client HOST PORT BYTES", file=sys.stderr)
        return 2
    mode = sys.argv[1]
    if mode == "server":
        serve(int(sys.argv[2]))
        return 0
    if mode == "client" and len(sys.argv) == 5:
        client(sys.argv[2], int(sys.argv[3]), int(sys.argv[4]))
        return 0
    print("bad arguments", file=sys.stderr)
    return 2


if __name__ == "__main__":
    raise SystemExit(main())
