#!/usr/bin/env python3
"""Echo UDP payloads or check a fixed number of loopback round trips.

Usage: udp_datagrams.py echo PORT | probe PORT SIZE COUNT [--allow-loss]
"""
import argparse
import random
import socket
import time


def echo(port):
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.bind(("127.0.0.1", port))
        print("listening", flush=True)
        while True:
            data, address = sock.recvfrom(65507)
            sock.sendto(data, address)


def probe(port, size, count, allow_loss):
    random_payload = random.Random(49)
    received = 0
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.connect(("127.0.0.1", port))
        sock.settimeout(0.25 if allow_loss else 2)
        for sequence in range(count):
            # A lost 65 kB packet keeps its reserved memory for one second.
            # Leave room for a new packet without triggering the separate memory limit.
            if allow_loss and sequence > 0:
                time.sleep(max(0, sent_at + 0.35 - time.monotonic()))
            sent_at = time.monotonic()
            payload = sequence.to_bytes(4, "big") + random_payload.randbytes(size - 4)
            sock.send(payload)
            try:
                reply = sock.recv(65507)
            except socket.timeout:
                if not allow_loss:
                    raise SystemExit(f"{size} bytes: no reply for datagram {sequence + 1}/{count}")
                continue
            if reply != payload:
                raise SystemExit(f"{size} bytes: altered or out-of-order datagram {sequence + 1}/{count}")
            received += 1
            time.sleep(0.01)
        # A late reply to the last request would otherwise escape comparison.
        sock.settimeout(1.2 if allow_loss else 0.1)
        try:
            sock.recv(65507)
        except socket.timeout:
            pass
        else:
            raise SystemExit("received an extra UDP datagram")
    print(received)


parser = argparse.ArgumentParser(description=__doc__)
commands = parser.add_subparsers(dest="command", required=True)
commands.add_parser("echo").add_argument("port", type=int)
client = commands.add_parser("probe")
client.add_argument("port", type=int)
client.add_argument("size", type=int)
client.add_argument("count", type=int)
client.add_argument("--allow-loss", action="store_true")
args = parser.parse_args()
if args.command == "echo":
    echo(args.port)
else:
    probe(args.port, args.size, args.count, args.allow_loss)
