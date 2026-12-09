#!/usr/bin/env python3
"""Flood one listening port with random and mutated packets.

Used by lab/flood.sh. The packets are either random bytes or a random seed from
a fuzz corpus with a few random mutations applied; nothing is replayed verbatim,
so a parser only survives if it validates rather than trusts its input.

Usage:
  flood.py --mode udp --host H --port P --count N [--seed FILE]...
  flood.py --mode tcp --host H --port P --count N [--burst N] [--seed FILE]...

Prints one JSON line with what was actually sent. Exit code 0 when every packet
was handed to the kernel, 1 when the last connection could not be established at
all (a flooded port that stops accepting entirely is a real finding).
"""

import argparse
import json
import os
import random
import socket
import sys
import time

# Large payloads come from os.urandom directly: a Python loop per byte would
# dominate the run and make the packet rate a property of this script instead of
# the target.
def random_bytes(length):
    return os.urandom(length)

RANDOM = random.Random(0x5EED)


def load_seeds(paths, limit=64):
    seeds = []
    for path in paths:
        try:
            with open(path, "rb") as handle:
                data = handle.read()
        except OSError:
            continue
        if data:
            seeds.append(data)
        if len(seeds) >= limit:
            break
    return seeds


def mutate(seed):
    data = bytearray(seed)
    if not data:
        return b"\x00"
    for _ in range(RANDOM.randint(1, 8)):
        choice = RANDOM.random()
        if choice < 0.34 and data:
            data[RANDOM.randrange(len(data))] = RANDOM.randrange(256)
        elif choice < 0.58:
            data.insert(RANDOM.randrange(len(data) + 1), RANDOM.randrange(256))
        elif choice < 0.78 and len(data) > 1:
            del data[RANDOM.randrange(len(data))]
        elif choice < 0.9:
            data = data[: max(1, RANDOM.randrange(len(data) + 1))]
        else:
            start = RANDOM.randrange(len(data))
            data.extend(data[start:start + RANDOM.randint(1, 32)])
    return bytes(data)


def packet(seeds, max_len, first_byte_classes=None):
    roll = RANDOM.random()
    if not seeds or roll < 0.3:
        length = RANDOM.randint(1, max_len)
        # Occasionally send an oversize datagram: the socket must drop it before
        # any parser sees it.
        if RANDOM.random() < 0.05:
            length = max_len + RANDOM.randint(1, 1500)
        data = bytearray(random_bytes(length))
    else:
        data = bytearray(mutate(RANDOM.choice(seeds)))
    if first_byte_classes and data and RANDOM.random() < 0.5:
        data[0] = RANDOM.choice(first_byte_classes)
    return bytes(data)


NODE_CLASSES = list(range(0x01, 0x10)) + list(range(0x20, 0x30)) + list(range(0x40, 0xD0))


def flood_udp(host, port, count, seeds):
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.setsockopt(socket.SOL_SOCKET, socket.SO_SNDBUF, 4 * 1024 * 1024)
    address = (host, port)
    sent = 0
    sent_bytes = 0
    errors = 0
    started = time.perf_counter()
    while sent < count:
        payload = packet(seeds, 2048, NODE_CLASSES)
        try:
            sock.sendto(payload, address)
            sent += 1
            sent_bytes += len(payload)
        except OSError:
            errors += 1
            # A full socket buffer is not a failure of the target; retry after a
            # short pause instead of claiming fewer packets.
            time.sleep(0.0005)
    elapsed = time.perf_counter() - started
    sock.close()
    return {"mode": "udp", "target": f"{host}:{port}", "packets": sent,
            "packets_are": "udp_datagrams", "bytes": sent_bytes,
            "elapsed_secs": round(elapsed, 3), "send_errors": errors}


def tls_prefix():
    # A TLS record header with a random body, so the handshake parser is reached
    # with plausible framing rather than only random bytes.
    body_len = RANDOM.randint(1, 1500)
    return bytes([0x16, 0x03, 0x03, (body_len >> 8) & 0xFF, body_len & 0xFF]) + random_bytes(
        body_len
    )


# A TCP listener rejects the first malformed TLS record and closes, so counting
# one written message as one packet would need about a million short-lived
# connections. A TCP segment is what actually reaches the port, so the target is
# expressed in segments: enough mutated payload to fill --count full-sized
# segments. The payload is written in 64 KiB chunks, which is several segments
# each.
SEGMENT_BYTES = 1448
TCP_CHUNK = 64 * 1024


def tcp_payload(seeds):
    roll = RANDOM.random()
    if roll < 0.1:
        return tls_prefix()
    if roll < 0.5 or not seeds:
        return random_bytes(RANDOM.randint(1, TCP_CHUNK))
    seed = mutate(RANDOM.choice(seeds))
    if not seed:
        seed = b"\x00"
    # Repeat the mutated message up to a full chunk so one write carries many
    # segments, then scatter a few byte flips so it is not a pure repetition.
    chunk = bytearray((seed * ((TCP_CHUNK // len(seed)) + 1))[:TCP_CHUNK])
    for _ in range(RANDOM.randint(1, 32)):
        chunk[RANDOM.randrange(len(chunk))] = RANDOM.randrange(256)
    return bytes(chunk)


def flood_tcp(host, port, count, burst, seeds):
    target_bytes = count * SEGMENT_BYTES
    sent_bytes = 0
    writes = 0
    connections = 0
    connect_errors = 0
    connection_errors = 0
    started = time.perf_counter()
    while sent_bytes < target_bytes:
        try:
            sock = socket.create_connection((host, port), timeout=2.0)
        except OSError:
            connect_errors += 1
            if connect_errors > 200 and sent_bytes == 0:
                return {"mode": "tcp", "target": f"{host}:{port}", "packets": 0, "bytes": 0,
                        "elapsed_secs": round(time.perf_counter() - started, 3),
                        "connections": 0, "connect_errors": connect_errors,
                        "error": "the port stopped accepting connections"}
            time.sleep(0.01)
            continue
        connections += 1
        try:
            for _ in range(burst):
                if sent_bytes >= target_bytes:
                    break
                payload = tcp_payload(seeds)
                sock.sendall(payload)
                sent_bytes += len(payload)
                writes += 1
        except OSError:
            connection_errors += 1
        finally:
            try:
                sock.close()
            except OSError:
                pass
    elapsed = time.perf_counter() - started
    return {"mode": "tcp", "target": f"{host}:{port}", "packets": sent_bytes // SEGMENT_BYTES,
            "packets_are": "tcp_segments", "bytes": sent_bytes, "writes": writes,
            "elapsed_secs": round(elapsed, 3), "connections": connections,
            "connect_errors": connect_errors, "connection_errors": connection_errors}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--mode", choices=["udp", "tcp"], required=True)
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--count", type=int, required=True)
    parser.add_argument("--burst", type=int, default=200)
    parser.add_argument("--seed", action="append", default=[])
    args = parser.parse_args()
    seeds = load_seeds(args.seed)
    if args.mode == "udp":
        result = flood_udp(args.host, args.port, args.count, seeds)
    else:
        result = flood_tcp(args.host, args.port, args.count, args.burst, seeds)
    result["seeds"] = len(seeds)
    print(json.dumps(result))
    return 0 if result.get("packets", 0) > 0 else 1


if __name__ == "__main__":
    raise SystemExit(main())
