#!/usr/bin/env python3
"""Sends a steady datagram stream through a forwarded UDP port and logs the path.

Usage: path_probe.py --cli LATCHET --state DIR --peer NAME --log FILE
         [--send PORT] [--rate HZ] [--max-seconds N]
         [--move-file FILE] [--min-after S] [--max-after S] [--hold S] [--t0 EPOCH]

The measurement both network scenarios share:

* With --send, one 32 byte datagram per 1/HZ seconds (default 20 per second)
  goes to 127.0.0.1:PORT, the local end of a UDP forward to an echo service on
  the peer. Each carries a sequence number and its send time. Every echoed
  reply is logged with the send time and the arrival time, so a gap in the
  reply stream is an interruption of the path in either direction.
* Every 200 ms the peer's selected path is read with `latchet peers` and logged.
* The process ends after --max-seconds, or earlier once the path has stayed
  direct for --hold seconds while replies keep arriving. With --move-file the
  clock for --min-after, --max-after and the hold starts when that file appears
  (the scenario creates it right after it moved the node); without it, at start.
  The end reason is "direct" or "window".

--t0 is the instant the measurement counts from (default: process start); the
scenarios pass the moment just before the forward was created.

Without --send the process only logs the path. Times are seconds since the
epoch (the lab containers share the host clock), one JSON object per line.
"""
import argparse
import json
import os
import socket
import struct
import subprocess
import sys
import threading
import time

parser = argparse.ArgumentParser(description=__doc__)
parser.add_argument("--cli", required=True)
parser.add_argument("--state", required=True)
parser.add_argument("--peer", required=True)
parser.add_argument("--log", required=True)
parser.add_argument("--send", type=int, default=0)
parser.add_argument("--rate", type=float, default=20.0)
parser.add_argument("--max-seconds", type=float, default=60.0)
parser.add_argument("--move-file", default="")
parser.add_argument("--min-after", type=float, default=0.0)
parser.add_argument("--max-after", type=float, default=1e9)
parser.add_argument("--t0", type=float, default=0.0)
parser.add_argument("--hold", type=float, default=3.0)
args = parser.parse_args()

log = open(args.log, "w", buffering=1)
lock = threading.Lock()
state = {"path": None, "direct_since": None, "stop": False}


def emit(row):
    with lock:
        log.write(json.dumps(row, separators=(",", ":")) + "\n")


def poll_paths():
    while not state["stop"]:
        started = time.time()
        path, rtt = None, None
        try:
            out = subprocess.run(
                [args.cli, "--json", "--state-dir", args.state, "peers"],
                capture_output=True, timeout=5, check=False,
            ).stdout
            for peer in json.loads(out).get("peers", []):
                if peer.get("name") == args.peer:
                    path, rtt = peer.get("path"), peer.get("rtt_ms")
        except (ValueError, subprocess.SubprocessError, OSError):
            pass
        now = time.time()
        emit({"ev": "path", "t": now, "path": path, "rtt_ms": rtt})
        with lock:
            state["path"] = path
            if path is not None and path.startswith("direct"):
                if state["direct_since"] is None:
                    state["direct_since"] = now
            else:
                state["direct_since"] = None
        time.sleep(max(0.0, 0.2 - (time.time() - started)))


start = time.time()
emit({"ev": "start", "t": start, "t0": args.t0 or start, "rate": args.rate, "send": args.send})
threading.Thread(target=poll_paths, daemon=True).start()

sock = None
if args.send:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.connect(("127.0.0.1", args.send))

interval = 1.0 / args.rate
next_send = start
seq = 0
moved_at = None
last_reply = 0.0
reason = "window"
while True:
    now = time.time()
    if now - start >= args.max_seconds:
        break
    if moved_at is None and (not args.move_file or os.path.exists(args.move_file)):
        moved_at = now
        if args.move_file:
            emit({"ev": "moved", "t": now})
            # The hold must be earned after the move, not carried over from before.
            with lock:
                if state["direct_since"] is not None:
                    state["direct_since"] = now
    if moved_at is not None:
        since = now - moved_at
        with lock:
            direct_since = state["direct_since"]
        flowing = sock is None or now - last_reply < 1.0
        if since >= args.max_after:
            break
        if since >= args.min_after and flowing and direct_since is not None and now - direct_since >= args.hold:
            reason = "direct"
            break
    if sock is not None:
        if now >= next_send:
            sock.send(struct.pack(">Id", seq, now).ljust(32, b"\0"))
            seq += 1
            next_send += interval
            if next_send < now:
                next_send = now + interval
        sock.settimeout(max(0.001, min(next_send - time.time(), 0.02)))
        try:
            data = sock.recv(2048)
        except (socket.timeout, ConnectionRefusedError):
            continue
        arrived = time.time()
        if len(data) >= 12:
            number, sent = struct.unpack(">Id", data[:12])
            last_reply = arrived
            emit({"ev": "reply", "seq": number, "sent": sent, "recv": arrived})
    else:
        time.sleep(0.02)

state["stop"] = True
emit({"ev": "end", "t": time.time(), "sent": seq, "reason": reason})
sys.exit(0)
