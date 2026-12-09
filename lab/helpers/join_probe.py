#!/usr/bin/env python3
"""Measures how long one new node needs to see the whole network.

Runs node-wait, reads its status lines and reports the time from process start
to the first status in which at least --peers peers are online. Used by
lab/join-latency.sh for the convergence gate ("a new node joining an existing
500 node network").
"""

import argparse
import json
import os
import subprocess
import sys
import threading
import time


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", required=True)
    parser.add_argument("--name", default="joiner")
    parser.add_argument("--peers", type=int, required=True)
    parser.add_argument("--timeout-seconds", type=int, default=30)
    parser.add_argument("--interval-ms", type=int, default=20)
    args = parser.parse_args()

    environment = dict(os.environ)
    started = time.time()
    process = subprocess.Popen(
        [args.binary, "--name", args.name, "--interval-ms", str(args.interval_ms),
         "--seconds", str(args.timeout_seconds)],
        stdout=subprocess.PIPE,
        stderr=subprocess.PIPE,
        env=environment,
        text=True,
    )
    error = {}

    def read_error():
        for raw in process.stderr:
            error.setdefault("message", raw.strip()[:200])
            break

    threading.Thread(target=read_error, daemon=True).start()
    joined_ms = None
    peers_seen = 0
    for line in process.stdout:
        try:
            row = json.loads(line)
        except ValueError:
            continue
        if row.get("event") != "status":
            continue
        online = sum(1 for peer in row.get("peers", []) if peer.get("online"))
        peers_seen = max(peers_seen, online)
        if online >= args.peers:
            joined_ms = round((time.time() - started) * 1000.0)
            break
    process.kill()
    try:
        process.wait(timeout=5)
    except subprocess.TimeoutExpired:
        pass
    print(json.dumps({
        "event": "join",
        "peers_required": args.peers,
        "peers_seen_max": peers_seen,
        "join_ms": joined_ms,
        "error": error.get("message"),
        "ok": joined_ms is not None,
    }, separators=(",", ":")))
    return 0 if joined_ms is not None else 1


if __name__ == "__main__":
    sys.exit(main())