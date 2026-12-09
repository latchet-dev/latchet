#!/usr/bin/env python3
"""One container's part of the 50 node convergence run.

lab/convergence.sh starts one of these per lab container. It waits for the
shared start instant, starts --count nodes, and records the absolute time each
node's network map first lists every peer. The driver writes one JSON file so
the host script can compute the convergence time without polling 50 processes
over docker exec.
"""

import argparse
import json
import os
import subprocess
import threading
import time
from collections import Counter


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--binary", required=True)
    parser.add_argument("--count", type=int, required=True)
    parser.add_argument("--prefix", required=True)
    parser.add_argument("--start-at-ms", type=int, required=True)
    parser.add_argument("--peers", type=int, required=True)
    parser.add_argument("--token-file", required=True)
    parser.add_argument("--out", required=True)
    parser.add_argument("--hold-seconds", type=int, default=120)
    parser.add_argument("--interval-ms", type=int, default=250)
    args = parser.parse_args()

    with open(args.token_file) as handle:
        token = handle.read().strip()
    environment = dict(os.environ)
    environment["LATCHET_JOIN"] = token
    if os.environ.get("CONVERGENCE_NODE_LOG"):
        environment["RUST_LOG"] = os.environ["CONVERGENCE_NODE_LOG"]

    delay = args.start_at_ms / 1000.0 - time.time()
    if delay > 0:
        time.sleep(delay)
    started = time.time()
    processes = []
    ready = {}
    joined = {}
    retries = Counter()
    retry_lock = threading.Lock()
    cutoff = args.start_at_ms + 60_000
    names = []
    errors = {}
    rows = [0] * args.count
    max_version = [0] * args.count
    max_online = [-1] * args.count

    def reader(index, pipe):
        for raw in pipe:
            try:
                row = json.loads(raw)
            except ValueError:
                continue
            if row.get("event") == "joined":
                joined.setdefault(index, time.time() * 1000.0)
                continue
            if row.get("event") != "status":
                # A node that stops on a permanent error prints one error event;
                # keep it so a run can say why the node is missing.
                errors.setdefault(index, json.dumps(row)[:300])
                continue
            online = sum(1 for peer in row.get("peers", []) if peer.get("online"))
            rows[index] += 1
            max_version[index] = max(max_version[index], int(row.get("map_version") or 0))
            max_online[index] = max(max_online[index], online)
            if online >= args.peers and index not in ready:
                ready[index] = time.time() * 1000.0

    def error_reader(index, pipe):
        # Keep the lines that say why a node lost its connection (the retry
        # loop logs them); the rest is drained so a chatty node cannot block on
        # a full pipe.
        kept = []
        for raw in pipe:
            line = raw.strip()
            if time.time() * 1000.0 <= cutoff and "waiting before the next control connection" in line:
                # The structured core event is emitted once per scheduled retry.
                cause = line.partition('cause="')[2].partition('"')[0]
                if cause:
                    with retry_lock:
                        retries[cause] += 1
            if len(kept) < 4 and (
                "control connection ended" in line
                or "control connection failed" in line
                or "waiting before the next control connection" in line
            ):
                kept.append(line[:180])
        if kept:
            errors.setdefault(index, " | ".join(kept))

    readers = []
    for index in range(args.count):
        name = f"{args.prefix}{index:02d}"
        names.append(name)
        process = subprocess.Popen(
            [args.binary, "--name", name, "--interval-ms", str(args.interval_ms),
             "--seconds", str(args.hold_seconds)],
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            env=environment,
            text=True,
        )
        processes.append(process)
        for target, pipe in ((reader, process.stdout), (error_reader, process.stderr)):
            thread = threading.Thread(target=target, args=(index, pipe), daemon=True)
            thread.start()
            readers.append(thread)
    spawned = time.time()

    deadline = spawned + args.hold_seconds
    while time.time() < deadline and len(ready) < args.count:
        time.sleep(0.05)

    # Keep every node alive until the shared hold window ends. Killing a node as
    # soon as its own container converged would remove it from the maps the
    # other containers' nodes still have to see.
    release_at = args.start_at_ms / 1000.0 + args.hold_seconds
    remaining = release_at - time.time()
    if remaining > 0:
        time.sleep(remaining)

    for process in processes:
        process.kill()
    for process in processes:
        try:
            process.wait(timeout=5)
        except subprocess.TimeoutExpired:
            pass
    for thread in readers:
        thread.join(timeout=0.1)

    document = {
        "container": args.prefix,
        "start_at_ms": args.start_at_ms,
        "spawned_ms": spawned * 1000.0,
        "spawn_seconds": spawned - started,
        "nodes": args.count,
        "ready": len(ready),
        "joined": len(joined),
        "joined_by_60s": sum(when <= cutoff for when in joined.values()),
        "retries_by_60s": dict(retries),
        "names": names,
        "ready_at_ms": [ready.get(index) for index in range(args.count)],
        "status_rows": rows,
        "max_map_version": max_version,
        "max_online": max_online,
        "not_joined": [names[index] for index in range(args.count) if index not in joined][:20],
        "errors": {names[index]: message for index, message in list(errors.items())[:10]},
    }
    with open(args.out, "w") as handle:
        handle.write(json.dumps(document) + "\n")


if __name__ == "__main__":
    main()
