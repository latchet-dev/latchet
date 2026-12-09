#!/usr/bin/env python3
"""Turns path_probe.py logs into the numbers the NAT and roaming scenarios report.

Usage: path-stats.py pair PROBE_LOG
       path-stats.py roam T_MOVE PROBE_LOG ROAMER_PATH_LOG
       path-stats.py summary RUNS_JSONL FIELD [FIELD...]

Definitions (the same for every run, so two builds can be compared):

* first byte: seconds from the start (the instant just before the dialer created its
  UDP forward, so connection setup is included) to the arrival of the
  first echoed reply.
* time to direct (pair): seconds from the start to the
  start of the final unbroken run of "direct" path readings.
* gap: two consecutive replies more than GAP seconds apart. The probe sends 20
  datagrams per second, so a gap of 0.25 s is five missed probes in a row.
* outage (roam): the first gap that ends after T_MOVE, the wall clock instant
  just before the move command. Its first reply is the last old packet and its
  second is the first new packet; the outage is the difference. When the
  stream never resumes before the probe ends, the run did not recover.
* time back to direct (roam): for each side, the start of its final unbroken
  run of "direct" readings, but not earlier than the first new packet, minus
  T_MOVE. The run result is the later of the two sides, and null when either
  side ended on a relay path.
* percentiles use the nearest-rank method; a run that never produced the value
  counts as infinitely large, so a percentile that falls on one is null.
"""
import json
import math
import sys

GAP = 0.25


def load(path):
    rows = []
    with open(path) as handle:
        for line in handle:
            line = line.strip()
            if line.startswith("{"):
                try:
                    rows.append(json.loads(line))
                except ValueError:
                    pass
    return rows


def kind(path):
    if path is None:
        return "none"
    if path.startswith("direct"):
        return "direct"
    if path.startswith("relay-tcp"):
        return "relay-tcp"
    return "relay"


def final_direct_run(paths):
    """Start time of the unbroken run of direct readings at the end, or None."""
    start = None
    for row in paths:
        if kind(row["path"]) == "direct":
            if start is None:
                start = row["t"]
        else:
            start = None
    return start


def pair(probe_log):
    rows = load(probe_log)
    begin = next(row["t0"] for row in rows if row["ev"] == "start")
    replies = sorted(row["recv"] for row in rows if row["ev"] == "reply")
    paths = sorted((row for row in rows if row["ev"] == "path"), key=lambda row: row["t"])
    direct_at = final_direct_run(paths)
    last = paths[-1]["path"] if paths else None
    return {
        "first_byte_s": round(replies[0] - begin, 3) if replies else None,
        "time_to_direct_s": round(direct_at - begin, 3) if direct_at is not None else None,
        "final_path": kind(last),
        "final_path_raw": last,
        "replies": len(replies),
    }


def roam(t_move, probe_log, roamer_log):
    rows = load(probe_log)
    replies = sorted(row["recv"] for row in rows if row["ev"] == "reply")
    end = next((row["t"] for row in rows if row["ev"] == "end"), None)
    peer_paths = sorted((row for row in rows if row["ev"] == "path"), key=lambda row: row["t"])
    roamer_paths = sorted((row for row in load(roamer_log) if row["ev"] == "path"), key=lambda row: row["t"])
    stream = replies + ([end] if end is not None else [])
    gaps = [(a, b) for a, b in zip(stream, stream[1:]) if b > t_move and b - a > GAP]
    out = {"gaps": len(gaps), "recovered": False, "outage_s": None, "last_old": None, "first_new": None}
    if not gaps:
        out.update(recovered=True, outage_s=0.0)
    elif gaps[0][1] != end:
        out.update(recovered=True, outage_s=round(gaps[0][1] - gaps[0][0], 3),
                   last_old=round(gaps[0][0], 3), first_new=round(gaps[0][1], 3))
    # More than one gap after the move: the path came back and broke again.
    out["flapped"] = len(gaps) > 1
    out["path_peer"] = kind(peer_paths[-1]["path"]) if peer_paths else "none"
    out["path_roamer"] = kind(roamer_paths[-1]["path"]) if roamer_paths else "none"
    out["to_direct_s"] = None
    if out["recovered"] and out["path_peer"] == "direct" and out["path_roamer"] == "direct":
        floor = out["first_new"] if out["first_new"] is not None else t_move
        sides = []
        for paths in (peer_paths, roamer_paths):
            run = final_direct_run(paths)
            sides.append(max(run, floor) - t_move)
        out["to_direct_s"] = round(max(sides), 3)
    return out


def percentile(values, fraction):
    """Nearest rank over the values; None entries count as infinity."""
    ranked = sorted(math.inf if v is None else v for v in values)
    if not ranked:
        return None
    index = max(0, math.ceil(fraction * len(ranked)) - 1)
    result = ranked[index]
    return None if math.isinf(result) else round(result, 3)


def summary(runs_path, fields):
    runs = load(runs_path)
    combos = []
    for row in runs:
        key = (row["combo"], row["peer"])
        if key not in combos:
            combos.append(key)
    result = []
    for combo, peer in combos:
        subset = [row for row in runs if (row["combo"], row["peer"]) == (combo, peer)]
        entry = {"combo": combo, "peer": peer, "runs": len(subset)}
        for field in fields:
            values = [row.get(field) for row in subset]
            entry[field] = {"p50": percentile(values, 0.5), "p95": percentile(values, 0.95),
                            "missing": sum(1 for v in values if v is None)}
        for side in ("path_peer", "path_roamer"):
            counts = {}
            for row in subset:
                counts[row[side]] = counts.get(row[side], 0) + 1
            entry[side] = counts
        result.append(entry)
    return result


def main():
    mode = sys.argv[1]
    if mode == "pair":
        print(json.dumps(pair(sys.argv[2])))
    elif mode == "roam":
        print(json.dumps(roam(float(sys.argv[2]), sys.argv[3], sys.argv[4])))
    elif mode == "summary":
        print(json.dumps(summary(sys.argv[2], sys.argv[3:])))
    else:
        sys.exit(__doc__)


main()
