#!/usr/bin/env python3
import json
import os
import platform
import subprocess
import sys

out_dir, root, latchet_bytes, wheel_bytes, node_bytes, convergence, soak = sys.argv[1:8]
build = os.environ.get("BENCH_BUILD", "gnu")
out_dir, root = os.path.abspath(out_dir), os.path.abspath(root)
latchet_bytes, wheel_bytes, node_bytes = int(latchet_bytes), int(wheel_bytes), int(node_bytes)
convergence = json.loads(convergence) if convergence.strip() != "null" else None
soak = json.loads(soak) if soak.strip() != "null" else None


def lines(name):
    path = os.path.join(out_dir, name)
    rows = []
    if os.path.exists(path):
        for line in open(path):
            line = line.strip()
            if line:
                rows.append(json.loads(line))
    return rows


def median(values):
    values = sorted(values)
    if not values:
        return None
    return values[len(values) // 2]


def percentile(values, percent):
    values = sorted(values)
    if not values:
        return None
    return values[(len(values) - 1) * percent // 100]


direct_all = lines("direct.jsonl")
relay_all = lines("relay.jsonl")
relay_raised_all = lines("relay-raised.jsonl")
idle = lines("idle.jsonl")
baseline = lines("baseline.jsonl")
# A sample only counts for a path when the first byte took that path: the path
# layer may upgrade a relayed connection later, and a direct sample that was
# actually relayed (or the reverse) would be a wrong number in the report.
direct = [row for row in direct_all if row.get("path_at_first_byte") == "direct"]
relay = [row for row in relay_all if str(row.get("path_at_first_byte", "")).startswith("relay")]
relay_raised = [
    row for row in relay_raised_all
    if str(row.get("path_at_first_byte", "")).startswith("relay")
]
invalid = {
    "direct": len(direct_all) - len(direct),
    "relay": len(relay_all) - len(relay),
    "direct_paths": sorted({row.get("path_at_first_byte", "unknown") for row in direct_all}),
    "relay_paths": sorted({row.get("path_at_first_byte", "unknown") for row in relay_all}),
}
lan_baseline = next((row for row in baseline if row.get("path") == "lan"), None)
nat_baseline = next((row for row in baseline if row.get("path") == "nat"), None)

def echo_of(row):
    return row.get("echo_mbit_per_sec", row.get("mbit_per_sec"))


def one_way_of(row):
    return row.get("one_way_mbit_per_sec")


direct_echo = median([echo_of(row) for row in direct if echo_of(row) is not None]) if direct else None
direct_one_way = median([one_way_of(row) for row in direct if one_way_of(row) is not None]) if direct else None
relay_echo = median([echo_of(row) for row in relay if echo_of(row) is not None]) if relay else None
relay_one_way = median([one_way_of(row) for row in relay if one_way_of(row) is not None]) if relay else None
relay_raised_echo = median([echo_of(row) for row in relay_raised if echo_of(row) is not None]) if relay_raised else None
relay_raised_one_way = median([one_way_of(row) for row in relay_raised if one_way_of(row) is not None]) if relay_raised else None
# The historic figures, kept as the gate numbers: echo is the both-directions sum.
direct_mbit = direct_echo
relay_mbit = relay_echo
relay_raised_mbit = relay_raised_echo
direct_paths = sorted({row["path_at_first_byte"] for row in direct}) if direct else []
relay_paths = sorted({row["path_at_first_byte"] for row in relay}) if relay else []
first_byte_relay = percentile([row["first_dial_ms"] for row in relay], 50) if relay else None
first_byte_direct = percentile([row["first_dial_ms"] for row in direct], 50) if direct else None
stream_rtt = percentile([row["stream_rtt_ms"]["p50"] for row in direct], 50) if direct else None
stream_rtt_relay = percentile([row["stream_rtt_ms"]["p50"] for row in relay], 50) if relay else None
ping_rtt = percentile([row["ping_rtt_ms"]["p50"] for row in direct], 50) if direct else None

idle_row = idle[-1] if idle else {}
idle_rss_mb = idle_row.get("rss_kb", 0) / 1024.0 if idle_row else None
idle_cpu = idle_row.get("cpu_percent") if idle_row else None
idle_peak_mb = idle_row.get("rss_peak_kb", 0) / 1024.0 if idle_row else None

baseline_lan = lan_baseline["mbit_per_sec"] if lan_baseline else None
baseline_nat = nat_baseline["mbit_per_sec"] if nat_baseline else None


def mb(value):
    return round(value / (1024.0 * 1024.0), 2) if value else None


def target(name, goal, actual, ok):
    return {"target": name, "goal": goal, "measured": actual, "met": ok}


# Targets are the v0.2 acceptance table. Everything else measured here is
# reported for comparison but is not a pass/fail criterion in this milestone.
targets = []
if direct_mbit is not None:
    targets.append(target(
        "direct_single_stream_mbit",
        ">= 1000 Mbit/s and >= v0.1 measured 436.7",
        round(direct_mbit, 1),
        direct_mbit >= 1000,
    ))
relay_target_mbit = relay_raised_mbit if relay_raised_mbit is not None else relay_mbit
if relay_target_mbit is not None:
    targets.append(target(
        "relay_single_stream_mbit",
        ">= 600 Mbit/s; the shipped per-session buckets bound the default run "
        "(reported separately), the raised-limit run measures the forwarding path",
        round(relay_target_mbit, 1),
        relay_target_mbit >= 600,
    ))
if convergence:
    nodes = convergence.get("nodes")
    seconds = convergence.get("seconds_to_converge")
    targets.append(target(
        "convergence_500_nodes_s",
        "<= 15 s for 500 nodes",
        seconds,
        nodes == 500 and seconds is not None and seconds <= 15,
    ))
if soak:
    growth = soak.get("rss_growth_percent", soak.get("soak_report", {}).get("rss_growth_percent"))
    processes = soak.get("processes", {})
    fd_stable = all(
        entry.get("fd_stable") in (True, None) for entry in processes.values()
    ) if processes else True
    targets.append(target(
        "soak_6h_no_panic_rss_fd",
        "no panic, RSS growth <= 10 %, file descriptors stable",
        {
            "panics": soak.get("panics"),
            "rss_growth_percent": round(growth, 2) if growth is not None else None,
            "fd_stable": fd_stable,
        },
        soak.get("panics", 1) == 0
        and growth is not None
        and growth <= 10.0
        and fd_stable,
    ))

report = {
    "environment": {
        "host": platform.node(),
        "kernel": platform.release(),
        "machine": platform.machine(),
        "cpus": os.cpu_count(),
        "docker": subprocess.run(["docker", "version", "--format", "{{.Server.Version}}"],
                                 capture_output=True, text=True).stdout.strip(),
        "lab_image": os.environ.get("LATCHET_LAB_IMAGE", "latchet-lab:local"),
        "build": "release profile, x86_64-unknown-linux-%s, strip=true, in the release build image" % build,
        "measurement": "host wall clock around a real SDK transfer inside the lab containers",
    },
    "method": {
        "direct": "node_b2 and node_b in the same LAN network; node-bench dials node-listen on node_b; 128 MiB echoed, three runs",
        "relay": "node_e behind a symmetric NAT dials node_b behind a second symmetric NAT, so no hole can be punched; every packet goes through the embedded relay at its shipped default per-session buckets; 64 MiB echoed, three runs",
        "relay_raised": "the same relayed path with the configurable per-session buckets raised to 200000 packets/s and 50 MB/s and a 64 MiB payload, measuring the forwarding path rather than the shipped rate limit",
        "first_byte": "the first dial of a fresh node process to the first byte of the stream",
        "stream_rtt": "20 sequential dial calls on the already established connection",
        "ping_rtt": "20 session PING streams on the already established connection",
        "baseline_lan": "plain TCP echo between node_b2 and node_b on the same LAN network (python3, 128 MiB)",
        "baseline_nat": "plain TCP echo from node_b to node_wan through the symmetric NAT (python3, 128 MiB)",
        "idle": "a joined SDK node that has settled for 10 s, sampled over 60 s from /proc",
        "throughput_echo": "echo figure: application bytes in both directions divided by the transfer time; the peer echoes every byte, so this is the historic both-directions number and the number the single-stream gate uses",
        "throughput_one_way": "one-way figure: bytes the dialer wrote divided by the time until the peer acknowledged the last byte and the end of the stream; bytes still buffered on the sending side or in flight do not count",
    },
    "relay_limits_note": "the embedded relay runs the shipped default per-session token buckets: 20000 forwarded "
                         "packets/s and 25 MiB/s per session, which carry an ordinary relayed stream. The "
                         "pre-authentication limits are unchanged and remain the protection against an unknown "
                         "source. The raised-limit run (BENCH_RELAY_RAISED=1) measures the forwarding path itself "
                         "with 200000 packets/s and 50 MB/s and is reported next to the shipped-default number",
    "results": {
        "direct": {
            "runs": len(direct),
            "paths": direct_paths,
            "mbit_per_sec_median": round(direct_mbit, 1) if direct_mbit else None,
            "echo_mbit_per_sec_median": round(direct_echo, 1) if direct_echo else None,
            "one_way_mbit_per_sec_median": round(direct_one_way, 1) if direct_one_way else None,
            "first_byte_ms_p50": first_byte_direct,
            "stream_rtt_ms_p50": stream_rtt,
            "ping_rtt_ms_p50": ping_rtt,
            "rss_mb": round(direct[-1]["rss_kb"] / 1024.0, 1) if direct else None,
        },
        "relay": {
            "runs": len(relay),
            "paths": relay_paths,
            "mbit_per_sec_median": round(relay_mbit, 1) if relay_mbit else None,
            "echo_mbit_per_sec_median": round(relay_echo, 1) if relay_echo else None,
            "one_way_mbit_per_sec_median": round(relay_one_way, 1) if relay_one_way else None,
            "first_byte_ms_p50": first_byte_relay,
            "stream_rtt_ms_p50": stream_rtt_relay,
        },
        "relay_raised": {
            "runs": len(relay_raised),
            "mbit_per_sec_median": round(relay_raised_mbit, 1) if relay_raised_mbit else None,
            "echo_mbit_per_sec_median": round(relay_raised_echo, 1) if relay_raised_echo else None,
            "one_way_mbit_per_sec_median": round(relay_raised_one_way, 1) if relay_raised_one_way else None,
        },
        "idle": {
            "rss_mb": round(idle_rss_mb, 1) if idle_rss_mb else None,
            "rss_peak_mb": round(idle_peak_mb, 1) if idle_peak_mb else None,
            "cpu_percent": round(idle_cpu, 2) if idle_cpu is not None else None,
        },
        "bare_tcp_baseline": {
            "lan_mbit": round(baseline_lan, 1) if baseline_lan else None,
            "nat_mbit": round(baseline_nat, 1) if baseline_nat else None,
        },
        "sizes": {
            "latchet_binary_mb": mb(latchet_bytes),
            "python_wheel_mb": mb(wheel_bytes),
            "node_package_mb": mb(node_bytes),
        },
        "convergence": convergence,
        "soak": soak,
        "invalid_path_samples": invalid,
    },
    "targets": targets,
    "all_targets_met": all(item["met"] for item in targets) if targets else False,
}
work_dir = os.environ.get("LAB_WORK_DIR") or os.path.join(
    root, "target", os.environ.get("LAB_WORK_SUBDIR") or "lab-work"
)
os.makedirs(work_dir, exist_ok=True)
path = os.path.join(work_dir, "perf-%s.json" % build)
with open(path, "w") as handle:
    handle.write(json.dumps(report, indent=2) + "\n")
print(json.dumps({
    "written": path,
    "direct": {
        "echo_mbit_per_sec": round(direct_echo, 1) if direct_echo else None,
        "one_way_mbit_per_sec": round(direct_one_way, 1) if direct_one_way else None,
    },
    "relay_raised": {
        "echo_mbit_per_sec": round(relay_raised_echo, 1) if relay_raised_echo else None,
        "one_way_mbit_per_sec": round(relay_raised_one_way, 1) if relay_raised_one_way else None,
    },
    "targets": targets,
}, indent=2))
