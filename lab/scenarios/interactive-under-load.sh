#!/usr/bin/env bash
# lab: dedicated
# interactive-under-load: small request round trips between two nodes stay quick
# while a bulk transfer fills the same session on a 10 Mbit/s path.
#
# By default both nodes sit on one LAN and talk directly (`T4_PROFILE=baseline`),
# with uplinks shaped to 10 Mbit/s, 10 ms delay each way (20 ms RTT), and a
# 150 KB queue in tbf. Additional profiles can be selected via T4_PROFILE or
# T4_PROFILES ("baseline shallow deep loss rtt100 police police-rtt100"):
#   baseline: 20 ms RTT, 0% loss, 150 KB queue (10 Mbit/s)
#   shallow:  20 ms RTT, 0% loss, 36 KB queue (~1.4x BDP)
#   deep:     20 ms RTT, 0% loss, 1500 KB lossless queue
#   loss:     20 ms RTT, 1% random per-direction loss (post-tbf ingress via ifb0), 150 KB queue
#   rtt100:   100 ms RTT (50 ms each way), 0% loss, 300 KB queue (~2.4x BDP)
#   police:   20 ms RTT, 10 Mbit/s token-bucket policer with a 64 KB burst on
#             ingress instead of the tbf (drops above the rate, never queues)
#   police-rtt100: 100 ms RTT, the same policer with a 128 KB burst
#
# The rate and queue sit in tbf, which counts bytes and splits offloaded
# multi-packet sends; a netem packet limit would count each offloaded send as one
# entry and make the queue several times deeper than intended. For `loss`,
# random packet loss is placed on post-tbf ingress (via ifb0) so egress GSO
# segmentation happens before drop sampling rather than dropping full batches.
#
# One bulk stream saturates the session; at the same time a 64-byte request and
# reply round trip runs on a fresh stream every 100 ms for 20 seconds. The
# scenario records the round-trip p50 and p95 and the bulk throughput of that
# window, and prints them in the result line.
#
# The gate compares two builds on the same shaped path: the small-request p95
# must at least halve and the bulk throughput must drop by no more than 5%. It
# is only checked when both runs are present:
#   T4_BASELINE_BIN_DIR  in-container directory with the node-listen and
#                        node-bench binaries of the build to compare against.
#   T4_PROFILE           single link profile to run (default: baseline)
#   T4_PROFILES          space-separated list of profiles in one lab boot
#   T4_TRANSPORT         "direct" (default, node_a/node_a2) or "relay" (node_b/node_e
#                        through a standalone relay with --stats-socket to count packets)
#   T4_SECONDS / T4_INTERVAL_MS  measured window and request spacing (20 / 100)
#   T4_REPEATS   rounds; the builds alternate and medians are compared (3)
#   T4_NODE_ENV  extra VAR=value words set for both node processes, for
#                diagnostic builds that read their settings from the environment
# Without a baseline the scenario only records the numbers and checks that the
# path matches and that no request failed.
#
# Usage: bash lab/lock.sh lab/scenarios/interactive-under-load.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="interactive-under-load"
SECONDS_MEASURED="${T4_SECONDS:-20}"
INTERVAL_MS="${T4_INTERVAL_MS:-100}"
TRANSPORT="${T4_TRANSPORT:-direct}"
PROFILES="${T4_PROFILES:-${T4_PROFILE:-baseline}}"
CURRENT_BIN_DIR="$LAB_NODE_BIN_DIR"
PORT=8000
RELAY_SOCK="/tmp/t42-relay.sock"

if [ "$TRANSPORT" = "relay" ]; then
    LISTENER=node_b
    DIALER=node_e
    EXPECTED_PATH="relay"
elif [ "$TRANSPORT" = "direct" ]; then
    LISTENER=node_a
    DIALER=node_a2
    EXPECTED_PATH="direct"
else
    lab_result "$SCENARIO" false "unknown T4_TRANSPORT=$TRANSPORT"
    exit 1
fi

container_of() {
    printf '%s-%s' "$LATCHET_LAB_PROJECT" "$(printf '%s' "$1" | tr '_' '-')"
}

profile_params() { # PROFILE -> prints "delay_ms loss_pct tbf_limit"
    case "$1" in
        baseline) printf '10 0 150000' ;;
        shallow) printf '10 0 36000' ;;
        deep) printf '10 0 1500000' ;;
        loss) printf '10 1 150000' ;;
        rtt100) printf '50 0 300000' ;;
        police) printf '10 0 police:64kb' ;;
        police-rtt100) printf '50 0 police:128kb' ;;
        *) return 1 ;;
    esac
}

netem_clear() {
    docker run --rm --net="container:$(container_of "$1")" --cap-add=NET_ADMIN \
        "$LATCHET_LAB_IMAGE" sh -c "
            tc qdisc del dev eth0 root >/dev/null 2>&1 || true
            tc qdisc del dev eth0 ingress >/dev/null 2>&1 || true
            ip link del ifb0 >/dev/null 2>&1 || true
        " >/dev/null 2>&1 || true
}

netem_apply() { # SERVICE DELAY_MS LOSS_PCT TBF_LIMIT
    local svc="$1" delay_ms="$2" loss_pct="$3" tbf_limit="$4"
    netem_clear "$svc"
    docker run --rm --net="container:$(container_of "$svc")" --cap-add=NET_ADMIN \
        "$LATCHET_LAB_IMAGE" sh -c '
            set -e
            delay_ms="$1"; loss_pct="$2"; tbf_limit="$3"
            tc qdisc replace dev eth0 root handle 1: netem delay "${delay_ms}ms" limit 10000
            case "$tbf_limit" in
            police:*)
                tc qdisc replace dev eth0 ingress
                tc filter replace dev eth0 parent ffff: protocol all u32 match u32 0 0 \
                    action police rate 10mbit burst "${tbf_limit#police:}" conform-exceed drop flowid :1
                ;;
            *)
                tc qdisc add dev eth0 parent 1:1 handle 10: tbf rate 10mbit burst 3000 limit "$tbf_limit"
                ;;
            esac
            if [ "$loss_pct" != "0" ]; then
                ip link add ifb0 type ifb
                ip link set ifb0 up
                tc qdisc replace dev eth0 ingress
                tc filter replace dev eth0 parent ffff: protocol all u32 match u32 0 0 action mirred egress redirect dev ifb0
                tc qdisc replace dev ifb0 root netem loss random "${loss_pct}%" limit 10000
            fi
        ' sh "$delay_ms" "$loss_pct" "$tbf_limit" >/dev/null 2>&1
}

relay_counters() { # prints "rx_packets tx_packets rx_bytes tx_bytes"
    lab_compose exec -T node_wan python3 - "$RELAY_SOCK" <<'PY'
import json, socket, sys

s = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
s.settimeout(5)
s.connect(sys.argv[1])
chunks = []
while True:
    data = s.recv(65536)
    if not data:
        break
    chunks.append(data)
s.close()
doc = json.loads(b"".join(chunks).decode("utf-8"))
nets = doc.get("networks", [])
rx_p = sum(n.get("rx_packets", 0) for n in nets)
tx_p = sum(n.get("tx_packets", 0) for n in nets)
rx_b = sum(n.get("rx_bytes", 0) for n in nets)
tx_b = sum(n.get("tx_bytes", 0) for n in nets)
print(f"{rx_p} {tx_p} {rx_b} {tx_b}")
PY
}

cleanup() {
    local service
    for service in $LISTENER $DIALER; do
        netem_clear "$service"
    done
    for service in node_wan node_a node_a2 node_b node_e; do
        lab_stop_helpers "$service"
    done
    lab_compose exec -T node_wan rm -f "$RELAY_SOCK" >/dev/null 2>&1 || true
}
trap cleanup EXIT

# One measurement with the harness binaries from $1. Prints the interactive
# event as one JSON line, or nothing when the run failed.
measure_with() {
    # Each run registers its own listener name: a node from the previous run is
    # still in the map and would push a reused name to "api-2".
    local bin_dir="$1" label="$2" raw line pre_rx=0 pre_tx=0 pre_rb=0 pre_tb=0 post_rx=0 post_tx=0 post_rb=0 post_tb=0
    LAB_NODE_BIN_DIR="$bin_dir"
    lab_stop_helpers "$LISTENER"
    lab_stop_helpers "$DIALER"
    if [ "$TRANSPORT" = "relay" ]; then
        read -r pre_rx pre_tx pre_rb pre_tb <<< "$(relay_counters | tr -d '\r')"
    fi
    lab_exec "$LISTENER" rm -f /tmp/listen.out /tmp/listen.log >/dev/null 2>&1 || true
    lab_exec_detached "$LISTENER" sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) ${T4_NODE_ENV:-} $(lab_binary node-listen) --port $PORT --name api-$label --linger-ms 1000 >/tmp/listen.out 2>/tmp/listen.log"
    if ! lab_wait_for_text "$LISTENER" /tmp/listen.out '"listening"' 30; then
        return 1
    fi
    raw="$(lab_compose_timeout $((SECONDS_MEASURED + 120)) exec -T "$DIALER" sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) ${T4_NODE_ENV:-} $(lab_binary node-bench) --mode interactive --target api-$label --port $PORT --seconds $SECONDS_MEASURED --interval-ms $INTERVAL_MS --name probe-$label" 2>&1)"
    printf '%s\n' "$raw" > "$LAB_WORK_DIR/interactive-$label.log"
    line="$(printf '%s\n' "$raw" | grep -F '"event":"interactive"' | tail -1)"
    if [ -z "$line" ]; then
        return 1
    fi
    if [ "$TRANSPORT" = "relay" ]; then
        read -r post_rx post_tx post_rb post_tb <<< "$(relay_counters | tr -d '\r')"
        python3 - "$line" "$((post_rx - pre_rx))" "$((post_tx - pre_tx))" "$((post_rb - pre_rb))" "$((post_tb - pre_tb))" <<'PY'
import json, sys
ev = json.loads(sys.argv[1])
ev["relay_rx_packets"] = int(sys.argv[2])
ev["relay_tx_packets"] = int(sys.argv[3])
ev["relay_rx_bytes"] = int(sys.argv[4])
ev["relay_tx_bytes"] = int(sys.argv[5])
print(json.dumps(ev))
PY
    else
        printf '%s\n' "$line"
    fi
}

lab/down.sh >/dev/null 2>&1 || true
lab/up.sh --no-check >/dev/null 2>&1
if [ "$TRANSPORT" = "relay" ]; then
    if ! lab_network_init --no-relay; then
        lab_result "$SCENARIO" false "server init failed"
        exit 1
    fi
    if ! lab_server_start; then
        lab_result "$SCENARIO" false "the control plane did not start"
        exit 1
    fi
    if ! lab_relay_start r1 7301 --stats-socket "$RELAY_SOCK"; then
        lab_result "$SCENARIO" false "relay with stats socket did not start"
        exit 1
    fi
else
    if ! lab_network_init; then
        lab_result "$SCENARIO" false "server init failed"
        exit 1
    fi
    if ! lab_server_start; then
        lab_result "$SCENARIO" false "the control plane did not start"
        exit 1
    fi
fi

# One run of each build is too noisy on a shaped path (the bulk stream's
# congestion window and the shaper queue settle differently each time), so the
# builds alternate and the gate compares medians.
REPEATS="${T4_REPEATS:-3}"
profile_count=0
for _ in $PROFILES; do
    profile_count=$((profile_count + 1))
done
overall_ok=true

for profile in $PROFILES; do
    if ! params="$(profile_params "$profile")"; then
        lab_result "$SCENARIO" false "unknown profile $profile"
        exit 1
    fi
    read -r delay_ms loss_pct tbf_limit <<< "$params"
    for service in $LISTENER $DIALER; do
        if ! netem_apply "$service" "$delay_ms" "$loss_pct" "$tbf_limit"; then
            lab_result "$SCENARIO" false "could not shape the path of $service ($profile)"
            exit 1
        fi
    done

    # On a freshly booted LAN (--no-check), warm neighbor ARP once under the
    # active shaper so round 1's direct probe does not lose its first-dial race
    # against the relay before bulk traffic fills the tbf queue.
    if [ "$TRANSPORT" = "direct" ]; then
        listener_ip="$(lab_exec "$LISTENER" sh -c "ip -4 -o addr show dev eth0 | awk '{print \$4}' | cut -d/ -f1" | tr -d '\r' | head -1)"
        if [ -n "$listener_ip" ]; then
            lab_exec "$DIALER" ping -c 1 -W 2 "$listener_ip" >/dev/null 2>&1 || true
        fi
    fi

    current_runs=""
    baseline_runs=""
    for round in $(seq 1 "$REPEATS"); do
        run="$(measure_with "$CURRENT_BIN_DIR" "${profile}-current${round}")"
        if [ -z "$run" ]; then
            lab_result "$SCENARIO" false "the measurement with the current build produced no result ($profile round $round)"
            exit 1
        fi
        printf 'T4_RUN profile=%s kind=current round=%s %s\n' "$profile" "$round" "$run" >&2
        current_runs="${current_runs}${run}"$'\n'
        if [ -n "${T4_BASELINE_BIN_DIR:-}" ]; then
            run="$(measure_with "$T4_BASELINE_BIN_DIR" "${profile}-baseline${round}")"
            if [ -z "$run" ]; then
                lab_result "$SCENARIO" false "the measurement with the baseline build produced no result ($profile round $round)"
                exit 1
            fi
            printf 'T4_RUN profile=%s kind=baseline round=%s %s\n' "$profile" "$round" "$run" >&2
            baseline_runs="${baseline_runs}${run}"$'\n'
        fi
    done

    verdict="$(python3 - "$current_runs" "$baseline_runs" "$EXPECTED_PATH" <<'PY'
import json
import statistics
import sys


def combine(text):
    runs = [json.loads(line) for line in text.splitlines() if line.strip()]
    if not runs:
        return None
    out = {
        "path": ",".join(sorted({run["path"] for run in runs})),
        "p50_ms": statistics.median(run["p50_ms"] for run in runs),
        "p95_ms": statistics.median(run["p95_ms"] for run in runs),
        "bulk_mbit_per_sec": statistics.median(run["bulk_mbit_per_sec"] for run in runs),
        "samples": sum(run["samples"] for run in runs),
        "failures": sum(run["failures"] for run in runs),
        "p50_each": [round(run["p50_ms"], 1) for run in runs],
        "p95_each": [round(run["p95_ms"], 1) for run in runs],
        "bulk_each": [round(run["bulk_mbit_per_sec"], 2) for run in runs],
    }
    if "relay_rx_packets" in runs[0]:
        out["relay_rx_packets"] = statistics.median(run["relay_rx_packets"] for run in runs)
        out["relay_rx_packets_total"] = sum(run["relay_rx_packets"] for run in runs)
        out["relay_tx_packets_total"] = sum(run["relay_tx_packets"] for run in runs)
        total_mib = sum(run["bulk_bytes"] for run in runs) / 1_048_576.0
        out["relay_rx_pkts_per_mib"] = out["relay_rx_packets_total"] / total_mib if total_mib > 0 else 0.0
    return out


current = combine(sys.argv[1])
baseline = combine(sys.argv[2])
expected_path = sys.argv[3]
problems = []
for label, run in (("current", current), ("baseline", baseline)):
    if run is None:
        continue
    if expected_path == "relay":
        if not run["path"].startswith("relay"):
            problems.append(f"{label} path was {run['path']}, not relay")
    elif run["path"] != expected_path:
        problems.append(f"{label} path was {run['path']}, not {expected_path}")
    # Requests run one after another, so their count follows the latency;
    # only failures and an empty run mean the measurement is broken.
    if run["failures"] or run["samples"] < 10:
        problems.append(f"{label} completed {run['samples']} requests, {run['failures']} failed")
summary = (
    f"current median p50={current['p50_ms']:.1f}ms p95={current['p95_ms']:.1f}ms "
    f"bulk={current['bulk_mbit_per_sec']:.2f}Mbit/s p95 per run={current['p95_each']}"
)
if "relay_rx_packets" in current:
    summary += (
        f" relay_rx_pkts_med={current['relay_rx_packets']:.0f}"
        f" relay_rx_pkts_total={current['relay_rx_packets_total']}"
        f" relay_rx_pkts_per_mib={current['relay_rx_pkts_per_mib']:.1f}"
    )
if baseline is not None:
    summary += (
        f"; baseline median p50={baseline['p50_ms']:.1f}ms p95={baseline['p95_ms']:.1f}ms "
        f"bulk={baseline['bulk_mbit_per_sec']:.2f}Mbit/s p95 per run={baseline['p95_each']}"
    )
    if current["p95_ms"] > baseline["p95_ms"] / 2:
        problems.append("small-request p95 did not at least halve")
    if current["bulk_mbit_per_sec"] < baseline["bulk_mbit_per_sec"] * 0.95:
        problems.append("bulk throughput dropped by more than 5%")
else:
    summary += "; no baseline, gate not checked"
print(("FAIL " if problems else "OK ") + summary + ("; " + "; ".join(problems) if problems else ""))
PY
    )"

    out_scenario="$SCENARIO"
    if [ "$profile_count" -gt 1 ] || [ "$profile" != "baseline" ] || [ "$TRANSPORT" != "direct" ]; then
        out_scenario="${SCENARIO}[${profile}:${TRANSPORT}]"
    fi
    case "$verdict" in
    OK*)
        lab_result "$out_scenario" true "${verdict#OK }"
        ;;
    *)
        lab_result "$out_scenario" false "${verdict#FAIL }"
        overall_ok=false
        ;;
    esac
done

[ "$overall_ok" = true ]
