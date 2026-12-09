#!/usr/bin/env bash
# Weak-network measurements: direct and relayed transfers under traffic control.
#
# Usage: lab/weaknet.sh
#
# Conditions, applied with tc netem inside the lab containers (no compose
# change: a throwaway container joins the target's network namespace):
#   2% loss + 50 ms, 5% loss + 200 ms, reordering, 10 Mbit/s
# for the direct path and for the relay path. Every condition is measured twice
# on the same shaped links: once through Latchet and once through a plain kernel
# TCP echo, so the report can compare like with like.
#
# The weak-network resilience index (WRI) summarises the direct-path result: the
# geometric mean of min(1, Latchet goodput / kernel TCP goodput) over the four
# shaped conditions, so 1.0 means Latchet never loses to kernel TCP on a shaped
# link and a low value means at least one condition collapses. The gate is
# WRI >= 0.70 with every shaped connection surviving, and the smoothed RTT under
# loss and delay must stay within 1.5x of the clean RTT plus the configured
# delay (queueing should not inflate it beyond what the shaper adds).
#
# Writes target/lab-work/weaknet.json and prints one JSON line at the end.
set -uo pipefail

if [ "${LAB_LOCK_HELD:-}" != "1" ]; then
    export LAB_LOCK_HELD=1
    exec bash "$(dirname "$0")/lock.sh" bash "$0" "$@"
fi

source "$(dirname "$0")/lib.sh"

TARGET_DIR="/latchet-target/x86_64-unknown-linux-gnu/release"
SERVER="$TARGET_DIR/latchet-server"
LISTEN="$TARGET_DIR/node-listen"
BENCH="$TARGET_DIR/node-bench"
DATA="/tmp/srv"
OUT="$LAB_WORK_DIR"
RESULTS="$LAB_WORK_DIR/weaknet"
mkdir -p "$RESULTS"
: >"$RESULTS/results.jsonl"

container_name() {
    printf '%s-%s' "$LATCHET_LAB_PROJECT" "$(printf '%s' "$1" | tr '_' '-')"
}

apply_netem() {
    local service="$1" qdisc="$2"
    docker run --rm --net="container:$(container_name "$service")" --cap-add=NET_ADMIN \
        "$LATCHET_LAB_IMAGE" sh -c "tc qdisc replace dev eth0 root netem $qdisc" >/dev/null 2>&1
}

clear_netem() {
    local service="$1"
    docker run --rm --net="container:$(container_name "$service")" --cap-add=NET_ADMIN \
        "$LATCHET_LAB_IMAGE" sh -c "tc qdisc del dev eth0 root" >/dev/null 2>&1 || true
}

cleanup() {
    local service
    for service in node_wan node_a node_a2 node_b node_e; do
        clear_netem "$service"
        lab_stop_helpers "$service"
    done
}
trap cleanup EXIT

lab/down.sh >/dev/null 2>&1 || true
lab/up.sh --no-check >/dev/null 2>&1 || { echo "the lab topology did not come up" >&2; exit 1; }
for service in node_wan node_a node_a2 node_b node_e; do
    lab_stop_helpers "$service"
    lab_compose exec -T "$service" rm -rf /tmp/srv /tmp/server.log /tmp/listen.log >/dev/null 2>&1 || true
done

init_json="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" init --listen 0.0.0.0:7300 --advertise ${LAB_NET_WAN}.20 2>&1)"
TOKEN="$(printf '%s' "$init_json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["join_token"])' 2>/dev/null)"
if [ -z "$TOKEN" ]; then
    echo "server init failed" >&2
    exit 1
fi
mkdir -p "$LAB_SECRETS_DIR"
printf '%s' "$TOKEN" | lab_compose exec -T node_wan sh -c 'umask 077; cat > /lab-secrets/join.token'
lab_exec_detached node_wan sh -c "$SERVER --data $DATA run >/tmp/server.log 2>&1"
for _ in $(seq 1 120); do
    lab_check node_wan test -S "$DATA/admin.sock" && break
    sleep 0.5
done
lab_check node_wan test -S "$DATA/admin.sock" || { echo "the admin socket never appeared" >&2; exit 1; }
lab_wait_for_text node_wan /tmp/server.log "embedded relay listening" 30 >/dev/null || { echo "the embedded relay did not start" >&2; exit 1; }

# Listener on node_a (direct path from node_a2, relay path from node_e behind
# a second symmetric NAT).
lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $LISTEN --port 8000 --name api --count 400 --linger-ms 3000 >/tmp/listen.log 2>&1"
lab_wait_for_text node_a /tmp/listen.log "listening" 30 >/dev/null || { echo "the listener did not start" >&2; exit 1; }
# The relayed path needs a peer behind the other symmetric NAT, so the relayed
# conditions dial a listener on node_b instead of the direct one on node_a.
lab_exec_detached node_b sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $LISTEN --port 8000 --name apib --count 400 --linger-ms 3000 >/tmp/listen-b.log 2>&1"
lab_wait_for_text node_b /tmp/listen-b.log "listening" 30 >/dev/null || { echo "the relay-side listener did not start" >&2; exit 1; }

# Baseline echo server for the kernel TCP comparison on the same links.
lab_exec_detached node_a python3 /lab/tcp_echo.py server 8001

run_condition() {
    local path="$1" dialer="$2" target="$3" shaped="$4" name="$5" qdisc="$6" bytes="$7"
    local service
    if [ "$qdisc" != "none" ]; then
        for service in $shaped; do
            apply_netem "$service" "$qdisc"
        done
        sleep 1
    fi

    local latcheted kernel="" raw
    raw="$(lab_compose_timeout 400 exec -T "$dialer" sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $BENCH --mode measure --target $target --port 8000 --bytes $bytes --count 5 --name weak" 2>&1)"
    printf '%s\n' "$raw" >"$RESULTS/raw-$path-$name.log"
    latcheted="$(printf '%s' "$raw" | grep -F '"event":"measure"' | tail -1)"
    # The plain TCP baseline runs on the same shaped links as the direct
    # measurement. On the relayed path the two nodes cannot reach each other
    # without the relay at all, so there is no kernel equivalent to compare to.
    if [ "$path" = "direct" ]; then
        raw="$(lab_compose_timeout 400 exec -T "$dialer" python3 /lab/tcp_echo.py client ${LAB_NET_LAN_A}.20 8001 "$bytes" 2>&1)"
        printf '%s\n' "$raw" >"$RESULTS/raw-kernel-$path-$name.log"
        kernel="$(printf '%s' "$raw" | grep -F '"event":"baseline"' | tail -1)"
    fi

    python3 - "$path" "$name" "$qdisc" "$bytes" "$latcheted" "$kernel" >>"$RESULTS/results.jsonl" <<'PY'
import json
import sys

path, name, qdisc, payload, latcheted, kernel = sys.argv[1:7]
try:
    latchet_row = json.loads(latcheted) if latcheted.strip() else None
except ValueError:
    latchet_row = None
try:
    kernel_row = json.loads(kernel) if kernel.strip() else None
except ValueError:
    kernel_row = None
latchet_mbit = latchet_row.get("mbit_per_sec") if latchet_row else None
kernel_mbit = kernel_row.get("mbit_per_sec") if kernel_row else None
ratio = None
if latchet_mbit is not None and kernel_mbit:
    ratio = latchet_mbit / kernel_mbit
print(json.dumps({
    "path": path,
    "condition": name,
    "netem": qdisc,
    "payload_bytes": int(payload),
    "latchet_path": latchet_row.get("path_at_first_byte") if latchet_row else None,
    "latchet_mbit": round(latchet_mbit, 2) if latchet_mbit is not None else None,
    "latchet_first_byte_ms": latchet_row.get("first_dial_ms") if latchet_row else None,
    "latchet_rtt_ms": latchet_row.get("path_rtt_ms") if latchet_row else None,
    "latchet_connected": latchet_row is not None and latchet_row.get("received_bytes", 0) == int(payload),
    "kernel_tcp_mbit": round(kernel_mbit, 2) if kernel_mbit is not None else None,
    "latchet_share_of_kernel_tcp": round(ratio, 3) if ratio is not None else None,
}, separators=(",", ":")))
PY

    for service in $shaped; do
        clear_netem "$service"
    done
    sleep 1
}

# Unshaped measurement first: it is the baseline for the RTT quality check and
# shows what the same code does without traffic control.
echo "weaknet: direct clean"
run_condition direct node_a2 api "node_a node_a2" clean none 2097152
echo "weaknet: relay clean"
run_condition relay node_e apib "node_b node_e" clean none 2097152

for spec in "loss2-delay50|loss 2% delay 50ms|2097152" \
            "loss5-delay200|loss 5% delay 200ms|262144" \
            "reorder|delay 20ms reorder 25% 50%|2097152" \
            "bandwidth10|rate 10mbit|8388608"; do
    name="${spec%%|*}"
    rest="${spec#*|}"
    qdisc="${rest%%|*}"
    bytes="${rest#*|}"
    echo "weaknet: direct $name"
    run_condition direct node_a2 api "node_a node_a2" "$name" "$qdisc" "$bytes"
    echo "weaknet: relay $name"
    run_condition relay node_e apib "node_b node_e" "$name" "$qdisc" "$bytes"
done

python3 - "$RESULTS/results.jsonl" "$OUT/weaknet.json" <<'PY'
import json
import math
import sys

rows = [json.loads(line) for line in open(sys.argv[1]) if line.strip()]
direct = [row for row in rows if row["path"] == "direct"]
checks = []

def row_for(path, condition):
    for row in rows:
        if row["path"] == path and row["condition"] == condition:
            return row
    return None

# The primary shaped-direct condition keeps its own gate.
shaped = row_for("direct", "loss2-delay50")
share = shaped.get("latchet_share_of_kernel_tcp") if shaped else None
checks.append({
    "name": "direct_2pct_loss_50ms_share_of_kernel_tcp",
    "goal": ">= 0.70",
    "measured": share,
    "met": share is not None and share >= 0.70,
})

# The composite index: geometric mean of the capped goodput share over the
# four shaped direct conditions.
ratios = []
for condition in ("loss2-delay50", "loss5-delay200", "reorder", "bandwidth10"):
    row = row_for("direct", condition)
    value = row.get("latchet_share_of_kernel_tcp") if row else None
    if value is not None:
        ratios.append(min(1.0, value))
index = math.exp(sum(math.log(value) for value in ratios) / len(ratios)) if ratios else None
checks.append({
    "name": "weak_network_resilience_index",
    "goal": ">= 0.70 (geometric mean of min(1, latchet/kernel TCP) over the four shaped direct conditions)",
    "measured": round(index, 3) if index is not None else None,
    "met": index is not None and index >= 0.70,
})

# Every shaped connection must complete; a fast average with one collapsed
# condition is not resilience.
survived = all(row["latchet_connected"] for row in rows if row["condition"] != "clean")
checks.append({
    "name": "all_shaped_connections_survive",
    "goal": "every shaped condition connects and transfers the payload",
    "measured": survived,
    "met": survived,
})

# RTT quality: queueing under loss and delay must not inflate the smoothed RTT
# much beyond the clean RTT plus the delay the shaper adds.
delay_ms = {"loss2-delay50": 50, "loss5-delay200": 200, "reorder": 20}
for condition, added in delay_ms.items():
    shaped_row = row_for("direct", condition)
    clean_row = row_for("direct", "clean")
    rtt = shaped_row.get("latchet_rtt_ms") if shaped_row else None
    clean = clean_row.get("latchet_rtt_ms") if clean_row else None
    ratio = None
    if rtt is not None and clean is not None:
        ratio = rtt / (clean + added)
    checks.append({
        "name": f"direct_{condition}_rtt_within_1_5x_clean_plus_delay",
        "goal": "<= 1.5",
        "measured": round(ratio, 3) if ratio is not None else None,
        "met": ratio is not None and ratio <= 1.5,
    })

for row in rows:
    if row["condition"] == "loss5-delay200":
        checks.append({
            "name": f"{row['path']}_5pct_loss_200ms_connection_survives",
            "goal": "connected and transferred the payload",
            "measured": row["latchet_connected"],
            "met": bool(row["latchet_connected"]),
        })

document = {
    "event": "weaknet",
    "rows": rows,
    "checks": checks,
    "ok": all(check["met"] for check in checks) if checks else False,
}
open(sys.argv[2], "w").write(json.dumps(document, indent=2) + "\n")
print(json.dumps({"event": "weaknet", "rows": len(rows), "checks": checks, "ok": document["ok"]}))
PY
