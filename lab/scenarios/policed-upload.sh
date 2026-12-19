#!/usr/bin/env bash
# lab: exclusive
# policed-upload: an upload through a token-bucket policer, or through our own
# relay (which limits every session the same way), settles at the policed rate
# instead of losing a third of what it sends; random loss and a shaper are not
# taken for a policer.
#
# A policer drops what exceeds its rate and never queues, so the round trip
# never grows and a sender that sizes its window from bandwidth and round trip
# keeps sending a surplus that is dropped every round. Four 10 s uploads to a
# transport probe on node_a, each impairing UDP only on one router's WAN
# egress:
#   police: node_d direct, 200 Mbit/s policer with a 4 MB burst, 20 ms;
#   relay:  node_e through the relay with its default per-session limits, 20 ms;
#   loss:   node_d direct, 1% random loss, 100 ms;
#   shaper: node_d direct, 50 Mbit/s shaper with a 312 KB queue, 100 ms.
# Checks: the police and relay uploads find the policer and lose at most
# PU_MAX_LOSS of the packets they send; the loss and shaper uploads never use
# a policed rate; the shaper's queue stays within its byte limit (the 95th
# percentile of the smoothed round trip at most 70 ms above the minimum, for a
# 51 ms queue), which holds only while the delay sits in front of the shaper.
#
# Usage: bash lab/lock.sh lab/scenarios/policed-upload.sh
# Env: PU_MAX_LOSS (default 0.10), PU_SECONDS (default 10). LAB_NODE_BIN_DIR
# points at another build of the nodes (for example one without policer
# detection, to see the police and relay checks fail).
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="policed-upload"
LISTENER=node_a
PORT=18000
MAX_LOSS="${PU_MAX_LOSS:-0.10}"
UPLOAD_SECONDS="${PU_SECONDS:-10}"
PROBE="$(lab_binary latchet-transport-probe)"
OUT="$LAB_WORK_DIR/policed-upload"
mkdir -p "$OUT"

cleanup() {
    local service
    bash "$LAB_DIR/transport-tc.sh" clear router_d wan >/dev/null 2>&1 || true
    bash "$LAB_DIR/transport-tc.sh" clear router_e wan >/dev/null 2>&1 || true
    for service in node_wan node_a node_d node_e; do
        lab_stop_helpers "$service"
        lab_compose exec -T "$service" sh -c "pkill -f '[l]atchet-transport-probe' >/dev/null 2>&1 || true" >/dev/null 2>&1 || true
    done
}
trap cleanup EXIT

lab/down.sh >/dev/null 2>&1 || true
lab/up.sh --no-check >/dev/null 2>&1
if ! lab_network_init; then
    lab_result "$SCENARIO" false "server init failed"
    exit 1
fi
if ! lab_server_start; then
    lab_result "$SCENARIO" false "the control plane did not start"
    exit 1
fi

lab_exec_detached "$LISTENER" sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $PROBE --mode listen --port $PORT --name probe-dst >/tmp/probe-listen.log 2>&1"
if ! lab_wait_for_text "$LISTENER" /tmp/probe-listen.log '"listening"' 30; then
    lab_result "$SCENARIO" false "the listener did not start"
    exit 1
fi

ok=true
detail=""

# One upload; prints the probe's result record.
upload() { # LABEL DIALER TRANSPORT
    local raw
    raw="$(lab_compose_timeout 120 exec -T "$2" sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $PROBE --mode probe --target probe-dst --port $PORT --name pu-$1 --transport $3 --direction upload --seconds $UPLOAD_SECONDS --max-bytes 1073741824 --sample-ms 200 --ping-count 5 --post-ping-count 3 --network-label lab-$SCENARIO --host-label $2 --cycle-id $SCENARIO-$1" 2>&1)"
    printf '%s\n' "$raw" >"$OUT/$1.log"
    printf '%s\n' "$raw" | grep -F '"schema":"latchet-transport-probe/v1"' | tail -1
}

# Judges one record; prints "pass|detail".
judge() { # LABEL EXPECT_POLICED QUEUE_LIMIT_MS RECORD
    python3 - "$1" "$2" "$3" "$MAX_LOSS" "$4" <<'PY'
import json, sys
label, expect_policed, queue_limit, max_loss, raw = sys.argv[1:6]
try:
    r = json.loads(raw)
except ValueError:
    print(f"false|{label}:no-result")
    sys.exit()
q = r.get("quic_summary") or {}
loss = q.get("loss_rate")
policed = q.get("policed_samples") or 0
end_path = r.get("end_path") or ""
problems = []
if r.get("ok") is not True:
    problems.append("failed")
if r.get("expected_path_matched") is not True:
    problems.append("wrong-path")
if expect_policed == "yes":
    if policed == 0:
        problems.append("policer-not-found")
    if loss is None or loss > float(max_loss):
        problems.append("loss-above-limit")
elif policed != 0:
    problems.append("taken-for-policer")
queue = None
if q.get("rtt_smoothed_p95_ms") is not None and q.get("rtt_min_ms") is not None:
    queue = q["rtt_smoothed_p95_ms"] - q["rtt_min_ms"]
if queue_limit != "-" and (queue is None or queue > float(queue_limit)):
    problems.append("queue-above-limit")
fmt = lambda v, f: "-" if v is None else f.format(v)
detail = (f"{label}:goodput={fmt(r.get('app_goodput_mbps'), '{:.1f}')}Mbit/s,"
          f"loss={fmt(None if loss is None else loss * 100, '{:.1f}')}%,"
          f"policed_samples={policed},policed_from_ms={q.get('policed_first_ms')},"
          f"policed_mbps={fmt(q.get('policed_last_mbps'), '{:.1f}')},"
          f"queue_p95_ms={fmt(queue, '{:.1f}')},path={end_path}")
if problems:
    detail += ",FAIL=" + "+".join(problems)
print(("true" if not problems else "false") + "|" + detail)
PY
}

run_phase() { # LABEL ROUTER PROFILE DIALER TRANSPORT EXPECT_POLICED QUEUE_LIMIT_MS
    local label="$1" router="$2" profile="$3" dialer="$4" transport="$5" result verdict
    if ! bash "$LAB_DIR/transport-tc.sh" apply "$router" "$profile" wan >/dev/null; then
        ok=false
        detail="${detail}${label}:could-not-impair;"
        return
    fi
    result="$(judge "$label" "$6" "$7" "$(upload "$label" "$dialer" "$transport")")"
    lab_compose exec -T "$router" tc -s qdisc show >"$OUT/$label-tc.txt" 2>&1 || true
    bash "$LAB_DIR/transport-tc.sh" clear "$router" wan >/dev/null 2>&1 || true
    verdict="${result%%|*}"
    detail="${detail}${result#*|};"
    [ "$verdict" = true ] || ok=false
}

run_phase police router_d udp-police:200mbit:4mb:20ms node_d direct-udp yes -
run_phase relay router_e congestion-good:20ms node_e relay-udp yes -
run_phase loss router_d fixed-loss:1%:100ms node_d direct-udp no -
# 312 KB at 50 Mbit/s is 51 ms of queue.
run_phase shaper router_d udp-ratelimit:50mbit:32kb:312kb:100ms node_d direct-udp no 70

lab_result "$SCENARIO" "$ok" "${detail}max_loss=${MAX_LOSS}"
[ "$ok" = true ]
