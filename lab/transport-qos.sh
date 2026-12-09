#!/usr/bin/env bash
# Lab replay verification for UDP-only tc shaping (fixed loss, rate limit,
# burst loss, and periodic congestion) vs unshaped TCP fallback using
# latchet-transport-probe on isolated router containers.
#
# Usage:
#   LAB_SLOT=8 lab/lock.sh bash lab/transport-qos.sh
set -euo pipefail

source "$(dirname "$0")/lib.sh"

TARGET_DIR="/latchet-target/x86_64-unknown-linux-gnu/release"
SERVER="$TARGET_DIR/latchet-server"
PROBE_BIN="$TARGET_DIR/latchet-transport-probe"
DATA="/tmp/srv"
OUT="${LAB_WORK_DIR}/transport-qos"
mkdir -p "$OUT"
RESULTS="$OUT/results.jsonl"
CURVE_LOG="$OUT/periodic-curve.jsonl"
: >"$RESULTS"
: >"$CURVE_LOG"

NODES="node_wan node_a node_d node_e"
ROUTERS="router_a router_d router_e"

cleanup() {
    for r in $ROUTERS; do
        bash "$LAB_DIR/transport-tc.sh" clear "$r" both >/dev/null 2>&1 || true
    done
    for svc in $NODES; do
        lab_stop_helpers "$svc"
        lab_compose exec -T "$svc" sh -c "pkill -9 -f '[l]atchet-transport-probe' >/dev/null 2>&1 || true" || true
    done
}
trap cleanup EXIT

lab/down.sh >/dev/null 2>&1 || true
lab/up.sh --no-check >/dev/null 2>&1
for svc in $NODES; do
    lab_stop_helpers "$svc"
    lab_compose exec -T "$svc" rm -rf /tmp/srv /tmp/server.log /tmp/probe-listen.log >/dev/null 2>&1 || true
done

init_json="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" init --listen 0.0.0.0:7300 --advertise "${LAB_NET_WAN}.20" --relay-bytes-per-second 104857600 --relay-packets-per-second 200000 2>&1)"
TOKEN="$(printf '%s' "$init_json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["join_token"])')"
mkdir -p "$LAB_SECRETS_DIR"
printf '%s' "$TOKEN" | lab_compose exec -T node_wan sh -c 'umask 077; cat > /lab-secrets/join.token'
lab_exec_detached node_wan sh -c "$SERVER --data $DATA run >/tmp/server.log 2>&1"
for _ in $(seq 1 120); do
    lab_check node_wan test -S "$DATA/admin.sock" && break
    sleep 0.5
done
lab_wait_for_text node_wan /tmp/server.log "embedded relay listening" 30

# Listener on node_a (port-preserving NAT: allows direct UDP from node_d, plus relay UDP/TCP via node_wan).
lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $PROBE_BIN --mode listen --port 18000 --name probe-dst >/tmp/probe-listen.log 2>&1"
lab_wait_for_text node_a /tmp/probe-listen.log '"listening"' 30

run_probe() {
    local profile="$1" dialer="$2" transport="$3" direction="$4" seconds="$5" max_bytes="$6" cycle="$7"
    local raw line
    raw="$(lab_compose_timeout 180 exec -T "$dialer" sh -c \
        "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $PROBE_BIN --mode probe --target probe-dst --port 18000 --transport $transport --direction $direction --seconds $seconds --max-bytes $max_bytes --sample-ms 200 --ping-count 10 --post-ping-count 5 --network-label lab-${profile} --host-label $dialer --cycle-id $cycle" 2>&1 || true)"
    line="$(printf '%s\n' "$raw" | grep -F '"schema":"latchet-transport-probe/v1"' | tail -1 || true)"
    if [ -z "$line" ]; then
        printf '{"schema":"latchet-transport-probe/v1","ok":false,"network":"lab-%s","requested_transport":"%s","error":{"code":"no_output","message":"probe produced no JSON"}}\n' \
            "$profile" "$transport" >>"$RESULTS"
        return 1
    fi
    printf '%s\n' "$line" >>"$RESULTS"
}

run_pair() {
    local profile="$1" router="$2" tc_spec="$3" dialer="$4" direct_ok="${5:-0}"
    echo "=== profile=$profile router=$router tc=$tc_spec dialer=$dialer ==="
    if [ "$tc_spec" = "clean" ]; then
        bash "$LAB_DIR/transport-tc.sh" clear "$router" both
    else
        bash "$LAB_DIR/transport-tc.sh" apply "$router" "$tc_spec" both
    fi
    sleep 1
    local cyc="lab-${profile}"
    if [ "$direct_ok" = "1" ]; then
        run_probe "$profile" "$dialer" direct-udp upload 4 16777216 "$cyc"
    fi
    run_probe "$profile" "$dialer" relay-udp upload 4 16777216 "$cyc"
    run_probe "$profile" "$dialer" relay-tcp upload 4 16777216 "$cyc"
    bash "$LAB_DIR/transport-tc.sh" status "$router" >"$OUT/tc-${profile}.txt" 2>&1 || true
    bash "$LAB_DIR/transport-tc.sh" clear "$router" both
}

# 1. Clean baseline (direct UDP on node_d -> node_a, relay UDP & relay TCP on node_e -> node_a)
run_pair "clean-direct" router_d "clean" node_d 1
run_pair "clean-relay" router_e "clean" node_e 0

# 2. Fixed UDP-only 5% loss + 20ms delay on router_e -> node_e relay-udp degrades while relay-tcp stays 0% UDP-loss & fast
run_pair "fixed-loss-5pct" router_e "fixed-loss:5%:20ms" node_e 0

# 3. UDP-only rate limit (2 Mbit/s) on router_e (and router_d for direct UDP comparison)
run_pair "udp-ratelimit-2mbit-relay" router_e "udp-ratelimit:2mbit:16kb:100kb:20ms" node_e 0
run_pair "udp-ratelimit-2mbit-direct" router_d "udp-ratelimit:2mbit:16kb:100kb:20ms" node_d 1

# 4. Gilbert-Elliot burst loss on UDP only (2% enter bad, 25% recover => ~4 packet bursts)
run_pair "burst-loss" router_e "burst-loss:2%:25%:20ms" node_e 0

# 5. Periodic congestion replay curve (12s good / 12s bad x 2 cycles:
#    cycle 1 compares UDP vs TCP in clean vs bad phases; cycle 2 captures one
#    continuous 22s UDP transfer crossing good -> bad -> clean recovery).
echo "=== profile=periodic-congestion (12s good / 12s bad x 2 cycles) ==="
bash "$LAB_DIR/transport-tc.sh" schedule router_e --side both --good-secs 12 --bad-secs 12 --cycles 2 \
    --good-profile "congestion-good:20ms" --bad-profile "congestion-bad:1mbit:3%:60ms:15ms" \
    --log "$CURVE_LOG" >"$OUT/schedule.log" 2>&1 &
sched_pid=$!

wait_phase() {
    local needle="$1"
    for _ in $(seq 1 150); do
        if grep -qF "$needle" "$CURVE_LOG" 2>/dev/null; then
            return 0
        fi
        sleep 0.2
    done
    echo "timed out waiting for schedule phase: $needle" >&2
    return 1
}

wait_phase '"cycle":1,"phase":"good"'
run_probe "periodic-phase1-good" node_e relay-udp upload 4 16777216 "periodic-1"
run_probe "periodic-phase1-good-tcp" node_e relay-tcp upload 3 16777216 "periodic-1"
wait_phase '"cycle":1,"phase":"bad"'
run_probe "periodic-phase1-bad" node_e relay-udp upload 4 16777216 "periodic-2"
run_probe "periodic-phase1-bad-tcp" node_e relay-tcp upload 3 16777216 "periodic-2"
wait_phase '"cycle":2,"phase":"good"'
sleep 4
run_probe "periodic-transition" node_e relay-udp upload 22 536870912 "periodic-transition"
wait "$sched_pid" || true

# Summarize & verify UDP-only shaping isolated TCP fallback cleanly
python3 - "$RESULTS" "$OUT/summary.json" <<'PY'
import json
import sys

rows = [json.loads(line) for line in open(sys.argv[1]) if line.strip()]
summary = []
for r in rows:
    q = r.get("quic_summary") or {}
    summary.append({
        "network": r.get("network"),
        "transport": r.get("requested_transport"),
        "start_path": r.get("start_path"),
        "end_path": r.get("end_path"),
        "matched": r.get("expected_path_matched"),
        "ok": r.get("ok"),
        "app_goodput_mbps": round(r.get("app_goodput_mbps", 0.0), 3),
        "quic_delivery_mbps": round(q.get("quic_delivery_mbps", 0.0), 3) if q else None,
        "loss_rate": round(q["loss_rate"], 5) if q and q.get("loss_rate") is not None else None,
        "rtt_min_ms": round(q.get("rtt_min_ms", 0.0), 2) if q else None,
        "rtt_smoothed_p50_ms": round(q["rtt_smoothed_p50_ms"], 2) if q and q.get("rtt_smoothed_p50_ms") is not None else (
            round(q["rtt_smoothed_end_ms"], 2) if q and q.get("rtt_smoothed_end_ms") is not None else None
        ),
        "rtt_jitter_p50_ms": round(q["rtt_jitter_p50_ms"], 2) if q and q.get("rtt_jitter_p50_ms") is not None else (
            round(q["rtt_jitter_end_ms"], 2) if q and q.get("rtt_jitter_end_ms") is not None else None
        ),
        "bytes_in_flight_max": q.get("bytes_in_flight_max") if q else None,
        "samples": len(r.get("samples", [])),
    })

with open(sys.argv[2], "w") as f:
    json.dump({"runs": summary}, f, indent=2)

for s in summary:
    print(json.dumps(s))

ok_all = all(s["ok"] and s["matched"] for s in summary)
by_key = {(s["network"], s["transport"]): s for s in summary}

clean_rel = by_key.get(("lab-clean-relay", "relay-udp"))
rl_udp = by_key.get(("lab-udp-ratelimit-2mbit-relay", "relay-udp"))
rl_tcp = by_key.get(("lab-udp-ratelimit-2mbit-relay", "relay-tcp"))
rl_dir = by_key.get(("lab-udp-ratelimit-2mbit-direct", "direct-udp"))
rl_dir_tcp = by_key.get(("lab-udp-ratelimit-2mbit-direct", "relay-tcp"))
fl_udp = by_key.get(("lab-fixed-loss-5pct", "relay-udp"))
fl_tcp = by_key.get(("lab-fixed-loss-5pct", "relay-tcp"))
burst_udp = by_key.get(("lab-burst-loss", "relay-udp"))
burst_tcp = by_key.get(("lab-burst-loss", "relay-tcp"))
per_good = by_key.get(("lab-periodic-phase1-good", "relay-udp"))
per_bad = by_key.get(("lab-periodic-phase1-bad", "relay-udp"))
per_bad_tcp = by_key.get(("lab-periodic-phase1-bad-tcp", "relay-tcp"))

assert ok_all, f"some probe failed or mismatched path: {summary}"
assert clean_rel and clean_rel["app_goodput_mbps"] >= 100.0, f"clean relay too slow: {clean_rel}"
assert rl_udp and rl_udp["app_goodput_mbps"] <= 2.5, f"UDP relay rate limit not effective: {rl_udp}"
assert rl_tcp and rl_tcp["app_goodput_mbps"] > rl_udp["app_goodput_mbps"] * 10.0, f"TCP fallback should bypass UDP shaper: udp={rl_udp} tcp={rl_tcp}"
assert rl_dir and rl_dir["app_goodput_mbps"] <= 2.5, f"UDP direct rate limit not effective: {rl_dir}"
assert rl_dir_tcp and rl_dir_tcp["app_goodput_mbps"] > rl_dir["app_goodput_mbps"] * 10.0, f"TCP fallback should bypass direct UDP shaper: udp={rl_dir} tcp={rl_dir_tcp}"
assert fl_udp and fl_udp["loss_rate"] and fl_udp["loss_rate"] >= 0.05 and fl_udp["rtt_min_ms"] >= 18.0, f"fixed loss UDP did not see expected loss/delay: {fl_udp}"
assert fl_tcp and fl_tcp["rtt_min_ms"] <= 5.0 and (fl_tcp["loss_rate"] or 0.0) < 0.02, f"fixed loss TCP saw unexpected UDP impairment: {fl_tcp}"
assert burst_udp and burst_udp["loss_rate"] and burst_udp["loss_rate"] >= 0.05 and burst_udp["rtt_min_ms"] >= 18.0, f"burst loss UDP did not see expected impairment: {burst_udp}"
assert burst_tcp and burst_tcp["rtt_min_ms"] <= 5.0 and (burst_tcp["loss_rate"] or 0.0) < 0.02, f"burst loss TCP saw unexpected UDP impairment: {burst_tcp}"
assert per_good and per_bad and per_bad["app_goodput_mbps"] <= 10.0 and per_good["app_goodput_mbps"] > per_bad["app_goodput_mbps"] * 5.0, f"periodic bad phase did not throttle UDP: good={per_good} bad={per_bad}"
assert per_bad_tcp and per_bad_tcp["app_goodput_mbps"] >= 50.0, f"periodic bad phase TCP degraded unexpectedly: {per_bad_tcp}"
print("TRANSPORT_QOS_VERIFIED: OK")
PY
