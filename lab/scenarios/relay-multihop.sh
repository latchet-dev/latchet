#!/usr/bin/env bash
# lab: exclusive
# relay-multihop: exercise 3-relay multihop forwarding over real tc-shaped links
# and mid-stream relay failover without dropping an active stream.
#
# Topology on WAN:
#   - Relay A on node_a (behind port-preserving NAT)
#   - Relay B on node_standby (direct on WAN)
#   - Relay C on node_d (behind port-preserving NAT)
#   - Dialer on node_b (behind symmetric NAT, close to Relay A)
#   - Listener on node_e (behind symmetric NAT, close to Relay C)
#   - Control plane (latchet-evil-server) on node_wan
#
# Direct paths to the distant region (node_b <-> Relay C, node_e <-> Relay A,
# Relay A <-> Relay C) are shaped with tc netem (+160 ms RTT, ~5% loss), while
# links via Relay B remain healthy so multihop reduces measured p50 RTT by >30%.
# Killing Relay B mid-stream verifies bounded fallback (<= 5 s) with SHA-256
# stream integrity intact, followed by hot-reload rejection of invalid tables.
#
# Usage: bash lab/lock.sh bash lab/scenarios/relay-multihop.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

if [ "${LAB_LOCK_HELD:-0}" != 1 ]; then
    exec bash "$LAB_DIR/lock.sh" bash "$0" "$@"
fi

SCENARIO="relay-multihop"
RELAY="$(lab_binary latchet-relay)"
SERVER="$(lab_binary latchet-evil-server)"
LISTEN="$(lab_binary node-listen)"
DIAL="$(lab_binary node-dial)"
BENCH="$(lab_binary node-bench)"

WAN="${LAB_NET_WAN}"
RELAY_A_WAN="${WAN}.10"
RELAY_A_PORT=7301
RELAY_B_WAN="${WAN}.21"
RELAY_B_PORT=7302
RELAY_C_WAN="${WAN}.13"
RELAY_C_PORT=7303
CONTROL_WAN="${WAN}.20"
CONTROL_PORT=7400

NODES="node_wan node_a node_standby node_d node_b node_e"
ROUTERS="router_a router_b router_d router_e"
detail=""
ok=true
fixture_dir=""

mark() {
    local name="$1" passed="$2" info="${3:-}"
    if [ "$passed" = true ]; then
        if [ -n "$info" ]; then
            detail="${detail}${name}:ok(${info});"
        else
            detail="${detail}${name}:ok;"
        fi
    else
        if [ -n "$info" ]; then
            detail="${detail}${name}:FAIL(${info});"
        else
            detail="${detail}${name}:FAIL;"
        fi
        ok=false
    fi
}

fail_fatal() {
    local svc
    for svc in node_wan node_b node_e; do
        lab_exec "$svc" sh -c 'for f in /tmp/mh-*.out /tmp/mh-*.log; do [ -f "$f" ] && { echo "--- '"$svc"':$f ---"; tail -30 "$f"; }; done' >&2 || true
    done
    lab_result "$SCENARIO" false "$1"
    exit 1
}

clear_router_tc() {
    local router="$1" iface
    for iface in $(lab_compose exec -T "$router" sh -c "ip -o link show | awk -F: '{print \$2}' | sed 's/@.*//' | grep -v '^ lo$'" 2>/dev/null | tr -d '\r'); do
        lab_compose exec -T "$router" tc qdisc del dev "$iface" root >/dev/null 2>&1 || true
    done
}

# Shape selected peer IPv4 addresses on a router without disturbing control
# plane traffic or unshaped relay paths: priomap sends unmatched TOS values
# to band 1:1 (unshaped pfifo).
apply_router_tc() { # ROUTER IFACE_PREFIX NETEM_1_2 DST_MATCH_1_2 [NETEM_1_3 DST_MATCH_1_3]
    local router="$1" prefix="$2" netem2="$3" match2="$4"
    local netem3="${5:-}" match3="${6:-}"
    local wan_if lan_if
    wan_if="$(lab_iface_for_addr "$router" "${WAN}.")"
    lan_if="$(lab_iface_for_addr "$router" "$prefix")"
    [ -n "$wan_if" ] && [ -n "$lan_if" ] || fail_fatal "missing interfaces on $router"

    lab_exec "$router" sh -ec '
        wan_if="$1"; lan_if="$2"; netem2="$3"; match2="$4"; netem3="$5"; match3="$6"
        for dev in "$wan_if" "$lan_if"; do
            tc qdisc del dev "$dev" root >/dev/null 2>&1 || true
            tc qdisc add dev "$dev" root handle 1: prio bands 3 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
            tc qdisc add dev "$dev" parent 1:1 handle 10: pfifo
            eval "tc qdisc add dev \"$dev\" parent 1:2 handle 20: netem $netem2"
            if [ -n "$netem3" ]; then
                eval "tc qdisc add dev \"$dev\" parent 1:3 handle 30: netem $netem3"
            else
                tc qdisc add dev "$dev" parent 1:3 handle 30: pfifo
            fi
        done
        tc filter add dev "$wan_if" protocol ip parent 1:0 prio 1 u32 match ip dst "$match2" flowid 1:2
        tc filter add dev "$lan_if" protocol ip parent 1:0 prio 1 u32 match ip src "$match2" flowid 1:2
        if [ -n "$match3" ]; then
            tc filter add dev "$wan_if" protocol ip parent 1:0 prio 1 u32 match ip dst "$match3" flowid 1:3
            tc filter add dev "$lan_if" protocol ip parent 1:0 prio 1 u32 match ip src "$match3" flowid 1:3
        fi
    ' sh "$wan_if" "$lan_if" "$netem2" "$match2" "$netem3" "$match3" || fail_fatal "failed to configure tc on $router"
}

query_relay_stats() { # SERVICE SOCK_PATH
    local service="$1" sock="$2"
    lab_compose exec -T "$service" python3 - "$sock" <<'PY'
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
print(b"".join(chunks).decode("utf-8"))
PY
}

cleanup() {
    local service router
    for router in $ROUTERS; do
        clear_router_tc "$router"
    done
    for service in $NODES; do
        lab_stop_helpers "$service"
        lab_compose exec -T "$service" sh -c "pkill -9 -f '[l]atchet-evil-server' >/dev/null 2>&1; pkill -9 -f '[n]ode-bench' >/dev/null 2>&1; rm -rf /tmp/mh-* ; true" >/dev/null 2>&1 || true
    done
    if [ -n "$fixture_dir" ]; then
        rm -rf "$fixture_dir" >/dev/null 2>&1 || true
    fi
}
trap cleanup EXIT

mkdir -p "$LAB_SECRETS_DIR" || fail_fatal "could not create secrets directory"
bash "$LAB_DIR/down.sh" >/dev/null 2>&1 || true
bash "$LAB_DIR/up.sh" --no-check >/dev/null 2>&1 || fail_fatal "topology did not start"

for bin in "$RELAY" "$SERVER" "$LISTEN" "$DIAL" "$BENCH"; do
    lab_check node_wan test -x "$bin" || fail_fatal "missing lab binary $bin (run lab/build-binaries.sh)"
done

for service in $NODES; do
    lab_stop_helpers "$service"
    lab_compose exec -T "$service" rm -rf /tmp/mh-* >/dev/null 2>&1 || true
done

fixture_dir="$(mktemp -d "$LAB_SECRETS_DIR/relay-multihop-XXXXXX")" || fail_fatal "could not create fixture dir"
container_dir="/lab-secrets/$(basename "$fixture_dir")"
lab_exec node_wan sh -c 'umask 077; head -c 32 /dev/urandom > "$1"' sh "$container_dir/seed" || fail_fatal "could not write seed"
server_key="$(lab_exec node_wan "$SERVER" public-key --seed "$container_dir/seed" | tr -d '\r')" || fail_fatal "could not read server key"
lab_exec node_wan sh -c 'umask 077; "$1" token --seed "$2" --endpoint "$3" > "$4"' \
    sh "$SERVER" "$container_dir/seed" "${CONTROL_WAN}:${CONTROL_PORT}" "$container_dir/join.token" || fail_fatal "could not mint token"

# Start relays first so we capture their public keys, then sign and hot-load
# routing tables cleanly via --routing-table.
start_relay() { # SERVICE NAME PORT ADVERTISE EXTRA_SOCK RT_FILE
    local service="$1" name="$2" port="$3" adv="$4" sock="$5" rt="$6"
    lab_exec_detached "$service" sh -c 'out="$1"; log="$2"; shift 2; exec "$@" >"$out" 2>"$log"' sh \
        "/tmp/mh-relay-$name.out" "/tmp/mh-relay-$name.log" \
        "$RELAY" run --server-key "$server_key" --listen "0.0.0.0:$port" \
        --advertise "$adv" --no-tcp --key-file "/tmp/mh-relay-$name.key" \
        --stats-socket "$sock" --routing-table "$rt"
    if ! lab_wait_for_text "$service" "/tmp/mh-relay-$name.out" "relay-key:" 30; then
        lab_exec "$service" tail -20 "/tmp/mh-relay-$name.log" >&2 2>/dev/null || true
        return 1
    fi
    lab_exec "$service" awk '/^relay-key:/ { print $2; exit }' "/tmp/mh-relay-$name.out" | tr -d '\r'
}

key_a="$(start_relay node_a a "$RELAY_A_PORT" "${RELAY_A_WAN}:${RELAY_A_PORT}" /tmp/mh-relay-a.sock "$container_dir/rt-a.bin")" || fail_fatal "relay a did not start"
key_b="$(start_relay node_standby b "$RELAY_B_PORT" "${RELAY_B_WAN}:${RELAY_B_PORT}" /tmp/mh-relay-b.sock "$container_dir/rt-b.bin")" || fail_fatal "relay b did not start"
key_c="$(start_relay node_d c "$RELAY_C_PORT" "${RELAY_C_WAN}:${RELAY_C_PORT}" /tmp/mh-relay-c.sock "$container_dir/rt-c.bin")" || fail_fatal "relay c did not start"

for k in "$key_a" "$key_b" "$key_c"; do
    [[ $k =~ ^[0-9a-f]{64}$ ]] || fail_fatal "invalid relay public key: $k"
done
wire_a="${key_a:0:16}"
wire_c="${key_c:0:16}"

# Shape cross-region paths before link probes settle so stats reflect real WAN geometry.
apply_router_tc router_b "${LAB_NET_LAN_B}." "delay 80ms loss 2.5%" "${RELAY_C_WAN}/32" "delay 10ms" "${RELAY_B_WAN}/32"
apply_router_tc router_e "${LAB_NET_LAN_E}." "delay 80ms loss 2.5%" "${RELAY_A_WAN}/32" "delay 10ms" "${RELAY_B_WAN}/32"
apply_router_tc router_a "${LAB_NET_LAN_A}." "delay 40ms loss 1.25%" "${RELAY_C_WAN}/32"
apply_router_tc router_d "${LAB_NET_LAN_D}." "delay 40ms loss 1.25%" "${RELAY_A_WAN}/32"
mark tc-shaped true

# Build signed v1 routing tables for Relays A, B, and C.
exp_ts="$(python3 -c 'import time; print(int(time.time()) + 3600)')"
python3 - "$fixture_dir" "$exp_ts" \
    "$key_a" "${RELAY_A_WAN}:${RELAY_A_PORT}" \
    "$key_b" "${RELAY_B_WAN}:${RELAY_B_PORT}" \
    "$key_c" "${RELAY_C_WAN}:${RELAY_C_PORT}" <<'PY'
import json, os, sys

out_dir, exp_s, ka, aa, kb, ab, kc, ac = sys.argv[1:9]
exp = int(exp_s)

rt_a = {
    "relay": ka,
    "version": 1,
    "exp": exp,
    "neighbors": [kb, kc],
    "neighbor_links": [
        {"peer": kb, "addrs": [ab]},
        {"peer": kc, "addrs": [ac]},
    ],
    "forward": [{
        "exit": kc,
        "cp": 0,
        "service_class": "interactive",
        "share": 1000,
        "paths": [{"tag": 1, "next_hop": kb, "hops": 2, "weight": 100}],
        "backup": {"tag": 0, "next_hop": kc, "hops": 1},
    }],
}

rt_b = {
    "relay": kb,
    "version": 1,
    "exp": exp,
    "neighbors": [ka, kc],
    "neighbor_links": [
        {"peer": ka, "addrs": [aa]},
        {"peer": kc, "addrs": [ac]},
    ],
    "transit": [
        {"tag": 1, "exit": kc, "next_hop": kc},
        {"tag": 2, "exit": ka, "next_hop": ka},
    ],
}

rt_c = {
    "relay": kc,
    "version": 1,
    "exp": exp,
    "neighbors": [ka, kb],
    "neighbor_links": [
        {"peer": ka, "addrs": [aa]},
        {"peer": kb, "addrs": [ab]},
    ],
    "forward": [{
        "exit": ka,
        "cp": 0,
        "service_class": "interactive",
        "share": 1000,
        "paths": [{"tag": 2, "next_hop": kb, "hops": 2, "weight": 100}],
        "backup": {"tag": 0, "next_hop": ka, "hops": 1},
    }],
}

for name, doc in [("rt-a.json", rt_a), ("rt-b.json", rt_b), ("rt-c.json", rt_c)]:
    with open(os.path.join(out_dir, name), "w") as f:
        json.dump(doc, f, separators=(",", ":"))
PY

for role in a b c; do
    lab_exec node_wan "$SERVER" sign-routing-table \
        --seed "$container_dir/seed" \
        --input "$container_dir/rt-$role.json" \
        --output "$container_dir/rt-$role.bin.tmp" || fail_fatal "failed to sign routing table for $role"
    mv -f "$fixture_dir/rt-$role.bin.tmp" "$fixture_dir/rt-$role.bin"
done

# Wait for relays to reload signed tables and complete link handshake + MTU probe.
links_ready=false
deadline=$((SECONDS + 45))
while [ "$SECONDS" -lt "$deadline" ]; do
    ready_check="$(python3 -c '
import json, sys
for raw in sys.argv[1:]:
    doc = json.loads(raw)
    links = doc.get("links", [])
    if len(links) != 2 or any(link.get("rtt_p50_us") is None for link in links):
        sys.exit(1)
    if doc.get("multihop") is None:
        sys.exit(1)
print("READY")
' \
        "$(query_relay_stats node_a /tmp/mh-relay-a.sock 2>/dev/null || echo '{}')" \
        "$(query_relay_stats node_standby /tmp/mh-relay-b.sock 2>/dev/null || echo '{}')" \
        "$(query_relay_stats node_d /tmp/mh-relay-c.sock 2>/dev/null || echo '{}')" 2>/dev/null || true)"
    if [ "$ready_check" = "READY" ]; then
        links_ready=true
        break
    fi
    sleep 1
done
if [ "$links_ready" != true ]; then
    lab_exec node_a tail -20 /tmp/mh-relay-a.log >&2 2>/dev/null || true
    lab_exec node_standby tail -20 /tmp/mh-relay-b.log >&2 2>/dev/null || true
    lab_exec node_d tail -20 /tmp/mh-relay-c.log >&2 2>/dev/null || true
    fail_fatal "inter-relay links never became healthy"
fi
mark relay-links true

write_fixture() { # MH_BOOL (true|false)
    local mh_bool="$1"
    python3 - "$fixture_dir" "$mh_bool" \
        "$key_a" "${RELAY_A_WAN}:${RELAY_A_PORT}" \
        "$key_b" "${RELAY_B_WAN}:${RELAY_B_PORT}" \
        "$key_c" "${RELAY_C_WAN}:${RELAY_C_PORT}" \
        "$wire_a" "$wire_c" <<'PY'
import json, os, sys

out_dir, mh_s, ka, aa, kb, ab, kc, ac, wa, wc = sys.argv[1:11]
mh = mh_s == "true"
offers = []
if mh:
    offers = sorted([
        {"entry": wa, "exit": wc, "predicted_ms": 2, "share": 1000},
        {"entry": wc, "exit": wa, "predicted_ms": 2, "share": 1000},
    ], key=lambda o: (o["entry"], o["exit"]))

doc = {
    "relays": [
        {"id": "ra", "key": ka, "udp": [aa], "tcp": [], "region": "lab-a"},
        {"id": "rb", "key": kb, "udp": [ab], "tcp": [], "region": "lab-b"},
        {"id": "rc", "key": kc, "udp": [ac], "tcp": [], "region": "lab-c"},
    ],
    "offers": offers,
    "mh": mh,
    "cp": 0 if mh else None,
}
tmp = os.path.join(out_dir, "fixture.json.tmp")
dst = os.path.join(out_dir, "fixture.json")
with open(tmp, "w") as f:
    json.dump(doc, f, separators=(",", ":"))
os.replace(tmp, dst)
PY
}

# Start the control plane serving dynamic multihop fixtures.
write_fixture false
lab_exec_detached node_wan sh -c 'exec "$@" >/tmp/mh-evil-server.out 2>/tmp/mh-evil-server.log' \
    sh "$SERVER" serve --listen "0.0.0.0:${CONTROL_PORT}" --seed "$container_dir/seed" --multihop-fixture "$container_dir/fixture.json"
lab_wait_for_text node_wan /tmp/mh-evil-server.log "evil-server:" 30 || fail_fatal "control server did not start"

# --- Phase A: Single-Hop Baseline (no offers, mh=false) ------------------------
lab_exec_detached node_e sh -c '
    LATCHET_JOIN=$(cat "$1") RUST_LOG=info,latchet_core::path::multihop=debug exec "$2" --port 8000 --name api >/tmp/mh-listen-a.out 2>/tmp/mh-listen-a.log
' sh "$container_dir/join.token" "$LISTEN"
lab_wait_for_text node_e /tmp/mh-listen-a.out '"listening"' 30 || fail_fatal "phase-a listener did not start"

lab_exec_detached node_b sh -c '
    LATCHET_JOIN=$(cat "$1") RUST_LOG=info,latchet_core::path::multihop=debug exec "$2" --mode measure --target api --port 8000 --bytes 262144 --count 25 --name bench-a --ready-file /tmp/mh-ready-a --go-file /tmp/mh-go-a >/tmp/mh-bench-a.out 2>/tmp/mh-bench-a.log
' sh "$container_dir/join.token" "$BENCH"

ready_a=false
for _ in $(seq 1 60); do
    if lab_check node_b test -f /tmp/mh-ready-a; then
        ready_a=true
        break
    fi
    sleep 0.5
done
[ "$ready_a" = true ] || fail_fatal "phase-a bench never became ready"
sleep 2
lab_exec node_b touch /tmp/mh-go-a

bench_a_ok=false
for _ in $(seq 1 120); do
    if lab_compose exec -T node_b grep -qF '"event":"measure"' /tmp/mh-bench-a.out 2>/dev/null; then
        bench_a_ok=true
        break
    fi
    sleep 0.5
done
[ "$bench_a_ok" = true ] || {
    lab_exec node_b tail -20 /tmp/mh-bench-a.out /tmp/mh-bench-a.log >&2 2>/dev/null || true
    fail_fatal "phase-a single-hop measurement did not complete"
}
single_row="$(lab_exec node_b grep -F '"event":"measure"' /tmp/mh-bench-a.out | tail -1 | tr -d '\r')"
read -r single_ping_p50 single_stream_p50 single_rx <<<"$(python3 -c '
import json, sys
d = json.loads(sys.argv[1])
print(d["ping_rtt_ms"]["p50"], d["stream_rtt_ms"]["p50"], d["received_bytes"])
' "$single_row")"

stats_a_phase1="$(query_relay_stats node_a /tmp/mh-relay-a.sock)"
stats_b_phase1="$(query_relay_stats node_standby /tmp/mh-relay-b.sock)"
stats_c_phase1="$(query_relay_stats node_d /tmp/mh-relay-c.sock)"
phase1_mh_zero="$(python3 -c '
import json, sys
for raw in sys.argv[1:]:
    mh = json.loads(raw).get("multihop") or {}
    if mh.get("entry_packets", 0) != 0 or mh.get("transit_packets", 0) != 0 or mh.get("exit_packets", 0) != 0:
        print("NONZERO")
        sys.exit(0)
print("ZERO")
' "$stats_a_phase1" "$stats_b_phase1" "$stats_c_phase1")"
if [ "$single_rx" -eq 262144 ] && [ "$single_ping_p50" -ge 100 ] && [ "$phase1_mh_zero" = "ZERO" ]; then
    mark single-hop-baseline true "ping_p50=${single_ping_p50}ms,stream_p50=${single_stream_p50}ms"
else
    mark single-hop-baseline false "rx=${single_rx},ping_p50=${single_ping_p50}ms,mh=${phase1_mh_zero}"
fi
lab_stop_helpers node_e
sleep 1

# --- Phase B: Multihop Active (offers enabled, mh=true) ------------------------
write_fixture true
sleep 1
lab_exec_detached node_e sh -c '
    LATCHET_JOIN=$(cat "$1") RUST_LOG=debug exec "$2" --port 8000 --name api >/tmp/mh-listen-b.out 2>/tmp/mh-listen-b.log
' sh "$container_dir/join.token" "$LISTEN"
lab_wait_for_text node_e /tmp/mh-listen-b.out '"listening"' 30 || fail_fatal "phase-b listener did not start"

lab_exec_detached node_b sh -c '
    LATCHET_JOIN=$(cat "$1") RUST_LOG=debug exec "$2" --mode measure --target api --port 8000 --bytes 262144 --count 25 --name bench-b --ready-file /tmp/mh-ready-b --go-file /tmp/mh-go-b >/tmp/mh-bench-b.out 2>/tmp/mh-bench-b.log
' sh "$container_dir/join.token" "$BENCH"

ready_b=false
for _ in $(seq 1 60); do
    if lab_check node_b test -f /tmp/mh-ready-b; then
        ready_b=true
        break
    fi
    sleep 0.5
done
[ "$ready_b" = true ] || fail_fatal "phase-b bench never became ready"

# Wait for both endpoints to settle on home relays and activate A->B->C multihop.
lab_wait_for_text node_b /tmp/mh-bench-b.log "entered multihop route" 15 || fail_fatal "bench-b never entered multihop"
lab_wait_for_text node_e /tmp/mh-listen-b.log "entered multihop route" 15 || fail_fatal "listener never entered multihop"
lab_exec node_b touch /tmp/mh-go-b

bench_b_ok=false
for _ in $(seq 1 120); do
    if lab_compose exec -T node_b grep -qF '"event":"measure"' /tmp/mh-bench-b.out 2>/dev/null; then
        bench_b_ok=true
        break
    fi
    sleep 0.5
done
[ "$bench_b_ok" = true ] || {
    lab_exec node_b tail -20 /tmp/mh-bench-b.out /tmp/mh-bench-b.log >&2 2>/dev/null || true
    fail_fatal "phase-b multihop measurement did not complete"
}
mh_row="$(lab_exec node_b grep -F '"event":"measure"' /tmp/mh-bench-b.out | tail -1 | tr -d '\r')"
read -r mh_ping_p50 mh_stream_p50 mh_rx <<<"$(python3 -c '
import json, sys
d = json.loads(sys.argv[1])
print(d["ping_rtt_ms"]["p50"], d["stream_rtt_ms"]["p50"], d["received_bytes"])
' "$mh_row")"

stats_a_phase2="$(query_relay_stats node_a /tmp/mh-relay-a.sock)"
stats_b_phase2="$(query_relay_stats node_standby /tmp/mh-relay-b.sock)"
stats_c_phase2="$(query_relay_stats node_d /tmp/mh-relay-c.sock)"
read -r a_entry b_transit c_exit <<<"$(python3 -c '
import json, sys
a = json.loads(sys.argv[1])["multihop"]["entry_packets"]
b = json.loads(sys.argv[2])["multihop"]["transit_packets"]
c = json.loads(sys.argv[3])["multihop"]["exit_packets"]
print(a, b, c)
' "$stats_a_phase2" "$stats_b_phase2" "$stats_c_phase2")"

if [ "$mh_rx" -eq 262144 ] && [ "$a_entry" -gt 0 ] && [ "$b_transit" -gt 0 ] && [ "$c_exit" -gt 0 ]; then
    mark multihop-transit true "entry=${a_entry},transit=${b_transit},exit=${c_exit}"
else
    mark multihop-transit false "rx=${mh_rx},entry=${a_entry},transit=${b_transit},exit=${c_exit}"
fi

# Gate: multihop RTT p50 must beat single-hop RTT p50 by at least 30%.
ping_reduction="$(python3 -c '
import sys
s, m = int(sys.argv[1]), int(sys.argv[2])
pct = (s - m) * 100.0 / s if s > 0 else 0.0
ok = (s > 0) and (m * 10 <= s * 7)
print(f"{1 if ok else 0} {pct:.1f}")
' "$single_ping_p50" "$mh_ping_p50")"
ping_pass="${ping_reduction%% *}"
ping_pct="${ping_reduction#* }"

stream_reduction="$(python3 -c '
import sys
s, m = int(sys.argv[1]), int(sys.argv[2])
pct = (s - m) * 100.0 / s if s > 0 else 0.0
ok = (s > 0) and (m * 10 <= s * 7)
print(f"{1 if ok else 0} {pct:.1f}")
' "$single_stream_p50" "$mh_stream_p50")"
stream_pass="${stream_reduction%% *}"
stream_pct="${stream_reduction#* }"

if [ "$ping_pass" = "1" ] && [ "$stream_pass" = "1" ]; then
    mark rtt-reduction true "ping=${mh_ping_p50}ms(${ping_pct}%),stream=${mh_stream_p50}ms(${stream_pct}%)"
else
    mark rtt-reduction false "single_ping=${single_ping_p50},mh_ping=${mh_ping_p50}(${ping_pct}%),single_stream=${single_stream_p50},mh_stream=${mh_stream_p50}(${stream_pct}%)"
fi

lab_stop_helpers node_e
sleep 1

# --- Phase C: Mid-Stream Kill of Relay B + Bounded Failover <= 5 s ------------
lab_exec_detached node_e sh -c '
    LATCHET_JOIN=$(cat "$1") RUST_LOG=info,latchet_core::path::multihop=debug exec "$2" --port 8000 --name api >/tmp/mh-listen-c.out 2>/tmp/mh-listen-c.log
' sh "$container_dir/join.token" "$LISTEN"
lab_wait_for_text node_e /tmp/mh-listen-c.out '"listening"' 30 || fail_fatal "phase-c listener did not start"

b_before="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["multihop"]["transit_packets"])' "$(query_relay_stats node_standby /tmp/mh-relay-b.sock)")"
lab_exec_detached node_b sh -c '
    LATCHET_JOIN=$(cat "$1") RUST_LOG=info,latchet_core::path::multihop=debug exec "$2" --target api --port 8000 --bytes 2097152 --delay-secs 2 --timeout 90 --release-file /tmp/mh-release >/tmp/mh-dial-c.out 2>/tmp/mh-dial-c.log
' sh "$container_dir/join.token" "$DIAL"

lab_wait_for_text node_b /tmp/mh-dial-c.out '"event":"connected"' 30 || fail_fatal "phase-c dialer did not connect"
lab_wait_for_text node_b /tmp/mh-dial-c.log "entered multihop route" 10 || fail_fatal "phase-c dialer did not enter multihop"

# Ensure live packets from the held stream actually crossed Relay B before killing it.
b_crossed=false
deadline=$((SECONDS + 15))
while [ "$SECONDS" -lt "$deadline" ]; do
    b_now="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["multihop"]["transit_packets"])' "$(query_relay_stats node_standby /tmp/mh-relay-b.sock)")"
    if [ "$b_now" -gt "$b_before" ]; then
        b_crossed=true
        break
    fi
    sleep 0.2
done
[ "$b_crossed" = true ] || fail_fatal "stream did not traverse Relay B before kill (before=$b_before)"

kill_ms="$(python3 -c 'import time; print(int(time.time() * 1000))')"
lab_exec node_standby sh -c "pkill -9 -f '[l]atchet-relay'" >/dev/null 2>&1 || true
lab_exec node_b touch /tmp/mh-release

# Measure wall-clock elapsed time until the sender exits multihop onto single-hop.
failover_ms=""
failover_deadline=$((kill_ms + 6000))
while :; do
    now_ms="$(python3 -c 'import time; print(int(time.time() * 1000))')"
    if lab_check node_b grep -qF "exited multihop route" /tmp/mh-dial-c.log; then
        failover_ms=$((now_ms - kill_ms))
        break
    fi
    if [ "$now_ms" -ge "$failover_deadline" ]; then
        failover_ms="timeout"
        break
    fi
    sleep 0.1
done

dial_done=false
deadline=$((SECONDS + 90))
while [ "$SECONDS" -lt "$deadline" ]; do
    if lab_check node_b grep -qF '"event":"done"' /tmp/mh-dial-c.out; then
        dial_done=true
        break
    fi
    sleep 0.5
done

if [ "$dial_done" = true ] && lab_check node_b grep -qF '"match":true' /tmp/mh-dial-c.out; then
    mark failover-stream-intact true
else
    lab_exec node_b tail -20 /tmp/mh-dial-c.out /tmp/mh-dial-c.log >&2 2>/dev/null || true
    mark failover-stream-intact false "dial_done=${dial_done}"
fi

if [ "$failover_ms" != "timeout" ] && [ "$failover_ms" -le 5000 ]; then
    mark failover-bounded true "${failover_ms}ms"
else
    mark failover-bounded false "${failover_ms}"
fi

# --- Phase D: Tampered & Expired Routing Tables Rejected on Hot Reload --------
# Keep single-hop working when routing tables fail verification.
cp "$fixture_dir/rt-a.bin" "$fixture_dir/rt-a.bin.tampered"
python3 - "$fixture_dir/rt-a.bin.tampered" <<'PY'
import sys
p = sys.argv[1]
data = bytearray(open(p, "rb").read())
data[-1] ^= 0xff
open(p, "wb").write(data)
PY
mv -f "$fixture_dir/rt-a.bin.tampered" "$fixture_dir/rt-a.bin"
if lab_wait_for_text node_a /tmp/mh-relay-a.log "invalid routing table signature" 20; then
    mark tampered-table-rejected true
else
    mark tampered-table-rejected false
fi

python3 - "$fixture_dir/rt-a.json" "$fixture_dir/rt-a-exp.json" <<'PY'
import json, sys
doc = json.load(open(sys.argv[1]))
doc["version"] = 2
doc["exp"] = 1000
json.dump(doc, open(sys.argv[2], "w"), separators=(",", ":"))
PY
lab_exec node_wan "$SERVER" sign-routing-table \
    --seed "$container_dir/seed" \
    --input "$container_dir/rt-a-exp.json" \
    --output "$container_dir/rt-a.bin.exp" || fail_fatal "could not sign expired routing table"
mv -f "$fixture_dir/rt-a.bin.exp" "$fixture_dir/rt-a.bin"
if lab_wait_for_text node_a /tmp/mh-relay-a.log "routing table expired" 20; then
    mark expired-table-rejected true
else
    mark expired-table-rejected false
fi

# Single-hop transfer still completes cleanly while invalid tables were ignored.
write_fixture false
sleep 1
lab_exec node_b rm -f /tmp/mh-dial-d.out /tmp/mh-dial-d.log
lab_compose exec -T node_b sh -c '
    LATCHET_JOIN=$(cat "$1") exec "$2" --target api --port 8000 --bytes 262144 --timeout 45 >/tmp/mh-dial-d.out 2>/tmp/mh-dial-d.log
' sh "$container_dir/join.token" "$DIAL" >/dev/null 2>&1
if lab_check node_b grep -qF '"match":true' /tmp/mh-dial-d.out; then
    mark single-hop-after-reject true
else
    mark single-hop-after-reject false
fi

lab_result "$SCENARIO" "$ok" "$detail"
[ "$ok" = true ]
