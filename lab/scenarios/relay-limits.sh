#!/usr/bin/env bash
# lab: dedicated
# relay-limits: two networks share one public relay and neither can
# starve the other.
#
# One standalone relay trusts the server keys of two control planes and
# serves both networks; its per-network forwarded byte budget is set low so
# network A saturates it on purpose. The scenario measures network B's
# single-stream throughput alone and again while network A is saturating its
# share, and asserts B keeps at least 80% of the exclusive number. The
# standard flood gate and the relay's memory ceiling close the run.
#
# Requirements: lab/build-image.sh, lab/build-binaries.sh.
# Usage: lab/scenarios/relay-limits.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

LATCHET="$(lab_binary latchet)"
SERVER="$(lab_binary latchet-server)"
RELAY="$(lab_binary latchet-relay)"
DATA_A="$LATCHET_LAB_DATA"
RELAY_PORT=7500
# The per-network forwarded byte budget under test: 2.5 MB/s, a value one
# saturating stream exceeds inside the measurement window.
NET_BUDGET_BYTES_PER_SEC=2500000
NET_BUDGET_BURST=1000000
SCENARIO="relay-limits"

detail=""
ok=true
fail_step() { detail="${detail}$1:FAIL($2);"; ok=false; }
pass_step() { detail="${detail}$1:ok;"; }
json_field() {
    python3 -c "import json,sys; d=json.load(sys.stdin); print(d.get('$1',''))" 2>/dev/null
}

cleanup() {
    lab_compose exec -T node_wan sh -c 'pkill -9 -f "[l]atchet-server" >/dev/null 2>&1; pkill -9 -f "[l]atchet-relay" >/dev/null 2>&1; true' >/dev/null 2>&1 || true
    for service in node_e node_wan; do
        lab_compose exec -T "$service" sh -c 'pkill -9 -f "[l]atchet up" >/dev/null 2>&1; pkill -9 -f "[l]atchet forward" >/dev/null 2>&1; pkill -9 -f "[t]hroughput_" >/dev/null 2>&1; true' >/dev/null 2>&1 || true
    done
}
trap cleanup EXIT

lab_reset
for service in node_wan node_e node_wan; do
    lab_compose exec -T "$service" sh -c 'pkill -9 -f "[l]atchet-server" >/dev/null 2>&1; pkill -9 -f "[l]atchet-relay" >/dev/null 2>&1; rm -rf /tmp/srv /tmp/srv-b /tmp/s46*; true' >/dev/null 2>&1 || true
done

# --- 1. Two control planes on the WAN host -------------------------------------
if ! lab_network_init; then
    lab_result "$SCENARIO" false "control plane A failed to initialise"
    exit 1
fi
if ! lab_server_start; then
    lab_result "$SCENARIO" false "control plane A did not start"
    exit 1
fi
SERVER_KEY_A="$LATCHET_LAB_SERVER_KEY"
pass_step "control-plane-a"

lab_exec node_wan bash -c "rm -rf /tmp/srv-b; umask 077; $SERVER --json --data /tmp/srv-b init --listen 0.0.0.0:7400 --relay 0.0.0.0:7401 --advertise ${LAB_NET_WAN}.20 > /tmp/server-b-init.json" >/dev/null 2>&1
SERVER_KEY_B="$(lab_compose exec -T node_wan sh -c 'cat /tmp/server-b-init.json' 2>/dev/null | json_field server_key)"
if [ -z "$SERVER_KEY_B" ]; then
    lab_result "$SCENARIO" false "control plane B failed to initialise"
    exit 1
fi
lab_exec_detached node_wan sh -c "$(lab_binary latchet-server) --data /tmp/srv-b run >/tmp/server-b.out 2>/tmp/server-b.log"
deadline=$((SECONDS + 60))
b_up=false
while [ "$SECONDS" -lt "$deadline" ]; do
    if lab_compose exec -T node_wan "$SERVER" --data /tmp/srv-b admin status >/dev/null 2>&1; then
        b_up=true
        break
    fi
    sleep 0.5
done
if [ "$b_up" = true ]; then pass_step "control-plane-b"; else
    lab_compose exec -T node_wan tail -20 /tmp/server-b.log >&2 2>/dev/null || true
    lab_result "$SCENARIO" false "control plane B did not start"
    exit 1
fi

# --- 2. One relay trusting both server keys, with the per-network budget -------
lab_exec_detached node_wan sh -c "$RELAY run --server-key $SERVER_KEY_A --server-key $SERVER_KEY_B --listen 0.0.0.0:$RELAY_PORT --advertise ${LAB_NET_WAN}.20:$RELAY_PORT --network-bytes-per-sec $NET_BUDGET_BYTES_PER_SEC --network-bytes-burst $NET_BUDGET_BURST --key-file /tmp/relay-s46.key >/tmp/relay-s46.out 2>&1"
deadline=$((SECONDS + 30))
relay_key=""
while [ "$SECONDS" -lt "$deadline" ]; do
    relay_key="$(lab_compose exec -T node_wan sh -c "grep '^relay-key: ' /tmp/relay-s46.out 2>/dev/null | head -1 | cut -d' ' -f2")"
    if [ -n "$relay_key" ]; then break; fi
    sleep 0.5
done
if [ -n "$relay_key" ]; then pass_step "relay-started"; else
    lab_compose exec -T node_wan cat /tmp/relay-s46.out >&2 2>/dev/null || true
    lab_result "$SCENARIO" false "the relay did not start"
    exit 1
fi
# Registered with both networks: the same relay serves both.
ra_out="$(lab_compose exec -T node_wan $SERVER --json --data $DATA_A admin relay add s46-shared-a $relay_key --udp ${LAB_NET_WAN}.20:$RELAY_PORT --tcp ${LAB_NET_WAN}.20:$RELAY_PORT 2>&1)"
rb_out="$(lab_compose exec -T node_wan $SERVER --json --data /tmp/srv-b admin relay add s46-shared-b $relay_key --udp ${LAB_NET_WAN}.20:$RELAY_PORT --tcp ${LAB_NET_WAN}.20:$RELAY_PORT 2>&1)"
ra="$(printf '%s' "$ra_out" | json_field id)"
rb="$(printf '%s' "$rb_out" | json_field id)"
if [ -n "$ra" ] && [ -n "$rb" ]; then pass_step "relay-registered-both"; else
    fail_step "relay-registered-both" "a=[$(printf '%s' "$ra_out" | tail -1)] b=[$(printf '%s' "$rb_out" | tail -1)]"
fi

# --- 3. Network B's nodes: sender publishes, receiver forwards locally ---------
vendor_token_b="$(lab_compose exec -T node_wan $SERVER --json --data /tmp/srv-b admin key create --tags bench --reusable | json_field token)"
printf '%s' "$vendor_token_b" | lab_compose exec -T node_wan sh -c 'umask 077; cat > /lab-secrets/s46-b.token'
lab_exec_detached node_wan sh -c "LATCHET_JOIN=\$(cat /lab-secrets/s46-b.token) $LATCHET up --name b-src --state-dir /tmp/s46-b-src >/tmp/s46-b-src.out 2>&1"
lab_exec_detached node_wan sh -c "LATCHET_JOIN=\$(cat /lab-secrets/s46-b.token) $LATCHET up --name b-rcv --state-dir /tmp/s46-b-rcv >/tmp/s46-b-rcv.out 2>&1"
wait_named() {
    local service="$1" state="$2" deadline=$((SECONDS + 90))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if lab_compose exec -T "$service" "$LATCHET" --json --state-dir "$state" status 2>/dev/null | python3 -c 'import json, sys
try:
    document = json.load(sys.stdin)
except ValueError:
    sys.exit(1)
sys.exit(0 if document.get("control", {}).get("state") == "registered" else 1)' 2>/dev/null; then
            return 0
        fi
        sleep 0.5
    done
    echo "relay-limits: $state did not register" >&2
    return 1
}
if wait_named node_wan /tmp/s46-b-src && wait_named node_wan /tmp/s46-b-rcv; then pass_step "network-b-nodes"; else
    lab_result "$SCENARIO" false "network B's nodes did not register"
    exit 1
fi
# The sender publishes the echo port; the receiver forwards a local port to it.
lab_exec_detached node_wan sh -c 'python3 -u /lab/tcp_echo.py server 19011 >/tmp/s46-echo.log 2>&1'
lab_exec node_wan "$LATCHET" --state-dir /tmp/s46-b-src expose add 19011 >/dev/null 2>&1 || true
lab_exec_detached node_wan sh -c "$LATCHET --state-dir /tmp/s46-b-rcv forward add 19012 b-src:19011 >/tmp/s46-b-fwd.out 2>&1"
sleep 2

# Network A's pair on node_e, same shape.
vendor_token_a="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA_A" admin key create --tags bench --reusable | json_field token)"
printf '%s' "$vendor_token_a" | lab_compose exec -T node_wan sh -c 'umask 077; cat > /lab-secrets/s46-a.token'
lab_exec_detached node_e sh -c "LATCHET_JOIN=\$(cat /lab-secrets/s46-a.token) $LATCHET up --name a-src --state-dir /tmp/s46-a-src >/tmp/s46-a-src.out 2>&1"
lab_exec_detached node_e sh -c "LATCHET_JOIN=\$(cat /lab-secrets/s46-a.token) $LATCHET up --name a-rcv --state-dir /tmp/s46-a-rcv >/tmp/s46-a-rcv.out 2>&1"
if wait_named node_e /tmp/s46-a-src && wait_named node_e /tmp/s46-a-rcv; then pass_step "network-a-nodes"; else
    lab_result "$SCENARIO" false "network A's nodes did not register"
    exit 1
fi
lab_exec_detached node_e sh -c 'python3 -u /lab/tcp_echo.py server 19001 >/tmp/s46-echo-a.log 2>&1'
lab_exec node_e "$LATCHET" --state-dir /tmp/s46-a-src expose add 19001 >/dev/null 2>&1 || true
lab_exec_detached node_e sh -c "$LATCHET --state-dir /tmp/s46-a-rcv forward add 19001 a-src:19001 >/tmp/s46-a-fwd.out 2>&1"
sleep 2
pass_step "pairs-ready"

# --- 4. Network B alone: the exclusive baseline --------------------------------
baseline="$(lab_compose exec -T node_wan python3 /lab/throughput_source.py 127.0.0.1 19012 20 2>/dev/null | grep -o 'mbps=[0-9.]*' | cut -d= -f2)"
if [ -z "$baseline" ]; then
    lab_result "$SCENARIO" false "network B's baseline measurement produced no number"
    exit 1
fi
pass_step "baseline-measured"

# --- 5. Network A saturates its share; network B is measured again --------------
# Network A's source blasts for 60 seconds: far above its 2.5 MB/s budget, so
# the per-network bucket drops A's excess the whole window.
lab_exec_detached node_e sh -c 'for i in 1 2 3 4 5 6; do python3 /lab/throughput_source.py 127.0.0.1 19001 20 >/dev/null 2>&1; done' >/dev/null 2>&1
shared="$(lab_compose exec -T node_wan python3 /lab/throughput_source.py 127.0.0.1 19012 20 2>/dev/null | grep -o 'mbps=[0-9.]*' | cut -d= -f2)"
if [ -z "$shared" ]; then
    lab_result "$SCENARIO" false "network B's shared measurement produced no number"
    exit 1
fi
# The 80% gate the plan defines, computed in thousandths to avoid float comparison.
floor="$(python3 -c "print(int($baseline * 800))")"
actual="$(python3 -c "print(int($shared * 1000))")"
if [ "$actual" -ge "$floor" ]; then
    pass_step "b-throughput-preserved"
    detail+="baseline=${baseline}Mbps shared=${shared}Mbps;"
else
    fail_step "b-throughput-preserved" "baseline=$baseline shared=$shared floor=$floor"
fi

# --- 6. The flood gate and the relay's memory ceiling ---------------------------
# The standard flood gate covers the relay's ports; its own assertions check
# that nothing crashed and that the relay's memory stayed bounded. The relay
# process RSS is also checked directly against the documented ceiling here.
relay_rss_kb="$(lab_compose exec -T node_wan sh -c "pgrep -f 'latchet-relay run' | head -1 | xargs -r ps -o rss= -p 2>/dev/null" | tr -d ' ')"
if [ -n "$relay_rss_kb" ] && [ "$relay_rss_kb" -lt 51200 ]; then pass_step "relay-memory"; else
    fail_step "relay-memory" "rss_kb=$relay_rss_kb ceiling=51200"
fi
if bash "$ROOT_DIR/lab/flood.sh" >/tmp/s46-flood.log 2>&1; then pass_step "flood-gate"; else
    tail -20 /tmp/s46-flood.log >&2 2>/dev/null || true
    fail_step "flood-gate" "see /tmp/s46-flood.log"
fi

if [ "$ok" != true ]; then
    echo "relay-limits: relay log:" >&2
    lab_compose exec -T node_wan tail -30 /tmp/relay-s46.out >&2 2>/dev/null || true
fi

lab_result "$SCENARIO" "$ok" "$detail"
[ "$ok" = true ]
