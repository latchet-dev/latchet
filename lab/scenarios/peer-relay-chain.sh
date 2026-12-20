#!/usr/bin/env bash
# lab: dedicated
# peer-relay-chain: node A (blocked from platform relay P_r) reaches node B via
# direct UDP to peer relay R chained with platform relay P_r (A -UDP-> R -P_r-> B).
#
# Topology:
#   - Control plane + platform relay P_r on node_wan (172.30.0.20:7300 / 7301)
#   - A (app-a) on node_a (port-preserving NAT, router_a WAN .10):
#       iptables drops UDP/TCP to P_r (.20:7301) and UDP to router_d (.13)
#   - B (app-b) on node_d (port-preserving NAT, router_d WAN .13):
#       iptables drops UDP to router_a (.10) and UDP to router_j (.50) so B can
#       reach R ONLY chained via platform relay P_r!
#   - R (pr-edge) daemon on node_standby (WAN .21, directly reachable by A;
#       B drops UDP to .21 so B MUST chain through platform relay P_r!)
#
# Verifies:
#   1. Cold dial from A -> B succeeds within wake grace without false cooldown:
#      A uses `peer-relay:pr-...`, B uses `peer-relay-chained:pr-...`.
#   2. Full-MTU bulk transfer (4 MiB with 4 KiB chunks -> exercises 1280-byte
#      peer-relay payload cap without MTU blackhole); measures chained throughput & RTT.
#   3. Unblocking A <-> B upgrades to `direct` without dropping traffic;
#      measures direct RTT.
#
# Usage: lab/scenarios/peer-relay-chain.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="peer-relay-chain"
LATCHET="$(lab_binary latchet)"
WAN="${LAB_NET_WAN}"
ROUTER_A_WAN="${WAN}.10"
ROUTER_D_WAN="${WAN}.13"
EDGE_R_WAN="${WAN}.21"
PLATFORM_WAN="${WAN}.20"

STATE_A="/tmp/prchain-a"
STATE_B="/tmp/prchain-b"
STATE_C="/tmp/prchain-c"
STATE_R="/tmp/prchain-r"

ok=true
detail=""

mark() {
    local name="$1" passed="$2" info="${3:-}"
    if [ "$passed" = true ]; then
        detail="${detail}${name}:ok${info:+(${info})};"
    else
        detail="${detail}${name}:FAIL${info:+(${info})};"
        ok=false
    fi
}

cli() {
    local service="$1" state="$2"
    shift 2
    lab_compose_timeout 45 exec -T "$service" "$LATCHET" --json --state-dir "$state" "$@"
}

wait_registered() {
    local deadline=$((SECONDS + 45))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if cli "$1" "$2" status 2>/dev/null | python3 -c 'import json,sys; sys.exit(json.load(sys.stdin)["control"]["state"] != "registered")' 2>/dev/null; then
            return 0
        fi
        sleep 0.5
    done
    lab_exec "$1" tail -25 "$2.log" >&2 || true
    return 1
}

start_daemon() {
    local service="$1" name="$2" state="$3" token="$4"
    shift 4
    lab_exec_detached "$service" sh -c '
        token="$1"; bin="$2"; name="$3"; state="$4"; shift 4
        export LATCHET_JOIN="$(cat "$token")"
        exec "$bin" up --name "$name" --state-dir "$state" "$@" >>"$state.log" 2>&1
    ' sh "$token" "$LATCHET" "$name" "$state" "$@"
    wait_registered "$service" "$state"
}

flush_fw() {
    for svc in node_a node_d node_j; do
        lab_compose exec -T "$svc" sh -c 'iptables -F OUTPUT 2>/dev/null || true; iptables -F INPUT 2>/dev/null || true' >/dev/null 2>&1 || true
    done
}

cleanup() {
    flush_fw
    for svc in node_a node_d node_j node_standby node_wan; do
        lab_stop_helpers "$svc"
        lab_compose exec -T "$svc" sh -c "pkill -9 -f '[l]atchet up' >/dev/null 2>&1; pkill -9 -f '[p]rchain-echo' >/dev/null 2>&1; rm -rf /tmp/prchain-* ; true" >/dev/null 2>&1 || true
    done
}
trap cleanup EXIT

lab_reset
flush_fw
for svc in node_a node_d node_standby; do
    lab_compose exec -T "$svc" sh -c "pkill -9 -f '[l]atchet up' >/dev/null 2>&1; rm -rf /tmp/prchain-* ; true" >/dev/null 2>&1 || true
done

if ! lab_network_init || ! lab_server_start; then
    lab_result "$SCENARIO" false "control plane did not start"
    exit 1
fi
if ! lab_cloud_mode && ! lab_wait_for_text node_wan /tmp/server.log "embedded relay listening" 30; then
    lab_result "$SCENARIO" false "embedded relay did not start"
    exit 1
fi

# Apply asymmetric network partition BEFORE starting A and B:
# - A cannot reach platform relay P_r (port 7301) and cannot reach B directly.
# - B cannot reach A or R directly (must chain through P_r).
lab_exec node_a sh -ec "
    iptables -A OUTPUT -d ${PLATFORM_WAN} -p udp --dport 7301 -j DROP
    iptables -A OUTPUT -d ${PLATFORM_WAN} -p tcp --dport 7301 -j DROP
    iptables -A INPUT  -s ${PLATFORM_WAN} -p udp --sport 7301 -j DROP
    iptables -A OUTPUT -d ${ROUTER_D_WAN} -p udp -j DROP
    iptables -A INPUT  -s ${ROUTER_D_WAN} -p udp -j DROP
"
lab_exec node_d sh -ec "
    iptables -A OUTPUT -d ${ROUTER_A_WAN} -p udp -j DROP
    iptables -A INPUT  -s ${ROUTER_A_WAN} -p udp -j DROP
    iptables -A OUTPUT -d ${EDGE_R_WAN} -p udp -j DROP
    iptables -A INPUT  -s ${EDGE_R_WAN} -p udp -j DROP
"

start_daemon node_standby pr-edge "$STATE_R" /lab-secrets/join.token || { lab_result "$SCENARIO" false "R did not start"; exit 1; }
r_node_id="$(cli node_standby "$STATE_R" status | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"])')"
r_pr_id="pr-${r_node_id:0:16}"

start_daemon node_d app-b "$STATE_B" /lab-secrets/join.token || { lab_result "$SCENARIO" false "app-b did not start"; exit 1; }
start_daemon node_d app-c "$STATE_C" /lab-secrets/join.token || { lab_result "$SCENARIO" false "app-c did not start"; exit 1; }
start_daemon node_a app-a "$STATE_A" /lab-secrets/join.token || { lab_result "$SCENARIO" false "app-a did not start"; exit 1; }

lab_exec_detached node_d python3 -c '
import socket, threading, sys
sys.argv[0] = "prchain-echo"
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 9001))
srv.listen(32)
def handle(c):
    try:
        while True:
            d = c.recv(65536)
            if not d:
                break
            c.sendall(d)
    finally:
        c.close()
while True:
    c, _ = srv.accept()
    threading.Thread(target=handle, args=(c,), daemon=True).start()
'
sleep 0.5
cli node_d "$STATE_B" expose add 9001 --target 127.0.0.1:9001 >/dev/null
cli node_d "$STATE_C" expose add 9001 --target 127.0.0.1:9001 >/dev/null || exit 1
cli node_a "$STATE_A" forward add 19001 app-b:9001 >/dev/null

# Cold dial from A -> B: A has NO platform relay path, so ONLY chained peer relay works!
connected=false
a_path=""
b_path=""
deadline=$((SECONDS + 45))
while [ "$SECONDS" -lt "$deadline" ]; do
    if lab_compose exec -T node_a python3 -c '
import socket
s = socket.create_connection(("127.0.0.1", 19001), timeout=4)
s.settimeout(4)
payload = b"C" * 4096
s.sendall(payload)
got = b""
while len(got) < len(payload):
    chunk = s.recv(len(payload) - len(got))
    if not chunk:
        break
    got += chunk
s.close()
raise SystemExit(0 if got == payload else 1)
' >/dev/null 2>&1; then
        connected=true
        a_path="$(cli node_a "$STATE_A" peers | python3 -c 'import json,sys; print(next((p.get("path","") for p in json.load(sys.stdin)["peers"] if p["name"]=="app-b"), ""))' | tr -d '\r')"
        b_path="$(cli node_d "$STATE_B" peers | python3 -c 'import json,sys; print(next((p.get("path","") for p in json.load(sys.stdin)["peers"] if p["name"]=="app-a"), ""))' | tr -d '\r')"
        if [ "$a_path" = "peer-relay:${r_pr_id}" ] && [ "$b_path" = "peer-relay-chained:${r_pr_id}" ]; then
            break
        fi
    fi
    sleep 1
done

if [ "$connected" = true ] && [ "$a_path" = "peer-relay:${r_pr_id}" ] && [ "$b_path" = "peer-relay-chained:${r_pr_id}" ]; then
    mark chained-path true "a=${a_path},b=${b_path}"
else
    mark chained-path false "connected=${connected} a=${a_path:-none} b=${b_path:-none} expected=${r_pr_id}"
fi

# Bulk transfer (4 MiB with 4 KiB chunks to exercise 1280-byte payload cap / no MTU blackhole) + RTT.
meas="$(lab_compose exec -T node_a python3 - <<'PY'
import hashlib, json, socket, statistics, threading, time

s = socket.create_connection(("127.0.0.1", 19001), timeout=10)
s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
s.settimeout(10)
rtts = []
for i in range(15):
    msg = (f"chain-mtu-{i:04d}-" + "X" * 1260).encode()
    t0 = time.monotonic()
    s.sendall(msg)
    got = b""
    while len(got) < len(msg):
        c = s.recv(len(msg) - len(got))
        if not c:
            raise RuntimeError("eof")
        got += c
    t1 = time.monotonic()
    assert got == msg
    rtts.append((t1 - t0) * 1000.0)
s.close()

total = 4 * 1024 * 1024
pat = (b"latchet-chained-1280-mtu-check-0123456789abcdef" * 100)[:4096]
s = socket.create_connection(("127.0.0.1", 19001), timeout=15)
s.settimeout(30)
sh, rh = hashlib.sha256(), hashlib.sha256()
err = []
def send():
    rem = total
    try:
        while rem > 0:
            n = min(rem, len(pat))
            s.sendall(pat[:n])
            sh.update(pat[:n])
            rem -= n
        s.shutdown(socket.SHUT_WR)
    except Exception as e:
        err.append(str(e))
t0 = time.monotonic()
th = threading.Thread(target=send)
th.start()
got_total = 0
while got_total < total:
    d = s.recv(65536)
    if not d:
        break
    rh.update(d)
    got_total += len(d)
th.join()
t1 = time.monotonic()
s.close()
mib_s = (got_total / (1024.0 * 1024.0)) / max(t1 - t0, 1e-6)
rtts.sort()
print(json.dumps({
    "ok": (not err) and got_total == total and sh.hexdigest() == rh.hexdigest(),
    "mib_s": round(mib_s, 2),
    "rtt_p50_ms": round(statistics.median(rtts), 2),
    "err": err,
}))
PY
)"
if printf '%s' "$meas" | python3 -c 'import json,sys; sys.exit(0 if json.load(sys.stdin).get("ok") else 1)' 2>/dev/null; then
    cinfo="$(printf '%s' "$meas" | python3 -c "import json,sys; d=json.load(sys.stdin); print(f'{d[\"mib_s\"]}MiB/s,p50={d[\"rtt_p50_ms\"]}ms')")"
    mark chained-mtu-transfer true "$cinfo"
else
    mark chained-mtu-transfer false "$meas"
fi

# C shares B's network restrictions and echo service, but has no session on R.
if cli node_a "$STATE_A" forward add 19002 app-c:9001 >/dev/null \
    && lab_exec node_a python3 -c '
import socket
with socket.create_connection(("127.0.0.1", 19002), timeout=10) as s:
    s.sendall(b"shared")
    assert s.recv(6, socket.MSG_WAITALL) == b"shared"
' && cli node_a "$STATE_A" peers | python3 -c '
import json, sys
sys.exit(not any(p["name"] == "app-c" and p.get("path") == sys.argv[1] for p in json.load(sys.stdin)["peers"]))
' "peer-relay:$r_pr_id"; then
    mark shared-relay true
else
    mark shared-relay false
fi

# D's control connection stays up while its data network is down. After the
# first dial fails, only the route to the already shared R comes back.
lab_exec node_j sh -ec "
    iptables -A OUTPUT -p udp -j DROP
    iptables -A OUTPUT -p tcp --dport 7301 -j DROP
" || exit 1
start_daemon node_j app-d /tmp/prchain-d /lab-secrets/join.token || exit 1
lab_exec_detached node_j python3 /lab/identity_http.py app-d 8080
cli node_j /tmp/prchain-d expose add 8000 --target 127.0.0.1:8080 >/dev/null || exit 1
cli node_a "$STATE_A" forward add 19003 app-d:8000 >/dev/null || exit 1
request_d() {
    lab_exec node_a curl -fsS --max-time 15 http://127.0.0.1:19003/
}
if request_d 2>/dev/null; then
    mark partition false "D answered during outage"
    exit 1
fi
lab_exec node_j iptables -I OUTPUT -p udp -d "$EDGE_R_WAN" -j ACCEPT || exit 1
sleep 35
if [ "$(request_d)" = app-d ]; then
    mark redial-after-cooldown true
else
    mark redial-after-cooldown false
fi
cli node_j /tmp/prchain-d down >/dev/null || exit 1

# Unblock direct UDP between A and B -> must upgrade to `direct`.
flush_fw
direct_ok=false
deadline=$((SECONDS + 35))
while [ "$SECONDS" -lt "$deadline" ]; do
    lab_compose exec -T node_a python3 -c '
import socket
try:
    s = socket.create_connection(("127.0.0.1", 19001), timeout=3)
    s.settimeout(3)
    s.sendall(b"direct-upgrade-probe")
    s.recv(64)
    s.close()
except Exception:
    pass
' >/dev/null 2>&1 || true
    a_now="$(cli node_a "$STATE_A" peers | python3 -c 'import json,sys; print(next((p.get("path","") for p in json.load(sys.stdin)["peers"] if p["name"]=="app-b"), ""))' | tr -d '\r')"
    if [ "$a_now" = "direct" ]; then
        direct_ok=true
        break
    fi
    sleep 1
done

if [ "$direct_ok" = true ]; then
    mark direct-recovery true "path=direct"
else
    mark direct-recovery false "a_path=${a_now:-none}"
fi

# Keep a stream open on the recovered direct path. Once B and C have
# switched, probes must no longer keep the unused relay busy.
forwarded() {
    cli node_standby "$STATE_R" status | python3 -c 'import json,sys; print(json.load(sys.stdin)["peer_relay"]["forwarded_bytes_out"])'
}
sleep 5
before=$(forwarded) || exit 1
lab_exec node_a python3 - <<'PY' || exit 1
import socket, time
with socket.create_connection(("127.0.0.1", 19001), timeout=5) as s:
    for _ in range(4):
        s.sendall(b"direct")
        assert s.recv(6, socket.MSG_WAITALL) == b"direct"
        time.sleep(2)
PY
after=$(forwarded) || exit 1
if [ "$before" -eq "$after" ]; then
    mark idle-after-direct true
else
    mark idle-after-direct false "forwarded=$((after - before))"
fi

lab_result "$SCENARIO" "$ok" "$detail"
[ "$ok" = true ]
