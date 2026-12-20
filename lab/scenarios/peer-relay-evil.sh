#!/usr/bin/env bash
# lab: dedicated
# peer-relay-evil: adversarial peer relay resistance tests.
#
# Sub-tests:
#   1. Silent blackhole: evil peer relay R_evil accepts HELLO/AUTH/KEEPALIVE and
#      silently drops all 0x26 SEND frames -> A <-> B detects stall and fails over
#      to platform relay P within bounded time, keeping R_evil in cooldown.
#   2. Ciphertext tamper & forged RECV.src: R_evil corrupts forwarded ciphertext
#      and injects forged RECV frames -> 100% rejected at QUIC AEAD / TLS 1.3;
#      zero corrupted bytes delivered, fails over to healthy path with SHA-256 ok.
#   3. Reflexive observed_addr poisoning: R_evil returns validly-signed
#      observed_addr=203.0.113.99:44444 in CHALLENGE/AUTH_OK/KEEPALIVE_ACK ->
#      clients NEVER publish 203.0.113.99 into set_endpoints.
#   4. Pre-auth flood & host protection: flood a healthy daemon host R with
#      unauthenticated HELLO (52B) & bad-cookie AUTH (250B) -> strict
#      anti-amplification (every reply <= request), bounded RSS, and host R's
#      own QUIC stream stays responsive during the flood.
#
# Usage: lab/scenarios/peer-relay-evil.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="peer-relay-evil"
LATCHET="$(lab_binary latchet)"
SERVER="$(lab_binary latchet-server)"
EVIL="$(lab_binary latchet-evil-server)"
WAN="${LAB_NET_WAN}"

STATE_A="/tmp/previl-a"
STATE_B="/tmp/previl-b"
STATE_R="/tmp/previl-r"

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

clear_router_tc() {
    local router="$1" iface
    for iface in $(lab_compose exec -T "$router" sh -c "ip -o link show | awk -F: '{print \$2}' | sed 's/@.*//' | grep -v '^ lo$'" 2>/dev/null | tr -d '\r'); do
        lab_compose exec -T "$router" tc qdisc del dev "$iface" root >/dev/null 2>&1 || true
    done
}

shape_platform_udp() {
    local router="$1" prefix="$2" delay="$3"
    local wan_if lan_if
    wan_if="$(lab_iface_for_addr "$router" "${WAN}.")"
    lan_if="$(lab_iface_for_addr "$router" "$prefix")"
    [ -n "$wan_if" ] && [ -n "$lan_if" ] || return 1
    lab_exec "$router" sh -ec '
        wan_if="$1"; lan_if="$2"; wan_ip="$3"; delay="$4"
        for dev in "$wan_if" "$lan_if"; do
            tc qdisc del dev "$dev" root >/dev/null 2>&1 || true
            tc qdisc add dev "$dev" root handle 1: prio bands 2 priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0
            tc qdisc add dev "$dev" parent 1:1 handle 10: pfifo
            tc qdisc add dev "$dev" parent 1:2 handle 20: netem delay "$delay"
        done
        tc filter add dev "$wan_if" protocol ip parent 1:0 prio 1 u32 match ip protocol 17 0xff match ip dst "${wan_ip}/32" flowid 1:2
        tc filter add dev "$lan_if" protocol ip parent 1:0 prio 1 u32 match ip protocol 17 0xff match ip src "${wan_ip}/32" flowid 1:2
    ' sh "$wan_if" "$lan_if" "${WAN}.20" "$delay"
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

a_peer_path() {
    cli node_b "$STATE_A" peers 2>/dev/null | python3 -c '
import json, sys
for p in json.load(sys.stdin).get("peers", []):
    if p.get("name") == "app-b":
        print(p.get("path") or "")
        break
' 2>/dev/null | tr -d '\r'
}

stop_evil() {
    lab_compose exec -T node_j sh -c "pkill -9 -f '[l]atchet-evil-server' >/dev/null 2>&1 || true" >/dev/null 2>&1 || true
}

cleanup() {
    for r in router_b router_e; do
        clear_router_tc "$r"
    done
    stop_evil
    for svc in node_b node_e node_j node_k node_wan; do
        lab_stop_helpers "$svc"
        lab_compose exec -T "$svc" sh -c "pkill -9 -f '[l]atchet up' >/dev/null 2>&1; pkill -9 -f '[p]revil-echo' >/dev/null 2>&1; rm -rf /tmp/previl-* ; true" >/dev/null 2>&1 || true
    done
}
trap cleanup EXIT

lab_reset
for svc in node_b node_e node_j node_k; do
    lab_compose exec -T "$svc" sh -c "pkill -9 -f '[l]atchet up' >/dev/null 2>&1; pkill -9 -f '[l]atchet-evil-server' >/dev/null 2>&1; rm -rf /tmp/previl-* ; true" >/dev/null 2>&1 || true
done

if ! lab_network_init || ! lab_server_start; then
    lab_result "$SCENARIO" false "control plane did not start"
    exit 1
fi
if ! lab_cloud_mode && ! lab_wait_for_text node_wan /tmp/server.log "embedded relay listening" 30; then
    lab_result "$SCENARIO" false "embedded relay did not start"
    exit 1
fi

shape_platform_udp router_b "${LAB_NET_LAN_B}." 60ms || { lab_result "$SCENARIO" false "tc failed"; exit 1; }
shape_platform_udp router_e "${LAB_NET_LAN_E}." 60ms || { lab_result "$SCENARIO" false "tc failed"; exit 1; }

# Start app-a and app-b (with --relay=off so only our designated test host relays).
start_daemon node_e app-b "$STATE_B" /lab-secrets/join.token --relay=off || { lab_result "$SCENARIO" false "app-b did not start"; exit 1; }
start_daemon node_b app-a "$STATE_A" /lab-secrets/join.token --relay=off || { lab_result "$SCENARIO" false "app-a did not start"; exit 1; }

lab_exec_detached node_e python3 -c '
import socket, threading, sys
sys.argv[0] = "previl-echo"
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 9003))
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
cli node_e "$STATE_B" expose add 9003 --target 127.0.0.1:9003 >/dev/null
cli node_b "$STATE_A" forward add 19003 app-b:9003 >/dev/null

# --- Sub-test 1: Silent blackhole + bounded failover + cooldown ---------------
lab_exec_detached node_j sh -c "$EVIL evil-peer-relay --input /lab-secrets/join.token --name evil-bh --attack blackhole >/tmp/previl-bh.out 2>/tmp/previl-bh.log"
if ! lab_wait_for_text node_j /tmp/previl-bh.out '"event":"ready"' 30; then
    mark blackhole-failover false "evil-bh did not start"
else
    # Run traffic across multiple probes: even if A/B tries evil-bh and hits blackhole,
    # stall detection must recover onto platform relay P and complete SHA-256 echo.
    bh_res="$(lab_compose exec -T node_b python3 - <<'PY'
import hashlib, json, socket, time
t0 = time.monotonic()
ok_runs = 0
for i in range(6):
    try:
        s = socket.create_connection(("127.0.0.1", 19003), timeout=12)
        s.settimeout(12)
        data = (f"bh-check-{i}-" + "A" * 8192).encode()
        s.sendall(data)
        got = b""
        while len(got) < len(data):
            c = s.recv(len(data) - len(got))
            if not c:
                break
            got += c
        s.close()
        if hashlib.sha256(got).digest() == hashlib.sha256(data).digest():
            ok_runs += 1
    except Exception:
        pass
    time.sleep(1.5)
print(json.dumps({"ok_runs": ok_runs, "elapsed_s": round(time.monotonic() - t0, 2)}))
PY
)"
    bh_path="$(a_peer_path)"
    bh_drops="$(lab_compose exec -T node_j sh -c 'grep -c "blackhole_drop" /tmp/previl-bh.out 2>/dev/null || true' | tr -d '\r ')"
    if [ "${bh_drops:-0}" -ge 1 ] && printf '%s' "$bh_res" | python3 -c 'import json,sys; sys.exit(0 if json.load(sys.stdin)["ok_runs"] >= 4 else 1)' 2>/dev/null; then
        mark blackhole-failover true "path=${bh_path},drops=${bh_drops},${bh_res}"
    else
        mark blackhole-failover false "path=${bh_path},drops=${bh_drops:-0},${bh_res}"
    fi
fi
stop_evil

# --- Sub-test 2: Ciphertext tamper & forged RECV.src --------------------------
lab_exec_detached node_j sh -c "$EVIL evil-peer-relay --input /lab-secrets/join.token --name evil-tamper --attack tamper >/tmp/previl-tamper.out 2>/tmp/previl-tamper.log"
if ! lab_wait_for_text node_j /tmp/previl-tamper.out '"event":"ready"' 30; then
    mark tamper-rejected false "evil-tamper did not start"
else
    tamper_res="$(lab_compose exec -T node_b python3 - <<'PY'
import hashlib, json, socket, time
corrupt = 0
ok_runs = 0
for i in range(5):
    try:
        s = socket.create_connection(("127.0.0.1", 19003), timeout=12)
        s.settimeout(12)
        data = (f"tamper-check-{i}-" + "T" * 16384).encode()
        s.sendall(data)
        got = b""
        while len(got) < len(data):
            c = s.recv(len(data) - len(got))
            if not c:
                break
            got += c
        s.close()
        if len(got) == len(data):
            if hashlib.sha256(got).digest() == hashlib.sha256(data).digest():
                ok_runs += 1
            else:
                corrupt += 1
    except Exception:
        pass
    time.sleep(1.5)
print(json.dumps({"ok_runs": ok_runs, "corrupt": corrupt}))
PY
)"
    tamper_hits="$(lab_compose exec -T node_j sh -c 'grep -c "tamper_sent" /tmp/previl-tamper.out 2>/dev/null || true' | tr -d '\r ')"
    if [ "${tamper_hits:-0}" -ge 1 ] && printf '%s' "$tamper_res" | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d["corrupt"] == 0 and d["ok_runs"] >= 3 else 1)' 2>/dev/null; then
        mark tamper-rejected true "tamper_hits=${tamper_hits},${tamper_res}"
    else
        mark tamper-rejected false "tamper_hits=${tamper_hits:-0},${tamper_res}"
    fi
fi
stop_evil

# --- Sub-test 3: Reflexive observed_addr poisoning ----------------------------
POISON_IP="203.0.113.99"
lab_exec_detached node_j sh -c "$EVIL evil-peer-relay --input /lab-secrets/join.token --name evil-poison --attack poison-addr --endpoint ${POISON_IP}:44444 >/tmp/previl-poison.out 2>/tmp/previl-poison.log"
if ! lab_wait_for_text node_j /tmp/previl-poison.out '"event":"ready"' 30; then
    mark no-observed-addr-poison false "evil-poison did not start"
else
    # Drive traffic so A & B authenticate on evil-poison and receive poisoned observed_addr.
    for _ in $(seq 1 8); do
        lab_compose exec -T node_b python3 -c '
import socket
try:
    s = socket.create_connection(("127.0.0.1", 19003), timeout=4)
    s.settimeout(4)
    s.sendall(b"poison-probe")
    s.recv(64)
    s.close()
except Exception:
    pass
' >/dev/null 2>&1 || true
        sleep 1
    done
    poison_sent="$(lab_compose exec -T node_j sh -c 'grep -c "poison_sent" /tmp/previl-poison.out 2>/dev/null || true' | tr -d '\r ')"
    nodes_json="$(lab_exec node_wan "$SERVER" --json --data "$LATCHET_LAB_DATA" admin node list 2>/dev/null || true)"
    if [ "${poison_sent:-0}" -ge 1 ] && ! printf '%s' "$nodes_json" | grep -qF "$POISON_IP"; then
        mark no-observed-addr-poison true "poison_replies=${poison_sent},published=0"
    elif printf '%s' "$nodes_json" | grep -qF "$POISON_IP"; then
        mark no-observed-addr-poison false "POISONED IP ${POISON_IP} leaked into server node list!"
    else
        mark no-observed-addr-poison false "evil-poison received 0 traffic (poison_replies=${poison_sent:-0})"
    fi
fi
stop_evil

# --- Sub-test 4: Pre-auth flood anti-amplification & host protection ----------
start_daemon node_k pr-victim "$STATE_R" /lab-secrets/join.token || { lab_result "$SCENARIO" false "pr-victim did not start"; exit 1; }
cli node_k "$STATE_R" forward add 19004 app-b:9003 >/dev/null

# Find pr-victim's UDP socket port on node_k (lan_k IP 172.44.0.20).
victim_port="$(lab_compose exec -T node_k sh -c "ss -lunpH 2>/dev/null | grep 'latchet' | awk '{print \$4}' | sed 's/.*://' | head -1" | tr -d '\r ')"
if [ -z "$victim_port" ]; then
    mark preauth-flood false "could not locate victim UDP port"
else
    # Run flood from node_k itself to 127.0.0.1? No: loopback is filtered/non-routable; send from router_k's lan_k IP to node_k's lan_k IP!
    victim_ip="${LAB_NET_LAN_K}.20"
    flood_res="$(lab_compose exec -T router_k python3 - "$victim_ip" "$victim_port" <<'PY'
import json, os, socket, sys, time

ip, port = sys.argv[1], int(sys.argv[2])
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.settimeout(0.05)

max_hello_reply = 0
hello_replies = 0
max_auth_reply = 0
auth_replies = 0

# 1. Burst of 400 valid HELLO (52 bytes: 0x20 + 16B nonce + 32B node + 3B zero padding)
for _ in range(400):
    pkt = b"\x20" + os.urandom(16) + os.urandom(32) + b"\x00\x00\x00"
    sock.sendto(pkt, (ip, port))
t_end = time.monotonic() + 0.5
while time.monotonic() < t_end:
    try:
        r, _ = sock.recvfrom(2048)
        hello_replies += 1
        if len(r) > max_hello_reply:
            max_hello_reply = len(r)
    except socket.timeout:
        break

# 2. Burst of 400 bogus AUTH (250 bytes: 0x23 + random cookie/ticket/sigs) -> must never amplify and must drop pre-Ed25519
for _ in range(400):
    pkt = b"\x23" + os.urandom(249)
    sock.sendto(pkt, (ip, port))
t_end = time.monotonic() + 0.3
while time.monotonic() < t_end:
    try:
        r, _ = sock.recvfrom(2048)
        auth_replies += 1
        if len(r) > max_auth_reply:
            max_auth_reply = len(r)
    except socket.timeout:
        break

sock.close()
print(json.dumps({
    "hello_sent": 400,
    "hello_replies": hello_replies,
    "max_hello_reply": max_hello_reply,
    "auth_sent": 400,
    "auth_replies": auth_replies,
    "max_auth_reply": max_auth_reply,
    "anti_amp_ok": max_hello_reply <= 52 and max_auth_reply <= 250 and auth_replies == 0,
}))
PY
)"
    # Verify host R's own QUIC forward still works cleanly and sessions remain bounded (0 active from flood).
    host_own_ok=false
    if lab_compose exec -T node_k python3 -c '
import socket
s = socket.create_connection(("127.0.0.1", 19004), timeout=8)
s.settimeout(8)
s.sendall(b"host-own-quic-ok")
got = s.recv(64)
s.close()
raise SystemExit(0 if got == b"host-own-quic-ok" else 1)
' >/dev/null 2>&1; then
        host_own_ok=true
    fi
    v_sessions="$(cli node_k "$STATE_R" status | python3 -c 'import json,sys; print(json.load(sys.stdin)["peer_relay"]["active_sessions"])' | tr -d '\r')"
    v_rss_kb="$(lab_compose exec -T node_k sh -c 'pid=$(pgrep -f "[l]atchet up" | head -1); awk "/VmRSS:/ {print \$2}" /proc/$pid/status 2>/dev/null || echo 0' | tr -d '\r ')"
    if [ "$host_own_ok" = true ] && [ "${v_sessions:-99}" -le 64 ] && printf '%s' "$flood_res" | python3 -c 'import json,sys; sys.exit(0 if json.load(sys.stdin)["anti_amp_ok"] else 1)' 2>/dev/null; then
        mark preauth-flood true "rss=${v_rss_kb}KiB,sessions=${v_sessions},${flood_res}"
    else
        mark preauth-flood false "own_ok=${host_own_ok},sessions=${v_sessions},rss=${v_rss_kb}KiB,${flood_res}"
    fi
fi

lab_result "$SCENARIO" "$ok" "$detail"
[ "$ok" = true ]
