#!/usr/bin/env bash
# lab: exclusive
# peer-relay-nat: NAT-behind daemon R relays encrypted QUIC traffic between two
# symmetric-NAT peers A and B with zero policy rules between R and {A, B}.
#
# Topology:
#   - Control plane + embedded platform relay P on node_wan (UDP to P shaped +60ms each way)
#   - A (app-a) on node_b behind symmetric NAT (router_b)
#   - B (app-b) on node_e behind symmetric NAT (router_e)
#   - R (pr-host) daemon on node_j behind restricted-cone NAT (router_j, no port forward)
#   - SDK helper (sdk-helper) on node_k behind restricted-cone NAT (must never host)
#   - Policy allows ONLY tag:app -> tag:app (tcp:9000); tag:helper has zero policy rules.
#
# Verifies:
#   1. Control plane selects daemon R (not SDK node) and NAT punch succeeds on R's
#      existing data-plane UDP socket (zero extra listening ports).
#   2. A -> B uses path `peer-relay:pr-...`; R's `status --json` reports
#      state="forwarding", active_sessions=2, forwarded_bytes_out>0, zero peer NodeIds.
#   3. Minimised network map: R's `peers --json` contains zero entries.
#   4. 8 MiB bulk echo transfer passes SHA-256 verification; measures throughput & RTT.
#
# Usage: lab/scenarios/peer-relay-nat.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="peer-relay-nat"
LATCHET="$(lab_binary latchet)"
WAITNODE="$(lab_binary node-wait)"
WAN="${LAB_NET_WAN}"

STATE_A="/tmp/prnat-a"
STATE_B="/tmp/prnat-b"
STATE_R="/tmp/prnat-r"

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

shape_platform_udp() { # ROUTER LAN_PREFIX DELAY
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

cli() { # SERVICE STATE ARGS...
    local service="$1" state="$2"
    shift 2
    lab_compose_timeout 45 exec -T "$service" "$LATCHET" --json --state-dir "$state" "$@"
}

wait_registered() { # SERVICE STATE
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

start_daemon() { # SERVICE NAME STATE TOKEN_FILE [extra up args...]
    local service="$1" name="$2" state="$3" token="$4"
    shift 4
    lab_exec_detached "$service" sh -c '
        token="$1"; bin="$2"; name="$3"; state="$4"; shift 4
        export LATCHET_JOIN="$(cat "$token")"
        exec "$bin" up --name "$name" --state-dir "$state" "$@" >>"$state.log" 2>&1
    ' sh "$token" "$LATCHET" "$name" "$state" "$@"
    wait_registered "$service" "$state"
}

cleanup() {
    if [ -n "${trace_dir:-}" ]; then
        rm -rf "$trace_dir"
    fi
    for r in router_b router_e; do
        lab_exec "$r" nft delete table ip prnat >/dev/null 2>&1 || true
        clear_router_tc "$r"
    done
    for svc in node_b node_e node_j node_k node_wan; do
        lab_stop_helpers "$svc"
        lab_compose exec -T "$svc" sh -c "pkill -9 -f '[l]atchet up' >/dev/null 2>&1; pkill -9 -f '[p]rnat-echo' >/dev/null 2>&1; rm -rf /tmp/prnat-* ; true" >/dev/null 2>&1 || true
    done
}
trap cleanup EXIT

lab_reset
for svc in node_b node_e node_j node_k; do
    lab_compose exec -T "$svc" sh -c "pkill -9 -f '[l]atchet up' >/dev/null 2>&1; rm -rf /tmp/prnat-* ; true" >/dev/null 2>&1 || true
done

if ! lab_network_init || ! lab_server_start; then
    lab_result "$SCENARIO" false "control plane did not start"
    exit 1
fi
if ! lab_cloud_mode && ! lab_wait_for_text node_wan /tmp/server.log "embedded relay listening" 30; then
    lab_result "$SCENARIO" false "embedded relay did not start"
    exit 1
fi

# Restrict policy strictly to tag:app -> tag:app (zero rules for tag:helper).
mapfile -t lock_args < <(lab_lock_args)
lab_exec node_wan sh -ec 'cat > /tmp/prnat-policy.json' <<'JSON'
{"rules":[{"src":["tag:app"],"dst":["tag:app"],"ports":["tcp:9000"]}],"tests":[],"endpoints":[]}
JSON
proposal_id="$(lab_control_policy_propose /tmp/prnat-policy.json | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
lab_control_policy_apply "$proposal_id" "${lock_args[@]}" >/dev/null

app_token="$(lab_control_key_create "${lock_args[@]}" --tags app --reusable | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"
helper_token="$(lab_control_key_create "${lock_args[@]}" --tags helper --reusable | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"
printf '%s' "$app_token" | lab_compose exec -T node_wan sh -c 'umask 077; cat > /lab-secrets/prnat-app.token'
printf '%s' "$helper_token" | lab_compose exec -T node_wan sh -c 'umask 077; cat > /lab-secrets/prnat-helper.token'

# Shape platform relay UDP (+60ms each way = ~120ms RTT) so peer relay R (~1ms) wins on cost.
shape_platform_udp router_b "${LAB_NET_LAN_B}." 60ms || { lab_result "$SCENARIO" false "tc failed on router_b"; exit 1; }
shape_platform_udp router_e "${LAB_NET_LAN_E}." 60ms || { lab_result "$SCENARIO" false "tc failed on router_e"; exit 1; }

# Start daemon R (behind restricted-cone NAT) and SDK helper (must stay client-only).
start_daemon node_j pr-host "$STATE_R" /lab-secrets/prnat-helper.token || { lab_result "$SCENARIO" false "R did not start"; exit 1; }
lab_exec_detached node_k sh -c "LATCHET_JOIN=\$(cat /lab-secrets/prnat-helper.token) $WAITNODE --name sdk-helper >/tmp/prnat-sdk.out 2>/tmp/prnat-sdk.log"

r_status_before="$(cli node_j "$STATE_R" status)"
r_node_id="$(printf '%s' "$r_status_before" | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"])')"
r_pr_id="pr-${r_node_id:0:16}"
udp_ports_before="$(lab_compose exec -T node_j sh -c "ss -lunp 2>/dev/null | grep -c 'latchet' || true" | tr -d '\r ')"

# Start app-b (listener) and app-a (dialer) behind different symmetric NATs.
start_daemon node_e app-b "$STATE_B" /lab-secrets/prnat-app.token || { lab_result "$SCENARIO" false "app-b did not start"; exit 1; }
start_daemon node_b app-a "$STATE_A" /lab-secrets/prnat-app.token || { lab_result "$SCENARIO" false "app-a did not start"; exit 1; }

a_node_id="$(cli node_b "$STATE_A" status | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"])')"
b_node_id="$(cli node_e "$STATE_B" status | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"])')"

# Start TCP echo server on node_e:9000, expose on app-b, forward on app-a:19000.
lab_exec_detached node_e python3 -c '
import socket, threading, sys
sys.argv[0] = "prnat-echo"
srv = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
srv.bind(("127.0.0.1", 9000))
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
cli node_e "$STATE_B" expose add 9000 --target 127.0.0.1:9000 >/dev/null
cli node_b "$STATE_A" forward add 19000 app-b:9000 >/dev/null

peer_route() {
    cli "$1" "$2" peers | python3 -c '
import json, sys
print(next((p.get("path") or "" for p in json.load(sys.stdin)["peers"] if p["name"] == sys.argv[1]), ""))
' "$3"
}

# Trigger initial connection and wait for peer-relay path selection on R.
peer_path=""
reverse_path=""
deadline=$((SECONDS + 45))
while [ "$SECONDS" -lt "$deadline" ]; do
    lab_compose exec -T node_b python3 -c '
import socket
try:
    s = socket.create_connection(("127.0.0.1", 19000), timeout=3)
    s.settimeout(3)
    s.sendall(b"ping-peer-relay")
    r = s.recv(64)
    s.close()
except Exception:
    pass
' >/dev/null 2>&1 || true
    peer_path="$(peer_route node_b "$STATE_A" app-b)"
    reverse_path="$(peer_route node_e "$STATE_B" app-a)"
    if [ "$peer_path" = "peer-relay:${r_pr_id}" ] && [ "$reverse_path" = "$peer_path" ]; then
        break
    fi
    sleep 1
done

if [ "$peer_path" = "peer-relay:${r_pr_id}" ] && [ "$reverse_path" = "$peer_path" ]; then
    mark peer-relay-path true "$peer_path"
else
    mark peer-relay-path false "A=${peer_path:-none},B=${reverse_path:-none} expected=peer-relay:${r_pr_id}"
fi

# Count embedded relay UDP RECV frames on egress, including IP and UDP headers.
trace_dir="$(mktemp -d)" || exit 1
for router in router_b router_e; do
    lab_exec "$router" nft -f - <<NFT || exit 1
table ip prnat {
    chain incoming {
        type filter hook prerouting priority 0; policy accept;
        ip saddr ${WAN}.20 ip protocol udp @th,64,8 0x27 counter
    }
}
NFT
done

sample_paths() {
    local a b r p q pid failed=0
    cli node_b "$STATE_A" peers >"$trace_dir/a" & a=$!
    cli node_e "$STATE_B" peers >"$trace_dir/b" & b=$!
    cli node_j "$STATE_R" status >"$trace_dir/r" & r=$!
    lab_exec router_b nft -j list chain ip prnat incoming >"$trace_dir/p" & p=$!
    lab_exec router_e nft -j list chain ip prnat incoming >"$trace_dir/q" & q=$!
    for pid in "$a" "$b" "$r" "$p" "$q"; do
        wait "$pid" || failed=1
    done
    [ "$failed" = 0 ] || return 1
    python3 - "$trace_dir" <<'PY'
import json, pathlib, sys, time
root = pathlib.Path(sys.argv[1])
def path(side, name):
    return next(p["path"] for p in json.loads((root / side).read_text())["peers"] if p["name"] == name)
host = json.loads((root / "r").read_text())["peer_relay"]
rules = [obj for side in ("p", "q") for obj in json.loads((root / side).read_text())["nftables"]]
platform = sum(e["counter"]["bytes"] for obj in rules for e in obj.get("rule", {}).get("expr", []) if "counter" in e)
print(f'{time.monotonic():.3f}', path("a", "app-b"), path("b", "app-a"), host["forwarded_bytes_out"], platform, host["dropped_congestion"])
PY
}

echo "seconds A B peer_bytes platform_udp_bytes congestion_drops" >&2
sample_paths >>"$trace_dir/samples" || ok=false

# Measure throughput (8 MiB echo + SHA-256) and 20-sample TCP RTT over peer relay R.
lab_compose exec -T node_b python3 - >"$trace_dir/result" <<'PY' &
import hashlib, json, socket, statistics, time

# 1. RTT: 20 small request/reply round-trips on one live forwarded connection
s = socket.create_connection(("127.0.0.1", 19000), timeout=10)
s.setsockopt(socket.IPPROTO_TCP, socket.TCP_NODELAY, 1)
s.settimeout(10)
rtts = []
for i in range(20):
    payload = f"rtt-probe-{i:04d}".encode()
    t0 = time.monotonic()
    s.sendall(payload)
    got = b""
    while len(got) < len(payload):
        chunk = s.recv(len(payload) - len(got))
        if not chunk:
            raise RuntimeError("eof during rtt")
        got += chunk
    t1 = time.monotonic()
    assert got == payload
    rtts.append((t1 - t0) * 1000.0)
s.close()

# 2. Throughput: 8 MiB echo with SHA-256 verification
total = 8 * 1024 * 1024
chunk_pat = (b"latchet-peer-relay-nat-test-pattern-0123456789abcdef" * 1024)[:32768]
s = socket.create_connection(("127.0.0.1", 19000), timeout=15)
s.settimeout(30)
import threading
sent_h = hashlib.sha256()
recv_h = hashlib.sha256()
err = []
def sender():
    rem = total
    try:
        while rem > 0:
            n = min(rem, len(chunk_pat))
            view = chunk_pat[:n]
            s.sendall(view)
            sent_h.update(view)
            rem -= n
        s.shutdown(socket.SHUT_WR)
    except Exception as e:
        err.append(str(e))
t0 = time.monotonic()
th = threading.Thread(target=sender)
th.start()
got_total = 0
while got_total < total:
    data = s.recv(65536)
    if not data:
        break
    recv_h.update(data)
    got_total += len(data)
th.join()
t1 = time.monotonic()
s.close()
elapsed = max(t1 - t0, 1e-6)
mib_s = (got_total / (1024.0 * 1024.0)) / elapsed
rtts.sort()
print(json.dumps({
    "ok": (not err) and got_total == total and sent_h.hexdigest() == recv_h.hexdigest(),
    "bytes": got_total,
    "mib_s": round(mib_s, 2),
    "rtt_p50_ms": round(statistics.median(rtts), 2),
    "rtt_p95_ms": round(rtts[int(0.95 * (len(rtts) - 1))], 2),
    "err": err,
}))
PY
transfer=$!
while kill -0 "$transfer" 2>/dev/null; do
    sleep 1 & timer=$!
    sample_paths >>"$trace_dir/samples" || ok=false
    wait "$timer"
done
wait "$transfer" || ok=false
sample_paths >>"$trace_dir/samples" || ok=false
cat "$trace_dir/samples" >&2
# A short echo can finish between samples. Require both copies of the payload
# on R and bound platform traffic to a small allowance for control frames.
if awk -v expected="peer-relay:${r_pr_id}" '
    NR == 1 { peer = $4; platform = $5 }
    $2 != expected || $3 != expected { wrong = 1 }
    END { exit (wrong || $4 - peer < 2 * 8 * 1024 * 1024 || $5 - platform > 65536) }
' "$trace_dir/samples"; then
    mark transfer-path true
else
    mark transfer-path false "see path samples"
fi
meas="$(cat "$trace_dir/result")"
if printf '%s' "$meas" | python3 -c 'import json,sys; d=json.load(sys.stdin); sys.exit(0 if d.get("ok") else 1)' 2>/dev/null; then
    stats_str="$(printf '%s' "$meas" | python3 -c "import json,sys; d=json.load(sys.stdin); print(f'{d[\"mib_s\"]}MiB/s,p50={d[\"rtt_p50_ms\"]}ms,p95={d[\"rtt_p95_ms\"]}ms')")"
    mark transfer-sha256 true "$stats_str"
else
    mark transfer-sha256 false "$meas"
fi

# Verify R's status, active_sessions==2, forwarded_bytes_out>0, no peer NodeId leak, no extra UDP ports, and empty peer map.
r_status="$(cli node_j "$STATE_R" status)"
r_peers="$(cli node_j "$STATE_R" peers)"
udp_ports_after="$(lab_compose exec -T node_j sh -c "ss -lunp 2>/dev/null | grep -c 'latchet' || true" | tr -d '\r ')"

if printf '%s' "$r_status" | python3 -c '
import json, sys
d = json.load(sys.stdin)
pr = d.get("peer_relay") or {}
sys.exit(0 if (
    pr.get("state") == "forwarding"
    and pr.get("local_enabled") is True
    and pr.get("admin_allowed") is True
    and pr.get("active_sessions") == 2
    and pr.get("forwarded_bytes_in", 0) > 100000
    and pr.get("forwarded_bytes_out", 0) > 100000
    and pr.get("forwarded_packets", 0) > 100
) else 1)
' 2>/dev/null; then
    r_info="$(printf '%s' "$r_status" | python3 -c "import json,sys; pr=json.load(sys.stdin)['peer_relay']; print(f'state={pr[\"state\"]},sessions={pr[\"active_sessions\"]},bytes_in={pr[\"forwarded_bytes_in\"]},bytes_out={pr[\"forwarded_bytes_out\"]},pkts={pr[\"forwarded_packets\"]}')")"
    mark host-status true "$r_info"
else
    mark host-status false "$(printf '%s' "$r_status" | tr '\n' ' ' | head -c 300)"
fi

# Verify SDK node never hosts peer relays (peer_relay_hosting == false in admin node list).
nodes_json="$(lab_exec node_wan "$(lab_binary latchet-server)" --json --data "$LATCHET_LAB_DATA" admin node list 2>/dev/null || true)"
if printf '%s' "$nodes_json" | python3 -c '
import json, sys
nodes = json.load(sys.stdin).get("nodes", [])
sdk = [n for n in nodes if n.get("name") == "sdk-helper"]
sys.exit(0 if sdk and sdk[0].get("peer_relay_hosting") is False else 1)
' 2>/dev/null; then
    mark sdk-never-hosts true
else
    mark sdk-never-hosts false "sdk-helper missing or hosting=true"
fi

if printf '%s' "$r_status" | grep -qF "$a_node_id" || printf '%s' "$r_status" | grep -qF "$b_node_id"; then
    mark privacy-no-nodeid-leak false "relayed NodeId leaked into R status"
else
    mark privacy-no-nodeid-leak true
fi

if printf '%s' "$r_peers" | python3 -c 'import json,sys; sys.exit(0 if len(json.load(sys.stdin).get("peers", [])) == 0 else 1)' 2>/dev/null; then
    mark minimised-netmap true "0 peers on R"
else
    mark minimised-netmap false "$r_peers"
fi

if [ "${udp_ports_after:-0}" = "${udp_ports_before:-0}" ] && [ "${udp_ports_after:-0}" -ge 1 ]; then
    mark zero-extra-ports true "udp_sockets=${udp_ports_after}"
else
    mark zero-extra-ports false "before=${udp_ports_before} after=${udp_ports_after}"
fi

# Background mode closes the idle QUIC connection while both peers stay online.
cli node_b "$STATE_A" down >/dev/null || exit 1
lab_exec_detached node_b sh -c "
    export LATCHET_JOIN=\$(cat /lab-secrets/prnat-app.token) RUST_LOG=latchet_core::session=debug
    exec $WAITNODE --name app-c --power-mode background --ping app-b --ping-once >/tmp/prnat-c.out 2>/tmp/prnat-c.log
"
lab_wait_for_text node_b /tmp/prnat-c.out "peer-relay:$r_pr_id" 30 || exit 1
lab_wait_for_text node_b /tmp/prnat-c.log "closing a connection without a flow" 30 || exit 1

# Count C's KEEPALIVE packets to R before and after the idle deadline.
lab_exec router_b nft add rule ip prnat incoming ip daddr "${WAN}.50" ip protocol udp @th,64,8 0x29 counter || exit 1
keepalive_count() {
    lab_exec router_b nft -j list chain ip prnat incoming | python3 -c '
import json,sys
rules = [o["rule"] for o in json.load(sys.stdin)["nftables"] if "rule" in o]
print(next(e["counter"]["packets"] for e in rules[-1]["expr"] if "counter" in e))
'
}
sleep 65
before="$(keepalive_count)" || exit 1
sleep 12
after="$(keepalive_count)" || exit 1
keepalives=$((after - before))
if [ "$before" -gt 0 ] && [ "$keepalives" = 0 ]; then
    mark idle-expiry true "before=$before"
else
    mark idle-expiry false "before=$before keepalives=$keepalives"
fi

lab_result "$SCENARIO" "$ok" "$detail"
[ "$ok" = true ]
