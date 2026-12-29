#!/usr/bin/env bash
# full-tunnel-ipv6: on Linux, --exit-node blocks default IPv6 egress with real
# IPv6 traffic while keeping replies to incoming IPv6 connections, more
# specific IPv6 routes (LAN, another VPN, Latchet's fd00::/8 overlay), and
# marked daemon sockets working symmetrically with IPv4.
#
# Topology: node_a (behind router_a) runs --tun --exit-node. node_d (behind
# router_d) is the IPv4 exit router. A throwaway dual-stack container on the
# WAN holds 203.0.113.9 (IPv4) and 2001:db8:9::9 (IPv6) and answers with the
# source address it sees over TCP and UDP. node_a also serves an IPv6 HTTP
# endpoint on its own global address 2001:db8:1::20:8081 to test replies to
# incoming IPv6 connections from outside its LAN.
#
# Steps:
#   baseline-v6         before --exit-node, real IPv6 TCP, UDP, and incoming
#                       connections all work
#   rules-installed     the daemon added ip -6 rules 32700, 32705 (for own
#                       global IPv6), 32710 and default dev latchet0 in table 19540
#   v6-egress-blocked   real IPv6 TCP and connected UDP to 2001:db8:9::9 fail
#                       quickly (rejected by TUN) and 0 new packets reach the
#                       public host
#   v4-exit-works       IPv4 HTTP to 203.0.113.9 still exits via node_d
#   incoming-v6-reply   a WAN host connecting to node_a's own IPv6 address gets
#                       its reply over the normal default route
#   specific-v6-routes  LAN ping6, another VPN's /48, and Latchet's fd00::/8
#                       overlay all keep working
#   marked-v6-path      marked packets (0x4c54) keep their real IPv6 path
#   status-active       latchet status reports exit_node active and doctor ok
#   rules-return        deleted ip -6 rules are restored and re-block IPv6
#   route-returns       flushed table 19540 IPv6 default route is restored and
#                       re-blocks IPv6
#   off-clean           after latchet down, ip -6 rules/routes are gone, the
#                       VPN route is untouched, and IPv6 egress works again
#
# Usage: lab/scenarios/full-tunnel-ipv6.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="full-tunnel-ipv6"
LATCHET="$(lab_binary latchet)"
SERVER="$(lab_binary latchet-server)"
DATA="$LATCHET_LAB_DATA"
SECRETS="$LAB_SECRETS_DIR"
MARK=0x4c54
TABLE=19540
PUBLIC_IP4=203.0.113.9
PUBLIC_IP6=2001:db8:9::9
CLIENT_IP6=2001:db8:1::20
ROUTER_LAN_IP6=2001:db8:1::10
ROUTER_WAN_IP6=2001:db8:2::10
PUBLIC_WAN_IP6=2001:db8:2::60
VPN_NET6=2001:db8:beef::/48
VPN_HOST6=2001:db8:beef::5
PUBLIC_HOST_IP="${LAB_NET_WAN}.61"
PUBLIC_HOST="${LATCHET_LAB_PROJECT}-public-host-v6"
WAN_NETWORK="${LATCHET_LAB_PROJECT}_wan"
EXIT_WAN="${LAB_NET_WAN}.13"
CLIENT_STATE=/tmp/ft6-client
EXIT_STATE=/tmp/ft6-exit

detail=""
ok=true
fail_step() { detail="${detail}$1:FAIL($2);"; ok=false; }
pass_step() { detail="${detail}$1:ok;"; }

json_field() {
    python3 -c "import json,sys; print(json.load(sys.stdin).get('$1',''))" 2>/dev/null
}

client() { lab_compose exec -T node_a "$@"; }

stop_client() {
    client "$LATCHET" --state-dir "$CLIENT_STATE" down >/dev/null 2>&1 || true
    local deadline=$((SECONDS + 10))
    while [ "$SECONDS" -lt "$deadline" ]; do
        client test -e "$CLIENT_STATE/daemon.sock" >/dev/null 2>&1 || break
        sleep 0.25
    done
    client sh -c "pkill -9 -f '[l]atchet up --name ft6client' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
}

client_lan_if=""
router_lan_if=""
router_wan_if=""
v6_sysctls_set=false

set_container_sysctls() {
    local container="$1"
    shift
    docker run --rm --privileged --network "container:$container" "$LATCHET_LAB_IMAGE" \
        sysctl -qw "$@"
}

remove_v6_setup() {
    client sh -c "
        pkill -9 -f '[i]ncoming_v6.py' >/dev/null 2>&1
        ip link del ftvpn6 >/dev/null 2>&1
        ip -6 route del default via $ROUTER_LAN_IP6 >/dev/null 2>&1
        [ -n '$client_lan_if' ] && ip -6 addr del $CLIENT_IP6/64 dev '$client_lan_if' >/dev/null 2>&1
        true" >/dev/null 2>&1 || true
    lab_compose exec -T router_a sh -c "
        ip -6 route del $PUBLIC_IP6/128 >/dev/null 2>&1
        [ -n '$router_lan_if' ] && ip -6 addr del $ROUTER_LAN_IP6/64 dev '$router_lan_if' >/dev/null 2>&1
        [ -n '$router_wan_if' ] && ip -6 addr del $ROUTER_WAN_IP6/64 dev '$router_wan_if' >/dev/null 2>&1
        true" >/dev/null 2>&1 || true
    if [ "$v6_sysctls_set" = true ]; then
        [ -n "$client_lan_if" ] && set_container_sysctls "$(lab_container node_a)" \
            "net.ipv6.conf.${client_lan_if}.disable_ipv6=1" >/dev/null 2>&1 || true
        if [ -n "$router_lan_if" ] && [ -n "$router_wan_if" ]; then
            set_container_sysctls "$(lab_container router_a)" \
                "net.ipv6.conf.${router_lan_if}.disable_ipv6=1" \
                "net.ipv6.conf.${router_wan_if}.disable_ipv6=1" \
                "net.ipv6.conf.all.forwarding=0" >/dev/null 2>&1 || true
        fi
    fi
}

cleanup() {
    stop_client
    remove_v6_setup
    lab_compose exec -T node_d "$LATCHET" --state-dir "$EXIT_STATE" down >/dev/null 2>&1 || true
    lab_compose exec -T node_d sh -c "pkill -9 -f '[l]atchet up --name ft6exit' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
    lab_compose exec -T router_a ip route del "$PUBLIC_IP4/32" >/dev/null 2>&1 || true
    lab_compose exec -T router_d ip route del "$PUBLIC_IP4/32" >/dev/null 2>&1 || true
    docker rm -f "$PUBLIC_HOST" >/dev/null 2>&1 || true
    lab_result "$SCENARIO" "$ok" "$detail"
    [ "$ok" = true ] || exit 1
}
trap 'cleanup' EXIT

wait_registered() {
    local service="$1" state="$2" deadline=$((SECONDS + 90)) out
    while [ "$SECONDS" -lt "$deadline" ]; do
        out="$(lab_compose exec -T "$service" "$LATCHET" --json --state-dir "$state" status 2>/dev/null || true)"
        if printf '%s' "$out" | python3 -c 'import json, sys
try:
    document = json.load(sys.stdin)
except ValueError:
    sys.exit(1)
sys.exit(0 if document.get("control", {}).get("state") == "registered" else 1)' 2>/dev/null; then
            return 0
        fi
        sleep 0.5
    done
    return 1
}

v6_rules() {
    client ip -6 rule show 2>/dev/null | tr -d '\r' | grep -E '^327(00|05|10):'
}

v6_http_source() {
    client curl -6 -sS -m 5 "http://[$PUBLIC_IP6]:8080/" 2>/dev/null | tr -d '\r\n'
}

v4_http_source() {
    client curl -4 -sS -m 10 "http://$PUBLIC_IP4:8080/" 2>/dev/null | tr -d '\r\n'
}

v6_udp_source() {
    client python3 - "$PUBLIC_IP6" <<'PY' 2>/dev/null | tr -d '\r\n'
import socket, sys
sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
sock.settimeout(2)
try:
    sock.connect((sys.argv[1], 9000))
    sock.send(b"who6")
    print(sock.recv(64).decode())
except OSError:
    pass
PY
}

now_ms() {
    python3 -c 'import time; print(int(time.monotonic() * 1000))'
}

v6_hits() {
    docker exec "$PUBLIC_HOST" sh -c 'wc -l < /tmp/v6-hits 2>/dev/null || echo 0' | tr -d ' \r\n'
}

lab_reset
for service in node_a node_d; do
    lab_compose exec -T "$service" sh -c 'pkill -9 -f "[l]atchet up" >/dev/null 2>&1; rm -rf /tmp/ft6-client /tmp/ft6-exit; true' >/dev/null 2>&1 || true
done

if ! lab_network_init || ! lab_server_start; then
    lab_result "$SCENARIO" false "the control plane did not start"
    trap - EXIT
    exit 1
fi
mapfile -t lock_args < <(lab_lock_args)
mkdir -p "$SECRETS"
exit_token="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin key create --tags router "${lock_args[@]}" | json_field token)"
client_token="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin key create --tags client "${lock_args[@]}" | json_field token)"
printf '%s' "$exit_token" | lab_compose exec -T node_wan sh -c 'umask 077; cat > /lab-secrets/ft6-exit.token'
printf '%s' "$client_token" | lab_compose exec -T node_wan sh -c 'umask 077; cat > /lab-secrets/ft6-client.token'
if [ -z "$exit_token" ] || [ -z "$client_token" ]; then
    lab_result "$SCENARIO" false "the join keys were not created"
    trap - EXIT
    exit 1
fi

# --- Dual-stack public host and IPv6 routing on lan_a <-> router_a <-> wan ---
docker rm -f "$PUBLIC_HOST" >/dev/null 2>&1 || true
docker run -d --name "$PUBLIC_HOST" --network "$WAN_NETWORK" --ip "$PUBLIC_HOST_IP" \
    --cap-add NET_ADMIN "$LATCHET_LAB_IMAGE" sleep infinity >/dev/null

client_lan_if="$(client ip -4 route show default | awk '{for(i=1;i<=NF;i++) if($i=="dev"){print $(i+1); exit}}' | tr -d '\r')"
router_lan_if="$(lab_compose exec -T router_a ip -o -4 addr show | awk -v ip="${LAB_NET_LAN_A}.10/" 'index($0, ip) {print $2; exit}' | tr -d '\r')"
router_wan_if="$(lab_compose exec -T router_a ip -o -4 addr show | awk -v ip="${LAB_NET_WAN}.10/" 'index($0, ip) {print $2; exit}' | tr -d '\r')"
pub_wan_if="$(docker exec "$PUBLIC_HOST" ip -o -4 addr show | awk -v ip="$PUBLIC_HOST_IP/" 'index($0, ip) {print $2; exit}' | tr -d '\r')"

# Docker disables IPv6 on interfaces of IPv4-only networks and mounts /proc/sys
# read-only inside non-privileged containers, so enable IPv6 and router_a
# forwarding in each container's network namespace without touching compose.yml.
v6_sysctls_set=true
if ! set_container_sysctls "$(lab_container node_a)" \
        net.ipv6.conf.all.disable_ipv6=0 \
        net.ipv6.conf.default.disable_ipv6=0 \
        "net.ipv6.conf.${client_lan_if}.disable_ipv6=0" \
    || ! set_container_sysctls "$(lab_container router_a)" \
        net.ipv6.conf.all.disable_ipv6=0 \
        net.ipv6.conf.default.disable_ipv6=0 \
        "net.ipv6.conf.${router_lan_if}.disable_ipv6=0" \
        "net.ipv6.conf.${router_wan_if}.disable_ipv6=0" \
        net.ipv6.conf.all.forwarding=1 \
    || ! set_container_sysctls "$PUBLIC_HOST" \
        net.ipv6.conf.all.disable_ipv6=0 \
        net.ipv6.conf.default.disable_ipv6=0 \
        "net.ipv6.conf.${pub_wan_if}.disable_ipv6=0"; then
    fail_step "baseline-v6" "could not enable IPv6 sysctls in lab container network namespaces"
    exit 1
fi

client sh -c "
    ip -6 addr replace $CLIENT_IP6/64 dev $client_lan_if nodad
    ip -6 route replace default via $ROUTER_LAN_IP6 dev $client_lan_if
    ip link add ftvpn6 type dummy && ip link set ftvpn6 up
    ip -6 addr replace 2001:db8:cafe::1/64 dev ftvpn6 nodad
    ip -6 route replace $VPN_NET6 dev ftvpn6
"
lab_compose exec -T router_a sh -c "
    ip -6 addr replace $ROUTER_LAN_IP6/64 dev $router_lan_if nodad
    ip -6 addr replace $ROUTER_WAN_IP6/64 dev $router_wan_if nodad
    ip -6 route replace $PUBLIC_IP6/128 via $PUBLIC_WAN_IP6 dev $router_wan_if
    ip route replace $PUBLIC_IP4/32 via $PUBLIC_HOST_IP
"
lab_compose exec -T router_d ip route replace "$PUBLIC_IP4/32" via "$PUBLIC_HOST_IP"
docker exec "$PUBLIC_HOST" sh -c "
    ip addr replace $PUBLIC_IP4/32 dev lo
    ip -6 addr replace $PUBLIC_WAN_IP6/64 dev $pub_wan_if nodad
    ip -6 addr replace $PUBLIC_IP6/128 dev lo nodad
    ip -6 route replace 2001:db8:1::/64 via $ROUTER_WAN_IP6 dev $pub_wan_if
    : > /tmp/v6-hits
"

docker exec -i "$PUBLIC_HOST" sh -c 'cat > /tmp/whoami_ds.py' <<'PY'
import socket, sys, threading

ip4, ip6 = sys.argv[1], sys.argv[2]

def record_v6(tag):
    with open("/tmp/v6-hits", "a") as f:
        f.write(tag + "\n")

def serve_tcp(family, addr, track):
    s = socket.socket(family, socket.SOCK_STREAM)
    s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    s.bind((addr, 8080))
    s.listen(16)
    while True:
        conn, peer = s.accept()
        try:
            if track:
                record_v6("tcp")
            conn.recv(4096)
            body = peer[0].encode()
            conn.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(body) + body)
        finally:
            conn.close()

def serve_udp6():
    s = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
    s.bind((ip6, 9000))
    while True:
        _, peer = s.recvfrom(64)
        record_v6("udp")
        s.sendto(peer[0].encode(), peer)

threading.Thread(target=serve_tcp, args=(socket.AF_INET, ip4, False), daemon=True).start()
threading.Thread(target=serve_udp6, daemon=True).start()
serve_tcp(socket.AF_INET6, ip6, True)
PY
docker exec -d "$PUBLIC_HOST" python3 /tmp/whoami_ds.py "$PUBLIC_IP4" "$PUBLIC_IP6"

# Incoming IPv6 listener on node_a's own global address.
client sh -c 'cat > /tmp/incoming_v6.py' <<'PY'
import socket, sys
s = socket.socket(socket.AF_INET6, socket.SOCK_STREAM)
s.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
s.bind((sys.argv[1], 8081))
s.listen(16)
while True:
    conn, peer = s.accept()
    try:
        conn.recv(4096)
        body = ("incoming-ok:" + peer[0]).encode()
        conn.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(body) + body)
    finally:
        conn.close()
PY
lab_exec_detached node_a python3 /tmp/incoming_v6.py "$CLIENT_IP6"

# --- Baseline: real IPv6 works before --exit-node ----------------------------
base_tcp=""
for _ in $(seq 1 15); do
    base_tcp="$(v6_http_source)"
    [ "$base_tcp" = "$CLIENT_IP6" ] && break
    sleep 0.5
done
base_udp="$(v6_udp_source)"
base_in="$(docker exec "$PUBLIC_HOST" curl -6 --interface "$PUBLIC_IP6" -sS -m 5 "http://[$CLIENT_IP6]:8081/" 2>/dev/null | tr -d '\r\n')"
if [ "$base_tcp" = "$CLIENT_IP6" ] && [ "$base_udp" = "$CLIENT_IP6" ] && [ "$base_in" = "incoming-ok:$PUBLIC_IP6" ]; then
    pass_step "baseline-v6"
else
    fail_step "baseline-v6" "no working IPv6 baseline before exit-node (tcp=[$base_tcp] udp=[$base_udp] incoming=[$base_in]); stopping"
    exit 1
fi

# --- Start exit router and apply exit route policy ---------------------------
lab_exec_detached node_d sh -c "LATCHET_JOIN=\$(cat /lab-secrets/ft6-exit.token) $LATCHET up --name ft6exit --router --state-dir $EXIT_STATE >/tmp/ft6-exit.out 2>/tmp/ft6-exit.log"
wait_registered node_d "$EXIT_STATE" || fail_step "exit-registered" "the exit router did not register"
exit_ip6="$(lab_compose exec -T node_d "$LATCHET" --json --state-dir "$EXIT_STATE" status 2>/dev/null | json_field ip6)"

cat > "$SECRETS/ft6-policy.json" <<JSON
{"rules": [], "tests": [], "endpoints": [],
 "routes": [{"name": "exit", "via": "node:ft6exit", "targets": ["0.0.0.0/0"],
             "ports": ["tcp:8080"], "src": ["tag:client"]}]}
JSON
cp "$SECRETS/ft6-policy.json" "$SECRETS/ft6-policy-proposed.json"
proposal_id="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin policy propose /lab-secrets/ft6-policy-proposed.json 2>&1 | json_field id)"
if [ -z "$proposal_id" ] || ! lab_embedded_policy_apply "$SERVER" "$DATA" "$proposal_id" "${lock_args[@]}" >/dev/null 2>&1; then
    lab_result "$SCENARIO" false "the exit route was not applied"
    trap - EXIT
    exit 1
fi

# --- Start client with --tun --exit-node -------------------------------------
lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/ft6-client.token) $LATCHET up --name ft6client --tun --exit-node --state-dir $CLIENT_STATE >/tmp/ft6-client.out 2>/tmp/ft6-client.log"
wait_registered node_a "$CLIENT_STATE" || fail_step "client-registered" "the client did not register"

rules6=""
for _ in $(seq 1 40); do
    rules6="$(v6_rules)"
    [ "$(printf '%s\n' "$rules6" | grep -c .)" -ge 3 ] && break
    sleep 0.5
done
table6="$(client ip -6 route show table "$TABLE" 2>/dev/null | tr -d '\r')"
if printf '%s' "$rules6" | grep -q '^32700:.*lookup main suppress_prefixlength 0' \
    && printf '%s' "$rules6" | grep -q "^32705:.*from $CLIENT_IP6 lookup main" \
    && printf '%s' "$rules6" | grep -q "^32710:.*not from all fwmark $MARK lookup $TABLE" \
    && printf '%s' "$table6" | grep -q '^default dev latchet0'; then
    pass_step "rules-installed"
else
    fail_step "rules-installed" "rules6=[$rules6] table6=[$table6]"
fi

# --- Real public IPv6 egress is blocked quickly (0 new packets at public host)
hits_before="$(v6_hits)"
tcp_start="$(now_ms)"
blocked_tcp="$(v6_http_source)"
tcp_ms=$(( $(now_ms) - tcp_start ))
udp_start="$(now_ms)"
blocked_udp="$(v6_udp_source)"
udp_ms=$(( $(now_ms) - udp_start ))
hits_after="$(v6_hits)"
if [ -z "$blocked_tcp" ] && [ -z "$blocked_udp" ] && [ "$hits_before" = "$hits_after" ] \
    && [ "$tcp_ms" -lt 2000 ] && [ "$udp_ms" -lt 2000 ]; then
    pass_step "v6-egress-blocked"
else
    fail_step "v6-egress-blocked" "tcp=[$blocked_tcp](${tcp_ms}ms) udp=[$blocked_udp](${udp_ms}ms) hits=$hits_before->$hits_after"
fi

# --- IPv4 exit traffic still goes through node_d -----------------------------
source_v4=""
for _ in 1 2 3 4 5; do
    source_v4="$(v4_http_source)"
    [ "$source_v4" = "$EXIT_WAN" ] && break
    sleep 2
done
if [ "$source_v4" = "$EXIT_WAN" ]; then
    pass_step "v4-exit-works"
else
    fail_step "v4-exit-works" "saw [$source_v4], want $EXIT_WAN"
fi

# --- Replies to incoming IPv6 connections from an off-link host keep working -
reply_in="$(docker exec "$PUBLIC_HOST" curl -6 --interface "$PUBLIC_IP6" -sS -m 5 "http://[$CLIENT_IP6]:8081/" 2>/dev/null | tr -d '\r\n')"
if [ "$reply_in" = "incoming-ok:$PUBLIC_IP6" ]; then
    pass_step "incoming-v6-reply"
else
    fail_step "incoming-v6-reply" "got=[$reply_in]"
fi

# --- More specific IPv6 routes keep working (LAN, another VPN, fd00::/8) -----
lan_ok=false
client ping -6 -c 1 -W 2 "$ROUTER_LAN_IP6" >/dev/null 2>&1 && lan_ok=true
vpn6_route="$(client ip -6 route get "$VPN_HOST6" 2>/dev/null | head -1)"
overlay_ok=false
if [ -n "$exit_ip6" ] && client ping -6 -c 2 -W 2 "$exit_ip6" >/dev/null 2>&1; then
    overlay_ok=true
fi
if [ "$lan_ok" = true ] && printf '%s' "$vpn6_route" | grep -q 'dev ftvpn6' && [ "$overlay_ok" = true ]; then
    pass_step "specific-v6-routes"
else
    fail_step "specific-v6-routes" "lan=$lan_ok vpn6=[$vpn6_route] overlay=$overlay_ok ($exit_ip6)"
fi

# --- Marked sockets keep their real IPv6 path --------------------------------
marked_v6="$(client ip -6 route get "$PUBLIC_IP6" mark "$MARK" 2>/dev/null | head -1)"
if printf '%s' "$marked_v6" | grep -q "via $ROUTER_LAN_IP6"; then
    pass_step "marked-v6-path"
else
    fail_step "marked-v6-path" "[$marked_v6]"
fi

# --- Status stays active and doctor reports exit-node ok ---------------------
exit_state="$(client "$LATCHET" --json --state-dir "$CLIENT_STATE" status 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin).get("exit_node",{}).get("state",""))' 2>/dev/null)"
doc_verdict="$(client "$LATCHET" doctor --json --state-dir "$CLIENT_STATE" 2>&1 | python3 -c '
import json, sys
text = sys.stdin.read()
report = json.JSONDecoder().raw_decode(text[text.find("{"):])[0]
for check in report.get("checks", []):
    if check.get("name") == "exit-node":
        print(check.get("verdict", ""))
        break
' 2>/dev/null)"
if [ "$exit_state" = "active" ] && [ "$doc_verdict" = "ok" ]; then
    pass_step "status-active"
else
    fail_step "status-active" "state=[$exit_state] doctor=[$doc_verdict]"
fi

# --- Deleted ip -6 rules return within seconds -------------------------------
deleted="$(client sh -c 'ip -6 rule del pref 32710 && ip -6 rule del pref 32700 && echo yes' 2>&1 | tr -d '\r')"
rules6=""
noticed=""
for _ in $(seq 1 50); do
    rules6="$(v6_rules)"
    noticed="$(client grep -c "another program removed the exit node's routing rules" /tmp/ft6-client.log 2>/dev/null | tr -d '\r')"
    [ "$(printf '%s\n' "$rules6" | grep -c .)" -ge 3 ] && [ "${noticed:-0}" -ge 1 ] && break
    sleep 0.5
done
blocked_again="$(v6_http_source)"
if [ "$deleted" = yes ] && [ "$(printf '%s\n' "$rules6" | grep -c .)" -ge 3 ] \
    && [ "${noticed:-0}" -ge 1 ] && [ -z "$blocked_again" ]; then
    pass_step "rules-return"
else
    fail_step "rules-return" "deleted=[$deleted] noticed=[$noticed] rules6=[$rules6] tcp=[$blocked_again]"
fi

# --- Flushed table 19540 IPv6 route returns within seconds -------------------
flushed="$(client sh -c "ip -6 route flush table $TABLE && echo yes" 2>&1 | tr -d '\r')"
table6=""
for _ in $(seq 1 50); do
    table6="$(client ip -6 route show table "$TABLE" 2>/dev/null | tr -d '\r')"
    printf '%s' "$table6" | grep -q '^default dev latchet0' && break
    sleep 0.5
done
blocked_after_flush="$(v6_http_source)"
if [ "$flushed" = yes ] && printf '%s' "$table6" | grep -q '^default dev latchet0' \
    && [ -z "$blocked_after_flush" ]; then
    pass_step "route-returns"
else
    fail_step "route-returns" "flushed=[$flushed] table6=[$table6] tcp=[$blocked_after_flush]"
fi

# --- Off: clean teardown and IPv6 egress works again -------------------------
stop_client
left_rules6="$(v6_rules)"
left_table6="$(client ip -6 route show table "$TABLE" 2>/dev/null | tr -d '\r')"
vpn6_after="$(client ip -6 route get "$VPN_HOST6" 2>/dev/null | head -1)"
after_tcp="$(v6_http_source)"
if [ -z "$left_rules6" ] && [ -z "$left_table6" ] \
    && printf '%s' "$vpn6_after" | grep -q 'dev ftvpn6' \
    && [ "$after_tcp" = "$CLIENT_IP6" ]; then
    pass_step "off-clean"
else
    fail_step "off-clean" "rules6=[$left_rules6] table6=[$left_table6] vpn6=[$vpn6_after] tcp=[$after_tcp]"
fi

[ "$ok" = true ]
