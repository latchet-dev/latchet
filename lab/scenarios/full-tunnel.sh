#!/usr/bin/env bash
# full-tunnel: a Linux client sends the traffic no more specific route claims
# through an exit router with --exit-node, while its LAN and another VPN's route
# keep their path and the daemon's own sockets stay out of the tunnel.
#
# node_a (behind router_a) runs the daemon with --tun --exit-node. Before it
# starts, node_a also has a "VPN" interface with a route for 192.0.2.0/24.
# node_d (behind router_d) is the exit router. A throwaway container on the WAN
# owns the "public" address 203.0.113.9 (a documentation range, which an exit
# route does not refuse) and answers with the source address it sees, over TCP
# and UDP. Router_a and router_d both route that address to the container, so a
# leak from the client would show router_a's WAN address instead of router_d's.
#
# Steps:
#   mark-zero-refused, mark-refused   a mark of zero and a host that rejects marks
#                           fail up
#   exit-needs-tun          --exit-node without --tun is refused
#   rules-installed         the daemon added its two policy rules and the table
#                           route once the exit route arrived, and the rule of
#                           a daemon killed with another mark is gone
#   lan-keeps-path          the client's LAN still leaves through its interface
#   vpn-keeps-path          the VPN's specific route still leaves through its own
#                           interface
#   rules-split             the kernel routes unmarked traffic into the TUN
#                           device and marked traffic out of the real interface
#   exit-http, exit-udp     a request to the public address arrives from the exit
#                           router's WAN address, over TCP and UDP
#   direct-path             the exit router stays on a direct path
#   control-registered      the control channel survives the rules
#   no-leak-into-tun        no packet to the WAN network entered the TUN device
#   doctor-egress           the doctor does not call the setup an error
#   rules-return            rules another program removed, as systemd-networkd
#                           does when it restarts, are back within seconds
#   off-clean               after latchet down the rules and the table route are
#                           gone and the VPN route is untouched
#
# Usage: lab/scenarios/full-tunnel.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="full-tunnel"
LATCHET="$(lab_binary latchet)"
SERVER="$(lab_binary latchet-server)"
DATA="$LATCHET_LAB_DATA"
SECRETS="$LAB_SECRETS_DIR"
MARK=0x4c54
TABLE=19540
VPN_NET=192.0.2.0/24
VPN_HOST=192.0.2.5
PUBLIC_IP=203.0.113.9
PUBLIC_HOST_IP="${LAB_NET_WAN}.60"
PUBLIC_HOST="${LATCHET_LAB_PROJECT}-public-host"
WAN_NETWORK="${LATCHET_LAB_PROJECT}_wan"
EXIT_WAN="${LAB_NET_WAN}.13"
LEAK_WAN="${LAB_NET_WAN}.10"
CLIENT_STATE=/tmp/ft-client
EXIT_STATE=/tmp/ft-exit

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
    client sh -c "pkill -9 -f '[l]atchet up --name ftclient' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
}

remove_rules() {
    client sh -c "
        iptables -D OUTPUT -o latchet0 -d ${LAB_NET_WAN}.0/24 >/dev/null 2>&1
        ip link del ftvpn0 >/dev/null 2>&1
        true" >/dev/null 2>&1 || true
}

cleanup() {
    remove_rules
    stop_client
    lab_compose exec -T node_d "$LATCHET" --state-dir "$EXIT_STATE" down >/dev/null 2>&1 || true
    lab_compose exec -T node_d sh -c "pkill -9 -f '[l]atchet up --name ftexit' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
    lab_compose exec -T router_a ip route del "$PUBLIC_IP/32" >/dev/null 2>&1 || true
    lab_compose exec -T router_d ip route del "$PUBLIC_IP/32" >/dev/null 2>&1 || true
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

start_client() { # [extra up flags]
    lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/ft-client.token) $LATCHET up --name ftclient --tun --state-dir $CLIENT_STATE $* >/tmp/ft-client.out 2>/tmp/ft-client.log"
}

# The daemon's rules as `ip rule` prints them, one per line.
exit_rules() {
    client ip -4 rule show 2>/dev/null | tr -d '\r' | grep -E '^327(00|10):'
}

# The source address the public host reports for an HTTP request.
http_source() {
    client curl -sS -m 10 "http://$PUBLIC_IP:8080/" 2>/dev/null | tr -d '\r\n'
}

# The source address the public host reports for a UDP datagram.
udp_source() {
    client python3 - "$PUBLIC_IP" <<'PY' 2>/dev/null | tr -d '\r\n'
import socket, sys
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.settimeout(3)
for _ in range(3):
    try:
        sock.sendto(b"who", (sys.argv[1], 9000))
        print(sock.recv(64).decode())
        break
    except OSError:
        pass
PY
}

# Packets the client sent into the TUN device towards the WAN network.
tun_wan_packets() {
    client iptables -L OUTPUT -n -v -x 2>/dev/null | awk -v cidr="${LAB_NET_WAN}.0/24" '$0 ~ /latchet0/ && index($0, cidr) > 0 {print $1; exit}'
}

lab_reset
for service in node_a node_d; do
    lab_compose exec -T "$service" sh -c 'pkill -9 -f "[l]atchet up" >/dev/null 2>&1; rm -rf /tmp/ft-client /tmp/ft-exit; true' >/dev/null 2>&1 || true
done
remove_rules

if ! lab_network_init || ! lab_server_start; then
    lab_result "$SCENARIO" false "the control plane did not start"
    trap - EXIT
    exit 1
fi
mapfile -t lock_args < <(lab_lock_args)
mkdir -p "$SECRETS"
exit_token="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin key create --tags router "${lock_args[@]}" | json_field token)"
client_token="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin key create --tags client "${lock_args[@]}" | json_field token)"
printf '%s' "$exit_token" | lab_compose exec -T node_wan sh -c 'umask 077; cat > /lab-secrets/ft-exit.token'
printf '%s' "$client_token" | lab_compose exec -T node_wan sh -c 'umask 077; cat > /lab-secrets/ft-client.token'
if [ -z "$exit_token" ] || [ -z "$client_token" ]; then
    lab_result "$SCENARIO" false "the join keys were not created"
    trap - EXIT
    exit 1
fi

# --- The public host and the routes towards it -------------------------------
docker rm -f "$PUBLIC_HOST" >/dev/null 2>&1 || true
docker run -d --name "$PUBLIC_HOST" --network "$WAN_NETWORK" --ip "$PUBLIC_HOST_IP" \
    --cap-add NET_ADMIN "$LATCHET_LAB_IMAGE" sleep infinity >/dev/null
docker exec "$PUBLIC_HOST" ip addr add "$PUBLIC_IP/32" dev lo
docker exec -i "$PUBLIC_HOST" sh -c 'cat > /tmp/whoami.py' <<'PY'
import socket, sys, threading
address = sys.argv[1]

def serve_tcp():
    server = socket.socket()
    server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
    server.bind((address, 8080))
    server.listen(16)
    while True:
        conn, peer = server.accept()
        try:
            conn.recv(4096)
            body = peer[0].encode()
            conn.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(body) + body)
        finally:
            conn.close()

def serve_udp():
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind((address, 9000))
    while True:
        _, peer = sock.recvfrom(64)
        sock.sendto(peer[0].encode(), peer)

threading.Thread(target=serve_udp, daemon=True).start()
serve_tcp()
PY
docker exec -d "$PUBLIC_HOST" python3 /tmp/whoami.py "$PUBLIC_IP"
lab_compose exec -T router_a ip route replace "$PUBLIC_IP/32" via "$PUBLIC_HOST_IP"
lab_compose exec -T router_d ip route replace "$PUBLIC_IP/32" via "$PUBLIC_HOST_IP"

# --- Nodes -------------------------------------------------------------------
lab_exec_detached node_d sh -c "LATCHET_JOIN=\$(cat /lab-secrets/ft-exit.token) $LATCHET up --name ftexit --router --state-dir $EXIT_STATE >/tmp/ft-exit.out 2>/tmp/ft-exit.log"
wait_registered node_d "$EXIT_STATE" || fail_step "exit-registered" "the exit router did not register"

# A mark of zero is refused, and so is a host that rejects marks. The second
# case needs a host without the capability, which the lab gives to an
# unprivileged user.
zero="$(client "$LATCHET" up --bypass-mark 0 --state-dir /tmp/ft-refuse 2>&1 || true)"
if printf '%s' "$zero" | grep -qi 'mark'; then pass_step "mark-zero-refused"; else
    fail_step "mark-zero-refused" "$(printf '%s' "$zero" | head -c 200 | tr '\n' ' ')"
fi
refused="$(client su -s /bin/sh nobody -c "$LATCHET up --bypass-mark $MARK --state-dir /tmp/ft-refuse-nobody" 2>&1 || true)"
if printf '%s' "$refused" | grep -q 'could not mark' && printf '%s' "$refused" | grep -q 'CAP_NET_ADMIN'; then
    pass_step "mark-refused"
else
    fail_step "mark-refused" "$(printf '%s' "$refused" | head -c 300 | tr '\n' ' ')"
fi

cat > "$SECRETS/ft-policy.json" <<JSON
{"rules": [], "tests": [], "endpoints": [],
 "routes": [{"name": "exit", "via": "node:ftexit", "targets": ["0.0.0.0/0"],
             "ports": ["tcp:8080", "udp:9000"], "src": ["tag:client"]}]}
JSON
cp "$SECRETS/ft-policy.json" "$SECRETS/ft-policy-proposed.json"
proposal_id="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin policy propose /lab-secrets/ft-policy-proposed.json 2>&1 | json_field id)"
if [ -z "$proposal_id" ] || ! lab_embedded_policy_apply "$SERVER" "$DATA" "$proposal_id" "${lock_args[@]}" >/dev/null 2>&1; then
    lab_result "$SCENARIO" false "the exit route was not applied"
    trap - EXIT
    exit 1
fi

exit_no_tun="$(client "$LATCHET" up --exit-node --state-dir /tmp/ft-refuse 2>&1 || true)"
if printf '%s' "$exit_no_tun" | grep -q -- '--exit-node needs --tun'; then pass_step "exit-needs-tun"; else
    fail_step "exit-needs-tun" "$(printf '%s' "$exit_no_tun" | head -c 200 | tr '\n' ' ')"
fi

# --- The client's other networks ---------------------------------------------
client sh -c "ip link add ftvpn0 type dummy && ip link set ftvpn0 up && ip route add $VPN_NET dev ftvpn0"
lan_gateway="$(client ip -4 route show default 2>/dev/null | awk '{print $3; exit}')"

# --- With --exit-node --------------------------------------------------------
# What a daemon killed with another mark leaves behind; it must not survive.
client ip -4 rule add pref 32710 not fwmark 0x1 table "$TABLE" || fail_step "leftover-rule" "could not add it"
start_client --exit-node
if ! wait_registered node_a "$CLIENT_STATE"; then
    fail_step "client-registered" "the client did not register"
    client tail -20 /tmp/ft-client.log >&2 2>/dev/null || true
fi
deadline=$((SECONDS + 30))
until client ip -o link show latchet0 >/dev/null 2>&1; do
    [ "$SECONDS" -lt "$deadline" ] || break
    sleep 0.5
done
client iptables -I OUTPUT -o latchet0 -d "${LAB_NET_WAN}.0/24" || fail_step "counter" "iptables failed"

# The rules arrive with the exit route in the network map.
rules=""
for _ in $(seq 1 40); do
    rules="$(exit_rules)"
    [ "$(printf '%s\n' "$rules" | grep -c .)" = 2 ] && break
    sleep 0.5
done
table="$(client ip -4 route show table "$TABLE" 2>/dev/null | tr -d '\r')"
if printf '%s' "$rules" | grep -q '^32700:.*lookup main suppress_prefixlength 0' \
    && printf '%s' "$rules" | grep -q "^32710:.*not from all fwmark $MARK lookup $TABLE" \
    && printf '%s' "$table" | grep -q '^default dev latchet0'; then
    pass_step "rules-installed"
else
    fail_step "rules-installed" "rules=[$rules] table=[$table]"
fi

lan_route="$(client ip -4 route get "$lan_gateway" 2>/dev/null | head -1)"
if [ -n "$lan_gateway" ] && printf '%s' "$lan_route" | grep -q ' dev ' && ! printf '%s' "$lan_route" | grep -q latchet0; then pass_step "lan-keeps-path"; else
    fail_step "lan-keeps-path" "gateway=[$lan_gateway] route=[$lan_route]"
fi
vpn_route="$(client ip -4 route get "$VPN_HOST" 2>/dev/null | head -1)"
if printf '%s' "$vpn_route" | grep -q 'dev ftvpn0'; then pass_step "vpn-keeps-path"; else
    fail_step "vpn-keeps-path" "[$vpn_route]"
fi

unmarked_route="$(client ip -4 route get "$EXIT_WAN" 2>/dev/null | head -1)"
marked_route="$(client ip -4 route get "$EXIT_WAN" mark $MARK 2>/dev/null | head -1)"
if printf '%s' "$unmarked_route" | grep -q 'dev latchet0' && ! printf '%s' "$marked_route" | grep -q 'dev latchet0'; then
    pass_step "rules-split"
else
    fail_step "rules-split" "unmarked=[$unmarked_route] marked=[$marked_route]"
fi

source_tcp=""
for _ in 1 2 3 4 5; do
    source_tcp="$(http_source)"
    [ "$source_tcp" = "$EXIT_WAN" ] && break
    sleep 2
done
if [ "$source_tcp" = "$EXIT_WAN" ]; then pass_step "exit-http"; else
    fail_step "exit-http" "the public host saw [$source_tcp], want $EXIT_WAN (a leak shows $LEAK_WAN)"
fi
source_udp="$(udp_source)"
if [ "$source_udp" = "$EXIT_WAN" ]; then pass_step "exit-udp"; else
    fail_step "exit-udp" "the public host saw [$source_udp], want $EXIT_WAN"
fi

# The exit router has to be reached on a direct path; give the hole punch time.
direct=false
for _ in $(seq 1 60); do
    if client "$LATCHET" --json --state-dir "$CLIENT_STATE" peers 2>/dev/null | python3 -c '
import json, sys
peers = json.load(sys.stdin)["peers"]
sys.exit(0 if any(p["name"] == "ftexit" and p.get("path") == "direct" for p in peers) else 1)' 2>/dev/null; then
        direct=true
        break
    fi
    sleep 1
done
if [ "$direct" = true ]; then pass_step "direct-path"; else
    fail_step "direct-path" "$(client "$LATCHET" --json --state-dir "$CLIENT_STATE" peers 2>&1 | head -c 400 | tr '\n' ' ')"
fi

sleep 5
if wait_registered node_a "$CLIENT_STATE"; then pass_step "control-registered"; else
    fail_step "control-registered" "the control channel dropped after the rules were installed"
fi
leaked="$(tun_wan_packets)"
if [ "$leaked" = 0 ]; then pass_step "no-leak-into-tun"; else
    fail_step "no-leak-into-tun" "$leaked packets to the WAN network entered the TUN device"
fi
report="$(client "$LATCHET" doctor --json --state-dir "$CLIENT_STATE" 2>&1 || true)"
egress="$(printf '%s' "$report" | python3 -c "
import json, sys
text = sys.stdin.read()
report = json.JSONDecoder().raw_decode(text[text.find('{'):])[0]
for check in report.get('checks', []):
    if check.get('name') == 'tun-egress':
        print(check.get('verdict'))
" 2>/dev/null)"
if [ "$egress" = ok ]; then pass_step "doctor-egress"; else fail_step "doctor-egress" "tun-egress verdict [$egress]"; fi

# The daemon can put the rules back before another command could see them gone,
# so its own log line is the proof that they were missing.
deleted="$(client sh -c 'ip -4 rule del pref 32710 && ip -4 rule del pref 32700 && echo yes' 2>&1 | tr -d '\r')"
rules=""
noticed=""
for _ in $(seq 1 50); do
    rules="$(exit_rules)"
    noticed="$(client grep -c "another program removed the exit node's routing rules" /tmp/ft-client.log 2>/dev/null | tr -d '\r')"
    [ "$(printf '%s\n' "$rules" | grep -c .)" = 2 ] && [ "${noticed:-0}" -ge 1 ] && break
    sleep 0.5
done
source_back="$(http_source)"
if [ "$deleted" = yes ] && [ "$(printf '%s\n' "$rules" | grep -c .)" = 2 ] \
    && [ "${noticed:-0}" -ge 1 ] && [ "$source_back" = "$EXIT_WAN" ]; then
    pass_step "rules-return"
else
    fail_step "rules-return" "deleted=[$deleted] noticed=[$noticed] rules=[$rules] the public host saw [$source_back]"
fi

# --- Off ---------------------------------------------------------------------
client "$LATCHET" --state-dir "$CLIENT_STATE" down >/dev/null 2>&1 || true
deadline=$((SECONDS + 15))
while client pgrep -f '[l]atchet up --name ftclient' >/dev/null 2>&1; do
    [ "$SECONDS" -lt "$deadline" ] || break
    sleep 0.25
done
left_rules="$(client ip -4 rule show 2>/dev/null | grep -E '^327(00|05|10):')"
left_table="$(client ip -4 route show table "$TABLE" 2>/dev/null | tr -d '\r')"
vpn_after="$(client ip -4 route get "$VPN_HOST" 2>/dev/null | head -1)"
if [ -z "$left_rules" ] && [ -z "$left_table" ] && printf '%s' "$vpn_after" | grep -q 'dev ftvpn0'; then
    pass_step "off-clean"
else
    fail_step "off-clean" "rules=[$left_rules] table=[$left_table] vpn=[$vpn_after]"
fi

[ "$ok" = true ]
