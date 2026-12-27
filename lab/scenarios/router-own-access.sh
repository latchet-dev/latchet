#!/usr/bin/env bash
# router-own-access: a router serves its own network, not the routes it uses.
#
# inner1 (node_c) routes its LAN to hub1 only. hub1 (node_a) runs TUN mode, so
# its system sends that LAN's addresses into its own device, and it is the
# router of a wide route over its LAN and inner1's, for vendor1 (node_b, TUN
# mode). node_a2 and node_c2 answer TCP with the source address they saw and
# echo UDP. A port that hub1 forwards for its own user is on its LAN address.
#
# Steps:
#   udp-follows-routes  a UDP association vendor1 opened through hub1 before
#                       hub1 had the route to inner1's LAN gets no answer from
#                       it once the route is there
#   hub-uses-route      hub1 reaches node_c2 through inner1, TCP and UDP
#   vendor-uses-hub     vendor1 reaches node_a2 through hub1: TCP, UDP, ping
#                       and by a name
#   refused-address     vendor1 does not reach node_c2 through hub1: TCP, UDP
#                       and ping
#   refused-name        nor by a name hub1 resolves to node_c2
#   refused-forward     nor the port hub1 forwards for its own user, which hub1
#                       itself does reach
#   service-saw-hub     node_c2 saw no more connections than hub1 opened
#
# Usage: lab/scenarios/router-own-access.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="router-own-access"
LATCHET="$(lab_binary latchet)"
SERVER="$(lab_binary latchet-server)"
DATA="$LATCHET_LAB_DATA"
STATE=/tmp/roa-state
HUB_IP=${LAB_NET_LAN_A}.20
NEAR_IP=${LAB_NET_LAN_A}.21
INNER_IP=${LAB_NET_LAN_C}.21
NAME=inner.roa.example
NEAR_NAME=near.roa.example
TCP_PORT=18080
UDP_PORT=18081
FORWARD_PORT=28080

detail=""
ok=true
fail_step() { detail="${detail}$1:FAIL($2);"; ok=false; }
pass_step() { detail="${detail}$1:ok;"; }

run_on() { local service="$1"; shift; lab_compose exec -T "$service" "$@"; }
json_field() {
    python3 -c "import json,sys; print(json.load(sys.stdin).get('$1',''))" 2>/dev/null
}
admin() { run_on node_wan "$SERVER" --json --data "$DATA" admin "$@"; }

cleanup() {
    for service in node_a node_c node_b; do
        run_on "$service" "$LATCHET" down --state-dir "$STATE" >/dev/null 2>&1 || true
    done
    for service in node_a2 node_c2; do
        run_on "$service" sh -c 'pkill -f "[r]oa-answer" >/dev/null 2>&1; true' >/dev/null 2>&1 || true
    done
    run_on node_b sh -c 'pkill -f "[r]oa-early" >/dev/null 2>&1; true' >/dev/null 2>&1 || true
    lab_result "$SCENARIO" "$ok" "$detail"
    [ "$ok" = true ] || exit 1
}
trap 'cleanup' EXIT

start_node() { # SERVICE NAME TAG [extra flags]
    local service="$1" name="$2" tag="$3"
    shift 3
    admin key create --tags "$tag" "${lock_args[@]}" | json_field token |
        run_on node_wan sh -c "umask 077; cat > /lab-secrets/roa-$name.token"
    lab_exec_detached "$service" sh -c "LATCHET_JOIN=\$(cat /lab-secrets/roa-$name.token) $LATCHET up --name $name --state-dir $STATE $* >/tmp/roa-$name.out 2>/tmp/roa-$name.log"
}

wait_registered() { # SERVICE
    local deadline=$((SECONDS + 90))
    while [ "$SECONDS" -lt "$deadline" ]; do
        [ "$(run_on "$1" "$LATCHET" --json --state-dir "$STATE" status 2>/dev/null | python3 -c '
import json, sys
try:
    print(json.load(sys.stdin)["control"]["state"])
except (ValueError, KeyError):
    pass' 2>/dev/null)" = registered ] && return 0
        sleep 0.5
    done
    return 1
}

wait_device_route() { # SERVICE ADDRESS
    local deadline=$((SECONDS + 30))
    while [ "$SECONDS" -lt "$deadline" ]; do
        run_on "$1" ip -4 route get "$2" 2>/dev/null | grep -q 'dev latchet0' && return 0
        sleep 0.5
    done
    return 1
}

# What the service answered over a new connection, or nothing.
ask_tcp() { # SERVICE HOST PORT
    run_on "$1" python3 - "$2" "$3" 2>/dev/null <<'PY' | tr -d '\r\n'
import socket, sys
try:
    with socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=6) as sock:
        sock.settimeout(6)
        print(sock.recv(64).decode(errors="replace").strip())
except OSError:
    pass
PY
}

ask_udp() { # SERVICE HOST
    run_on "$1" python3 - "$2" "$UDP_PORT" 2>/dev/null <<'PY' | tr -d '\r\n'
import socket, sys
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.settimeout(1)
for _ in range(4):
    try:
        sock.sendto(b"roa", (sys.argv[1], int(sys.argv[2])))
        print(sock.recv(64).decode())
        break
    except OSError:
        pass
PY
}

apply_policy() { # INNER_SRC
    local proposal id
    run_on node_wan sh -c 'cat > /lab-secrets/roa-policy.json' <<EOF
{"rules": [{"src": ["tag:hub"], "dst": ["tag:inner"], "ports": ["tcp:8000"]}],
 "tests": [], "endpoints": [],
 "routes": [
  {"name": "wide", "via": "node:hub1", "src": ["tag:vendor"],
   "targets": ["${LAB_NET_LAN_A}.0/24", "${LAB_NET_LAN_C}.0/24", "$NAME", "$NEAR_NAME"], "ports": ["*", "icmp"]},
  {"name": "inner", "via": "node:inner1", "src": ["$1"],
   "targets": ["${LAB_NET_LAN_C}.0/24"], "ports": ["*", "icmp"]}]}
EOF
    proposal="$(admin policy propose /lab-secrets/roa-policy.json 2>&1)" || { echo "$proposal" >&2; return 1; }
    id="$(printf '%s' "$proposal" | json_field id)"
    [ -n "$id" ] || { echo "$proposal" >&2; return 1; }
    lab_embedded_policy_apply "$SERVER" "$DATA" "$id" "${lock_args[@]}" >/dev/null
}

lab_reset
if ! lab_network_init || ! lab_server_start; then
    lab_result "$SCENARIO" false "the control plane did not start"
    trap - EXIT
    exit 1
fi
mapfile -t lock_args < <(lab_lock_args)

for service in node_a2 node_c2; do
    lab_exec_detached "$service" python3 -u -c '
import socket, sys, threading
udp = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
udp.bind(("0.0.0.0", int(sys.argv[2])))
def echo():
    while True:
        data, peer = udp.recvfrom(2048)
        udp.sendto(data, peer)
threading.Thread(target=echo, daemon=True).start()
server = socket.socket()
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("0.0.0.0", int(sys.argv[1])))
server.listen(64)
with open("/tmp/roa-answer.log", "w") as log:
    while True:
        conn, peer = server.accept()
        print(peer[0], file=log, flush=True)
        with conn:
            conn.sendall(b"answer\n")
' "$TCP_PORT" "$UDP_PORT" roa-answer
done

start_node node_c inner1 inner --router
start_node node_a hub1 hub --router --tun --forward-bind "$HUB_IP"
start_node node_b vendor1 vendor --tun
for service in node_a node_c node_b; do
    wait_registered "$service" || { fail_step registered "$service"; exit 1; }
done
run_on node_a sh -c "grep -q $NAME /etc/hosts || printf '%s\n' '$INNER_IP $NAME' '$NEAR_IP $NEAR_NAME' >> /etc/hosts"

# --- An association that is older than hub1's own route -------------------------
apply_policy tag:nobody || { fail_step policy "the first policy was not applied"; exit 1; }
wait_device_route node_b "$INNER_IP" || { fail_step wide-route "vendor1 has no route"; exit 1; }
lab_exec_detached node_b python3 -u -c '
import socket, sys, time
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.connect((sys.argv[1], int(sys.argv[2])))
sock.settimeout(0.5)
sent = answered = 0
while True:
    try:
        sock.send(b"roa")
        sent += 1
        sock.recv(64)
        answered += 1
    except OSError:
        pass
    with open("/tmp/roa-early.count", "w") as out:
        print(sent, answered, file=out)
    time.sleep(0.2)
' "$INNER_IP" "$UDP_PORT" roa-early
sleep 3
# Without the association there would be nothing for the new route to catch.
run_on node_a ss -Hun dst "$INNER_IP" 2>/dev/null | grep -q ":$UDP_PORT" \
    || fail_step early-association "hub1 has no association open"
apply_policy tag:hub || { fail_step policy "the second policy was not applied"; exit 1; }
wait_device_route node_a "$INNER_IP" || { fail_step inner-route "hub1 has no route"; exit 1; }
sleep 5
read -r sent answered < <(run_on node_b cat /tmp/roa-early.count 2>/dev/null | tr -d '\r')
if [ "${sent:-0}" -ge 5 ] && [ "${answered:-1}" -eq 0 ]; then
    pass_step udp-follows-routes
else
    fail_step udp-follows-routes "sent ${sent:-?}, answered ${answered:-?}"
fi
run_on node_b sh -c 'pkill -f "[r]oa-early"; true' >/dev/null 2>&1

# --- What each node may reach ------------------------------------------------------
tcp="$(ask_tcp node_a "$INNER_IP" "$TCP_PORT")" udp="$(ask_udp node_a "$INNER_IP")"
if [ "$tcp" = answer ] && [ "$udp" = roa ]; then pass_step hub-uses-route; else
    fail_step hub-uses-route "tcp=[$tcp] udp=[$udp]"
fi
tcp="$(ask_tcp node_b "$NEAR_IP" "$TCP_PORT")" udp="$(ask_udp node_b "$NEAR_IP")"
if run_on node_b ping -c 2 -W 2 "$NEAR_IP" >/dev/null 2>&1; then ping=answer; else ping=""; fi
run_on node_b "$LATCHET" --state-dir "$STATE" forward add 28091 --via hub1 "$NEAR_NAME:$TCP_PORT" >/dev/null 2>&1
name="$(ask_tcp node_b 127.0.0.1 28091)"
if [ "$tcp$ping$name" = answeransweranswer ] && [ "$udp" = roa ]; then pass_step vendor-uses-hub; else
    fail_step vendor-uses-hub "tcp=[$tcp] udp=[$udp] ping=[$ping] name=[$name]"
fi

# --- What vendor1 may not reach through hub1 -----------------------------------------
seen_before="$(run_on node_c2 wc -l /tmp/roa-answer.log | awk '{print $1}')"
tcp="$(ask_tcp node_b "$INNER_IP" "$TCP_PORT")" udp="$(ask_udp node_b "$INNER_IP")"
if run_on node_b ping -c 2 -W 2 "$INNER_IP" >/dev/null 2>&1; then ping=answer; else ping=""; fi
if [ -z "$tcp$udp$ping" ]; then pass_step refused-address; else
    fail_step refused-address "tcp=[$tcp] udp=[$udp] ping=[$ping]"
fi
run_on node_b "$LATCHET" --state-dir "$STATE" forward add 28090 --via hub1 "$NAME:$TCP_PORT" >/dev/null 2>&1 \
    || fail_step refused-name "the forward was not added"
tcp="$(ask_tcp node_b 127.0.0.1 28090)"
if [ -z "$tcp" ]; then pass_step refused-name; else fail_step refused-name "[$tcp]"; fi
seen_after="$(run_on node_c2 wc -l /tmp/roa-answer.log | awk '{print $1}')"
if [ -n "$seen_before" ] && [ "$seen_before" = "$seen_after" ]; then pass_step service-saw-hub; else
    fail_step service-saw-hub "$seen_before connections before, $seen_after after"
fi

run_on node_c "$LATCHET" --state-dir "$STATE" expose add 8000 --target "$INNER_IP:$TCP_PORT" >/dev/null 2>&1
run_on node_a "$LATCHET" --state-dir "$STATE" forward add "$FORWARD_PORT" inner1:8000 >/dev/null 2>&1
own="$(ask_tcp node_a "$HUB_IP" "$FORWARD_PORT")"
vendor="$(ask_tcp node_b "$HUB_IP" "$FORWARD_PORT")"
if [ "$own" = answer ] && [ -z "$vendor" ]; then pass_step refused-forward; else
    fail_step refused-forward "hub1=[$own] vendor1=[$vendor]"
fi
