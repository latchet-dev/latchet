#!/usr/bin/env bash
# tun-routes: TUN mode routes its local block in one route, never the range
# the server hands out and never a peer by itself.
#
# The control plane hands out addresses from 10.235.0.0/24, a range of its own
# as hosted networks use. node_a runs --tun --local-proxy; node_b, node_c
# and later node_d are plain peers. Before node_a starts, its host already has a
# host route for an address in that range through another interface, as another
# VPN would.
#
# Steps:
#   device-host-address   latchet0 carries the block's adapter address as /32
#   status-range          status (human and --json tun.local_block) names the local
#                         block, not the network's range 10.235.0.0/24
#   no-range-route        the only route through latchet0 is the block's /16:
#                         no /32 per peer; 10.192.0.0/10, 10.235.0.0/24 and
#                         100.64.0.0/10 are routed nowhere
#   block-route           the block route has metric 1024
#   peer-reachable        node_b answers ping by name through the device
#   assigned-untouched    that address keeps the other interface's route,
#                         nothing is reported as skipped, and node_c is still
#                         reached by name
#   peer-added            node_d joins, is named in the hosts block and answers
#   peer-removed          node_b is removed from the network: its name leaves
#                         the hosts block and its old address is refused
#   down-clean            after latchet down no route through latchet0 is left
#                         and the other interface's route is untouched
#
# Usage: lab/scenarios/tun-routes.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="tun-routes"
LATCHET="$(lab_binary latchet)"
SERVER="$(lab_binary latchet-server)"
DATA="$LATCHET_LAB_DATA"
OVERLAY=10.235.0.0/24
STATE=/tmp/tr-state

detail=""
ok=true
pass_step() { detail="${detail}$1:ok;"; }
fail_step() { detail="${detail}$1:FAIL($2);"; ok=false; }

a() { lab_compose exec -T node_a "$@"; }
admin() { lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin "$@"; }
json_field() {
    python3 -c "import json,sys; print(json.load(sys.stdin).get('$1',''))" 2>/dev/null
}

cleanup() {
    for service in node_a node_b node_c node_d; do
        lab_compose exec -T "$service" "$LATCHET" down --state-dir "$STATE" >/dev/null 2>&1 || true
    done
    a ip link del trvpn0 >/dev/null 2>&1 || true
    lab_result "$SCENARIO" "$ok" "$detail"
    [ "$ok" = true ]
}
trap 'cleanup' EXIT

start_node() { # SERVICE NAME [extra flags]
    local service="$1" name="$2" token
    shift 2
    token="$(admin key create --tags "$name" "${lock_args[@]}" | json_field token)"
    printf '%s' "$token" | lab_compose exec -T node_wan sh -c "umask 077; cat > /lab-secrets/tr-$name.token"
    lab_compose exec -T "$service" sh -c "pkill -9 -f '[l]atchet up --name $name' >/dev/null 2>&1; rm -rf $STATE; true" >/dev/null 2>&1
    lab_exec_detached "$service" sh -c "LATCHET_JOIN=\$(cat /lab-secrets/tr-$name.token) $LATCHET up --name $name --state-dir $STATE $* >/tmp/tr-$name.out 2>/tmp/tr-$name.log"
}

status_of() { # SERVICE
    lab_compose exec -T "$1" "$LATCHET" --json --state-dir "$STATE" status 2>/dev/null
}

wait_registered() { # SERVICE
    local deadline=$((SECONDS + 90))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if status_of "$1" | python3 -c '
import json, sys
try:
    s = json.load(sys.stdin)
except ValueError:
    sys.exit(1)
sys.exit(0 if s.get("control", {}).get("state") == "registered" else 1)' 2>/dev/null; then
            return 0
        fi
        sleep 0.5
    done
    return 1
}

# The first IPv4 address node_a resolves NAME to.
addr_of() { # NAME
    a getent ahostsv4 "$1" 2>/dev/null | tr -d '\r' | awk 'NR==1 {print $1}'
}

wait_name() { # NAME present|absent
    local deadline=$((SECONDS + 30))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if [ "$2" = present ] && [ -n "$(addr_of "$1")" ]; then return 0; fi
        if [ "$2" = absent ] && [ -z "$(addr_of "$1")" ]; then return 0; fi
        sleep 0.5
    done
    return 1
}

refused() { # ADDRESS PORT
    [ "$(a python3 -c '
import socket, sys
s = socket.socket()
s.settimeout(5)
try:
    s.connect((sys.argv[1], int(sys.argv[2])))
    print("connected")
except ConnectionRefusedError:
    print("refused")
except OSError as error:
    print("other", error)
' "$1" "$2" 2>&1 | tr -d '\r')" = refused ]
}

route_of() { # ADDRESS -> the line `ip route show ADDRESS/32` prints
    a ip -4 route show "$1/32" 2>/dev/null | tr -d '\r' | head -1
}

lab_reset
if ! lab_network_init --overlay "$OVERLAY" || ! lab_server_start; then
    lab_result "$SCENARIO" false "the control plane did not start"
    trap - EXIT
    exit 1
fi
mapfile -t lock_args < <(lab_lock_args)

SUFFIX="$(sed -n "s/^pub const DOMAIN_SUFFIX: &str = \"\(.*\)\";/\1/p" "$ROOT_DIR/crates/latchet-proto/src/naming.rs")"
lab_exec_detached node_c sh -c "python3 -u /lab/identity_http.py c 8080 >/tmp/tr-identity-c.out 2>&1"
lab_exec_detached node_b sh -c "python3 -u /lab/identity_http.py b 8080 >/tmp/tr-identity-b.out 2>&1"
start_node node_b trb
start_node node_c trc
wait_registered node_b || fail_step "peers-registered" "node_b did not register"
wait_registered node_c || fail_step "peers-registered" "node_c did not register"
for service in node_b node_c; do
    lab_compose exec -T "$service" "$LATCHET" expose add 8000 --target 127.0.0.1:8080 --state-dir "$STATE" >/dev/null 2>&1 \
        || fail_step "expose" "$service could not publish 8000"
done
# An address in the network's own range that another VPN routes on node_a.
c_ip=10.235.0.77

# Another "VPN" already routes that address on node_a.
a sh -c "ip link add trvpn0 type dummy && ip link set trvpn0 up && ip route add $c_ip/32 dev trvpn0"

start_node node_a tra --tun --local-proxy
wait_registered node_a || fail_step "tun-registered" "node_a did not register"
deadline=$((SECONDS + 30))
until a ip -o link show latchet0 >/dev/null 2>&1; do
    [ "$SECONDS" -lt "$deadline" ] || break
    sleep 0.5
done

block="$(status_of node_a | python3 -c '
import json, sys
print((json.load(sys.stdin).get("tun") or {}).get("local_block", ""))' 2>/dev/null)"
prefix="${block%%.0.0/16}"
address="$(a ip -4 -o addr show dev latchet0 2>/dev/null | tr -d '\r')"
if [ -n "$block" ] && printf '%s' "$address" | grep -q "inet $prefix.1.1/32 "; then pass_step "device-host-address"; else
    fail_step "device-host-address" "block=[$block] $address"
fi

human="$(a "$LATCHET" --state-dir "$STATE" status 2>/dev/null | tr -d '\r' | grep '^tun ')"
case "$block" in
    */16) block_ok=true ;;
    *) block_ok=false ;;
esac
if [ "$block_ok" = true ] && [ "$block" != "$OVERLAY" ] && printf '%s' "$human" | grep -q "for $block\($\|,\)"; then
    pass_step "status-range"
else
    fail_step "status-range" "json=[$block] human=[$human]"
fi

wait_name "trb.$SUFFIX" present
through="$(a sh -c 'ip -4 route show table all dev latchet0' 2>/dev/null | tr -d '\r' | awk '{print $1}' | grep -v '^local$\|^broadcast$')"
others="$(printf '%s\n' "$through" | grep -v -x -e "$block" -e "$prefix.1.1" | grep . | tr '\n' ' ')"
ranges="$(a sh -c 'ip -4 route show table all' 2>/dev/null | tr -d '\r' | awk '{print $1}' \
    | grep -x -e '10.192.0.0/10' -e '10.235.0.0/24' -e '100.64.0.0/10' | tr '\n' ' ')"
if printf '%s\n' "$through" | grep -qx "$block" && [ -z "$others" ] && [ -z "$ranges" ]; then pass_step "no-range-route"; else
    fail_step "no-range-route" "through latchet0: [$(printf '%s' "$through" | tr '\n' ' ')] ranges: [$ranges]"
fi

line="$(a ip -4 route show "$block" 2>/dev/null | tr -d '\r' | head -1)"
if printf '%s' "$line" | grep -q 'dev latchet0' && printf '%s' "$line" | grep -q 'metric 1024'; then
    pass_step "block-route"
else
    fail_step "block-route" "[$line]"
fi

pinged="$(a ping -c 3 -W 2 "trb.$SUFFIX" 2>&1 | tr -d '\r')"
if printf '%s' "$pinged" | grep -q ' 0% packet loss\| [12] received'; then pass_step "peer-reachable"; else
    fail_step "peer-reachable" "$(printf '%s' "$pinged" | tail -2 | tr '\n' ' ')"
fi

got="$(a ip -4 route get "$c_ip" 2>/dev/null | tr -d '\r' | head -1)"
skipped="$(status_of node_a | python3 -c '
import json, sys
s = json.load(sys.stdin)
for item in (s.get("tun") or {}).get("checks", {}).get("skipped_routes", []):
    print(item["range"], "|", item["with"])' 2>/dev/null)"
c_name="$(addr_of "trc.$SUFFIX")"
c_body="$(a curl -sS --max-time 5 "http://trc.$SUFFIX:8000/" 2>/dev/null | tr -d '\r\n')"
case "$c_name" in "$prefix".*) c_local=true ;; *) c_local=false ;; esac
if printf '%s' "$got" | grep -q 'dev trvpn0' && [ -z "$skipped" ] && [ "$c_local" = true ] && [ "$c_body" = c ]; then
    pass_step "assigned-untouched"
else
    fail_step "assigned-untouched" "route=[$got] skipped=[$skipped] trc=[$c_name] body=[$c_body]"
fi

start_node node_d trd
wait_registered node_d || fail_step "peer-added" "node_d did not register"
d_pinged=false
if wait_name "trd.$SUFFIX" present; then
    for _ in $(seq 1 20); do
        if a ping -c 1 -W 2 -q "trd.$SUFFIX" >/dev/null 2>&1; then d_pinged=true; break; fi
        sleep 1
    done
fi
if [ "$d_pinged" = true ]; then pass_step "peer-added"; else
    fail_step "peer-added" "trd=[$(addr_of "trd.$SUFFIX")]"
fi

b_addr="$(addr_of "trb.$SUFFIX")"
lab_compose exec -T node_b "$LATCHET" down --state-dir "$STATE" >/dev/null 2>&1 || true
if admin node remove trb >/dev/null 2>&1 && wait_name "trb.$SUFFIX" absent && [ -n "$b_addr" ] && refused "$b_addr" 8000; then
    pass_step "peer-removed"
else
    fail_step "peer-removed" "old=[$b_addr] now=[$(addr_of "trb.$SUFFIX")]"
fi

a "$LATCHET" down --state-dir "$STATE" >/dev/null 2>&1 || true
deadline=$((SECONDS + 15))
while a ip -o link show latchet0 >/dev/null 2>&1; do
    [ "$SECONDS" -lt "$deadline" ] || break
    sleep 0.5
done
left="$(a sh -c 'ip -4 route show table all' 2>/dev/null | tr -d '\r' | grep latchet0 | tr '\n' ' ')"
kept="$(route_of "$c_ip")"
if [ -z "$left" ] && printf '%s' "$kept" | grep -q 'dev trvpn0'; then pass_step "down-clean"; else
    fail_step "down-clean" "left=[$left] vpn route=[$kept]"
fi

[ "$ok" = true ]
