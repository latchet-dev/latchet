#!/usr/bin/env bash
# tun-routes: TUN mode routes each peer by itself, never a range.
#
# The control plane hands out addresses from 10.235.0.0/24, a range of its own
# as hosted networks use. node_a runs --tun --local-proxy; node_b, node_c
# and later node_d are plain peers. Before node_a starts, its host already has a
# host route for node_c's address through another interface, as another VPN
# would.
#
# Steps:
#   device-host-address   latchet0 carries node_a's address as /32
#   status-range          status (human and --json tun.overlay) names the
#                         network's own range 10.235.0.0/24, not the default
#   no-range-route        no route through latchet0 covers more than one address
#                         except Latchet's reserved blocks in 100.127.0.0/16
#                         (relay hops, mapped ranges); 10.192.0.0/10, 10.235.0.0/24 and
#                         100.64.0.0/10 are routed nowhere
#   peer-route            node_b's address has a /32 route with metric 1024
#   peer-reachable        node_b answers ping through the device
#   identical-skipped     node_c's existing host route keeps its interface, and
#                         status reports the address as skipped
#   rules-list-peers      the local proxy's rule set lists node_b's /32 and no
#                         range of the overlay
#   peer-added            node_d joins and gets its route
#   peer-removed          node_b is removed from the network and loses its route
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

wait_ip() { # SERVICE -> prints the overlay address once registered
    local deadline=$((SECONDS + 90)) ip
    while [ "$SECONDS" -lt "$deadline" ]; do
        ip="$(status_of "$1" | python3 -c '
import json, sys
try:
    s = json.load(sys.stdin)
except ValueError:
    sys.exit(1)
if s.get("control", {}).get("state") == "registered" and s.get("ip"):
    print(s["ip"])' 2>/dev/null)"
        if [ -n "$ip" ]; then
            printf '%s' "$ip"
            return 0
        fi
        sleep 0.5
    done
    return 1
}

route_of() { # ADDRESS -> the line `ip route show ADDRESS/32` prints
    a ip -4 route show "$1/32" 2>/dev/null | tr -d '\r' | head -1
}

wait_route() { # ADDRESS present|absent
    local deadline=$((SECONDS + 30)) line
    while [ "$SECONDS" -lt "$deadline" ]; do
        line="$(route_of "$1")"
        if [ "$2" = present ] && printf '%s' "$line" | grep -q 'dev latchet0'; then return 0; fi
        if [ "$2" = absent ] && ! printf '%s' "$line" | grep -q 'dev latchet0'; then return 0; fi
        sleep 0.5
    done
    return 1
}

lab_reset
if ! lab_network_init --overlay "$OVERLAY" || ! lab_server_start; then
    lab_result "$SCENARIO" false "the control plane did not start"
    trap - EXIT
    exit 1
fi
mapfile -t lock_args < <(lab_lock_args)

start_node node_b trb
start_node node_c trc
b_ip="$(wait_ip node_b)" || fail_step "peers-registered" "node_b did not register"
c_ip="$(wait_ip node_c)" || fail_step "peers-registered" "node_c did not register"
case "$b_ip" in 10.235.0.*) ;; *) fail_step "overlay-range" "node_b got [$b_ip]" ;; esac

# Another "VPN" already routes node_c's address on node_a.
a sh -c "ip link add trvpn0 type dummy && ip link set trvpn0 up && ip route add $c_ip/32 dev trvpn0"

start_node node_a tra --tun --local-proxy
a_ip="$(wait_ip node_a)" || fail_step "tun-registered" "node_a did not register"
deadline=$((SECONDS + 30))
until a ip -o link show latchet0 >/dev/null 2>&1; do
    [ "$SECONDS" -lt "$deadline" ] || break
    sleep 0.5
done

address="$(a ip -4 -o addr show dev latchet0 2>/dev/null | tr -d '\r')"
if printf '%s' "$address" | grep -q "inet $a_ip/32 "; then pass_step "device-host-address"; else
    fail_step "device-host-address" "$address"
fi

json_range="$(status_of node_a | python3 -c '
import json, sys
print((json.load(sys.stdin).get("tun") or {}).get("overlay", ""))' 2>/dev/null)"
human="$(a "$LATCHET" --state-dir "$STATE" status 2>/dev/null | tr -d '\r' | grep '^tun ')"
if [ "$json_range" = "$OVERLAY" ] && printf '%s' "$human" | grep -q "for $OVERLAY\($\|,\)"; then
    pass_step "status-range"
else
    fail_step "status-range" "json=[$json_range] human=[$human]"
fi

wait_route "$b_ip" present
wide="$(a sh -c 'ip -4 route show table all dev latchet0' 2>/dev/null | tr -d '\r' | awk '{print $1}' \
    | grep '/' | grep -v '/32$' | grep -v -x -e '100.127.0.0/24' -e '100.127.128.0/17' -e '100.127.128.0/18' -e '100.127.192.0/18' | tr '\n' ' ')"
ranges="$(a sh -c 'ip -4 route show table all' 2>/dev/null | tr -d '\r' | awk '{print $1}' \
    | grep -x -e '10.192.0.0/10' -e '10.235.0.0/24' -e '100.64.0.0/10' | tr '\n' ' ')"
if [ -z "$wide" ] && [ -z "$ranges" ]; then pass_step "no-range-route"; else
    fail_step "no-range-route" "through latchet0: [$wide] ranges: [$ranges]"
fi

line="$(route_of "$b_ip")"
if printf '%s' "$line" | grep -q 'dev latchet0' && printf '%s' "$line" | grep -q 'metric 1024'; then
    pass_step "peer-route"
else
    fail_step "peer-route" "[$line]"
fi

pinged="$(a ping -c 3 -W 2 "$b_ip" 2>&1 | tr -d '\r')"
if printf '%s' "$pinged" | grep -q ' 0% packet loss\| [12] received'; then pass_step "peer-reachable"; else
    fail_step "peer-reachable" "$(printf '%s' "$pinged" | tail -2 | tr '\n' ' ')"
fi

got="$(a ip -4 route get "$c_ip" 2>/dev/null | tr -d '\r' | head -1)"
skipped="$(status_of node_a | python3 -c '
import json, sys
s = json.load(sys.stdin)
for item in (s.get("tun") or {}).get("checks", {}).get("skipped_routes", []):
    print(item["range"], "|", item["with"])' 2>/dev/null)"
if printf '%s' "$got" | grep -q 'dev trvpn0' && printf '%s' "$skipped" | grep -q "overlay address $c_ip .*trvpn0"; then
    pass_step "identical-skipped"
else
    fail_step "identical-skipped" "route=[$got] skipped=[$skipped]"
fi

rules="$(a curl -sS -m 10 http://127.0.0.1:7378/latchet/rules/clash.yaml 2>&1 | tr -d '\r')"
if printf '%s' "$rules" | grep -q "IP-CIDR,$b_ip/32,no-resolve" \
    && ! printf '%s' "$rules" | grep -q -e '10\.235\.0\.0' -e '100\.64\.0\.0/10' -e '10\.192\.0\.0'; then
    pass_step "rules-list-peers"
else
    fail_step "rules-list-peers" "$(printf '%s' "$rules" | grep IP-CIDR | tr '\n' ' ')"
fi

start_node node_d trd
d_ip="$(wait_ip node_d)" || fail_step "peer-added" "node_d did not register"
if [ -n "${d_ip:-}" ] && wait_route "$d_ip" present; then pass_step "peer-added"; else
    fail_step "peer-added" "no route for [$d_ip]: $(a ip -4 route show dev latchet0 | tr '\n' ' ')"
fi

lab_compose exec -T node_b "$LATCHET" down --state-dir "$STATE" >/dev/null 2>&1 || true
if admin node remove trb >/dev/null 2>&1 && wait_route "$b_ip" absent; then pass_step "peer-removed"; else
    fail_step "peer-removed" "$(route_of "$b_ip")"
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
