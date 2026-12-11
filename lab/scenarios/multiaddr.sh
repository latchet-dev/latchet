#!/usr/bin/env bash
# multiaddr: join keys that name more than one control-plane address.
#
# Steps:
#   token-carries-m       init with two --advertise hosts puts the first in u and
#                         the rest in m
#   failover-second-address
#                         the first address drops packets, so the node hits its
#                         dial deadline and registers through the second one
#   state-keeps-endpoints state.json lists the address that answered first and
#                         the one that did not after it
#   restart-uses-saved-order
#                         the node restarts from its state directory with the
#                         first address still dropped and registers without the
#                         dial deadline, because the address that answered is
#                         tried first
#   admin-token-carries-m a token printed by admin key create lists the extra
#                         address too
#   token-without-m       a single-address network's token has no m member, which
#                         is the old token shape
#   domain-first-address  a token whose u is a DNS name registers normally
#   resolved-to-new-address
#                         the name's resolution changes in the node's container
#                         and the server restarts: the node resolves the name
#                         again on reconnect and arrives at the new address
#
# The second address in the first phase is a socat TCP relay in the proxy
# container that forwards to the real control plane, so a connection through it
# is observable in its log. The second phase uses the same relay as the new
# resolution target.
#
# Usage: lab/scenarios/multiaddr.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

LATCHET="$(lab_binary latchet)"
SERVER="$(lab_binary latchet-server)"
DATA="$LATCHET_LAB_DATA"
SCENARIO="multiaddr"
NAME="control.latchet.test"
FAILOVER_STATE="/tmp/s29-failover"
DOMAIN_STATE="/tmp/s29-domain"
FIRST_ADDRESS="${LAB_NET_WAN}.20"
RELAY_ADDRESS="${LAB_NET_WAN}.30"
CONTROL_PORT=7300

ok=true
detail=""
fail_step() { detail="${detail}$1:FAIL($2);"; ok=false; }
pass_step() { detail="${detail}$1:ok;"; }

json_field() {
    python3 -c "import json,sys; print(json.load(sys.stdin).get('$1',''))" 2>/dev/null
}

# Decode a join key and print one Python expression over its JSON members.
token_field() {
    printf '%s' "$1" | python3 -c "
import base64, json, sys
text = sys.stdin.read().strip()
payload = text.split('.', 1)[1]
payload += '=' * (-len(payload) % 4)
doc = json.loads(base64.urlsafe_b64decode(payload))
print($2)
" 2>/dev/null | tail -1
}

node_list_json() {
    lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin node list 2>/dev/null
}

node_online() {
    node_list_json | python3 -c "
import json, sys
try:
    nodes = json.load(sys.stdin).get('nodes', [])
except ValueError:
    print('no')
    raise SystemExit
row = next((node for node in nodes if node.get('name') == '$1'), None)
print('yes' if row and row.get('online') else 'no')
" 2>/dev/null | tr -d '\r' | tail -1
}

wait_online() {
    local name="$1"
    local timeout="${2:-60}"
    local deadline=$((SECONDS + timeout))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if [ "$(node_online "$name")" = "yes" ]; then return 0; fi
        sleep 0.2
    done
    return 1
}

node_down() {
    lab_compose exec -T node_a "$LATCHET" --state-dir "$1" down >/dev/null 2>&1 || true
}

socat_accepts() {
    lab_compose exec -T proxy sh -c 'grep -c "accepting connection" /tmp/socat.log 2>/dev/null || true' \
        2>/dev/null | tr -d '\r' | tail -1
}

# /etc/hosts is a bind mount inside the container, so it has to be rewritten in
# place: sed -i renames a temporary file over it, which the mount refuses.
set_control_name() {
    lab_compose exec -T node_a sh -c \
        "grep -v '$NAME' /etc/hosts > /tmp/s30-hosts; printf '%s $NAME\\n' $1 >> /tmp/s30-hosts; cat /tmp/s30-hosts > /etc/hosts"
}

clear_control_name() {
    lab_compose exec -T node_a sh -c \
        "grep -v '$NAME' /etc/hosts > /tmp/s30-hosts; cat /tmp/s30-hosts > /etc/hosts"
}

cleanup() {
    node_down "$FAILOVER_STATE"
    node_down "$DOMAIN_STATE"
    lab_compose exec -T proxy sh -c 'pkill -9 -f "[s]ocat" >/dev/null 2>&1; true' >/dev/null 2>&1 || true
    lab_compose exec -T node_a sh -c "nft delete table ip latchet_s29 >/dev/null 2>&1; true" >/dev/null 2>&1 || true
    clear_control_name >/dev/null 2>&1 || true
}
trap cleanup EXIT

# A TCP relay in the proxy container that forwards to the real control plane.
# Its debug log records every accepted connection, which is how the scenario
# proves a connection went through the second/new address.
start_relay() {
    lab_compose exec -T proxy sh -c 'pkill -9 -f "[s]ocat" >/dev/null 2>&1; rm -f /tmp/socat.log /tmp/socat.out; true' >/dev/null 2>&1 || true
    lab_exec_detached proxy sh -c \
        "socat -d -d TCP-LISTEN:$CONTROL_PORT,fork,reuseaddr TCP:$FIRST_ADDRESS:$CONTROL_PORT >/tmp/socat.out 2>/tmp/socat.log"
    local deadline=$((SECONDS + 20))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if lab_check proxy sh -c "ss -ltn | grep -q ':$CONTROL_PORT '"; then return 0; fi
        sleep 0.2
    done
    lab_compose exec -T proxy cat /tmp/socat.log >&2 2>/dev/null || true
    return 1
}

lab_reset
if ! start_relay; then
    lab_result "$SCENARIO" false "the second-address relay did not start"
    exit 1
fi

# --- Phase 1: several addresses in one token --------------------------------

if ! lab_network_init_full --listen "0.0.0.0:$CONTROL_PORT" \
        --advertise "$FIRST_ADDRESS" --advertise "$RELAY_ADDRESS"; then
    lab_result "$SCENARIO" false "init with two advertised hosts failed"
    exit 1
fi
token="$LATCHET_LAB_TOKEN"
primary="$(token_field "$token" "doc.get('u','')")"
extra="$(token_field "$token" "','.join(doc.get('m') or [])")"
if [ "$primary" = "$FIRST_ADDRESS:$CONTROL_PORT" ] && [ "$extra" = "$RELAY_ADDRESS:$CONTROL_PORT" ]; then
    pass_step "token-carries-m"
else
    fail_step "token-carries-m" "u=${primary:-none} m=${extra:-none}"
fi

if ! lab_server_start; then
    lab_result "$SCENARIO" false "the control plane did not start"
    exit 1
fi

# Drop the node's packets to the first control address, so the first dial runs
# into the 5 second deadline instead of an immediate refusal.
printf '%s\n' \
    'add table ip latchet_s29' \
    'add chain ip latchet_s29 out { type filter hook output priority 0 ; }' \
    "add rule ip latchet_s29 out ip daddr $FIRST_ADDRESS tcp dport $CONTROL_PORT drop" \
    | lab_compose exec -T node_a nft -f - || {
        lab_result "$SCENARIO" false "the first-address drop rule could not be installed"
        exit 1
    }

start_ms=$(( $(date +%s%N) / 1000000 ))
lab_exec_detached node_a sh -c \
    "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $LATCHET up --name multi-a --state-dir $FAILOVER_STATE >$FAILOVER_STATE.out 2>$FAILOVER_STATE.log"
if wait_online multi-a 60; then
    elapsed_ms=$(( ($(date +%s%N) / 1000000) - start_ms ))
    # The dropped address must cost its own 5 second deadline and nothing more:
    # a longer deadline (the old 10 second one) or a connection that never
    # reaches the second address lands outside this window.
    if [ "$elapsed_ms" -ge 4000 ] && [ "$elapsed_ms" -le 10000 ]; then
        pass_step "failover-second-address"
        detail="${detail}failover_ms:${elapsed_ms};"
    else
        fail_step "failover-second-address" "registered after ${elapsed_ms}ms"
    fi
else
    fail_step "failover-second-address" "$(lab_compose exec -T node_a tail -3 "$FAILOVER_STATE.log" 2>/dev/null | tr '\n' ' ')"
fi

saved_order="$(lab_compose exec -T node_a python3 -c "
import json
state = json.load(open('$FAILOVER_STATE/state.json'))
print(state['control'], ','.join(state.get('control_fallbacks', [])))
" 2>/dev/null | tr -d '\r' | tail -1)"
if [ "$saved_order" = "$RELAY_ADDRESS:$CONTROL_PORT $FIRST_ADDRESS:$CONTROL_PORT" ]; then
    pass_step "state-keeps-endpoints"
else
    fail_step "state-keeps-endpoints" "state.json lists [$saved_order]"
fi

# Restart from the state directory alone, the first address still dropped.
node_down "$FAILOVER_STATE"
deadline=$((SECONDS + 30))
while [ "$SECONDS" -lt "$deadline" ] && [ "$(node_online multi-a)" = "yes" ]; do sleep 0.2; done
restart_ms=$(( $(date +%s%N) / 1000000 ))
lab_exec_detached node_a sh -c \
    "$LATCHET up --state-dir $FAILOVER_STATE >$FAILOVER_STATE.out 2>$FAILOVER_STATE.log"
if wait_online multi-a 60; then
    elapsed_ms=$(( ($(date +%s%N) / 1000000) - restart_ms ))
    # The address that answered is tried first, so the dropped one costs
    # nothing; falling back to the token's order would cost its 5 second deadline.
    if [ "$elapsed_ms" -le 4000 ]; then
        pass_step "restart-uses-saved-order"
        detail="${detail}restart_ms:${elapsed_ms};"
    else
        fail_step "restart-uses-saved-order" "registered after ${elapsed_ms}ms"
    fi
else
    fail_step "restart-uses-saved-order" "$(lab_compose exec -T node_a tail -3 "$FAILOVER_STATE.log" 2>/dev/null | tr '\n' ' ')"
fi

created="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin key create --tags extra --reusable 2>&1)"
created_token="$(printf '%s' "$created" | json_field token)"
created_extra="$(token_field "$created_token" "','.join(doc.get('m') or [])")"
created_primary="$(token_field "$created_token" "doc.get('u','')")"
if [ "$created_primary" = "$FIRST_ADDRESS:$CONTROL_PORT" ] \
    && [ "$created_extra" = "$RELAY_ADDRESS:$CONTROL_PORT" ]; then
    pass_step "admin-token-carries-m"
else
    fail_step "admin-token-carries-m" "u=${created_primary:-none} m=${created_extra:-none}"
fi

node_down "$FAILOVER_STATE"
lab_compose exec -T node_a nft delete table ip latchet_s29 >/dev/null 2>&1 || true

# --- Phase 2: a domain name whose resolution changes ------------------------

# This name is intentionally resolvable only on node_a. The relay has its own address.
if ! lab_network_init_full --listen "0.0.0.0:$CONTROL_PORT" --advertise "$NAME" \
        --relay-advertise "$FIRST_ADDRESS:7301"; then
    lab_result "$SCENARIO" false "init with a domain advertised host failed"
    exit 1
fi
token="$LATCHET_LAB_TOKEN"
primary="$(token_field "$token" "doc.get('u','')")"
has_m="$(token_field "$token" "str(bool(doc.get('m')))")"
if [ "$primary" = "$NAME:$CONTROL_PORT" ] && [ "$has_m" = "False" ]; then
    pass_step "token-without-m"
else
    fail_step "token-without-m" "u=${primary:-none} m=${has_m:-}"
fi

if ! lab_server_start; then
    lab_result "$SCENARIO" false "the control plane did not restart for the domain phase"
    exit 1
fi

# The node resolves the name to the real control plane first.
set_control_name "$FIRST_ADDRESS"
lab_exec_detached node_a sh -c \
    "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $LATCHET up --name domain-node --state-dir $DOMAIN_STATE >$DOMAIN_STATE.out 2>$DOMAIN_STATE.log"
if wait_online domain-node 60; then
    pass_step "domain-first-address"
else
    fail_step "domain-first-address" "$(lab_compose exec -T node_a tail -3 "$DOMAIN_STATE.log" 2>/dev/null | tr '\n' ' ')"
fi

before="$(socat_accepts)"
before="${before:-0}"

# Move the name to the relay address, then restart the control plane so the node
# has to reconnect and resolve the name again.
set_control_name "$RELAY_ADDRESS"
lab_compose exec -T node_wan sh -c 'pkill -9 -f "[l]atchet-server" >/dev/null 2>&1; true' >/dev/null 2>&1 || true
deadline=$((SECONDS + 20))
while [ "$SECONDS" -lt "$deadline" ]; do
    if ! lab_check node_wan pgrep -f '[l]atchet-server'; then break; fi
    sleep 0.2
done
lab_compose exec -T node_wan rm -f "$DATA/admin.sock" >/dev/null 2>&1 || true
if lab_server_start && wait_online domain-node 60; then
    pass_step "domain-reconnect"
else
    fail_step "domain-reconnect" "$(lab_compose exec -T node_a tail -3 "$DOMAIN_STATE.log" 2>/dev/null | tr '\n' ' ')"
fi
sleep 1
after="$(socat_accepts)"
after="${after:-0}"
# The connection can only arrive at the relay if the node resolved the name
# again: the old resolution pointed straight at the control plane, and nothing
# cached it.
if [ "$after" -gt "$before" ]; then
    pass_step "resolved-to-new-address"
    detail="${detail}relay-connections:${before}->${after};"
else
    fail_step "resolved-to-new-address" "relay connections ${before}->${after}"
fi

node_down "$DOMAIN_STATE"

if [ "$ok" = true ]; then
    lab_result "$SCENARIO" true "$detail"
else
    lab_result "$SCENARIO" false "$detail"
fi
[ "$ok" = true ]
