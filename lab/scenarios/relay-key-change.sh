#!/usr/bin/env bash
# relay-key-change: nodes that kept running reach each other again after the
# server restarts, first with the same relay key and then with a new one. The
# built-in relay keeps its key in the data directory; a server restored from a
# backup creates a new one, so a node has to notice that the relay it knows came
# back as a different one.
#
# The listener's host drops UDP to anywhere but the relay, so the relay is the only
# path. The dialer is a new process each time: only the listener lives through the
# restart.
# Usage: lab/scenarios/relay-key-change.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="relay-key-change"
LISTEN="$(lab_binary node-listen)"
DIAL="$(lab_binary node-dial)"
detail=""

cleanup() {
    local service
    for service in node_wan node_a node_b; do
        lab_stop_helpers "$service"
    done
}
trap cleanup EXIT

fail() {
    lab_result "$SCENARIO" false "${detail}$1"
    exit 1
}

lab/down.sh >/dev/null 2>&1 || true
lab/up.sh --no-check >/dev/null 2>&1

init_json="$(lab_control_init --listen 0.0.0.0:7300 --advertise "${LAB_NET_WAN}.20" 2>&1)"
TOKEN="$(printf "%s" "$init_json" | python3 -c "import json,sys; print(json.load(sys.stdin)[\"join_key\"])" 2>/dev/null)"
[ -n "$TOKEN" ] || fail "server init failed"
mkdir -p "$LAB_SECRETS_DIR"
printf %s "$TOKEN" | lab_compose exec -T node_wan sh -c "umask 077; cat > /lab-secrets/join.token"

relay_key() {
    lab_compose exec -T node_wan grep -o "relay-key: [0-9a-f]*" /tmp/server.out | tail -1 | tr -d '\r'
}
dial() {
    lab_compose exec -T node_b sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) timeout 60 $DIAL --target api --port 8000 --bytes 65536 --timeout 40 >/tmp/dial.log 2>&1"
    lab_compose exec -T node_b grep -qF '"match":true' /tmp/dial.log || return 1
    lab_compose exec -T node_b grep -qF '"path":"relay:' /tmp/dial.log ||
        fail "the transfer did not use the relay, so this run proves nothing"
}

lab_compose exec -T node_a sh -c "nft add table inet relayonly &&
    nft 'add chain inet relayonly out { type filter hook output priority 0; }' &&
    nft 'add rule inet relayonly out ip daddr != ${LAB_NET_WAN}.20 udp dport != 53 drop' &&
    nft 'add rule inet relayonly out ip6 version 6 udp dport != 53 drop'" || fail "could not block the direct path"

lab_server_start || fail "the server did not start"
lab_wait_for_text node_wan /tmp/server.log "embedded relay listening" 30 || fail "the relay did not start"
first_key="$(relay_key)"

lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $LISTEN --port 8000 --name api >/tmp/listen.log 2>&1"
lab_wait_for_text node_a /tmp/listen.log "listening" 30 || fail "the listener did not start"
dial || fail "dial before the restart failed"
detail="${detail}dial-before:ok;"

restart_server() {
    lab_stop_helpers node_wan
    sleep 2
    lab_compose exec -T node_wan rm -f /tmp/server.log /tmp/server.out "$@"
    lab_server_start || fail "the server did not start again"
    lab_wait_for_text node_wan /tmp/server.log "embedded relay listening" 30 ||
        fail "the relay did not start again"
}
# The listener reconnects to the control plane on its own schedule.
dial_again() {
    local _
    for _ in 1 2 3; do
        dial && return 0
        sleep 5
    done
    return 1
}

restart_server
second_key="$(relay_key)"
{ [ -n "$first_key" ] && [ "$first_key" = "$second_key" ]; } ||
    fail "the relay came back with another key after a plain restart"
dial_again || fail "a node that kept running is unreachable after the restart"
detail="${detail}same-key-after-restart:ok;"

restart_server "$LATCHET_LAB_DATA/relay.key"
third_key="$(relay_key)"
{ [ -n "$third_key" ] && [ "$first_key" != "$third_key" ]; } ||
    fail "the relay key did not change, so this run proves nothing"
detail="${detail}relay-key-changed:ok;"
dial_again || fail "a node that kept running is unreachable after the relay key changed"
lab_result "$SCENARIO" true "${detail}dial-after:ok;"
