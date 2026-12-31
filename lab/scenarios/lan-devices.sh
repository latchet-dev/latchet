#!/usr/bin/env bash
# lan-devices: machines that cannot run Latchet, served by latchet-gateway.
#
# latchet-gateway runs on node_a without a listener for microcontrollers.
# node_a2 stands in for a printer on the same network: a plain TCP echo that
# writes down each connection. node_b holds the peer. The scenario checks that:
#   - a machine added by its address becomes a node of its own, which nobody
#     reaches without a rule;
#   - with a rule, a peer reaches the published port and no other;
#   - the gateway connects to the machine only for a peer that dials it;
#   - a machine that is off is reported as unreachable;
#   - addresses of the gateway host, outside its network, or added already are
#     refused;
#   - with another address and other ports the machine keeps its node, and the
#     rule that names it still applies;
#   - an open connection ends when its port, or the address behind it, is not
#     served any more, and only then;
#   - after kill -9 the gateway serves the machine as the same node;
#   - the machine is not served while its address belongs to the gateway host;
#   - when the administrator removes the node, the gateway stops serving it.
#
# Usage: lab/scenarios/lan-devices.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="lan-devices"
SERVER="$(lab_binary latchet-server)"
GATEWAY="$(lab_binary latchet-gateway)"
DIAL="$(lab_binary node-dial)"
STATE=/tmp/lan
HOST_IP="${LAB_NET_LAN_A:-172.31.0}.20"
PRINTER="${LAB_NET_LAN_A:-172.31.0}.21"
MOVED="${LAB_NET_LAN_A:-172.31.0}.77"
detail=""
ok=true
pass_step() { detail="${detail}$1:ok;"; }
fail_step() { detail="${detail}$1:FAIL($2);"; ok=false; }
check() { # STEP EXPECTED ACTUAL
    if [ "$2" = "$3" ]; then pass_step "$1"; else fail_step "$1" "$(printf '%s' "$3" | cut -c1-200)"; fi
}

cleanup() {
    local service
    for service in node_wan node_a node_a2 node_b; do
        lab_stop_helpers "$service"
    done
}
trap cleanup EXIT

admin() {
    lab_compose exec -T node_wan "$SERVER" --json --data "$LATCHET_LAB_DATA" admin "$@"
}

json_field() {
    python3 -c 'import json, sys
try:
    value = json.load(sys.stdin)
    for part in sys.argv[1].split("."):
        value = value[int(part)] if isinstance(value, list) else value.get(part)
except Exception:
    value = None
print("" if value is None else json.dumps(value) if isinstance(value, (bool, dict, list)) else value)' "$1"
}

key_to_file() { # NAME [key flags...]
    local name="$1" token
    shift
    token="$(admin key create "$@" | json_field token)" || return 1
    [ -n "$token" ] || return 1
    printf '%s' "$token" | lab_compose exec -T node_wan sh -c "umask 077; cat > /lab-secrets/$name.token"
}

# Runs a local command of the gateway and prints its JSON answer.
gateway() {
    lab_compose exec -T node_a "$GATEWAY" --state-dir "$STATE" --json "$@"
}

start_gateway() { # [join]
    local join=""
    [ "${1:-}" = join ] && join="LATCHET_JOIN=\$(cat /lab-secrets/gateway.token)"
    lab_compose exec -T node_a sh -c ': > /tmp/gateway.out'
    lab_compose exec -T -d node_a sh -c "$join exec $GATEWAY --state-dir $STATE --json run \
        --name gateway >/tmp/gateway.out 2>>/tmp/gateway.log"
    lab_wait_for_text node_a /tmp/gateway.out '"event":"ready"' 90
}

stop_gateway() {
    lab_compose exec -T node_a sh -c "pkill -9 -f '[l]atchet-gateway'; while pgrep -f '[l]atchet-gateway' >/dev/null; do sleep 0.1; done"
}

start_printer() {
    lab_compose exec -T -d node_a2 python3 -c "
import socket, threading
def echo(peer):
    while data := peer.recv(65536):
        peer.sendall(data)
    peer.close()
def serve(port):
    server = socket.create_server(('$PRINTER', port))
    while True:
        peer, _ = server.accept()
        open('/tmp/printer.log', 'a').write('connection\n')
        threading.Thread(target=echo, args=(peer,), daemon=True).start()
threading.Thread(target=serve, args=(9101,), daemon=True).start()
serve(9100)"
    sleep 1
}

stop_printer() {
    lab_compose exec -T node_a2 pkill -f '[c]reate_server' || true
}

connections() {
    lab_compose exec -T node_a2 sh -c 'cat /tmp/printer.log 2>/dev/null | wc -l' | tr -d ' \r'
}

# "STATE ERROR" of the machine, once it is the wanted one or time is up.
machine() { # WANTED
    local line deadline=$((SECONDS + 45))
    while :; do
        line="$(gateway devices | python3 -c 'import json, sys
for d in json.load(sys.stdin)["approved"]:
    print(d["state"], d.get("error", ""))')"
        [ "$line" = "$1" ] || [ "$SECONDS" -ge "$deadline" ] && break
        sleep 0.5
    done
    printf '%s' "$line"
}

probe_dial() { # TARGET PORT
    lab_compose exec -T node_b sh -c "LATCHET_JOIN=\$(cat /lab-secrets/probe.token) $DIAL --target $1 --port $2 \
        --name probe --bytes 65536 --timeout 20" 2>/dev/null | tail -1
}

# Dials until FIELD settles on the wanted value: a new map takes a moment.
probe() { # TARGET PORT FIELD WANTED
    local got deadline=$((SECONDS + 45))
    while :; do
        got="$(probe_dial "$1" "$2" | json_field "$3")"
        [ "$got" = "$4" ] || [ "$SECONDS" -ge "$deadline" ] && break
        sleep 1
    done
    printf '%s' "$got"
}

# Opens a connection that stays open, and waits until it carried data.
hold() { # PORT
    lab_compose exec -T node_b rm -f "/tmp/hold-$1.out"
    lab_compose exec -T -d node_b sh -c "LATCHET_JOIN=\$(cat /lab-secrets/probe.token) exec $DIAL --target printer-1 \
        --port $1 --name hold-$1 --bytes 200000 --timeout 300 --release-file /tmp/never >/tmp/hold-$1.out 2>&1"
    lab_wait_for_text node_b "/tmp/hold-$1.out" '"received_bytes":65536' 60
}

# "open", or the error that ended the held connection.
held() { # PORT
    lab_compose exec -T node_b cat "/tmp/hold-$1.out" | python3 -c 'import json, sys
last = json.loads(sys.stdin.read().splitlines()[-1])
print("open" if last["event"] == "progress" else "ended" if last["event"] == "error" else last["event"])'
}

ends() { # PORT
    local deadline=$((SECONDS + 20))
    while [ "$(held "$1")" = open ] && [ "$SECONDS" -lt "$deadline" ]; do sleep 0.5; done
    held "$1"
}

apply_policy() { # RULES
    local proposal
    printf '{"rules":[%s],"tests":[],"endpoints":[]}' "$1" \
        | lab_compose exec -T node_wan sh -c 'cat > /tmp/lan-policy.json'
    proposal="$(lab_control_policy_propose /tmp/lan-policy.json | json_field id)"
    [ -n "$proposal" ] && lab_control_policy_apply "$proposal" >/dev/null 2>&1
}

refusal() { # ADDRESS NAME
    gateway add "$2" "$1" --tag device --publish tcp:9100 | json_field error.code
}

finish() {
    if [ "$ok" != true ]; then
        lab_compose exec -T node_a sh -c 'tail -40 /tmp/gateway.log' >&2 || true
        lab_collect_fail_logs "$SCENARIO" node_wan node_a node_a2 node_b
    fi
    lab_result "$SCENARIO" "$ok" "$detail"
    [ "$ok" = true ]
}

lab/down.sh >/dev/null 2>&1 || true
if ! lab/up.sh --no-check >/dev/null 2>&1 || ! lab_network_init || ! lab_server_start; then
    lab_result "$SCENARIO" false "the control plane did not start"
    exit 1
fi
pass_step control-plane

if key_to_file gateway --tags gateway --delegable-tags device --delegable-max-ttl 10m \
    --delegable-max-children 8 --delegable-persistent --yes-delegable \
    && key_to_file probe --tags probe --reusable; then
    pass_step keys
else
    fail_step keys "key create"
fi
if start_gateway join; then
    pass_step gateway-start
else
    fail_step gateway-start "$(lab_compose exec -T node_a tail -3 /tmp/gateway.log | cut -c1-200)"
    finish
    exit 1
fi
apply_policy '{"src":["tag:probe"],"dst":["tag:other"],"ports":["*"]}' || fail_step policy-none apply

start_printer
added="$(gateway add printer-1 "$PRINTER" --tag device --publish tcp:9100 --publish tcp:9101)"
check added "ready $PRINTER" "$(printf '%s' "$added" | json_field state) $(printf '%s' "$added" | json_field address)"
printer_node() {
    admin node list | python3 -c 'import json, sys
for n in json.load(sys.stdin)["nodes"]:
    if n["name"] == "printer-1":
        print(n["parent"], n["ephemeral"], ",".join(n["tags"]), n["id"] if "id" in n else n["key"])'
}
node="$(printer_node)"
check node-of-its-own "gateway False device" "${node% *}"

check no-rule not_found "$(probe printer-1 9100 code not_found)"
apply_policy '{"src":["tag:probe"],"dst":["node:printer-1"],"ports":["tcp:9100","tcp:9200"]}' || fail_step policy apply
check reached true "$(probe printer-1 9100 match true)"
check port-without-rule policy_denied "$(probe printer-1 9101 code policy_denied)"
check port-not-published port_not_published "$(probe printer-1 9200 code port_not_published)"

before="$(connections)"
sleep 25
check no-connection-without-a-dial "$before" "$(connections)"

stop_printer
started=$SECONDS
result="$(probe_dial printer-1 9100)"
[ "$(printf '%s' "$result" | json_field code)" = peer_unreachable ] && [ $((SECONDS - started)) -lt 15 ] \
    && pass_step printer-off || fail_step printer-off "$result"
start_printer
check printer-on true "$(probe printer-1 9100 match true)"

check own-address address_is_this_host "$(refusal "$HOST_IP" other)"
check outside-address address_not_local "$(refusal 192.0.2.7 other)"
check metadata-address address_not_allowed "$(refusal 169.254.169.254 other)"
check known-address already_added "$(refusal "$PRINTER" other)"
check no-listener not_listening "$(gateway claim open | json_field error.code)"

# One port less: its connections end, those of the other port stay.
apply_policy '{"src":["tag:probe"],"dst":["node:printer-1"],"ports":["tcp:9100","tcp:9101","tcp:9200"]}' || fail_step policy-both apply
check both-ports true "$(probe printer-1 9101 match true)"
hold 9100 && hold 9101 && pass_step held || fail_step held "$(lab_compose exec -T node_b tail -n 1 /tmp/hold-9101.out | cut -c1-200)"
changed="$(gateway change printer-1 --publish tcp:9100)"
check port-dropped "[9100]" "$(printf '%s' "$changed" | json_field changed.publish)"
check dropped-port-cut ended "$(ends 9101)"
check dropped-port-gone port_not_published "$(probe printer-1 9101 code port_not_published)"
check other-port-stays open "$(held 9100)"

# The machine gets another address; its node and the rule stay. The old address
# still answers, so an open connection to it must not go on.
lab_compose exec -T node_a2 sh -c "ip addr add $MOVED/24 dev \$(ip -o -4 addr show | awk '/$PRINTER/ {print \$2}')"
PRINTER=$MOVED
start_printer
changed="$(gateway change printer-1 --address "$PRINTER")"
check changed "$PRINTER [9100]" "$(printf '%s' "$changed" | json_field changed.address) $(printf '%s' "$changed" | json_field changed.publish)"
check old-address-cut ended "$(ends 9100)"
check moved-reached true "$(probe printer-1 9100 match true)"
# Published again at once, not after a retry.
if lab_compose exec -T node_a grep -q 'a port was not published' /tmp/gateway.log; then
    fail_step moved-at-once "$(lab_compose exec -T node_a grep 'a port was not published' /tmp/gateway.log | tail -1)"
else
    pass_step moved-at-once
fi
check moved-same-node "$node" "$(printer_node)"

stop_gateway
if start_gateway; then pass_step restart; else fail_step restart "$(lab_compose exec -T node_a tail -3 /tmp/gateway.log | cut -c1-200)"; fi
check restart-ready "ready " "$(machine "ready ")"
check restart-same-node "$node" "$(printer_node)"
check restart-reached true "$(probe printer-1 9100 match true)"

# The address now belongs to the gateway host itself.
hold 9100 && pass_step held-again || fail_step held-again "$(lab_compose exec -T node_b tail -n 1 /tmp/hold-9100.out | cut -c1-200)"
lab_compose exec -T node_a ip addr add "$PRINTER/32" dev lo
check address-taken-over "failed address_is_this_host" "$(machine "failed address_is_this_host")"
check address-cut ended "$(ends 9100)"
check address-not-served port_not_published "$(probe printer-1 9100 code port_not_published)"
lab_compose exec -T node_a ip addr del "$PRINTER/32" dev lo
check address-back "ready " "$(machine "ready ")"
check address-served-again true "$(probe printer-1 9100 match true)"

admin node remove printer-1 >/dev/null
check removed "" "$(machine "")"
check removed-unreachable not_found "$(probe printer-1 9100 code not_found)"
check removed-files 0 "$(lab_compose exec -T node_a sh -c "ls $STATE/devices | wc -l" | tr -d ' \r')"

# A new machine does not get the rules of the removed one with its name.
added="$(gateway add printer-1 "$PRINTER" --tag device --publish tcp:9100)"
check name-in-a-rule printer-1-2 "$(printf '%s' "$added" | json_field name)"
check name-in-a-rule-unreachable not_found "$(probe printer-1-2 9100 code not_found)"
gateway forget printer-1-2 >/dev/null
admin node remove printer-1-2 >/dev/null
apply_policy '{"src":["tag:probe"],"dst":["tag:other"],"ports":["*"]}' || fail_step policy-none-again apply

# Added again it is a new node, and forget leaves that one to the administrator.
gateway add printer-1 "$PRINTER" --tag device --publish tcp:9100 >/dev/null
again="$(printer_node)"
[ -n "$again" ] && [ "$again" != "$node" ] && pass_step added-again || fail_step added-again "$again"
lab_compose exec -T node_a sh -c "cp -r $STATE/devices /tmp/devices-before"
check forgotten printer-1 "$(gateway forget printer-1 | json_field forgotten)"
check forgotten-not-listed "" "$(machine "")"
check forgotten-node-stays "$again" "$(printer_node)"

# What an unfinished attempt leaves is not taken for the machine: that node may
# have other tags.
lab_compose exec -T node_a sh -c "rm /tmp/devices-before/*/device.json && cp -r /tmp/devices-before/. $STATE/devices/"
added="$(gateway add printer-1 "$PRINTER" --tag device --publish tcp:9100)"
check leftover-not-reused printer-1-2 "$(printf '%s' "$added" | json_field name)"

if lab_compose exec -T node_a sh -c "grep -E 'latchet1[._]|BEGIN ' /tmp/gateway.log" >/dev/null 2>&1; then
    fail_step log-clean "a secret is in the log"
else
    pass_step log-clean
fi

finish
