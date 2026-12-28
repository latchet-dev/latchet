#!/usr/bin/env bash
# control-moves: the control server gets another address while a route of the
# network covers its name.
#
# both1 (node_a, TUN mode) joins at latchet.corp.example, which a name server on
# node_wan answers. A route sends *.corp.example through db (node_b), so on the
# running device the name leads into the tunnel. The first address is one of
# node_standby, which passes the connections on. Then it stops, and the name
# server answers with the address of node_wan, which the device has never seen.
#
# Steps:
#   covered   the device is connected and its own answer for the name is an
#             address behind the tunnel
#   found     the first address stops, and the connection with it; the device is
#             connected again without a restart
#
# Usage: lab/scenarios/control-moves.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="control-moves"
LATCHET="$(lab_binary latchet)"
SERVER="$(lab_binary latchet-server)"
STATE=/tmp/cmv-state
HOST=latchet.corp.example
BEFORE="${LAB_NET_WAN}.21"
AFTER="$LATCHET_LAB_WAN_IP"

detail=""
ok=true
check() { # STEP PROBLEMS
    if [ -z "$2" ]; then detail+="$1:ok;"; else
        detail+="$1:FAIL($(printf '%s' "$2" | tr '\n' ' ' | head -c 400));"; ok=false
    fi
}
run_on() { local service="$1"; shift; lab_compose exec -T "$service" "$@"; }
admin() { run_on node_wan "$SERVER" --json --data "$LATCHET_LAB_DATA" admin "$@"; }
json_field() { python3 -c "import json,sys; print(json.load(sys.stdin).get('$1',''))" 2>/dev/null; }

cleanup() {
    [ "$ok" = true ] || run_on node_a sh -c 'tail -60 /tmp/cmv-both1.log' >&2 2>/dev/null || true
    for service in node_a node_b; do
        run_on "$service" "$LATCHET" down --state-dir "$STATE" >/dev/null 2>&1 || true
    done
    run_on node_a sh -c 'cat /tmp/cmv-resolv >/etc/resolv.conf' >/dev/null 2>&1 || true
    run_on node_b sh -c 'cat /tmp/cmv-hosts >/etc/hosts' >/dev/null 2>&1 || true
    run_on node_wan pkill -f '[c]mv-dns' >/dev/null 2>&1 || true
    run_on node_standby pkill -f '[c]mv-pass' >/dev/null 2>&1 || true
    lab_result "$SCENARIO" "$ok" "$detail"
    [ "$ok" = true ] || exit 1
}
trap cleanup EXIT
die() { check "$1" "$2"; exit 1; }

wait_for() { # TEXT SECONDS COMMAND...
    local text="$1" deadline=$((SECONDS + $2)) out=""
    shift 2
    while [ "$SECONDS" -lt "$deadline" ]; do
        out="$("$@" 2>/dev/null)"
        [ "$out" = "$text" ] && return 0
        sleep 0.5
    done
    echo "$* gave [$out], not [$text]"
}
connected() { # SERVICE
    run_on "$1" "$LATCHET" --json --state-dir "$STATE" status 2>/dev/null |
        python3 -c 'import json, sys; print(json.load(sys.stdin)["control"]["state"] == "registered")' 2>/dev/null
}
# Whether the device's own answer for the server is an address behind its tunnel.
covered() {
    run_on node_a sh -c "ip route get \$(getent ahostsv4 $HOST | awk 'NR==1 {print \$1}')" 2>/dev/null |
        grep -o 'dev latchet'
}

lab_reset
lab_network_init_full --listen 0.0.0.0:7300 --advertise "$HOST" \
    --relay 0.0.0.0:7301 --relay-advertise "$LATCHET_LAB_WAN_IP:7301" && lab_server_start ||
    die server "the control plane did not start"
run_on node_wan sh -c "echo $BEFORE >/tmp/cmv-address"
lab_exec_detached node_wan python3 -c '
import socket, sys
# Answers A questions for one name with the address in a file, and nothing else.
server = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
server.bind((sys.argv[1], 53))
while True:
    query, client = server.recvfrom(512)
    end = 12
    labels = []
    while query[end]:
        labels.append(query[end + 1:end + 1 + query[end]].decode().lower())
        end += 1 + query[end]
    question = query[12:end + 5]
    found = ".".join(labels) == sys.argv[2]
    answer = b""
    if found and question[-4:-2] == b"\0\1":
        address = socket.inet_aton(open("/tmp/cmv-address").read().strip())
        answer = b"\xc0\x0c\0\1\0\1\0\0\0\1\0\4" + address
    flags = b"\x81\x80" if found else b"\x81\x83"
    counts = b"\0\1" + (b"\0\1" if answer else b"\0\0") + b"\0\0\0\0"
    server.sendto(query[:2] + flags + counts + question + answer, client)' \
    "$LATCHET_LAB_WAN_IP" "$HOST" cmv-dns
lab_exec_detached node_standby python3 -c '
import socket, sys, threading
def pump(source, sink):
    try:
        while data := source.recv(65536):
            sink.sendall(data)
    except OSError:
        pass
    for end in (source, sink):
        try:
            end.shutdown(socket.SHUT_RDWR)
        except OSError:
            pass
server = socket.create_server(("0.0.0.0", 7300))
while True:
    client = server.accept()[0]
    onward = socket.create_connection((sys.argv[1], 7300))
    for pair in ((client, onward), (onward, client)):
        threading.Thread(target=pump, args=pair, daemon=True).start()' "$AFTER" cmv-pass
# db keeps its connection: it goes to node_wan from the start.
run_on node_b sh -c "cp /etc/hosts /tmp/cmv-hosts; echo '$LATCHET_LAB_WAN_IP $HOST' >>/etc/hosts"
run_on node_a sh -c "cat /etc/resolv.conf >/tmp/cmv-resolv; echo 'nameserver $LATCHET_LAB_WAN_IP' >/etc/resolv.conf"

mapfile -t lock_args < <(lab_lock_args)
for name in both1:client db:db; do
    admin key create --tags "${name#*:}" "${lock_args[@]}" | json_field token |
        run_on node_wan sh -c "umask 077; cat > /lab-secrets/cmv-${name%:*}"
done
start_node() { # SERVICE NAME [flags]
    local service="$1" name="$2"
    shift 2
    lab_exec_detached "$service" sh -c "LATCHET_JOIN=\$(cat /lab-secrets/cmv-$name) $LATCHET up --name $name --state-dir $STATE $* >/tmp/cmv-$name.out 2>/tmp/cmv-$name.log"
}
start_node node_b db --router
start_node node_a both1 --tun --dns=resolv-conf
problem="$(wait_for True 60 connected node_b; wait_for True 60 connected node_a)"
[ -z "$problem" ] || die covered "$problem"
run_on node_wan sh -c 'cat > /lab-secrets/cmv-policy.json' <<'P'
{"rules": [{"src": ["*"], "dst": ["*"], "ports": ["*"]}], "tests": [], "endpoints": [],
 "routes": [{"name": "corp", "via": "node:db", "src": ["tag:client"], "targets": ["*.corp.example"], "ports": ["*"]}]}
P
id="$(admin policy propose /lab-secrets/cmv-policy.json | json_field id)"
lab_embedded_policy_apply "$SERVER" "$LATCHET_LAB_DATA" "$id" "${lock_args[@]}" >/dev/null || die covered "no policy"
problem="$(wait_for "dev latchet" 40 covered)"
# The way through db has to work, or the rest says nothing.
through_db() {
    run_on node_a python3 -c '
import socket, sys
socket.create_connection((sys.argv[1], 7300), timeout=5)
print("open")' "$HOST" 2>/dev/null
}
problem+="$(wait_for open 30 through_db)"
check covered "$problem"
[ -z "$problem" ] || exit 1

run_on node_wan sh -c "echo $AFTER >/tmp/cmv-address"
run_on node_standby pkill -f '[c]mv-pass' || die found "the first address was not in use"
# The connection ends at once. Nothing answers at the first address any more.
sleep 10
problem="$(wait_for True 120 connected node_a)"
sleep 5
problem+="$(wait_for True 5 connected node_a)"
check found "$problem"
