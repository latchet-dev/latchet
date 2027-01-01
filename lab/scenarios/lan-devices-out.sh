#!/usr/bin/env bash
# lan-devices-out: a machine that cannot run Latchet reaches one service of the
# network through latchet-gateway, as a node of its own.
#
# node_a runs the gateway. node_a2 runs no Latchet: it is a video recorder on
# the same network that connects to a port of node_a. node_b is the node db. The
# scenario checks that:
#   - without a rule the recorder gets nothing, and `devices` says why;
#   - with a rule for the recorder's node it reaches the one port, both ways and
#     after it has ended its own side, and the gateway's node gets no access;
#   - an address nobody added gets nothing;
#   - a target the rule does not cover is refused;
#   - an open connection ends when the forward or the node goes;
#   - another machine that has the address later gets nothing until a person says
#     the recorder was replaced, also after kill -9 of the gateway;
#   - a port that is in use is refused when it is asked for.
#
# Usage: lab/scenarios/lan-devices-out.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="lan-devices-out"
SERVER="$(lab_binary latchet-server)"
GATEWAY="$(lab_binary latchet-gateway)"
LATCHET="$(lab_binary latchet)"
STATE=/tmp/lan
DB_STATE=/tmp/lan-db
HOST_IP="${LAB_NET_LAN_A:-172.31.0}.20"
RECORDER="${LAB_NET_LAN_A:-172.31.0}.21"
STRANGER="${LAB_NET_LAN_A:-172.31.0}.77"
NEW_MAC=02:00:00:00:77:01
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

apply_policy() { # RULES
    local proposal
    printf '{"rules":[%s],"tests":[],"endpoints":[]}' "$1" \
        | lab_compose exec -T node_wan sh -c 'cat > /tmp/lan-policy.json'
    proposal="$(lab_control_policy_propose /tmp/lan-policy.json | json_field id)"
    [ -n "$proposal" ] && lab_control_policy_apply "$proposal" >/dev/null 2>&1
}

db() {
    lab_compose_timeout 15 exec -T node_b "$LATCHET" --json --state-dir "$DB_STATE" "$@"
}

start_db() {
    local deadline=$((SECONDS + 60)) port
    lab_exec_detached node_b sh -c 'export LATCHET_JOIN="$(cat /lab-secrets/db.token)"
        exec "$1" up --name db --state-dir "$2" >"$2.log" 2>&1' sh "$LATCHET" "$DB_STATE"
    until [ "$(db status 2>/dev/null | json_field control.state)" = registered ]; do
        [ "$SECONDS" -lt "$deadline" ] || return 1
        sleep 0.5
    done
    lab_exec_detached node_b python3 -c '
import socket, threading
def echo(peer):
    while data := peer.recv(65536):
        peer.sendall(data)
    peer.close()
def serve(port):
    server = socket.create_server(("127.0.0.1", port))
    while True:
        threading.Thread(target=echo, args=(server.accept()[0],), daemon=True).start()
threading.Thread(target=serve, args=(5433,), daemon=True).start()
serve(5432)'
    for port in 5432 5433; do db expose add "$port" >/dev/null || return 1; done
}

# What the recorder gets from PORT of the gateway host: "echo" when a megabyte
# came back after it ended its own side, "cut" when the connection was reset,
# "refused" when nothing listens.
connect() { # PORT [SOURCE]
    lab_compose_timeout 40 exec -T node_a2 python3 - "$HOST_IP" "$@" <<'PY'
import os, socket, sys, threading
host, port = sys.argv[1], int(sys.argv[2])
source = (sys.argv[3], 0) if len(sys.argv) > 3 else None
data = os.urandom(1 << 20)
# The kernel reports a reset once, to whichever side of the socket asks first.
reset = []
def send(sock):
    try:
        sock.sendall(data)
        sock.shutdown(socket.SHUT_WR)
    except OSError as error:
        reset.append(error)
try:
    with socket.create_connection((host, port), timeout=20, source_address=source) as sock:
        sender = threading.Thread(target=send, args=(sock,), daemon=True)
        sender.start()
        got = b""
        while part := sock.recv(65536):
            got += part
        sender.join(5)
        print("cut" if reset else "echo" if got == data else f"ended after {len(got)}")
except ConnectionRefusedError:
    print("refused")
except (ConnectionResetError, BrokenPipeError):
    print("cut")
except OSError as error:
    print(type(error).__name__)
PY
}

# Connects until the answer is the wanted one: a new map takes a moment.
reaches() { # WANTED PORT [SOURCE]
    local got wanted="$1" deadline=$((SECONDS + 45))
    shift
    while :; do
        got="$(connect "$@")"
        [ "$got" = "$wanted" ] || [ "$SECONDS" -ge "$deadline" ] && break
        sleep 1
    done
    printf '%s' "$got"
}

# Opens 50 connections that stay open. /tmp/hold.out gets "open" once each had an
# answer, and then how they ended: "cut" when every one was reset.
hold() { # PORT
    lab_compose exec -T node_a2 rm -f /tmp/hold.out
    lab_exec_detached node_a2 sh -c 'exec python3 -c "$1" "$2" "$3" >/tmp/hold.out 2>&1' sh '
import socket, sys
socks = []
for _ in range(50):
    sock = socket.create_connection((sys.argv[1], int(sys.argv[2])), timeout=20)
    sock.sendall(b"hold")
    assert sock.recv(64) == b"hold"
    sock.settimeout(120)
    socks.append(sock)
print("open", flush=True)
clean = 0
for sock in socks:
    try:
        sock.recv(64)
        clean += 1
    except ConnectionResetError:
        pass
print(f"{clean} ended cleanly" if clean else "cut", flush=True)
' "$HOST_IP" "$1"
    lab_wait_for_text node_a2 /tmp/hold.out open 30
}

held() {
    lab_compose exec -T node_a2 tail -n 1 /tmp/hold.out | tr -d '\r'
}

ends() {
    local deadline=$((SECONDS + 20))
    while [ "$(held)" = open ] && [ "$SECONDS" -lt "$deadline" ]; do sleep 0.5; done
    held
}

recorder() { # FIELD
    gateway devices | json_field "approved.0.$1"
}

# Gives the machine another network card, as a new one would have.
other_card() { # [MAC]
    lab_compose exec -T node_a2 sh -c "dev=\$(ip -o -4 addr show | awk '/$RECORDER\\// {print \$2}')
        gw=\$(ip route show default | awk '{print \$3}')
        ip link set \$dev down && ip link set \$dev address ${1:-$NEW_MAC} && ip link set \$dev up
        [ -z \"\$gw\" ] || ip route replace default via \$gw"
    lab_compose exec -T node_a sh -c "ip neigh flush to $RECORDER"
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
    && key_to_file db --tags db; then
    pass_step keys
else
    fail_step keys "key create"
fi
apply_policy '{"src":["tag:other"],"dst":["tag:other"],"ports":["*"]}' || fail_step policy-none apply
if start_gateway join; then
    pass_step gateway-start
else
    fail_step gateway-start "$(lab_compose exec -T node_a tail -3 /tmp/gateway.log | cut -c1-200)"
    finish
    exit 1
fi
start_db && pass_step db || fail_step db "$(lab_compose exec -T node_b tail -3 "$DB_STATE.log" | cut -c1-200)"

added="$(gateway add recorder "$RECORDER" --tag device --forward tcp:15432=db:5432 --forward tcp:15433=db:5433)"
check added "ready $HOST_IP" "$(printf '%s' "$added" | json_field state) $(printf '%s' "$added" | json_field forward_address)"
check no-rule cut "$(reaches cut 15432)"
check no-rule-said not_found "$(recorder forward_error)"

# The gateway's own node has no rule, so only the recorder's node can pass.
apply_policy '{"src":["node:recorder"],"dst":["node:db"],"ports":["tcp:5432"]}' || fail_step policy apply
check reached echo "$(reaches echo 15432)"
check no-error "" "$(recorder forward_error)"
check port-without-rule cut "$(connect 15433)"
check port-without-rule-said policy_denied "$(recorder forward_error)"
check port-without-rule-forward "tcp:15433=db:5433 policy_denied" "$(recorder forward_errors.0.forward) $(recorder forward_errors.0.code)"
check reached-again echo "$(connect 15432)"
check sibling-error-stays "policy_denied tcp:15433=db:5433 policy_denied" "$(recorder forward_error) $(recorder forward_errors.0.forward) $(recorder forward_errors.0.code)"

# The first machine is back: what was said about the other one no longer holds.
first_mac="$(lab_compose exec -T node_a2 sh -c "cat /sys/class/net/\$(ip -o -4 addr show | awk '/$RECORDER\// {print \$2}')/address" | tr -d '[:space:]')"
other_card
check swapped cut "$(connect 15432)"
check swapped-said machine_changed "$(recorder forward_error)"
other_card "$first_mac"
check first-back cut "$(connect 15433)"
check first-back-said policy_denied "$(recorder forward_error)"

lab_compose exec -T node_a2 sh -c "ip addr add $STRANGER/24 dev \$(ip -o -4 addr show | awk '/$RECORDER\// {print \$2}')"
check stranger cut "$(connect 15432 "$STRANGER")"
check recorder-stays echo "$(connect 15432 "$RECORDER")"

# Anyone on another network of this host can claim the address there.
lab_compose exec -T node_a sh -c "ip link add other0 type dummy && ip addr add 10.98.76.1/24 dev other0 \
    && ip link set other0 up && ip neigh replace $RECORDER lladdr 02:00:00:00:88:01 dev other0"
check claimed-elsewhere echo "$(connect 15432)"

hold 15432 && pass_step held || fail_step held "$(held)"
changed="$(gateway change recorder --forward tcp:15433=db:5433)"
check changed '["tcp:15433=db:5433"]' "$(printf '%s' "$changed" | json_field changed.forwards)"
check changed-cut cut "$(ends)"
check changed-closed refused "$(reaches refused 15432)"
check empty-refused invalid_argument "$(gateway change recorder --no-forward | json_field error.code)"
gateway change recorder --publish tcp:80 --no-forward >/dev/null
check none-left refused "$(reaches refused 15433)"

lab_exec_detached node_a python3 -c '
import socket, time
server = socket.create_server(("", 15434))
time.sleep(600)'
sleep 1
check port-in-use port_in_use "$(gateway change recorder --forward tcp:15434=db:5432 | json_field error.code)"
check port-in-use-nothing-changed "" "$(recorder forwards)"
gateway change recorder --no-publish --forward tcp:15432=db:5432 >/dev/null
check back echo "$(reaches echo 15432)"

stop_gateway
if start_gateway; then pass_step restart; else fail_step restart "$(lab_compose exec -T node_a tail -3 /tmp/gateway.log | cut -c1-200)"; fi

# Before the recorder itself connects again, so only the state on disk can tell
# the two apart.
other_card
check other-machine cut "$(reaches cut 15432)"
check other-machine-said machine_changed "$(recorder forward_error)"
gateway change recorder --address "$RECORDER" >/dev/null
check replaced echo "$(reaches echo 15432)"

# Trusting the machine again ends what the one before had open.
hold 15432 && pass_step held-replaced || fail_step held-replaced "$(held)"
gateway change recorder --address "$RECORDER" >/dev/null
check replaced-cut cut "$(ends)"
check replaced-again echo "$(reaches echo 15432)"

hold 15432 && pass_step held-again || fail_step held-again "$(held)"
admin node remove recorder >/dev/null
check removed-cut cut "$(ends)"
check removed-closed refused "$(reaches refused 15432)"

if lab_compose exec -T node_a sh -c "grep -E 'latchet1[._]|BEGIN ' /tmp/gateway.log" >/dev/null 2>&1; then
    fail_step log-clean "a secret is in the log"
else
    pass_step log-clean
fi

finish
