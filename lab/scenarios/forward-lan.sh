#!/usr/bin/env bash
# forward-lan: a machine without Latchet reaches one service of the network
# through a forward that a node on its local network opened to it.
#
# node_a (fl-gate) forwards on its own LAN address to fl-db on node_b. node_a2
# runs no Latchet: it is the machine on the local network. The policy lets
# fl-gate reach TCP and UDP 18801 of fl-db and nothing else.
#
# Steps:
#   add           `forward add` says who can connect, `forward list` shows it
#   lan           the machine reaches the target over TCP and UDP
#   outside       an address outside the subnet, and one outside --from, get
#                 nothing over TCP or UDP, and the daemon logs the refusal
#   policy        a port the node may not reach stays closed
#   range         a subnet that no longer holds the machine ends its open TCP
#                 connection and UDP flow
#   restart       the forwards come back after the daemon restarts
#   address-gone  the daemon stays up while the address is missing, says why
#                 the forward is not running, and starts it when it is back
#   del           `forward del ADDRESS:PORT` closes it and cuts the other
#                 machine's open connection
#
# Usage: lab/scenarios/forward-lan.sh
set -euo pipefail
source "$(dirname "$0")/../lib.sh"
SCENARIO=forward-lan
LATCHET="$(lab_binary latchet)"

GATE_STATE=/tmp/fl-gate
DB_STATE=/tmp/fl-db
GATE_IP=${LAB_NET_LAN_A:-172.31.0}.20
# Not in the subnet of node_a's address.
STRANGER_IP=10.99.0.2
# A second address of node_a, taken away and given back.
MOVING_IP=${LAB_NET_LAN_A:-172.31.0}.99
ALLOWED=18801
DENIED=18802
ONLY=18803
MOVING=18804
# A UDP service that keeps sending once it has heard from a client.
PUSH=18805
step=topology
cleanup() {
    local status=$?
    if [ "$status" -ne 0 ]; then
        lab_result "$SCENARIO" false "$step failed"
        lab_compose exec -T node_a tail -30 "$GATE_STATE.log" >&2 || true
    fi
    cli node_a "$GATE_STATE" down >/dev/null 2>&1 || true
    cli node_b "$DB_STATE" down >/dev/null 2>&1 || true
    lab_stop_helpers node_b
}
trap cleanup EXIT

cli() { # SERVICE STATE ARGS...
    local service="$1" state="$2"
    shift 2
    lab_compose_timeout 15 exec -T "$service" "$LATCHET" --json --state-dir "$state" "$@"
}

gate() {
    cli node_a "$GATE_STATE" "$@"
}

start_node() { # SERVICE NAME STATE TOKEN-FILE
    local service="$1" name="$2" state="$3" token="$4" deadline=$((SECONDS + 40))
    lab_exec_detached "$service" sh -c '
        export LATCHET_JOIN="$(cat "$1")"
        exec "$2" up --name "$3" --state-dir "$4" >>"$4.log" 2>&1
    ' sh "$token" "$LATCHET" "$name" "$state"
    until cli "$service" "$state" status 2>/dev/null | python3 -c '
import json, sys
sys.exit(json.load(sys.stdin)["control"]["state"] != "registered")
' 2>/dev/null; do
        if [ "$SECONDS" -ge "$deadline" ]; then
            lab_exec "$service" tail -20 "$state.log" >&2 || true
            return 1
        fi
        sleep 0.5
    done
}

# Succeeds when the machine gets its own payload back from HOST:PORT.
echoes() { # tcp|udp HOST PORT [SOURCE]
    lab_compose_timeout 20 exec -T node_a2 python3 - "$@" <<'PY'
import socket, sys
proto, host, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
source = (sys.argv[4], 0) if len(sys.argv) > 4 else None
payload = b"forward-lan"
try:
    if proto == "tcp":
        with socket.create_connection((host, port), timeout=5, source_address=source) as sock:
            sock.sendall(payload)
            sys.exit(0 if sock.recv(64) == payload else 1)
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    if source:
        sock.bind(source)
    sock.settimeout(1)
    for _ in range(4):
        sock.sendto(payload, (host, port))
        try:
            sys.exit(0 if sock.recv(64) == payload else 1)
        except socket.timeout:
            pass
except OSError:
    pass
sys.exit(1)
PY
}

wait_echo() { # tcp|udp HOST PORT
    local deadline=$((SECONDS + 40))
    until echoes "$@"; do
        [ "$SECONDS" -lt "$deadline" ] || return 1
        sleep 0.5
    done
}

# Opens a flow from the machine and leaves it open. LOG gets "open" once an
# answer came, and "cut" when the connection closed or the datagrams stopped.
hold() { # tcp|udp HOST PORT LOG
    lab_exec_detached node_a2 sh -c 'exec python3 -c "$1" "$2" "$3" "$4" >"$5" 2>&1' sh '
import socket, sys
proto, host, port = sys.argv[1], sys.argv[2], int(sys.argv[3])
if proto == "tcp":
    sock = socket.create_connection((host, port), timeout=10)
    sock.sendall(b"hold")
    assert sock.recv(64)
    print("open", flush=True)
    sock.settimeout(120)
    try:
        while sock.recv(64):
            pass
    except ConnectionError:
        pass
else:
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(3)
    for attempt in range(10):
        sock.sendto(b"go", (host, port))
        try:
            sock.recv(64)
            break
        except socket.timeout:
            pass
    else:
        sys.exit(1)
    print("open", flush=True)
    try:
        while True:
            sock.recv(64)
    except socket.timeout:
        pass
print("cut", flush=True)
' "$@"
    lab_wait_for_text node_a2 "$4" open 30
}

# The entry of `forward list` with local endpoint LOCAL and protocol, as JSON.
entry() { # LOCAL tcp|udp
    gate forward list | python3 -c '
import json, sys
found = [f for f in json.load(sys.stdin)
         if f["local"] == sys.argv[1] and f.get("udp", False) == (sys.argv[2] == "udp")]
print(json.dumps(found[0] if found else {}))
' "$1" "$2"
}

field() { # NAME
    python3 -c 'import json, sys; print(json.load(sys.stdin).get(sys.argv[1], ""))' "$1"
}

lab_reset
lab_network_init
lab_server_start
mapfile -t lock_args < <(lab_lock_args)
for tag in gate db; do
    lab_control_key_create --tags "$tag" "${lock_args[@]}" |
        python3 -c 'import json,sys; print(json.load(sys.stdin)["token"],end="")' |
        lab_compose exec -T node_wan sh -c "umask 077; cat > /lab-secrets/fl-$tag.token"
done
lab_compose exec -T node_wan sh -c 'cat > /tmp/fl-policy.json' <<EOF
{"rules": [{"src": ["tag:gate"], "dst": ["tag:db"], "ports": ["tcp:$ALLOWED", "udp:$ALLOWED", "udp:$PUSH"]}],
 "tests": [], "endpoints": []}
EOF
proposal="$(lab_control_policy_propose /tmp/fl-policy.json | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
lab_control_policy_apply "$proposal" "${lock_args[@]}" >/dev/null
for service in node_a node_a2 node_b; do
    lab_compose exec -T "$service" sh -c 'rm -rf /tmp/fl-*; true'
done

step=nodes
start_node node_b fl-db "$DB_STATE" /lab-secrets/fl-db.token
start_node node_a fl-gate "$GATE_STATE" /lab-secrets/fl-gate.token
for port in "$ALLOWED" "$DENIED"; do
    lab_exec_detached node_b sh -c 'exec python3 /lab/tcp_echo.py server "$1" >/dev/null 2>&1' sh "$port"
    cli node_b "$DB_STATE" expose add "$port" >/dev/null
done
lab_exec_detached node_b sh -c 'exec python3 /lab/udp_datagrams.py echo "$1" >/tmp/fl-udp.log 2>&1' sh "$ALLOWED"
lab_wait_for_text node_b /tmp/fl-udp.log listening 10
cli node_b "$DB_STATE" expose add "$ALLOWED" --udp >/dev/null
lab_exec_detached node_b python3 -c '
import socket, sys, threading, time
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.bind(("127.0.0.1", int(sys.argv[1])))
def push(peer):
    for _ in range(600):
        sock.sendto(b"push", peer)
        time.sleep(0.2)
while True:
    _, peer = sock.recvfrom(64)
    threading.Thread(target=push, args=(peer,), daemon=True).start()
' "$PUSH"
cli node_b "$DB_STATE" expose add "$PUSH" --udp >/dev/null

step=add
deadline=$((SECONDS + 40))
until said="$(lab_compose_timeout 15 exec -T node_a "$LATCHET" --state-dir "$GATE_STATE" \
    forward add "$GATE_IP:$ALLOWED" "fl-db:$ALLOWED" 2>&1)"; do
    [ "$SECONDS" -lt "$deadline" ] || { echo "$said" >&2; exit 1; }
    sleep 0.5
done
grep -qF "Machines in ${LAB_NET_LAN_A:-172.31.0}.0/24 can reach fl-db:$ALLOWED at $GATE_IP:$ALLOWED." <<<"$said" ||
    { echo "$said" >&2; exit 1; }
gate forward add "$GATE_IP:$ALLOWED" "fl-db:$ALLOWED" --udp >/dev/null
[ "$(entry "$GATE_IP:$ALLOWED" tcp | field sources)" = "['${LAB_NET_LAN_A:-172.31.0}.0/24']" ]
[ "$(entry "$GATE_IP:$ALLOWED" udp | field address)" = "$GATE_IP" ]

step=lan
wait_echo tcp "$GATE_IP" "$ALLOWED"
wait_echo udp "$GATE_IP" "$ALLOWED"

step=outside
# An address the machine has, routed to it on the link, that is not in the
# subnet of the listener.
lab_compose exec -T node_a2 ip addr add "$STRANGER_IP/32" dev "$(lab_iface_for_addr node_a2 "${LAB_NET_LAN_A:-172.31.0}.21")"
lab_compose exec -T node_a ip route add "$STRANGER_IP/32" dev "$(lab_iface_for_addr node_a "$GATE_IP")"
refused() { # echoes arguments
    ! echoes "$@" || { echo "$* got an answer" >&2; return 1; }
}
refused tcp "$GATE_IP" "$ALLOWED" "$STRANGER_IP"
refused udp "$GATE_IP" "$ALLOWED" "$STRANGER_IP"
# The same address reaches a forward that names it, so the path to it works.
gate forward add "$GATE_IP:$ONLY" "fl-db:$ALLOWED" --from "$STRANGER_IP/32" >/dev/null
gate forward add "$GATE_IP:$ONLY" "fl-db:$ALLOWED" --from "$STRANGER_IP/32" --udp >/dev/null
echoes tcp "$GATE_IP" "$ONLY" "$STRANGER_IP"
echoes udp "$GATE_IP" "$ONLY" "$STRANGER_IP"
refused tcp "$GATE_IP" "$ONLY"
refused udp "$GATE_IP" "$ONLY"
lab_compose exec -T node_a grep -qF "from an address that is not allowed" "$GATE_STATE.log"

step=policy
gate forward add "$GATE_IP:$DENIED" "fl-db:$DENIED" >/dev/null
refused tcp "$GATE_IP" "$DENIED"

stop_gate() {
    local deadline=$((SECONDS + 15))
    gate down >/dev/null
    while lab_compose exec -T node_a test -e "$GATE_STATE/daemon.sock"; do
        [ "$SECONDS" -lt "$deadline" ] || return 1
        sleep 0.25
    done
}

# Waits until `forward list` gives a reason that holds TEXT.
wait_not_running() { # LOCAL TEXT
    local deadline=$((SECONDS + 20))
    until entry "$1" tcp | field not_running | grep -qF "$2"; do
        [ "$SECONDS" -lt "$deadline" ] || return 1
        sleep 0.5
    done
}

step=restart
stop_gate
start_node node_a fl-gate "$GATE_STATE" /lab-secrets/fl-gate.token
wait_echo tcp "$GATE_IP" "$ALLOWED"
wait_echo udp "$GATE_IP" "$ALLOWED"
[ "$(entry "$GATE_IP:$ONLY" tcp | field from)" = "['$STRANGER_IP/32']" ]
refused tcp "$GATE_IP" "$ONLY"

step=moving
dev="$(lab_iface_for_addr node_a "$GATE_IP")"
lab_compose exec -T node_a ip addr add "$MOVING_IP/24" dev "$dev"
gate forward add "$MOVING_IP:$MOVING" "fl-db:$ALLOWED" >/dev/null
wait_echo tcp "$MOVING_IP" "$MOVING"

step=range
gate forward add "$MOVING_IP:$PUSH" "fl-db:$PUSH" --udp >/dev/null
hold tcp "$MOVING_IP" "$MOVING" /tmp/fl-range-tcp.log
hold udp "$MOVING_IP" "$PUSH" /tmp/fl-range-udp.log
# The same address in a smaller subnet, without a moment in which it is gone.
lab_compose exec -T node_a ip addr add "$MOVING_IP/28" dev "$dev"
lab_compose exec -T node_a ip addr del "$MOVING_IP/24" dev "$dev"
lab_wait_for_text node_a2 /tmp/fl-range-tcp.log cut 20
lab_wait_for_text node_a2 /tmp/fl-range-udp.log cut 20
gate forward del "$MOVING_IP:$PUSH" --udp >/dev/null
lab_compose exec -T node_a ip addr add "$MOVING_IP/24" dev "$dev"
lab_compose exec -T node_a ip addr del "$MOVING_IP/28" dev "$dev"
wait_echo tcp "$MOVING_IP" "$MOVING"

step=address-gone
lab_compose exec -T node_a ip addr del "$MOVING_IP/24" dev "$dev"
wait_not_running "$MOVING_IP:$MOVING" "does not have the address"
# A restart without the address leaves the daemon up.
stop_gate
start_node node_a fl-gate "$GATE_STATE" /lab-secrets/fl-gate.token
wait_not_running "$MOVING_IP:$MOVING" "does not have the address"
lab_compose exec -T node_a ip addr add "$MOVING_IP/24" dev "$dev"
wait_echo tcp "$MOVING_IP" "$MOVING"
[ -z "$(entry "$MOVING_IP:$MOVING" tcp | field not_running)" ]

step=del
hold tcp "$GATE_IP" "$ALLOWED" /tmp/fl-del-tcp.log
gate forward del "$GATE_IP:$ALLOWED" >/dev/null
lab_wait_for_text node_a2 /tmp/fl-del-tcp.log cut 20
[ "$(entry "$GATE_IP:$ALLOWED" tcp)" = "{}" ]
refused tcp "$GATE_IP" "$ALLOWED"
# The UDP forward on the same port is its own entry.
echoes udp "$GATE_IP" "$ALLOWED"

lab_result "$SCENARIO" true "a machine without Latchet reached the target over TCP and UDP; addresses outside the subnet and outside --from got nothing; del and a changed subnet cut open flows; a denied port stayed closed; restart kept the forwards; a missing address was reported and came back"
