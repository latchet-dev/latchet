#!/usr/bin/env bash
# several-networks: one device is in two networks at the same time.
#
# Two control planes that know nothing of each other run on node_wan. both1
# (node_a, TUN mode) is in the network of the first, then joins the second.
# Each network has a node named db with the same service, and a route to the
# same subnet through it: node_b in the first network, node_a2 in the second.
#
# Steps:
#   join               login with a join key adds the second network
#   join-twice         the same network is not joined a second time
#   status             status, --ready and peers show both networks
#   names              a full name reaches the db of its network over IPv4 and
#                      IPv6, a short name the one of the first network
#   forward            a forward goes to the network of the full name
#   expose             a port published in one network is not in the other
#   route-first        the shared subnet belongs to the first network, and
#                      status says so
#   no-passage         a node of one network does not reach the other through
#                      the device
#   served             a subnet the device serves as a router in the first
#                      network is not routed into the second
#   logout-asks        logout without a network leaves nothing
#   first-stream       a connection in the first network lived through all this
#   proxy-address      a route of the second network over the addresses that the
#                      names of the first one have here takes nothing from the
#                      local proxy
#   first-away         with the first server down, a restarted device uses the
#                      second network, and nothing of the first moves to it or
#                      leaves the device
#   all-away           with both servers down, a restarted device lets nothing of
#                      either network leave
#   first-returns      the first network comes back on its own
#   proxy              a device behind an outbound proxy comes back after a
#                      restart although the second network routes the proxy
#   first-slow         a slow first server with many saved ports does not hold
#                      up the second network
#   open-files         nodes of one network that hold very many connections to a
#                      published port do not keep the other from working
#   relay-covered      a relay of the second network that a route of the first
#                      covers is reached, and then left out of that route
#   server-covered     so is the server of a network that the device joins, and
#                      a request right after that gets its answer
#   server-elsewhere   when that server is away, the device does not go to an
#                      address in the first network that the server also named
#   exit               with the exit node of the first network on, the second
#                      one gives no route to public addresses
#   exit-moves         when the exit node of the second network is chosen instead,
#                      a connection through that of the first one ends
#   exit-withdrawn     when the first network stops offering the exit node, the
#                      routes of the second are back until it offers it again
#   exit-away          with the first server down, a restarted device keeps what
#                      the exit node carried, and the second network works
#   exit-proxy         with the exit node on and the outbound proxy on the device
#                      itself, a restarted device connects again; when the proxy
#                      is lost later, public traffic stays on the device
#   exit-second        the exit node of the second network is not in the
#                      settings, where an older release would look for it
#   exit-no-device     while the device cannot be made and the local proxy runs
#                      instead, switching the exit node on takes no route from
#                      the second network; nor does one that is on when TUN mode
#                      is switched off
#   relay-file         a changed relay setting in the --config file reaches both
#   leave-first        leaving the first network gives its subnet to the second
#   stream             a connection in the second network lived through that
#   restart-alone      the device starts with the second network only
#   removed            a network that removes the device takes only itself away
#   leave-all          logout --all leaves no key behind
#   back-again         a device that its only network removed and that joins the
#                      same one again has its ports and settings as before
#   other-network      one that joins another network has none of them, except
#                      for the role that was chosen after the removal
#   login-while-starting  a device whose only server is down is told to wait, not
#                      to leave its network
#
# Usage: lab/scenarios/several-networks.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="several-networks"
LATCHET="$(lab_binary latchet)"
SERVER="$(lab_binary latchet-server)"
DATA="$LATCHET_LAB_DATA"
DATA2=/tmp/srv-second
STATE=/tmp/sev-state
SUFFIX1=one.sev.example
SUFFIX2=two.sev.example
SHARED_IP=198.51.100.7
PORT=8000

detail=""
ok=true
fail_step() { detail="${detail}$1:FAIL($2);"; ok=false; }
pass_step() { detail="${detail}$1:ok;"; }
check() { # STEP PROBLEMS
    if [ -z "$2" ]; then pass_step "$1"; else fail_step "$1" "$(printf '%s' "$2" | tr '\n' ' ' | head -c 400)"; fi
}

run_on() { local service="$1"; shift; lab_compose exec -T "$service" "$@"; }
json_field() {
    python3 -c "import json,sys; print(json.load(sys.stdin).get('$1',''))" 2>/dev/null
}
admin1() { run_on node_wan "$SERVER" --json --data "$DATA" admin "$@"; }
admin2() { run_on node_wan "$SERVER" --json --data "$DATA2" admin "$@"; }
both() { run_on node_a "$LATCHET" --state-dir "$STATE" "$@"; }

cleanup() {
    for service in node_a node_a2 node_b; do
        if [ "$ok" != true ]; then
            run_on "$service" sh -c 'tail -40 /tmp/sev-*.log' >&2 2>/dev/null || true
        fi
        run_on "$service" "$LATCHET" down --state-dir "$STATE" >/dev/null 2>&1 || true
        run_on "$service" sh -c 'pkill -f "[s]ev-" >/dev/null 2>&1; true' >/dev/null 2>&1 || true
    done
    lab_result "$SCENARIO" "$ok" "$detail"
    [ "$ok" = true ] || exit 1
}
trap 'cleanup' EXIT

# The answer of the service at HOST over the address family, or nothing.
ask() { # SERVICE HOST [4|6] [PORT]
    run_on "$1" python3 - "$2" "${3:-4}" "${4:-$PORT}" 2>/dev/null <<'PY' | tr -d '\r\n'
import socket, sys
family = socket.AF_INET6 if sys.argv[2] == "6" else socket.AF_INET
try:
    info = socket.getaddrinfo(sys.argv[1], int(sys.argv[3]), family, socket.SOCK_STREAM)[0]
    with socket.socket(family, socket.SOCK_STREAM) as sock:
        sock.settimeout(6)
        sock.connect(info[4])
        print(sock.recv(64).decode(errors="replace").strip())
except OSError:
    pass
PY
}

# Waits until the command prints the text.
wait_for() { # TEXT SECONDS COMMAND...
    local text="$1" deadline=$((SECONDS + $2)) out=""
    shift 2
    while [ "$SECONDS" -lt "$deadline" ]; do
        out="$("$@" 2>/dev/null)"
        [ "$out" = "$text" ] && return 0
        sleep 0.5
    done
    echo "$* gave [$out], not [$text]"
    return 1
}

# The suffixes and control states of both1's networks, in order.
states() {
    both --json status 2>/dev/null | python3 -c '
import json, sys
status = json.load(sys.stdin)
for one in status.get("networks", [status]):
    print(one["network"]["suffix"].split(".")[0], one["control"]["state"], end=" ")' 2>/dev/null
}

start_server2() {
    lab_exec_detached node_wan sh -c "$SERVER --data $DATA2 run >/tmp/server2.out 2>/tmp/server2.log"
    local deadline=$((SECONDS + 60))
    while [ "$SECONDS" -lt "$deadline" ]; do
        admin2 status >/dev/null 2>&1 && return 0
        sleep 0.5
    done
    return 1
}

# Every node may reach every other, and db routes the shared subnet.
apply_policy() { # ADMIN
    local id
    "$1" policy propose /lab-secrets/sev-policy.json >/tmp/sev-proposal.$$ 2>&1
    id="$(json_field id </tmp/sev-proposal.$$)"
    [ -n "$id" ] || { cat /tmp/sev-proposal.$$ >&2; return 1; }
    if [ "$1" = admin1 ]; then
        lab_embedded_policy_apply "$SERVER" "$DATA" "$id" "${lock_args[@]}" >/dev/null
    else
        lab_embedded_policy_apply "$SERVER" "$DATA2" "$id" >/dev/null
    fi
}

start_node() { # SERVICE NAME KEY_FILE [flags]
    local service="$1" name="$2" key="$3"
    shift 3
    lab_exec_detached "$service" sh -c "LATCHET_JOIN=\$(cat /lab-secrets/$key) $LATCHET up --name $name --state-dir $STATE $* >/tmp/sev-$name.out 2>>/tmp/sev-$name.log"
}

save_key() { # FILE ADMIN [flags]
    local file="$1" admin="$2"
    shift 2
    "$admin" key create "$@" | json_field token | run_on node_wan sh -c "umask 077; cat > /lab-secrets/$file"
}

lab_reset
if ! lab_network_init || ! lab_server_start; then
    lab_result "$SCENARIO" false "the first control plane did not start"
    trap - EXIT
    exit 1
fi
mapfile -t lock_args < <(lab_lock_args)
server2_key="$(run_on node_wan sh -c "rm -rf $DATA2; $SERVER --json --data $DATA2 init --listen 0.0.0.0:7400 --relay 0.0.0.0:7401 --advertise $LATCHET_LAB_WAN_IP" 2>/dev/null | json_field server_key)"
start_server2 || { fail_step second-server "it did not start"; exit 1; }
admin1 suffix set "$SUFFIX1" >/dev/null && admin2 suffix set "$SUFFIX2" >/dev/null || { fail_step suffix "it was not set"; exit 1; }
run_on node_wan sh -c 'cat > /lab-secrets/sev-policy.json' <<EOF
{"rules": [{"src": ["*"], "dst": ["*"], "ports": ["*"]}], "tests": [], "endpoints": [],
 "routes": [{"name": "shared", "via": "node:db", "src": ["*"],
   "targets": ["198.51.100.0/24"], "ports": ["*"]}]}
EOF

save_key sev-one-both admin1 --tags client "${lock_args[@]}"
save_key sev-one-db admin1 --tags db "${lock_args[@]}"
save_key sev-one-again admin1 --tags client "${lock_args[@]}"
save_key sev-one-last admin1 --tags client "${lock_args[@]}"
save_key sev-one-only admin1 --tags client "${lock_args[@]}"
save_key sev-one-back admin1 --tags client "${lock_args[@]}"
save_key sev-two-next admin2 --tags client
save_key sev-two-both admin2 --tags client
save_key sev-two-twice admin2 --tags client
save_key sev-two-db admin2 --tags db

# One line at once, then one more every 200 ms until the client goes away.
answer_on() { # SERVICE ADDRESS PORT TEXT
    lab_exec_detached "$1" python3 -u -c '
import socket, sys, threading, time
def serve(conn):
    try:
        while True:
            conn.sendall(sys.argv[3].encode() + b"\n")
            time.sleep(0.2)
    except OSError:
        conn.close()
server = socket.socket()
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind((sys.argv[1], int(sys.argv[2])))
server.listen(64)
while True:
    threading.Thread(target=serve, args=(server.accept()[0],), daemon=True).start()
' "$2" "$3" "$4" sev-answer
}
for pair in "node_b first" "node_a2 second"; do
    read -r service answer <<<"$pair"
    run_on "$service" ip addr add "$SHARED_IP/32" dev lo >/dev/null 2>&1
    answer_on "$service" 0.0.0.0 "$PORT" "$answer"
done
answer_on node_wan 0.0.0.0 "$PORT" outside
answer_on node_a 127.0.0.1 9000 device

start_node node_b db sev-one-db --router --expose "$PORT"
start_node node_a2 db sev-two-db --router --expose "$PORT"
start_node node_a both1 sev-one-both --tun --dns=resolv-conf
control_state() { # SERVICE
    run_on "$1" "$LATCHET" --json --state-dir "$STATE" status 2>/dev/null |
        python3 -c 'import json, sys; print(json.load(sys.stdin)["control"]["state"])' 2>/dev/null
}
for service in node_a node_b node_a2; do
    problem="$(wait_for registered 60 control_state "$service")" ||
        { fail_step registered "$service: $problem"; exit 1; }
done
# A route names its router, which has to be registered.
apply_policy admin1 || { fail_step policy "the first network"; exit 1; }
apply_policy admin2 || { fail_step policy "the second network"; exit 1; }
problem="$(wait_for first 30 ask node_a "db.$SUFFIX1")" || { fail_step first-network "$problem"; exit 1; }

# A client that counts what one connection brought and says when it ended.
watch_stream() { # LOG HOST
    lab_exec_detached node_a python3 -u -c '
import socket, sys
count = 0
def note(state):
    with open(sys.argv[1], "w") as log:
        print(state, count, file=log)
try:
    with socket.create_connection((sys.argv[2], int(sys.argv[3])), timeout=10) as sock:
        sock.settimeout(5)
        while sock.recv(64):
            count += 1
            note("open")
    note("closed")
except OSError:
    note("failed")
' "$1" "$2" "$PORT" sev-stream
}
# Whether the connection is open and still brings something.
moving() { # LOG
    local before after
    before="$(run_on node_a cat "$1" 2>/dev/null)"
    sleep 1.5
    after="$(run_on node_a cat "$1" 2>/dev/null)"
    case "$after" in
        "$before") echo "it stands still: $before" ;;
        open*) ;;
        *) echo "$after" ;;
    esac
}
watch_stream /tmp/sev-stream1 "db.$SUFFIX1"

# --- Join ------------------------------------------------------------------------
join_with() { # KEY_FILE
    run_on node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/$1) $LATCHET --json --state-dir $STATE login --name both1 2>&1"
}
joined="$(join_with sev-two-both)"
problems=""
[ "$(printf '%s' "$joined" | json_field login)" = joined ] || problems="login: $joined "
problems+="$(wait_for "one registered two registered " 20 states)"
check join "$problems"
[ -z "$problems" ] || exit 1

twice="$(join_with sev-two-twice)"
problems=""
printf '%s' "$twice" | grep -q "already in the network $SUFFIX2" || problems="$twice"
left="$(run_on node_a ls "$STATE/networks" | tr '\n' ' ')"
[ "$left" = "2 " ] || problems+=" directories: $left"
# The key was used, so the answer names the entry it left on the server.
printf '%s' "$twice" | grep -q "second entry, both1-2, to $SUFFIX2" || problems+=" no second entry: $twice"
admin2 node remove both1-2 >/dev/null 2>&1 || problems+=" the second entry could not be removed"
check join-twice "$problems"

problems=""
both status --ready >/dev/null 2>&1 || problems="not ready"
peers="$(both --json peers | python3 -c '
import json, sys
answer = json.load(sys.stdin)
print([[one["network"]["suffix"], [peer["name"] for peer in one["peers"]]] for one in answer["networks"]], len(answer["peers"]))' 2>&1)"
[ "$peers" = "[['$SUFFIX1', ['db']], ['$SUFFIX2', ['db']]] 1" ] || problems+=" peers: $peers"
text="$(both status 2>&1)"
for suffix in "$SUFFIX1" "$SUFFIX2"; do
    printf '%s' "$text" | grep -q "$suffix" || problems+=" status does not name $suffix"
done
check status "$problems"

# --- Names, forwards and ports ------------------------------------------------------
problems="$(wait_for second 20 ask node_a "db.$SUFFIX2"
    wait_for first 5 ask node_a "db.$SUFFIX1"
    wait_for first 5 ask node_a db
    wait_for first 5 ask node_a "db.$SUFFIX1" 6
    wait_for second 5 ask node_a "db.$SUFFIX2" 6
    both ping "db.$SUFFIX2" >/dev/null 2>&1 || echo "ping failed")"
check names "$problems"

problems="$(both forward add 28001 "db.$SUFFIX2:$PORT" 2>&1 >/dev/null
    both forward add 28002 "db:$PORT" 2>&1 >/dev/null
    wait_for second 5 ask node_a 127.0.0.1 4 28001
    wait_for first 5 ask node_a 127.0.0.1 4 28002
    both forward del 28001 2>&1 >/dev/null)"
[ -z "$(ask node_a 127.0.0.1 4 28001)" ] || problems+=" it still forwards"
both forward add 28003 "db.$SUFFIX2:$PORT" >/dev/null 2>&1 || problems+=" add again"
check forward "$problems"

both expose add 9000 --network "$SUFFIX2" >/dev/null 2>&1
for service in node_a2 node_b; do
    run_on "$service" "$LATCHET" --state-dir "$STATE" forward add 29000 both1:9000 >/dev/null 2>&1
done
problems="$(wait_for device 10 ask node_a2 127.0.0.1 4 29000)"
[ -z "$(ask node_b 127.0.0.1 4 29000)" ] || problems+=" also published in the first network"
check expose "$problems"

# --- The subnet both have -------------------------------------------------------------
problems="$(wait_for first 20 ask node_a "$SHARED_IP")"
inactive="$(both --json status --network "$SUFFIX2" | python3 -c '
import json, sys
print([[one["kind"], one["value"], one.get("owner")] for one in json.load(sys.stdin).get("inactive", [])])' 2>&1)"
[ "$inactive" = "[['route', '198.51.100.0/24', '$SUFFIX1']]" ] || problems+=" inactive: $inactive"
check route-first "$problems"

# --- both1 as a router of the first network -----------------------------------------------
second_address="$(run_on node_a python3 -c '
import socket, sys
print(socket.getaddrinfo(sys.argv[1], 8000, socket.AF_INET)[0][4][0])' "db.$SUFFIX2" | tr -d '\r')"
both set router on >/dev/null 2>&1
run_on node_wan sh -c 'cat > /lab-secrets/sev-policy.json' <<EOF
{"rules": [{"src": ["*"], "dst": ["*"], "ports": ["*"]}], "tests": [], "endpoints": [],
 "routes": [
  {"name": "shared", "via": "node:db", "src": ["tag:client"], "targets": ["198.51.100.0/24"], "ports": ["*"]},
  {"name": "through", "via": "node:both1", "src": ["tag:db"],
   "targets": ["$LATCHET_LAB_WAN_IP/32", "$second_address/32", "10.77.0.0/16", "db.$SUFFIX2"], "ports": ["*"]}]}
EOF
apply_policy admin1 || fail_step no-passage "the policy was not applied"
for pair in "31000 $LATCHET_LAB_WAN_IP" "31001 $second_address" "31002 db.$SUFFIX2"; do
    read -r port target <<<"$pair"
    run_on node_b "$LATCHET" --state-dir "$STATE" forward add "$port" --via both1 "$target:$PORT" >/dev/null 2>&1
done
# The router has to work, or the refusals below say nothing.
problems="$(wait_for outside 20 ask node_b 127.0.0.1 4 31000)"
for port in 31001 31002; do
    answer="$(ask node_b 127.0.0.1 4 "$port")"
    [ -z "$answer" ] || problems+=" $port answered $answer"
done
check no-passage "$problems"

second_routes() { # NETWORKS
    run_on node_wan sh -c 'cat > /lab-secrets/sev-policy.json' <<EOF
{"rules": [{"src": ["*"], "dst": ["*"], "ports": ["*"]}], "tests": [], "endpoints": [],
 "routes": [{"name": "shared", "via": "node:db", "src": ["*"], "targets": [$1], "ports": ["*"]}]}
EOF
    apply_policy admin2 || echo "the policy was not applied"
}
into_device() { run_on node_a ip route get "$1" 2>/dev/null | grep -o 'dev latchet'; }
problems="$(second_routes '"198.51.100.0/24", "10.77.5.0/24", "10.78.0.0/16"')"
# The other new route is there, so the policy has arrived.
problems+="$(wait_for "dev latchet" 20 into_device 10.78.0.1)"
[ -z "$(into_device 10.77.5.1)" ] || problems+=" 10.77.5.1 goes into the second network"
inactive="$(both --json status --network "$SUFFIX2" | python3 -c '
import json, sys
print(sorted([one["value"], one.get("owner")] for one in json.load(sys.stdin).get("inactive", [])))' 2>&1)"
[ "$inactive" = "[['10.77.5.0/24', '$SUFFIX1'], ['198.51.100.0/24', '$SUFFIX1']]" ] || problems+=" inactive: $inactive"
problems+="$(second_routes '"198.51.100.0/24"')"
check served "$problems"
both set router off >/dev/null 2>&1

problems=""
answer="$(both logout 2>&1)" && problems="it left"
printf '%s' "$answer" | grep -q "several networks: $SUFFIX1, $SUFFIX2" || problems+=" $answer"
problems+="$(wait_for "one registered two registered " 5 states)"
check logout-asks "$problems"
check first-stream "$(moving /tmp/sev-stream1)"

# A client of the local proxy that looks the name up itself.
ask_proxy() { # ADDRESS
    run_on node_a python3 - "$1" "$PORT" 2>/dev/null <<'PY' | tr -d '\r\n'
import socket, struct, sys
with socket.create_connection(("127.0.0.1", 7378), timeout=5) as sock:
    sock.settimeout(8)
    sock.sendall(b"\x05\x01\x00")
    sock.recv(2)
    sock.sendall(b"\x05\x01\x00\x01" + socket.inet_aton(sys.argv[1]) + struct.pack(">H", int(sys.argv[2])))
    assert sock.recv(10)[1] == 0
    print(sock.recv(64).decode().strip())
PY
}
local_address="$(run_on node_a python3 -c '
import socket, sys
print(socket.getaddrinfo(sys.argv[1], 8000, socket.AF_INET)[0][4][0])' "db.$SUFFIX1" | tr -d '\r')"
# Changing this setting starts the daemon again.
both set local-proxy on >/dev/null 2>&1
problems="$(wait_for first 15 ask_proxy "$local_address")"
problems+="$(second_routes "\"198.51.100.0/24\", \"${local_address%.*.*}.0.0/16\", \"10.79.0.0/16\"")"
problems+="$(wait_for "dev latchet" 20 into_device 10.79.0.1)"
answer="$(ask_proxy "$local_address")"
[ "$answer" = first ] || problems+=" $local_address through the proxy gave [$answer]"
problems+="$(second_routes '"198.51.100.0/24"')"
both set local-proxy off >/dev/null 2>&1
check proxy-address "$problems"

# Whether each name is asked at the next name server in the list. The first two
# answers are for a name that has to be seen, or the rest says nothing.
asked_outside() { # NAME...
    run_on node_a python3 - "$@" 2>&1 <<'PY' | tr -d '\r'
import socket, sys
# Every packet of the host, also those to a name server on this host.
sniffer = socket.socket(socket.AF_PACKET, socket.SOCK_DGRAM, socket.htons(3))
servers = [line.split()[1] for line in open("/etc/resolv.conf") if line.startswith("nameserver ")]
others = {socket.inet_aton(server) for server in servers[1:] if ":" not in server}
def seen(name):
    sniffer.settimeout(0.5)
    while True:
        try:
            packet = sniffer.recv(65535)
        except OSError:
            break
    try:
        socket.getaddrinfo(name, 80)
        print("resolved", name)
    except socket.gaierror:
        pass
    label = b"".join(bytes([len(part)]) + part.encode() for part in name.split("."))
    asked = False
    while True:
        try:
            packet = sniffer.recv(65535)
        except OSError:
            return asked
        asked |= packet[16:20] in others and label in packet
# The other name has to be seen, or the check says nothing.
print(len(others) > 0, seen("outside.example"), *map(seen, sys.argv[1:]))
PY
}

# --- The first server is away while the device restarts ---------------------------------
restart_both() {
    both down >/dev/null 2>&1
    lab_exec_detached node_a sh -c "$LATCHET up --state-dir $STATE --tun --dns=resolv-conf >>/tmp/sev-both1.out 2>>/tmp/sev-both1.log"
}
run_on node_wan sh -c "pkill -9 -f '[l]atchet-server --data $DATA run'; true" >/dev/null 2>&1
restart_both
problems="$(wait_for second 40 ask node_a "db.$SUFFIX2"
    wait_for second 5 ask node_a 127.0.0.1 4 28003)"
now="$(states)"
case "$now" in
    "one registered "*) problems+=" states: $now" ;;
    "one "*" two registered ") ;;
    *) problems+=" states: $now" ;;
esac
[ "$(ask node_a "$SHARED_IP")" != second ] || problems+=" the subnet moved"
# Its names are not asked outside, and its route stays, so what is sent to its
# subnet does not go out in the clear.
outside="$(asked_outside "db.$SUFFIX1")"
[ "$outside" = "True True False" ] || problems+=" names asked outside: $outside"
way="$(run_on node_a ip route get "$SHARED_IP" 2>&1 | head -1)"
case "$way" in *" dev latchet"*) ;; *) problems+=" way to its subnet: $way" ;; esac
both status --ready >/dev/null 2>&1 && problems+=" it says ready"
both status --ready --network "$SUFFIX2" >/dev/null 2>&1 || problems+=" the second is not ready"
answer="$(both ping "db.$SUFFIX1" 2>&1)"
printf '%s' "$answer" | grep -q "$SUFFIX1 is not connected" || problems+=" ping: $answer"
check first-away "$problems"

# The second server goes too. Nothing answers at the next start, and the names
# and the subnet still belong to the networks.
run_on node_wan sh -c "pkill -9 -f '[l]atchet-server --data $DATA2 run'; true" >/dev/null 2>&1
restart_both
held() { run_on node_a ip route get "$SHARED_IP" 2>/dev/null | grep -o 'dev latchet'; }
problems="$(wait_for "dev latchet" 40 held)"
outside="$(asked_outside "db.$SUFFIX1" "db.$SUFFIX2" db)"
[ "$outside" = "True True False False False" ] || problems+=" names asked outside: $outside"
check all-away "$problems"

start_server2 || fail_step second-server "it did not start again"
lab_control_run || fail_step first-server "it did not start again"
problems="$(wait_for "one registered two registered " 60 states
    wait_for first 30 ask node_a "db.$SUFFIX1"
    wait_for first 10 ask node_a "$SHARED_IP")"
check first-returns "$problems"

# --- An outbound proxy inside a route of the second network ------------------------------
# The route holds one address more, which shows that it is in force.
PROXY_NAME=proxy.sev.invalid
proxy_beside="${LATCHET_LAB_PROXY_IP%.*}.31"
run_on node_a sh -c "echo '$LATCHET_LAB_PROXY_IP $PROXY_NAME' >> /etc/hosts"
lab_proxy_start "latchet:s3cret" "latchet:s3cret" || fail_step proxy "it did not start"
problems="$(second_routes "\"198.51.100.0/24\", \"$LATCHET_LAB_PROXY_IP/31\"")"
restart_behind_proxy() {
    both down >/dev/null 2>&1
    lab_exec_detached node_a sh -c "LATCHET_PROXY=http://latchet:s3cret@$PROXY_NAME:3128 $LATCHET up --state-dir $STATE --tun --dns=resolv-conf >>/tmp/sev-both1.out 2>>/tmp/sev-both1.log"
}
beside() { into_device "$proxy_beside"; }
for round in first again; do
    restart_behind_proxy
    problems+="$(wait_for "one registered two registered " 60 states
        wait_for "dev latchet" 20 beside
        wait_for second 30 ask node_a "db.$SUFFIX2")"
    [ -z "$(into_device "$LATCHET_LAB_PROXY_IP")" ] || problems+=" $round: the proxy is routed into the device"
done
problems+="$(second_routes '"198.51.100.0/24"')"
restart_both
problems+="$(wait_for "one registered two registered " 60 states)"
check proxy "$problems"

# --- A slow first server ------------------------------------------------------------------
# One answer of the first server takes two seconds from here on. Saved ports are
# published one by one, so all of them take much longer than the limit below.
for port in 9101 9102 9103 9104 9105 9106; do
    both expose add "$port" --network "$SUFFIX1" >/dev/null 2>&1
done
slow() { # add|del
    run_on node_a sh -c "tc qdisc del dev eth0 root 2>/dev/null
        [ $1 = del ] || {
            tc qdisc add dev eth0 root handle 1: prio priomap 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 0 &&
            tc qdisc add dev eth0 parent 1:3 handle 30: netem delay 2000ms &&
            tc filter add dev eth0 parent 1: protocol ip u32 match ip dport 7300 0xffff flowid 1:3
        }"
}
saved_of_first() {
    both --json expose list --network "$SUFFIX1" 2>/dev/null | python3 -c '
import json, sys
print(sum(str(one).count("910") > 0 for one in json.load(sys.stdin)))' 2>/dev/null
}
problems="$(slow add 2>&1)"
restart_both
problems+="$(wait_for "one registered two registered " 60 states)"
started=$SECONDS
both expose add 9200 --network "$SUFFIX2" >/dev/null 2>&1 || problems+=" the second could not publish"
both expose del 9200 --network "$SUFFIX2" >/dev/null 2>&1 || problems+=" or take it back"
took=$((SECONDS - started))
restored="$(saved_of_first)"
[ "$took" -le 5 ] || problems+=" the second waited $took s"
[ "$restored" != 6 ] || problems+=" everything was published at once, so nothing was slow"
slow del
problems+="$(wait_for 6 60 saved_of_first)"
for port in 9101 9102 9103 9104 9105 9106; do
    both expose del "$port" --network "$SUFFIX1" >/dev/null 2>&1
done
check first-slow "$problems"

# --- Room for open files -------------------------------------------------------------------
# Nodes of the first network hold more connections to a published port than the
# daemon can have open.
open_files() { run_on node_a sh -c 'grep "open files" "/proc/$(pgrep -f "[l]atchet up --state-dir" | tail -1)/limits"' | awk '{print $4, $5}'; }
both down >/dev/null 2>&1
lab_exec_detached node_a sh -c "ulimit -Sn 128; ulimit -Hn 256; $LATCHET up --state-dir $STATE --tun --dns=resolv-conf >>/tmp/sev-both1.out 2>>/tmp/sev-both1.log"
problems="$(wait_for "one registered two registered " 60 states
    wait_for "256 256" 5 open_files)"
both expose add 9000 --network "$SUFFIX1" >/dev/null 2>&1
run_on node_b "$LATCHET" --state-dir "$STATE" forward add 29001 both1:9000 >/dev/null 2>&1
problems+="$(wait_for device 10 ask node_b 127.0.0.1 4 29001
    wait_for device 10 ask node_a2 127.0.0.1 4 29000)"
lab_exec_detached node_b python3 -c '
import socket, time
held = []
for port in (29000, 29001):
    for _ in range(150):
        held.append(socket.create_connection(("127.0.0.1", port)))
        time.sleep(0.01)
time.sleep(60)' sev-hold
sleep 5
for _ in 1 2 3; do
    problems+="$(wait_for device 8 ask node_a2 127.0.0.1 4 29000)"
done
both expose add 9201 --network "$SUFFIX2" >/dev/null 2>&1 || problems+=" the second network could not publish"
[ -z "$(ask node_b 127.0.0.1 4 29001)" ] || problems+=" the first network was not held back"
run_on node_b sh -c 'pkill -f "[s]ev-hold"; true' >/dev/null 2>&1
problems+="$(wait_for device 30 ask node_b 127.0.0.1 4 29001)"
both expose del 9201 --network "$SUFFIX2" >/dev/null 2>&1
both expose del 9000 --network "$SUFFIX1" >/dev/null 2>&1
restart_both
problems+="$(wait_for "one registered two registered " 60 states)"
check open-files "$problems"

# --- Whose way out it is --------------------------------------------------------------------
EXTRA='{"name": "extra", "via": "node:db", "src": ["*"], "targets": ["198.51.101.0/24"], "ports": ["*"]}'
SHARED='{"name": "shared", "via": "node:db", "src": ["*"], "targets": ["198.51.100.0/24"], "ports": ["*"]}'
INNER='{"name": "inner", "via": "node:db", "src": ["*"], "targets": ["10.213.0.0/24"], "ports": ["*"]}'
EVERYTHING='{"name": "exit", "via": "node:db", "src": ["*"], "targets": ["0.0.0.0/0"], "ports": ["tcp:9"]}'
routes_policy() { # ADMIN ROUTES
    run_on node_wan sh -c 'cat > /lab-secrets/sev-policy.json' <<EOF
{"rules": [{"src": ["*"], "dst": ["*"], "ports": ["*"]}], "tests": [], "endpoints": [], "routes": [$2]}
EOF
    apply_policy "$1"
}
given_up() {
    both --json status --network "$SUFFIX2" 2>/dev/null | python3 -c '
import json, sys
print([[one["value"], one.get("reason")] for one in json.load(sys.stdin).get("inactive", [])
       if one["value"].startswith("198.51.101.")])' 2>/dev/null
}

# The relay is not on the address of the server, and it proves its key through
# db of the first network before the device goes there directly.
RELAY_IP=198.51.101.66
relay_way() { run_on node_a ip route get "$RELAY_IP" 2>/dev/null | grep -o 'dev latchet'; }
beside_relay() { run_on node_a ip route get 198.51.101.7 2>/dev/null | grep -o 'dev latchet'; }
for router in router_a router_b; do
    run_on "$router" nft -f - <<EOF
table ip lab_relay {
    chain pre {
        type nat hook prerouting priority dstnat;
        ip daddr $RELAY_IP dnat to $LATCHET_LAB_WAN_IP
    }
}
EOF
done
problems=""
routes_policy admin1 "$SHARED, $EXTRA, $INNER" || problems+=" policy of the first"
problems+="$(wait_for "dev latchet" 20 relay_way)"
lab_exec_detached node_wan sh -c "$(lab_binary latchet-relay) run --server-key $server2_key --listen 0.0.0.0:7501 --advertise $RELAY_IP:7501 --key-file /tmp/second-relay.key >/tmp/second-relay.out 2>/tmp/second-relay.log"
lab_wait_for_text node_wan /tmp/second-relay.out "relay-key:" 30 || problems+=" the relay did not start"
relay_key="$(run_on node_wan sh -c "grep '^relay-key: ' /tmp/second-relay.out | head -1 | cut -d' ' -f2" | tr -d '\r')"
admin2 relay add covered "$relay_key" --udp "$RELAY_IP:7501" --tcp "$RELAY_IP:7501" >/dev/null || problems+=" relay add"
problems+="$(wait_for "" 40 relay_way
    wait_for "dev latchet" 5 beside_relay)"
admin2 relay remove covered >/dev/null 2>&1 || problems+=" relay remove"
problems+="$(wait_for "dev latchet" 20 relay_way)"
run_on node_wan sh -c "pkill -f '[r]elay run --server-key'; true" >/dev/null 2>&1
check relay-covered "$problems"

DATA3=/tmp/srv-third
problems=""
run_on node_wan sh -c "rm -rf $DATA3; $SERVER --json --data $DATA3 init --listen 0.0.0.0:7600 --relay 0.0.0.0:7601 --advertise $RELAY_IP --advertise 10.213.0.7" >/dev/null 2>&1
start_third() { lab_exec_detached node_wan sh -c "$SERVER --data $DATA3 run >/tmp/server3.out 2>/tmp/server3.log"; }
start_third
admin3() { run_on node_wan "$SERVER" --json --data "$DATA3" admin "$@"; }
third_up() { admin3 status >/dev/null 2>&1 && echo up; }
problems+="$(wait_for up 30 third_up)"
admin3 suffix set three.sev.example >/dev/null || problems+=" suffix"
save_key sev-three admin3 --tags client
join_with sev-three >/dev/null 2>&1 || problems+=" it did not join"
for round in at-once later; do
    answer="$(timeout 10 docker exec "$(lab_container node_a)" "$LATCHET" --state-dir "$STATE" expose add 9000 --network three.sev.example 2>&1)" ||
        problems+=" $round: expose gave [$answer]"
    problems+="$(wait_for "" 20 relay_way
        wait_for "dev latchet" 5 beside_relay
        wait_for "one registered two registered three registered " 10 states)"
done
check server-covered "$problems"

# db of the first network has the other address and counts who comes.
run_on node_b ip addr add 10.213.0.7/32 dev lo >/dev/null 2>&1
lab_exec_detached node_b python3 -c '
import socket
server = socket.create_server(("10.213.0.7", 7600))
while True:
    server.accept()[0].close()
    open("/tmp/sev-came", "a").write("x")' sev-count
came() { run_on node_b sh -c 'cat /tmp/sev-came 2>/dev/null | wc -c' | tr -d ' \r'; }
run_on node_b rm -f /tmp/sev-came
run_on node_wan sh -c "pkill -9 -f '[l]atchet-server --data $DATA3 run'; true" >/dev/null 2>&1
sleep 20
problems=""
[ "$(came)" = 0 ] || problems+=" it went there $(came) times"
# The address answers, or the check says nothing.
run_on node_a python3 -c 'import socket; socket.create_connection(("10.213.0.7", 7600), 5)' >/dev/null 2>&1
[ "$(came)" != 0 ] || problems+=" nothing answers there"
start_third
problems+="$(wait_for "one registered two registered three registered " 60 states)"
run_on node_b sh -c 'pkill -f "[s]ev-count"; ip addr del 10.213.0.7/32 dev lo' >/dev/null 2>&1
both logout --network three.sev.example >/dev/null 2>&1 || problems+=" logout"
problems+="$(wait_for "one registered two registered " 10 states
    wait_for "dev latchet" 20 relay_way)"
run_on node_wan sh -c "pkill -9 -f '[l]atchet-server --data $DATA3 run'; true" >/dev/null 2>&1
for router in router_a router_b; do run_on "$router" nft delete table ip lab_relay >/dev/null 2>&1; done
check server-elsewhere "$problems"

problems=""
routes_policy admin1 "$SHARED, $EVERYTHING" || problems+=" policy of the first"
routes_policy admin2 "$SHARED, $EXTRA" || problems+=" policy of the second"
extra_on() { run_on node_a ip route get 198.51.101.7 2>/dev/null | grep -o 'dev latchet' ; }
problems+="$(wait_for "dev latchet" 20 extra_on
    wait_for "[]" 5 given_up)"
both set exit-node on >/dev/null 2>&1 || problems+=" the exit node could not be set"
problems+="$(wait_for "[['198.51.101.0/24', 'exit']]" 20 given_up
    wait_for second 10 ask node_a "db.$SUFFIX2")"
check exit "$problems"

# A connection that was open when another network took over would go on through
# the former exit node.
problems=""
run_on node_b ip addr add 192.0.2.77/32 dev lo >/dev/null 2>&1
lab_exec_detached node_b python3 -c '
import socket
server = socket.create_server(("192.0.2.77", 9))
held = []
while True:
    held.append(server.accept()[0])
    held[-1].sendall(b"x")' sev-hold
routes_policy admin2 "$SHARED, $EXTRA, $EVERYTHING" || problems+=" policy of the second"
lab_exec_detached node_a python3 -c '
import socket
def say(text):
    with open("/tmp/sev-held", "w") as file:
        file.write(text)
sock = socket.create_connection(("192.0.2.77", 9), 10)
sock.recv(1)
say("open")
sock.settimeout(None)
try:
    sock.recv(1)
except OSError:
    pass
say("ended")' sev-held
held() { run_on node_a cat /tmp/sev-held 2>/dev/null | tr -d '\r\n'; }
problems+="$(wait_for open 15 held)"
both set exit-node on --network "$SUFFIX2" >/dev/null 2>&1 || problems+=" the second could not be chosen"
problems+="$(wait_for ended 10 held)"
both set exit-node on --network "$SUFFIX1" >/dev/null 2>&1 || problems+=" the first could not be chosen"
routes_policy admin2 "$SHARED, $EXTRA" || problems+=" policy of the second"
run_on node_b sh -c 'pkill -f "[s]ev-hold"; ip addr del 192.0.2.77/32 dev lo; true' >/dev/null 2>&1
check exit-moves "$problems"

public_way() { run_on node_a ip route get 192.0.2.77 2>/dev/null | grep -o 'dev latchet'; }
problems="$(wait_for "dev latchet" 10 public_way)"
routes_policy admin1 "$SHARED" || problems+=" policy of the first"
problems+="$(wait_for "" 20 public_way
    wait_for "[]" 20 given_up)"
routes_policy admin1 "$SHARED, $EVERYTHING" || problems+=" policy of the first"
problems+="$(wait_for "dev latchet" 20 public_way
    wait_for "[['198.51.101.0/24', 'exit']]" 20 given_up)"
check exit-withdrawn "$problems"

exit_state() {
    both --json status --network "$SUFFIX2" 2>/dev/null | python3 -c '
import json, sys
exit = json.load(sys.stdin)["exit_node"]
print(exit["state"], "is not connected" in (exit.get("reason") or ""))' 2>/dev/null
}
run_on node_wan sh -c "pkill -9 -f '[l]atchet-server --data $DATA run'; true" >/dev/null 2>&1
restart_both
problems="$(wait_for "dev latchet" 40 public_way
    wait_for "not_working True" 10 exit_state
    wait_for second 30 ask node_a "db.$SUFFIX2")"
lab_control_run || problems+=" the first server did not start again"
problems+="$(wait_for "one registered two registered " 60 states
    wait_for first 30 ask node_a "db.$SUFFIX1")"
[ "$(public_way)" = "dev latchet" ] || problems+=" the exit node is not used again"
both set exit-node off >/dev/null 2>&1
problems+="$(wait_for "[]" 20 given_up
    wait_for "" 5 public_way)"
check exit-away "$problems"

# The connections of the proxy take the ordinary way of the machine, so nothing
# may hold them back before a network is connected.
problems=""
routes_policy admin1 "$SHARED, ${EVERYTHING/tcp:9/*}" || problems+=" policy of the first"
local_proxy() {
    lab_exec_detached node_a sh -c "exec env PROXY_BASIC_AUTH=latchet:s3cret PROXY_SOCKS_AUTH=latchet:s3cret python3 /lab/proxy.py >/tmp/sev-proxy.log 2>&1"
}
local_proxy
both set exit-node on >/dev/null 2>&1 || problems+=" the exit node could not be set"
PROXY_NAME=127.0.0.1
restart_behind_proxy
problems+="$(wait_for "one registered two registered " 60 states
    wait_for "dev latchet" 20 public_way)"
# Lost later, the traffic stays here, and status says what to do.
run_on node_a sh -c 'pkill -f "[/]lab/proxy.py"; true' >/dev/null 2>&1
behind_exit() {
    both --json status --network "$SUFFIX2" 2>/dev/null | python3 -c '
import json, sys
exit = json.load(sys.stdin)["exit_node"]
print(exit["state"], "proxy runs on this machine" in (exit.get("reason") or ""))' 2>/dev/null
}
problems+="$(wait_for "not_working True" 60 behind_exit)"
[ "$(public_way)" = "dev latchet" ] || problems+=" the traffic left another way"
both set exit-node off >/dev/null 2>&1
local_proxy
problems+="$(wait_for "one registered two registered " 90 states)"
both set exit-node on >/dev/null 2>&1
problems+="$(wait_for "active False" 30 behind_exit)"
both set exit-node off >/dev/null 2>&1
run_on node_a sh -c 'pkill -f "[/]lab/proxy.py"; true' >/dev/null 2>&1
restart_both
problems+="$(wait_for "one registered two registered " 60 states)"
check exit-proxy "$problems"

problems=""
both set exit-node on --network "$SUFFIX2" >/dev/null 2>&1 || problems+=" it could not be set"
run_on node_a cat "$STATE/node-config.json" | python3 -c '
import json, sys
sys.exit(1 if json.load(sys.stdin).get("exit_node") else 0)' || problems+=" it is in the settings"
restart_both
problems+="$(wait_for "one registered two registered " 60 states)"
chosen="$(both --json status 2>/dev/null | python3 -c '
import json, sys
print(json.load(sys.stdin)["exit_node"]["enabled"])')"
[ "$chosen" = True ] || problems+=" forgotten after a restart: $chosen"
both set exit-node off >/dev/null 2>&1
grep_exit="$(run_on node_a grep -c '"exit"' "$STATE/networks.json" | tr -d '\r')"
[ "$grep_exit" = 0 ] || problems+=" still in the list after it was switched off"
check exit-second "$problems"

run_on node_a2 ip addr add 198.51.101.7/32 dev lo >/dev/null 2>&1
run_on node_a mv /dev/net/tun /dev/net/tun.sev
restart_both
problems="$(wait_for "one registered two registered " 60 states
    wait_for second 20 ask_proxy 198.51.101.7)"
both set exit-node on >/dev/null 2>&1 || problems+=" the exit node could not be set"
problems+="$(wait_for "[]" 5 given_up)"
answer="$(ask_proxy 198.51.101.7)"
[ "$answer" = second ] || problems+=" with the exit node on the proxy gave [$answer]"
both set exit-node off >/dev/null 2>&1
run_on node_a mv /dev/net/tun.sev /dev/net/tun
both down >/dev/null 2>&1
lab_exec_detached node_a sh -c "$LATCHET up --state-dir $STATE >>/tmp/sev-both1.out 2>>/tmp/sev-both1.log"
problems+="$(wait_for "one registered two registered " 60 states)"
for setting in "tun on" "exit-node on" "local-proxy on" "tun off"; do
    # shellcheck disable=SC2086 # a name and a value
    both set $setting >/dev/null 2>&1 || problems+=" set $setting failed"
    problems+="$(wait_for "one registered two registered " 60 states)"
done
answer="$(wait_for second 10 ask_proxy 198.51.101.7)"
[ -z "$answer" ] || problems+=" with TUN mode off $answer"
both set exit-node off >/dev/null 2>&1
both set local-proxy off >/dev/null 2>&1
run_on node_a2 ip addr del 198.51.101.7/32 dev lo >/dev/null 2>&1
restart_both
problems+="$(wait_for "one registered two registered " 60 states)"
check exit-no-device "$problems"

# The file speaks for the whole device, so both networks follow it.
relays() {
    local suffix
    for suffix in "$SUFFIX1" "$SUFFIX2"; do
        both --json status --network "$suffix" | python3 -c '
import json, sys
print(json.load(sys.stdin)["settings"]["relay"], end=" ")'
    done
}
both down >/dev/null 2>&1
run_on node_a sh -c 'echo "relay on" >/tmp/sev-node.conf'
lab_exec_detached node_a sh -c "$LATCHET up --state-dir $STATE --config /tmp/sev-node.conf >>/tmp/sev-both1.out 2>>/tmp/sev-both1.log"
problems="$(wait_for "one registered two registered " 60 states
    wait_for "True True " 5 relays)"
run_on node_a sh -c 'echo "relay off" >/tmp/sev-node.conf'
problems+="$(wait_for "False False " 15 relays)"
run_on node_a sh -c 'echo "relay on" >/tmp/sev-node.conf'
problems+="$(wait_for "True True " 15 relays)"
restart_both
problems+="$(wait_for "one registered two registered " 60 states)"
check relay-file "$problems"

# --- Leave ------------------------------------------------------------------------------
watch_stream /tmp/sev-stream2 "db.$SUFFIX2"
sleep 1
problems=""
answer="$(both logout --network "$SUFFIX1" 2>&1)" || problems="logout: $answer "
problems+="$(wait_for "two registered " 10 states
    wait_for second 30 ask node_a "$SHARED_IP")"
[ -z "$(ask node_a "db.$SUFFIX1")" ] || problems+=" the first network still answers"
run_on node_a test -e "$STATE/state.json" && problems+=" its state is still there"
check leave-first "$problems"
check stream "$(moving /tmp/sev-stream2)"

restart_both
problems="$(wait_for "two registered " 30 states
    wait_for second 20 ask node_a "db.$SUFFIX2")"
check restart-alone "$problems"

# --- Removed by an administrator ------------------------------------------------------------
answer="$(join_with sev-one-again)"
problems="$(wait_for "two registered one registered " 20 states)"
[ -z "$problems" ] || problems+=" $answer"
# The entry from before it left is still on the server, so the name differs.
name="$(both --json status --network "$SUFFIX1" | json_field name)"
[ "$name" = both1-2 ] || problems+=" name: $name"
answer="$(admin1 node remove "$name" 2>&1)" || problems+=" remove: $answer"
problems+="$(wait_for "two registered " 20 states
    wait_for second 10 ask node_a "db.$SUFFIX2")"
both --json events 2>/dev/null | grep -q '"result": "removed"' || problems+=" no event"
both status 2>/dev/null | grep -q "no longer in $SUFFIX1" || problems+=" status does not say it"
check removed "$problems"

problems=""
join_with sev-one-last >/dev/null 2>&1
problems="$(wait_for "two registered one registered " 20 states)"
answer="$(both logout --all 2>&1)" || problems+=" $answer"
left="$(run_on node_a sh -c "find $STATE -name state.json -o -name networks.json -o -name '*.key'" | tr '\n' ' ')"
[ -z "$left" ] || problems+=" left: $left"
check leave-all "$problems"

# --- What a network leaves when its server removes the device -----------------------------
# The ports, the exit node setting and the router role that the device has.
settings_left() {
    run_on node_a python3 -c '
import json, sys
def read(name):
    try:
        return json.load(open(sys.argv[1] + "/" + name))
    except FileNotFoundError:
        return {}
saved = read("node-config.json")
print("9000" in json.dumps(read("published.json")), saved.get("exit_node", False), saved.get("router", False))' "$STATE" 2>/dev/null
}
only_in() { # KEY_FILE NAME
    start_node node_a both1 "$1" --tun --dns=resolv-conf
    wait_for "$2 registered " 60 states
}
remove_only() {
    local name
    name="$(both --json status | json_field name)"
    admin1 node remove "$name" >/dev/null 2>&1 || echo " remove $name"
    wait_for "" 20 states
}
# A device of a locked network joins again only from a new state directory.
if [ "${#lock_args[@]}" = 0 ]; then
problems="$(only_in sev-one-only one)"
for change in "expose add 9000" "set exit-node on" "set router on"; do
    both $change >/dev/null 2>&1 || problems+=" $change failed"
    problems+="$(wait_for "one registered " 30 states)"
done
problems+="$(wait_for "True True True" 10 settings_left
    remove_only
    only_in sev-one-back one
    wait_for "True True True" 10 settings_left)"
check back-again "$problems"
# What is chosen after the removal is for the next network.
problems="$(remove_only)"
both set router on >/dev/null 2>&1 || problems+=" the router role could not be chosen"
problems+="$(only_in sev-two-next two
    wait_for "False False True" 10 settings_left)"
[ "$(both --json expose list 2>/dev/null | tr -d ' \n')" = "[]" ] || problems+=" published: $(both --json expose list 2>&1)"
[ "$(both --json status | python3 -c 'import json, sys; print(json.load(sys.stdin).get("exit_node") or "")' | grep -c '"on"\|using')" = 0 ] || problems+=" the exit node is on"
check other-network "$problems"
both logout --all >/dev/null 2>&1
fi

# A node that starts lists no network yet, and must not be taken for one in none.
problems=""
run_on node_a2 "$LATCHET" --state-dir "$STATE" down >/dev/null 2>&1
run_on node_wan sh -c "pkill -9 -f '[l]atchet-server --data $DATA2 run'; true" >/dev/null 2>&1
lab_exec_detached node_a2 sh -c "$LATCHET up --state-dir $STATE >/tmp/sev-db.out 2>>/tmp/sev-db.log"
problems+="$(wait_for connecting 15 control_state node_a2)"
answer="$(run_on node_a2 sh -c "LATCHET_JOIN=\$(cat /lab-secrets/sev-one-last) $LATCHET --state-dir $STATE login" 2>&1)" &&
    problems+=" it was accepted"
[[ "$answer" == *"still connecting"* ]] || problems+=" $answer"
check login-while-starting "$problems"
