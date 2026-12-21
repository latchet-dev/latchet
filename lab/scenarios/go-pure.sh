#!/usr/bin/env bash
# go-pure: the Go SDK built without cgo, against the real control plane, relay
# and native nodes.
#
# gosvc (node_a) is a Go node that echoes TCP and UDP; rustsvc (node_b) is the
# native CLI in front of a local echo service. Both carry tag svc. Go clients
# and the native CLI on node_d carry tag app, outsiders on node_e carry tag
# other. node_c sits behind a NAT that drops all UDP. connector1 (node_a2) and
# connector2 (node_b2) are native routers in front of a service on
# node_standby.
#
# Steps:
#   static-build          the programs were built with CGO_ENABLED=0
#   direct-*              every combination of Go and native, both directions,
#                         on a direct path, with payloads compared
#   udp-*                 datagrams of 1..60000 bytes in both directions
#   relay-tcp-*           the same over the relay's TCP port
#   relay-udp-*           a direct path that stops working is replaced by the
#                         relay without losing the connection
#   outsider-*            a node the policy does not name gets nothing
#   restart-*             open connections survive a restart of the control
#                         plane, and changes reach the nodes afterwards
#   revoke-*              a narrower policy ends open connections in both
#                         directions and refuses new ones
#   route-*               a routed connection, its standby router, and a source
#                         the route does not name
#   state-*               one state directory works with either build
#   goroutines            nothing keeps running after Close
#
# Usage: bash lab/lock.sh lab/scenarios/go-pure.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="go-pure"
LATCHET="$(lab_binary latchet)"
SERVER="$(lab_binary latchet-server)"
DATA="$LATCHET_LAB_DATA"
GO_IMAGE="${LATCHET_GO_IMAGE:-latchet-lab-go:local}"
PROGRAMS=/latchet-target/go-pure
MEMBER="$PROGRAMS/go-member"
TARGET_IP=${LAB_NET_WAN}.21
TARGET_PORT=18080
WAN_A=${LAB_NET_WAN}.10
WAN_B=${LAB_NET_WAN}.11
TCP=9310
UDP=9320

detail=""
ok=true
fail_step() { detail="${detail}$1:FAIL($(printf '%s' "$2" | tail -c 300 | tr '\n;' ' ,'));"; ok=false; }
pass_step() { detail="${detail}$1:ok;"; }
note() { detail="${detail}$1;"; }

cleanup() {
    local service
    lab_compose unpause node_a2 >/dev/null 2>&1 || true
    for service in node_a node_a2 node_b node_b2 node_c node_d node_e node_standby; do
        lab_compose exec -T "$service" sh -c '
            nft delete table inet relay_only
            pkill -9 -f "[g]o-member"
            pkill -9 -f "[l]atchet .*up"
            pkill -9 -f "[u]dp_datagrams.py"
            pkill -9 -f "[t]cp-echo"' >/dev/null 2>&1 || true
    done
    lab_result "$SCENARIO" "$ok" "$detail"
    [ "$ok" = true ] || exit 1
}

# --- helpers ------------------------------------------------------------------

json_field() { python3 -c "import json,sys; print(json.load(sys.stdin).get('$1',''))" 2>/dev/null; }
admin() { lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin "$@"; }

# The field of the last line that carries an event, from stdin.
last_event() { # EVENT FIELD
    python3 -c '
import json, sys
found = ""
for line in sys.stdin:
    try:
        row = json.loads(line)
    except ValueError:
        continue
    if isinstance(row, dict) and row.get("event") == sys.argv[1]:
        found = row.get(sys.argv[2], "")
print(found)' "$1" "$2"
}

# Runs one operation of a Go node: member SERVICE TAG MODE [flags...]
member() {
    local service="$1" tag="$2" mode="$3"
    shift 3
    lab_compose_timeout 120 exec -T "$service" sh -c \
        "LATCHET_JOIN=\$(cat /lab-secrets/go-pure-$tag.token) exec $MEMBER $mode $*" 2>&1
}

# Starts a Go node that keeps running: member_start SERVICE TAG LOG MODE [flags...]
member_start() {
    local service="$1" tag="$2" log="$3" mode="$4"
    shift 4
    lab_exec_detached "$service" sh -c \
        "LATCHET_JOIN=\$(cat /lab-secrets/go-pure-$tag.token) exec $MEMBER $mode $* >/tmp/$log.out 2>&1"
}

cli() { # SERVICE NAME ARGS...
    local service="$1" name="$2"
    shift 2
    lab_compose_timeout 20 exec -T "$service" "$LATCHET" --json --state-dir "/tmp/$name" "$@"
}

cli_start() { # SERVICE TAG NAME [up flags...]
    local service="$1" tag="$2" name="$3" deadline
    shift 3
    lab_exec_detached "$service" sh -c \
        "LATCHET_JOIN=\$(cat /lab-secrets/go-pure-$tag.token) exec $LATCHET up --name $name --state-dir /tmp/$name $* >/tmp/$name.log 2>&1"
    deadline=$((SECONDS + 60))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if cli "$service" "$name" status 2>/dev/null | python3 -c '
import json, sys
sys.exit(json.load(sys.stdin)["control"]["state"] != "registered")' 2>/dev/null; then
            return 0
        fi
        sleep 0.5
    done
    lab_compose exec -T "$service" tail -5 "/tmp/$name.log" >&2
    return 1
}

apply_policy() { # DOCUMENT
    local id
    printf '%s' "$1" | lab_compose exec -T node_wan sh -c 'cat > /lab-secrets/go-pure.json'
    id="$(admin policy propose /lab-secrets/go-pure.json | json_field id)"
    [ -n "$id" ] && lab_embedded_policy_apply "$SERVER" "$DATA" "$id" "${lock_args[@]}" >/dev/null
}

policy() { # PORTS_JSON ROUTE_SRC_TAG
    printf '{"rules": [{"src": ["tag:app"], "dst": ["tag:svc"], "ports": [%s]}],
 "tests": [], "endpoints": [],
 "routes": [{"name": "site", "via": ["node:connector1", "node:connector2"], "targets": ["%s"],
             "ports": ["tcp:%d"], "src": ["tag:%s"]}]}' "$1" "$TARGET_IP" "$TARGET_PORT" "$2"
}

# Sends bytes through a loopback port and compares what comes back.
loopback_echo() { # SERVICE PORT BYTES
    lab_compose_timeout 90 exec -T "$1" python3 - "$2" "$3" <<'PY' 2>&1
import os, socket, sys, threading, time
port, size = int(sys.argv[1]), int(sys.argv[2])
payload, failure = os.urandom(size), "no answer"
end = time.time() + 40
while time.time() < end:
    got = bytearray()
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=20) as sock:
            def send():
                try:
                    sock.sendall(payload)
                    sock.shutdown(socket.SHUT_WR)
                except OSError:
                    pass
            threading.Thread(target=send, daemon=True).start()
            while part := sock.recv(1 << 16):
                got += part
        if got == payload:
            print("match")
            sys.exit(0)
        failure = f"{len(got)} of {size} bytes"
    except OSError as error:
        failure = str(error)
    time.sleep(0.5)
print(failure)
sys.exit(1)
PY
}

# Keeps one connection through a loopback port busy and logs how it ends.
loopback_hold() { # SERVICE PORT LOG
    lab_exec_detached "$1" python3 -u -c '
import socket, sys, time
log = open(sys.argv[2], "w", buffering=1)
sock = socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=20)
sock.settimeout(10)
first = True
while True:
    try:
        sock.sendall(b"x")
        if not sock.recv(1):
            raise OSError("end of file")
    except OSError as error:
        print("lost", error, file=log)
        break
    if first:
        print("holding", file=log)
        first = False
    time.sleep(0.2)
' "$2" "/tmp/$3.out"
}

dial_step() { # NAME SERVICE TARGET PATH
    local out
    out="$(member "$2" app dial --target "$3" --port "$TCP" --bytes 4194304 --path "$4")"
    if [ "$(printf '%s' "$out" | last_event dial match)" = True ]; then
        pass_step "$1"
    else
        fail_step "$1" "$out"
    fi
}

alive() { # SERVICE LOG: the connection was opened and has not ended
    lab_check "$1" sh -c "grep -q holding /tmp/$2.out && ! grep -q lost /tmp/$2.out"
}

hold_log() { lab_exec node_d sh -c 'tail -n 2 /tmp/gohold.out; tail -n 2 /tmp/rusthold.out'; }

path_of() { # SERVICE LOG PEER
    lab_last_path "$1" "/tmp/$2.out" "$3"
}

wait_path() { # SERVICE LOG PEER PATH SECONDS
    local deadline=$((SECONDS + $5)) seen=""
    while [ "$SECONDS" -lt "$deadline" ]; do
        seen="$(path_of "$1" "$2" "$3")"
        case "$seen" in *"$4"*) return 0 ;; esac
        sleep 1
    done
    echo "$SCENARIO: the path to $3 is $seen, not $4" >&2
    return 1
}

# --- build and topology ---------------------------------------------------------

mkdir -p "$ROOT_DIR/target/go-pure"
if [ -z "${LAB_GO_PURE_BUILT:-}" ] && ! docker run --rm -v "$ROOT_DIR":/work -w /work/bindings/go -e CGO_ENABLED=0 \
    -e GOFLAGS=-buildvcs=false "$GO_IMAGE" sh -c '
        go build -trimpath -ldflags "-s -w" -o ../../target/go-pure/go-member ./lab/member' >/tmp/go-pure-build.log 2>&1; then
    lab_result "$SCENARIO" false "build: $(tail -3 /tmp/go-pure-build.log | tr '\n' ' ')"
    exit 1
fi

lab_reset
if ! lab_network_init || ! lab_server_start ||
    ! lab_wait_for_text node_wan /tmp/server.log "embedded relay listening" 60; then
    lab_result "$SCENARIO" false "the control plane did not start"
    exit 1
fi
mapfile -t lock_args < <(lab_lock_args)
if [ "${#lock_args[@]}" -gt 0 ]; then
    lab_result "$SCENARIO" true "skipped: this build refuses a locked network"
    exit 0
fi
trap cleanup EXIT

if lab_compose exec -T node_a python3 - "$MEMBER" <<'PY'
import sys
data = open(sys.argv[1], "rb").read()
sys.exit(b"CGO_ENABLED=0" not in data or b"ld-linux" in data)
PY
then pass_step static-build; else fail_step static-build "the program links a C library"; fi

for tag in svc app other router; do
    admin key create --tags "$tag" --reusable "${lock_args[@]}" | json_field token |
        lab_compose exec -T node_wan sh -c "umask 077; cat > /lab-secrets/go-pure-$tag.token"
done
if ! cli_start node_a2 router connector1 --router || ! cli_start node_b2 router connector2 --router; then
    fail_step routers "a router did not register"
    exit 1
fi
apply_policy "$(policy "\"tcp:$TCP\", \"udp:$UDP\"" app)" || { fail_step policy "the policy was not applied"; exit 1; }

member_start node_a svc gosvc serve --name gosvc --port "$TCP" --udp-port "$UDP"
lab_wait_for_text node_a /tmp/gosvc.out '"event":"listening"' 60 || { fail_step gosvc "it did not start"; exit 1; }
cli_start node_b svc rustsvc || { fail_step rustsvc "it did not register"; exit 1; }
lab_exec_detached node_b socat TCP-LISTEN:7000,fork,reuseaddr SYSTEM:"exec cat # tcp-echo"
lab_exec_detached node_b python3 /lab/udp_datagrams.py echo 7001
cli node_b rustsvc expose add "$TCP" --target 127.0.0.1:7000 >/dev/null
cli node_b rustsvc expose add "$UDP" --udp --target 127.0.0.1:7001 >/dev/null
cli_start node_d app rustapp || { fail_step rustapp "it did not register"; exit 1; }
cli node_d rustapp forward add 21001 "gosvc:$TCP" >/dev/null
cli node_d rustapp forward add 21002 "gosvc:$UDP" --udp >/dev/null

# --- direct ---------------------------------------------------------------------

dial_step direct-go-to-native node_d rustsvc direct
dial_step direct-go-to-go node_d gosvc direct
out="$(loopback_echo node_d 21001 4194304)"
if [ "$out" = match ]; then pass_step direct-native-to-go; else fail_step direct-native-to-go "$out"; fi

for target in rustsvc gosvc; do
    out="$(member node_d app udp --target "$target" --port "$UDP" --sizes 1,1200,9000,60000 --count 20)"
    answered="$(printf '%s' "$out" | last_event udp answered)"
    if [ "${answered:-0}" -ge 76 ]; then
        pass_step "udp-go-to-$target-$answered-of-80"
    else
        fail_step "udp-go-to-$target" "$out"
    fi
done
if out="$(lab_compose_timeout 60 exec -T node_d python3 /lab/udp_datagrams.py probe 21002 9000 50 2>&1)"; then
    pass_step udp-native-to-go
else
    fail_step udp-native-to-go "$out"
fi

# --- the relay's TCP port ----------------------------------------------------------

dial_step relay-tcp-to-native node_c rustsvc relay-tcp:r1
dial_step relay-tcp-to-go node_c gosvc relay-tcp:r1

# --- connections that stay open -------------------------------------------------------

member_start node_d app gohold hold --name gohold --target rustsvc --port "$TCP"
loopback_hold node_d 21001 rusthold
lab_wait_for_text node_d /tmp/gohold.out '"event":"holding"' 40 || fail_step hold "$(lab_exec node_d cat /tmp/gohold.out)"
lab_wait_for_text node_d /tmp/rusthold.out holding 40 || fail_step hold-native "$(lab_exec node_d cat /tmp/rusthold.out)"
# --- only the relay is left --------------------------------------------------------------

lab_exec node_d nft -f - <<RULES
table inet relay_only {
    chain output {
        type filter hook output priority filter;
        oifname "lo" accept
        ip daddr $LATCHET_LAB_WAN_IP accept
        meta l4proto udp drop
    }
}
RULES
if wait_path node_a gosvc rustapp relay:r1 60 && sleep 3 && alive node_d gohold && alive node_d rusthold; then
    pass_step relay-udp-takes-over
else
    fail_step relay-udp-takes-over "$(hold_log)"
fi
dial_step relay-udp-to-native node_d rustsvc relay:r1
dial_step relay-udp-to-go node_d gosvc relay:r1
lab_exec node_d nft delete table inet relay_only

# --- a node the policy does not name --------------------------------------------------------

for target in gosvc rustsvc; do
    out="$(member node_e other dial --target "$target" --port "$TCP" --bytes 1 --timeout 10s)"
    if [ -n "$(printf '%s' "$out" | last_event error code)" ]; then
        pass_step "outsider-go-$target-$(printf '%s' "$out" | last_event error code)"
    else
        fail_step "outsider-go-$target" "$out"
    fi
done
cli_start node_e other outsider || fail_step outsider "it did not register"
cli node_e outsider forward add 21001 "gosvc:$TCP" >/dev/null 2>&1
out="$(lab_compose_timeout 30 exec -T node_e python3 -c '
import socket
try:
    with socket.create_connection(("127.0.0.1", 21001), timeout=10) as sock:
        sock.sendall(b"x")
        print(len(sock.recv(1)))
except OSError:
    print(0)' 2>&1)"
accepted="$(lab_exec node_a grep -c '"tags":\["other"\]' /tmp/gosvc.out)"
if [ "$out" = 0 ] && [ "${accepted:-0}" = 0 ]; then
    pass_step outsider-native-to-go
else
    fail_step outsider-native-to-go "answered $out bytes, accepted $accepted connections"
fi

# --- routes ----------------------------------------------------------------------------------

lab_exec_detached node_standby python3 -u -c '
import socket, sys
server = socket.socket()
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("0.0.0.0", int(sys.argv[1])))
server.listen(64)
while True:
    conn, peer = server.accept()
    with conn:
        conn.sendall((peer[0] + "\n").encode())
' "$TARGET_PORT" tcp-echo

member_start node_d app via via --router connector1 --target "$TARGET_IP" --port "$TARGET_PORT" --every 200ms

wait_answer() { # ADDRESS SINCE_MS LIMIT_SECONDS: prints how long it took
    local deadline=$((SECONDS + $3)) took
    while [ "$SECONDS" -lt "$deadline" ]; do
        took="$(lab_exec node_d cat /tmp/via.out | python3 -c '
import json, sys
for line in sys.stdin:
    row = json.loads(line)
    if row.get("answer") == sys.argv[1] and row["ms"] >= int(sys.argv[2]):
        print(row["ms"] - int(sys.argv[2]))
        break' "$1" "$2" 2>/dev/null)"
        if [ -n "$took" ]; then echo "$took"; return 0; fi
        sleep 0.5
    done
    lab_exec node_d tail -3 /tmp/via.out
    return 1
}
if took="$(wait_answer "$WAN_A" 0 30)"; then pass_step route-preferred; else fail_step route-preferred "$took"; fi
since="$(date +%s%3N)"
docker pause "$LATCHET_LAB_PROJECT-node-a2" >/dev/null
if took="$(wait_answer "$WAN_B" "$since" 30)" && [ "$took" -le 5000 ]; then
    pass_step route-standby-takes-over
    note "failover-ms=$took"
else
    fail_step route-standby-takes-over "$took"
fi
docker unpause "$LATCHET_LAB_PROJECT-node-a2" >/dev/null
since="$(date +%s%3N)"
if took="$(wait_answer "$WAN_A" "$since" 60)"; then
    pass_step route-returns
    note "failback-ms=$took"
else
    fail_step route-returns "$took"
fi
out="$(member node_e other via --router connector1 --target "$TARGET_IP" --port "$TARGET_PORT" --seconds 1 --timeout 10s)"
if [ -z "$(printf '%s' "$out" | last_event via answer)" ] && [ -n "$(printf '%s' "$out" | last_event via code)" ]; then
    pass_step "route-outsider-$(printf '%s' "$out" | last_event via code)"
else
    fail_step route-outsider "$out"
fi

# --- the control plane and its relay restart --------------------------------------------------

native_path() { cli "$1" "$2" peers 2>/dev/null | python3 -c '
import json, sys
print(next((p.get("path") for p in json.load(sys.stdin)["peers"] if p["name"] == sys.argv[1]), None))' "$3"; }
for _ in $(seq 1 60); do
    [ "$(native_path node_b rustsvc gohold)" = direct ] && [ "$(native_path node_d rustapp gosvc)" = direct ] && break
    sleep 1
done
lab_compose exec -T node_wan pkill -TERM -f '[l]atchet-server' >/dev/null 2>&1
sleep 5
if ! lab_server_start; then fail_step restart "the control plane did not come back"; exit 1; fi
sleep 5
if alive node_d gohold && alive node_d rusthold; then
    pass_step restart-connections-kept
else
    fail_step restart-connections-kept "$(hold_log)"
fi
if lab_wait_for_text node_a /tmp/gosvc.out '"control":"registered"' 5 &&
    [ "$(lab_exec node_a tail -1 /tmp/gosvc.out | last_event status control)" = registered ]; then
    pass_step restart-registered-again
else
    fail_step restart-registered-again "$(lab_exec node_a tail -1 /tmp/gosvc.out)"
fi
# A node that joins now is one the Go service only learns about from the new
# control connection, and the two first meet at the relay, which came back with
# another key.
out="$(member node_d app dial --target gosvc --port "$TCP" --bytes 1048576)"
if [ "$(printf '%s' "$out" | last_event dial match)" = True ]; then
    pass_step restart-new-node
else
    fail_step restart-new-node "$out"
fi

# --- access that is taken away ---------------------------------------------------------------

if alive node_d gohold && alive node_d rusthold; then
    # The services stay visible, so only the port decides.
    apply_policy "$(policy "\"udp:$UDP\"" other)" || fail_step revoke-policy "the policy was not applied"
    if lab_wait_for_text node_d /tmp/gohold.out '"event":"redial"' 20; then
        lost="$(lab_exec node_d cat /tmp/gohold.out | last_event lost code)"
        again="$(lab_exec node_d cat /tmp/gohold.out | last_event redial code)"
        if [ "$lost" = policy_denied ] && [ "$again" = policy_denied ]; then
            pass_step revoke-go-to-native
        else
            fail_step revoke-go-to-native "lost: $lost, redial: $again"
        fi
    else
        fail_step revoke-go-to-native "the connection stayed open"
    fi
    if lab_wait_for_text node_d /tmp/rusthold.out lost 20 &&
        [ "$(loopback_echo node_d 21001 1)" != match ]; then
        pass_step revoke-native-to-go
    else
        fail_step revoke-native-to-go "the connection stayed open or a new one was let in"
    fi
    since="$(date +%s%3N)"
    sleep 2
    if [ -z "$(lab_exec node_d tail -2 /tmp/via.out | last_event via answer)" ]; then
        pass_step revoke-route
    else
        fail_step revoke-route "a routed connection still works"
    fi
else
    fail_step revoke "the connections did not last until here: $(hold_log)"
fi

# --- one state directory, both builds ------------------------------------------------------------

node_id() { cli node_e shared status 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"])' 2>/dev/null; }
member node_e other status --name shared --state-dir /tmp/shared >/tmp/go-pure-state1
first="$(last_event status node_id </tmp/go-pure-state1)"
cli_start node_e other shared || fail_step state "the native node did not start"
second="$(node_id)"
cli node_e shared down >/dev/null 2>&1
member node_e other status --name shared --state-dir /tmp/shared >/tmp/go-pure-state2
third="$(last_event status node_id </tmp/go-pure-state2)"
if [ -n "$first" ] && [ "$first" = "$second" ] && [ "$first" = "$third" ]; then
    pass_step state-directory-shared
else
    fail_step state-directory-shared "$first / $second / $third"
fi

lab_compose exec -T node_a pkill -TERM -f '[g]o-member' >/dev/null 2>&1
lab_wait_for_text node_a /tmp/gosvc.out '"event":"closed"' 20
left="$(lab_exec node_a cat /tmp/gosvc.out | last_event closed goroutines)"
if [ -n "$left" ] && [ "$left" -le 3 ]; then
    pass_step "goroutines-$left"
else
    fail_step goroutines "$left remain"
fi
