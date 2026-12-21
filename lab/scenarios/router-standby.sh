#!/usr/bin/env bash
# router-standby: two router nodes in front of one target back each other up.
#
# connector1 (node_a, behind router_a) and connector2 (node_d, behind router_d)
# both reach a TCP service on node_standby's WAN address. The service answers
# every connection with the source address it saw, which is the WAN address of
# the router node that carried it, so each reply shows which router was used.
# vendor1 (node_b) dials through a `latchet forward --via connector1`; old1
# (node_b2) runs the published 0.2.3 CLI with the same tag; outsider (node_e)
# carries a tag the route does not name.
#
# Steps:
#   policy-widening        adding connector2 to the route's via is widening
#   routes-show-routers    `routes --json` lists both routers, connector1 in use
#   preferred-router       a new connection goes through connector1
#   old-node-first-router  the 0.2.3 node uses the same policy through connector1
#   outsider-refused       a node outside src reaches nothing through either router
#   kill-failover          connector1's process is killed: new connections go
#                          through connector2 within FAILOVER_LIMIT_MS
#   routes-show-down       `routes --json` shows connector1 down, connector2 in use
#   old-node-no-failover   the 0.2.3 node keeps using connector1 only
#   failback               connector1 restarts: new connections return to it
#   pause-failover         connector1's container freezes without closing a
#                          socket: new connections go through connector2 within
#                          FAILOVER_LIMIT_MS
#   all-down-no-direct     with both routers down nothing connects, and the
#                          service sees no connection from the source's own
#                          network
#
# The detail line carries the measured times in milliseconds.
#
# Usage: lab/scenarios/router-standby.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="router-standby"
LATCHET="$(lab_binary latchet)"
SERVER="$(lab_binary latchet-server)"
DATA="$LATCHET_LAB_DATA"
TARGET_IP=${LAB_NET_WAN}.21
TARGET_PORT=18080
TARGET="$TARGET_IP:$TARGET_PORT"
WAN_A=${LAB_NET_WAN}.10
WAN_B=${LAB_NET_WAN}.11
WAN_D=${LAB_NET_WAN}.13
OLD_RELEASE=0.2.3
OLD_CLI=/tmp/latchet-$OLD_RELEASE
FAILOVER_LIMIT_MS=5000
NODE_A_CONTAINER="${LATCHET_LAB_PROJECT}-node-a"

detail=""
ok=true
fail_step() { detail="${detail}$1:FAIL($2);"; ok=false; }
pass_step() { detail="${detail}$1:ok;"; }
note() { detail="${detail}$1;"; }

json_field() {
    python3 -c "import json,sys; print(json.load(sys.stdin).get('$1',''))" 2>/dev/null
}

admin() { lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin "$@"; }

stop_daemon() { # SERVICE NAME [CLI]
    local service="$1" name="$2" cli="${3:-$LATCHET}"
    lab_compose exec -T "$service" "$cli" --state-dir "/tmp/$name" down >/dev/null 2>&1 || true
    lab_compose exec -T "$service" sh -c "pkill -9 -f '[l]atchet.* up --name $name' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
}

cleanup() {
    docker unpause "$NODE_A_CONTAINER" >/dev/null 2>&1 || true
    stop_daemon node_a connector1
    stop_daemon node_d connector2
    stop_daemon node_b vendor1
    stop_daemon node_b2 old1 "$OLD_CLI"
    stop_daemon node_e outsider
    lab_compose exec -T node_standby sh -c 'pkill -f "[w]hoami-tcp" >/dev/null 2>&1; true' >/dev/null 2>&1 || true
    lab_result "$SCENARIO" "$ok" "$detail"
    [ "$ok" = true ] || exit 1
}
trap 'cleanup' EXIT

# Starts a daemon. Usage: start_daemon SERVICE NAME TOKEN_FILE CLI [up flags...]
start_daemon() {
    local service="$1" name="$2" token="$3" cli="$4"
    shift 4
    lab_exec_detached "$service" sh -c "LATCHET_JOIN=\$(cat $token) $cli up --name $name --state-dir /tmp/$name $* >/tmp/$name.out 2>/tmp/$name.log"
}

wait_registered() { # SERVICE NAME [CLI]
    local service="$1" name="$2" cli="${3:-$LATCHET}" deadline=$((SECONDS + 90)) out
    while [ "$SECONDS" -lt "$deadline" ]; do
        out="$(lab_compose exec -T "$service" "$cli" --json --state-dir "/tmp/$name" status 2>/dev/null || true)"
        if printf '%s' "$out" | python3 -c 'import json, sys
try:
    document = json.load(sys.stdin)
except ValueError:
    sys.exit(1)
sys.exit(0 if document.get("control", {}).get("state") == "registered" else 1)' 2>/dev/null; then
            return 0
        fi
        sleep 0.5
    done
    echo "router-standby: $name on $service did not register" >&2
    lab_compose exec -T "$service" tail -20 "/tmp/$name.log" >&2 2>/dev/null || true
    return 1
}

# The router states vendor1 reports for the route, as "name=state,name=state".
router_states() {
    lab_compose exec -T node_b "$LATCHET" --json --state-dir /tmp/vendor1 routes 2>/dev/null | python3 -c '
import json, sys
try:
    routes = json.load(sys.stdin)["routes"]
except (ValueError, KeyError):
    sys.exit(0)
for route in routes:
    if route["name"] == "site":
        print(",".join("%s=%s" % (r["name"], r["state"]) for r in route.get("routers", [])))' 2>/dev/null
}

wait_router_states() { # EXPECTED [SECONDS]
    local deadline=$((SECONDS + ${2:-30})) seen=""
    while [ "$SECONDS" -lt "$deadline" ]; do
        seen="$(router_states)"
        [ "$seen" = "$1" ] && return 0
        sleep 0.5
    done
    echo "router-standby: router states were '$seen', expected '$1'" >&2
    return 1
}

# Opens new connections through a local forward until one is answered from
# WANT, and prints the milliseconds from START to that answer (or nothing).
# Usage: probe_until SERVICE PORT WANT START LIMIT_SECONDS
probe_until() {
    lab_compose exec -T "$1" python3 - "$2" "$3" "$4" "$5" <<'PY'
import socket, sys, time
port, want, t0, limit = int(sys.argv[1]), sys.argv[2], float(sys.argv[3]), float(sys.argv[4])
attempts = []
while time.time() - t0 < limit:
    start = time.time()
    got = ""
    try:
        with socket.create_connection(("127.0.0.1", port), timeout=20) as sock:
            sock.settimeout(20)
            got = sock.recv(64).decode(errors="replace").strip()
    except OSError:
        pass
    attempts.append(f"{round((start - t0) * 1000)}+{round((time.time() - start) * 1000)}:{got or '-'}")
    if got == want:
        print(round((time.time() - t0) * 1000))
        print(" ".join(attempts), file=sys.stderr)
        sys.exit(0)
    time.sleep(0.2)
print(" ".join(attempts), file=sys.stderr)
sys.exit(1)
PY
}

# One connection through a local forward: the answer, or nothing.
probe_once() { # SERVICE PORT
    lab_compose exec -T "$1" python3 - "$2" <<'PY' 2>/dev/null
import socket, sys
try:
    with socket.create_connection(("127.0.0.1", int(sys.argv[1])), timeout=30) as sock:
        sock.settimeout(30)
        print(sock.recv(64).decode(errors="replace").strip())
except OSError:
    pass
PY
}

now() { date +%s.%N; }

apply_policy() { # VIA_JSON -> prints the proposal JSON
    lab_compose exec -T node_wan sh -c 'cat > /lab-secrets/router-standby.json' <<EOF
{"rules": [], "tests": [], "endpoints": [],
 "routes": [{"name": "site", "via": $1, "targets": ["$TARGET_IP"],
             "ports": ["tcp:$TARGET_PORT"], "src": ["tag:saas"]}]}
EOF
    local proposal id
    proposal="$(admin policy propose /lab-secrets/router-standby.json 2>&1)" || { echo "$proposal" >&2; return 1; }
    id="$(printf '%s' "$proposal" | json_field id)"
    [ -n "$id" ] || return 1
    lab_embedded_policy_apply "$SERVER" "$DATA" "$id" "${lock_args[@]}" >/dev/null || return 1
    printf '%s\n' "$proposal"
}

lab_reset
if ! lab_network_init || ! lab_server_start; then
    lab_result "$SCENARIO" false "the control plane did not start"
    trap - EXIT
    exit 1
fi
mapfile -t lock_args < <(lab_lock_args)
if [ "${#lock_args[@]}" -gt 0 ]; then
    # A locked network accepts one router per route; the server test covers it.
    lab_result "$SCENARIO" true "skipped in a locked network"
    trap - EXIT
    exit 0
fi

# --- The target service --------------------------------------------------------
lab_exec_detached node_standby python3 -u -c '
import socket, sys
server = socket.socket()
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind(("0.0.0.0", int(sys.argv[1])))
server.listen(64)
with open("/tmp/whoami-tcp.log", "w") as log:
    while True:
        conn, peer = server.accept()
        print(peer[0], file=log, flush=True)
        with conn:
            conn.sendall((peer[0] + "\n").encode())
' "$TARGET_PORT" whoami-tcp

# --- Keys and nodes ----------------------------------------------------------------
for pair in "router:router-standby-router" "saas:router-standby-saas" "other:router-standby-other"; do
    tag="${pair%%:*}" file="${pair#*:}"
    admin key create --tags "$tag" --reusable "${lock_args[@]}" | json_field token |
        lab_compose exec -T node_wan sh -c "umask 077; cat > /lab-secrets/$file.token"
done
start_daemon node_a connector1 /lab-secrets/router-standby-router.token "$LATCHET" --router
start_daemon node_d connector2 /lab-secrets/router-standby-router.token "$LATCHET" --router
start_daemon node_b vendor1 /lab-secrets/router-standby-saas.token "$LATCHET"
start_daemon node_e outsider /lab-secrets/router-standby-other.token "$LATCHET"
old_ready=false
if old_binary="$(lab_old_node_binary "$OLD_RELEASE")" && [ -x "$old_binary" ] \
    && docker cp "$old_binary" "${LATCHET_LAB_PROJECT}-node-b2:$OLD_CLI" >/dev/null 2>&1 \
    && lab_compose exec -T node_b2 chmod 0755 "$OLD_CLI"; then
    start_daemon node_b2 old1 /lab-secrets/router-standby-saas.token "$OLD_CLI"
    old_ready=true
fi
for entry in node_a:connector1 node_d:connector2 node_b:vendor1 node_e:outsider; do
    wait_registered "${entry%%:*}" "${entry#*:}" || { fail_step registered "${entry#*:}"; exit 1; }
done
if [ "$old_ready" = true ] && ! wait_registered node_b2 old1 "$OLD_CLI"; then
    old_ready=false
fi

# --- One router, then a standby router added ------------------------------------
apply_policy '"node:connector1"' >/dev/null || { fail_step policy "the one-router policy was not applied"; exit 1; }
proposal="$(apply_policy '["node:connector1", "node:connector2"]')" || { fail_step policy "the two-router policy was not applied"; exit 1; }
if [ "$(printf '%s' "$proposal" | json_field widening)" = "True" ]; then
    pass_step policy-widening
else
    fail_step policy-widening "the proposal was not marked widening: $proposal"
fi

if wait_router_states "connector1=in_use,connector2=standby"; then
    pass_step routes-show-routers
else
    fail_step routes-show-routers "$(router_states)"
fi

lab_compose exec -T node_b "$LATCHET" --state-dir /tmp/vendor1 forward add 28080 --via connector1 "$TARGET" >/dev/null 2>&1
if [ "$(probe_until node_b 28080 "$WAN_A" "$(now)" 30 2>/dev/null)" != "" ]; then
    pass_step preferred-router
else
    fail_step preferred-router "no answer through connector1"
fi

if [ "$old_ready" = true ]; then
    lab_compose exec -T node_b2 "$OLD_CLI" --state-dir /tmp/old1 forward add 28081 --via connector1 "$TARGET" >/dev/null 2>&1
    if [ "$(probe_until node_b2 28081 "$WAN_A" "$(now)" 30 2>/dev/null)" != "" ]; then
        pass_step old-node-first-router
    else
        fail_step old-node-first-router "the $OLD_RELEASE node got no answer through connector1"
    fi
else
    fail_step old-node-first-router "the $OLD_RELEASE CLI could not be fetched or did not register"
fi

outsider_answers=""
for router in connector1 connector2; do
    lab_compose exec -T node_e "$LATCHET" --state-dir /tmp/outsider forward add "2809${router: -1}" --via "$router" "$TARGET" >/dev/null 2>&1
    outsider_answers="$outsider_answers$(probe_once node_e "2809${router: -1}")"
done
if [ -z "$outsider_answers" ]; then
    pass_step outsider-refused
else
    fail_step outsider-refused "a node outside src was answered: $outsider_answers"
fi

# --- The preferred router's process dies -------------------------------------------
t0="$(now)"
lab_compose exec -T node_a sh -c "pkill -9 -f '[l]atchet up --name connector1'" >/dev/null 2>&1
if ms="$(probe_until node_b 28080 "$WAN_D" "$t0" 30)" && [ "$ms" -le "$FAILOVER_LIMIT_MS" ]; then
    pass_step kill-failover
    note "kill-failover-ms=$ms"
else
    fail_step kill-failover "${ms:-no answer through connector2}ms"
fi
if wait_router_states "connector1=down,connector2=in_use" 15; then
    pass_step routes-show-down
else
    fail_step routes-show-down "$(router_states)"
fi
if [ "$old_ready" = true ]; then
    answer="$(probe_once node_b2 28081)"
    if [ -z "$answer" ]; then
        pass_step old-node-no-failover
    else
        fail_step old-node-no-failover "the $OLD_RELEASE node was answered from $answer"
    fi
fi

# --- It comes back -------------------------------------------------------------------
t0="$(now)"
start_daemon node_a connector1 /lab-secrets/router-standby-router.token "$LATCHET" --router
if ms="$(probe_until node_b 28080 "$WAN_A" "$t0" 60)"; then
    pass_step failback
    note "failback-ms=$ms"
else
    fail_step failback "new connections did not return to connector1"
fi
wait_router_states "connector1=in_use,connector2=standby" 15 || fail_step failback-routes "$(router_states)"

# --- The preferred router stops answering without closing anything ----------------
t0="$(now)"
docker pause "$NODE_A_CONTAINER" >/dev/null
if ms="$(probe_until node_b 28080 "$WAN_D" "$t0" 30)" && [ "$ms" -le "$FAILOVER_LIMIT_MS" ]; then
    pass_step pause-failover
    note "pause-failover-ms=$ms"
else
    fail_step pause-failover "${ms:-no answer through connector2}ms"
fi
# Later connections skip the frozen router without waiting on it.
t1="$(now)"
answer="$(probe_once node_b 28080)"
elapsed=$(python3 -c "import time, sys; print(round((time.time() - float(sys.argv[1])) * 1000))" "$t1")
if [ "$answer" = "$WAN_D" ] && [ "$elapsed" -lt 1500 ]; then
    pass_step pause-next-direct
    note "pause-next-ms=$elapsed"
else
    fail_step pause-next-direct "answer '$answer' after ${elapsed}ms"
fi

# --- Every router down: nothing connects, and nothing goes around the routers -------
stop_daemon node_d connector2
answer="$(probe_once node_b 28080)"
if [ -z "$answer" ] && ! lab_compose exec -T node_standby grep -qx "$WAN_B" /tmp/whoami-tcp.log; then
    pass_step all-down-no-direct
else
    fail_step all-down-no-direct "answered '$answer', or the service saw the source's own address"
fi
docker unpause "$NODE_A_CONTAINER" >/dev/null 2>&1
