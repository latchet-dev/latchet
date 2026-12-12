#!/usr/bin/env bash
# router-runtime: a node becomes a router at run time, with no tag on its join
# key and no restart; the node's consent and the administrator's approved route
# are two separate gates and either one alone opens nothing.
#
# node_d (behind router_d) is the exit router; node_a (behind router_a) is the
# client. A throwaway container on the WAN owns the "public" address
# 203.0.113.9 (a documentation range, which an exit route does not refuse) and
# answers an HTTP request with the source address it saw, so a request that
# really went through the exit router shows the exit router's WAN address.
# Neither node's join key carries a tag.
#
# Steps:
#   node-opt-in-only        router on, no route: nothing is reachable
#   exit-route-widening     the exit route proposal is a widening change
#   route-only-off          approved route, router off: nothing is reachable, and
#                           `routes --json`, `routes`, `status` and the admin
#                           `routes` all say the router is not enabled
#   set-on-no-restart       `set router on` on the running daemon: the request
#                           reaches the public host from the exit router
#   set-off-immediate       `set router off`: the very next request is refused
#   persists-restart        the choice survives a restart without --router
#   tag-route-absent        a route written for a tag does not reach an untagged node
#   tag-added-applies       `admin node tags --add` makes it apply, from the next
#                           map, and writes one approval log entry
#   tag-removed-narrows     `admin node tags --remove` takes it away again
#   up-router-flag          `up --router` turns the role on and saves it
#
# Usage: lab/scenarios/router-runtime.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="router-runtime"
LATCHET="$(lab_binary latchet)"
SERVER="$(lab_binary latchet-server)"
DATA="$LATCHET_LAB_DATA"
SECRETS="$LAB_SECRETS_DIR"
PUBLIC_IP=203.0.113.9
PUBLIC_HOST_IP=${LAB_NET_WAN}.60
PUBLIC_HOST="${LATCHET_LAB_PROJECT}-public-host"
WAN_NETWORK="${LATCHET_LAB_PROJECT}_wan"
EXIT_WAN=${LAB_NET_WAN}.13
CLIENT_STATE=/tmp/rt-client
EXIT_STATE=/tmp/rt-exit
FORWARD_PORT=15080

detail=""
ok=true
fail_step() { detail="${detail}$1:FAIL($2);"; ok=false; }
pass_step() { detail="${detail}$1:ok;"; }

json_field() {
    python3 -c "import json,sys; print(json.load(sys.stdin).get('$1',''))" 2>/dev/null
}

client() { lab_compose exec -T node_a "$@"; }
exitnode() { lab_compose exec -T node_d "$@"; }
admin() { lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin "$@"; }

stop_daemon() { # SERVICE STATE NAME
    local service="$1" state="$2" name="$3" deadline=$((SECONDS + 10))
    lab_compose exec -T "$service" "$LATCHET" --state-dir "$state" down >/dev/null 2>&1 || true
    while [ "$SECONDS" -lt "$deadline" ]; do
        lab_compose exec -T "$service" test -e "$state/daemon.sock" >/dev/null 2>&1 || break
        sleep 0.25
    done
    lab_compose exec -T "$service" sh -c "pkill -9 -f '[l]atchet up --name $name' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
}

cleanup() {
    stop_daemon node_a "$CLIENT_STATE" rtclient
    stop_daemon node_d "$EXIT_STATE" rtexit
    lab_compose exec -T router_d ip route del "$PUBLIC_IP/32" >/dev/null 2>&1 || true
    docker rm -f "$PUBLIC_HOST" >/dev/null 2>&1 || true
    lab_result "$SCENARIO" "$ok" "$detail"
    [ "$ok" = true ] || exit 1
}
trap 'cleanup' EXIT

wait_registered() { # SERVICE STATE
    local service="$1" state="$2" deadline=$((SECONDS + 90)) out
    while [ "$SECONDS" -lt "$deadline" ]; do
        out="$(lab_compose exec -T "$service" "$LATCHET" --json --state-dir "$state" status 2>/dev/null || true)"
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
    return 1
}

start_exit() { # [extra up flags]
    lab_exec_detached node_d sh -c "LATCHET_JOIN=\$(cat /lab-secrets/rt-exit.token) $LATCHET up --name rtexit --state-dir $EXIT_STATE $* >/tmp/rt-exit.out 2>/tmp/rt-exit.log"
}

# One member of the client's route list as JSON, or nothing.
client_route() { # NAME
    client "$LATCHET" --json --state-dir "$CLIENT_STATE" routes 2>/dev/null | python3 -c "
import json, sys
try:
    routes = json.load(sys.stdin)['routes']
except (ValueError, KeyError):
    sys.exit(0)
for route in routes:
    if route['name'] == '$1':
        print(json.dumps(route))" 2>/dev/null
}

route_enabled() { # NAME -> true | false | (empty when the route is absent)
    client_route "$1" | python3 -c "
import json, sys
text = sys.stdin.read().strip()
if text:
    print(str(json.loads(text).get('router_enabled', False)).lower())" 2>/dev/null
}

# Waits until the client's route reports the given router_enabled value.
wait_route_state() { # NAME true|false
    local deadline=$((SECONDS + 30))
    while [ "$SECONDS" -lt "$deadline" ]; do
        [ "$(route_enabled "$1")" = "$2" ] && return 0
        sleep 0.5
    done
    return 1
}

wait_route_absent() { # NAME
    local deadline=$((SECONDS + 30))
    while [ "$SECONDS" -lt "$deadline" ]; do
        [ -z "$(client_route "$1")" ] && return 0
        sleep 0.5
    done
    return 1
}

# The source address the public host reports for a request through the forward.
through_exit() {
    client curl -sS -m 6 "http://127.0.0.1:$FORWARD_PORT/" 2>/dev/null | tr -d '\r\n'
}

# True when a request through the forward reaches the public host from the exit.
wait_reaches() {
    local deadline=$((SECONDS + ${1:-30})) seen
    while [ "$SECONDS" -lt "$deadline" ]; do
        seen="$(through_exit)"
        [ "$seen" = "$EXIT_WAN" ] && return 0
        sleep 1
    done
    return 1
}

# Applies a policy file already stored in the shared secrets directory.
apply_policy() { # FILE-NAME
    local id
    id="$(admin policy propose "/lab-secrets/$1" 2>&1 | json_field id)"
    [ -n "$id" ] && lab_embedded_policy_apply "$SERVER" "$DATA" "$id" "${lock_args[@]}" >/dev/null 2>&1
}

audit_leaves() {
    admin audit key 2>/dev/null | json_field leaves
}

lab_reset
for service in node_a node_d; do
    lab_compose exec -T "$service" sh -c 'pkill -9 -f "[l]atchet up" >/dev/null 2>&1; rm -rf /tmp/rt-client /tmp/rt-exit; true' >/dev/null 2>&1 || true
done

if ! lab_network_init || ! lab_server_start; then
    lab_result "$SCENARIO" false "the control plane did not start"
    trap - EXIT
    exit 1
fi
mapfile -t lock_args < <(lab_lock_args)
mkdir -p "$SECRETS"
# No tags on either key: this is what the role no longer needs.
exit_token="$(admin key create "${lock_args[@]}" | json_field token)"
client_token="$(admin key create "${lock_args[@]}" | json_field token)"
printf '%s' "$exit_token" | lab_compose exec -T node_wan sh -c 'umask 077; cat > /lab-secrets/rt-exit.token'
printf '%s' "$client_token" | lab_compose exec -T node_wan sh -c 'umask 077; cat > /lab-secrets/rt-client.token'
if [ -z "$exit_token" ] || [ -z "$client_token" ]; then
    lab_result "$SCENARIO" false "the join keys were not created"
    trap - EXIT
    exit 1
fi

# --- The public host and the route towards it --------------------------------
docker rm -f "$PUBLIC_HOST" >/dev/null 2>&1 || true
docker run -d --name "$PUBLIC_HOST" --network "$WAN_NETWORK" --ip "$PUBLIC_HOST_IP" \
    --cap-add NET_ADMIN "$LATCHET_LAB_IMAGE" sleep infinity >/dev/null
docker exec "$PUBLIC_HOST" ip addr add "$PUBLIC_IP/32" dev lo
docker exec -i "$PUBLIC_HOST" sh -c 'cat > /tmp/whoami.py' <<'PY'
import socket, sys
server = socket.socket()
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind((sys.argv[1], 8080))
server.listen(16)
while True:
    conn, peer = server.accept()
    try:
        conn.recv(4096)
        body = peer[0].encode()
        conn.sendall(b"HTTP/1.0 200 OK\r\nContent-Length: %d\r\nConnection: close\r\n\r\n" % len(body) + body)
    finally:
        conn.close()
PY
docker exec -d "$PUBLIC_HOST" python3 /tmp/whoami.py "$PUBLIC_IP"
lab_compose exec -T router_d ip route replace "$PUBLIC_IP/32" via "$PUBLIC_HOST_IP"

# --- Nodes: the exit starts with the router role off --------------------------
start_exit
lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/rt-client.token) $LATCHET up --name rtclient --state-dir $CLIENT_STATE >/tmp/rt-client.out 2>/tmp/rt-client.log"
wait_registered node_d "$EXIT_STATE" || fail_step "exit-registered" "the exit node did not register"
wait_registered node_a "$CLIENT_STATE" || fail_step "client-registered" "the client did not register"
exit_status="$(exitnode "$LATCHET" --json --state-dir "$EXIT_STATE" status 2>/dev/null)"
started_before="$(printf '%s' "$exit_status" | json_field started_unix)"

# --- 1. The node's consent alone opens nothing --------------------------------
# No policy has a route yet, so there is nothing to forward through.
if exitnode "$LATCHET" --state-dir "$EXIT_STATE" set router on >/dev/null 2>&1; then
    sleep 3
    route_count="$(client "$LATCHET" --json --state-dir "$CLIENT_STATE" routes 2>/dev/null | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["routes"]))' 2>/dev/null)"
    # A forward through a node is only a local listener; the router refuses
    # each request, so what must not happen is a request reaching the host.
    client "$LATCHET" --state-dir "$CLIENT_STATE" forward add 15099 --via rtexit "$PUBLIC_IP:8080" >/dev/null 2>&1 || true
    unrouted="$(client curl -sS -m 6 "http://127.0.0.1:15099/" 2>/dev/null | tr -d '\r\n')"
    if [ "$route_count" = 0 ] && [ -z "$unrouted" ]; then
        pass_step "node-opt-in-only"
    else
        fail_step "node-opt-in-only" "routes=[$route_count] reached=[$unrouted] with no approved route"
    fi
else
    fail_step "node-opt-in-only" "set router on failed"
fi
exitnode "$LATCHET" --state-dir "$EXIT_STATE" set router off >/dev/null 2>&1 || true

# --- 2. The approved route alone opens nothing --------------------------------
cat > "$SECRETS/rt-policy-exit.json" <<JSON
{"rules": [], "tests": [], "endpoints": [],
 "routes": [{"name": "exit", "via": "node:rtexit", "targets": ["0.0.0.0/0"],
             "ports": ["tcp:8080"], "src": ["node:rtclient"]}]}
JSON
proposal="$(admin policy propose /lab-secrets/rt-policy-exit.json 2>&1)"
proposal_id="$(printf '%s' "$proposal" | json_field id)"
widening="$(printf '%s' "$proposal" | json_field widening)"
if [ -n "$proposal_id" ] && { [ "$widening" = "True" ] || [ "$widening" = "true" ]; }; then
    pass_step "exit-route-widening"
else
    fail_step "exit-route-widening" "proposal=$proposal"
fi
if ! lab_embedded_policy_apply "$SERVER" "$DATA" "$proposal_id" "${lock_args[@]}" >/dev/null 2>&1; then
    lab_result "$SCENARIO" false "the exit route was not applied"
    trap - EXIT
    exit 1
fi
if ! wait_route_state exit false; then
    fail_step "route-only-off" "the client never saw the route with router_enabled false"
else
    client "$LATCHET" --state-dir "$CLIENT_STATE" forward add "$FORWARD_PORT" --via rtexit "$PUBLIC_IP:8080" >/dev/null 2>&1
    human="$(client "$LATCHET" --state-dir "$CLIENT_STATE" routes 2>&1)"
    status_json="$(client "$LATCHET" --json --state-dir "$CLIENT_STATE" status 2>&1)"
    admin_json="$(admin routes 2>&1)"
    waiting="$(printf '%s' "$status_json" | python3 -c 'import json,sys; print(",".join(json.load(sys.stdin).get("routes_waiting", [])))' 2>/dev/null)"
    admin_enabled="$(printf '%s' "$admin_json" | python3 -c '
import json, sys
routes = json.load(sys.stdin)["routes"]
print(str(routes[0]["router_enabled"]).lower() if routes else "none")' 2>/dev/null)"
    if [ -z "$(through_exit)" ] \
        && printf '%s' "$human" | grep -q 'router not enabled on the node' \
        && [ "$waiting" = "exit" ] && [ "$admin_enabled" = "false" ]; then
        pass_step "route-only-off"
    else
        fail_step "route-only-off" "reached=[$(through_exit)] human=[$human] waiting=[$waiting] admin=[$admin_enabled]"
    fi
fi

# --- 3. Switching on at run time ---------------------------------------------
if exitnode "$LATCHET" --state-dir "$EXIT_STATE" set router on >/dev/null 2>&1 \
    && wait_route_state exit true && wait_reaches 30; then
    started_after="$(exitnode "$LATCHET" --json --state-dir "$EXIT_STATE" status 2>/dev/null | json_field started_unix)"
    admin_enabled="$(admin routes 2>&1 | python3 -c 'import json,sys; print(str(json.load(sys.stdin)["routes"][0]["router_enabled"]).lower())' 2>/dev/null)"
    waiting="$(client "$LATCHET" --json --state-dir "$CLIENT_STATE" status 2>/dev/null | python3 -c 'import json,sys; print(",".join(json.load(sys.stdin).get("routes_waiting", [])))' 2>/dev/null)"
    if [ -n "$started_before" ] && [ "$started_before" = "$started_after" ] && [ "$admin_enabled" = "true" ] && [ -z "$waiting" ]; then
        pass_step "set-on-no-restart"
    else
        fail_step "set-on-no-restart" "started before=[$started_before] after=[$started_after] admin=[$admin_enabled] waiting=[$waiting]"
    fi
else
    fail_step "set-on-no-restart" "the request did not reach the public host through the exit router"
fi

# --- 4. Switching off is immediate -------------------------------------------
if exitnode "$LATCHET" --state-dir "$EXIT_STATE" set router off >/dev/null 2>&1; then
    # One attempt, straight after the command returned: no waiting for a map.
    refused="$(through_exit)"
    if [ -z "$refused" ]; then pass_step "set-off-immediate"; else
        fail_step "set-off-immediate" "the request was answered [$refused] after the router was switched off"
    fi
else
    fail_step "set-off-immediate" "set router off failed"
fi

# --- 5. The choice survives a restart ----------------------------------------
exitnode "$LATCHET" --state-dir "$EXIT_STATE" set router on >/dev/null 2>&1 || true
stop_daemon node_d "$EXIT_STATE" rtexit
start_exit
if wait_registered node_d "$EXIT_STATE" \
    && [ "$(exitnode "$LATCHET" --json --state-dir "$EXIT_STATE" status 2>/dev/null | json_field router)" = "True" ] \
    && wait_route_state exit true && wait_reaches 60; then
    pass_step "persists-restart"
else
    fail_step "persists-restart" "router=[$(exitnode "$LATCHET" --json --state-dir "$EXIT_STATE" status 2>&1 | json_field router)] route=[$(route_enabled exit)]"
fi

# --- 6. Tags changed at run time ---------------------------------------------
if [ "${LAB_LOCKED:-0}" = "1" ]; then
    detail="${detail}tags:skipped(a locked network keeps its signed tags);"
else
    cat > "$SECRETS/rt-policy-tag.json" <<JSON
{"rules": [], "tests": [], "endpoints": [],
 "routes": [{"name": "exit", "via": "node:rtexit", "targets": ["0.0.0.0/0"],
             "ports": ["tcp:8080"], "src": ["tag:rtgroup"]}]}
JSON
    if apply_policy rt-policy-tag.json && wait_route_absent exit; then
        pass_step "tag-route-absent"
    else
        fail_step "tag-route-absent" "the route stayed visible to an untagged node"
    fi
    leaves_before="$(audit_leaves)"
    if admin node tags rtclient --add rtgroup >/dev/null 2>&1 \
        && wait_route_state exit true && wait_reaches 30; then
        leaves_after="$(audit_leaves)"
        if [ -n "$leaves_before" ] && [ "$leaves_after" = "$((leaves_before + 1))" ]; then
            pass_step "tag-added-applies"
        else
            fail_step "tag-added-applies" "approval log entries before=[$leaves_before] after=[$leaves_after]"
        fi
    else
        fail_step "tag-added-applies" "the tagged route did not apply after the tag was added"
    fi
    if admin node tags rtclient --remove rtgroup >/dev/null 2>&1 && wait_route_absent exit; then
        pass_step "tag-removed-narrows"
    else
        fail_step "tag-removed-narrows" "the route stayed after the tag was removed"
    fi
fi

# --- 7. `up --router` is the same switch -------------------------------------
exitnode "$LATCHET" --state-dir "$EXIT_STATE" set router off >/dev/null 2>&1 || true
stop_daemon node_d "$EXIT_STATE" rtexit
start_exit --router
if wait_registered node_d "$EXIT_STATE"; then
    stop_daemon node_d "$EXIT_STATE" rtexit
    start_exit
    wait_registered node_d "$EXIT_STATE" || true
    if [ "$(exitnode "$LATCHET" --json --state-dir "$EXIT_STATE" status 2>/dev/null | json_field router)" = "True" ]; then
        pass_step "up-router-flag"
    else
        fail_step "up-router-flag" "the role was not kept after a restart without --router"
    fi
else
    fail_step "up-router-flag" "the exit node did not register"
fi

[ "$ok" = true ]
