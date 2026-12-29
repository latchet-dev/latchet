#!/usr/bin/env bash
# exit-node-select: choose an exit node by name, keep the choice across a
# daemon restart, and verify fail-closed behaviour when the chosen exit goes
# offline (nothing leaves directly and nothing fails over to another exit).
#
# node_a (behind router_a) runs the client with --tun.
# node_d (behind router_d) is the first approved exit router (exit-a).
# node_b (behind router_b) is the second approved exit router (exit-b).
# A throwaway container on the WAN owns 203.0.113.9 and answers with the
# client source IP it sees. router_a, router_b and router_d all route
# 203.0.113.9 to it, so a direct leak shows router_a's WAN address and an
# unintended failover shows router_d's WAN address.
#
# Steps:
#   choose-by-name       start with --exit-node=exit-b; list shows both exits,
#                        traffic leaves through exit-b, and node-config.json
#                        saves exit_node=true with exit_node_peer
#   restart-keeps-choice stop and restart with bare --exit-node; the saved choice
#                        survives and traffic still leaves through exit-b
#   offline-fails-closed stop exit-b while exit-a stays online; status reports
#                        not_working, exit rules stay installed, and HTTP to
#                        the public host fails instead of leaking or failing
#                        over
#   switch-auto          latchet set exit-node auto switches to exit-a
#   pinned-off-resets    pin exit-a, open idle and half-closed TCP connections,
#                        run latchet set exit-node off, and check that both are
#                        reset before the exit route goes (nothing sent in clear)
#   off-clean            latchet down removes the exit rules and routing table
#
# Usage: lab/scenarios/exit-node-select.sh
set -uo pipefail
# shellcheck source=/dev/null
source "$(dirname "$0")/../lib.sh"

SCENARIO="exit-node-select"
LATCHET="$(lab_binary latchet)"
SERVER="$(lab_binary latchet-server)"
DATA="$LATCHET_LAB_DATA"
SECRETS="$LAB_SECRETS_DIR"
TABLE=19540
PUBLIC_IP=203.0.113.9
PUBLIC_HOST_IP="${LAB_NET_WAN}.60"
PUBLIC_HOST="${LATCHET_LAB_PROJECT}-es-public-host"
WAN_NETWORK="${LATCHET_LAB_PROJECT}_wan"
LEAK_WAN="${LAB_NET_WAN}.10"
EXIT_B_WAN="${LAB_NET_WAN}.11"
EXIT_A_WAN="${LAB_NET_WAN}.13"
CLIENT_STATE=/tmp/es-client
EXIT_A_STATE=/tmp/es-exit-a
EXIT_B_STATE=/tmp/es-exit-b

detail=""
ok=true
fail_step() { detail="${detail}$1:FAIL($2);"; ok=false; }
pass_step() { detail="${detail}$1:ok;"; }

json_field() {
    python3 -c "import json,sys; print(json.load(sys.stdin).get('$1',''))" 2>/dev/null
}

client() { lab_compose exec -T node_a "$@"; }

stop_node() {
    local service="$1" state="$2" pattern="$3"
    lab_compose exec -T "$service" "$LATCHET" --state-dir "$state" down >/dev/null 2>&1 || true
    local deadline=$((SECONDS + 10))
    while [ "$SECONDS" -lt "$deadline" ]; do
        lab_compose exec -T "$service" test -e "$state/daemon.sock" >/dev/null 2>&1 || break
        sleep 0.25
    done
    lab_compose exec -T "$service" sh -c "pkill -9 -f '$pattern' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
}

cleanup() {
    stop_node node_a "$CLIENT_STATE" '[l]atchet up --name esclient'
    stop_node node_d "$EXIT_A_STATE" '[l]atchet up --name exit-a'
    stop_node node_b "$EXIT_B_STATE" '[l]atchet up --name exit-b'
    lab_compose exec -T router_a ip route del "$PUBLIC_IP/32" >/dev/null 2>&1 || true
    lab_compose exec -T router_b ip route del "$PUBLIC_IP/32" >/dev/null 2>&1 || true
    lab_compose exec -T router_d ip route del "$PUBLIC_IP/32" >/dev/null 2>&1 || true
    docker rm -f "$PUBLIC_HOST" >/dev/null 2>&1 || true
    lab_result "$SCENARIO" "$ok" "$detail"
    [ "$ok" = true ] || exit 1
}
trap 'cleanup' EXIT

wait_registered() {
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

exit_rules() {
    client ip -4 rule show 2>/dev/null | tr -d '\r' | grep -E '^327(00|10):'
}

http_source() {
    client curl -sS -m 5 "http://$PUBLIC_IP:8080/" 2>/dev/null | tr -d '\r\n'
}

client_status_expr() {
    client "$LATCHET" --json --state-dir "$CLIENT_STATE" status 2>/dev/null |
        python3 -c 'import json,sys; d = json.load(sys.stdin); print(eval(sys.argv[1]))' "$1" 2>/dev/null
}

lab_reset
for service in node_a node_b node_d; do
    lab_compose exec -T "$service" sh -c 'pkill -9 -f "[l]atchet up" >/dev/null 2>&1; rm -rf /tmp/es-client /tmp/es-exit-a /tmp/es-exit-b; true' >/dev/null 2>&1 || true
done

if ! lab_network_init || ! lab_server_start; then
    lab_result "$SCENARIO" false "the control plane did not start"
    trap - EXIT
    exit 1
fi
mapfile -t lock_args < <(lab_lock_args)
mkdir -p "$SECRETS"
exit_a_token="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin key create --tags router "${lock_args[@]}" | json_field token)"
exit_b_token="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin key create --tags router "${lock_args[@]}" | json_field token)"
client_token="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin key create --tags client "${lock_args[@]}" | json_field token)"
printf '%s' "$exit_a_token" | lab_compose exec -T node_wan sh -c 'umask 077; cat > /lab-secrets/es-exit-a.token'
printf '%s' "$exit_b_token" | lab_compose exec -T node_wan sh -c 'umask 077; cat > /lab-secrets/es-exit-b.token'
printf '%s' "$client_token" | lab_compose exec -T node_wan sh -c 'umask 077; cat > /lab-secrets/es-client.token'
if [ -z "$exit_a_token" ] || [ -z "$exit_b_token" ] || [ -z "$client_token" ]; then
    lab_result "$SCENARIO" false "the join keys were not created"
    trap - EXIT
    exit 1
fi

# --- The public host and routes towards it -----------------------------------
docker rm -f "$PUBLIC_HOST" >/dev/null 2>&1 || true
docker run -d --name "$PUBLIC_HOST" --network "$WAN_NETWORK" --ip "$PUBLIC_HOST_IP" \
    --cap-add NET_ADMIN "$LATCHET_LAB_IMAGE" sleep infinity >/dev/null
docker exec "$PUBLIC_HOST" ip addr add "$PUBLIC_IP/32" dev lo
docker exec -i "$PUBLIC_HOST" sh -c 'cat > /tmp/whoami.py' <<'PY'
import socket, sys
address = sys.argv[1]
server = socket.socket()
server.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
server.bind((address, 8080))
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
lab_compose exec -T router_a ip route replace "$PUBLIC_IP/32" via "$PUBLIC_HOST_IP"
lab_compose exec -T router_b ip route replace "$PUBLIC_IP/32" via "$PUBLIC_HOST_IP"
lab_compose exec -T router_d ip route replace "$PUBLIC_IP/32" via "$PUBLIC_HOST_IP"

# --- Start both exit routers and apply policy --------------------------------
lab_exec_detached node_d sh -c "LATCHET_JOIN=\$(cat /lab-secrets/es-exit-a.token) $LATCHET up --name exit-a --router --state-dir $EXIT_A_STATE >/tmp/es-exit-a.out 2>/tmp/es-exit-a.log"
lab_exec_detached node_b sh -c "LATCHET_JOIN=\$(cat /lab-secrets/es-exit-b.token) $LATCHET up --name exit-b --router --state-dir $EXIT_B_STATE >/tmp/es-exit-b.out 2>/tmp/es-exit-b.log"
wait_registered node_d "$EXIT_A_STATE" || fail_step "exit-a-registered" "exit-a did not register"
wait_registered node_b "$EXIT_B_STATE" || fail_step "exit-b-registered" "exit-b did not register"

lab_compose exec -T node_wan sh -c 'cat > /lab-secrets/es-policy.json' <<JSON
{"rules": [], "tests": [], "endpoints": [],
 "routes": [
   {"name": "exit-a", "via": "node:exit-a", "targets": ["0.0.0.0/0"], "ports": ["tcp:8080", "tcp:8081"], "src": ["tag:client"]},
   {"name": "exit-b", "via": "node:exit-b", "targets": ["0.0.0.0/0"], "ports": ["tcp:8080", "tcp:8081"], "src": ["tag:client"]}
 ]}
JSON
proposal_id="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin policy propose /lab-secrets/es-policy.json 2>&1 | json_field id)"
if [ -z "$proposal_id" ] || ! lab_embedded_policy_apply "$SERVER" "$DATA" "$proposal_id" "${lock_args[@]}" >/dev/null 2>&1; then
    lab_result "$SCENARIO" false "the exit routes were not applied"
    trap - EXIT
    exit 1
fi

# --- 1. Choose by name at start ----------------------------------------------
lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/es-client.token) $LATCHET up --name esclient --tun --exit-node=exit-b --state-dir $CLIENT_STATE >/tmp/es-client.out 2>/tmp/es-client.log"
wait_registered node_a "$CLIENT_STATE" || fail_step "client-registered" "client did not register"

source_ip=""
for _ in $(seq 1 20); do
    source_ip="$(http_source)"
    [ "$source_ip" = "$EXIT_B_WAN" ] && break
    sleep 1
done

list_ok="$(client "$LATCHET" exit-node list --json --state-dir "$CLIENT_STATE" 2>/dev/null | python3 -c '
import json, sys
doc = json.load(sys.stdin)
names = {e["name"]: e for e in doc.get("exit_nodes", [])}
ok = (
    doc.get("mode") == "pinned"
    and "exit-a" in names
    and "exit-b" in names
    and names["exit-b"].get("pinned") is True
    and names["exit-a"].get("pinned") is False
)
print("yes" if ok else "no")
' 2>/dev/null || echo no)"

saved_ok="$(client cat "$CLIENT_STATE/node-config.json" 2>/dev/null | python3 -c '
import json, sys
cfg = json.load(sys.stdin)
ok = cfg.get("exit_node") is True and isinstance(cfg.get("exit_node_peer"), str) and len(cfg["exit_node_peer"]) == 64
print("yes" if ok else "no")
' 2>/dev/null || echo no)"

if [ "$source_ip" = "$EXIT_B_WAN" ] && [ "$list_ok" = yes ] && [ "$saved_ok" = yes ]; then
    pass_step "choose-by-name"
else
    fail_step "choose-by-name" "source=[$source_ip] want=$EXIT_B_WAN list_ok=[$list_ok] saved_ok=[$saved_ok]"
fi

# --- 2. Restart daemon with bare --exit-node; saved choice must persist ------
stop_node node_a "$CLIENT_STATE" '[l]atchet up --name esclient'
lab_exec_detached node_a sh -c "$LATCHET up --name esclient --tun --exit-node --state-dir $CLIENT_STATE >/tmp/es-client-restart.out 2>/tmp/es-client-restart.log"
wait_registered node_a "$CLIENT_STATE" || fail_step "restart-registered" "client did not re-register"

source_after=""
for _ in $(seq 1 20); do
    source_after="$(http_source)"
    [ "$source_after" = "$EXIT_B_WAN" ] && break
    sleep 1
done
selected_after="$(client_status_expr 'd.get("exit_node", {}).get("mode", "") + ":" + d.get("exit_node", {}).get("router", "")')"

if [ "$source_after" = "$EXIT_B_WAN" ] && [ "$selected_after" = "pinned:exit-b" ]; then
    pass_step "restart-keeps-choice"
else
    fail_step "restart-keeps-choice" "source=[$source_after] want=$EXIT_B_WAN selected=[$selected_after]"
fi

# --- 3. Take chosen exit offline; verify fail-closed (no direct leak, no failover)
stop_node node_b "$EXIT_B_STATE" '[l]atchet up --name exit-b'

state_offline=""
for _ in $(seq 1 40); do
    state_offline="$(client_status_expr 'd.get("exit_node", {}).get("state", "")')"
    [ "$state_offline" = "not_working" ] && break
    sleep 1
done

rules_kept="$(exit_rules | grep -c . || true)"
leaked_ip="$(http_source || true)"
if [ "$state_offline" = "not_working" ] && [ "$rules_kept" = 2 ] && [ -z "$leaked_ip" ]; then
    pass_step "offline-fails-closed"
else
    fail_step "offline-fails-closed" "state=[$state_offline] rules=[$rules_kept] response=[$leaked_ip] (direct=$LEAK_WAN, exit-a=$EXIT_A_WAN)"
fi

# --- 4. Switch to auto; traffic resumes through exit-a -----------------------
client "$LATCHET" set exit-node auto --state-dir "$CLIENT_STATE" >/dev/null 2>&1 || true
source_auto=""
for _ in $(seq 1 20); do
    source_auto="$(http_source)"
    [ "$source_auto" = "$EXIT_A_WAN" ] && break
    sleep 1
done
if [ "$source_auto" = "$EXIT_A_WAN" ]; then
    pass_step "switch-auto"
else
    fail_step "switch-auto" "source=[$source_auto] want=$EXIT_A_WAN"
fi

# --- 5. Switch from a chosen exit node to off; open TCP flows must reset -----
# Restart without --exit-node so exit-node is not locked as a start option;
# saved preferences keep exit-node enabled until set exit-node off turns it off.
stop_node node_a "$CLIENT_STATE" '[l]atchet up --name esclient'
lab_exec_detached node_a sh -c "$LATCHET up --name esclient --tun --state-dir $CLIENT_STATE >/tmp/es-client-off.out 2>/tmp/es-client-off.log"
wait_registered node_a "$CLIENT_STATE" || fail_step "off-test-registered" "client did not re-register"
client "$LATCHET" set exit-node exit-a --state-dir "$CLIENT_STATE" >/dev/null 2>&1 || true
source_pinned_a=""
for _ in $(seq 1 20); do
    source_pinned_a="$(http_source)"
    [ "$source_pinned_a" = "$EXIT_A_WAN" ] && break
    sleep 1
done
docker exec "$PUBLIC_HOST" sh -c 'pkill -f "[w]hoami.py" >/dev/null 2>&1; true'
docker exec -i "$PUBLIC_HOST" sh -c 'cat > /tmp/open_connections.py' < "$(dirname "$0")/../helpers/open_connections.py"
docker exec -d "$PUBLIC_HOST" python3 /tmp/open_connections.py serve "$PUBLIC_IP"
sleep 0.5

client sh -c "rm -f /tmp/es-go /tmp/es-late-*
    for i in \$(seq 300); do ip route get $PUBLIC_IP | grep -q 'dev latchet' && break; sleep 0.1; done"
for port in 8080 8081; do
    lab_exec_detached node_a sh -c "python3 -u /lab/open_connections.py late $PUBLIC_IP /tmp/es-go $port >/tmp/es-late-$port 2>&1"
done
late_open=true
for port in 8080 8081; do
    lab_wait_for_text node_a "/tmp/es-late-$port" "is open" 20 || late_open=false
done
if [ "$source_pinned_a" = "$EXIT_A_WAN" ] && [ "$late_open" = true ]; then
    lab_exec_detached node_a sh -c "while ip route get $PUBLIC_IP | grep -q 'dev latchet'; do sleep 0.02; done; touch /tmp/es-go"
    got_off=""
    client "$LATCHET" set exit-node off --state-dir "$CLIENT_STATE" >/dev/null || got_off="not-run "
    for port in 8080 8081; do
        lab_wait_for_text node_a "/tmp/es-late-$port" "clear=" 25 || true
        got_off="${got_off}${port}:$(client tail -1 "/tmp/es-late-$port" 2>/dev/null | tr -d '\r') "
    done
    rules_after_off="$(exit_rules | grep -c . || true)"
    if [ "$got_off" = "8080:clear=0 8081:clear=0 " ] && [ "$rules_after_off" = 0 ]; then
        pass_step "pinned-off-resets"
    else
        fail_step "pinned-off-resets" "got=[$got_off] rules=[$rules_after_off]"
    fi
else
    fail_step "pinned-off-resets" "source=[$source_pinned_a] want=$EXIT_A_WAN late_open=[$late_open]"
fi

# --- 6. Clean shutdown -------------------------------------------------------
stop_node node_a "$CLIENT_STATE" '[l]atchet up --name esclient'
left_rules="$(client ip -4 rule show 2>/dev/null | grep -E '^327(00|05|10):' || true)"
left_table="$(client ip -4 route show table "$TABLE" 2>/dev/null | tr -d '\r' || true)"
if [ -z "$left_rules" ] && [ -z "$left_table" ]; then
    pass_step "off-clean"
else
    fail_step "off-clean" "rules=[$left_rules] table=[$left_table]"
fi

[ "$ok" = true ]
