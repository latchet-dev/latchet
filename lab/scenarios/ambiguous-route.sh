#!/usr/bin/env bash
# Keep the overlapping customer topology separate so router.sh can focus on
# a single connector and its route permissions.
# Usage: lab/lock.sh lab/scenarios/ambiguous-route.sh
set -euo pipefail
source "$(dirname "$0")/../lib.sh"
if [ "${LAB_LOCK_HELD:-0}" != 1 ]; then
    exec "$LAB_DIR/lock.sh" bash "$0" "$@"
fi

CLI="$(lab_binary latchet)"
PROBE="$(lab_binary node-route-probe)"
VENDOR=node_e
STATE=/tmp/rt1
CUSTOMER_NET=10.20.0.0/24
CUSTOMER_IP=10.20.0.6
PORT=8080
step=topology

finish() {
    local status=$? connector backend gateway pair
    if [ "$status" -eq 0 ]; then
        lab_result ambiguous-route true 'implicit=ambiguous_route; accepts-before-explicit=0,0; replies=customer-a,customer-b; accepts-after-explicit=1,1'
    else
        lab_result ambiguous-route false "failed step: $step (exit $status)"
    fi
    # The next scenario may use this topology too.
    for pair in "node_a node_a2 ${LAB_NET_LAN_A}.21" "node_b node_b2 ${LAB_NET_LAN_B}.21"; do
        read -r connector backend gateway <<<"$pair"
        lab_exec "$connector" "$CLI" --state-dir "$STATE/daemon" down >/dev/null 2>&1 || true
        lab_exec "$connector" ip route del "$CUSTOMER_NET" via "$gateway" >/dev/null 2>&1 || true
        lab_exec "$backend" sh -c 'test ! -f "$1/pid" || kill "$(cat "$1/pid")"' sh "$STATE" >/dev/null 2>&1 || true
        lab_exec "$backend" ip addr del "$CUSTOMER_IP/24" dev lo >/dev/null 2>&1 || true
    done
}
trap finish EXIT

json_field() {
    python3 -c 'import json, sys; print(json.load(sys.stdin)[sys.argv[1]])' "$1"
}

# Docker IPAM rejects duplicate bridge subnets. Each customer service lives
# on its own lab LAN, where that LAN's connector routes the /24 to it.
start_customer() {
    local connector="$1" backend="$2" gateway="$3" name="$4"
    lab_exec "$backend" mkdir -p "$STATE"
    lab_exec "$backend" ip addr add "$CUSTOMER_IP/24" dev lo
    lab_exec "$connector" ip route add "$CUSTOMER_NET" via "$gateway"
    lab_exec_detached "$backend" python3 -u -c '
import os, pathlib, socket, sys

ip, port, reply, directory = sys.argv[1:]
state = pathlib.Path(directory)
with socket.socket() as listener, (state / "accepts").open("w") as accepts:
    listener.bind((ip, int(port)))
    listener.listen()
    (state / "pid").write_text(str(os.getpid()))
    while True:
        stream, _ = listener.accept()
        with stream:
            print("accept", file=accepts, flush=True)
            stream.sendall(reply.encode())
' "$CUSTOMER_IP" "$PORT" "$name" "$STATE"
    local deadline=$((SECONDS + 15))
    until lab_check "$backend" test -s "$STATE/pid"; do
        if [ "$SECONDS" -ge "$deadline" ]; then return 1; fi
        sleep 0.2
    done
}

install_join_key() {
    local service="$1" tag="$2"
    lab_exec "$service" mkdir -p "$STATE"
    lab_control_key_create --tags "$tag" "${lock_args[@]}" | json_field token |
        lab_exec "$service" sh -c 'umask 077; cat > "$1/join.token"' sh "$STATE"
}

start_connector() {
    local service="$1" name="$2" status deadline=$((SECONDS + 30))
    install_join_key "$service" router
    lab_exec_detached "$service" sh -c '
        export LATCHET_JOIN=$(cat "$1/join.token")
        exec "$2" up --name "$3" --state-dir "$1/daemon" --router >"$1/connector.log" 2>&1
    ' sh "$STATE" "$CLI" "$name"
    until status="$(lab_exec "$service" "$CLI" --json --state-dir "$STATE/daemon" status 2>/dev/null)" &&
        printf '%s' "$status" | python3 -c 'import json, sys; sys.exit(json.load(sys.stdin)["control"]["state"] != "registered")'; do
        if [ "$SECONDS" -ge "$deadline" ]; then
            lab_exec "$service" tail -20 "$STATE/connector.log" >&2 || true
            return 1
        fi
        sleep 0.2
    done
}

vendor_probe() {
    lab_compose_timeout 40 exec -T "$VENDOR" sh -c '
        state=$1; probe=$2; shift 2
        export LATCHET_JOIN=$(cat "$state/join.token")
        exec "$probe" --state-dir "$state/vendor" "$@"
    ' sh "$STATE" "$PROBE" "$@"
}

check_accepts() {
    local expected="$1" a b
    a="$(lab_exec node_a2 wc -l "$STATE/accepts" | awk '{print $1}')"
    b="$(lab_exec node_b2 wc -l "$STATE/accepts" | awk '{print $1}')"
    printf 'backend accepts: customer-a=%s customer-b=%s (expected %s each)\n' "$a" "$b" "$expected"
    [ "$a" = "$expected" ] && [ "$b" = "$expected" ]
}

lab_reset
step=customer-services
start_customer node_a node_a2 "${LAB_NET_LAN_A}.21" customer-a
start_customer node_b node_b2 "${LAB_NET_LAN_B}.21" customer-b

step=control-plane
lab_network_init
lab_server_start
mapfile -t lock_args < <(lab_lock_args)
step=connectors
start_connector node_a customer-a
start_connector node_b customer-b
install_join_key "$VENDOR" saas

step=apply-policy
lab_exec node_wan mkdir -p "$STATE"
lab_exec node_wan sh -c 'cat > "$1/policy.json"' sh "$STATE" <<EOF
{
  "rules": [],
  "tests": [],
  "endpoints": [],
  "routes": [
    {"name":"customer-a", "via":"node:customer-a", "targets":["$CUSTOMER_NET"], "ports":["tcp:$PORT"], "src":["tag:saas"]},
    {"name":"customer-b", "via":"node:customer-b", "targets":["$CUSTOMER_NET"], "ports":["tcp:$PORT"], "src":["tag:saas"]}
  ]
}
EOF
if ! proposal="$(lab_control_policy_propose "$STATE/policy.json")"; then
    printf '%s\n' "$proposal" >&2
    exit 1
fi
proposal_id="$(printf '%s\n' "$proposal" | json_field id)"
lab_control_policy_apply "$proposal_id" "${lock_args[@]}" >/dev/null

step=implicit-dial
vendor_probe
step=no-backend-connections
check_accepts 0
step=explicit-dials
vendor_probe --explicit
step=one-connection-per-backend
check_accepts 1
