#!/usr/bin/env bash
# Verify a manual cold-standby switch with 20 live nodes and one open stream.
# Usage: lab/scenarios/cold-standby.sh
set -euo pipefail
source "$(dirname "$0")/../lib.sh"

SERVER="$(lab_binary latchet-server)"
RELAY="$(lab_binary latchet-relay)"
DATA="$LATCHET_LAB_DATA"
STANDBY_DATA=/tmp/srv-standby
PRIMARY_ADDR=${LAB_NET_WAN}.20
STANDBY_ADDR=${LAB_NET_WAN}.21
SCENARIO=cold-standby
BACKUP=/lab-secrets/s44-backup.json
RETURN_BACKUP=/lab-secrets/s44-return.json
RELEASE=/tmp/s44-release
DIAL_OUT=/tmp/node-dial-node_b.out
TOTAL=20
# Together with srv and cli, these nodes fit below the default registration
# limit for each NAT source. Keep the port-preserving and symmetric NATs in
# the transfer path so the standalone relay is available across the switch.
NODES=(
    "node_a2 n02" "node_b2 n04" "node_c n05" "node_c2 n06" "node_d n07"
    "node_a n08" "node_e n09" "node_a2 n10" "node_b n11" "node_b2 n12"
    "node_c n13" "node_d n14" "node_a n15" "node_f n16" "node_e n17"
    "node_b n18" "node_c n19" "node_c2 n20"
)

detail=""
step=topology
ok=false
cleanup() {
    local status=$?
    if [ "$ok" = true ]; then
        lab_result "$SCENARIO" true "$detail"
    else
        lab_result "$SCENARIO" false "${detail}$step:FAIL(exit $status);"
    fi
    local service
    for service in node_wan node_standby node_a node_a2 node_b node_b2 node_c node_c2 node_d node_e node_f; do
        lab_stop_helpers "$service"
    done
    lab_exec node_wan rm -f "$BACKUP" "$RETURN_BACKUP" >/dev/null 2>&1 || true
}
trap cleanup EXIT
pass() { detail="${detail}$1:ok;"; }

admin() {
    local host="$1" dir="$2"
    shift 2
    lab_exec "$host" "$SERVER" --json --data "$dir" admin "$@"
}

# Compare the online identity sets, not the registered entries from the backup.
online_ids() {
    admin "$1" "$2" node list | python3 -c '
import json, sys
nodes = json.load(sys.stdin)["nodes"]
if len(nodes) != int(sys.argv[1]) or not all(n["online"] for n in nodes):
    raise SystemExit(1)
print("\n".join(sorted(n["name"] + " " + n["key"] for n in nodes)))
' "$TOTAL"
}

apply_draft() {
    local path="$1" id
    id="$(admin node_standby "$STANDBY_DATA" policy propose "$path" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
    admin node_standby "$STANDBY_DATA" policy apply "$id" --yes-i-reviewed "$id" \
    | python3 -c 'import json,sys; raise SystemExit(json.load(sys.stdin)["status"] != "applied")'
}

probe() {
    local tag="$1" outcome="$2" file="/tmp/s44-probe-$1.out"
    lab_exec_detached node_f sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) \
    $(lab_binary node-dial) --name probe-$tag --target srv --port 4400 --bytes 1024 --timeout 45 \
    >$file 2>/tmp/s44-probe-$tag.log"
    lab_wait_for_text node_f "$file" "$outcome" 90
}

lab_reset
step=multi-address-token
# The containers are recreated between runs. This also supports re-running
# against the same lab data directory when it is mounted.
lab_exec node_wan sh -c "rm -rf '$DATA'"
lab_exec node_wan sh -c "umask 077; $SERVER --json --data '$DATA' init --listen 0.0.0.0:7300 \
    --no-relay --advertise '$PRIMARY_ADDR' --advertise '$STANDBY_ADDR' > /tmp/node-init.json
    python3 -c 'import json; print(json.load(open(\"/tmp/node-init.json\"))[\"join_token\"])' > /lab-secrets/join.token"
lab_exec node_wan python3 -c '
import base64, json, sys
with open("/lab-secrets/join.token") as f:
    part = f.read().strip().split(".", 1)[1]
value = json.loads(base64.urlsafe_b64decode(part + "=" * (-len(part) % 4)))
assert [value["u"], *value.get("m", [])] == [f"{ip}:7300" for ip in sys.argv[1:]]
' "$PRIMARY_ADDR" "$STANDBY_ADDR"
pass "$step"

step=primary-serving
lab_server_start
pass "$step"

step=relay-registered
server_key="$(lab_exec node_wan python3 -c 'import json; print(json.load(open("/tmp/node-init.json"))["server_key"])')"
lab_exec_detached node_wan sh -c "$RELAY run --server-key '$server_key' \
    --listen 0.0.0.0:7302 --advertise $PRIMARY_ADDR:7302 --key-file /tmp/relay-s44.key >/tmp/relay-s44.out 2>/tmp/relay-s44.log"
lab_wait_for_text node_wan /tmp/relay-s44.out 'relay-key:' 30
relay_key="$(lab_exec node_wan awk '/^relay-key: / { print $2; exit }' /tmp/relay-s44.out)"
admin node_wan "$DATA" relay add s44 "$relay_key" --udp "$PRIMARY_ADDR:7302" --tcp "$PRIMARY_ADDR:7302" \
    | python3 -c 'import json,sys; raise SystemExit(json.load(sys.stdin)["id"] != "s44")'
pass "$step"

step=long-transfer-started
lab_node_start node_a node-listen srv --port 4400 --state-dir /tmp/s44-srv
lab_wait_for_text node_a /tmp/node-listen-node_a.out '"event":"listening"' 45
lab_node_start node_b node-dial cli --target srv --port 4400 --bytes 1048576 \
    --timeout 240 --state-dir /tmp/s44-cli --release-file "$RELEASE"
# A non-zero echo confirms the stream established before the outage. The
# dialler sends the rest only after we release it and never opens another dial.
deadline=$((SECONDS + 45))
until lab_check node_b grep -Eq '"received_bytes":[1-9][0-9]*' "$DIAL_OUT"; do
    if [ "$SECONDS" -ge "$deadline" ]; then
        lab_exec node_b tail -20 "$DIAL_OUT" >&2
        exit 1
    fi
    sleep 0.5
done
pass "$step"

step=nodes-joined
for spec in "${NODES[@]}"; do
    read -r service name <<< "$spec"
    lab_node_start "$service" node-wait "$name" --state-dir "/tmp/s44-$name" --interval-ms 2000 --seconds 600 \
    >/dev/null
done
deadline=$((SECONDS + 45))
until ids_before="$(online_ids node_wan "$DATA")"; do
    if [ "$SECONDS" -ge "$deadline" ]; then exit 1; fi
    sleep 0.5
done
pass "$step"

step=backup
admin node_wan "$DATA" backup --out "$BACKUP" >/dev/null
pass "$step"
step=restore
lab_exec node_standby "$SERVER" --data "$STANDBY_DATA" restore --from "$BACKUP" >/dev/null
pass "$step"

step=primary-stopped
switch_at=$SECONDS
lab_exec node_wan pkill -KILL -x latchet-server
lab_check node_wan sh -c '! pgrep -x latchet-server'
pass "$step"

step=standby-serving
lab_exec_detached node_standby sh -c "exec $SERVER --data '$STANDBY_DATA' run >/tmp/standby-server.out 2>/tmp/standby-server.log"
deadline=$((switch_at + 60))
until lab_check node_standby "$SERVER" --data "$STANDBY_DATA" admin status; do
    if [ "$SECONDS" -ge "$deadline" ]; then
        lab_exec node_standby tail -20 /tmp/standby-server.log >&2
        exit 1
    fi
    sleep 0.25
done
pass "$step"

step=reconnect-60s
until ids_after="$(online_ids node_standby "$STANDBY_DATA")"; do
    if [ "$SECONDS" -ge "$deadline" ]; then exit 1; fi
    sleep 0.25
done
reconnect_s=$((SECONDS - switch_at))
[ "$reconnect_s" -le 60 ]
pass "$step(${reconnect_s}s)"
step=same-identity
[ "$ids_before" = "$ids_after" ]
pass "$step"
step=admin-stats
admin node_standby "$STANDBY_DATA" stats | python3 -c '
import json, sys
stats = json.load(sys.stdin)
assert stats["registered_nodes"] == stats["online_nodes"] == int(sys.argv[1])
' "$TOTAL"
pass "$step"

step=transfer-survived
lab_exec node_b touch "$RELEASE"
lab_wait_for_text node_b "$DIAL_OUT" '"match":true' 30
pass "$step"

step=policy-after-narrow
printf '%s' '{"rules":[{"src":["*"],"dst":["*"],"ports":["tcp:1-4399","tcp:4401-65535","udp:1-65535"]}],"tests":[{"src":"node:cli","dst":"node:srv","port":"tcp:4400","expect":"deny"}],"endpoints":[]}' \
    | lab_exec node_standby sh -c 'umask 077; cat > /tmp/s44-narrow.json'
apply_draft /tmp/s44-narrow.json
pass "$step"
step=policy-denied
probe deny '"code":"policy_denied"'
pass "$step"
step=policy-after
printf '%s' '{"rules":[{"src":["*"],"dst":["*"],"ports":["*"]}],"tests":[{"src":"node:cli","dst":"node:srv","port":"tcp:4400","expect":"allow"}],"endpoints":[]}' \
    | lab_exec node_standby sh -c 'umask 077; cat > /tmp/s44-open.json'
apply_draft /tmp/s44-open.json
probe allow '"match":true'
pass "$step"

# Rebuild the stopped former primary from the current server's state without
# starting it while the standby still serves.
step=former-primary-restored
admin node_standby "$STANDBY_DATA" backup --out "$RETURN_BACKUP" >/dev/null
lab_exec node_wan "$SERVER" --data "$DATA" restore --from "$RETURN_BACKUP" --force >/dev/null
pass "$step"
ok=true
