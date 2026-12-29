#!/usr/bin/env bash
# mcu-gateway: the MCU gateway against a real control server and real peers.
#
# latchet-mcu-gateway runs on node_a with a key whose delegation allows
# persistent children. mcu-device on node_a2 stands in for microcontrollers on
# the same network. node_b holds the other peers. The scenario checks that:
#   - a claim while claim mode is closed fails;
#   - a claim is listed with the code the device shows, and approval makes a
#     persistent child of the gateway;
#   - a device dials what policy allows, byte for byte, and nothing else, and
#     the peer sees a cut-off stream as an error, not as its end;
#   - a peer reaches a published port and the device learns its name, while an
#     unpublished port and a port with no waiting session get nothing;
#   - one device cannot reach another without a rule, and can with one;
#   - after kill -9 the gateway serves the same devices without a new approval;
#   - a child removed by the administrator, while the gateway runs or while it
#     is down, is unpinned and its files are deleted;
#   - forget drops a device and prints the command that removes its node;
#   - with MCU_C_DEVICE set to a Linux build of examples/mcu-device, that client
#     enrols, dials 1 MiB through the echo and serves an inbound stream.
#
# Usage: [MCU_C_DEVICE=path/to/device] lab/scenarios/mcu-gateway.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="mcu-gateway"
SERVER="$(lab_binary latchet-server)"
GATEWAY="$(lab_binary latchet-mcu-gateway)"
DEVICE="$(lab_binary mcu-device)"
DIAL="$(lab_binary node-dial)"
LISTEN="${LAB_NET_LAN_A:-172.31.0}.20:7443"
STATE=/tmp/mcu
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
mcu() {
    lab_compose exec -T node_a "$GATEWAY" --state-dir "$STATE" --json "$@"
}

start_gateway() { # [join]
    local join=""
    [ "${1:-}" = join ] && join="LATCHET_JOIN=\$(cat /lab-secrets/gateway.token)"
    lab_compose exec -T node_a sh -c ': > /tmp/gateway.out'
    lab_compose exec -T -d node_a sh -c "$join exec $GATEWAY --state-dir $STATE --json run \
        --listen $LISTEN --name gateway >/tmp/gateway.out 2>>/tmp/gateway.log"
    lab_wait_for_text node_a /tmp/gateway.out '"event":"listening"' 90
}

stop_gateway() {
    lab_compose exec -T node_a sh -c "pkill -9 -f '[l]atchet-mcu-gateway'; while pgrep -f '[l]atchet-mcu-gateway' >/dev/null; do sleep 0.1; done"
}

# One session of the device named $1; prints its result line.
device() { # DEVICE [flags...]
    local name="$1"
    shift
    lab_compose exec -T node_a2 "$DEVICE" --gateway "$LISTEN" --key "/tmp/$name.key" \
        --pin "/tmp/$name.pin" "$@" 2>/dev/null | tail -1
}

# All devices of the gateway by name, as "a,b".
approved() {
    mcu devices | python3 -c 'import json, sys
print(",".join(d["name"] for d in json.load(sys.stdin)["approved"]))'
}

wait_ready() { # NAME
    local deadline=$((SECONDS + 60))
    until mcu devices | python3 -c 'import json, sys
sys.exit(0 if any(d["name"] == sys.argv[1] and d["state"] == "ready"
    for d in json.load(sys.stdin)["approved"]) else 1)' "$1" 2>/dev/null; do
        [ "$SECONDS" -lt "$deadline" ] || return 1
        sleep 0.5
    done
}

device_dirs() {
    lab_compose exec -T node_a sh -c "ls $STATE/devices | wc -l" | tr -d ' \r'
}

# Claims, compares the codes and approves one device.
enrol() { # DEVICE NAME
    local claim code listed
    claim="$(device "$1" --do claim)"
    code="$(printf '%s' "$claim" | json_field code)"
    [ "$(printf '%s' "$claim" | json_field answer)" = 1 ] || { echo "claim: $claim"; return 1; }
    listed="$(mcu devices | json_field pending.0.code)"
    [ -n "$code" ] && [ "$listed" = "$code" ] || { echo "codes: $code $listed"; return 1; }
    # Typed the way a person might: lower case, no separator.
    mcu approve "$(printf '%s' "$code" | tr 'A-Z' 'a-z' | tr -d '-')" \
        --name "$2" --tag device --publish tcp:9500 >/dev/null || { echo "approve failed"; return 1; }
}

# A probe node on node_b dials TARGET:PORT and moves 64 KiB through the echo.
probe_dial() { # TARGET PORT
    lab_compose exec -T node_b sh -c "LATCHET_JOIN=\$(cat /lab-secrets/probe.token) $DIAL --target $1 --port $2 \
        --name probe --bytes 65536 --timeout 20" 2>/dev/null | tail -1
}

# The device waits on its port and a probe dials it. Prints "echoed" when the
# probe got its bytes back and the device was told the probe's own name.
inbound() { # DEVICE NAME
    local probe match peer bytes probe_name
    lab_compose exec -T node_a2 sh -c ': > /tmp/accept.out'
    lab_compose exec -T -d node_a2 sh -c "$DEVICE --gateway $LISTEN --key /tmp/$1.key --pin /tmp/$1.pin \
        --do accept --port 9500 >/tmp/accept.out 2>&1"
    lab_wait_for_text node_a2 /tmp/accept.out '"event":"waiting"' 30 || return 1
    probe="$(lab_compose exec -T node_b sh -c "LATCHET_JOIN=\$(cat /lab-secrets/probe.token) $DIAL --target $2 \
        --port 9500 --name probe --bytes 65536 --timeout 20" 2>/dev/null)"
    lab_wait_for_text node_a2 /tmp/accept.out '"event":"accept-end"' 30 || return 1
    probe_name="$(printf '%s\n' "$probe" | grep '"event":"joined"' | json_field name)"
    match="$(printf '%s\n' "$probe" | tail -1 | json_field match)"
    peer="$(lab_compose exec -T node_a2 grep '"event":"accepted"' /tmp/accept.out | json_field peer)"
    bytes="$(lab_compose exec -T node_a2 grep '"event":"accept-end"' /tmp/accept.out | json_field bytes)"
    if [ "$match $bytes" = "true 65536" ] && [ -n "$probe_name" ] && [ "$peer" = "$probe_name" ]; then
        echo echoed
    else
        echo "match=$match bytes=$bytes peer=$peer probe=$probe_name"
    fi
}

# Dials until the status settles on the wanted one: a new map takes a moment.
device_dial() { # DEVICE TARGET PORT WANTED
    local line deadline=$((SECONDS + 30))
    while :; do
        line="$(device "$1" --do dial --target "$2" --port "$3")"
        [ "$(printf '%s' "$line" | json_field status)" = "$4" ] && break
        [ "$SECONDS" -lt "$deadline" ] || break
        sleep 1
    done
    printf '%s %s' "$(printf '%s' "$line" | json_field status)" "$(printf '%s' "$line" | json_field echo)"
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
    && key_to_file probe --tags probe --reusable; then
    pass_step keys
else
    fail_step keys "key create"
fi
lab_node_start node_b node-listen api --port 8000
lab_wait_for_text node_b /tmp/node-listen-node_b.out '"event":"listening"' 60 || fail_step api "no listener"

if start_gateway join; then
    pass_step gateway-start
else
    fail_step gateway-start "$(lab_compose exec -T node_a tail -3 /tmp/gateway.log | cut -c1-200)"
    finish
    exit 1
fi

# The first device is flashed with the gateway key; the others pin it when
# they enrol.
gateway_key="$(mcu key | json_field key)"
printf '%s' "$gateway_key" | lab_compose exec -T node_a2 sh -c 'cat > /tmp/dev-a.pin'

check closed-claim refused "$(device dev-a --do claim | json_field event)"
check closed-nothing-listed '[]' "$(mcu devices | json_field pending)"

mcu claim open --for 5m >/dev/null || fail_step claim-open "command"
for pair in dev-a:sensor-a dev-b:sensor-b dev-c:sensor-c; do
    if why="$(enrol "${pair%:*}" "${pair#*:}")" && wait_ready "${pair#*:}"; then
        pass_step "enrol-${pair#*:}"
    else
        fail_step "enrol-${pair#*:}" "$why"
    fi
done
mcu claim close >/dev/null || fail_step claim-close "command"
check approved-claim 0 "$(device dev-a --do claim | json_field answer)"

if admin node list | python3 -c 'import json, sys
nodes = {n["name"]: n for n in json.load(sys.stdin)["nodes"]}
for name in ("sensor-a", "sensor-b", "sensor-c"):
    node = nodes[name]
    assert node["ephemeral"] is False and node["parent"] == "gateway", node
    assert node["tags"] == ["device"], node'; then
    pass_step listed-persistent
else
    fail_step listed-persistent "node list"
fi

apply_policy() { # RULES
    local proposal
    printf '{"rules":[%s],"tests":[],"endpoints":[]}' "$1" \
        | lab_compose exec -T node_wan sh -c 'cat > /tmp/mcu-policy.json'
    proposal="$(lab_control_policy_propose /tmp/mcu-policy.json | json_field id)"
    [ -n "$proposal" ] && lab_control_policy_apply "$proposal" >/dev/null 2>&1
}
rules='{"src":["node:sensor-a"],"dst":["node:api"],"ports":["tcp:8000"]},{"src":["tag:probe"],"dst":["node:sensor-a"],"ports":["tcp:9500","tcp:9600"]}'
if apply_policy "$rules"; then pass_step policy; else fail_step policy apply; fi

check dial-allowed "0 true" "$(device_dial dev-a api 8000 0)"
# The peer learns whether the device's stream was finished or cut off.
device dev-a --do dial --target api --port 8000 --message "cut off" --end cut >/dev/null
lab_wait_for_text node_b /tmp/node-listen-node_b.out '"bytes":7,"event":"echoed","failed":true' 20 \
    && pass_step cut-off-is-an-error || fail_step cut-off-is-an-error "$(lab_compose exec -T node_b tail -3 /tmp/node-listen-node_b.out)"
lab_wait_for_text node_b /tmp/node-listen-node_b.out '"bytes":15,"event":"echoed","failed":false' 20 \
    && pass_step close-notify-is-an-end || fail_step close-notify-is-an-end "$(lab_compose exec -T node_b tail -3 /tmp/node-listen-node_b.out)"
check dial-denied-port "1 " "$(device_dial dev-a api 8001 1)"
check dial-no-rule "3 " "$(device_dial dev-b api 8000 3)"
check device-to-device-denied "3 " "$(device_dial dev-a sensor-b 9500 3)"
check inbound echoed "$(inbound dev-a sensor-a)"
check unpublished port_not_published "$(probe_dial sensor-a 9600 | json_field code)"
check accept-unpublished 2 "$(device dev-a --do accept --port 9600 | json_field status)"
# No session waits, so the stream ends without carrying anything.
result="$(probe_dial sensor-a 9500)"
[ "$(printf '%s' "$result" | json_field match)" != true ] && pass_step no-waiter || fail_step no-waiter "$result"

if apply_policy "$rules,{\"src\":[\"node:sensor-a\"],\"dst\":[\"node:sensor-b\"],\"ports\":[\"tcp:9500\"]}"; then
    lab_compose exec -T node_a2 sh -c ': > /tmp/accept-b.out'
    lab_compose exec -T -d node_a2 sh -c "$DEVICE --gateway $LISTEN --key /tmp/dev-b.key --pin /tmp/dev-b.pin \
        --do accept --port 9500 >/tmp/accept-b.out 2>&1"
    lab_wait_for_text node_a2 /tmp/accept-b.out '"event":"waiting"' 30
    check device-to-device-allowed "0 true" "$(device_dial dev-a sensor-b 9500 0)"
    lab_wait_for_text node_a2 /tmp/accept-b.out '"peer":"sensor-a"' 10 \
        && pass_step device-peer-name || fail_step device-peer-name "no name"
else
    fail_step policy-b apply
fi

# The C client from examples/mcu-device, built with mbedTLS.
c_device() { # COMMAND...
    lab_compose exec -T node_a2 /tmp/c-device --gateway "$LISTEN" --state /tmp/dev-d "$@"
}
c_client() {
    local listed shown out probe
    lab_compose cp "$MCU_C_DEVICE" node_a2:/tmp/c-device >/dev/null 2>&1 || { echo copy; return 1; }
    lab_compose exec -T node_a2 mkdir -p -m 700 /tmp/dev-d
    mcu claim open --for 5m >/dev/null || { echo "claim open"; return 1; }
    shown="$(c_device claim --once 2>&1 | tr -d '\r' | sed -n 's/.*code=\([A-Z2-7-]*\).*/\1/p' | head -1)"
    listed="$(mcu devices | json_field pending.0.code)"
    [ -n "$shown" ] && [ "$shown" = "$listed" ] || { echo "codes: $shown $listed"; return 1; }
    mcu approve "$shown" --name sensor-d --tag device --publish tcp:9500 >/dev/null || { echo approve; return 1; }
    mcu claim close >/dev/null
    wait_ready sensor-d || { echo ready; return 1; }
    apply_policy "$rules,{\"src\":[\"node:sensor-d\"],\"dst\":[\"node:api\"],\"ports\":[\"tcp:8000\"]},{\"src\":[\"tag:probe\"],\"dst\":[\"node:sensor-d\"],\"ports\":[\"tcp:9500\"]}" \
        || { echo policy; return 1; }
    sleep 5
    out="$(lab_compose exec -T node_a2 sh -c "head -c 1048576 /dev/urandom > /tmp/d.in
        /tmp/c-device --gateway $LISTEN --state /tmp/dev-d dial api 8000 < /tmp/d.in > /tmp/d.out 2>/tmp/d.err
        echo exit=\$?; cmp /tmp/d.in /tmp/d.out && echo same; tail -2 /tmp/d.err")"
    printf '%s' "$out" | grep -q same && printf '%s' "$out" | grep -q 'exit=0' || { echo "dial: $out"; return 1; }
    c_device dial api 8001 </dev/null >/dev/null 2>&1
    [ $? = 21 ] || { echo "denied port"; return 1; }
    lab_compose exec -T -d node_a2 sh -c "/tmp/c-device --gateway $LISTEN --state /tmp/dev-d accept 9500 --once >/tmp/d.accept 2>&1"
    sleep 3
    probe="$(probe_dial sensor-d 9500)"
    [ "$(printf '%s' "$probe" | json_field match)" = true ] \
        || { echo "accept: $probe $(lab_compose exec -T node_a2 tail -2 /tmp/d.accept)"; return 1; }
    mcu forget sensor-d >/dev/null || { echo forget; return 1; }
}
if [ -n "${MCU_C_DEVICE:-}" ]; then
    if why="$(c_client)"; then pass_step c-client; else fail_step c-client "$why"; fi
    apply_policy "$rules" || fail_step c-client-policy apply
fi

# Killed and started again, without the join key: nothing needs approval.
stop_gateway
check key-while-stopped "$gateway_key" "$(mcu key | json_field key)"
if start_gateway && wait_ready sensor-a && wait_ready sensor-b && wait_ready sensor-c; then
    pass_step restart
else
    fail_step restart "$(lab_compose exec -T node_a tail -3 /tmp/gateway.log | cut -c1-200)"
fi
check restart-dial "0 true" "$(device_dial dev-a api 8000 0)"
check restart-inbound echoed "$(inbound dev-a sensor-a)"
check restart-pending '[]' "$(mcu devices | json_field pending)"

# Removed by the administrator while the gateway runs.
admin node remove sensor-b >/dev/null
deadline=$((SECONDS + 15))
until [ "$(approved)" = sensor-a,sensor-c ] || [ "$SECONDS" -ge "$deadline" ]; do sleep 0.5; done
check removed-unpinned sensor-a,sensor-c "$(approved)"
deadline=$((SECONDS + 15))
until [ "$(device_dirs)" = 2 ] || [ "$SECONDS" -ge "$deadline" ]; do sleep 0.5; done
check removed-files 2 "$(device_dirs)"
check removed-handshake refused "$(device dev-b --do claim | json_field event)"

# Removed while the gateway is down.
stop_gateway
admin node remove sensor-c >/dev/null
if start_gateway; then
    deadline=$((SECONDS + 45))
    until [ "$(device_dirs)" = 1 ] || [ "$SECONDS" -ge "$deadline" ]; do sleep 0.5; done
    check removed-while-down "sensor-a 1" "$(approved) $(device_dirs)"
    check removed-while-down-handshake refused "$(device dev-c --do claim | json_field event)"
else
    fail_step restart-after-removal "no listener"
fi

forgot="$(mcu forget sensor-a)"
check forget-command "latchet-server admin node remove sensor-a" \
    "$(printf '%s' "$forgot" | json_field remove_node_command)"
check forget-files 0 "$(device_dirs)"
check forget-handshake refused "$(device dev-a --do claim | json_field event)"
# The gateway did not remove the node itself; the printed command does.
if admin node list | grep -q '"sensor-a"' && admin node remove sensor-a >/dev/null; then
    pass_step forget-node-left-to-admin
else
    fail_step forget-node-left-to-admin "node list"
fi

# No key, token or certificate reaches the log.
if lab_compose exec -T node_a sh -c "grep -E 'latchet1[._]|$gateway_key|BEGIN ' /tmp/gateway.log" >/dev/null 2>&1; then
    fail_step log-clean "a secret is in the log"
else
    pass_step log-clean
fi

finish
