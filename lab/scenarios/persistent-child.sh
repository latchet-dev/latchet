#!/usr/bin/env bash
# persistent-child: a gateway's persistent child nodes behave like members.
#
# node-gateway on node_a joins with a key whose delegation allows persistent
# children and starts two children, sensor-a and sensor-b, each minted through
# the real control channel. The scenario checks that:
#   - both children are listed as persistent members with the gateway as parent;
#   - a policy that names sensor-a as a source and as a destination is enforced
#     for real streams, and sensor-b, which no rule names, stays unreachable and
#     cannot reach out;
#   - after the gateway process is killed and started again, both children come
#     back from their own state with the same NodeId, name and address, and still
#     carry traffic;
#   - removing sensor-a on the admin socket takes it out of a watching peer's map
#     within 5 seconds, the gateway drops the child's key, and a dial to it fails;
#   - each child's admission and the removal are entries in the approval log that
#     name the child, and the restart adds none.
#
# Usage: lab/scenarios/persistent-child.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="persistent-child"
SERVER="$(lab_binary latchet-server)"
GATEWAY="$(lab_binary node-gateway)"
DIAL="$(lab_binary node-dial)"
WAIT="$(lab_binary node-wait)"
CHILD_PORT=9500
API_PORT=8000
detail=""
ok=true
pass_step() { detail="${detail}$1:ok;"; }
fail_step() { detail="${detail}$1:FAIL($2);"; ok=false; }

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
value = json.load(sys.stdin)
for part in sys.argv[1].split("."):
    value = value[int(part)] if isinstance(value, list) else value.get(part)
print("" if value is None else value)' "$1"
}

# Stores the token of a new join key in /lab-secrets/NAME.token without
# printing it.
key_to_file() { # NAME [key flags...]
    local name="$1" token
    shift
    token="$(admin key create "$@" | json_field token)" || return 1
    [ -n "$token" ] || return 1
    printf '%s' "$token" | lab_compose exec -T node_wan sh -c "umask 077; cat > /lab-secrets/$name.token"
}

start_gateway() {
    lab_compose exec -T node_a sh -c "mkdir -p /tmp/gateway-ctl; LATCHET_JOIN=\$(cat /lab-secrets/gateway.token) \
        $GATEWAY --state-dir /tmp/gateway --ctl-dir /tmp/gateway-ctl --children sensor-a,sensor-b --port $CHILD_PORT \
        >/tmp/gateway.out 2>/tmp/gateway.log &"
    lab_wait_for_text node_a /tmp/gateway.out '"event":"ready"' 90
}

# The JSON line node-gateway printed for one child.
child_line() {
    lab_compose exec -T node_a grep '"event":"child-up"' /tmp/gateway.out | grep "\"name\":\"$1\"" | tail -1
}

# A fresh probe node on node_b dials TARGET and moves 64 KiB through its echo.
probe_dial() { # TARGET PORT
    lab_compose exec -T node_b sh -c "LATCHET_JOIN=\$(cat /lab-secrets/probe.token) $DIAL --target $1 --port $2 \
        --bytes 65536 --timeout 15" 2>/dev/null | grep -qF '"match":true'
}

# Asks a child inside node-gateway to dial TARGET:PORT; prints true or false.
child_dial() { # CHILD TARGET PORT
    local before after deadline=$((SECONDS + 30))
    before="$(lab_compose exec -T node_a grep -c '"event":"child-dial"' /tmp/gateway.out)"
    printf '%s %s %s' "$1" "$2" "$3" | lab_compose exec -T node_a sh -c 'cat > /tmp/gateway-ctl/dial'
    while [ "$SECONDS" -lt "$deadline" ]; do
        after="$(lab_compose exec -T node_a grep -c '"event":"child-dial"' /tmp/gateway.out)"
        if [ "$after" -gt "$before" ]; then
            lab_compose exec -T node_a grep '"event":"child-dial"' /tmp/gateway.out | tail -1 | json_field ok
            return
        fi
        sleep 0.3
    done
    echo timeout
}

audit_leaves() {
    admin audit key | json_field leaves
}

# Prints "admitted NODE_ID" or "removed NODE_ID" for each persistent child entry
# of the exported approval log, in order.
child_entries() {
    lab_compose exec -T node_wan sh -c "rm -rf /tmp/persistent-export"
    admin audit export --out /tmp/persistent-export >/dev/null || return 1
    lab_compose exec -T node_wan base64 /tmp/persistent-export/leaves.bin | python3 -c '
import base64, sys
data = base64.b64decode(sys.stdin.read())
at = len(b"latchet-approval-log-leaves-1")
prefix = b"latchet-persistent-child-leaf-1"
while at < len(data):
    size = int.from_bytes(data[at:at + 4], "big")
    leaf = data[at + 4:at + 4 + size]
    at += 4 + size
    if leaf.startswith(prefix):
        event = {1: "admitted", 2: "removed"}[leaf[len(prefix)]]
        print(event, leaf[len(prefix) + 33:len(prefix) + 65].hex())'
}

lab/down.sh >/dev/null 2>&1 || true
if ! lab/up.sh --no-check >/dev/null 2>&1 || ! lab_network_init || ! lab_server_start; then
    lab_result "$SCENARIO" false "the control plane did not start"
    exit 1
fi
pass_step control-plane

if key_to_file gateway --tags mcu-gateway --delegable-tags device --delegable-max-ttl 10m \
    --delegable-max-children 8 --delegable-persistent --yes-delegable \
    && key_to_file probe --tags probe --reusable; then
    pass_step keys
else
    fail_step keys "key create"
fi
lab_node_start node_a2 node-listen api --port "$API_PORT"
lab_wait_for_text node_a2 /tmp/node-listen-node_a2.out '"event":"listening"' 60 || fail_step api "no listener"
leaves_before="$(audit_leaves)"

if start_gateway; then
    pass_step gateway-start
else
    fail_step gateway-start "$(lab_compose exec -T node_a tail -3 /tmp/gateway.out | cut -c1-200)"
    lab_collect_fail_logs "$SCENARIO" node_wan node_a
    lab_result "$SCENARIO" false "$detail"
    exit 1
fi
first_a="$(child_line sensor-a)"
first_b="$(child_line sensor-b)"

listed="$(admin node list)"
if printf '%s' "$listed" | python3 -c 'import json, sys
nodes = {n["name"]: n for n in json.load(sys.stdin)["nodes"]}
for name in ("sensor-a", "sensor-b"):
    node = nodes[name]
    assert node["ephemeral"] is False and node["parent"] == "gateway", node
    assert "device" in node["tags"], node'; then
    pass_step listed-persistent
else
    fail_step listed-persistent "node list"
fi

policy='{"rules":[{"src":["node:sensor-a"],"dst":["node:api"],"ports":["tcp:8000"]},{"src":["tag:probe"],"dst":["node:sensor-a"],"ports":["tcp:9500"]}],"tests":[],"endpoints":[]}'
printf '%s' "$policy" | lab_compose exec -T node_wan sh -c 'cat > /tmp/persistent-policy.json'
proposal="$(lab_control_policy_propose /tmp/persistent-policy.json | json_field id)"
if [ -n "$proposal" ] && lab_control_policy_apply "$proposal" >/dev/null 2>&1; then
    pass_step policy
else
    fail_step policy "apply"
fi

# The child as a destination, and the one no rule names.
if probe_dial sensor-a "$CHILD_PORT"; then pass_step dst-allowed; else fail_step dst-allowed "probe to sensor-a"; fi
if probe_dial sensor-b "$CHILD_PORT"; then fail_step dst-denied "probe reached sensor-b"; else pass_step dst-denied; fi
# The child as a source.
result="$(child_dial sensor-a api "$API_PORT")"
[ "$result" = True ] && pass_step src-allowed || fail_step src-allowed "sensor-a to api: $result"
result="$(child_dial sensor-b api "$API_PORT")"
[ "$result" = False ] && pass_step src-denied || fail_step src-denied "sensor-b to api: $result"

# Restart the gateway: the children come back from their own state.
lab_compose exec -T node_a sh -c "pkill -9 -f '[n]ode-gateway'; true"
lab_compose exec -T node_a sh -c ': > /tmp/gateway.out'
if start_gateway; then
    again_a="$(child_line sensor-a)"
    again_b="$(child_line sensor-b)"
    if python3 - "$first_a" "$again_a" "$first_b" "$again_b" <<'PY'
import json, sys
a1, a2, b1, b2 = (json.loads(text) for text in sys.argv[1:])
for before, after in ((a1, a2), (b1, b2)):
    assert after["restored"] is True, after
    for field in ("node_id", "name", "ip6"):
        assert before[field] == after[field] and after[field], (field, before, after)
PY
    then
        pass_step restart-identity
    else
        fail_step restart-identity "changed"
    fi
else
    fail_step restart "$(lab_compose exec -T node_a tail -3 /tmp/gateway.out | cut -c1-200)"
fi
if probe_dial sensor-a "$CHILD_PORT"; then pass_step restart-traffic; else fail_step restart-traffic "probe to sensor-a"; fi

# Revocation: a watching probe must lose sensor-a within 5 seconds.
lab_compose exec -T -d node_b sh -c "LATCHET_JOIN=\$(cat /lab-secrets/probe.token) $WAIT --name watch \
    --interval-ms 200 --ping sensor-a >/tmp/watch.out 2>/tmp/watch.log"
sees_sensor_a() {
    lab_compose exec -T node_b sh -c 'tail -1 /tmp/watch.out' | python3 -c 'import json, sys
row = json.loads(sys.stdin.read() or "{}")
sys.exit(0 if any(p.get("name") == "sensor-a" for p in row.get("peers", [])) else 1)' 2>/dev/null
}
deadline=$((SECONDS + 60))
until sees_sensor_a || [ "$SECONDS" -ge "$deadline" ]; do sleep 0.5; done
if sees_sensor_a; then
    start_ns=$(date +%s%N)
    admin node remove sensor-a >/dev/null
    gone=false
    while [ $(( ($(date +%s%N) - start_ns) / 1000000 )) -lt 10000 ]; do
        if ! sees_sensor_a; then gone=true; break; fi
        sleep 0.2
    done
    elapsed_ms=$(( ($(date +%s%N) - start_ns) / 1000000 ))
    if [ "$gone" = true ] && [ "$elapsed_ms" -le 5000 ]; then
        pass_step "revoke-unreachable(ms=$elapsed_ms)"
    else
        fail_step revoke-unreachable "ms=$elapsed_ms gone=$gone"
    fi
else
    fail_step revoke-unreachable "the watcher never saw sensor-a"
fi
if probe_dial sensor-a "$CHILD_PORT"; then fail_step revoke-dial "still reachable"; else pass_step revoke-dial; fi
if lab_wait_for_text node_a /tmp/gateway.out '"event":"child-removed"' 30 \
    && ! lab_compose exec -T node_a test -e /tmp/gateway/children/sensor-a; then
    pass_step gateway-dropped-key
else
    fail_step gateway-dropped-key "state still present"
fi
if probe_dial sensor-b "$CHILD_PORT"; then fail_step sibling "sensor-b reachable"; fi
result="$(child_dial sensor-b api "$API_PORT")"
[ "$result" = False ] || fail_step sibling "sensor-b: $result"

# Two admissions, the policy apply and the removal; the restart adds nothing.
leaves_after="$(audit_leaves)"
node_a_id="$(printf '%s' "$first_a" | json_field node_id)"
node_b_id="$(printf '%s' "$first_b" | json_field node_id)"
entries="$(child_entries)"
if [ -n "$leaves_before" ] && [ "$leaves_after" = $((leaves_before + 4)) ] \
    && [ "$(printf '%s\n' "$entries" | grep -c '^admitted ')" = 2 ] \
    && printf '%s\n' "$entries" | grep -qx "admitted $node_a_id" \
    && printf '%s\n' "$entries" | grep -qx "admitted $node_b_id" \
    && [ "$(printf '%s\n' "$entries" | tail -1)" = "removed $node_a_id" ]; then
    pass_step audit
else
    fail_step audit "before=$leaves_before after=$leaves_after entries=$(printf '%s' "$entries" | tr '\n' ' ')"
fi

[ "$ok" = true ] || lab_collect_fail_logs "$SCENARIO" node_wan node_a node_b
lab_result "$SCENARIO" "$ok" "$detail"
[ "$ok" = true ]
