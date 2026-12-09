#!/usr/bin/env bash
# ingress: the public ingress gateway.
#
# Checks ingress end to end against a real control plane, relay and nodes:
# the public port is closed before the ingress policy takes effect, reachable
# within 5 s after it is applied with correct data, a source outside allow_cidrs
# is refused, a target port that is not published is refused and recorded, an
# expiring ingress closes within 5 s, and the gateway exposes no other port.
# Both gateway paths are exercised: an SDK node started on the WAN host and the
# in-process gateway of `latchet-server run --gateway`.
#
# Usage: lab/scenarios/ingress.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SERVER="$(lab_binary latchet-server)"
SDK="$(lab_binary node-sdk)"
DIAL="$(lab_binary node-dial)"
DATA="$LATCHET_LAB_DATA"
SCENARIO="ingress"
PUBLIC_IP="$LATCHET_LAB_WAN_IP"
WEB_PORT=8443
DEAD_PORT=8444
SHORT_PORT=8445
SRV_PORT=8447

detail=""
ok=true

fail_step() {
    detail="${detail}$1:FAIL($2);"
    ok=false
}

pass_step() {
    detail="${detail}$1:ok;"
}

json_field() {
    python3 -c "import json,sys; print(json.load(sys.stdin).get('$1',''))" 2>/dev/null
}

cleanup() {
    local service
    for service in node_wan node_a node_b node_d; do
        lab_stop_helpers "$service"
    done
}
trap cleanup EXIT

# The JSON body of an HTTP request made from SERVICE to the public address.
public_body() {
    lab_compose exec -T "$1" curl -sS -m 8 "http://${PUBLIC_IP}:$2/" 2>/dev/null | tr -d '\r'
}

# True when SERVICE cannot reach the public port.
public_refused() {
    if lab_compose exec -T "$1" curl -sS -m 8 "http://${PUBLIC_IP}:$2/" >/dev/null 2>&1; then
        return 1
    fi
    return 0
}

# Waits until the public port answers, printing the body on success.
wait_public() {
    local service="$1" port="$2" deadline=$((SECONDS + 8))
    while [ "$SECONDS" -lt "$deadline" ]; do
        local body
        body="$(public_body "$service" "$port")"
        if [ -n "$body" ]; then
            printf '%s' "$body"
            return 0
        fi
        sleep 0.05
    done
    return 1
}

# Whether the server's node list contains the given node name.
admin_lists_node() {
    lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin node list 2>/dev/null | python3 -c "
import json, sys
try:
    rows = json.load(sys.stdin).get('nodes', [])
except ValueError:
    print('no')
    raise SystemExit
print('yes' if any(node.get('name') == '$1' for node in rows) else 'no')
" 2>/dev/null | tr -d '\r' | tail -1
}

wait_node_listed() {
    local name="$1" deadline=$((SECONDS + 30))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if [ "$(admin_lists_node "$name")" = "yes" ]; then
            return 0
        fi
        sleep 0.5
    done
    return 1
}

# Starts a harness binary in SERVICE with the join key kept in a file.
start_node() {
    local service="$1" binary="$2" token="$3" name="$4"
    shift 4
    local log="/tmp/${binary##*/}-${service}"
    lab_exec_detached "$service" sh -c "LATCHET_JOIN=\$(cat /lab-secrets/${token}.token) $binary --name ${name} $* >${log}.out 2>${log}.log"
}

# Writes a join key to the shared secrets directory from a stdin pipe.
write_token() {
    lab_compose exec -T node_wan sh -c "umask 077; cat > /lab-secrets/$1.token"
}

lab_reset
for service in node_wan node_a node_b node_d; do
    lab_compose exec -T "$service" rm -rf /tmp/*.out /tmp/*.log /tmp/ingress.json /tmp/ingress.expires >/dev/null 2>&1 || true
done

# 1. A network, then one join key per role: two gateway keys, a web service key
# and a reusable probe key whose nodes carry the probe tag.
if ! lab_network_init; then
    lab_result "$SCENARIO" false "server init failed"
    exit 1
fi
if ! lab_server_start; then
    lab_result "$SCENARIO" false "the control plane did not start"
    exit 1
fi
pass_step "control-plane"

# Each line is one argument: --network-key and its path, or neither.
mapfile -t lock_args < <(lab_lock_args)
create_key() {
    lab_control_key_create "$@" "${lock_args[@]}" 2>&1
}
gw_token="$(create_key --tags gateway | json_field token)"
srv_token="$(create_key --tags gateway | json_field token)"
web_token="$(create_key | json_field token)"
probe_token="$(create_key --tags probe --reusable | json_field token)"
if [ -z "$gw_token" ] || [ -z "$srv_token" ] || [ -z "$web_token" ] || [ -z "$probe_token" ]; then
    lab_result "$SCENARIO" false "join key creation failed"
    exit 1
fi
printf '%s' "$gw_token" | write_token gw
printf '%s' "$srv_token" | write_token srv
printf '%s' "$web_token" | write_token web
printf '%s' "$probe_token" | write_token probe
pass_step "join-keys"

# 2. Restart the control plane with the gateway node inside it. The node joins
# through the control channel this process serves, with the gateway-tagged key.
# A cloud adapter owns the control-plane process and does not run this lab's
# in-process gateway, so the step is embedded-only.
if lab_cloud_mode; then
    lab_result "$SCENARIO" false "cloud mode does not provide the in-process gateway node this scenario needs; run it with LAB_SERVER=embedded"
    exit 1
fi
lab_compose exec -T node_wan pkill -9 -f '[l]atchet-server' >/dev/null 2>&1 || true
sleep 1
lab_exec_detached node_wan sh -c "LATCHET_JOIN=\$(cat /lab-secrets/srv.token) $SERVER --data $DATA run --gateway >/tmp/server.out 2>/tmp/server.log"
deadline=$((SECONDS + 60))
ready=false
while [ "$SECONDS" -lt "$deadline" ]; do
    if lab_check node_wan test -S "$DATA/admin.sock" && [ "$(admin_lists_node gateway)" = "yes" ]; then
        ready=true
        break
    fi
    sleep 0.5
done
if [ "$ready" != true ]; then
    lab_compose exec -T node_wan tail -20 /tmp/server.log >&2 2>/dev/null || true
    lab_result "$SCENARIO" false "the in-process gateway node did not register"
    exit 1
fi
pass_step "server-gateway-node"

# 3. The SDK gateway node and the web service.
start_node node_wan "$SDK" gw gw --mode gateway
if ! lab_wait_for_text node_wan /tmp/node-sdk-node_wan.out "gateway-ready" 60; then
    lab_result "$SCENARIO" false "the SDK gateway node did not start"
    exit 1
fi
pass_step "sdk-gateway-node"

start_node node_a "$SDK" web web --mode expose --port 8000 --local 8000
if ! lab_wait_for_text node_a /tmp/node-sdk-node_a.out "expose-ready" 30; then
    lab_result "$SCENARIO" false "the web service did not start"
    exit 1
fi
if ! wait_node_listed web; then
    lab_result "$SCENARIO" false "the web node never registered"
    exit 1
fi
pass_step "web-service"

# 4. Draft the policy: the only access is one probe rule, so the ingress implicit
# permission is the only way the gateway reaches the web port. One entry points
# at a port the web node does not publish, one expires, and one lives on the
# in-process gateway.
lab_compose exec -T node_wan sh -c 'cat > /tmp/ingress.py' <<'PY'
import json, sys, time
wan_cidr = sys.argv[1] + "/32"
expires_at = int(time.time()) + 30
document = {
    "rules": [
        {"src": ["tag:probe"], "dst": ["node:web"], "ports": ["tcp:9000"]},
    ],
    "tests": [
        {"src": "tag:probe", "dst": "node:web", "port": "tcp:9000", "expect": "allow"},
        {"src": "tag:probe", "dst": "node:web", "port": "tcp:8000", "expect": "deny"},
    ],
    "endpoints": [
        {"name": "web", "gateway": "node:gw", "listen": "tcp:8443",
         "target": "node:web", "port": "tcp:8000",
         "allow_cidrs": [wan_cidr], "expires_at": None},
        {"name": "dead", "gateway": "node:gw", "listen": "tcp:8444",
         "target": "node:web", "port": "tcp:8001",
         "allow_cidrs": [wan_cidr]},
        {"name": "short", "gateway": "node:gw", "listen": "tcp:8445",
         "target": "node:web", "port": "tcp:8000",
         "allow_cidrs": [wan_cidr],
         "expires_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(expires_at))},
        {"name": "srv", "gateway": "node:gateway", "listen": "tcp:8447",
         "target": "node:web", "port": "tcp:8000",
         "allow_cidrs": [wan_cidr], "expires_at": None},
    ],
}
with open("/tmp/ingress.json", "w") as handle:
    json.dump(document, handle)
with open("/tmp/ingress.expires", "w") as handle:
    handle.write(str(expires_at))
PY
lab_compose exec -T node_wan python3 /tmp/ingress.py "$PUBLIC_IP" || {
    lab_result "$SCENARIO" false "the policy draft could not be written"
    exit 1
}
expires_epoch="$(lab_compose exec -T node_wan cat /tmp/ingress.expires | tr -d '\r')"
pass_step "policy-draft"

# 5. Before the policy takes effect the public port is not reachable, and a
# source outside the allow list is refused once it is.
if public_refused node_wan "$WEB_PORT" && public_refused node_wan "$SRV_PORT"; then
    pass_step "closed-before-apply"
else
    fail_step "closed-before-apply" "a public port answered before the ingress existed"
fi

# 6. Apply the proposal: the listeners must open within five seconds.
proposal="$(lab_control_policy_propose /tmp/ingress.json 2>&1)"
proposal_id="$(printf '%s' "$proposal" | json_field id)"
if [ -z "$proposal_id" ]; then
    fail_step "proposal" "$(printf '%s' "$proposal" | tail -2 | tr '\n' ' ')"
else
    pass_step "proposal"
    applied=false
    apply_started=$(date +%s%3N)
    if lab_control_policy_apply "$proposal_id" "${lock_args[@]}" >/tmp/apply.out 2>&1; then
        applied=true
    fi
    body=""
    if [ "$applied" = true ]; then
        body="$(wait_public node_wan "$WEB_PORT")"
    fi
    opened_ms=$(( $(date +%s%3N) - apply_started ))
    if [ "$applied" != true ]; then
        fail_step "policy-apply" "$(lab_compose exec -T node_wan cat /tmp/apply.out 2>/dev/null | tail -2 | tr '\n' ' ')"
    elif [ -z "$body" ]; then
        fail_step "ingress-open-5s" "the public port never answered"
    elif [ "$opened_ms" -gt 5000 ]; then
        fail_step "ingress-open-5s" "took ${opened_ms}ms"
    else
        pass_step "ingress-open-${opened_ms}ms"
    fi
fi

# 7. The bytes travel end to end: the web service reports the gateway node as
# the peer behind the forwarded connection.
peer="$(printf '%s' "$body" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("peer",{}).get("name",""))' 2>/dev/null)"
if [ "$peer" = "gw" ]; then
    pass_step "data-through-ingress"
else
    fail_step "data-through-ingress" "peer=${peer:-none} body=${body:0:120}"
fi

# 8. The in-process gateway of latchet-server run --gateway serves its own entry.
body="$(wait_public node_wan "$SRV_PORT")"
peer="$(printf '%s' "$body" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("peer",{}).get("name",""))' 2>/dev/null)"
if [ "$peer" = "gateway" ]; then
    pass_step "server-gateway-ingress"
else
    fail_step "server-gateway-ingress" "peer=${peer:-none}"
fi

# 9. A source outside allow_cidrs is refused, and the refusal is a local security
# event carrying the public source address and the ingress name.
if public_refused node_d "$WEB_PORT"; then
    denied=false
    for _ in $(seq 1 20); do
        if lab_compose exec -T node_wan grep -qF '"result":"denied"' /tmp/node-sdk-node_wan.out 2>/dev/null; then
            denied=true
            break
        fi
        sleep 0.25
    done
    if [ "$denied" = true ]; then
        if lab_compose exec -T node_wan grep -qF "\"source\":\"${LAB_NET_WAN}.13:" /tmp/node-sdk-node_wan.out 2>/dev/null; then
            pass_step "cidr-denied"
        else
            fail_step "cidr-denied" "the event does not name the refused public source"
        fi
    else
        fail_step "cidr-denied" "no denied ingress event was recorded"
    fi
else
    fail_step "cidr-denied" "a source outside allow_cidrs was served"
fi

# 10. A target port that is not published is refused and reported to the control
# plane, where policy suggest can see it.
if public_refused node_wan "$DEAD_PORT"; then
    recorded=false
    for _ in $(seq 1 20); do
        if lab_compose exec -T node_wan grep -qF '"result":"not_published"' /tmp/node-sdk-node_wan.out 2>/dev/null; then
            recorded=true
            break
        fi
        sleep 0.25
    done
    if [ "$recorded" = true ]; then
        pass_step "unpublished-target-recorded"
    else
        fail_step "unpublished-target-recorded" "no not_published ingress event"
    fi
else
    fail_step "unpublished-target-recorded" "the unpublished port was served"
fi
# The gateway reports its allowed connections in the same batched stream the
# session layer uses, so the control plane can attribute traffic to the gateway
# node. The suggestion names the gateway as a source only when those events
# arrived.
sleep 7
suggest="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin policy suggest 2>&1)"
if printf '%s' "$suggest" | grep -qE '"node:gw"|"tag:gateway"' && printf '%s' "$suggest" | grep -q 'tcp:8000'; then
    pass_step "reported-to-control-plane"
else
    fail_step "reported-to-control-plane" "policy suggest does not show the gateway traffic"
fi

# 11. The expiring ingress closes within five seconds of expires_at.
while [ "$(date +%s)" -lt "$((expires_epoch - 2))" ]; do
    if ! public_body node_wan "$SHORT_PORT" >/dev/null; then
        fail_step "expiry" "the short ingress did not answer before expiry"
        break
    fi
    sleep 0.5
done
closed_at=""
while [ "$(date +%s)" -le "$((expires_epoch + 10))" ]; do
    if public_refused node_wan "$SHORT_PORT"; then
        closed_at=$(date +%s)
        break
    fi
    sleep 0.2
done
if [ -z "$closed_at" ]; then
    fail_step "expiry" "the listener stayed open past expires_at"
else
    late=$((closed_at - expires_epoch))
    if [ "$late" -lt 0 ]; then
        late=0
    fi
    if [ "$late" -le 5 ]; then
        pass_step "expiry-${late}s"
    else
        fail_step "expiry-5s" "closed ${late}s after expires_at"
    fi
fi
# The other entries are unaffected by the expiry.
if [ -n "$(public_body node_wan "$WEB_PORT")" ]; then
    pass_step "expiry-isolated"
else
    fail_step "expiry-isolated" "the lasting ingress stopped working"
fi

# 12. The gateway exposes nothing else: the target's own ports are not reachable
# on the public address, and another node gains no access from the ingress rule.
if public_refused node_wan 8000 && public_refused node_wan 9000 && public_refused node_wan 8001; then
    pass_step "no-other-public-port"
else
    fail_step "no-other-public-port" "a port without an ingress answered"
fi

# Each probe node signs its own name, so every invocation needs a distinct one:
# a locked network refuses a name a live node already holds instead of appending
# a suffix.
denied_dial="$(lab_compose exec -T node_b sh -c "LATCHET_JOIN=\$(cat /lab-secrets/probe.token) $DIAL --target web --port 8000 --name probe-denied" 2>&1)"
if printf '%s' "$denied_dial" | grep -q '"code":"policy_denied"'; then
    pass_step "ingress-does-not-widen-policy"
else
    fail_step "ingress-does-not-widen-policy" "$(printf '%s' "$denied_dial" | tail -2 | tr '\n' ' ')"
fi
unpublished_dial="$(lab_compose exec -T node_b sh -c "LATCHET_JOIN=\$(cat /lab-secrets/probe.token) $DIAL --target web --port 9000 --name probe-unpublished" 2>&1)"
if printf '%s' "$unpublished_dial" | grep -q '"code":"port_not_published"'; then
    pass_step "gateway-target-still-needs-publication"
else
    fail_step "gateway-target-still-needs-publication" "$(printf '%s' "$unpublished_dial" | tail -2 | tr '\n' ' ')"
fi
# In a locked network the name is part of the signed identity: a joining node
# cannot take a name a live node already holds (the unlocked path appends a
# suffix instead), and the request is refused with name_taken.
if [ "${LAB_LOCKED:-0}" = "1" ]; then
    duplicate="$(lab_compose exec -T node_b sh -c "LATCHET_JOIN=\$(cat /lab-secrets/probe.token) $DIAL --target web --port 8000 --name web" 2>&1)"
    if printf '%s' "$duplicate" | grep -q '"code":"name_taken"'; then
        pass_step "locked-name-taken"
    else
        fail_step "locked-name-taken" "$(printf '%s' "$duplicate" | tail -2 | tr '\n' ' ')"
    fi
fi

lab_result "$SCENARIO" "$ok" "$detail"
[ "$ok" = true ]
