#!/usr/bin/env bash
# sdk-services: the SDK service surface against a real control plane and relay.
# Exercises expose, forward, the loopback proxy (HTTP CONNECT and
# SOCKS5), whois, UDP echo, the connection event stream, the reported events
# that feed policy suggest, the 5 s enforcement deadline and ephemeral node
# removal. Usage: lab/scenarios/sdk-services.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

TARGET_DIR="/latchet-target/x86_64-unknown-linux-gnu/release"
SERVER="$TARGET_DIR/latchet-server"
SDK="$TARGET_DIR/node-sdk"
DIAL="$TARGET_DIR/node-dial"
WAITNODE="$TARGET_DIR/node-wait"
DATA="$LATCHET_LAB_DATA"
SCENARIO="sdk-services"

detail=""
ok=true

fail_step() {
    detail="${detail}$1:FAIL($2);"
    ok=false
}

pass_step() {
    detail="${detail}$1:ok;"
}

# The JSON field of the first line with the given event in a file inside SERVICE.
event_field() {
    local service="$1" file="$2" event="$3" field="$4"
    lab_compose exec -T "$service" python3 -c "
import json
for line in open('$file'):
    line = line.strip()
    if not line.startswith('{'):
        continue
    try:
        row = json.loads(line)
    except ValueError:
        continue
    if row.get('event') == '$event':
        print(row.get('$field', ''))
        break
" 2>/dev/null | tr -d '\r' | head -1
}

# The peer name an exposed HTTP service reported for the last request.
peer_name_from_body() {
    printf '%s' "$1" | python3 -c 'import json,sys; row=json.load(sys.stdin); print(row["peer"].get("name",""))' 2>/dev/null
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
" | tr -d '
' | tail -1
}

cleanup() {
    local service
    for service in node_wan node_a node_b node_b2 node_d node_e; do
        lab_stop_helpers "$service"
        # The shared helper list covers the older harness binaries; this
        # scenario adds node-sdk and must not leave it behind.
        lab_compose exec -T "$service" pkill -9 -f '[n]ode-sdk' >/dev/null 2>&1 || true
    done
}
trap cleanup EXIT

lab_reset
for service in node_wan node_a node_b node_b2 node_d node_e; do
    lab_compose exec -T "$service" rm -rf /tmp/stream.out /tmp/stream.exit /tmp/*.out /tmp/*.log /tmp/deny.json >/dev/null 2>&1 || true
done

# 1. Control plane with the embedded relay.
if ! lab_network_init; then
    lab_result "$SCENARIO" false "server init failed"
    exit 1
fi
if ! lab_server_start; then
    lab_result "$SCENARIO" false "the control plane did not start"
    exit 1
fi
if ! lab_wait_for_text node_wan /tmp/server.log "embedded relay listening" 60; then
    lab_result "$SCENARIO" false "the embedded relay did not start"
    exit 1
fi
pass_step "control-plane"

# 2. Node A publishes its local HTTP server as overlay port 80.
lab_node_start node_a node-sdk api --mode expose --port 80 --local 8000
if ! lab_wait_for_text node_a /tmp/node-sdk-node_a.out "expose-ready" 30; then
    lab_result "$SCENARIO" false "the exposed service did not start"
    exit 1
fi
pass_step "expose"

# 3. Node B forwards a local port to the exposed service.
lab_node_start node_b node-sdk client --mode forward --listen 127.0.0.1:15432 --target api --port 80
if ! lab_wait_for_text node_b /tmp/node-sdk-node_b.out "forward-ready" 30; then
    lab_result "$SCENARIO" false "the forward listener did not start"
    exit 1
fi
pass_step "forward"

body="$(lab_compose exec -T node_b curl -s -m 20 http://127.0.0.1:15432/ | tr -d '\r')"
peer="$(peer_name_from_body "$body")"
if [ "$peer" = "client" ]; then
    pass_step "curl-through-forward"
    pass_step "whois-forward"
else
    fail_step "curl-through-forward" "peer=${peer:-none} body=${body:0:120}"
fi

# 4. The loopback proxy: HTTP CONNECT and SOCKS5 with the token, and refusal
# without it.
lab_node_start node_b2 node-sdk proxy --mode proxy --name proxy
if ! lab_wait_for_text node_b2 /tmp/node-sdk-node_b2.out "proxy-ready" 30; then
    lab_result "$SCENARIO" false "the proxy did not start"
    exit 1
fi
proxy_http="$(event_field node_b2 /tmp/node-sdk-node_b2.out proxy-ready http)"
proxy_socks="$(event_field node_b2 /tmp/node-sdk-node_b2.out proxy-ready socks5)"
proxy_port="${proxy_http##*:}"
if [ -z "$proxy_http" ] || [ -z "$proxy_socks" ] || [ -z "$proxy_port" ]; then
    fail_step "proxy-url" "missing"
else
    pass_step "proxy-url"
fi

body="$(lab_compose exec -T node_b2 curl -s -m 20 --proxytunnel -x "$proxy_http" http://api:80/ | tr -d '\r')"
peer="$(peer_name_from_body "$body")"
if [ "$peer" = "proxy" ]; then
    pass_step "curl-http-connect"
else
    fail_step "curl-http-connect" "peer=${peer:-none}"
fi

body="$(lab_compose exec -T node_b2 curl -s -m 20 -x "$proxy_socks" http://api:80/ | tr -d '\r')"
peer="$(peer_name_from_body "$body")"
if [ "$peer" = "proxy" ]; then
    pass_step "curl-socks5"
else
    fail_step "curl-socks5" "peer=${peer:-none}"
fi

if lab_compose exec -T node_b2 curl -s -m 10 --proxytunnel -x "http://127.0.0.1:$proxy_port" http://api:80/ >/dev/null 2>&1; then
    fail_step "proxy-token" "the proxy accepted a connection without the token"
else
    pass_step "proxy-token"
fi

# 5. UDP echo through a published UDP port.
lab_node_start node_d node-sdk udp --mode udp-echo --port 9000
if ! lab_wait_for_text node_d /tmp/node-sdk-node_d.out "udp-ready" 30; then
    fail_step "udp-echo" "the UDP listener did not start"
else
    udp="$(lab_compose exec -T node_b sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $SDK --mode udp-client --target udp --port 9000 --name udpclient" 2>&1)"
    if printf '%s' "$udp" | grep -q '"match":true'; then
        pass_step "udp-echo"
    else
        fail_step "udp-echo" "$(printf '%s' "$udp" | tail -2 | tr '\n' ' ')"
    fi
fi

# A service socket can close in the same poll that sent its only datagram.
suffix="$(sed -n 's/^pub const DOMAIN_SUFFIX: &str = "\(.*\)";/\1/p' "$ROOT_DIR/crates/latchet-proto/src/naming.rs")"
if ! lab_compose exec -T node_wan "$SERVER" --data "$DATA" admin name add "echo.$suffix" --node udp >/dev/null; then
    fail_step "udp-service" "could not publish echo"
elif ! drops="$(lab_compose exec -T node_b sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $(lab_binary node-udp-service)" 2>&1)"; then
    fail_step "udp-service" "$(printf '%s' "$drops" | tail -6 | tr '\n' ' ')"
elif ! lab_compose exec -T node_d grep -q '"bytes":8,.*"peer":"oneshot"' /tmp/node-sdk-node_d.out; then
    fail_step "udp-service" "missing one-shot datagram, $drops"
else
    pass_step "udp-service"
fi

# 6. A dial to a port the destination does not publish has its own code.
unpublished="$(lab_compose exec -T node_b sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $DIAL --target api --port 9999 --name probe" 2>&1)"
if printf '%s' "$unpublished" | grep -q '"code":"port_not_published"'; then
    pass_step "unpublished-port-code"
else
    fail_step "unpublished-port-code" "$(printf '%s' "$unpublished" | tail -2 | tr '\n' ' ')"
fi

# 7. The event stream carries connection events, including refused ones.
lab_node_start node_e node-sdk observer --mode events --seconds 15 --target api --port 9999
sleep 8
events="$(lab_compose exec -T node_e cat /tmp/node-sdk-node_e.out 2>/dev/null)"
if printf '%s' "$events" | grep -q '"event":"connection"' && printf '%s' "$events" | grep -q '"result":"not_published"'; then
    pass_step "event-stream"
else
    fail_step "event-stream" "no connection event with result not_published"
fi

# 8. An open stream is cut within 5 s after a policy change revokes it.
lab_exec_detached node_b sh -c "curl -s --no-buffer -m 60 -o /tmp/stream.out http://127.0.0.1:15432/stream; echo \$? > /tmp/stream.exit"
flowing=false
for _ in $(seq 1 40); do
    size="$(lab_compose exec -T node_b sh -c "wc -c < /tmp/stream.out 2>/dev/null || echo 0" | tr -d ' \r')"
    if [ "${size:-0}" -gt 20000 ]; then
        flowing=true
        break
    fi
    sleep 0.25
done
if [ "$flowing" = true ]; then
    pass_step "stream-flowing"
else
    fail_step "stream-flowing" "the stream carried no data"
fi

# The rule keeps every node pair related, so the network map still lists peers
# and a denied dial reports the policy code instead of an unknown peer; only
# tcp:80 loses its permission.
lab_compose exec -T node_wan python3 -c "import json; json.dump({'rules': [{'src': ['*'], 'dst': ['*'], 'ports': ['tcp:1-79', 'tcp:81-65535', 'udp:1-65535']}], 'tests': [{'src': 'node:client', 'dst': 'node:api', 'port': 'tcp:80', 'expect': 'deny'}, {'src': 'node:client', 'dst': 'node:api', 'port': 'tcp:8080', 'expect': 'allow'}], 'endpoints': []}, open('/tmp/deny.json', 'w'))"
proposal="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin policy propose /tmp/deny.json 2>&1)"
proposal_id="$(printf '%s' "$proposal" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])' 2>/dev/null)"
if [ -z "$proposal_id" ]; then
    fail_step "policy-proposal" "$(printf '%s' "$proposal" | tail -2 | tr '\n' ' ')"
else
    pass_step "policy-proposal"
    start_ms="$(lab_compose exec -T node_b date +%s%3N | tr -d ' \r')"
    lab_compose exec -T node_wan "$SERVER" --data "$DATA" admin policy apply "$proposal_id" --yes-i-reviewed "$proposal_id" >/dev/null 2>&1
    applied=$?
    cut=false
    for _ in $(seq 1 30); do
        if lab_check node_b test -f /tmp/stream.exit; then
            cut=true
            break
        fi
        sleep 0.2
    done
    end_ms="$(lab_compose exec -T node_b date +%s%3N | tr -d ' \r')"
    if [ "$applied" -ne 0 ]; then
        fail_step "policy-apply" "the server refused the apply"
    elif [ "$cut" != true ]; then
        fail_step "enforcement-5s" "the stream survived past the deadline"
    else
        elapsed=$((end_ms - start_ms))
        if [ "$elapsed" -le 5000 ]; then
            pass_step "enforcement-${elapsed}ms"
        else
            fail_step "enforcement-5s" "took ${elapsed}ms"
        fi
    fi
fi

# 9. The same access is now refused by the policy, with its own code.
denied="$(lab_compose exec -T node_b sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $DIAL --target api --port 80 --name probe2" 2>&1)"
if printf '%s' "$denied" | grep -q '"code":"policy_denied"'; then
    pass_step "policy-denied-code"
else
    fail_step "policy-denied-code" "$(printf '%s' "$denied" | tail -2 | tr '\n' ' ')"
fi

# 10. Reported events reach the server and produce a policy suggestion.
sleep 7
suggest="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin policy suggest 2>&1)"
if printf '%s' "$suggest" | grep -q "tcp:80"; then
    pass_step "policy-suggest"
else
    fail_step "policy-suggest" "the suggestion does not mention the observed port"
fi

# 11. A node admitted by an ephemeral join key writes nothing, disappears
# within the minute after an abrupt exit, and immediately after a logout.
state_files_in() {
    lab_compose exec -T "$1" sh -c "find / -xdev \( -name node.key -o -name state.json \) 2>/dev/null | grep -v '^/latchet-target' || true" | tr -d '\r'
}

# Whether the last status line of the watcher lists the given peer name.
watcher_lists() {
    lab_compose exec -T node_e python3 -c "
import json
last = None
for line in open('/tmp/node-wait-node_e.out'):
    line = line.strip()
    if not line.startswith('{'):
        continue
    try:
        row = json.loads(line)
    except ValueError:
        continue
    last = row
names = [peer.get('name') for peer in (last or {}).get('peers', [])]
print('yes' if '$1' in names else 'no')
" 2>/dev/null | tr -d '\r' | tail -1
}

lab_node_start node_e node-wait watcher --interval-ms 500 --seconds 200
if ! lab_wait_for_text node_e /tmp/node-wait-node_e.out '"event":"joined"' 30; then
    fail_step "ephemeral-removed" "the watcher did not join"
else
    key_out="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin key create --ephemeral --reusable --ttl 1h 2>&1)"
    ephemeral_token="$(printf '%s' "$key_out" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])' 2>/dev/null)"
    if [ -z "$ephemeral_token" ]; then
        fail_step "ephemeral-key" "no join key from the server"
    else
        pass_step "ephemeral-key"
        lab_exec_detached node_a sh -c "LATCHET_JOIN='$ephemeral_token' $WAITNODE --name eph --interval-ms 500 --seconds 300 >/tmp/eph.out 2>/tmp/eph.log"
        listed=false
        for _ in $(seq 1 40); do
            if [ "$(watcher_lists eph)" = "yes" ]; then
                listed=true
                break
            fi
            sleep 0.5
        done
        if [ "$listed" = true ]; then
            pass_step "ephemeral-visible"
            if [ "$(admin_lists_node eph)" = "yes" ]; then
                pass_step "ephemeral-in-admin-list"
            else
                fail_step "ephemeral-in-admin-list" "the server never listed the ephemeral node"
            fi
            left_ms="$(lab_compose exec -T node_e date +%s%3N | tr -d ' \r')"
            # An abrupt exit: no logout, only the dropped control connection.
            lab_compose exec -T node_a pkill -9 -f '[n]ode-wait' >/dev/null 2>&1 || true
            gone=false
            for _ in $(seq 1 120); do
                if [ "$(watcher_lists eph)" = "no" ]; then
                    gone=true
                    break
                fi
                sleep 0.5
            done
            end_ms="$(lab_compose exec -T node_e date +%s%3N | tr -d ' \r')"
            elapsed=$(( (end_ms - left_ms) / 1000 ))
            if [ "$gone" = true ] && [ "$elapsed" -le 65 ]; then
                pass_step "ephemeral-removed-${elapsed}s"
            else
                fail_step "ephemeral-removed" "elapsed=${elapsed}s gone=$gone"
            fi
            admin_gone=false
            for _ in $(seq 1 20); do
                if [ "$(admin_lists_node eph)" = "no" ]; then
                    admin_gone=true
                    break
                fi
                sleep 0.5
            done
            if [ "$admin_gone" = true ]; then
                pass_step "ephemeral-removed-from-admin-list"
            else
                fail_step "ephemeral-removed-from-admin-list" "the server still lists the ephemeral node"
            fi
        else
            fail_step "ephemeral-visible" "the watcher never saw the ephemeral node"
        fi

        # A node that logs out is gone at once, without waiting for the grace.
        lab_exec_detached node_a sh -c "LATCHET_JOIN='$ephemeral_token' $WAITNODE --name eph2 --interval-ms 500 --seconds 5 >/tmp/eph2.out 2>/tmp/eph2.log"
        listed=false
        for _ in $(seq 1 40); do
            if [ "$(watcher_lists eph2)" = "yes" ]; then
                listed=true
                break
            fi
            sleep 0.5
        done
        if [ "$listed" = true ]; then
            pass_step "logout-visible"
            for _ in $(seq 1 40); do
                if ! lab_compose exec -T node_a pgrep -f '[n]ode-wait' >/dev/null 2>&1; then
                    break
                fi
                sleep 0.5
            done
            logout_ms="$(lab_compose exec -T node_e date +%s%3N | tr -d ' \r')"
            gone=false
            for _ in $(seq 1 20); do
                if [ "$(watcher_lists eph2)" = "no" ]; then
                    gone=true
                    break
                fi
                sleep 0.5
            done
            logout_end_ms="$(lab_compose exec -T node_e date +%s%3N | tr -d ' \r')"
            logout_elapsed=$(( (logout_end_ms - logout_ms) / 1000 ))
            if [ "$gone" = true ] && [ "$logout_elapsed" -le 5 ]; then
                pass_step "logout-removed-${logout_elapsed}s"
            else
                fail_step "logout-removed" "elapsed=${logout_elapsed}s gone=$gone"
            fi
        else
            fail_step "logout-visible" "the watcher never saw the logging out node"
        fi
    fi
fi

leaked="$(state_files_in node_a)$(state_files_in node_e)"
if [ -z "$leaked" ]; then
    pass_step "ephemeral-no-files"
else
    fail_step "ephemeral-no-files" "$leaked"
fi

lab_result "$SCENARIO" "$ok" "$detail"
[ "$ok" = true ]
