#!/usr/bin/env bash
# sandbox-delegation restricted delegation: a delegating orchestrator, the child it mints, and
# every refusal and lifetime rule the milestone gate lists.
#
# The orchestrator and the sandbox are the programs of examples/agent-sandbox,
# so the gate's example and this scenario exercise the same code. The
# orchestrator container is an ordinary node: it has no administration socket,
# and every child token here was minted in-network through the control channel.
#
# Steps:
#   cli-no-mint, no-mcp-command       the CLI cannot mint and has no mcp subcommand
#   key-needs-confirmation            a delegable key needs the explicit flag
#   key-created                       the human-set scope reaches the server
#   orchestrator-up                   the delegating node joins and serves
#   refused-tag, refused-ttl, refused-limit
#                                     out-of-scope requests are refused by code
#   revoked-child-key, revoked-child-key-refused
#                                     an explicitly revoked unused child key fails to join
#   sandbox-up, sandbox-dialed        the minted token works end to end
#   sandbox-cannot-delegate           a child token may not delegate further
#   parent-child-view                 the admin view shows the relation and expiry
#   no-delegable-refused              a node without a delegable key cannot mint
#   child-removed-with-parent         removal propagates within five seconds
#   child-token-revoked               an unused child token dies with the parent
#
# Usage: lab/scenarios/sandbox-delegation.sh
# Requires the built example binaries: examples/agent-sandbox/build.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

LATCHET="$(lab_binary latchet)"
SERVER="$(lab_binary latchet-server)"
DATA="$LATCHET_LAB_DATA"
SCENARIO="sandbox-delegation"
EXAMPLE_BIN="$ROOT_DIR/target/vendor/x86_64-unknown-linux-musl/release"
EXAMPLE_IN_CONTAINER="/latchet-target/vendor/x86_64-unknown-linux-musl/release"
SECRETS="$LAB_SECRETS_DIR"
ORCHESTRATOR_TOKEN="$SECRETS/orchestrator.token"
PLAIN_TOKEN="$SECRETS/plain.token"
CHILD_TOKEN="$SECRETS/child.token"
REVOKED_TOKEN="$SECRETS/revoked.token"

ok=true
detail=""
fail_step() { detail="${detail}$1:FAIL($2);"; ok=false; }
pass_step() { detail="${detail}$1:ok;"; }

cleanup() {
    local service
    for service in node_a node_b node_c; do
        lab_compose exec -T "$service" sh -c \
            'pkill -9 -f "[a]gent-orchestrator" >/dev/null 2>&1; pkill -9 -f "[a]gent-sandbox" >/dev/null 2>&1; true' \
            >/dev/null 2>&1 || true
    done
    rm -f "$ORCHESTRATOR_TOKEN" "$PLAIN_TOKEN" "$CHILD_TOKEN" "$REVOKED_TOKEN"
}
trap cleanup EXIT

if [ ! -x "$EXAMPLE_BIN/agent-orchestrator" ] || [ ! -x "$EXAMPLE_BIN/agent-sandbox" ]; then
    echo "the example binaries are missing; run examples/agent-sandbox/build.sh first" >&2
    lab_result "$SCENARIO" false "missing-example-binaries"
    exit 1
fi

json_field() {
    python3 -c "import json,sys; print(json.load(sys.stdin).get('$1',''))" 2>/dev/null
}

node_list_json() {
    lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin node list 2>/dev/null
}

node_listed() {
    node_list_json | python3 -c "
import json, sys
try:
    nodes = json.load(sys.stdin).get('nodes', [])
except ValueError:
    print('no')
    raise SystemExit
print('yes' if any(node.get('name') == '$1' for node in nodes) else 'no')
" 2>/dev/null | tr -d '\r' | tail -1
}

wait_listed() {
    local name="$1" deadline=$((SECONDS + 90))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if [ "$(node_listed "$name")" = "yes" ]; then return 0; fi
        sleep 0.3
    done
    return 1
}

wait_text() {
    local service="$1" file="$2" pattern="$3" timeout="${4:-60}"
    lab_wait_for_text "$service" "$file" "$pattern" "$timeout"
}

wait_registered() {
    local service="$1" name="$2" deadline=$((SECONDS + 90))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if lab_compose exec -T "$service" "$LATCHET" --json --state-dir "/tmp/$name" status 2>/dev/null \
            | grep -q '"state": *"registered"'; then
            return 0
        fi
        sleep 0.5
    done
    return 1
}

mkdir -p "$SECRETS"

lab_reset
lab_network_init
lab_server_start || { lab_result "$SCENARIO" false "control-plane"; exit 1; }

# 1. The CLI offers no minting command, on any subcommand.
cli_help="$(lab_compose exec -T node_a "$LATCHET" --help 2>&1; lab_compose exec -T node_a "$LATCHET" up --help 2>&1)"
if printf '%s' "$cli_help" | grep -qi 'mint'; then
    fail_step "cli-no-mint" "$(printf '%s' "$cli_help" | grep -i mint | head -2 | tr '\n' ' ')"
else
    pass_step "cli-no-mint"
fi

# 2. The CLI has no `mcp` subcommand: there is no agent-protocol server to ask.
mcp_out="$(lab_compose exec -T node_a "$LATCHET" mcp 2>&1)"
mcp_rc=$?
if [ "$mcp_rc" -ne 0 ] && printf '%s' "$mcp_out" | grep -qi 'unrecognized subcommand'; then
    pass_step "no-mcp-command"
else
    fail_step "no-mcp-command" "rc=$mcp_rc $(printf '%s' "$mcp_out" | head -c 300 | tr '\n' ' ')"
fi

# 3. A delegable key cannot be created non-interactively without the flag.
refused="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin key create \
    --tags orchestrator --reusable --ttl 1h \
    --delegable-tags agent --delegable-max-ttl 10m --delegable-max-children 2 2>&1)"
if [ "$(printf '%s' "$refused" | json_field code)" = "confirmation_required" ]; then
    pass_step "key-needs-confirmation"
else
    fail_step "key-needs-confirmation" "$(printf '%s' "$refused" | head -c 400 | tr '\n' ' ')"
fi

created="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin key create \
    --tags orchestrator --reusable --ttl 1h \
    --delegable-tags agent --delegable-max-ttl 10m --delegable-max-children 2 \
    --yes-delegable 2>&1)"
orchestrator_token="$(printf '%s' "$created" | json_field token)"
scope="$(printf '%s' "$created" | python3 -c "
import json, sys
scope = json.load(sys.stdin).get('delegable') or {}
print(scope.get('max_ttl'), scope.get('max_children'), ','.join(scope.get('tags', [])))
" 2>/dev/null)"
if [ -n "$orchestrator_token" ] && [ "$scope" = "600 2 agent" ]; then
    pass_step "key-created"
else
    fail_step "key-created" "scope=${scope:-none} created=$(printf '%s' "$created" | head -c 300 | tr '\n' ' ')"
fi
umask 077
printf '%s' "$orchestrator_token" > "$ORCHESTRATOR_TOKEN"

plain="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin key create --tags plain --reusable 2>&1)"
plain_token="$(printf '%s' "$plain" | json_field token)"
[ -n "$plain_token" ] || fail_step "plain-key" "$(printf '%s' "$plain" | head -c 300)"
printf '%s' "$plain_token" > "$PLAIN_TOKEN"

# 4. The orchestrator joins with the delegable key, mints, revokes an unused key, and serves.
lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/orchestrator.token) $EXAMPLE_IN_CONTAINER/agent-orchestrator --state /tmp/orchestrator --token-out /lab-secrets/child.token --revoked-token-out /lab-secrets/revoked.token --port 9000 --tag agent --ttl 300 >/tmp/orchestrator.out 2>/tmp/orchestrator.log"
if wait_listed orchestrator && wait_text node_a /tmp/orchestrator.out '"step":"ready"' 90; then
    pass_step "orchestrator-up"
else
    lab_compose exec -T node_a cat /tmp/orchestrator.out >&2 2>/dev/null || true
    lab_compose exec -T node_a tail -20 /tmp/orchestrator.log >&2 2>/dev/null || true
    fail_step "orchestrator-up" "the orchestrator did not mint and serve"
fi

for step in refused-tag refused-ttl refused-limit revoked-child-key; do
    if lab_compose exec -T node_a grep "\"step\":\"$step\"" /tmp/orchestrator.out 2>/dev/null | grep -q '"ok":true'; then
        pass_step "orchestrator-$step"
    else
        fail_step "$step" "$(lab_compose exec -T node_a cat /tmp/orchestrator.out 2>/dev/null | head -c 400 | tr '\n' ' ')"
    fi
done

# 4b. The explicitly revoked unused child key cannot join even while the parent is alive.
[ -s "$REVOKED_TOKEN" ] || fail_step "revoked-child-key-refused" "the orchestrator wrote no revoked child token"
lab_exec_detached node_c sh -c "LATCHET_JOIN=\$(cat /lab-secrets/revoked.token) $EXAMPLE_IN_CONTAINER/agent-sandbox --orchestrator orchestrator --port 9000 --name sandbox-revoked >/tmp/revoked.out 2>/tmp/revoked.log"
deadline=$((SECONDS + 60))
while [ "$SECONDS" -lt "$deadline" ]; do
    if lab_compose exec -T node_c grep -q '"step":"error"' /tmp/revoked.out 2>/dev/null; then break; fi
    sleep 0.3
done
if lab_compose exec -T node_c grep '"step":"error"' /tmp/revoked.out 2>/dev/null | grep -q 'join_secret_revoked'; then
    pass_step "revoked-child-key-refused"
else
    fail_step "revoked-child-key-refused" "$(lab_compose exec -T node_c cat /tmp/revoked.out 2>/dev/null | head -c 400 | tr '\n' ' ')"
fi

# 5. The sandbox joins with the minted token and reaches the orchestrator.
deadline=$((SECONDS + 20))
while [ "$SECONDS" -lt "$deadline" ] && [ ! -s "$CHILD_TOKEN" ]; do sleep 0.2; done
[ -s "$CHILD_TOKEN" ] || fail_step "sandbox-up" "the orchestrator wrote no child token"
lab_exec_detached node_b sh -c "LATCHET_JOIN=\$(cat /lab-secrets/child.token) $EXAMPLE_IN_CONTAINER/agent-sandbox --orchestrator orchestrator --port 9000 --name sandbox-1 >/tmp/sandbox.out 2>/tmp/sandbox.log"
if wait_listed sandbox-1 && wait_text node_b /tmp/sandbox.out '"step":"dialed"' 90; then
    pass_step "sandbox-up"
else
    lab_compose exec -T node_b cat /tmp/sandbox.out >&2 2>/dev/null || true
    fail_step "sandbox-up" "the sandbox did not join or dial"
fi
if lab_compose exec -T node_b grep '"step":"dialed"' /tmp/sandbox.out 2>/dev/null | grep -q '"ok":true'; then
    pass_step "sandbox-dialed"
else
    fail_step "sandbox-dialed" "the sandbox did not get the orchestrator's reply"
fi
if lab_compose exec -T node_b grep '"step":"refused-redelegate"' /tmp/sandbox.out 2>/dev/null | grep -q '"ok":true'; then
    pass_step "sandbox-cannot-delegate"
else
    fail_step "sandbox-cannot-delegate" "a child token delegated further"
fi

# 6. The administration view carries the relation, the ephemerality and the
# expiry rule.
if node_list_json | python3 -c "
import json, sys
rows = json.load(sys.stdin).get('nodes', [])
parent = next((row for row in rows if row.get('name') == 'orchestrator'), None)
child = next((row for row in rows if row.get('name') == 'sandbox-1'), None)
assert parent is not None and child is not None, 'a node is missing'
assert child.get('parent') == 'orchestrator', child.get('parent')
assert parent.get('children') == ['sandbox-1'], parent.get('children')
assert isinstance(parent.get('delegable'), dict), parent.get('delegable')
assert child.get('ephemeral') is True, 'the child must be ephemeral'
assert isinstance(parent.get('expires_at'), int) and isinstance(child.get('expires_at'), int)
assert child['expires_at'] <= parent['expires_at'], (child['expires_at'], parent['expires_at'])
" 2>/dev/null; then
    pass_step "parent-child-view"
else
    fail_step "parent-child-view" "$(node_list_json | head -c 600 | tr '\n' ' ')"
fi

# 7. A node without a delegable key cannot mint. The example program reports the
# refusal as an error step and exits; the first request it makes is out of scope.
lab_exec_detached node_c sh -c "LATCHET_JOIN=\$(cat /lab-secrets/plain.token) $EXAMPLE_IN_CONTAINER/agent-orchestrator --state /tmp/plain --token-out /tmp/plain-child.token --port 9001 --tag agent --ttl 300 >/tmp/plain.out 2>/tmp/plain.log"
deadline=$((SECONDS + 60))
while [ "$SECONDS" -lt "$deadline" ]; do
    if lab_compose exec -T node_c grep -q '"step":"error"' /tmp/plain.out 2>/dev/null; then break; fi
    sleep 0.3
done
if lab_compose exec -T node_c grep '"step":"error"' /tmp/plain.out 2>/dev/null | grep -q 'delegation_denied'; then
    pass_step "no-delegable-refused"
else
    fail_step "no-delegable-refused" "$(lab_compose exec -T node_c cat /tmp/plain.out 2>/dev/null | head -c 400 | tr '\n' ' ')"
fi

# 8. Removing the parent removes the child within five seconds.
start_ms=$(( $(date +%s%N) / 1000000 ))
if ! lab_compose exec -T node_wan "$SERVER" --data "$DATA" admin node remove orchestrator >/dev/null 2>&1; then
    fail_step "child-removed-with-parent" "the orchestrator was not removed"
else
    gone=false
    deadline=$((SECONDS + 6))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if [ "$(node_listed sandbox-1)" = "no" ]; then gone=true; break; fi
        sleep 0.2
    done
    elapsed_ms=$(( ($(date +%s%N) / 1000000) - start_ms ))
    if [ "$gone" = true ] && [ "$elapsed_ms" -le 5000 ]; then
        pass_step "child-removed-with-parent"
        detail="${detail}child-removed-in:${elapsed_ms}ms;"
    else
        fail_step "child-removed-with-parent" "gone=$gone elapsed_ms=$elapsed_ms"
    fi
fi

# 9. The unused part of the child token is dead too: a new node that presents it
# is refused with join_secret_revoked instead of joining back into the network.
lab_exec_detached node_c sh -c "LATCHET_JOIN=\$(cat /lab-secrets/child.token) $EXAMPLE_IN_CONTAINER/agent-sandbox --orchestrator orchestrator --port 9000 --name sandbox-2 >/tmp/late.out 2>/tmp/late.log"
deadline=$((SECONDS + 60))
while [ "$SECONDS" -lt "$deadline" ]; do
    if lab_compose exec -T node_c grep -q '"step":"error"' /tmp/late.out 2>/dev/null; then break; fi
    sleep 0.3
done
if lab_compose exec -T node_c grep '"step":"error"' /tmp/late.out 2>/dev/null | grep -q 'join_secret_revoked'; then
    pass_step "child-token-revoked"
else
    fail_step "child-token-revoked" "$(lab_compose exec -T node_c cat /tmp/late.out 2>/dev/null | head -c 400 | tr '\n' ' ')"
fi

if [ "$ok" = true ]; then
    lab_result "$SCENARIO" true "$detail"
else
    lab_result "$SCENARIO" false "$detail"
fi
[ "$ok" = true ]
