#!/usr/bin/env bash
# The agent sandbox example, end to end.
#
# An orchestrator node joins the network with a delegable join key, mints a
# narrow, short lived token for one sandbox through the control channel and
# serves a port. The sandbox joins with that token, cannot delegate further and
# reaches the orchestrator. Removing the orchestrator then removes the sandbox
# within the five seconds the specification allows peers to drop it.
#
# The orchestrator container never mounts the data directory, so it has no
# administration socket: every child token in this run was minted in-network.
#
# Requirements (all local; nothing is pulled):
#   lab/build-image.sh
#   lab/build-binaries.sh
#   examples/agent-sandbox/build.sh
#
# Usage: examples/agent-sandbox/verify.sh
set -uo pipefail

ROOT="$(cd "$(dirname "$0")/../.." && pwd)"
IMAGE="${LATCHET_LAB_IMAGE:-latchet-lab:local}"
BIN_DIR="${LATCHET_BIN_DIR:-$ROOT/target/x86_64-unknown-linux-gnu/release}"
EXAMPLE_BIN="${LATCHET_EXAMPLE_BIN:-$ROOT/target/vendor/x86_64-unknown-linux-musl/release}"
CTRL_NET="latchet-lab-agent-sandbox-ctrl"
SERVER=latchet-lab-agent-sandbox-server
ORCHESTRATOR=latchet-lab-agent-sandbox-orchestrator
SANDBOX=latchet-lab-agent-sandbox-sandbox
TARGET_IN_CONTAINER=/latchet-target/x86_64-unknown-linux-gnu/release
SERVER_BIN="$TARGET_IN_CONTAINER/latchet-server"

pass() { echo "  ok   $1"; }
fatal() { echo "FAIL: $1" >&2; exit 1; }

cleanup() {
    docker rm -f "$SERVER" "$ORCHESTRATOR" "$SANDBOX" >/dev/null 2>&1 || true
    docker network rm "$CTRL_NET" >/dev/null 2>&1 || true
}
# KEEP=1 keeps the containers for debugging after a failure.
trap 'if [ "${KEEP:-0}" != "1" ]; then cleanup; fi' EXIT

command -v docker >/dev/null || fatal "docker is not installed"
docker image inspect "$IMAGE" >/dev/null 2>&1 || fatal "the lab image $IMAGE is missing; run lab/build-image.sh"
[ -x "$BIN_DIR/latchet" ] && [ -x "$BIN_DIR/latchet-server" ] || fatal "the static binaries are missing in $BIN_DIR; run lab/build-binaries.sh"
[ -x "$EXAMPLE_BIN/agent-orchestrator" ] && [ -x "$EXAMPLE_BIN/agent-sandbox" ] \
    || fatal "the example programs are missing; run examples/agent-sandbox/build.sh"

json_field() {
    python3 -c "import json,sys; print(json.load(sys.stdin).get('$1',''))" 2>/dev/null
}

node_list_json() {
    docker exec "$SERVER" "$SERVER_BIN" --json --data /tmp/srv admin node list 2>/dev/null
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
    local name="$1" deadline=$((SECONDS + 60))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if [ "$(node_listed "$name")" = "yes" ]; then return 0; fi
        sleep 0.3
    done
    return 1
}

wait_step() {
    local container="$1" file="$2" step="$3" deadline=$((SECONDS + 90))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if docker exec "$container" grep -q "\"step\":\"$step\"" "$file" 2>/dev/null; then return 0; fi
        sleep 0.2
    done
    return 1
}

# 1. A control plane on its own network.
docker network create --subnet 10.99.1.0/24 "$CTRL_NET" >/dev/null || fatal "the control network was not created"
docker run -d --name "$SERVER" --network "$CTRL_NET" --ip 10.99.1.2 \
    -v "$BIN_DIR":/latchet-target/x86_64-unknown-linux-gnu/release:ro \
    "$IMAGE" sleep infinity >/dev/null || fatal "the server container did not start"
init="$(docker exec "$SERVER" "$SERVER_BIN" --json --data /tmp/srv init --listen 0.0.0.0:7300 --advertise 10.99.1.2)"
root_token="$(printf '%s' "$init" | json_field join_token)"
[ -n "$root_token" ] || fatal "the control plane did not initialise: $init"
docker exec -d "$SERVER" sh -c "$SERVER_BIN --data /tmp/srv run >/tmp/server.out 2>/tmp/server.log"
deadline=$((SECONDS + 60))
while [ "$SECONDS" -lt "$deadline" ]; do
    if docker exec "$SERVER" test -S /tmp/srv/admin.sock 2>/dev/null; then break; fi
    sleep 0.5
done
docker exec "$SERVER" test -S /tmp/srv/admin.sock || fatal "the control plane did not start"
pass "control-plane"

# 2. A delegable key cannot be created non-interactively without the explicit
# confirmation flag; the refusal must be a protocol error, not a silent no-op.
refused="$(docker exec "$SERVER" "$SERVER_BIN" --json --data /tmp/srv admin key create \
    --tags orchestrator --reusable --ttl 1h \
    --delegable-tags agent --delegable-max-ttl 10m --delegable-max-children 2 2>&1)"
code="$(printf '%s' "$refused" | json_field code)"
[ "$code" = "confirmation_required" ] || fatal "a delegable key was created without a confirmation: $refused"
pass "delegable-key-needs-confirmation"

created="$(docker exec "$SERVER" "$SERVER_BIN" --json --data /tmp/srv admin key create \
    --tags orchestrator --reusable --ttl 1h \
    --delegable-tags agent --delegable-max-ttl 10m --delegable-max-children 2 \
    --yes-delegable)"
orchestrator_token="$(printf '%s' "$created" | json_field token)"
delegable_ttl="$(printf '%s' "$created" | python3 -c "
import json, sys
print(json.load(sys.stdin)['delegable']['max_ttl'])
" 2>/dev/null)"
[ -n "$orchestrator_token" ] || fatal "the delegable key was not created: $created"
[ "$delegable_ttl" = "600" ] || fatal "the key does not carry the requested delegation scope: $created"
pass "delegable-key"

# 3. The orchestrator: joins with the delegable key, mints, then serves.
docker run -d --name "$ORCHESTRATOR" --network "$CTRL_NET" \
    -v "$EXAMPLE_BIN":/example:ro \
    "$IMAGE" sleep infinity >/dev/null || fatal "the orchestrator container did not start"
docker exec -i "$ORCHESTRATOR" sh -c 'umask 077; mkdir -p /tmp/secrets; cat > /tmp/secrets/join.token' <<<"$orchestrator_token"
docker exec -d "$ORCHESTRATOR" sh -c "LATCHET_JOIN=\$(cat /tmp/secrets/join.token) /example/agent-orchestrator --state /tmp/orchestrator --token-out /tmp/secrets/child.token --port 9000 --tag agent --ttl 300 >/tmp/orchestrator.out 2>/tmp/orchestrator.log"
wait_listed orchestrator || fatal "the orchestrator did not register (see /tmp/orchestrator.log in $ORCHESTRATOR)"
wait_step "$ORCHESTRATOR" /tmp/orchestrator.out ready || {
    docker exec "$ORCHESTRATOR" cat /tmp/orchestrator.out >&2 2>/dev/null || true
    fatal "the orchestrator did not mint and start serving"
}
pass "orchestrator-minted"

# The refusals the orchestrator performed are part of the evidence: a tag
# outside the scope, a lifetime above the limit and the third child token.
for step in refused-tag refused-ttl refused-limit; do
    if docker exec "$ORCHESTRATOR" grep "\"step\":\"$step\"" /tmp/orchestrator.out | grep -q '"ok":true'; then
        pass "orchestrator-$step"
    else
        docker exec "$ORCHESTRATOR" cat /tmp/orchestrator.out >&2 2>/dev/null || true
        fatal "the orchestrator did not get the expected $step refusal"
    fi
done

# 4. The sandbox joins with the minted token and reaches the orchestrator.
child_token="$(docker exec "$ORCHESTRATOR" cat /tmp/secrets/child.token)"
[ -n "$child_token" ] || fatal "the orchestrator wrote no child token"
docker run -d --name "$SANDBOX" --network "$CTRL_NET" \
    -v "$EXAMPLE_BIN":/example:ro \
    "$IMAGE" sleep infinity >/dev/null || fatal "the sandbox container did not start"
docker exec -i "$SANDBOX" sh -c 'umask 077; mkdir -p /tmp/secrets; cat > /tmp/secrets/join.token' <<<"$child_token"
docker exec -d "$SANDBOX" sh -c "LATCHET_JOIN=\$(cat /tmp/secrets/join.token) /example/agent-sandbox --orchestrator orchestrator --port 9000 --name sandbox-1 >/tmp/sandbox.out 2>/tmp/sandbox.log"
wait_listed sandbox-1 || fatal "the sandbox did not register with the minted token (see /tmp/sandbox.log in $SANDBOX)"
wait_step "$SANDBOX" /tmp/sandbox.out dialed || {
    docker exec "$SANDBOX" cat /tmp/sandbox.out >&2 2>/dev/null || true
    fatal "the sandbox did not reach the orchestrator"
}
if docker exec "$SANDBOX" grep '"step":"dialed"' /tmp/sandbox.out | grep -q '"ok":true'; then
    pass "sandbox-dialed"
else
    fatal "the sandbox did not get the expected reply"
fi
if docker exec "$SANDBOX" grep '"step":"refused-redelegate"' /tmp/sandbox.out | grep -q '"ok":true'; then
    pass "sandbox-cannot-delegate"
else
    fatal "a child token could delegate further"
fi

# 5. The administration view shows the relation, the ephemerality and the
# expiry rule: the child never outlives the parent.
node_list_json | python3 -c "
import json, sys
rows = json.load(sys.stdin).get('nodes', [])
parent = next((row for row in rows if row.get('name') == 'orchestrator'), None)
child = next((row for row in rows if row.get('name') == 'sandbox-1'), None)
assert parent is not None, 'the parent is missing'
assert child is not None, 'the child is missing'
assert child.get('parent') == 'orchestrator', child.get('parent')
assert parent.get('children') == ['sandbox-1'], parent.get('children')
assert child.get('ephemeral') is True, 'a child node must be ephemeral'
assert isinstance(parent.get('expires_at'), int), 'the parent must expire'
assert isinstance(child.get('expires_at'), int), 'the child must expire'
assert child['expires_at'] <= parent['expires_at'], (child['expires_at'], parent['expires_at'])
" || fatal "the administration view does not show the parent-child relation correctly"
pass "admin-parent-child"

# 6. Removing the orchestrator removes the sandbox, within five seconds.
start_ms=$(( $(date +%s%N) / 1000000 ))
docker exec "$SERVER" "$SERVER_BIN" --data /tmp/srv admin node remove orchestrator >/dev/null 2>&1 \
    || fatal "the orchestrator was not removed"
gone=false
deadline=$((SECONDS + 6))
while [ "$SECONDS" -lt "$deadline" ]; do
    if [ "$(node_listed sandbox-1)" = "no" ]; then gone=true; break; fi
    sleep 0.2
done
elapsed_ms=$(( ($(date +%s%N) / 1000000) - start_ms ))
[ "$gone" = true ] || fatal "the sandbox survived its orchestrator"
[ "$elapsed_ms" -le 5000 ] || fatal "the sandbox disappeared after ${elapsed_ms} ms, over the five second limit"
pass "child-removed-with-parent"

# 7. An unused child token cannot bring a node back after the parent is gone:
# removing the parent revokes the tokens it minted.
late="$(docker run --rm --name latchet-lab-agent-sandbox-late --network "$CTRL_NET" \
    -v "$EXAMPLE_BIN":/example:ro \
    -e LATCHET_JOIN="$child_token" \
    "$IMAGE" /example/agent-sandbox --orchestrator orchestrator --port 9000 --name sandbox-2 2>&1)"
status=$?
[ "$status" -ne 0 ] || fatal "a revoked child token still admitted a node"
printf '%s' "$late" | grep -q 'join_secret_revoked' \
    || fatal "a revoked child token failed with an unexpected error: $late"
pass "child-token-revoked-with-parent"

echo "all agent-sandbox checks passed"
