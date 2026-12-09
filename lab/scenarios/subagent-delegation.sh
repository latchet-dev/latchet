#!/usr/bin/env bash
# subagent-delegation: delegation to sub-agents against a real control plane.
#
# The orchestrator holds a delegable join key, attempts an out-of-scope mint
# (refused), mints an in-scope child and a short-lived child, and serves the
# children. The scenario asserts the exact refusal codes and that the expired
# child is gone from the control plane's node list.
#
# Requirements: lab/build-image.sh, lab/build-binaries.sh and
# examples/agent-subagents/build.sh.
# Usage: lab/scenarios/subagent-delegation.sh
set -o pipefail
source "$(dirname "$0")/../lib.sh"

SERVER="$(lab_binary latchet-server)"
ORCH="$ROOT_DIR/examples/agent-subagents/target/x86_64-unknown-linux-musl/release/subagent-orchestrator"
WORKER="$ROOT_DIR/examples/agent-subagents/target/x86_64-unknown-linux-musl/release/subagent-worker"
SCENARIO="subagent-delegation"
detail=""
ok=true
fail_step() { detail="${detail}$1:FAIL($2);"; ok=false; }
pass_step() { detail="${detail}$1:ok;"; }

cleanup() {
    for service in node_wan node_e; do
        lab_compose exec -T "$service" sh -c 'pkill -9 -f "[l]atchet-server"; pkill -9 -f "[l]atchet up"; pkill -9 -f "[s]ubagent-"; pkill -9 -f "[o]rchestrator"; true' >/dev/null 2>&1 || true
    done
}
trap cleanup EXIT

for binary in "$ORCH" "$WORKER"; do
    if [ ! -x "$binary" ]; then
        lab_result "$SCENARIO" false "the example programs are missing; run examples/agent-subagents/build.sh"
        exit 1
    fi
done

lab_reset
if ! lab_network_init || ! lab_server_start; then
    lab_result "$SCENARIO" false "the control plane did not start"
    exit 1
fi
pass_step "control-plane"

json_field() {
    python3 -c "import json,sys; print(json.load(sys.stdin).get('$1',''))" 2>/dev/null
}

created="$(lab_compose exec -T node_wan "$SERVER" --json --data "$LATCHET_LAB_DATA" admin key create --tags orchestrator --reusable --ttl 1h --delegable-tags subagent --delegable-max-ttl 10m --delegable-max-children 10 --yes-delegable 2>&1)"
orchestrator_token="$(printf '%s' "$created" | json_field token)"
if [ -n "$orchestrator_token" ]; then pass_step "delegable-key"; else
    fail_step "delegable-key" "$created"
fi

for binary in "$ORCH" "$WORKER"; do
    docker cp "$binary" ${LATCHET_LAB_PROJECT}-node-e:/tmp/"$(basename "$binary")" >/dev/null 2>&1 || true
done
lab_exec node_e chmod +x /tmp/subagent-orchestrator /tmp/subagent-worker >/dev/null 2>&1 || true
lab_exec node_e sh -c 'rm -rf /tmp/s41 /tmp/s41-state; mkdir -p /tmp/s41; umask 077' >/dev/null 2>&1 || true
printf '%s' "$orchestrator_token" | lab_compose exec -T node_e sh -c 'umask 077; cat > /tmp/s41/orchestrator.token' >/dev/null 2>&1 || true

lab_exec_detached node_e sh -c "LATCHET_JOIN=\$(cat /tmp/s41/orchestrator.token) /tmp/subagent-orchestrator --state /tmp/s41-state --out-dir /tmp/s41 --port 9500 --tag subagent --short-ttl 12 >/tmp/s41-mint.out 2>&1"
ready=false
deadline=$((SECONDS + 30))
while [ "$SECONDS" -lt "$deadline" ]; do
    if lab_exec node_e grep -q '"step":"ready"' /tmp/s41-mint.out 2>/dev/null; then ready=true; break; fi
    sleep 0.3
done
if [ "$ready" = true ]; then pass_step "orchestrator"; else
    fail_step "orchestrator" "the example orchestrator did not start: $(lab_exec node_e tail -1 /tmp/s41-mint.out 2>/dev/null)"
fi

# The overreach refusal and the two child tokens are in the first output lines.
overreach="$(lab_exec node_e python3 -c '
import json
for line in open("/tmp/s41-mint.out"):
    try: row = json.loads(line)
    except ValueError: continue
    if row.get("step") == "overreach-denied":
        print("ok" if row.get("ok") else "not-ok", row.get("code", ""))
' 2>/dev/null | tail -1)"
if [ "$overreach" = "ok delegation_tag_denied" ]; then pass_step "overreach-denied"; else
    fail_step "overreach-denied" "got=$overreach"
fi

lab_exec_detached node_e sh -c 'LATCHET_JOIN=$(cat /tmp/s41/worker-ok.token) /tmp/subagent-worker --orchestrator orchestrator --port 9500 --name worker-ok >/tmp/s41-worker-ok.out 2>&1'
dialed=false
deadline=$((SECONDS + 30))
while [ "$SECONDS" -lt "$deadline" ]; do
    if lab_exec node_e grep -q '"step":"dialed"' /tmp/s41-worker-ok.out 2>/dev/null; then dialed=true; break; fi
    sleep 0.3
done
if [ "$dialed" = true ]; then pass_step "in-scope-worker-works"; else
    fail_step "in-scope-worker-works" "the in-scope worker did not dial"
fi
redelegate="$(lab_exec node_e python3 -c '
import json
for line in open("/tmp/s41-worker-ok.out"):
    try: row = json.loads(line)
    except ValueError: continue
    if row.get("step") == "refused-redelegate":
        print("ok" if row.get("ok") else "not-ok", row.get("code", ""))
' 2>/dev/null | tail -1)"
if [ "$redelegate" = "ok delegation_denied" ]; then pass_step "child-cannot-delegate"; else
    fail_step "child-cannot-delegate" "got=$redelegate"
fi

lab_exec_detached node_e sh -c 'LATCHET_JOIN=$(cat /tmp/s41/worker-expiry.token) /tmp/subagent-worker --orchestrator orchestrator --port 9500 --name worker-expiry --hold 14 >/tmp/s41-worker-expiry.out 2>&1'
expired=false
deadline=$((SECONDS + 40))
while [ "$SECONDS" -lt "$deadline" ]; do
    if lab_exec node_e grep -q '"step":"post-expiry-denied"' /tmp/s41-worker-expiry.out 2>/dev/null; then expired=true; break; fi
    sleep 0.5
done
if [ "$expired" = true ]; then pass_step "expiry-denied"; else
    fail_step "expiry-denied" "the short-lived worker never reported its post-expiry refusal"
fi

gone=false
deadline=$((SECONDS + 20))
while [ "$SECONDS" -lt "$deadline" ]; do
    listed="$(lab_compose exec -T node_wan "$SERVER" --json --data "$LATCHET_LAB_DATA" admin node list 2>/dev/null | python3 -c '
import json, sys
nodes = json.load(sys.stdin).get("nodes", [])
print("yes" if any(node.get("name") == "worker-expiry" for node in nodes) else "no")
' 2>/dev/null | tail -1)"
    if [ "$listed" = no ]; then gone=true; break; fi
    sleep 0.5
done
if [ "$gone" = true ]; then pass_step "expired-worker-removed"; else
    fail_step "expired-worker-removed" "the expired child is still listed"
fi

served="$(lab_exec node_e python3 -c '
import json
last = ""
for line in open("/tmp/s41-mint.out"):
    try: row = json.loads(line)
    except ValueError: continue
    if row.get("step") == "served": last = row.get("peer", "")
print(last)
' 2>/dev/null | tail -1)"
if [ -n "$served" ]; then pass_step "orchestrator-served-workers"; else
    fail_step "orchestrator-served-workers" "the orchestrator served no peer"
fi

lab_result "$SCENARIO" "$ok" "$detail"
[ "$ok" = true ]
