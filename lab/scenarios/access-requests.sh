#!/usr/bin/env bash
# access-requests: node-side access requests end-to-end.
#
# Two real daemons join a real control server and relay. Node A starts without
# permission to reach node B's published tcp:8000 service, verifies policy_denied
# hints `latchet request`, submits an access request (plus deduplication check),
# confirms the request itself grants nothing, approves it into a pending policy
# proposal (still granting nothing), applies the proposal via the existing admin
# flow, and reaches B:8000. It then submits a second request, denies it with a
# note, and confirms node A receives both the live push event and the status via
# `latchet request --json`, plus audit log persistence on the server.
#
# Usage: lab/scenarios/access-requests.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

LATCHET="$(lab_binary latchet)"
SERVER="$(lab_binary latchet-server)"
DATA="$LATCHET_LAB_DATA"
SCENARIO="access-requests"

detail=""
ok=true
result_emitted=0

finish() {
    if [ "$result_emitted" -eq 0 ]; then
        result_emitted=1
        local where
        where="$(printf '%s' "${BASH_COMMAND:-unknown}" | tr '\n' ' ' | tr -d '"\\' | cut -c1-160)"
        lab_result "$SCENARIO" false "the scenario stopped before the end (last step: ${detail:-none}; near: ${where})"
    fi
}

fail_step() {
    detail="${detail}$1:FAIL($2);"
    ok=false
}

pass_step() {
    detail="${detail}$1:ok;"
}

stop_daemons() {
    local service
    for service in node_a node_b; do
        lab_compose exec -T "$service" sh -c "
            pkill -9 -f '[l]atchet up' >/dev/null 2>&1
            pkill -9 -f '[h]ttp_probe' >/dev/null 2>&1
            true
        " >/dev/null 2>&1 || true
    done
}

cleanup() {
    stop_daemons
}
trap 'finish; cleanup' EXIT

wait_socket() {
    local service="$1" path="$2" deadline=$((SECONDS + 40))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if lab_check "$service" test -S "$path"; then
            return 0
        fi
        sleep 0.2
    done
    return 1
}

json_field() {
    printf '%s' "$1" | python3 -c "
import json, sys
text = sys.stdin.read()
start = text.find('{')
if start < 0:
    raise SystemExit
value = json.JSONDecoder().raw_decode(text[start:])[0]
print(value$2)
" 2>/dev/null
}

# 1. Start control plane and relay with default-deny policy (only allow an unused
# port 9999 so node B appears in node A's map for policy_denied hint testing,
# while tcp:8000 remains denied).
lab_network_init || { result_emitted=1; lab_result "$SCENARIO" false "network init failed"; exit 1; }
lab_server_start || { result_emitted=1; lab_result "$SCENARIO" false "server start failed"; exit 1; }
pass_step "network"

# 2. Local HTTP service on node B + daemon exposing tcp:8000.
lab_exec_detached node_b sh -c "python3 /lab/http_probe.py 8080 /tmp/http-b.log >/tmp/http-b.out 2>&1"
lab_compose exec -T node_b sh -c "rm -rf /tmp/state-b /tmp/daemon-b.out /tmp/daemon-b.log" >/dev/null 2>&1 || true
lab_exec_detached node_b sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) exec $LATCHET up --state-dir /tmp/state-b --name b >/tmp/daemon-b.out 2>/tmp/daemon-b.log"
if wait_socket node_b /tmp/state-b/daemon.sock; then
    pass_step "daemon-b"
else
    fail_step "daemon-b" "$(lab_compose exec -T node_b tail -5 /tmp/daemon-b.log 2>&1 | tr '\n' ' ')"
fi
expose="$(lab_compose exec -T node_b "$LATCHET" expose add 8000 --target 127.0.0.1:8080 --json --state-dir /tmp/state-b 2>&1)"
if [ "$(json_field "$expose" "['overlay_port']")" = "8000" ]; then
    pass_step "expose-b"
else
    fail_step "expose-b" "$(printf '%s' "$expose" | tail -2 | tr '\n' ' ')"
fi

# 3. Node A joins.
lab_compose exec -T node_a sh -c "rm -rf /tmp/state-a /tmp/daemon-a.out /tmp/daemon-a.log" >/dev/null 2>&1 || true
lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) exec $LATCHET up --state-dir /tmp/state-a --name a >/tmp/daemon-a.out 2>/tmp/daemon-a.log"
if wait_socket node_a /tmp/state-a/daemon.sock; then
    pass_step "daemon-a"
else
    fail_step "daemon-a" "$(lab_compose exec -T node_a tail -5 /tmp/daemon-a.log 2>&1 | tr '\n' ' ')"
fi

# Apply a narrow baseline rule allowing only tcp:9999 so node B is visible to
# node A, while tcp:8000 is explicitly denied by policy.
lab_compose exec -T node_wan sh -c "cat > /tmp/base-policy.json <<'EOF'
{
  \"rules\": [
    {\"src\": [\"node:a\"], \"dst\": [\"node:b\"], \"ports\": [\"tcp:9999\"]}
  ],
  \"tests\": [],
  \"endpoints\": []
}
EOF"
base_prop="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin policy propose /tmp/base-policy.json 2>&1)"
base_pid="$(json_field "$base_prop" "['id']")"
lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin policy apply "$base_pid" --yes-i-reviewed "$base_pid" >/dev/null 2>&1

# Wait until node A sees node B in its peers list.
deadline=$((SECONDS + 20))
while [ "$SECONDS" -lt "$deadline" ]; do
    peers_json="$(lab_compose exec -T node_a "$LATCHET" peers --json --state-dir /tmp/state-a 2>&1 || true)"
    if printf '%s' "$peers_json" | grep -q '"name": "b"'; then
        break
    fi
    sleep 0.3
done

# 4. Verify tcp:8000 is policy_denied and hint includes `latchet request b:8000 --reason`.
doc_before="$(lab_compose exec -T node_a "$LATCHET" doctor --connect b:8000 --json --state-dir /tmp/state-a 2>&1 || true)"
denied_check="$(printf '%s' "$doc_before" | python3 -c "
import json, sys
text = sys.stdin.read()
doc = json.JSONDecoder().raw_decode(text[text.find('{'):])[0]
for c in doc.get('checks', []):
    if c.get('name') == 'connect:b:8000':
        ok = c.get('code') == 'policy_denied' and 'latchet request b:8000 --reason' in c.get('hint', '')
        print('ok' if ok else f\"code={c.get('code')} hint={c.get('hint')}\")
        break
" 2>/dev/null)"
if [ "$denied_check" = "ok" ]; then
    pass_step "policy-denied-hint"
else
    fail_step "policy-denied-hint" "${denied_check:-missing}"
fi

# 5. Node A submits access request and verifies deduplication.
req1="$(lab_compose exec -T node_a "$LATCHET" request b:8000 --reason "Read health endpoint" --json --state-dir /tmp/state-a 2>&1)"
req1_id="$(json_field "$req1" "['id']")"
req1_status="$(json_field "$req1" "['status']")"
req1_dedup="$(json_field "$req1" "['deduplicated']")"
if [ -n "$req1_id" ] && [ "$req1_status" = "pending" ] && [ "$req1_dedup" = "False" ]; then
    pass_step "request-submit"
else
    fail_step "request-submit" "$(printf '%s' "$req1" | tr '\n' ' ')"
fi

req1_dup="$(lab_compose exec -T node_a "$LATCHET" request b:8000 --reason "Duplicate attempt" --json --state-dir /tmp/state-a 2>&1)"
if [ "$(json_field "$req1_dup" "['id']")" = "$req1_id" ] && [ "$(json_field "$req1_dup" "['deduplicated']")" = "True" ]; then
    pass_step "request-dedup"
else
    fail_step "request-dedup" "$(printf '%s' "$req1_dup" | tr '\n' ' ')"
fi

# Requesting MUST NOT grant access.
doc_after_req="$(lab_compose exec -T node_a "$LATCHET" doctor --connect b:8000 --json --state-dir /tmp/state-a 2>&1 || true)"
if printf '%s' "$doc_after_req" | grep -q '"code": "policy_denied"'; then
    pass_step "request-no-grant"
else
    fail_step "request-no-grant" "expected policy_denied after request"
fi

# 6. Admin lists and approves the request -> generates Pending proposal (still no grant!).
admin_list="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin requests list 2>&1)"
if printf '%s' "$admin_list" | grep -q "\"id\": \"$req1_id\""; then
    pass_step "admin-list"
else
    fail_step "admin-list" "missing $req1_id"
fi

approve_out="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin requests approve "$req1_id" 2>&1)"
prop_id="$(json_field "$approve_out" "['proposal']['id']")"
prop_status="$(json_field "$approve_out" "['proposal']['status']")"
if [ -n "$prop_id" ] && [ "$prop_status" = "pending" ]; then
    pass_step "admin-approve-proposal"
else
    fail_step "admin-approve-proposal" "$(printf '%s' "$approve_out" | tr '\n' ' ')"
fi

# Approving the request only creates a proposal; traffic MUST still be denied until proposal is applied.
doc_after_approve="$(lab_compose exec -T node_a "$LATCHET" doctor --connect b:8000 --json --state-dir /tmp/state-a 2>&1 || true)"
if printf '%s' "$doc_after_approve" | grep -q '"code": "policy_denied"'; then
    pass_step "approve-no-direct-grant"
else
    fail_step "approve-no-direct-grant" "expected policy_denied before proposal apply"
fi

# 7. Admin applies the generated proposal via existing flow -> node A reaches b:8000.
lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin policy apply "$prop_id" --yes-i-reviewed "$prop_id" >/dev/null 2>&1
lab_compose exec -T node_a "$LATCHET" forward add 18000 b:8000 --json --state-dir /tmp/state-a >/dev/null 2>&1

reachable=false
deadline=$((SECONDS + 20))
while [ "$SECONDS" -lt "$deadline" ]; do
    if lab_compose exec -T node_a curl -fsS -m 5 http://127.0.0.1:18000/ >/dev/null 2>&1; then
        reachable=true
        break
    fi
    sleep 0.5
done
if [ "$reachable" = "true" ]; then
    pass_step "reachable-after-proposal-apply"
else
    fail_step "reachable-after-proposal-apply" "curl to forwarded b:8000 failed"
fi

# 8. Submit a second request, deny it with a note, verify node receives live push and status query.
req2="$(lab_compose exec -T node_a "$LATCHET" request b:8001 --reason "Need admin port" --json --state-dir /tmp/state-a 2>&1)"
req2_id="$(json_field "$req2" "['id']")"
deny_out="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin requests deny "$req2_id" --note "Use port 8000 instead" 2>&1)"
if [ "$(json_field "$deny_out" "['status']")" = "denied" ]; then
    pass_step "admin-deny"
else
    fail_step "admin-deny" "$(printf '%s' "$deny_out" | tr '\n' ' ')"
fi

# Wait for live push event on node A.
push_seen=false
deadline=$((SECONDS + 10))
while [ "$SECONDS" -lt "$deadline" ]; do
    ev_json="$(lab_compose exec -T node_a "$LATCHET" events --count 50 --json --state-dir /tmp/state-a 2>&1 || true)"
    matched="$(printf '%s' "$ev_json" | python3 -c "
import json, sys
text = sys.stdin.read()
doc = json.JSONDecoder().raw_decode(text[text.find('{'):])[0]
for ev in doc.get('events', []):
    if ev.get('kind') == 'access_request' and ev.get('result') == 'denied' and ev.get('port') == 8001:
        print('yes')
        break
" 2>/dev/null)"
    if [ "$matched" = "yes" ]; then
        push_seen=true
        break
    fi
    sleep 0.3
done
if [ "$push_seen" = "true" ]; then
    pass_step "deny-push-received"
else
    fail_step "deny-push-received" "node A did not record access_request denied event"
fi

# Query status via `latchet request --id <id> --json`.
status_out="$(lab_compose exec -T node_a "$LATCHET" request --id "$req2_id" --json --state-dir /tmp/state-a 2>&1)"
if [ "$(json_field "$status_out" "['status']")" = "denied" ] && [ "$(json_field "$status_out" "['note']")" = "Use port 8000 instead" ]; then
    pass_step "request-status-query"
else
    fail_step "request-status-query" "$(printf '%s' "$status_out" | tr '\n' ' ')"
fi

# 9. Verify audit log on server contains requested, approved, and denied records.
audit_ok="$(lab_compose exec -T node_wan python3 -c "
import json
actions = set()
for line in open('$DATA/access-requests-audit.jsonl'):
    row = json.loads(line)
    if row.get('id') in ('$req1_id', '$req2_id'):
        actions.add(row.get('action'))
print('ok' if {'requested', 'approved', 'denied'}.issubset(actions) else str(actions))
" 2>/dev/null | tr -d '\r')"
if [ "$audit_ok" = "ok" ]; then
    pass_step "audit-log"
else
    fail_step "audit-log" "${audit_ok:-missing}"
fi

# A standalone check stops its node before the user can submit a request.
lab_compose exec -T node_b "$LATCHET" expose add 8001 --target 127.0.0.1:8080 --state-dir /tmp/state-b >/dev/null
lab_compose exec -T node_a "$LATCHET" down --state-dir /tmp/state-a >/dev/null
standalone="$(lab_compose exec -T node_a "$LATCHET" doctor --connect b:8001 --json --state-dir /tmp/state-a)"
if printf '%s' "$standalone" | python3 -c '
import json, sys
doc = json.load(sys.stdin)
assert doc["mode"] == "standalone"
check = next(c for c in doc["checks"] if c["name"] == "connect:b:8001")
assert check["code"] == "policy_denied", check
assert "administrator" in check["hint"] and "latchet request" not in check["hint"], check
'; then
    pass_step "standalone-denied-hint"
else
    fail_step "standalone-denied-hint" "expected administrator advice without a daemon command"
fi

result_emitted=1
lab_result "$SCENARIO" "$ok" "$detail"
[ "$ok" = "true" ]
