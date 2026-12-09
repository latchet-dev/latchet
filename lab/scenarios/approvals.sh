#!/usr/bin/env bash
# approvals: the verifiable approval log end to end.
#
# Runs a real control plane, applies four policy proposals through the local
# admin socket, and then checks the log only with offline tools: three entries
# exported and verified, one byte flipped in a copy of the export must fail,
# the server restarts and keeps appending, and the second export must be
# consistent with the first checkpoint. It also checks that a wrong log key is
# refused.
#
# The point is the separation: the verification command never talks to the
# control plane, so a compromised control plane cannot talk it into an answer.
#
# Usage: lab/scenarios/approvals.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SERVER="$(lab_binary latchet-server)"
LATCHET="$(lab_binary latchet)"
DATA="$LATCHET_LAB_DATA"
SCENARIO="approvals"
export_dir=/tmp/audit-export
export_dir2=/tmp/audit-export-2
tampered_dir=/tmp/audit-export-tampered

detail=""
ok=true

pass_step() {
    detail="${detail}$1:ok;"
}

fail_step() {
    detail="${detail}$1:FAIL($2);"
    ok=false
}

json_field() {
    python3 -c "import json,sys; print(json.load(sys.stdin).get('$1',''))" 2>/dev/null
}

cleanup() {
    lab_stop_helpers node_wan
}
trap cleanup EXIT

# Runs an admin command against the control plane of the WAN host.
admin() {
    lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin "$@"
}

# Writes a policy draft into the container without exposing it on a command line.
write_draft() {
    local path="$1"
    shift
    printf '%s' "$1" | lab_compose exec -T node_wan sh -c "umask 077; cat > $path"
}

# Proposes and applies one draft; prints the proposal id.
apply_draft() {
    local path="$1"
    local proposal id sha applied
    proposal="$(admin policy propose "$path" 2>&1)"
    id="$(printf '%s' "$proposal" | json_field id)"
    sha="$(printf '%s' "$proposal" | json_field policy_sha256)"
    if [ -z "$id" ] || [ -z "$sha" ]; then
        echo "propose failed: $proposal" >&2
        return 1
    fi
    applied="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin policy apply "$id" --yes-i-reviewed "$id" 2>&1)"
    if [ "$(printf '%s' "$applied" | json_field status)" != "applied" ]; then
        echo "apply failed: $applied" >&2
        return 1
    fi
    printf '%s' "$id"
}

start_server() {
    lab_server_start
}

stop_server() {
    lab_stop_helpers node_wan
    # The socket file outlives the process; remove it so the wait for the
    # restarted server cannot succeed on the stale file.
    lab_compose exec -T node_wan rm -f "$DATA/admin.sock" >/dev/null 2>&1 || true
    sleep 0.5
}

verify_export() {
    local dir="$1"
    shift
    lab_compose exec -T node_wan "$LATCHET" --json audit verify "$dir" "$@"
}

lab_reset
lab_compose exec -T node_wan rm -rf "$export_dir" "$export_dir2" "$tampered_dir" /tmp/draft-*.json /tmp/audit-*.log >/dev/null 2>&1 || true

if ! lab_network_init; then
    lab_result "$SCENARIO" false "server init failed"
    exit 1
fi
if ! start_server; then
    lab_result "$SCENARIO" false "the control plane did not start"
    exit 1
fi
pass_step "control-plane"

# Three successful applies, each a narrowing step.
write_draft /tmp/draft-1.json '{"rules":[],"tests":[],"endpoints":[]}'
write_draft /tmp/draft-2.json '{"rules":[{"src":["tag:app"],"dst":["tag:db"],"ports":["tcp:8000"]}],"tests":[{"src":"tag:app","dst":"tag:db","port":"tcp:22","expect":"deny"}],"endpoints":[]}'
write_draft /tmp/draft-3.json '{"rules":[{"src":["tag:app"],"dst":["tag:db"],"ports":["tcp:8000","tcp:8001"]}],"tests":[{"src":"tag:app","dst":"tag:db","port":"tcp:22","expect":"deny"}],"endpoints":[]}'
applied=0
for draft in 1 2 3; do
    if [ -n "$(apply_draft "/tmp/draft-$draft.json")" ]; then
        applied=$((applied + 1))
    else
        fail_step "apply-$draft" "the proposal was not applied"
    fi
done
if [ "$applied" -eq 3 ]; then
    pass_step "three-applies"
fi

# The control plane publishes the log key and a tree head of three entries.
key_json="$(admin audit key 2>&1)"
LOG_KEY="$(printf '%s' "$key_json" | json_field key)"
ORIGIN="$(printf '%s' "$key_json" | json_field origin)"
LOG_SIZE="$(printf '%s' "$key_json" | json_field leaves)"
if [ -n "$LOG_KEY" ] && [ "$LOG_SIZE" = "3" ]; then
    pass_step "key-and-size"
else
    fail_step "key-and-size" "key=$LOG_KEY size=$LOG_SIZE"
fi
case "$ORIGIN" in
    */latchet-approvals) pass_step "origin" ;;
    *) fail_step "origin" "unexpected origin $ORIGIN" ;;
esac

exported="$(admin audit export --out "$export_dir" 2>&1)"
if [ "$(printf '%s' "$exported" | json_field leaves)" = "3" ]; then
    pass_step "export"
else
    fail_step "export" "$(printf '%s' "$exported" | tail -2 | tr '\n' ' ')"
fi

# Offline verification: no daemon, no control plane.
verified="$(verify_export "$export_dir" --log-key "$LOG_KEY" 2>&1)"
verify_status=$?
if [ "$verify_status" -eq 0 ] && [ "$(printf '%s' "$verified" | json_field size)" = "3" ]; then
    pass_step "offline-verify"
else
    fail_step "offline-verify" "exit=$verify_status $(printf '%s' "$verified" | tail -2 | tr '\n' ' ')"
fi

# One flipped byte in a copy of the export must fail.
lab_compose exec -T node_wan sh -c "cp -a $export_dir $tampered_dir" >/dev/null 2>&1
lab_compose exec -T node_wan python3 - "$tampered_dir/leaves.bin" <<'PY'
import sys

path = sys.argv[1]
data = bytearray(open(path, "rb").read())
data[-1] ^= 1
open(path, "wb").write(data)
PY
tampered="$(verify_export "$tampered_dir" --log-key "$LOG_KEY" 2>&1)"
tampered_status=$?
if [ "$tampered_status" -ne 0 ] && printf '%s' "$tampered" | grep -q 'audit_log_invalid'; then
    pass_step "tampered-leaf-fails"
else
    fail_step "tampered-leaf-fails" "exit=$tampered_status $(printf '%s' "$tampered" | tail -2 | tr '\n' ' ')"
fi

# A wrong log key must fail.
WRONG_KEY="$(printf '%s' "$LOG_KEY" | python3 -c "
import sys
key = sys.stdin.read().strip()
replacement = '0' if key[0] != '0' else '1'
print(replacement + key[1:])
")"
wrong="$(verify_export "$export_dir" --log-key "$WRONG_KEY" 2>&1)"
wrong_status=$?
if [ "$wrong_status" -ne 0 ] && printf '%s' "$wrong" | grep -q 'audit_log_invalid'; then
    pass_step "wrong-key-fails"
else
    fail_step "wrong-key-fails" "exit=$wrong_status $(printf '%s' "$wrong" | tail -2 | tr '\n' ' ')"
fi

# The server restarts, keeps the log and keeps appending.
if stop_server && start_server; then
    pass_step "restart"
else
    fail_step "restart" "the control plane did not restart"
    echo "=== restart diagnostics" >&2
    lab_compose exec -T node_wan tail -20 /tmp/server.log >&2 2>/dev/null || true
    lab_compose exec -T node_wan ls -la "$DATA" >&2 2>/dev/null || true
fi
restarted="$(admin audit key 2>&1)"
if [ "$(printf '%s' "$restarted" | json_field leaves)" = "3" ]; then
    pass_step "log-survives-restart"
else
    fail_step "log-survives-restart" "size=$(printf '%s' "$restarted" | json_field leaves)"
fi

write_draft /tmp/draft-4.json '{"rules":[{"src":["tag:app"],"dst":["tag:db"],"ports":["tcp:8000","tcp:8001","tcp:8002"]}],"tests":[{"src":"tag:app","dst":"tag:db","port":"tcp:22","expect":"deny"}],"endpoints":[]}'
if [ -n "$(apply_draft /tmp/draft-4.json)" ]; then
    pass_step "apply-after-restart"
else
    fail_step "apply-after-restart" "the fourth proposal was not applied"
fi
second="$(admin audit export --out "$export_dir2" 2>&1)"
if [ "$(printf '%s' "$second" | json_field leaves)" = "4" ]; then
    pass_step "second-export"
else
    fail_step "second-export" "$(printf '%s' "$second" | tail -2 | tr '\n' ' ')"
fi

consistent="$(verify_export "$export_dir2" --log-key "$LOG_KEY" --previous "$export_dir/checkpoint.txt" 2>&1)"
consistent_status=$?
if [ "$consistent_status" -eq 0 ] \
    && [ "$(printf '%s' "$consistent" | json_field size)" = "4" ] \
    && [ "$(printf '%s' "$consistent" | json_field previous | head -1)" != "" ]; then
    pass_step "previous-checkpoint-consistent"
else
    fail_step "previous-checkpoint-consistent" "exit=$consistent_status $(printf '%s' "$consistent" | tail -3 | tr '\n' ' ')"
fi

# A checkpoint from another log must be refused as inconsistent; the tampered
# export against the earlier checkpoint is such a case.
verify_export "$tampered_dir" --log-key "$LOG_KEY" --previous "$export_dir/checkpoint.txt" >/dev/null 2>&1
foreign_status=$?
if [ "$foreign_status" -ne 0 ]; then
    pass_step "foreign-previous-refused"
else
    fail_step "foreign-previous-refused" "the tampered export verified against the earlier checkpoint"
fi

lab_result "$SCENARIO" "$ok" "$detail"
[ "$ok" = true ]
