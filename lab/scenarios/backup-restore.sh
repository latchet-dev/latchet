#!/usr/bin/env bash
# backup-restore: a server backup restores the network identity, the approval log and the
# network lock material, and an online node keeps its identity across the
# restore instead of joining again.
#
# Steps:
#   control-plane            a real control plane starts and approves two policies
#   approval-log             the approval log holds the two entries
#   backup                   admin backup writes one JSON bundle, mode 0600, with
#                            the server key, the policy, the approval log files and
#                            the recorded state schema
#   restart-after-backup     the server restarts once, so the node is ahead of the
#                            backup's map counter
#   refuse-while-running     restore refuses a data directory a server still holds
#   backup-deleted           the whole data directory is removed
#   restore                  the bundle recreates the data directory file for file
#   refuse-non-empty         a second restore into the same directory needs --force
#   force                    --force writes over the restored files
#   restart                  the restored server starts and verifies its checkpoint
#   same-identity            the node that never stopped keeps its NodeId and is
#                            online again without a new join key
#   audit-verifies-offline   the exported log verifies offline with the saved key
#   log-continues            a third approval appends to the restored log
#   maps-advance             the node that never stopped takes a map the restored
#                            server sends: it sees a node that joins afterwards
#
# Usage: bash lab/lock.sh lab/scenarios/backup-restore.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SERVER="$(lab_binary latchet-server)"
LATCHET="$(lab_binary latchet)"
DATA="$LATCHET_LAB_DATA"
SCENARIO="backup-restore"
BACKUP=/lab-secrets/s35-backup.json
NODE_STATE=/tmp/s35-node
NODE_LOG=/tmp/node-wait-node_a.out
EXPORT_DIR=/tmp/s35-export

detail=""
ok=true
result_emitted=0

# The runner keys on the result line, so an early exit must still write one.
finish() {
    if [ "$result_emitted" -eq 0 ]; then
        result_emitted=1
        lab_result "$SCENARIO" false "the scenario stopped before the end (last step: ${detail:-none})"
    fi
}

fail_step() {
    detail="${detail}$1:FAIL($2);"
    ok=false
}

pass_step() {
    detail="${detail}$1:ok;"
}

cleanup() {
    lab_stop_helpers node_wan node_a
    lab_compose exec -T node_wan rm -f "$BACKUP" >/dev/null 2>&1 || true
}

if [ "${LAB_LOCK_HELD:-0}" != "1" ]; then
    # The runner holds the shared lab lock for the whole run, so a scenario
    # started from it must not wait on the lock again.
    exec 8>"$LAB_LOCK"
    if flock -n 8; then
        exec 8>&-
        exec "$LAB_DIR/lock.sh" "$0" "$@"
    fi
    export LAB_LOCK_HELD=1
fi

trap 'finish; cleanup' EXIT

json_field() {
    python3 -c "import json,sys; print(json.load(sys.stdin).get('$1',''))" 2>/dev/null
}

# Runs one admin command against the control plane on the WAN host.
admin() {
    lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin "$@"
}

# Runs the restore subcommand of the server binary; it never talks to a socket.
restore() {
    lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" restore "$@"
}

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
    applied="$(admin policy apply "$id" --yes-i-reviewed "$id" 2>&1)"
    if [ "$(printf '%s' "$applied" | json_field status)" != "applied" ]; then
        echo "apply failed: $applied" >&2
        return 1
    fi
    printf '%s' "$id"
}

# The NodeId of a registered node, or empty.
node_key() {
    admin node list 2>/dev/null | python3 -c "
import json, sys
for node in json.load(sys.stdin).get('nodes', []):
    if node.get('name') == 'app1':
        print(node.get('key', ''))
        break
" 2>/dev/null
}

# True while the named node is registered and its control connection is up.
node_online() {
    admin node list 2>/dev/null | python3 -c "
import json, sys
for node in json.load(sys.stdin).get('nodes', []):
    if node.get('name') == 'app1' and node.get('online'):
        sys.exit(0)
sys.exit(1)
" 2>/dev/null
}

start_server() {
    lab_server_start
}

stop_server() {
    lab_stop_helpers node_wan
    # The socket file outlives the process; a restarted server must not be waited
    # for through a stale one.
    lab_compose exec -T node_wan rm -f "$DATA/admin.sock" >/dev/null 2>&1 || true
    sleep 0.5
}

lab_reset
lab_compose exec -T node_wan rm -rf "$BACKUP" "$EXPORT_DIR" /tmp/s35-draft-*.json >/dev/null 2>&1 || true
lab_compose exec -T node_a rm -rf "$NODE_STATE" "${NODE_STATE}2" "$NODE_LOG" >/dev/null 2>&1 || true

if ! lab_network_init; then
    result_emitted=1
    lab_result "$SCENARIO" false "server init failed"
    exit 1
fi
if ! start_server; then
    result_emitted=1
    lab_result "$SCENARIO" false "the control plane did not start"
    exit 1
fi

# A node with its own state directory: the join key is read once, at this
# start, and the process is never restarted by the scenario.
lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $(lab_binary node-wait) --name app1 --state-dir $NODE_STATE --interval-ms 250 --seconds 600 >$NODE_LOG 2>/tmp/node-wait-node_a.log"
if ! lab_wait_for_text node_a "$NODE_LOG" '"event":"joined"' 60; then
    fail_step "node-join" "the node did not join"
else
    pass_step "control-plane"
fi

# Two approvals so the log has a history worth protecting.
write_draft /tmp/s35-draft-1.json '{"rules":[],"tests":[],"endpoints":[]}'
write_draft /tmp/s35-draft-2.json '{"rules":[{"src":["tag:app"],"dst":["tag:db"],"ports":["tcp:8000"]}],"tests":[{"src":"tag:app","dst":"tag:db","port":"tcp:22","expect":"deny"}],"endpoints":[]}'
applied=0
for draft in 1 2; do
    if [ -n "$(apply_draft "/tmp/s35-draft-$draft.json")" ]; then
        applied=$((applied + 1))
    else
        fail_step "apply-$draft" "the proposal was not applied"
    fi
done
if [ "$applied" -eq 2 ]; then
    pass_step "approvals"
fi

key_json="$(admin audit key 2>&1)"
LOG_KEY="$(printf '%s' "$key_json" | json_field key)"
LOG_SIZE="$(printf '%s' "$key_json" | json_field leaves)"
if [ -n "$LOG_KEY" ] && [ "$LOG_SIZE" = "2" ]; then
    pass_step "approval-log"
else
    fail_step "approval-log" "key=$LOG_KEY size=$LOG_SIZE"
fi

NODE_KEY_BEFORE="$(node_key)"
if [ -n "$NODE_KEY_BEFORE" ] && node_online; then
    pass_step "node-registered"
else
    fail_step "node-registered" "no online node named app1"
fi

# The backup is taken from the running control plane, over the admin socket.
backed_up="$(admin backup --out "$BACKUP" 2>&1)"
backup_status=$?
backup_files="$(printf '%s' "$backed_up" | python3 -c "import json,sys; print(len(json.load(sys.stdin).get('files',[])))" 2>/dev/null)"
backup_schema="$(printf '%s' "$backed_up" | json_field schema_version)"
backup_leaves="$(printf '%s' "$backed_up" | json_field audit_leaves)"
backup_mode="$(lab_compose exec -T node_wan sh -c "stat -c %a $BACKUP" 2>/dev/null | tr -d '
')"
if [ "$backup_status" -eq 0 ] && [ "$backup_files" = "6" ] && [ "$backup_schema" = "3" ] \
    && [ "$backup_leaves" = "2" ] && [ "$backup_mode" = "600" ]; then
    pass_step "backup"
else
    fail_step "backup" "status=$backup_status files=$backup_files schema=$backup_schema leaves=$backup_leaves mode=$backup_mode"
fi

# The restart raises the map counter the node sees above the one in the bundle.
if stop_server && start_server; then
    deadline=$((SECONDS + 120))
    while [ "$SECONDS" -lt "$deadline" ] && ! node_online; do
        sleep 0.5
    done
fi
if node_online; then
    pass_step "restart-after-backup"
else
    fail_step "restart-after-backup" "the node did not come back"
fi

# A restore never runs next to a live server.
refused="$(restore --from "$BACKUP" 2>&1)"
refused_status=$?
if [ "$refused_status" -ne 0 ] && [ "$(printf '%s' "$refused" | json_field code)" = "already_running" ]; then
    pass_step "refuse-while-running"
else
    fail_step "refuse-while-running" "exit=$refused_status $(printf '%s' "$refused" | tail -2 | tr '\n' ' ')"
fi

# Delete the whole data directory: everything the server is, comes back from the
# bundle or not at all.
if stop_server; then
    lab_compose exec -T node_wan rm -rf "$DATA" >/dev/null 2>&1
    if lab_check node_wan test ! -e "$DATA"; then
        pass_step "backup-deleted"
    else
        fail_step "backup-deleted" "the data directory still exists"
    fi
else
    fail_step "backup-deleted" "the control plane did not stop"
fi

restored="$(restore --from "$BACKUP" 2>&1)"
restore_status=$?
restore_network="$(printf '%s' "$restored" | json_field network)"
restore_files="$(printf '%s' "$restored" | python3 -c "import json,sys; print(len(json.load(sys.stdin).get('files',[])))" 2>/dev/null)"
restore_leaves="$(printf '%s' "$restored" | json_field audit_leaves)"
restore_dir_mode="$(lab_compose exec -T node_wan sh -c "stat -c %a $DATA" 2>/dev/null | tr -d '\r')"
restore_key_mode="$(lab_compose exec -T node_wan sh -c "stat -c %a $DATA/server.key" 2>/dev/null | tr -d '\r')"
if [ "$restore_status" -eq 0 ] && [ "$restore_files" = "6" ] && [ "$restore_leaves" = "2" ] \
    && [ -n "$restore_network" ] && [ "$restore_dir_mode" = "700" ] && [ "$restore_key_mode" = "600" ]; then
    pass_step "restore"
else
    fail_step "restore" "status=$restore_status files=$restore_files leaves=$restore_leaves dir=$restore_dir_mode key=$restore_key_mode"
fi

# A non-empty target needs --force; the second restore is the same bundle over
# the files the first one wrote.
again="$(restore --from "$BACKUP" 2>&1)"
again_status=$?
if [ "$again_status" -ne 0 ] && [ "$(printf '%s' "$again" | json_field code)" = "invalid_argument" ]; then
    pass_step "refuse-non-empty"
else
    fail_step "refuse-non-empty" "exit=$again_status $(printf '%s' "$again" | tail -2 | tr '\n' ' ')"
fi
forced="$(restore --from "$BACKUP" --force 2>&1)"
forced_status=$?
if [ "$forced_status" -eq 0 ] && [ "$(printf '%s' "$forced" | json_field audit_leaves)" = "2" ]; then
    pass_step "force"
else
    fail_step "force" "exit=$forced_status $(printf '%s' "$forced" | tail -2 | tr '\n' ' ')"
fi

# The first start after a restore verifies the approval log checkpoint
# signature; a bad one would refuse to start instead of serving.
if start_server; then
    started="$(admin audit key 2>&1)"
    if [ "$(printf '%s' "$started" | json_field leaves)" = "2" ]; then
        pass_step "restart"
    else
        fail_step "restart" "the restored log reports $(printf '%s' "$started" | json_field leaves) entries"
    fi
else
    fail_step "restart" "the restored control plane did not start"
    echo "=== restart diagnostics" >&2
    lab_compose exec -T node_wan tail -20 /tmp/server.log >&2 2>/dev/null || true
fi

# The node process never restarted and never saw the join key again: it must
# come back with the same NodeId it registered with before the backup.
deadline=$((SECONDS + 120))
while [ "$SECONDS" -lt "$deadline" ]; do
    if node_online; then
        break
    fi
    sleep 0.5
done
NODE_KEY_AFTER="$(node_key)"
if [ -n "$NODE_KEY_AFTER" ] && [ "$NODE_KEY_AFTER" = "$NODE_KEY_BEFORE" ] && node_online; then
    pass_step "same-identity"
else
    fail_step "same-identity" "before=$NODE_KEY_BEFORE after=$NODE_KEY_AFTER"
fi

# The log is still the same append-only history: the export verifies offline.
exported="$(admin audit export --out "$EXPORT_DIR" 2>&1)"
verified="$(lab_compose exec -T node_wan "$LATCHET" --json audit verify "$EXPORT_DIR" --log-key "$LOG_KEY" 2>&1)"
verify_status=$?
if [ "$(printf '%s' "$exported" | json_field leaves)" = "2" ] && [ "$verify_status" -eq 0 ] \
    && [ "$(printf '%s' "$verified" | json_field size)" = "2" ]; then
    pass_step "audit-verifies-offline"
else
    fail_step "audit-verifies-offline" "export=$(printf '%s' "$exported" | json_field leaves) exit=$verify_status"
fi

# The restored log keeps growing instead of forking or restarting its history.
write_draft /tmp/s35-draft-3.json '{"rules":[{"src":["tag:app"],"dst":["tag:db"],"ports":["tcp:8000","tcp:8001"]}],"tests":[{"src":"tag:app","dst":"tag:db","port":"tcp:22","expect":"deny"}],"endpoints":[]}'
if [ -n "$(apply_draft /tmp/s35-draft-3.json)" ]; then
    continued="$(admin audit export --out "$EXPORT_DIR" 2>&1)"
    verified="$(lab_compose exec -T node_wan "$LATCHET" --json audit verify "$EXPORT_DIR" --log-key "$LOG_KEY" --previous "$EXPORT_DIR/checkpoint.txt" 2>&1)"
    verify_status=$?
    if [ "$(printf '%s' "$continued" | json_field leaves)" = "3" ] && [ "$verify_status" -eq 0 ]; then
        pass_step "log-continues"
    else
        fail_step "log-continues" "leaves=$(printf '%s' "$continued" | json_field leaves) exit=$verify_status"
    fi
else
    fail_step "log-continues" "the third proposal was not applied"
fi

# A map older than the one the node holds would be ignored without a word.
write_draft /tmp/s35-draft-4.json '{"rules":[{"src":["*"],"dst":["*"],"ports":["*"]}],"tests":[],"endpoints":[]}'
if [ -n "$(apply_draft /tmp/s35-draft-4.json)" ]; then
    lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $(lab_binary node-wait) --name app2 --state-dir ${NODE_STATE}2 --interval-ms 1000 --seconds 120 >/tmp/s35-node2.log 2>&1"
    if lab_wait_for_text node_a "$NODE_LOG" '"app2"' 60; then
        pass_step "maps-advance"
    else
        fail_step "maps-advance" "the running node never saw the new peer"
    fi
else
    fail_step "maps-advance" "the proposal was not applied"
fi

result_emitted=1
lab_result "$SCENARIO" "$ok" "$detail"
[ "$ok" = true ]
