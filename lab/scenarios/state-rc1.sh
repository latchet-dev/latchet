#!/usr/bin/env bash
# state-rc1: a node state directory written by the first release candidate is
# still read by this build, and the node comes back with the same identity.
#
# The first release candidate binary (path in RC1_BINARY) joins the lab network
# and stops; the binary under test starts on the same state directory without a
# join key. A state file in the layout before that candidate (version 1 without
# the network range) is refused as `state_old`, and broken JSON as `state_corrupt`.
#
# Usage: RC1_BINARY=/path/to/latchet-0.1.0-rc.1 lab/scenarios/state-rc1.sh
set -euo pipefail
source "$(dirname "$0")/../lib.sh"
SCENARIO=state-rc1
LATCHET="$(lab_binary latchet)"
RC1_BINARY="${RC1_BINARY:?set RC1_BINARY to the release candidate latchet binary}"
STATE=/tmp/rc1-state
step=topology
cleanup() {
    local status=$?
    if [ "$status" -ne 0 ]; then
        lab_result "$SCENARIO" false "$step failed"
    fi
    lab_compose exec -T node_a sh -c "pkill -f 'latchet.* up .*$STATE' || true" >/dev/null 2>&1 || true
    lab_stop_helpers node_a
}
trap cleanup EXIT

status_of() { # BINARY -> prints "node name ip6" when registered
    lab_compose_timeout 15 exec -T node_a "$1" --json --state-dir "$STATE" status 2>/dev/null | python3 -c '
import json, sys
s = json.load(sys.stdin)
assert s["control"]["state"] == "registered"
print(s["node"], s["name"], s["ip6"])'
}

wait_status() { # BINARY
    local deadline=$((SECONDS + 40))
    until status_of "$1" 2>/dev/null; do
        [ "$SECONDS" -lt "$deadline" ] || { lab_compose exec -T node_a tail -20 "$STATE.log" >&2 || true; return 1; }
        sleep 0.5
    done
}

lab_reset
lab_network_init --no-relay
lab_server_start
lab_compose exec -T node_a rm -rf "$STATE" "$STATE.log"
docker cp "$RC1_BINARY" "${LATCHET_LAB_PROJECT}-node-a:/tmp/latchet-rc1"
lab_compose exec -T node_a chmod 0755 /tmp/latchet-rc1

step=rc1-joins
lab_exec_detached node_a sh -c 'export LATCHET_JOIN="$(cat /lab-secrets/join.token)"; exec /tmp/latchet-rc1 up --name rc1-node --state-dir "$1" >"$1.log" 2>&1' sh "$STATE"
joined="$(wait_status /tmp/latchet-rc1)"
lab_compose exec -T node_a /tmp/latchet-rc1 --state-dir "$STATE" down >/dev/null
sleep 2
# What the candidate wrote: version 1 with the network range.
lab_compose exec -T node_a python3 -c '
import json, sys
state = json.load(open(sys.argv[1] + "/state.json"))
assert state["version"] == 1 and "range" in state["network"], state
' "$STATE"

step=upgrade
# No join key: the identity comes from the state directory alone.
lab_exec_detached node_a sh -c 'unset LATCHET_JOIN; exec "$1" up --state-dir "$2" >"$2.log" 2>&1' sh "$LATCHET" "$STATE"
[ "$(wait_status "$LATCHET")" = "$joined" ]
lab_compose exec -T node_a "$LATCHET" --state-dir "$STATE" down >/dev/null
sleep 2

step=before-the-candidate
# The layout written before the candidate: version 1, no network range.
lab_compose exec -T node_a python3 -c '
import json, sys
path = sys.argv[1] + "/state.json"
state = json.load(open(path))
del state["network"]["range"]
json.dump(state, open(path, "w"))
' "$STATE"
result=0
output="$(lab_compose exec -T node_a "$LATCHET" --json up --state-dir "$STATE" 2>&1)" || result=$?
[ "$result" -eq 78 ]
printf '%s' "$output" | python3 -c '
import json, sys
error = json.loads(sys.stdin.read().strip().splitlines()[-1])
assert error["code"] == "state_old", error
assert "written by an older Latchet" in error["message"], error
assert "format" not in error["message"] and "missing field" not in error["message"], error
'
lab_compose exec -T node_a sh -c 'printf "{ not json" > "$1/state.json"' sh "$STATE"
result=0
output="$(lab_compose exec -T node_a "$LATCHET" --json up --state-dir "$STATE" 2>&1)" || result=$?
printf '%s' "$output" | python3 -c '
import json, sys
error = json.loads(sys.stdin.read().strip().splitlines()[-1])
assert error["code"] == "state_corrupt", error
'

step=finish
lab_result "$SCENARIO" true "a state directory from the first release candidate keeps its identity; the layout before it is state_old; broken JSON is state_corrupt"
