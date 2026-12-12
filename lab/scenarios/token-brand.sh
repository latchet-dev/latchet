#!/usr/bin/env bash
# token-brand: the join key brand is part of its format. Changing only the prefix
# must fail, while the unmodified token authenticates to the current network.
# Usage: lab/scenarios/token-brand.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="token-brand"
lab_reset
trap 'lab_stop_helpers node_wan' EXIT
if ! lab_network_init || ! lab_server_start; then
    lab_result "$SCENARIO" false "the control plane did not start"
    exit 1
fi

CLI="$(lab_binary latchet)"
foreign_report="$(lab_compose exec -T node_a sh -c '
    token=$(cat /lab-secrets/join.token)
    LATCHET_JOIN="foreign1.${token#*.}" "$1" doctor --json --state-dir /tmp/brand-doctor
' sh "$CLI")"
foreign_status=$?

if [ "$foreign_status" -ne 1 ] || ! printf '%s\n' "$foreign_report" | python3 -c '
import json, sys
report = json.load(sys.stdin)
check = next(item for item in report["checks"] if item["name"] == "token")
sys.exit(check["verdict"] != "fail" or check["code"] != "invalid_join_token")'; then
    lab_result "$SCENARIO" false "foreign token was not refused by the token check"
    exit 1
fi

lab_exec_detached node_b sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $(lab_binary node-listen) --name brand-current --port 8000 >/tmp/brand-current.log 2>&1"
trap 'lab_stop_helpers node_b; lab_stop_helpers node_wan' EXIT
if ! lab_wait_for_text node_b /tmp/brand-current.log '"listening"' 30; then
    lab_result "$SCENARIO" false "current token did not join the network"
    exit 1
fi
lab_result "$SCENARIO" true "foreign-token-rejected;current-token-joined"
