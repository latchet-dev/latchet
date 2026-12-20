#!/usr/bin/env bash
# A policy grant must update peer-relay scopes while a 0.2.0 peer stays online.
# Usage: lab/scenarios/peer-relay-policy.sh
set -euo pipefail
source "$(dirname "$0")/../lib.sh"
source "$LAB_DIR/tun-lib.sh"

SCENARIO=peer-relay-policy
step=setup
old="$(lab_container legacy)"
finish() {
    local rc=$?
    docker rm -f "$old" >/dev/null 2>&1 || true
    lab_stop_helpers node_a node_d node_wan node_standby
    if ((rc)); then lab_result "$SCENARIO" false "$step"; else lab_result "$SCENARIO" true "$step"; fi
}
trap finish EXIT
tl_setup
mapfile -t lock_args < <(lab_lock_args)
policy() {
    local id
    lab_exec node_wan sh -c 'cat >/tmp/scope.json' <<<"$1"
    id=$(lab_control_policy_propose /tmp/scope.json | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
    lab_control_policy_apply "$id" "${lock_args[@]}" >/dev/null
}
state=/tmp/caller
caller() { lab_exec node_a "$LATCHET" --json --state-dir "$state" "$@"; }
wait_peers() {
    local deadline=$((SECONDS + 15))
    until caller peers | python3 -c '
import json,sys
sys.exit(sorted(p["name"] for p in json.load(sys.stdin)["peers"]) != sys.argv[1:])
' "$@"; do
        ((SECONDS < deadline)) || return 1
        sleep 0.5
    done
}

# Keep the legacy peer visible so the server must enumerate eligible peers.
step=legacy
export LATCHET_JOIN="$LATCHET_LAB_TOKEN"
docker run --rm -d --name "$old" --network "$(lab_network wan)" -e LATCHET_JOIN \
    ghcr.io/latchet-dev/latchet:0.2.0 up --name legacy --state-dir /var/lib/latchet >/dev/null
unset LATCHET_JOIN
deadline=$((SECONDS + 30))
until docker exec "$old" latchet --state-dir /var/lib/latchet status --ready >/dev/null 2>&1; do
    ((SECONDS < deadline)) || exit 1
    sleep 0.5
done
policy '{"rules":[{"src":["*"],"dst":["node:legacy"],"ports":["tcp:8000"]}],"tests":[],"endpoints":[]}'

# The caller can reach the relay host, but neither the target nor the platform relay.
step=before-grant
lab_exec node_a sh -ec "
    iptables -A OUTPUT -p udp ! -d $LAB_NET_WAN.21 -j DROP
    iptables -A OUTPUT -p tcp --dport 7301 -j DROP
"
# A locked network's initial grant admitted the legacy node only.
lab_control_key_create "${lock_args[@]}" --reusable --max-uses 4 |
    python3 -c 'import json,sys; print(json.load(sys.stdin)["token"], end="")' |
    lab_exec node_wan sh -c 'cat >/lab-secrets/join.token'
tl_up node_standby edge /tmp/edge
tl_peer node_d target /tmp/target
tl_up node_a caller /tmp/caller
wait_peers legacy
if [[ $LAB_LOCKED == 0 ]]; then
    tl_up node_a tagged /tmp/tagged
fi

step=grant
policy '{"rules":[{"src":["*"],"dst":["node:legacy"],"ports":["tcp:8000"]},{"src":["node:caller","tag:web"],"dst":["node:target"],"ports":["tcp:8000"]}],"tests":[],"endpoints":[]}'
wait_peers legacy target
step=relay-after-grant
check_relay() {
    caller forward add "$1" target:8000 >/dev/null
    [[ $(lab_exec node_a curl -fsS --max-time 15 "http://127.0.0.1:$1/") == target ]]
    caller peers | python3 -c '
import json,sys
assert any(p["name"] == "target" and (p.get("path") or "").startswith("peer-relay:") for p in json.load(sys.stdin)["peers"])
'
}
check_relay 18080

# A signed declaration fixes the node's tags in a locked network.
if [[ $LAB_LOCKED == 0 ]]; then
    step=tag
    state=/tmp/tagged
    wait_peers legacy
    tl_admin node tags tagged --add web >/dev/null
    wait_peers legacy target
    step=relay-after-tag
    check_relay 18081
fi
