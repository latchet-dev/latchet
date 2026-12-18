#!/usr/bin/env bash
# Exercise one long-lived listener through a replica crash.
# Usage: LAB_SLOT=50 bash lab/run-all.sh multi-replica
set -euo pipefail
source "$(dirname "$0")/../lib.sh"
source "$LAB_DIR/tun-lib.sh"
scenario=multi-replica
step=setup
finish() {
    local rc=$?
    for n in a b c d e; do lab_stop_helpers "node_$n" || true; done
    if ((rc)); then lab_result "$scenario" false "$step"; else lab_result "$scenario" true "$step"; fi
}
trap finish EXIT
tl_setup
policy() {
    printf '%s\n' "$1" | lab_compose exec -T node_wan sh -c 'cat >/tmp/multi-policy.json'
    local id
    id=$(lab_control_policy_propose /tmp/multi-policy.json | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
    lab_control_policy_apply "$id" >/dev/null
}
policy '{"rules":[],"tests":[],"endpoints":[]}'
tl_up node_a caller /tmp/mr-a
for n in b c d; do tl_peer "node_$n" "$n" "/tmp/mr-$n"; done
tl_admin name add "web.$SUFFIX" --node b --node c --node d >/dev/null
step=admission
tl_peer node_e web /tmp/mr-e
tl_admin node list | python3 -c 'import json,sys; assert "web-2" in [n["name"] for n in json.load(sys.stdin)["nodes"]]'
caller() { lab_compose exec -T node_a "$LATCHET" --state-dir /tmp/mr-a "$@"; }
caller peers --json | python3 -c 'import json,sys; assert not json.load(sys.stdin)["peers"]'
policy '{"rules":[{"src":["node:caller"],"dst":["node:b","node:c","node:d","node:web-2"],"ports":["tcp:8000","udp:9000"]}],"tests":[],"endpoints":[]}'
step=forward
for _ in {1..30}; do
    if caller forward add 18080 web:8000 >/dev/null 2>&1; then break; fi
    sleep 1
done
request() { lab_compose exec -T node_a curl -fsS --max-time 5 http://127.0.0.1:18080/ | tr -d '\r\n'; }
before=
for _ in {1..6}; do before+="$(request)"; done
[[ "$before" == *b* && "$before" == *c* && "$before" == *d* && "$before" != *[!bcd]* ]]
step=crash
lab_compose exec -T node_b sh -c 'kill -9 "$(pgrep -o -x latchet)"'
after=
for _ in {1..6}; do after+="$(request)"; done
[[ "$after" == *c* && "$after" == *d* && "$after" != *[!cd]* ]]
# Stop only the HTTP backend due next in the rotation. The node stays up.
next=${after:0:1}
step="stop backend on $next after=$after"
lab_compose exec -T "node_$next" pkill -9 -f '[i]dentity_http.py'
step="request after refusal on $next"
fallback=$(request)
step="refused=$next fallback=$fallback"
[[ "$fallback" == [cd] && "$fallback" != "$next" ]]
step=udp-reselection
tl_admin name add "echo.$SUFFIX" --node c >/dev/null
caller forward add 19000 echo:9000 --udp >/dev/null
# Keep the forward's source tuple fixed through withdrawal and recovery.
udp_probe() {
    lab_compose exec -T node_a python3 - <<'PYCODE'
import os, socket
s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
s.bind(("127.0.0.1", 29000))
s.settimeout(2)
data = os.urandom(12)
s.sendto(data, ("127.0.0.1", 19000))
try:
    assert s.recv(128) == data
except socket.timeout:
    raise SystemExit(2)
PYCODE
}
for _ in {1..10}; do if udp_probe; then break; fi; done
udp_probe
tl_admin name remove "echo.$SUFFIX" >/dev/null
step=udp-no-replicas
for _ in {1..10}; do if ! udp_probe; then break; fi; sleep 1; done
rc=0
udp_probe || rc=$?
[[ $rc == 2 ]]
step=udp-recovery
tl_admin name add "echo.$SUFFIX" --node d >/dev/null
for _ in {1..10}; do if udp_probe; then break; fi; done
udp_probe
lab_compose exec -T node_d grep -q '^echo 12$' /tmp/udp-echo-d.out
step="before=$before after=$after refused=$next fallback=$fallback"
