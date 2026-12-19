#!/usr/bin/env bash
# lab: exclusive
# Both the topology reset and the membership checks have fixed deadlines.
# Exercise signed member limits, member expiry, and session recovery on live nodes.
# Usage: bash lab/lock.sh bash lab/scenarios/lock-members.sh
set -euo pipefail
source "$(dirname "$0")/../lib.sh"

export LAB_SERVER=embedded LAB_LOCKED=0
lab_compose() { lab_compose_timeout 30 "$@"; }
CLI=$(lab_binary latchet)
SERVER=$(lab_binary latchet-server)
SECRETS=/lab-secrets/lock-members
KEY=$SECRETS/network.key
FIRST=/tmp/lock-members-first
TIMED=/tmp/lock-members-timed
OBSERVER=/tmp/lock-members-observer
REJECTED=/tmp/lock-members-rejected
step=topology
result=false
detail=""

cleanup() {
    local status=$?
    if [ "$result" = true ]; then
        lab_result lock-members true "$detail"
    else
        lab_result lock-members false "$detail$step:FAIL(exit $status);"
    fi
    if [ "$step" != topology ]; then
        exec_in 8 node_wan rm -f "$KEY" "$KEY.proof" "$KEY.policy" \
            "$SECRETS/limited" "$SECRETS/second" "$SECRETS/timed" "$SECRETS/observer" || true
    fi
    # Tearing down all 40 lab containers and 21 bridge networks takes ~19s idle and >25s under load.
    lab_compose_timeout 90 down --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'printf "lock-members: %s failed at line %s\n" "$step" "$LINENO" >&2' ERR
pass() { detail="$detail$step:ok;"; }
exec_in() { lab_compose_timeout "$1" exec -T "${@:2}"; }
admin() { exec_in 15 node_wan "$SERVER" --json --data "$LATCHET_LAB_DATA" admin "$@"; }
cli() {
    local service=$1 state=$2
    shift 2
    exec_in 15 "$service" "$CLI" --json --state-dir "$state" "$@"
}
json_field() { python3 -c 'import json,sys; print(json.load(sys.stdin)[sys.argv[1]])' "$1"; }
policy_version() {
    exec_in 4 node_wan python3 -c '
import json, sys
from pathlib import Path
state = json.loads(Path(sys.argv[1]).read_text())
print(state["policy_version"])
' "$LATCHET_LAB_DATA/server.json"
}
apply_policy() {
    local proposal review digest
    proposal=$(admin policy propose /tmp/lock-members-policy.json | json_field id)
    review=$(admin policy diff "$proposal" --network-key "$KEY" "$@")
    digest=$(json_field signed_digest <<<"$review")
    admin policy apply "$proposal" --network-key "$KEY" --reviewed-digest "$digest" "$@" >/dev/null
}
issue() {
    local file=$1
    shift
    admin key create --network-key "$KEY" --tags lab "$@" |
        exec_in 10 node_wan python3 -c '
import json, os, sys
from pathlib import Path
os.umask(0o077)
Path(sys.argv[1]).write_text(json.load(sys.stdin)["token"])
' "$SECRETS/$file"
}
start_node() {
    local service=$1 state=$2 name=$3 token=$4
    lab_compose_timeout 8 exec -T -d "$service" sh -ec '
        LATCHET_JOIN=$(cat "$1"); export LATCHET_JOIN
        exec "$2" --json --state-dir "$3" up --name "$4" >"$3.out" 2>"$3.log"
    ' sh "$SECRETS/$token" "$CLI" "$state" "$name"
    wait_for 22 exec_in 3 "$service" grep -qF '"event":"started"' "$state.out"
}
wait_for() {
    local deadline=$((SECONDS + $1))
    shift
    until "$@" 2>/dev/null; do
        [ "$SECONDS" -lt "$deadline" ] || return 1
        sleep 0.5
    done
}
peers_are() {
    local service=$1 state=$2
    shift 2
    cli "$service" "$state" peers | python3 -c '
import json, sys
peers = {peer["name"]: peer["key"] for peer in json.load(sys.stdin)["peers"]}
assert peers == dict(arg.split("=", 1) for arg in sys.argv[1:]), peers
' "$@"
}
accepted_policy_is() {
    exec_in 4 "$1" python3 -c '
import json, sys
from pathlib import Path
state = json.loads((Path(sys.argv[1]) / "lock.json").read_text())
assert state["policy_version"] == int(sys.argv[2])
' "$2" "$3"
}
wait_until() {
    local now remaining
    now=$(exec_in 4 node_wan date +%s)
    remaining=$(($1 - now))
    [ "$remaining" -gt 0 ] && [ "$remaining" -le 55 ] || return 1
    sleep "$((remaining + 1))"
}

lab_compose_timeout 90 down --remove-orphans >/dev/null
timeout 180 bash "$LAB_DIR/up.sh" --no-check >/dev/null

step=locked-network
exec_in 8 node_wan sh -ec 'umask 077; mkdir -p "$1"' sh "$SECRETS"
lab_network_init --no-relay --lock --network-key-out "$KEY"
lab_server_start
exec_in 8 node_wan sh -ec 'cat > /tmp/lock-members-policy.json' <<'JSON'
{"rules":[{"src":["tag:lab"],"dst":["tag:lab"],"ports":["tcp:8800"]}],"tests":[],"endpoints":[]}
JSON
apply_policy
initial_policy=$(policy_version)
issue limited
issue timed --name timed
issue observer --name observer
pass

step=grant-member-limit
# Both secrets can be used once. Reuse the issuer's signed grant so a used
# transport secret cannot hide a missing signed member-count check.
exec_in 12 node_wan python3 - "$LATCHET_LAB_DATA/admin.sock" "$SECRETS" <<'PY'
import base64
import json
import os
import socket
import sys
from pathlib import Path


def decode(token):
    prefix, payload = token.split(".", 1)
    return prefix, json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))


secrets = Path(sys.argv[2])
_, first = decode((secrets / "limited").read_text())
request = json.dumps({
    "id": 1, "command": "key.create", "params": {"lock_grant": first["g"]},
}).encode()
with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
    stream.settimeout(8)
    stream.connect(sys.argv[1])
    stream.sendall(len(request).to_bytes(4, "big") + request)
    with stream.makefile("rb") as reply:
        result = json.loads(reply.read(int.from_bytes(reply.read(4), "big")))["result"]
assert result["max_uses"] == 1
prefix, second = decode(result["token"])
assert first["s"] != second["s"]
second.update({field: first[field] for field in ("n", "g", "a")})
payload = base64.urlsafe_b64encode(json.dumps(second, separators=(",", ":")).encode())
os.umask(0o077)
(secrets / "second").write_text(prefix + "." + payload.decode().rstrip("="))
PY
start_node node_a "$FIRST" first limited
first_key=$(cli node_a "$FIRST" status | json_field node)
status=0
error=$(exec_in 15 node_b sh -ec '
    LATCHET_JOIN=$(cat "$1"); export LATCHET_JOIN
    exec timeout 12 "$2" --json --state-dir "$3" up --name second
' sh "$SECRETS/second" "$CLI" "$REJECTED") || status=$?
[ "$status" -eq 1 ]
[ "$(json_field code <<<"$error")" = join_secret_invalid ]
start_node node_a2 "$TIMED" timed timed
timed_key=$(cli node_a2 "$TIMED" status | json_field node)
wait_for 15 peers_are node_a2 "$TIMED" "first=$first_key"
cli node_a2 "$TIMED" ping first | python3 -c 'import json,sys; assert json.load(sys.stdin)["node"] == sys.argv[1]' "$first_key"
pass

step=install-signed-member-deadline
# The CLI always issues a declaration without member_until. Replace the timed
# peer's proof in the stopped controller fixture and leave its node record and
# the signed policy unchanged. The observer must filter the still-listed peer.
exec_in 5 node_wan pkill -TERM -x latchet-server
wait_for 10 exec_in 4 node_wan sh -ec '! pgrep -x latchet-server >/dev/null'
expires=$(exec_in 10 node_wan python3 - "$SECRETS/timed" "$LATCHET_LAB_DATA/server.json" "$timed_key" <<'PY'
import base64
import json
import subprocess
import sys
import tempfile
import time
from pathlib import Path


def decode(value):
    return base64.urlsafe_b64decode(value + "=" * (-len(value) % 4))


token = json.loads(decode(Path(sys.argv[1]).read_text().split(".", 1)[1]))
path = Path(sys.argv[2])
state = json.loads(path.read_text())
proof = next(proof for proof in state["lock"]["members"] if proof["node"] == sys.argv[3])
assert proof["grant"] == token["g"]
unsigned = decode(proof["member"])[:-64]
assert unsigned.startswith(b"latchet-lock-member-2") and unsigned[-1:] == b"\x00"
expires = int(time.time()) + 55
member = unsigned[:-1] + b"\x01" + expires.to_bytes(8, "big")
with tempfile.TemporaryDirectory() as directory:
    key = Path(directory) / "key.der"
    message = Path(directory) / "member"
    key.write_bytes(decode(token["a"]))
    message.write_bytes(member)
    signature = subprocess.check_output([
        "openssl", "pkeyutl", "-sign", "-rawin", "-keyform", "DER",
        "-inkey", str(key), "-in", str(message),
    ])
proof["member"] = base64.urlsafe_b64encode(member + signature).decode().rstrip("=")
path.write_text(json.dumps(state))
print(expires)
PY
)
lab_server_start
wait_for 12 admin status >/dev/null
start_node node_a2 "$OBSERVER" observer observer
wait_for 15 peers_are node_a2 "$OBSERVER" "first=$first_key" "timed=$timed_key"
accepted_policy_is node_a2 "$OBSERVER" "$initial_policy"
observed_map=$(cli node_a2 "$OBSERVER" status | json_field map_version)
pass

step=remove-expired-member-from-verified-map
wait_until "$expires"
# Publishing a port refreshes the map without changing the signed policy.
lab_compose_timeout 8 exec -T -d node_a socat TCP-LISTEN:18800,bind=127.0.0.1,reuseaddr,fork EXEC:cat
wait_for 6 exec_in 3 node_a grep -qF :4970 /proc/net/tcp
cli node_a "$FIRST" expose add 18800 --as 8800 >/dev/null
wait_for 15 peers_are node_a2 "$OBSERVER" "first=$first_key"
[ "$(cli node_a2 "$OBSERVER" status | json_field map_version)" -gt "$observed_map" ]
[ "$(policy_version)" = "$initial_policy" ]
accepted_policy_is node_a2 "$OBSERVER" "$initial_policy"
admin node list | python3 -c '
import json, sys
assert "timed" in {node["name"] for node in json.load(sys.stdin)["nodes"]}
'
pass

step=block-new-session-after-policy-expiry
# The observer has never opened a session to first, so ping needs a handshake.
policy_deadline=$(($(exec_in 4 node_wan date +%s) + 25))
apply_policy --not-after "$policy_deadline"
expiring_policy=$(policy_version)
wait_for 12 accepted_policy_is node_a2 "$OBSERVER" "$expiring_policy"
wait_for 12 accepted_policy_is node_a "$FIRST" "$expiring_policy"
wait_until "$policy_deadline"
error=$(cli node_a2 "$OBSERVER" ping first) && exit 1
[ "$(json_field code <<<"$error")" = policy_denied ]
[[ $(json_field message <<<"$error") == *"signed network policy expired"* ]]
pass

step=replacement_map_restores_new_session
apply_policy
replacement=$(policy_version)
[ "$replacement" -gt "$expiring_policy" ]
wait_for 15 accepted_policy_is node_a2 "$OBSERVER" "$replacement"
wait_for 15 accepted_policy_is node_a "$FIRST" "$replacement"
peers_are node_a2 "$OBSERVER" "first=$first_key"
cli node_a2 "$OBSERVER" ping first | python3 -c 'import json,sys; assert json.load(sys.stdin)["node"] == sys.argv[1]' "$first_key"
pass
result=true
