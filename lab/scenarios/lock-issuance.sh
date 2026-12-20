#!/usr/bin/env bash
# lab: dedicated
# Both the topology reset and the membership checks have fixed deadlines.
# Exercise locked CLI issuance and session admission with no new control maps.
# Usage: bash lab/lock.sh bash lab/scenarios/lock-issuance.sh
set -euo pipefail
source "$(dirname "$0")/../lib.sh"

CLI="$(lab_binary latchet)"
KEY=/lab-secrets/lock-issuance.key
TOKENS=/lab-secrets/lock-issuance-tokens
MEMBER=/tmp/lock-issuance-member
FRESH=/tmp/lock-issuance-fresh
REJECTED=/tmp/lock-issuance-rejected
RELEASE=/tmp/lock-issuance-release
step=topology
result=false
detail=""
cleanup() {
    local status=$?
    if [ "$result" = true ]; then
        lab_result lock-issuance true "$detail"
    else
        lab_result lock-issuance false "$detail$step:FAIL(exit $status);"
    fi
    if [ "$step" != topology ]; then
        timeout 90 bash "$LAB_DIR/down.sh" >/dev/null 2>&1 || true
        # The lab-secrets mount survives container removal.
        rm -f "$LAB_SECRETS_DIR/lock-issuance.key"{,.proof,.policy}
        rm -f "$LAB_SECRETS_DIR/lock-issuance-tokens/"{timed,anchor,fresh,tampered}
    fi
}
trap cleanup EXIT
pass() { detail="$detail$step:ok;"; }

start_cli() {
    local service="$1" state="$2" name="$3" token="${4}"
    lab_exec_detached "$service" sh -ec '
        if [ -n "$1" ]; then
            LATCHET_JOIN=$(cat "$1"); export LATCHET_JOIN
        else
            unset LATCHET_JOIN
        fi
        export RUST_LOG=latchet_core::session=debug
        exec "$2" --json --state-dir "$3" up --name "$4" >"$3.out" 2>"$3.log"
    ' sh "$token" "$CLI" "$state" "$name"
    lab_wait_for_text "$service" "$state.out" '"event":"started"' 18
}

cli() {
    local service="$1" state="$2"
    shift 2
    lab_compose_timeout 18 exec -T "$service" "$CLI" --json --state-dir "$state" "$@"
}

map_version() { cli "$1" "$2" status | python3 -c 'import json,sys; v=json.load(sys.stdin).get("map_version",0); sys.exit(0 if v>0 else 1); print(v)'; }

timeout 90 bash "$LAB_DIR/down.sh" >/dev/null 2>&1
# The existing topology helpers set up the two nodes on the same LAN.
timeout 180 bash "$LAB_DIR/up.sh" --no-check >/dev/null

step=locked-network
export LAB_SERVER=embedded LAB_LOCKED=0
lab_network_init --no-relay --lock --network-key-out "$KEY"
lab_server_start
lab_exec node_wan sh -ec 'cat > /tmp/lock-issuance-policy.json' <<'JSON'
{"rules":[{"src":["tag:lab"],"dst":["tag:lab"],"ports":["tcp:8800"]}],"tests":[],"endpoints":[]}
JSON
proposal=$(lab_control_policy_propose /tmp/lock-issuance-policy.json | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
lab_embedded_policy_apply "$(lab_binary latchet-server)" "$LATCHET_LAB_DATA" "$proposal" \
    --network-key "$KEY" >/dev/null
lab_exec node_wan mkdir -p "$TOKENS"
for name in timed anchor fresh; do
    lab_control_key_create --network-key "$KEY" --tags lab --name "$name" \
        | lab_exec node_wan sh -ec 'umask 077; python3 -c '\''import json,sys; sys.stdout.write(json.load(sys.stdin)["token"])'\'' > "$1"' sh "$TOKENS/$name"
done
pass

step=tampered-key-rejected-with-empty-state
# Change only the network public key. Keep the original grant and signature.
lab_exec node_wan python3 - "$TOKENS" <<'PY'
import base64
import json
import os
import sys
from pathlib import Path

os.umask(0o077)
dir = Path(sys.argv[1])
prefix, payload = (dir / "timed").read_text().split(".", 1)
fields = json.loads(base64.urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
key = fields["n"]
fields["n"] = ("1" if key[0] == "0" else "0") + key[1:]
encoded = base64.urlsafe_b64encode(json.dumps(fields, separators=(",", ":")).encode())
(dir / "tampered").write_text(prefix + "." + encoded.decode().rstrip("="))
PY
status=0
error=$(lab_compose_timeout 12 exec -T node_a sh -ec '
    LATCHET_JOIN=$(cat "$1"); export LATCHET_JOIN
    exec timeout 8 "$2" --json --state-dir "$3" up --name timed
' sh "$TOKENS/tampered" "$CLI" "$REJECTED") || status=$?
[ "$status" -eq 1 ]
python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["code"]=="join_secret_invalid" and "grant failed verification" in d["message"]' <<<"$error"
# Persistent starts take the shared directory lock before reading state.
# Rejection must leave no identity and release that empty lock.
lab_exec node_a python3 - "$REJECTED" <<'PYLOCK'
import fcntl
from pathlib import Path
import sys

directory = Path(sys.argv[1])
lock = directory / "sdk.lock"
assert list(directory.iterdir()) == [lock]
with lock.open("rb") as file:
    assert file.read() == b""
    fcntl.flock(file, fcntl.LOCK_EX | fcntl.LOCK_NB)
PYLOCK
pass

step=locked-cli-joined
# The original one-use token must still work against the real control plane.
start_cli node_a "$MEMBER" timed "$TOKENS/timed"
cli node_a "$MEMBER" status | python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["name"]=="timed" and d["map_version"]>0'
lab_exec node_a test -s "$MEMBER/node.key"
lab_exec node_a test -s "$MEMBER/state.json"
lab_exec node_a test -s "$MEMBER/lock.json"
cli node_a "$MEMBER" down >/dev/null
# Wait for daemon shutdown before editing the on-disk fixture.
shutdown_deadline=$((SECONDS + 12))
while lab_check node_a pgrep -x latchet; do
    [ "$SECONDS" -lt "$shutdown_deadline" ]
    sleep 0.25
done
pass

step=signed-member-deadline
# CLI joins have no member lifetime knob. Re-sign its saved declaration with a
# member deadline using that grant's admission key. The server retains the
# original declaration, so the fresh peer can reach the timed node's inbound
# TLS gate instead of rejecting the dial locally from its own map.
expires=$(lab_exec node_a python3 - "$TOKENS/timed" "$MEMBER/lock.json" <<'PY'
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
assert state["grant"] == token["g"]
# The member's final field is option<u64>, followed by its 64-byte signature.
unsigned = decode(state["member"])[:-64]
assert unsigned.startswith(b"latchet-lock-member-2") and unsigned[-1:] == b"\x00"
expires = int(time.time()) + 70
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
state["member"] = base64.urlsafe_b64encode(member + signature).decode().rstrip("=")
path.write_text(json.dumps(state))
print(expires)
PY
)
start_cli node_a "$MEMBER" timed ""
start_cli node_a2 "$FRESH" fresh "$TOKENS/fresh"
pass

step=established-session-before-expiry
lab_exec_detached node_a socat TCP-LISTEN:18800,bind=127.0.0.1,reuseaddr,fork EXEC:cat
lab_wait_for_text node_a /proc/net/tcp ':4970' 6
cli node_a "$MEMBER" expose add 18800 --as 8800 >/dev/null
lab_exec_detached node_a2 sh -ec '
    LATCHET_JOIN=$(cat "$1"); export LATCHET_JOIN
    exec "$2" --name anchor --target timed --port 8800 --bytes 1048576 \
        --delay-secs 3 --timeout 110 --release-file "$3" >/tmp/lock-anchor.out 2>/tmp/lock-anchor.log
' sh "$TOKENS/anchor" "$(lab_binary node-dial)" "$RELEASE"
# The first full echoed chunk proves the stream was already carrying data.
lab_wait_for_text node_a2 /tmp/lock-anchor.out '"received_bytes":65536' 22
pass

step=wait-for-expiry-with-control-stopped
lab_exec node_wan pkill -KILL -x latchet-server
stop_deadline=$((SECONDS + 5))
while lab_check node_wan pgrep -x latchet-server; do
    [ "$SECONDS" -lt "$stop_deadline" ]
    sleep 0.25
done
[ "$(lab_exec node_a date +%s)" -lt "$expires" ]
member_map=$(map_version node_a "$MEMBER")
fresh_map=$(map_version node_a2 "$FRESH")
# Both nodes use the host realtime clock. Sample it where admission runs.
remaining=$((expires - $(lab_exec node_a date +%s)))
[ "$remaining" -gt 0 ] && [ "$remaining" -le 70 ]
sleep "$((remaining + 1))"
[ "$(lab_exec node_a date +%s)" -ge "$expires" ]
pass

step=new-outbound-session-refused
# Neither probe uses anchor's existing QUIC session.
if error=$(cli node_a "$MEMBER" ping fresh); then exit 1; fi
python3 -c 'import json,sys; d=json.load(sys.stdin); assert d["code"]=="policy_denied" and "has expired" in d["message"]' <<<"$error"
pass

step=new-inbound-session-refused
log_start=$(lab_exec node_a wc -l < /dev/null "$MEMBER.log" | awk '{print $1}')
if error=$(cli node_a2 "$FRESH" ping timed); then exit 1; fi
echo "new-inbound probe error: $error" >&2
# Require evidence that the receiver refused the peer certificate. A timeout
# by itself would also pass if the path never reached the timed node.
lab_exec node_a sh -ec 'tail -n +"$1" "$2" | grep -E "rejected an inbound session.*peer certificate does not carry the expected node key"' \
    sh "$((log_start + 1))" "$MEMBER.log" >&2
pass

step=established-session-continued-without-a-new-map
lab_exec node_a2 touch "$RELEASE"
lab_wait_for_text node_a2 /tmp/lock-anchor.out '"match":true' 18
[ "$(map_version node_a "$MEMBER")" = "$member_map" ]
[ "$(map_version node_a2 "$FRESH")" = "$fresh_map" ]
pass
result=true
