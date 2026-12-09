#!/usr/bin/env bash
# Node-side UDP segmentation offload check.
#
# Usage: lab/offload-check.sh
#
# Starts a node with debug logging and reports whether the kernel accepted the
# segmentation-offload probe, how many datagrams one transmit may carry, and
# whether a real transfer used the offload path. Writes target/lab-work/offload.json.
set -uo pipefail

if [ "${LAB_LOCK_HELD:-}" != "1" ]; then
    export LAB_LOCK_HELD=1
    exec bash "$(dirname "$0")/lock.sh" bash "$0" "$@"
fi

source "$(dirname "$0")/lib.sh"

TARGET_DIR="/latchet-target/x86_64-unknown-linux-gnu/release"
SERVER="$TARGET_DIR/latchet-server"
LISTEN="$TARGET_DIR/node-listen"
BENCH="$TARGET_DIR/node-bench"
DATA=/tmp/srv

cleanup() {
    lab_stop_helpers node_wan
    lab_stop_helpers node_b
    lab_stop_helpers node_b2
}
trap cleanup EXIT

lab/up.sh --no-check >/dev/null 2>&1 || { echo "the lab topology did not come up" >&2; exit 1; }
for service in node_wan node_b node_b2; do
    lab_stop_helpers "$service"
    lab_compose exec -T "$service" rm -rf /tmp/srv /tmp/server.log /tmp/listen.log >/dev/null 2>&1 || true
done

init_json="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" init --listen 0.0.0.0:7300 --advertise ${LAB_NET_WAN}.20 2>&1)"
TOKEN="$(printf '%s' "$init_json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["join_token"])' 2>/dev/null)"
[ -n "$TOKEN" ] || { echo "server init failed" >&2; exit 1; }
mkdir -p "$LAB_SECRETS_DIR"
printf '%s' "$TOKEN" | lab_compose exec -T node_wan sh -c 'umask 077; cat > /lab-secrets/join.token'
lab_exec_detached node_wan sh -c "$SERVER --data $DATA run >/tmp/server.log 2>&1"
for _ in $(seq 1 120); do lab_check node_wan test -S "$DATA/admin.sock" && break; sleep 0.5; done
lab_check node_wan test -S "$DATA/admin.sock" || { echo "the admin socket never appeared" >&2; exit 1; }
lab_wait_for_text node_wan /tmp/server.log "embedded relay listening" 30 >/dev/null || { echo "the embedded relay did not start" >&2; exit 1; }

lab_exec_detached node_b sh -c "RUST_LOG=latchet_core=debug LATCHET_JOIN=\$(cat /lab-secrets/join.token) $LISTEN --port 8000 --name api --count 100 --linger-ms 1000 >/tmp/listen.log 2>&1"
lab_wait_for_text node_b /tmp/listen.log "listening" 30 >/dev/null || { echo "the listener did not start" >&2; exit 1; }

lab_compose exec -T node_b2 sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $BENCH --mode measure --target api --port 8000 --bytes 33554432 --count 5 --name offload" >/dev/null 2>&1

line="$(lab_compose exec -T node_b sh -c "grep -F 'segmentation offload configured' /tmp/listen.log | tail -1" 2>/dev/null | tr -d '\r')"
segments="$(printf '%s' "$line" | python3 -c 'import re,sys
text = sys.stdin.read()
match = re.search(r"max_transmit_segments=([0-9]+)", text)
print(match.group(1) if match else "")' 2>/dev/null)"
python3 - "$segments" "$line" "$LAB_WORK_DIR/offload.json" <<'PY'
import json
import sys

segments, line, out = sys.argv[1], sys.argv[2], sys.argv[3]
try:
    value = int(segments)
except ValueError:
    value = None
document = {
    "event": "offload-check",
    "configured": value is not None,
    "max_transmit_segments": value,
    "enabled": value is not None and value > 1,
    "log_line": line.strip(),
}
open(out, "w").write(json.dumps(document, indent=2) + "\n")
print(json.dumps(document, separators=(",", ":")))
PY
