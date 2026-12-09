#!/usr/bin/env bash
# Workload for the direct-path CPU profile: the control plane, a listener and a
# dialer together in one container, transferring over the loopback direct path until
# the timeout. Run by lab/profile.sh inside the perf container.
#
# Usage: direct.sh SECONDS
set -uo pipefail

SECONDS_TO_RUN="${1:-20}"
TARGET_DIR="/latchet-target/x86_64-unknown-linux-gnu/release"
SERVER="$TARGET_DIR/latchet-server"
LISTEN="$TARGET_DIR/node-listen"
BENCH="$TARGET_DIR/node-bench"
DATA=/tmp/prof-srv
TOKEN_FILE=/tmp/prof-token

rm -rf "$DATA" "$TOKEN_FILE"
init="$(/latchet-target/x86_64-unknown-linux-gnu/release/latchet-server --json --data "$DATA" init --listen 127.0.0.1:7300 --relay 127.0.0.1:7301 --advertise 127.0.0.1 2>&1)"
TOKEN="$(printf '%s' "$init" | python3 -c 'import json,sys; print(json.load(sys.stdin)["join_token"])')"
printf '%s' "$TOKEN" >"$TOKEN_FILE"
$SERVER --data "$DATA" run >/tmp/prof-server.log 2>&1 &
server_pid=$!
for _ in $(seq 1 100); do
    [ -S "$DATA/admin.sock" ] && break
    sleep 0.1
done
LATCHET_JOIN="$(cat "$TOKEN_FILE")" $LISTEN --port 8000 --name api --count 100000 --linger-ms 1000 >/tmp/prof-listen.log 2>&1 &
listen_pid=$!
for _ in $(seq 1 100); do
    grep -q '"listening"' /tmp/prof-listen.log 2>/dev/null && break
    sleep 0.1
done

end=$((SECONDS + SECONDS_TO_RUN))
while [ "$SECONDS" -lt "$end" ]; do
    LATCHET_JOIN="$(cat "$TOKEN_FILE")" $BENCH --mode measure --target api --port 8000 --bytes 134217728 --count 5 --name prof >/dev/null 2>&1
done

kill "$listen_pid" "$server_pid" 2>/dev/null || true
wait 2>/dev/null || true
