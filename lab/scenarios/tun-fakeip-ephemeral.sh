#!/usr/bin/env bash
# tun-fakeip-ephemeral: a stream of short-lived nodes does not wear out the
# pinned table or disturb a long connection.
#
# node_b publishes a TCP echo (8200) and an identity page (8000). node_a runs
# TUN mode and keeps one TCP connection to node_b open by name, sending a line
# every 100 ms and checking the echo. Meanwhile 300 ephemeral nodes, each with
# its own name, join in batches on node_c and node_d and are killed again.
#
# Steps:
#   batches            every batch shows up on node_a with an address in the
#                      pinned range of the block
#   connection-kept    the long connection never failed and kept exchanging
#                      lines through the whole churn
#   peer-address-kept  node_b's address is the same before and after
#   newcomer-pinned    a node joining after the churn gets a pinned address and
#                      answers by name
#
# Usage: lab/scenarios/tun-fakeip-ephemeral.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"
# shellcheck disable=SC2034 # read by tl_finish in tun-lib.sh
SCENARIO="tun-fakeip-ephemeral"
source "$(dirname "$0")/../tun-lib.sh"

STATE_A=/tmp/tfe-a
STATE_B=/tmp/tfe-b
STATE_LATE=/tmp/tfe-late
TOTAL=300
BATCH=20
COUNTER=/tmp/tfe-counter

kill_ephemeral() {
    for service in node_c node_d; do
        lab_compose exec -T "$service" sh -c "pkill -9 -f '[l]atchet up --ephemeral --name tfe-' >/dev/null 2>&1; rm -rf /tmp/tfe-e-*; true" >/dev/null 2>&1 || true
    done
}

cleanup() {
    lab_compose exec -T node_a sh -c "pkill -9 -f '[t]fe_keep' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
    kill_ephemeral
    tl_down node_a "$STATE_A"
    tl_down node_b "$STATE_B"
    tl_down node_c "$STATE_LATE"
    lab_compose exec -T node_b sh -c "pkill -9 -f '[s]ocat TCP-LISTEN:8200' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
    lab_stop_helpers node_b
    lab_stop_helpers node_c
}
trap 'cleanup; tl_finish' EXIT

# 300 nodes join from two source addresses within minutes, far past the
# control plane's default registration limit per source address.
lab_reset
if ! lab_network_init || ! lab_server_start --registration-attempts-per-minute 1000; then
    fail_step "setup" "the control plane did not start"
    exit 1
fi
tl_peer node_b b "$STATE_B" || { fail_step "peer-b" "node_b did not start"; exit 1; }
lab_exec_detached node_b sh -c "socat TCP-LISTEN:8200,reuseaddr,fork EXEC:cat >/tmp/tfe-echo.out 2>&1"
lab_compose exec -T node_b "$LATCHET" expose add 8200 --target 127.0.0.1:8200 --state-dir "$STATE_B" >/dev/null 2>&1 \
    || { fail_step "expose" "node_b could not publish 8200"; exit 1; }

token="$(tl_admin key create --ephemeral --reusable 2>/dev/null | python3 -c 'import json, sys; print(json.load(sys.stdin).get("token", ""))' 2>/dev/null)"
if [ -z "$token" ]; then
    fail_step "key" "the ephemeral join key was not created"
    exit 1
fi
printf '%s' "$token" > "$LAB_SECRETS_DIR/tfe-ephemeral.token"
chmod 600 "$LAB_SECRETS_DIR/tfe-ephemeral.token"

lab_compose exec -T node_a sh -c "rm -rf $STATE_A" >/dev/null 2>&1
tl_up node_a a "$STATE_A" --tun || { fail_step "start" "the TUN daemon did not start"; exit 1; }
block="$(tl_block node_a "$STATE_A")"
prefix="${block%%.0.0/16}"
b_before="$(tl_wait_addr node_a "b.$SUFFIX")"
[ "$(tl_identity node_a "b.$SUFFIX")" = b ] || { fail_step "peer-b" "node_b does not answer by name"; exit 1; }

# The long connection: one line every 100 ms, each echo checked. The file holds
# the number of lines echoed, or the reason it stopped.
lab_compose exec -T node_a sh -c "cat > /tmp/tfe_keep.py" <<'PY'
import socket, sys, time
host, port, out = sys.argv[1], int(sys.argv[2]), sys.argv[3]
def write(text):
    with open(out + ".tmp", "w") as f:
        f.write(text)
    import os
    os.replace(out + ".tmp", out)
try:
    s = socket.create_connection((host, port), timeout=10)
    s.settimeout(10)
    n = 0
    while True:
        line = ("%d\n" % n).encode()
        s.sendall(line)
        got = b""
        while not got.endswith(b"\n"):
            chunk = s.recv(64)
            if not chunk:
                raise OSError("closed by the peer")
            got += chunk
        if got != line:
            raise OSError("echo mismatch")
        n += 1
        write(str(n))
        time.sleep(0.1)
except Exception as error:
    write("error %s" % error)
PY
lab_exec_detached node_a sh -c "python3 -u /tmp/tfe_keep.py b.$SUFFIX 8200 $COUNTER >/dev/null 2>&1"
count() { lab_compose exec -T node_a cat "$COUNTER" 2>/dev/null | tr -d '\r'; }
sleep 2
first="$(count)"
case "$first" in ''|error*) fail_step "connection" "the long connection did not start: $first"; exit 1 ;; esac

in_pinned() { # ADDRESS
    case "$1" in
        "$prefix".6[4-9].*|"$prefix".[7-9][0-9].*|"$prefix".1[01][0-9].*|"$prefix".12[0-7].*) return 0 ;;
        *) return 1 ;;
    esac
}

batch_fail=""
started=0
index=0
while [ "$index" -lt "$TOTAL" ]; do
    last=$((index + BATCH))
    [ "$last" -le "$TOTAL" ] || last=$TOTAL
    names=""
    for n in $(seq $((index + 1)) "$last"); do
        if [ $((n % 2)) = 0 ]; then service=node_c; else service=node_d; fi
        lab_exec_detached "$service" sh -c "LATCHET_JOIN=\$(cat /lab-secrets/tfe-ephemeral.token) $LATCHET up --ephemeral --name tfe-$n --state-dir /tmp/tfe-e-$n --json >/tmp/tfe-e-$n.out 2>/dev/null"
        names="$names tfe-$n"
    done
    # The last node of the batch reaching node_a's names means the batch is in
    # its map; each sampled name must sit in the pinned range.
    probe="$(tl_wait_addr node_a "tfe-$last.$SUFFIX" 60)"
    if in_pinned "$probe"; then
        started=$((started + last - index))
    else
        batch_fail="${batch_fail}tfe-$last=$probe "
    fi
    kill_ephemeral
    index=$last
done
if [ -z "$batch_fail" ]; then pass_step "batches"; else fail_step "batches" "$started/$TOTAL seen; $batch_fail"; fi

before="$(count)"
sleep 2
after="$(count)"
case "$after" in
    ''|error*) fail_step "connection-kept" "first=$first after=$after" ;;
    *)
        if [ "$after" -gt "$before" ] && [ "$before" -gt "$first" ]; then pass_step "connection-kept"; else
            fail_step "connection-kept" "first=$first before=$before after=$after"
        fi
        ;;
esac

b_after="$(tl_addr node_a "b.$SUFFIX")"
[ -n "$b_before" ] && [ "$b_after" = "$b_before" ] && pass_step "peer-address-kept" \
    || fail_step "peer-address-kept" "before=$b_before after=$b_after"

tl_peer node_c late "$STATE_LATE" || fail_step "newcomer-pinned" "the late node did not start"
late="$(tl_wait_addr node_a "late.$SUFFIX")"
if in_pinned "$late" && [ "$(tl_identity node_a "late.$SUFFIX")" = late ]; then pass_step "newcomer-pinned"; else
    fail_step "newcomer-pinned" "address=$late"
fi
