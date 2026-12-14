#!/usr/bin/env bash
# tun-resolver-fails: a system resolver that refuses the daemon's configuration
# does not turn TUN mode off.
#
# node_a looks like a machine with systemd-resolved (its runtime directory
# exists and a process of that name runs, as the daemon checks both), but the `resolvectl` in the system directory fails, as it does when
# the policy forbids the change or the resolver service is stopped. node_b
# publishes an identity page (TCP 8000). node_a starts `latchet up --tun --dns`.
#
# Steps:
#   mode        status --json says access.mode tun with no reason code
#   by-name     b.<suffix> resolves to the local block (through the hosts file)
#               and TCP by name reaches node_b
#   note        status --json carries a note about the system resolver, and the
#               daemon log does not say the process lacks permission
#
# Usage: lab/scenarios/tun-resolver-fails.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"
# shellcheck disable=SC2034 # read by tl_finish in tun-lib.sh
SCENARIO="tun-resolver-fails"
source "$(dirname "$0")/../tun-lib.sh"

STATE_A=/tmp/trf-a
STATE_B=/tmp/trf-b
FAKEBIN=/tmp/trf-bin

cleanup() {
    tl_down node_a "$STATE_A"
    tl_down node_b "$STATE_B"
    lab_compose exec -T node_a sh -c 'pkill -9 -x systemd-resolve >/dev/null 2>&1; rm -f /tmp/systemd-resolved; true' >/dev/null 2>&1 || true
    lab_compose exec -T node_a sh -c "rm -rf $FAKEBIN; if [ -e /usr/bin/resolvectl.lab-real ]; then mv -f /usr/bin/resolvectl.lab-real /usr/bin/resolvectl; fi; [ -e /tmp/trf-made-run ] && rmdir /run/systemd/resolve; rm -f /tmp/trf-made-run; true" >/dev/null 2>&1 || true
    lab_stop_helpers node_b
}
trap 'cleanup; tl_finish' EXIT

status_expr() { # EXPR over the status document `d`
    lab_compose exec -T node_a "$LATCHET" --json --state-dir "$STATE_A" status 2>/dev/null | tr -d '\r' \
        | python3 -c 'import json,sys
try:
    d = json.load(sys.stdin)
    print(eval(sys.argv[1]))
except Exception:
    print("")' "$1"
}

tl_setup
tl_peer node_b b "$STATE_B" || { fail_step "peer-b" "node_b did not start"; exit 1; }
lab_compose exec -T node_a sh -c "
    rm -rf $STATE_A $FAKEBIN
    mkdir -p $FAKEBIN
    printf '#!/bin/sh\necho \"Failed to set DNS configuration: Access denied\" >&2\nexit 1\n' > $FAKEBIN/resolvectl
    chmod +x $FAKEBIN/resolvectl
    [ -e /usr/bin/resolvectl.lab-real ] || mv /usr/bin/resolvectl /usr/bin/resolvectl.lab-real
    cp $FAKEBIN/resolvectl /usr/bin/resolvectl
    [ -d /run/systemd/resolve ] || { mkdir -p /run/systemd/resolve && touch /tmp/trf-made-run; }" >/dev/null 2>&1

# The containers have no service manager, so the daemon reads the process list
# for a running systemd-resolved: a copy of sleep under that name stands in
# (the kernel takes the process name from the executable's file name).
if ! lab_compose exec -T node_a sh -c 'cp "$(command -v sleep)" /tmp/systemd-resolved' >/dev/null 2>&1 \
    || ! lab_exec_detached node_a /tmp/systemd-resolved 3600 \
    || ! lab_compose exec -T node_a sh -c 'sleep 0.5; pgrep -x systemd-resolve >/dev/null'; then
    fail_step "environment" "the stand-in systemd-resolved process could not be started"
    exit 1
fi

# shellcheck disable=SC2034 # read by tl_up in tun-lib.sh
TL_ENV="PATH=$FAKEBIN:/usr/local/sbin:/usr/local/bin:/usr/sbin:/usr/bin:/sbin:/bin RUST_LOG=warn"
tl_up node_a a "$STATE_A" --tun --dns || { fail_step "start" "the TUN daemon did not start"; exit 1; }

mode="$(status_expr 'd["access"]["mode"]')"
code="$(status_expr 'd["access"].get("reason_code") or ""')"
if [ "$mode" = tun ] && [ -z "$code" ]; then pass_step "mode"; else fail_step "mode" "mode=$mode reason_code=$code"; fi

block="$(tl_block node_a "$STATE_A")"
address="$(tl_wait_addr node_a "b.$SUFFIX")"
body="$(tl_identity node_a "b.$SUFFIX")"
case "$address" in
    "${block%%.0.0/16}".*) [ "$body" = b ] && pass_step "by-name" || fail_step "by-name" "address=$address body=$body" ;;
    *) fail_step "by-name" "block=$block address=$address body=$body" ;;
esac

notes=""
for _ in $(seq 1 20); do
    notes="$(status_expr '" | ".join(n["place"] + ": " + n["did"] for n in d["tun"]["checks"].get("notes", []))')"
    [ -n "$notes" ] && break
    sleep 1
done
log="$(lab_compose exec -T node_a sh -c 'cat /tmp/daemon-a.log /tmp/daemon-a.out' 2>/dev/null | tr -d '\r')"
if printf '%s' "$notes" | grep -q "system resolver" && ! printf '%s' "$log" | grep -qi 'no_permission\|needs permission'; then
    pass_step "note"
else
    fail_step "note" "notes=$notes"
fi
