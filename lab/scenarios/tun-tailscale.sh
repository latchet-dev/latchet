#!/usr/bin/env bash
# tun-tailscale: TUN mode refuses to start next to Tailscale on Linux.
#
# Tailscale's firewall drops every packet from 100.64.0.0/10 that does not come
# in through its own interface, which kills the replies of a Latchet device that
# uses the same range. The lab has no tailscaled, so a dummy interface called
# tailscale0 stands in: the check goes by the interface name and its UP flag, as
# it does on a real host.
#
# Steps:
#   refused-with-tailscale0   `latchet up --tun` stops before it creates a device
#                             and the error names Tailscale
#   hint-names-the-commands   the hint says `latchet set tun off` and
#                             `latchet set local-proxy on`
#   no-device                 no latchet0 interface was left behind
#   doctor-reports-it         doctor on a running node without TUN warns about
#                             the same conflict
#   starts-without-it         with the dummy interface gone the same command
#                             creates latchet0
#
# Usage: lab/scenarios/tun-tailscale.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="tun-tailscale"
LATCHET="$(lab_binary latchet)"
STATE=/tmp/tt-state

detail=""
ok=true
pass_step() { detail="${detail}$1:ok;"; }
fail_step() { detail="${detail}$1:FAIL($2);"; ok=false; }

a() { lab_compose exec -T node_a "$@"; }

cleanup() {
    a "$LATCHET" down --state-dir "$STATE" >/dev/null 2>&1 || true
    a sh -c "pkill -9 -f '[l]atchet up --name tta' >/dev/null 2>&1; ip link del tailscale0 >/dev/null 2>&1; true" >/dev/null 2>&1 || true
    lab_result "$SCENARIO" "$ok" "$detail"
    [ "$ok" = true ]
}
trap 'cleanup' EXIT

lab_reset
if ! lab_network_init || ! lab_server_start; then
    lab_result "$SCENARIO" false "the control plane did not start"
    trap - EXIT
    exit 1
fi

a sh -c "rm -rf $STATE; ip link del tailscale0 >/dev/null 2>&1; ip link add tailscale0 type dummy && ip addr add 100.99.0.9/32 dev tailscale0 && ip link set tailscale0 up" \
    || { fail_step "setup" "the stand-in interface could not be created"; exit 1; }

output="$(a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) timeout 90 $LATCHET up --name tta --state-dir $STATE --tun 2>&1; echo exit=\$?" | tr -d '\r')"
if printf '%s' "$output" | grep -q 'Tailscale' && ! printf '%s' "$output" | grep -q 'exit=0'; then
    pass_step "refused-with-tailscale0"
else
    fail_step "refused-with-tailscale0" "$(printf '%s' "$output" | tail -4 | tr '\n' ' ')"
fi
if printf '%s' "$output" | grep -q 'latchet set tun off' && printf '%s' "$output" | grep -q 'latchet set local-proxy on'; then
    pass_step "hint-names-the-commands"
else
    fail_step "hint-names-the-commands" "$(printf '%s' "$output" | tail -4 | tr '\n' ' ')"
fi
if a ip -o link show latchet0 >/dev/null 2>&1; then fail_step "no-device" "latchet0 exists"; else pass_step "no-device"; fi

# Without TUN the node runs, and doctor says what TUN mode would run into.
a sh -c "rm -rf $STATE"
lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $LATCHET up --name tta --state-dir $STATE >/tmp/tt.out 2>/tmp/tt.log"
deadline=$((SECONDS + 60))
until a "$LATCHET" --json --state-dir "$STATE" status --ready >/dev/null 2>&1; do
    [ "$SECONDS" -lt "$deadline" ] || break
    sleep 0.5
done
doctor="$(a "$LATCHET" --json --state-dir "$STATE" doctor 2>&1 | tr -d '\r')"
if printf '%s' "$doctor" | grep -q 'Tailscale'; then pass_step "doctor-reports-it"; else
    fail_step "doctor-reports-it" "$(printf '%s' "$doctor" | grep -i 'tun' | head -3 | tr '\n' ' ')"
fi
a "$LATCHET" down --state-dir "$STATE" >/dev/null 2>&1 || true

a sh -c "ip link del tailscale0; rm -rf $STATE"
lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) $LATCHET up --name tta --state-dir $STATE --tun >/tmp/tt.out 2>/tmp/tt.log"
deadline=$((SECONDS + 60))
until a ip -o link show latchet0 >/dev/null 2>&1; do
    [ "$SECONDS" -lt "$deadline" ] || break
    sleep 0.5
done
if a ip -o link show latchet0 >/dev/null 2>&1; then pass_step "starts-without-it"; else
    fail_step "starts-without-it" "$(a tail -3 /tmp/tt.log 2>/dev/null | tr '\n' ' ')"
fi
