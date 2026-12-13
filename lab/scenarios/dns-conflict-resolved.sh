#!/usr/bin/env bash
# dns-conflict-resolved: another link in systemd-resolved already routes the
# network's domain to an address that never answers.
#
# The systemd container runs the real systemd-resolved. Before TUN mode starts,
# a second link (ctrl0) there routes ~<suffix> to 192.0.2.77, which nobody
# answers. node_b is the node "b" with an identity page on TCP 8000. The TUN
# daemon starts on the systemd container with the resolver connection on:
# it registers the domain on its own link next to the other one and does not
# touch ctrl0.
#
# Steps:
#   own-link      the daemon's link routes <suffix> to the answerer
#   resolves      b.<suffix> resolves to an address of the current block, also
#                 when asked of systemd-resolved itself
#   tcp           TCP to b.<suffix> reaches node_b
#   other-kept    while the daemon runs, ctrl0 still has its address and domain
#   restore       after `latchet down` ctrl0 and /etc/hosts are as they were,
#                 and the daemon's link and block are gone
#
# Usage: lab/scenarios/dns-conflict-resolved.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"
# shellcheck disable=SC2034 # read by tl_finish in tun-lib.sh
SCENARIO="dns-conflict-resolved"
source "$(dirname "$0")/../tun-lib.sh"

STATE_A=/tmp/dcr-a
STATE_B=/tmp/dcr-b
OTHER=ctrl0
BLACKHOLE=192.0.2.77

on_systemd() { lab_compose exec -T systemd "$@"; }

link_state() { # what the resolver has for the other link
    on_systemd sh -c "resolvectl dns $OTHER; resolvectl domain $OTHER" 2>&1 | tr -d '\r' | sed 's/[[:space:]]\+/ /g'
}

cleanup() {
    tl_down systemd "$STATE_A"
    tl_down node_b "$STATE_B"
    lab_stop_helpers node_wan
    on_systemd sh -c "resolvectl revert $OTHER >/dev/null 2>&1; ip link del $OTHER >/dev/null 2>&1; true" >/dev/null 2>&1 || true
}
trap 'cleanup; tl_finish' EXIT

tl_setup
if ! lab_systemd_boot || ! lab_systemd_resolved_up; then
    fail_step "environment" "the systemd container or its systemd-resolved did not start"
    exit 1
fi
tl_peer node_b b "$STATE_B" || { fail_step "peer-b" "node_b did not start"; exit 1; }

# A link of its own: a dummy device where the kernel has the module, a veth
# pair where it does not.
if ! on_systemd sh -c "ip link add $OTHER type dummy 2>/dev/null || ip link add $OTHER type veth peer name ${OTHER}p"; then
    fail_step "environment" "the second link could not be created"
    exit 1
fi
on_systemd sh -c "ip link set $OTHER up; resolvectl dns $OTHER $BLACKHOLE; resolvectl domain $OTHER ~$SUFFIX; resolvectl dnssec $OTHER no" >/dev/null 2>&1
other_before="$(link_state)"
if ! printf '%s' "$other_before" | grep -q "$BLACKHOLE" || ! printf '%s' "$other_before" | grep -q "~$SUFFIX"; then
    fail_step "environment" "the second link was not registered: $other_before"
    exit 1
fi

hosts_before="$(on_systemd cat /etc/hosts | tr -d '\r')"

# shellcheck disable=SC2034 # read by tl_up in tun-lib.sh
TL_ENV="RUST_LOG=warn"
if ! tl_up systemd a "$STATE_A" --tun --dns; then
    fail_step "start" "the TUN daemon did not start"
    exit 1
fi
address="$(tl_wait_addr systemd "b.$SUFFIX")"
block="$(tl_block systemd "$STATE_A")"
prefix="${block%%.0.0/16}"

own=""
for _ in $(seq 1 30); do
    own="$(on_systemd resolvectl domain 2>/dev/null | tr -d '\r' | grep -E '^Link [0-9]+ \(latchet' | head -1)"
    [ -n "$own" ] && break
    sleep 0.5
done
# The suffix is listed as a search domain, which routes it as well.
if printf '%s' "$own" | grep -qE "[ ~]$SUFFIX( |\$)"; then pass_step "own-link"; else fail_step "own-link" "domain list: $(on_systemd resolvectl domain | tr '\n' '|')"; fi

queried="$(on_systemd resolvectl query --legend=no -4 "b.$SUFFIX" 2>/dev/null | tr -d '\r' | head -1)"
case "$address" in
    "$prefix".*) if printf '%s' "$queried" | grep -q "$prefix\."; then pass_step "resolves"; else
        fail_step "resolves" "getent=$address resolvectl=$queried"; fi ;;
    *) fail_step "resolves" "getent=$address, block=$block" ;;
esac

body="$(tl_identity systemd "b.$SUFFIX")"
[ "$body" = b ] && pass_step "tcp" || fail_step "tcp" "body=$body"

other_during="$(link_state)"
[ "$other_during" = "$other_before" ] && pass_step "other-kept" || fail_step "other-kept" "before: $other_before; during: $other_during"

tl_down systemd "$STATE_A"
other_after="$(link_state)"
gone=true
on_systemd ip -o link show latchet0 >/dev/null 2>&1 && gone=false
hosts_after="$(on_systemd cat /etc/hosts | tr -d '\r')"
if [ "$other_after" = "$other_before" ] && [ "$gone" = true ] && [ "$hosts_after" = "$hosts_before" ]; then
    pass_step "restore"
else
    fail_step "restore" "ctrl0 after: $other_after; device gone: $gone; hosts restored: $([ "$hosts_after" = "$hosts_before" ] && echo yes || echo no)"
fi
