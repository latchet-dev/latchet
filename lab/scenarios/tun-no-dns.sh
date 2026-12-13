#!/usr/bin/env bash
# tun-no-dns: without --dns the hosts block alone names the peers.
#
# node_b publishes an identity page (TCP 8000) and a UDP echo (9000). node_a
# runs TUN mode without --dns, in both termination modes.
#
# Steps, per mode:
#   <mode>.resolver-untouched  /etc/resolv.conf is the same as before
#   <mode>.full-name           TCP to b.<suffix> reaches node_b
#   <mode>.short-name          TCP to the short name b reaches node_b
#   <mode>.udp                 a UDP round trip to b.<suffix> works
#   <mode>.cleanup             after `latchet down` the hosts file is as before
#
# Usage: lab/scenarios/tun-no-dns.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"
# shellcheck disable=SC2034 # read by tl_finish in tun-lib.sh
SCENARIO="tun-no-dns"
source "$(dirname "$0")/../tun-lib.sh"

STATE_A=/tmp/tnd-a
STATE_B=/tmp/tnd-b

cleanup() {
    tl_down node_a "$STATE_A"
    tl_down node_b "$STATE_B"
    lab_stop_helpers node_wan
}
trap 'cleanup; tl_finish' EXIT

tl_setup
tl_peer node_b b "$STATE_B" || { fail_step "peer-b" "node_b did not start"; exit 1; }
# The shared image ships systemd-resolved's runtime directory; without the
# daemon behind it, it is not a resolver.
lab_compose exec -T node_a rm -rf /run/systemd/resolve >/dev/null 2>&1

check_mode() { # LABEL [extra up flags]
    local mode="$1"
    shift
    local hosts_before resolv_before
    hosts_before="$(lab_compose exec -T node_a md5sum /etc/hosts | tr -d '\r')"
    resolv_before="$(lab_compose exec -T node_a md5sum /etc/resolv.conf | tr -d '\r')"
    lab_compose exec -T node_a sh -c "rm -rf $STATE_A" >/dev/null 2>&1
    if ! tl_up node_a a "$STATE_A" --tun "$@"; then
        fail_step "$mode.start" "the TUN daemon did not start"
        return
    fi
    tl_wait_addr node_a "b.$SUFFIX" >/dev/null
    if [ "$(lab_compose exec -T node_a md5sum /etc/resolv.conf | tr -d '\r')" = "$resolv_before" ]; then
        pass_step "$mode.resolver-untouched"
    else
        fail_step "$mode.resolver-untouched" "$(lab_compose exec -T node_a cat /etc/resolv.conf | tr '\n' ' ')"
    fi
    local body
    body="$(tl_identity node_a "b.$SUFFIX")"
    [ "$body" = b ] && pass_step "$mode.full-name" || fail_step "$mode.full-name" "body=$body"
    body="$(tl_identity node_a b)"
    [ "$body" = b ] && pass_step "$mode.short-name" || fail_step "$mode.short-name" "body=$body"
    tl_udp node_a "b.$SUFFIX" && pass_step "$mode.udp" || fail_step "$mode.udp" "no echo"
    tl_down node_a "$STATE_A"
    if [ "$(lab_compose exec -T node_a md5sum /etc/hosts | tr -d '\r')" = "$hosts_before" ]; then
        pass_step "$mode.cleanup"
    else
        fail_step "$mode.cleanup" "the hosts file changed"
    fi
}

check_mode system
check_mode userspace --tun-userspace
