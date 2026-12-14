#!/usr/bin/env bash
# tun-docker-dns: real Docker containers (glibc and musl, on a user network
# and with their own resolver file) that use only the --dns-listen address as
# their DNS server resolve both the network's names and public names.
#
# The lab network lan_a stands in for the Docker bridge. node_a runs
# --tun --dns --dns-listen on its lan_a address, as the documentation tells a
# Docker host to; its system name server is a small DNS server on node_a2 that
# knows one public name. A container on a user network reaches the address
# through Docker's own resolver (127.0.0.11); one that writes its resolver file
# lists the address directly, as a container on the default bridge does.
#
# Steps, for each of debian (glibc) and alpine (musl) and each way of
# reaching the address (embedded, direct):
#   <libc>-<way>.network-name   b.<suffix> resolves to an address of the block
#   <libc>-<way>.public-name    the public name resolves through the host's
#                               name server
#   <libc>-<way>.short-name     b resolves through the search domain (not
#                               checked for musl behind Docker's resolver,
#                               which never applies a search list)
#
# Usage: lab/scenarios/tun-docker-dns.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"
# shellcheck disable=SC2034 # read by tl_finish in tun-lib.sh
SCENARIO="tun-docker-dns"
source "$(dirname "$0")/../tun-lib.sh"

STATE_A=/tmp/tdd-a
STATE_B=/tmp/tdd-b
BRIDGE_ADDR="$LAB_NET_LAN_A.20"
UPSTREAM_ADDR="$LAB_NET_LAN_A.21"
PUBLIC_NAME="ext.public-lab.test"
PUBLIC_ADDR="203.0.113.7"
block=""

cleanup() {
    tl_down node_a "$STATE_A"
    tl_down node_b "$STATE_B"
    lab_compose exec -T node_a sh -c "[ -f /tmp/tdd-resolv.conf ] && cat /tmp/tdd-resolv.conf > /etc/resolv.conf && rm -f /tmp/tdd-resolv.conf; true" >/dev/null 2>&1 || true
    lab_stop_helpers node_b
    lab_stop_helpers node_a2
}
trap 'cleanup; tl_finish' EXIT

glibc_image="$(lab_registry_prefix)debian:12-slim"
musl_image="$(lab_registry_prefix)alpine:3.22"
for image in "$glibc_image" "$musl_image"; do
    docker image inspect "$image" >/dev/null 2>&1 || docker pull -q "$image" >/dev/null 2>&1 \
        || { lab_result "$SCENARIO" false "the image $image is missing and could not be pulled"; exit 1; }
done

tl_setup
tl_peer node_b b "$STATE_B" || { fail_step "peer-b" "node_b did not start"; exit 1; }
lab_exec_detached node_a2 sh -c "python3 -u /lab/static_dns.py $UPSTREAM_ADDR $PUBLIC_NAME $PUBLIC_ADDR >/tmp/tdd-dns.out 2>&1"
lab_compose exec -T node_a sh -c "rm -rf /run/systemd/resolve $STATE_A; cp /etc/resolv.conf /tmp/tdd-resolv.conf; printf 'nameserver $UPSTREAM_ADDR\n' > /etc/resolv.conf; sysctl -w net.ipv4.ip_forward=1" >/dev/null 2>&1
tl_up node_a a "$STATE_A" --tun --dns --dns-listen "$BRIDGE_ADDR:53" || { fail_step "start" "the TUN daemon did not start"; exit 1; }
block="$(tl_block node_a "$STATE_A")"
tl_wait_addr node_a "b.$SUFFIX" >/dev/null

network="$(lab_network lan_a)"
# Runs a lookup inside a throwaway container: IMAGE WAY NAME.
lookup() {
    local image="$1" way="$2" name="$3" prepare=""
    local dns=(--dns "$BRIDGE_ADDR")
    if [ "$way" = direct ]; then
        prepare="printf 'nameserver $BRIDGE_ADDR\nsearch $SUFFIX\n' > /etc/resolv.conf;"
    else
        dns+=(--dns-search "$SUFFIX")
    fi
    docker run --rm --network "$network" "${dns[@]}" "$image" \
        sh -c "$prepare getent ahostsv4 $name" 2>/dev/null | awk 'NR==1 {print $1}'
}

for spec in "debian:$glibc_image" "alpine:$musl_image"; do
    libc="${spec%%:*}"
    image="${spec#*:}"
    for way in embedded direct; do
        label="$libc-$way"
        got="$(lookup "$image" "$way" "b.$SUFFIX")"
        case "$got" in
            "${block%%.0.0/16}".*) pass_step "$label.network-name" ;;
            *) fail_step "$label.network-name" "block=$block address=$got" ;;
        esac
        got="$(lookup "$image" "$way" "$PUBLIC_NAME")"
        [ "$got" = "$PUBLIC_ADDR" ] && pass_step "$label.public-name" || fail_step "$label.public-name" "address=$got"
        # Docker gives a container with a search domain "ndots:0", and musl then
        # never applies the search list on the embedded resolver, whatever
        # the DNS server says; that case has no short names to check.
        [ "$label" = alpine-embedded ] && continue
        got="$(lookup "$image" "$way" b)"
        case "$got" in
            "${block%%.0.0/16}".*) pass_step "$label.short-name" ;;
            *) fail_step "$label.short-name" "address=$got" ;;
        esac
    done
done
