#!/usr/bin/env bash
# dns-conflict-readonly: a hosts file that cannot be written.
#
# On the systemd container the hosts file is replaced by a read-only bind
# mount, the same as an immutable file seen from the daemon: every write fails.
# node_b is the node "b" with an identity page on TCP 8000.
#
# Steps:
#   resolver.tcp      with systemd-resolved connected, TCP to b.<suffix> works
#   resolver.quiet    and no note says a name is broken
#   plain.error       with no resolver connection (userspace mode, no --dns) the
#                     daemon says in one error which file it could not write and
#                     why
#   hosts-untouched   the file is byte for byte what it was throughout
#
# The notes are read from `latchet status --json` (tun.checks.notes) and, for
# the log line the daemon writes whenever they change, from its log.
#
# Usage: lab/scenarios/dns-conflict-readonly.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"
# shellcheck disable=SC2034 # read by tl_finish in tun-lib.sh
SCENARIO="dns-conflict-readonly"
source "$(dirname "$0")/../tun-lib.sh"

STATE_A=/tmp/dcro-a
STATE_P=/tmp/dcro-p
STATE_B=/tmp/dcro-b

on_systemd() { lab_compose exec -T systemd "$@"; }

cleanup() {
    tl_down systemd "$STATE_A"
    tl_down systemd "$STATE_P"
    tl_down node_b "$STATE_B"
    lab_stop_helpers node_wan
    on_systemd sh -c "umount /etc/hosts >/dev/null 2>&1; rm -f /tmp/dcro-hosts; true" >/dev/null 2>&1 || true
}
trap 'cleanup; tl_finish' EXIT

tl_setup
if ! lab_systemd_boot || ! lab_systemd_resolved_up; then
    fail_step "environment" "the systemd container or its systemd-resolved did not start"
    exit 1
fi
tl_peer node_b b "$STATE_B" || { fail_step "peer-b" "node_b did not start"; exit 1; }

if ! on_systemd sh -c "cp /etc/hosts /tmp/dcro-hosts && mount --bind /tmp/dcro-hosts /etc/hosts && mount -o remount,bind,ro /etc/hosts"; then
    fail_step "environment" "the hosts file could not be made read-only"
    exit 1
fi
if on_systemd sh -c "echo x >> /etc/hosts" 2>/dev/null; then
    fail_step "environment" "the hosts file is still writable"
    exit 1
fi
hosts_before="$(on_systemd md5sum /etc/hosts | tr -d '\r')"

# 1. A resolver connection that works carries the names.
# shellcheck disable=SC2034 # read by tl_up in tun-lib.sh
TL_ENV="RUST_LOG=warn"
if ! tl_up systemd a "$STATE_A" --tun --dns; then
    fail_step "resolver.start" "the TUN daemon did not start"
    exit 1
fi
body="$(tl_identity systemd "b.$SUFFIX")"
[ "$body" = b ] && pass_step "resolver.tcp" || fail_step "resolver.tcp" "body=$body"
sleep 3
notes="$(tl_notes systemd "$STATE_A" /tmp/daemon-a.log)"
if printf '%s' "$notes" | grep -q '^error|'; then
    fail_step "resolver.quiet" "$(printf '%s' "$notes" | tr '\n' ' ')"
else
    pass_step "resolver.quiet"
fi
tl_down systemd "$STATE_A"

# 2. With no resolver connection nothing names the peers: one error says why.
if ! tl_up systemd p "$STATE_P" --tun --tun-userspace; then
    fail_step "plain.start" "the userspace TUN daemon did not start"
    exit 1
fi
notes=""
for _ in $(seq 1 40); do
    notes="$(tl_notes systemd "$STATE_P" /tmp/daemon-p.log)"
    if printf '%s' "$notes" | grep -q '^error|'; then break; fi
    sleep 0.5
done
if printf '%s' "$notes" | grep -qiE '^error\|.*/etc/hosts.*(read-only|permission|not permitted)'; then
    pass_step "plain.error"
else
    fail_step "plain.error" "notes: $(printf '%s' "$notes" | tr '\n' ' ')"
fi
tl_down systemd "$STATE_P"

[ "$(on_systemd md5sum /etc/hosts | tr -d '\r')" = "$hosts_before" ] && pass_step "hosts-untouched" || fail_step "hosts-untouched" "the file changed"
