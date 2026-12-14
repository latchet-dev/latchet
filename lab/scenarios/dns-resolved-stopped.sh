#!/usr/bin/env bash
# dns-resolved-stopped: systemd-resolved that is not running, or that the C
# library does not use, is not counted as a per-domain resolver.
#
# On the systemd container:
#   stopped-hosts      with systemd-resolved stopped and /etc/resolv.conf a plain
#                      file, `--tun --dns` reports tun.dns "hosts"
#   not-activated      the daemon did not start systemd-resolved
#   stopped-names      b.<suffix> still resolves and TCP reaches node_b
#   uplink-hosts       with systemd-resolved running but /etc/resolv.conf listing
#                      the uplink servers (no stub, no `resolve` in nsswitch),
#                      tun.dns is "hosts" too
#   uplink-fixed       after the resolver file is pointed at the stub, with no
#                      restart, status reports systemd-resolved and doctor's
#                      tun-dns warning is gone
#   uplink-doctor      doctor's tun-dns check says only programs that ask
#                      systemd-resolved get every name, and how to fix it
#
# Usage: lab/scenarios/dns-resolved-stopped.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"
# shellcheck disable=SC2034 # read by tl_finish in tun-lib.sh
SCENARIO="dns-resolved-stopped"
source "$(dirname "$0")/../tun-lib.sh"

STATE_A=/tmp/drs-a
STATE_B=/tmp/drs-b

on_systemd() { lab_compose exec -T systemd "$@"; }

tun_dns() {
    on_systemd "$LATCHET" --json --state-dir "$STATE_A" status 2>/dev/null | tr -d '\r' \
        | python3 -c 'import json,sys
try:
    print((json.load(sys.stdin).get("tun") or {}).get("dns", ""))
except Exception:
    print("")'
}

cleanup() {
    tl_down systemd "$STATE_A"
    tl_down node_b "$STATE_B"
    lab_stop_helpers node_wan
    on_systemd sh -c "test -f /tmp/drs-resolv.conf && cat /tmp/drs-resolv.conf > /etc/resolv.conf; systemctl start systemd-resolved >/dev/null 2>&1; true" >/dev/null 2>&1 || true
}
trap 'cleanup; tl_finish' EXIT

tl_setup
if ! lab_systemd_boot || ! lab_systemd_resolved_up; then
    fail_step "environment" "the systemd container or its systemd-resolved did not start"
    exit 1
fi
tl_peer node_b b "$STATE_B" || { fail_step "peer-b" "node_b did not start"; exit 1; }
on_systemd sh -c "cp /etc/resolv.conf /tmp/drs-resolv.conf; rm -rf $STATE_A" >/dev/null 2>&1

# 1. Stopped.
if ! on_systemd sh -c "systemctl stop systemd-resolved.service && printf 'nameserver 10.0.0.1\n' > /etc/resolv.conf && ! systemctl is-active --quiet systemd-resolved"; then
    fail_step "environment" "systemd-resolved could not be stopped"
    exit 1
fi
if ! tl_up systemd a "$STATE_A" --tun --dns; then
    fail_step "stopped-start" "the TUN daemon did not start"
    exit 1
fi
dns="$(tun_dns)"
[ "$dns" = hosts ] && pass_step "stopped-hosts" || fail_step "stopped-hosts" "tun.dns=$dns"
if on_systemd systemctl is-active --quiet systemd-resolved; then
    fail_step "not-activated" "systemd-resolved is running again"
else
    pass_step "not-activated"
fi
[ "$(tl_identity systemd "b.$SUFFIX")" = b ] && pass_step "stopped-names" || fail_step "stopped-names" "no answer by name"
tl_down systemd "$STATE_A"

# 2. Running, but the C library does not use it.
on_systemd sh -c "systemctl start systemd-resolved; printf 'nameserver 10.0.0.1\n' > /etc/resolv.conf; sed -i -E 's/^(hosts:.*)\bresolve( \[[^]]*\])?/\1/' /etc/nsswitch.conf; rm -rf $STATE_A" >/dev/null 2>&1
if ! tl_up systemd a "$STATE_A" --tun --dns; then
    fail_step "uplink-start" "the TUN daemon did not start"
    exit 1
fi
dns=""
for _ in $(seq 1 20); do
    dns="$(tun_dns)"
    [ "$dns" = hosts ] && break
    sleep 1
done
[ "$dns" = hosts ] && pass_step "uplink-hosts" || fail_step "uplink-hosts" "tun.dns=$dns"
report="$(on_systemd "$LATCHET" doctor --json --state-dir "$STATE_A" 2>/dev/null | tr -d '\r' | python3 -c '
import json, sys
text = sys.stdin.read()
try:
    report = json.JSONDecoder().raw_decode(text[text.find("{"):])[0]
except ValueError:
    raise SystemExit
for check in report.get("checks", []):
    if check.get("name") == "tun-dns":
        print(check.get("message", ""), "|", check.get("hint", ""))
')"
case "$report" in
*resolvectl*stub-resolv.conf*) pass_step "uplink-doctor" ;;
*) fail_step "uplink-doctor" "$report" ;;
esac

# The user follows the hint and fixes the resolver file: no restart is needed.
on_systemd sh -c "printf 'nameserver 127.0.0.53\n' > /etc/resolv.conf" >/dev/null 2>&1
dns=""
for _ in $(seq 1 10); do
    dns="$(tun_dns)"
    [ "$dns" = systemd-resolved ] && break
    sleep 1
done
fixed="$(on_systemd "$LATCHET" doctor --json --state-dir "$STATE_A" 2>/dev/null | tr -d '\r' | python3 -c '
import json, sys
text = sys.stdin.read()
try:
    report = json.JSONDecoder().raw_decode(text[text.find("{"):])[0]
except ValueError:
    raise SystemExit
for check in report.get("checks", []):
    if check.get("name") == "tun-dns":
        print(check.get("verdict", ""))
')"
if [ "$dns" = systemd-resolved ] && [ "$fixed" = ok ]; then pass_step "uplink-fixed"; else
    fail_step "uplink-fixed" "tun.dns=$dns doctor=$fixed"
fi
