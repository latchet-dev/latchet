#!/usr/bin/env bash
# exit-dns: with an exit node on, the exit node looks up names. See
# lab/exit-dns-lib.sh for the topology.
#
# Steps:
#   taken         status says the exit node looks names up
#   resolves      a name only the exit node knows gets its address, although the
#                 route allows tcp:443 only
#   lan-silent    the LAN's DNS server is not asked for it
#   filtered      a name the exit node resolves to a private address does not
#                 exist, and neither does its private record
#   mx            a question the exit node cannot answer fails as unsupported
#   other-link    status says when another link gets every name too
#   dead-dns      the exit node's resolver fails: lookups fail, status says so,
#                 and the LAN's DNS server still is not asked
#   off           with the exit node off the LAN's DNS server answers again
#   killed        and so it does after the daemon is killed
#
# Usage: lab/scenarios/exit-dns.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"
# shellcheck disable=SC2034 # read by tl_finish in tun-lib.sh
SCENARIO="exit-dns"
source "$(dirname "$0")/../tun-lib.sh"
source "$(dirname "$0")/../exit-dns-lib.sh"

trap 'ed_cleanup; tl_finish' EXIT
ed_setup

if ed_wait_names exit 60; then pass_step "taken"; else
    fail_step "taken" "$(ed_names)"
    exit 1
fi
address="$(ed_addr "$ED_NAME")"
if [ "$address" = "$ED_KNOWN" ]; then ok=0; else ok=1; fi
check_step "resolves" "$ok" "got '$address'"
asked="$(ed_lan_asked exitonly)"
if [ "$asked" = 0 ]; then ok=0; else ok=1; fi
check_step "lan-silent" "$ok" "asked $asked times"
code="$(ed_code secret.exitonly.test A)"
if [ "$code" = NXDOMAIN ]; then ok=0; else ok=1; fi
check_step "filtered" "$ok" "code '$code'"
code="$(ed_code "$ED_NAME" MX)"
if [ "$code" = NOTIMP ]; then ok=0; else ok=1; fi
check_step "mx" "$ok" "code '$code'"

on_client resolvectl domain eth0 '~.' >/dev/null 2>&1
ed_wait_names partial 30; check_step "other-link" $? "$(ed_names)"
on_client resolvectl domain eth0 '' >/dev/null 2>&1
ed_wait_names exit 30 || fail_step "other-link-undone" "$(ed_names)"

ed_exit_hosts without
on_exit sh -c 'cp /etc/resolv.conf /tmp/resolv.saved; echo "nameserver 192.0.2.1" >/etc/resolv.conf'
before="$(ed_lan_asked exitonly)"
code="$(ed_code other.exitonly.test A)"
if [ "$code" = SERVFAIL ] && ed_wait_names failing 30 && [ "$(ed_lan_asked exitonly)" = "$before" ]; then
    pass_step "dead-dns"
else
    fail_step "dead-dns" "code '$code', $(ed_names), LAN asked $(ed_lan_asked exitonly)"
fi
on_exit sh -c 'cat /tmp/resolv.saved >/etc/resolv.conf'
ed_exit_hosts with

on_client "$LATCHET" set exit-node off --state-dir "$ED_CLIENT" >/dev/null 2>&1
address="$(ed_addr "$ED_NAME")"
if [ "$address" = "$ED_FORGED" ]; then ok=0; else ok=1; fi
check_step "off" "$ok" "got '$address'"

on_client "$LATCHET" set exit-node on --state-dir "$ED_CLIENT" >/dev/null 2>&1
ed_wait_names exit 30 || fail_step "on-again" "$(ed_names)"
on_client pkill -9 -f '[u]p --name edclient' >/dev/null 2>&1
sleep 2
address="$(ed_addr "$ED_NAME")"
if [ "$address" = "$ED_FORGED" ]; then ok=0; else ok=1; fi
check_step "killed" "$ok" "got '$address'"
