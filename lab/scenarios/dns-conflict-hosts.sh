#!/usr/bin/env bash
# dns-conflict-hosts: lines of other programs in the hosts file that take a
# name of ours are left alone, named to the user, and do not stop the names
# that are free.
#
# node_b is the node "db" and node_c the node "cache", both with an identity
# page on TCP 8000. Before TUN mode starts, node_a's hosts file already has
# "10.9.9.9 db" (a line for the short name of node_b) and a line that gives the
# full name of node_c to another address. node_a then runs TUN mode without a
# resolver connection, so the hosts file is the only thing that names peers.
#
# Steps:
#   lines-kept      after the start both foreign lines are still there, as
#                   they were written, and our block comes after them
#   full-name       TCP to db.<suffix> reaches node_b
#   short-hint      a hint names the hosts file and the line of the short name
#   full-error      an error names the hosts file and the line of the full name
#   doctor-hint     doctor warns about the line of the short name
#   doctor-error    doctor fails on the line of the full name
#   cleanup         after `latchet down` the file is byte for byte what it was
#                   before the daemon started
#
# The notes are read from `latchet status --json` (tun.checks.notes), and
# `latchet doctor --json` must report the same two lines, the short name as a
# warning and the full name as a failure.
#
# Usage: lab/scenarios/dns-conflict-hosts.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"
# shellcheck disable=SC2034 # read by tl_finish in tun-lib.sh
SCENARIO="dns-conflict-hosts"
source "$(dirname "$0")/../tun-lib.sh"

STATE_A=/tmp/dch-a
STATE_B=/tmp/dch-b
STATE_C=/tmp/dch-c
ORIGINAL=/tmp/dch-hosts.orig

cleanup() {
    tl_down node_a "$STATE_A"
    tl_down node_b "$STATE_B"
    tl_down node_c "$STATE_C"
    lab_stop_helpers node_wan
    # The hosts file is a bind mount; it can be rewritten but not replaced.
    lab_compose exec -T node_a sh -c "[ -f $ORIGINAL ] && cat $ORIGINAL > /etc/hosts; true" >/dev/null 2>&1 || true
}
trap 'cleanup; tl_finish' EXIT

tl_setup
tl_peer node_b db "$STATE_B" || { fail_step "peer-db" "node_b did not start"; exit 1; }
tl_peer node_c cache "$STATE_C" || { fail_step "peer-cache" "node_c did not start"; exit 1; }
lab_compose exec -T node_a rm -rf /run/systemd/resolve >/dev/null 2>&1

lab_compose exec -T node_a sh -c "cp /etc/hosts $ORIGINAL && printf '10.9.9.9 db\n10.9.9.8 cache.$SUFFIX\n' >> /etc/hosts"
before="$(lab_compose exec -T node_a cat /etc/hosts | tr -d '\r')"
short_line="$(lab_compose exec -T node_a grep -n '^10\.9\.9\.9 db$' /etc/hosts | cut -d: -f1 | tr -d '\r')"
full_line="$(lab_compose exec -T node_a grep -n "^10\.9\.9\.8 cache\.$SUFFIX\$" /etc/hosts | cut -d: -f1 | tr -d '\r')"

# shellcheck disable=SC2034 # read by tl_up in tun-lib.sh
TL_ENV="RUST_LOG=warn"
if ! tl_up node_a a "$STATE_A" --tun; then
    fail_step "start" "the TUN daemon did not start"
    exit 1
fi
tl_wait_addr node_a "db.$SUFFIX" >/dev/null

after="$(lab_compose exec -T node_a cat /etc/hosts | tr -d '\r')"
if printf '%s\n' "$after" | head -n "$(printf '%s\n' "$before" | wc -l)" | cmp -s - <(printf '%s\n' "$before") \
    && printf '%s\n' "$after" | grep -q '^# latchet[:[]'; then
    pass_step "lines-kept"
else
    fail_step "lines-kept" "$(printf '%s' "$after" | tail -5 | tr '\n' '|')"
fi

body="$(tl_identity node_a "db.$SUFFIX")"
[ "$body" = db ] && pass_step "full-name" || fail_step "full-name" "body=$body"

# The name task reports a moment after the start.
notes=""
for _ in $(seq 1 40); do
    notes="$(tl_notes node_a "$STATE_A" /tmp/daemon-a.log)"
    if printf '%s' "$notes" | grep -q "line $full_line\$"; then break; fi
    sleep 0.5
done
if printf '%s' "$notes" | grep -q "^hint|.*/etc/hosts, line $short_line\$"; then
    pass_step "short-hint"
else
    fail_step "short-hint" "no hint names line $short_line: $(printf '%s' "$notes" | tr '\n' ' ')"
fi
if printf '%s' "$notes" | grep -q "^error|.*/etc/hosts, line $full_line\$"; then
    pass_step "full-error"
else
    fail_step "full-error" "no error names line $full_line: $(printf '%s' "$notes" | tr '\n' ' ')"
fi

doctor_names="$(tl_doctor_names node_a "$STATE_A")"
if printf '%s' "$doctor_names" | grep -q "^warn|.*/etc/hosts, line $short_line:"; then
    pass_step "doctor-hint"
else
    fail_step "doctor-hint" "no warning names line $short_line: $(printf '%s' "$doctor_names" | tr '\n' ' ')"
fi
if printf '%s' "$doctor_names" | grep -q "^fail|.*/etc/hosts, line $full_line:"; then
    pass_step "doctor-error"
else
    fail_step "doctor-error" "no failure names line $full_line: $(printf '%s' "$doctor_names" | tr '\n' ' ')"
fi

tl_down node_a "$STATE_A"
final="$(lab_compose exec -T node_a cat /etc/hosts | tr -d '\r')"
[ "$final" = "$before" ] && pass_step "cleanup" || fail_step "cleanup" "the hosts file differs from before the start"
