#!/usr/bin/env bash
# exit-dns-old: an exit node of an older release cannot look up names. See
# lab/exit-dns-lib.sh for the topology.
#
# Steps:
#   old           status says this machine still looks names up, and why
#   as-before     the LAN's DNS server answers as it did
#   upgraded      once the exit node runs this build, it looks names up
#
# Usage: lab/scenarios/exit-dns-old.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"
# shellcheck disable=SC2034 # read by tl_finish in tun-lib.sh
SCENARIO="exit-dns-old"
source "$(dirname "$0")/../tun-lib.sh"
source "$(dirname "$0")/../exit-dns-lib.sh"

old="$(lab_old_node_binary 0.2.8)" || {
    lab_result "$SCENARIO" false "the 0.2.8 release could not be fetched"
    exit 1
}
old_path="/latchet-target/${old#"$ROOT_DIR"/target/}"
# shellcheck disable=SC2034 # read by ed_setup in exit-dns-lib.sh
ED_EXIT_BINARY="$old_path"

trap 'ed_cleanup; tl_finish' EXIT
ed_setup

if ed_wait_names local 60 && ed_names | grep -q "latchet update"; then pass_step "old"; else
    fail_step "old" "$(ed_names)"
fi
address="$(ed_addr "$ED_NAME")"
if [ "$address" = "$ED_FORGED" ]; then ok=0; else ok=1; fi
check_step "as-before" "$ok" "got '$address'"

# As an update does it: the old daemon stops and closes its connections.
on_exit "$old_path" --state-dir "$ED_EXIT" down >/dev/null 2>&1
sleep 2
lab_exec_detached node_d sh -c "$LATCHET up --router --state-dir $ED_EXIT >/tmp/ed-exit.out 2>/tmp/ed-exit.log"
if ed_wait_names exit 90 && [ "$(ed_addr "$ED_NAME")" = "$ED_KNOWN" ]; then pass_step "upgraded"; else
    fail_step "upgraded" "$(ed_names)"
fi
