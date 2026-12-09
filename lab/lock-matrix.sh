#!/usr/bin/env bash
# Run the gate scenarios of a locked network.
#
# Run the selected scenarios against a network that requires a network key.
# The lock scenario separately covers the adversarial control plane.
#
# Usage: lab/lock-matrix.sh [scenario ...]
# Without arguments it runs the whole matrix.
set -uo pipefail
source "$(dirname "$0")/lib.sh"

if [ "$#" -gt 0 ]; then
    scenarios="$*"
else
    scenarios="relay-e2e hole-punch roaming daemon-cli ingress router"
fi

fail=0
for name in $scenarios; do
    LAB_LOCKED=1 bash "$LAB_DIR/lock.sh" bash "$LAB_DIR/scenarios/$name.sh" || fail=1
done
LAB_LOCKED=0 bash "$LAB_DIR/lock.sh" bash "$LAB_DIR/scenarios/lock.sh" || fail=1
exit "$fail"
