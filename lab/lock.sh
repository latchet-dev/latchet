#!/usr/bin/env bash
# Reserve the lab for a single command.
# Usage: lab/lock.sh <command> [args...]
set -uo pipefail

if [ -n "${LAB_LOCK:-}" ]; then
    lock_file="$LAB_LOCK"
elif [ -n "${LATCHET_LAB_PROJECT:-}" ]; then
    lock_file="/tmp/${LATCHET_LAB_PROJECT}.lock"
elif [ -n "${LAB_SLOT:-}" ] && [ "${LAB_SLOT}" != "0" ]; then
    lock_file="/tmp/latchet-lab-${LAB_SLOT}.lock"
else
    lock_file="/tmp/latchet-lab.lock"
fi
# Idempotent: when this process already inherited the locked descriptor from a
# parent (run-all or another wrapper), do not try to take the same flock again.
if [ "${LAB_LOCK_HELD:-0}" = "1" ] && [ "$(readlink /proc/self/fd/9 2>/dev/null)" = "$lock_file" ]; then
    exec "$@"
fi
exec 9>"$lock_file"
# Fail if another command holds the lab past the lock timeout.
wait_secs="${LAB_LOCK_TIMEOUT:-900}"
if ! flock -w "$wait_secs" 9; then
    echo "the lab lock at $lock_file was busy for more than $wait_secs seconds" >&2
    exit 75
fi
# Scripts that can be started directly as well as through this wrapper check this
# flag and skip their own re-exec, so both ways take exactly one lock.
export LAB_LOCK_HELD=1
exec "$@"
