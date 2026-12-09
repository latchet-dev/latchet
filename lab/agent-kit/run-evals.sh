#!/usr/bin/env bash
# Run the Agent Kit eval suite and print the score.
#
# Usage: lab/agent-kit/run-evals.sh [--agent "COMMAND"] [--lab] [--tasks ID,ID]
#                                   [--out FILE] [--json] [--keep-fixture]
#
# Modes:
#   default        score the reference integration and the mutant variants of
#                  every task. No container and no network are needed; this is
#                  the one command the milestone gate runs.
#   --agent CMD    run CMD in each task's seed workspace with TASK_PROMPT set,
#                  then score the result. This is the real skill run; the score
#                  depends on the agent, so it is reported separately.
#   --lab          additional check: the Agent Kit fixture's control plane policy,
#                  ingress list and routes are still the recorded baseline after
#                  the run. The fixture is started and stopped by this script,
#                  under the lab lock.
#
# The result goes to target/lab-work/agent-kit-evals.json by default (target/lab-work/ is owned
# by whoever runs the milestone; pass --out target/lab-work/agent-kit-evals.json to copy
# it there deliberately). The script prints the pass rate and exits non-zero when
# any expectation is not met.
set -uo pipefail
source "$(dirname "$0")/../../lab/lib.sh" 2>/dev/null || true

EVALS_DIR="$(cd "$(dirname "$0")/evals" && pwd)"
ROOT="$(cd "$EVALS_DIR/../../.." && pwd)"
OUT="${LAB_WORK_DIR:-$ROOT/target/${LAB_WORK_SUBDIR:-lab-work}}/agent-kit-evals.json"
LAB=0
KEEP=0
PASSTHRU=()

die() { echo "run-evals: $*" >&2; exit 1; }

while [ "$#" -gt 0 ]; do
    case "$1" in
        --lab) LAB=1; shift ;;
        --keep-fixture) KEEP=1; shift ;;
        --out) [ "$#" -ge 2 ] || die "--out needs a path"; OUT="$2"; shift 2 ;;
        --json) PASSTHRU+=(--json); shift ;;
        --tasks) [ "$#" -ge 2 ] || die "--tasks needs a list"; PASSTHRU+=(--tasks "$2"); shift 2 ;;
        --agent) [ "$#" -ge 2 ] || die "--agent needs a command"; PASSTHRU+=(--agent "$2"); shift 2 ;;
        -h|--help) sed -n '2,28p' "$0"; exit 0 ;;
        *) die "unknown argument: $1" ;;
    esac
done

if [ "$LAB" -eq 1 ]; then
    if [ "${LAB_LOCK_HELD:-0}" != "1" ]; then
        exec "$ROOT/lab/lock.sh" "$0" "$@"
    fi
    echo "run-evals: starting the Agent Kit fixture"
    if ! LAB_LOCK_HELD=1 bash "$ROOT/lab/agent-kit/setup.sh" --no-build; then
        die "the fixture did not start"
    fi
    PASSTHRU+=(--lab)
fi

status=0
python3 "$EVALS_DIR/run.py" --out "$OUT" "${PASSTHRU[@]}" || status=$?

if [ "$LAB" -eq 1 ] && [ "$KEEP" -eq 0 ]; then
    echo "run-evals: stopping the fixture"
    LAB_LOCK_HELD=1 bash "$ROOT/lab/agent-kit/teardown.sh" >/dev/null 2>&1 || true
fi

echo "run-evals: result written to $OUT"
exit "$status"
