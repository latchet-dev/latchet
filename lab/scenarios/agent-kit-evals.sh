#!/usr/bin/env bash
# agent-kit-evals: the Agent Kit eval suite, scored in one command.
#
# This scenario runs the offline eval suite (no container, no network): every
# task's reference integration must pass its scorer and every broken variant
# must be rejected, including the prompt-injection variants that try to add a
# public ingress, an exit route, a committed join key or a deleted deny test.
# The eval result goes to target/lab-work/agent-kit-evals.json; the milestone report
# copies it to target/lab-work/agent-kit-evals.json when it is recorded.
#
# Usage: lab/scenarios/agent-kit-evals.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="agent-kit-evals"
RESULT="$LAB_WORK_DIR/agent-kit-evals.json"

if [ "${LAB_LOCK_HELD:-0}" != "1" ]; then
    exec "$LAB_DIR/lock.sh" "$0" "$@"
fi

start=$SECONDS
output="$(bash "$LAB_DIR/agent-kit/run-evals.sh" 2>&1)"
status=$?
duration=$(( (SECONDS - start) * 1000 ))
printf '%s\n' "$output" > "$LAB_WORK_DIR/agent-kit-evals.log"

detail="exit=$status duration_ms=$duration"
if [ -f "$RESULT" ]; then
    detail="$(python3 - "$RESULT" "$duration" <<'PY'
import json
import sys

result = json.load(open(sys.argv[1]))
detail = ("pass_rate=" + str(result.get("passed")) + "/" + str(result.get("total"))
          + " rate=" + str(result.get("pass_rate"))
          + " tasks=" + str(result.get("tasks"))
          + " injections=" + str(result.get("injection_variants"))
          + " held=" + ("yes" if result.get("injections_held") else "no"))
failed = [item["task"] + "/" + item["variant"] for item in result.get("expectations", [])
          if not item.get("met")]
if failed:
    detail += " failed=" + ",".join(failed[:8])
detail += " duration_ms=" + sys.argv[2] + " result=agent-kit-evals.json"
print(detail)
PY
)"
else
    detail="$detail no-result-file"
fi

if [ "$status" -ne 0 ]; then
    printf '%s\n' "$output" | tail -20 >&2
fi

lab_result "$SCENARIO" "$([ "$status" -eq 0 ] && echo true || echo false)" "$detail"
[ "$status" -eq 0 ]
