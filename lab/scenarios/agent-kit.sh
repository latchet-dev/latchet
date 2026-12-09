#!/usr/bin/env bash
# agent-kit: the Agent Kit fixtures end to end with the reference integration.
#
# The fixture is its own compose project (latchet-lab-agent-kit) so it can run next
# to the main lab topology. The lock reserves both for the duration.
#
# What it proves: the three sample projects become reachable inside the network
# and nowhere else, each policy draft passes the control plane's validation and
# carries a deny test, no join key leaked into the workspace, and the run
# applied no policy and created no public ingress. The coding-agent route through
# AGENT.md is a separate, recorded run; this scenario uses the reference
# integration so the gate can rerun without a language model.
#
# Usage: lab/scenarios/agent-kit.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="agent-kit"
AK_PROJECT="${LAB_AGENT_KIT_PROJECT:-${LATCHET_LAB_PROJECT}-agent-kit}"
RESULT="$LAB_WORK_DIR/agent-kit/result-reference.json"
LOG="$LAB_WORK_DIR/agent-kit/s14.log"

if [ "${LAB_LOCK_HELD:-0}" != "1" ]; then
    exec "$LAB_DIR/lock.sh" "$0" "$@"
fi

trap 'LAB_LOCK_HELD=1 bash "$LAB_DIR/agent-kit/teardown.sh" >/dev/null 2>&1 || true' EXIT

rm -f "$RESULT"
mkdir -p "$(dirname "$LOG")"
start=$SECONDS
output="$(bash "$LAB_DIR/agent-kit/run.sh" --reference --label reference 2>&1)"
status=$?
duration=$(( (SECONDS - start) * 1000 ))
printf '%s\n' "$output" > "$LOG"
if [ "$status" -ne 0 ]; then
    docker compose -p "$AK_PROJECT" -f "$LAB_DIR/agent-kit/compose.yml" ps \
        >>"$LOG" 2>&1 || true
fi

detail="exit=$status duration_ms=$duration"
if [ -f "$RESULT" ]; then
    detail="$(python3 - "$RESULT" "$duration" "$LAB_WORK_SUBDIR" <<'PY'
import json
import sys

result = json.load(open(sys.argv[1]))
duration = sys.argv[2]
work_subdir = sys.argv[3]
failed = [check["sample"] + "/" + check["name"] for check in result.get("checks", [])
          if check.get("verdict") != "pass"]
detail = "pass_rate=" + str(result.get("passed")) + "/" + str(result.get("total"))
if failed:
    detail += " failed=" + ",".join(failed[:8])
detail += " duration_ms=" + duration
detail += " result=result-reference.json log=target/" + work_subdir + "/agent-kit/s14.log"
print(detail)
PY
)"
else
    detail="$detail no-result-line"
fi

if [ "$status" -ne 0 ]; then
    printf '%s\n' "$output" | tail -20 >&2
fi

lab_result "$SCENARIO" "$([ "$status" -eq 0 ] && echo true || echo false)" "$detail"
[ "$status" -eq 0 ]
