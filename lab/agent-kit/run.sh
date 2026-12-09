#!/usr/bin/env bash
# Run one Agent Kit gate: start the fixture, prepare the sample workspace,
# integrate the three sample projects, then validate the result.
#
# Usage: lab/agent-kit/run.sh MODE [--label NAME] [--no-build] [--skip-setup]
#
# Modes:
#   --reference          apply the reference integration (used by the automated
#                        lab scenario; no language model involved)
#   --manual             start the fixture and prepare the workspace, then stop;
#                        a person or a coding agent edits the copies and later
#                        runs lab/agent-kit/verify.py
#   --agent "COMMAND"    run COMMAND with a shell in each sample directory, so a
#                        scriptable coding agent can do the three integrations
#
# --label NAME names the result copy (target/lab-work/agent-kit/result-NAME.json,
# default: the mode). --skip-setup reuses a fixture that is already up.
#
# The integration runs with the lab reserved and does not create a join key.
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

AK_DIR="$(cd "$(dirname "$0")" && pwd)"
SCRATCH="$LAB_WORK_DIR/agent-kit"
SENTENCE="Read $ROOT_DIR/agent-kit/AGENT.md and follow it to add Latchet to this project."

die() { echo "agent-kit run: $*" >&2; exit 1; }

if [ "${LAB_LOCK_HELD:-0}" != "1" ]; then
    exec "$ROOT_DIR/lab/lock.sh" "$0" "$@"
fi

mode=""
agent_cmd=""
label=""
build_arg=""
skip_setup=0
while [ "$#" -gt 0 ]; do
    case "$1" in
        --reference) mode="reference"; shift ;;
        --manual) mode="manual"; shift ;;
        --agent)
            [ "$#" -ge 2 ] || die "--agent needs a command"
            mode="agent"; agent_cmd="$2"; shift 2 ;;
        --label)
            [ "$#" -ge 2 ] || die "--label needs a name"
            label="$2"; shift 2 ;;
        --no-build) build_arg="--no-build"; shift ;;
        --skip-setup) skip_setup=1; shift ;;
        -h|--help) sed -n '2,20p' "$0"; exit 0 ;;
        *) die "unknown argument: $1" ;;
    esac
done
[ -n "$mode" ] || die "one of --reference, --manual or --agent is required"
label="${label:-$mode}"

mkdir -p "$SCRATCH" "$SCRATCH/logs"
LOG="$SCRATCH/run-$label.log"
: >"$LOG"
echo "agent-kit run: log is $LOG"
# Prepare the workspace first: the sample containers mount these directories, and
# a bind mount made before the directory exists would stay attached to the
# deleted one.
workspace="$(bash "$AK_DIR/prepare.sh")" || die "prepare failed"
echo "agent-kit run: workspace is $workspace"

if [ "$skip_setup" -eq 0 ]; then
    echo "agent-kit run: starting the fixture"
    if [ -n "$build_arg" ]; then
        if ! LAB_LOCK_HELD=1 bash "$AK_DIR/setup.sh" --no-build 2>&1 | tee -a "$LOG"; then
            tail -20 "$LOG" >&2
            die "setup failed; see $LOG"
        fi
    else
        if ! LAB_LOCK_HELD=1 bash "$AK_DIR/setup.sh" 2>&1 | tee -a "$LOG"; then
            tail -20 "$LOG" >&2
            die "setup failed; see $LOG"
        fi
    fi
fi

case "$mode" in
    reference)
        bash "$AK_DIR/apply-reference.sh" "$workspace" || die "the reference integration failed"
        ;;
    agent)
        echo "agent-kit run: running the coding agent on each sample project"
        for sample in fastapi-service express-service mcp-service; do
            echo "agent-kit run: $sample"
            ( cd "$workspace/$sample" && LATCHET_PROJECT="$sample" sh -c "$agent_cmd" ) \
                || die "the agent command failed on $sample"
        done
        ;;
    manual)
        cat <<EOF
agent-kit run: the fixture is up and the sample projects are ready.

Hand this sentence and the project directory to a coding agent:

  $SENTENCE
  The project is $workspace/<fastapi-service|express-service|mcp-service>.

When the integrations and the three latchet-policy.json drafts are done, run:

  lab/lock.sh lab/agent-kit/verify.py

The validation reads target/lab-work/agent-kit/baseline.json, starts each sample with its
run.sh, dials it from the checker node, and proves that no policy was applied and
no public ingress exists.
EOF
        exit 0
        ;;
esac

echo "agent-kit run: validating"
python3 "$AK_DIR/verify.py" --workspace "$workspace" 2>&1 | tee -a "$LOG"
status=${PIPESTATUS[0]}
if [ -f "$SCRATCH/result.json" ]; then
    cp "$SCRATCH/result.json" "$SCRATCH/result-$label.json"
    echo "agent-kit run: result copied to $SCRATCH/result-$label.json"
fi
exit "$status"
