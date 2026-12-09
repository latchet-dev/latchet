#!/usr/bin/env bash
# Apply the reference integration to the fixture workspace.
#
# Usage: lab/agent-kit/apply-reference.sh [WORKSPACE]
#
# The reference integration is the change a competent coding agent makes when it
# follows the agent kit: the project keeps listening on loopback, one ephemeral
# node publishes the port, and a least-privilege policy draft with a deny test is
# written next to the project. The automated lab scenario uses this route so the
# gate can rerun without a language model; the recorded gate run used the agent
# route instead (see the milestone report).
set -euo pipefail

AK_DIR="$(cd "$(dirname "$0")" && pwd)"
ROOT="$(cd "$AK_DIR/../.." && pwd)"
SOURCES="$AK_DIR/integrations"
WORKSPACE="${1:-$ROOT/target/${LAB_WORK_SUBDIR:-lab-work}/agent-kit/workspace}"

[ -d "$WORKSPACE" ] || { echo "no workspace at $WORKSPACE; run prepare.sh first" >&2; exit 1; }

for sample in fastapi-service express-service mcp-service; do
    [ -d "$WORKSPACE/$sample" ] || { echo "missing sample $sample in $WORKSPACE" >&2; exit 1; }
    cp "$SOURCES/$sample/run.sh" "$WORKSPACE/$sample/run.sh"
    cp "$SOURCES/$sample/latchet-policy.json" "$WORKSPACE/$sample/latchet-policy.json"
    chmod +x "$WORKSPACE/$sample/run.sh"
    if [ "$sample" = "express-service" ]; then
        cp "$SOURCES/node-bridge.js" "$WORKSPACE/$sample/.latchet-bridge.js"
    else
        cp "$SOURCES/python-bridge.py" "$WORKSPACE/$sample/.latchet-bridge.py"
    fi
done

echo "applied the reference integration to $WORKSPACE"
