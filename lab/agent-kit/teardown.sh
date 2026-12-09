#!/usr/bin/env bash
# Stop the Agent Kit fixture containers and network. The fixture compose project
# is separate from the main lab; no volume exists and none is removed.
#
# Usage: lab/agent-kit/teardown.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

AK_DIR="$(cd "$(dirname "$0")" && pwd)"
COMPOSE_PROJECT="${LAB_AGENT_KIT_PROJECT:-${LATCHET_LAB_PROJECT}-agent-kit}"
export LAB_AGENT_KIT_PROJECT="$COMPOSE_PROJECT"
export LAB_AGENT_KIT_PYTHON_IMAGE="${LAB_AGENT_KIT_PYTHON_IMAGE:-${LATCHET_LAB_PROJECT}-agent-kit-python:local}"
export LAB_AGENT_KIT_NODE_IMAGE="${LAB_AGENT_KIT_NODE_IMAGE:-${LATCHET_LAB_PROJECT}-agent-kit-node:local}"

if [ "${LAB_LOCK_HELD:-0}" != "1" ]; then
    exec "$ROOT_DIR/lab/lock.sh" "$0" "$@"
fi

docker compose -p "$COMPOSE_PROJECT" -f "$AK_DIR/compose.yml" down --remove-orphans
