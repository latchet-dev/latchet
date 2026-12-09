#!/usr/bin/env bash
# Copy the three sample projects into a fresh fixture workspace. The samples in
# lab/agent-kit/samples/ stay pristine; the agent edits the copies only.
#
# Usage: lab/agent-kit/prepare.sh [--keep]
#
# Prints the workspace path on standard output.
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

AK_DIR="$(cd "$(dirname "$0")" && pwd)"
WORKSPACE="$LAB_WORK_DIR/agent-kit/workspace"

keep=0
[ "${1:-}" = "--keep" ] && keep=1

if [ "$keep" -eq 0 ]; then
    # This path is inside .scratch, which is disposable by design.
    rm -rf "$WORKSPACE"
fi
mkdir -p "$WORKSPACE"

for sample in "$AK_DIR"/samples/*/; do
    name="$(basename "$sample")"
    if [ "$keep" -eq 1 ] && [ -d "$WORKSPACE/$name" ]; then
        continue
    fi
    cp -a "$sample" "$WORKSPACE/$name"
done

# Node.js resolves bare specifiers such as "express" and "latchet" through
# the project's node_modules. The fixture provides one inside the container at
# /opt/latchet/node_modules, so a symlink here makes both CommonJS and ES module
# imports work without a registry download.
ln -sfn /opt/latchet/node_modules "$WORKSPACE/express-service/node_modules"

echo "$WORKSPACE"
