#!/usr/bin/env bash
# Generate the latchet-go, latchet-docs and latchet-skills mirrors from a commit
# of this repository, lint them, and optionally commit each one (signed).
# Usage: scripts/sync-mirrors.sh [--rev REV] [--libs DIR] [--commit] OUT
#   OUT/<mirror> is missing (a new repository is started) or a clone of the mirror.
#   MIRROR_GIT names the git command for the commits (default git); it must sign.
#   --libs DIR adds the prebuilt Go libraries to latchet-go (see sync-mirrors.py).
# The list of files is scripts/mirrors/manifest.txt. Nothing is pushed.
set -euo pipefail
exec python3 "$(dirname "$0")/sync-mirrors.py" "$@"
