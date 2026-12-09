#!/usr/bin/env bash
# Build the lab container image if it is missing.
# Usage: lab/build-image.sh [--force]
# Set LATCHET_REGISTRY_MIRROR to a Docker Hub mirror prefix, such as
# registry.example.com/library.
set -euo pipefail
source "$(dirname "$0")/lib.sh"

force=0
[ "${1:-}" = "--force" ] && force=1

if [ "$force" = "0" ] && docker image inspect "$LATCHET_LAB_IMAGE" >/dev/null 2>&1; then
    echo "lab image $LATCHET_LAB_IMAGE already present"
    exit 0
fi
docker build --build-arg "REGISTRY_PREFIX=$(lab_registry_prefix)" -t "$LATCHET_LAB_IMAGE" "$LAB_DIR"
