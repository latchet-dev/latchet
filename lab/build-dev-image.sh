#!/usr/bin/env bash
# Build the image used to compile lab binaries and SDK fixtures.
# Usage: lab/build-dev-image.sh [--force] [--fuzz]
set -euo pipefail
source "$(dirname "$0")/lib.sh"

force=0
target=dev
for arg in "$@"; do
    case "$arg" in
        --force) force=1 ;;
        --fuzz) target=fuzz ;;
        *) echo "Usage: $0 [--force] [--fuzz]" >&2; exit 2 ;;
    esac
done
if [ "$target" = fuzz ]; then
    image="${FUZZ_DEV_IMAGE:-latchet-lab-fuzz:local}"
else
    image="${LATCHET_DEV_IMAGE:-latchet-lab-dev:local}"
fi
if [ "$force" = 0 ] && docker image inspect "$image" >/dev/null 2>&1; then
    exit 0
fi
docker build --build-arg "REGISTRY_PREFIX=$(lab_registry_prefix)" \
    --target "$target" -t "$image" -f "$LAB_DIR/dev.Dockerfile" "$LAB_DIR"
