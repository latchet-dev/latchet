#!/usr/bin/env bash
# Builds the local perf image used by lab/profile.sh.
# Usage: lab/perf/image.sh
set -euo pipefail
source "$(dirname "$0")/../lib.sh"
docker build -q --build-arg "REGISTRY_PREFIX=$(lab_registry_prefix)" \
    -t "${LATCHET_PERF_IMAGE:-latchet-lab-perf:local}" -f "$LAB_DIR/perf/Dockerfile" "$LAB_DIR/perf"
