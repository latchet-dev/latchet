#!/usr/bin/env bash
# Build the Agent Kit fixture images and any missing local SDK artifacts.
#
# Usage: lab/agent-kit/build.sh [--force]
#
# Inputs, all built by the normal build commands:
#   target/x86_64-unknown-linux-gnu/release/{latchet,latchet-server,latchet-relay}
#   bindings/python/dist/latchet-*.whl
#   bindings/node/dist/latchet-*.tgz
set -uo pipefail

AK_DIR="$(cd "$(dirname "$0")" && pwd)"
source "$AK_DIR/../lib.sh"
ROOT="$ROOT_DIR"

PYTHON_IMAGE="${LAB_AGENT_KIT_PYTHON_IMAGE:-${LATCHET_LAB_PROJECT}-agent-kit-python:local}"
NODE_IMAGE="${LAB_AGENT_KIT_NODE_IMAGE:-${LATCHET_LAB_PROJECT}-agent-kit-node:local}"
BUILD_DIR="$LAB_WORK_DIR/agent-kit/build"
LABEL="latchet.artifacts"

force=0
[ "${1:-}" = "--force" ] && force=1

note() { echo "agent-kit build: $*"; }
die() { echo "agent-kit build: $*" >&2; exit 1; }

# True when the image exists and was built from exactly these artifacts. A tag
# alone is not enough: rebuilding the wheel or the npm tarball must rebuild the
# fixture image.
up_to_date() {
    local image="$1" expected="$2" recorded
    docker image inspect "$image" >/dev/null 2>&1 || return 1
    recorded="$(docker image inspect --format "{{ index .Config.Labels \"$LABEL\" }}" "$image" 2>/dev/null)" || return 1
    [ -n "$recorded" ] && [ "$recorded" = "$expected" ]
}

for binary in latchet latchet-server latchet-relay; do
    if [ ! -x "$ROOT/target/x86_64-unknown-linux-gnu/release/$binary" ]; then
        bash "$LAB_DIR/build-binaries.sh" || die 'could not build the fixture binaries'
        break
    fi
done

newest_artifact() {
    find "$1" -maxdepth 1 -name "$2" -printf '%T@ %p\n' 2>/dev/null \
        | sort -nr | head -1 | cut -d' ' -f2-
}
wheel="$(newest_artifact "$ROOT/bindings/python/dist" 'latchet-*.whl')"
if [ -z "$wheel" ]; then
    lab_dev_run /work bash bindings/python/build.sh || die 'could not build the Python fixture wheel'
    wheel="$(newest_artifact "$ROOT/bindings/python/dist" 'latchet-*.whl')"
fi
tarball="$(newest_artifact "$ROOT/bindings/node/dist" 'latchet-*.tgz')"
if [ -z "$tarball" ]; then
    lab_dev_run /work bash bindings/node/build.sh --pack || die 'could not build the Node.js fixture package'
    tarball="$(newest_artifact "$ROOT/bindings/node/dist" 'latchet-*.tgz')"
fi
[ -n "$wheel" ] && [ -n "$tarball" ] || die 'fixture SDK package is missing after its build'

# Each image is labelled with the fingerprint of everything baked into it, the
# SDK artifact and its Dockerfile, so a changed Dockerfile also rebuilds.
fingerprint() {
    { sha256sum "$@" 2>/dev/null || shasum -a 256 "$@"; } | sha256sum | cut -d' ' -f1
}
python_fingerprint="$(fingerprint "$wheel" "$AK_DIR/Dockerfile.python")"
node_fingerprint="$(fingerprint "$tarball" "$AK_DIR/Dockerfile.node")"
[ -n "$python_fingerprint" ] && [ -n "$node_fingerprint" ] \
    || die "could not fingerprint the fixture inputs"
note "python wheel: $(basename "$wheel")"
note "node tarball: $(basename "$tarball")"
note "python image fingerprint: $python_fingerprint"
note "node image fingerprint: $node_fingerprint"

build_python() {
    if [ "$force" -eq 0 ] && up_to_date "$PYTHON_IMAGE" "$python_fingerprint"; then
        note "$PYTHON_IMAGE is up to date"
        return 0
    fi
    local context="$BUILD_DIR/python"
    rm -rf "$context"
    mkdir -p "$context"
    cp "$wheel" "$context/"
    note "building $PYTHON_IMAGE from $(basename "$wheel")"
    docker build -q --build-arg "REGISTRY_PREFIX=$(lab_registry_prefix)" -t "$PYTHON_IMAGE" --label "$LABEL=$python_fingerprint" \
        -f "$AK_DIR/Dockerfile.python" "$context" || return 1
}

build_node() {
    if [ "$force" -eq 0 ] && up_to_date "$NODE_IMAGE" "$node_fingerprint"; then
        note "$NODE_IMAGE is up to date"
        return 0
    fi
    local context="$BUILD_DIR/node"
    rm -rf "$context"
    mkdir -p "$context"
    cp "$tarball" "$context/"
    note "building $NODE_IMAGE from $(basename "$tarball")"
    docker build -q --build-arg "REGISTRY_PREFIX=$(lab_registry_prefix)" -t "$NODE_IMAGE" --label "$LABEL=$node_fingerprint" \
        -f "$AK_DIR/Dockerfile.node" "$context" || return 1
}

build_python || die "the Python fixture image did not build"
build_node || die "the Node.js fixture image did not build"
note "fixture images are ready"
