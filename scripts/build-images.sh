#!/usr/bin/env bash
# Build the local Docker images for the control server, the relay and the CLI.
#
# Usage: scripts/build-images.sh
#
# Run scripts/build-release.sh first. Only the glibc binaries from dist/release/bin
# enter the build context. Set TAG to change the image tag (default: local).
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIST="${DIST:-$ROOT/dist/release}"
TAG="${TAG:-local}"

if [ ! -d "$DIST/bin" ]; then
    echo "no binaries in $DIST; run scripts/build-release.sh first" >&2
    exit 1
fi

# The Dockerfiles copy the binary by name from the build context, so build each
# image with the directory that holds that binary as the context.
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

build() {
    local binary="$1" dockerfile="$2" image="$3"
    cp "$DIST/bin/$binary" "$tmp/$binary"
    docker build -q -t "$image" -f "$ROOT/packaging/docker/$dockerfile" "$tmp"
    rm -f "$tmp/$binary"
    echo "built $image"
}

build latchet-server server.Dockerfile "latchet-server:$TAG"
build latchet-relay relay.Dockerfile "latchet-relay:$TAG"
build latchet cli.Dockerfile "latchet-cli:$TAG"
