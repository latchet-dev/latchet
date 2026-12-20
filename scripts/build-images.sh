#!/usr/bin/env bash
# Build the local Docker images for the control server, the relay, the CLI and the operator.
#
# Usage: scripts/build-images.sh
#        ARCHES="amd64 riscv64" scripts/build-images.sh
#
# Run scripts/build-release.sh first. Only the glibc binaries from dist/release
# enter the build context. Set TAG to change the image tag (default: local).
#
# Without ARCHES the images are built for this machine from dist/release/bin and
# tagged name:TAG. With ARCHES (amd64, arm64, riscv64) each architecture is built
# from dist/release/targets/<triple> and tagged name:TAG-<arch>; a foreign
# architecture runs its RUN steps under qemu, so the machine needs binfmt
# support for it. Nothing is pushed: to publish one multi-architecture tag, push
# the per-architecture tags and join them with
# "docker buildx imagetools create -t name:TAG name:TAG-amd64 name:TAG-riscv64".
# IMAGE_SOURCE, when set, is recorded as the org.opencontainers.image.source label.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIST="${DIST:-$ROOT/dist/release}"
TAG="${TAG:-local}"
ARCHES="${ARCHES:-}"
labels=()
if [ -n "${IMAGE_SOURCE:-}" ]; then
    labels=(--label "org.opencontainers.image.source=$IMAGE_SOURCE")
fi

triple_for() {
    case "$1" in
        amd64) echo x86_64-unknown-linux-gnu ;;
        arm64) echo aarch64-unknown-linux-gnu ;;
        riscv64) echo riscv64gc-unknown-linux-gnu ;;
        *) echo "unsupported architecture: $1 (use amd64, arm64 or riscv64)" >&2; return 1 ;;
    esac
}

if [ ! -d "$DIST/bin" ]; then
    echo "no binaries in $DIST; run scripts/build-release.sh first" >&2
    exit 1
fi

# The Dockerfiles copy the binary by name from the build context, so build each
# image with the directory that holds that binary as the context.
tmp="$(mktemp -d)"
trap 'rm -rf "$tmp"' EXIT

build() {
    local binary="$1" dockerfile="$2" image="$3" arch source
    if [ -z "$ARCHES" ]; then
        cp "$DIST/bin/$binary" "$tmp/$binary"
        docker build -q ${labels[@]+"${labels[@]}"} -t "$image" -f "$ROOT/packaging/docker/$dockerfile" "$tmp"
        rm -f "$tmp/$binary"
        echo "built $image"
        return
    fi
    for arch in $ARCHES; do
        source="$DIST/targets/$(triple_for "$arch")/$binary"
        [ -f "$source" ] || { echo "missing $source; run scripts/build-release.sh first" >&2; return 1; }
        cp "$source" "$tmp/$binary"
        docker buildx build -q --load --platform "linux/$arch" ${labels[@]+"${labels[@]}"} -t "$image-$arch" \
            -f "$ROOT/packaging/docker/$dockerfile" "$tmp"
        rm -f "$tmp/$binary"
        echo "built $image-$arch"
    done
}

build latchet-server server.Dockerfile "latchet-server:$TAG"
build latchet-relay relay.Dockerfile "latchet-relay:$TAG"
build latchet-k8s-operator operator.Dockerfile "latchet-operator:$TAG"
build latchet cli.Dockerfile "latchet-cli:$TAG"
