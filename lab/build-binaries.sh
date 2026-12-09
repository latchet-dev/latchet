#!/usr/bin/env bash
# Build the binaries the lab scenarios run inside containers.
# Usage: lab/build-binaries.sh [gnu|musl|all|memory-first]   (default gnu)
# gnu builds the glibc release binaries in the pinned Debian 11 build image, so
# the lab runs what is shipped; musl builds the static ones that small systems
# and the Alpine scenarios use. Binaries land under
# target/x86_64-unknown-linux-{gnu,musl}/release/ and are mounted read-only into
# the lab containers at /latchet-target.
set -euo pipefail
source "$(dirname "$0")/lib.sh"

# memory-first builds the glibc CLI and lab programs with the phone memory
# profile (--cfg latchet_memory_first) into
# target/memory-first/x86_64-unknown-linux-gnu/release, for measuring it on this
# host with LAB_NODE_BIN_DIR=/latchet-target/memory-first/x86_64-unknown-linux-gnu/release.
if [ "${1:-}" = memory-first ]; then
    triple=x86_64-unknown-linux-gnu
    export RELEASE_RUSTFLAGS="--cfg latchet_memory_first"
    export RELEASE_COPY_DIR="target/memory-first/$triple/release"
    release="$ROOT_DIR/scripts/build-release.sh"
    bash "$release" --build-linux "$triple" -p latchet-cli
    bash "$release" --build-linux "$triple" --manifest-path lab/harness/Cargo.toml
    bash "$release" --build-linux "$triple" --manifest-path lab/harness/Cargo.toml --bin node-memory --features track-alloc
    bash "$release" --build-linux "$triple" --manifest-path lab/helpers/rust-control/Cargo.toml
    exit
fi
case "${1:-gnu}" in
    gnu) libcs=(gnu) ;;
    musl) libcs=(musl) ;;
    all) libcs=(gnu musl) ;;
    *) echo "Usage: $0 [gnu|musl|all|memory-first]" >&2; exit 2 ;;
esac
for libc in "${libcs[@]}"; do
    triple="x86_64-unknown-linux-$libc"
    release="$ROOT_DIR/scripts/build-release.sh"
    bash "$release" --build-linux "$triple" -p latchet-cli -p latchet-server -p latchet-relay
    bash "$release" --build-linux "$triple" --manifest-path lab/harness/Cargo.toml
    bash "$release" --build-linux "$triple" --manifest-path lab/harness/Cargo.toml --bin node-memory --features track-alloc
    bash "$release" --build-linux "$triple" --manifest-path lab/helpers/rust-control/Cargo.toml
    bash "$release" --build-linux "$triple" --manifest-path lab/evil-server/Cargo.toml
done
