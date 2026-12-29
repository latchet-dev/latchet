#!/usr/bin/env bash
# Build the binaries the lab scenarios run inside containers.
# Usage: lab/build-binaries.sh [gnu|musl|gnu-cli|musl-cli|all|memory-first|panic-test]   (default gnu)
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
    bash "$release" --build-linux "$triple" --manifest-path lab/harness/Cargo.toml --bin node-memory --bin node-fleet --features track-alloc --config lab/memory-profile.toml
    bash "$release" --build-linux "$triple" --manifest-path lab/helpers/rust-control/Cargo.toml --config lab/memory-profile.toml
    exit
fi
# panic-test builds the glibc CLI with the test-panic feature into
# target/panic-test/x86_64-unknown-linux-gnu/release, for the systemd scenario
# to check what a panic in the daemon does. Release builds never carry it.
if [ "${1:-}" = panic-test ]; then
    export RELEASE_COPY_DIR="${RELEASE_COPY_DIR:-target/panic-test/x86_64-unknown-linux-gnu/release}"
    bash "$ROOT_DIR/scripts/build-release.sh" --build-linux x86_64-unknown-linux-gnu -p latchet-cli --features test-panic
    exit
fi
# The installer and profiles use only the static CLI.
if [[ ${1:-} == musl-cli || ${1:-} == gnu-cli ]]; then
    exec bash "$ROOT_DIR/scripts/build-release.sh" --build-linux "x86_64-unknown-linux-${1%-cli}" -p latchet-cli
fi
case "${1:-gnu}" in
    gnu) libcs=(gnu) ;;
    musl) libcs=(musl) ;;
    all) libcs=(gnu musl) ;;
    *) echo "Usage: $0 [gnu|musl|gnu-cli|musl-cli|all|memory-first|panic-test]" >&2; exit 2 ;;
esac
for libc in "${libcs[@]}"; do
    triple="x86_64-unknown-linux-$libc"
    release="$ROOT_DIR/scripts/build-release.sh"
    packages=(-p latchet-cli)
    if [[ ${LAB_PHASE:-} == programs ]]; then packages=(); fi
    bash "$release" --build-linux "$triple" "${packages[@]}" -p latchet-k8s-operator -p latchet-server -p latchet-relay
    # On its own: built together with the CLI, its features would reach the CLI.
    bash "$release" --build-linux "$triple" -p latchet-mcu-gateway
    bash "$release" --build-linux "$triple" --manifest-path lab/harness/Cargo.toml
    bash "$release" --build-linux "$triple" --manifest-path lab/harness/Cargo.toml --bin node-memory --bin node-fleet --features track-alloc --config lab/memory-profile.toml
    bash "$release" --build-linux "$triple" --manifest-path lab/helpers/rust-control/Cargo.toml --config lab/memory-profile.toml
    bash "$release" --build-linux "$triple" --manifest-path lab/evil-server/Cargo.toml
    # pmtu-df and policed-upload drive the network through this probe.
    bash "$release" --build-linux "$triple" --manifest-path lab/transport-probe/Cargo.toml
done
