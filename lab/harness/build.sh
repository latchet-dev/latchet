#!/usr/bin/env bash
# Build the node helpers the lab scenarios run inside containers.
# Usage: lab/harness/build.sh
# Output: target/x86_64-unknown-linux-gnu/release/node-listen, node-dial and
# node-wait, built in the release build image. The helpers drive the public Rust
# SDK only and need no config file.
set -euo pipefail
source "$(dirname "$0")/../lib.sh"
bash "$ROOT_DIR/scripts/build-release.sh" --build-linux x86_64-unknown-linux-gnu \
  --manifest-path lab/harness/Cargo.toml
bash "$ROOT_DIR/scripts/build-release.sh" --build-linux x86_64-unknown-linux-gnu \
  --manifest-path lab/harness/Cargo.toml --bin node-memory --bin node-fleet --features track-alloc --config lab/memory-profile.toml
