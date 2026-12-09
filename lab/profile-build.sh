#!/usr/bin/env bash
# Builds the release binaries with debug info that lab/profile.sh direct needs,
# into target/lab-work/prof-bin (the lab's normal binaries are stripped and carry no
# symbols to report).
#
# Usage: lab/profile-build.sh      (run it where cargo is available, e.g. the
#                                   project build container)
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
TARGET="${TARGET:-x86_64-unknown-linux-gnu}"
OUT="${PROFILE_BIN:-$ROOT/target/lab-work/prof-bin}"
CARGO="${CARGO:-cargo}"

cd "$ROOT"
rm -rf "$OUT"
mkdir -p "$OUT"
CARGO_PROFILE_RELEASE_DEBUG=1 CARGO_PROFILE_RELEASE_STRIP=false \
    "$CARGO" build --release --target "$TARGET" -p latchet-cli -p latchet-server -p latchet-relay
CARGO_PROFILE_RELEASE_DEBUG=1 CARGO_PROFILE_RELEASE_STRIP=false \
    "$CARGO" build --release --target "$TARGET" --manifest-path lab/harness/Cargo.toml --target-dir target

for name in latchet latchet-server latchet-relay node-listen node-bench node-wait node-dial node-sdk; do
    cp "target/$TARGET/release/$name" "$OUT/$name"
done
echo "profiling binaries in $OUT"
