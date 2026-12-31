#!/usr/bin/env bash
# Package the nine crates that go to crates.io in dependency order and build
# each one from its packed tarball, the way `cargo publish` verifies it.
#
# Usage: scripts/crates-dry-run.sh [WORKDIR]
#
# Cargo 1.91 cannot run `cargo publish --dry-run` for a crate whose sibling
# dependencies are not on crates.io yet: it fails with "no matching package".
# `cargo package` does the same packing and then builds the crate from its
# tarball, which is what the dry run verifies, so each crate is packed with
# `cargo package`, unpacked under WORKDIR, and handed to the verification build
# of the next crate through a `patch.crates-io` entry on the command line. The
# build then sees the packed sources of its siblings, not the workspace, and
# the stock quinn-proto from crates.io (the workspace patch does not travel).
# A crate with no sibling dependency also goes through `cargo publish
# --dry-run` itself.
# WORKDIR defaults to target/crates-dry-run. Nothing is uploaded.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
WORK="${1:-$ROOT/target/crates-dry-run}"
# The order the release workflow publishes in.
CRATES="latchet-proto latchet-sys latchet-net latchet-audit latchet-policy latchet-core latchet-tun latchet latchet-control latchet-ffi"

rm -rf "$WORK"
mkdir -p "$WORK/unpacked"
patches=()
for crate in $CRATES; do
    echo "=== $crate ==="
    case "$crate" in
        latchet-proto | latchet-sys | latchet-audit)
            cargo publish -p "$crate" --dry-run --allow-dirty
            ;;
    esac
    cargo package -p "$crate" --allow-dirty --target-dir "$WORK/target-pack" ${patches[@]+"${patches[@]}"}
    archive="$(ls "$WORK"/target-pack/package/"$crate"-[0-9]*.crate)"
    tar -xzf "$archive" -C "$WORK/unpacked"
    dir="$(ls -d "$WORK"/unpacked/"$crate"-[0-9]*)"
    patches+=(--config "patch.crates-io.$crate.path='$dir'")
done
echo "crates-dry-run: all packed and built from their tarballs"
