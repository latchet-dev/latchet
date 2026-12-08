#!/usr/bin/env bash
# Install a locally built Latchet binary from dist/release.
#
# Usage: scripts/install.sh [--prefix DIR] [--server] [--relay] [--all]
#
# Verifies the checksum recorded by scripts/build-release.sh before installing
# and never downloads anything: the artifacts must already be in DIST.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
DIST="${DIST:-$ROOT/dist/release}"
PREFIX="/usr/local"
NAMES=(latchet)

while [ "$#" -gt 0 ]; do
    case "$1" in
        --prefix)
            PREFIX="${2:?--prefix needs a directory}"
            shift 2
            ;;
        --server)
            NAMES+=(latchet-server)
            shift
            ;;
        --relay)
            NAMES+=(latchet-relay)
            shift
            ;;
        --all)
            NAMES=(latchet latchet-server latchet-relay)
            shift
            ;;
        -h|--help)
            sed -n '2,9p' "$0"
            exit 0
            ;;
        *)
            echo "unknown option $1" >&2
            exit 2
            ;;
    esac
done

if [ ! -d "$DIST/bin" ]; then
    echo "no artifacts in $DIST; run scripts/build-release.sh first" >&2
    exit 1
fi
if [ ! -f "$DIST/sha256sums.txt" ]; then
    echo "$DIST/sha256sums.txt is missing; run scripts/build-release.sh again" >&2
    exit 1
fi

(
    cd "$DIST"
    sha256sum --quiet -c sha256sums.txt
)

mkdir -p "$PREFIX/bin"
for name in "${NAMES[@]}"; do
    if [ ! -f "$DIST/bin/$name" ]; then
        echo "the artifact $DIST/bin/$name does not exist" >&2
        exit 1
    fi
    install -m 0755 "$DIST/bin/$name" "$PREFIX/bin/$name"
    echo "installed $PREFIX/bin/$name"
done

"$PREFIX/bin/latchet" --version
