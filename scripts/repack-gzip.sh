#!/usr/bin/env bash
# Compresses a .tar.gz or .tgz again with zopfli, in place. It writes ordinary
# gzip data that is about 3% smaller than gzip -9; the tar inside stays the same.
# Usage: scripts/repack-gzip.sh FILE
set -euo pipefail
file="$1"
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
gzip -dc "$file" >"$scratch/payload.tar"
zopfli --i5 -c "$scratch/payload.tar" >"$scratch/packed"
gzip -dc "$scratch/packed" | cmp - "$scratch/payload.tar"
cat "$scratch/packed" >"$file"
