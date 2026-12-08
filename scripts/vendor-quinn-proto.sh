#!/usr/bin/env bash
# Rebuild third_party/quinn-proto from the crates.io release plus our patches.
#
# Usage:
#   scripts/vendor-quinn-proto.sh           rewrite third_party/quinn-proto
#   scripts/vendor-quinn-proto.sh --check   fail if third_party/quinn-proto differs
#
# The tree is the pristine quinn-proto release named below, its checksum
# verified, with third_party/patches/quinn-proto/*.patch applied in name order.
# Every workspace that builds quinn points at the tree through
# [patch.crates-io]. Each patch names its upstream pull request, author and
# license in its header; drop a patch once upstream ships it, then rerun this
# script. The release comes from Cargo's download cache when it is there, from
# static.crates.io otherwise.
set -euo pipefail

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NAME=quinn-proto
VERSION=0.11.19
SHA256=0e750cca55fe4f0439a15d0bb529da9651e79993e8e72c61a899a36d462befbe
TREE="$ROOT/third_party/$NAME"
PATCHES="$ROOT/third_party/patches/$NAME"

mode="write"
case "${1:-}" in
    "") ;;
    --check) mode="check" ;;
    *) echo "Usage: $0 [--check]" >&2; exit 2 ;;
esac

work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT

sha256() {
    if command -v sha256sum >/dev/null 2>&1; then
        sha256sum "$1" | cut -d' ' -f1
    else
        shasum -a 256 "$1" | cut -d' ' -f1
    fi
}

crate="$work/$NAME-$VERSION.crate"
cached=""
for candidate in "${CARGO_HOME:-$HOME/.cargo}"/registry/cache/*/"$NAME-$VERSION.crate"; do
    if [ -f "$candidate" ] && [ "$(sha256 "$candidate")" = "$SHA256" ]; then
        cached="$candidate"
        break
    fi
done
if [ -n "$cached" ]; then
    cp "$cached" "$crate"
else
    curl --proto '=https' --tlsv1.2 -fsSL -o "$crate" \
        "https://static.crates.io/crates/$NAME/$NAME-$VERSION.crate"
fi
actual="$(sha256 "$crate")"
if [ "$actual" != "$SHA256" ]; then
    echo "$NAME $VERSION: checksum $actual, expected $SHA256" >&2
    exit 1
fi

tar -xzf "$crate" -C "$work"
src="$work/$NAME-$VERSION"
for patch in "$PATCHES"/*.patch; do
    if ! (cd "$src" && patch -p1 --quiet --forward --no-backup-if-mismatch <"$patch"); then
        echo "$(basename "$patch") does not apply to $NAME $VERSION" >&2
        exit 1
    fi
done

if [ "$mode" = check ]; then
    if ! diff -r "$src" "$TREE" >"$work/diff" 2>&1; then
        cat "$work/diff" >&2
        echo "third_party/$NAME differs from $NAME $VERSION plus its patches; run scripts/vendor-quinn-proto.sh" >&2
        exit 1
    fi
    echo "third_party/$NAME matches $NAME $VERSION plus $(find "$PATCHES" -name '*.patch' | wc -l | tr -d ' ') patches"
    exit 0
fi

rm -rf "$TREE"
mkdir -p "$(dirname "$TREE")"
cp -R "$src" "$TREE"
echo "rebuilt third_party/$NAME from $NAME $VERSION"
