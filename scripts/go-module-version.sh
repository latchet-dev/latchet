#!/bin/sh
# Print the Go module version for a release. Usage: sh scripts/go-module-version.sh VERSION
set -eu
raw="${1:?usage: sh scripts/go-module-version.sh VERSION}"
release="${raw#v}"
nl='
'
case "$release" in
    *"$nl"*)
        printf 'go-module-version: invalid version: %s\n' "$raw" >&2
        exit 1
        ;;
esac
if ! printf '%s\n' "$release" | LC_ALL=C grep -Eq '^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$'; then
    printf 'go-module-version: invalid version: %s\n' "$raw" >&2
    exit 1
fi
awk -F= -v release="$release" '$1 == release { version = $2 } END { print version ? version : release }' \
    "$(dirname "$0")/go-module-versions.txt"
