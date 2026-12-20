#!/bin/sh
# Print the Go module version for a release. Usage: sh scripts/go-module-version.sh VERSION
set -eu
awk -F= -v release="${1#v}" '$1 == release { version = $2 } END { print version ? version : release }' \
    "$(dirname "$0")/go-module-versions.txt"
