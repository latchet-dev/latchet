#!/usr/bin/env bash
# Build and run a program against a Go module directory, the way a user's
# go build links it, after checking that all five libraries are there.
# Usage: scripts/go-module-link-check.sh <module-dir>
set -euo pipefail
module="$(cd "$1" && pwd)"
for platform in linux_amd64 linux_arm64 linux_riscv64 darwin_amd64 darwin_arm64; do
    test -s "$module/lib/$platform/liblatchet_ffi.a" || { echo "the module holds no library for $platform"; exit 1; }
done
app="$(mktemp -d)"
trap 'rm -rf "$app"' EXIT
cd "$app"
go mod init check >/dev/null 2>&1
printf 'package main\n\nimport (\n\t"fmt"\n\n\t_ "latchet.dev/latchet"\n)\n\nfunc main() { fmt.Println("linked") }\n' > main.go
go mod edit -require=latchet.dev/latchet@v0.0.0 -replace=latchet.dev/latchet="$module"
go build -o app .
./app
