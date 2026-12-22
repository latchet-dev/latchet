#!/usr/bin/env bash
# Install the Go module from a file-based proxy the way a user does, build a
# program that uses it and run it. The machine must have Go and a C compiler
# and no Rust: the prebuilt library in the module is all the link needs. The
# program is then built once more without cgo, which needs no library at all.
# The module's own dependencies come from proxy.golang.org.
# Usage: scripts/go-install-check.sh PROXY_DIR VERSION
#   PROXY_DIR comes from scripts/go-module-proxy.py, VERSION is the version it was given.
set -euo pipefail

proxy=$(cd "${1:?usage: go-install-check.sh PROXY_DIR VERSION}" && pwd)
version=${2:?usage: go-install-check.sh PROXY_DIR VERSION}

for tool in rustc cargo rustup; do
    if command -v "$tool" >/dev/null 2>&1; then
        echo "go-install-check: $tool is installed; run this on a machine without Rust" >&2
        exit 1
    fi
done

work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
cat > main.go <<'GO'
package main

import (
	"fmt"

	"latchet.dev/latchet"
)

func main() {
	fmt.Println("latchet library", latchet.Version())
}
GO
export GOPROXY="file://$proxy,https://proxy.golang.org" GONOSUMDB=latchet.dev GOFLAGS=-mod=mod GOTOOLCHAIN=local CGO_ENABLED=1
go mod init example.com/consumer
go get "latchet.dev/latchet@$version"
go build -o consumer .
CGO_ENABLED=0 go build -o consumer-pure .
native=$(./consumer) pure=$(./consumer-pure)
printf '%s\n%s\n' "$native" "$pure"
case "$native" in
    *"(go)"*) echo "go-install-check: the cgo build does not use the library" >&2; exit 1 ;;
    "latchet library "?*) ;;
    *) echo "go-install-check: the program printed no version" >&2; exit 1 ;;
esac
case "$pure" in
    "latchet library "*"(go)") ;;
    *) echo "go-install-check: the build without cgo printed no version" >&2; exit 1 ;;
esac
