#!/bin/bash
# Run state and tunnel tests on Apple silicon. Pass the apple-network.sh directory for live DNS and TCP.
set -euo pipefail
cd "$(dirname "$0")"
cargo rustc --release --target aarch64-apple-darwin -p latchet-ffi --features packet-extension --lib --crate-type staticlib
swiftc -O -I Native -L ../../../target/aarch64-apple-darwin/release -lc++ -framework Security \
    ../Sources/Latchet/*.swift Shared/*.swift Tunnel/Packets.swift Tunnel/Resolver.swift Tests/Probe.swift -o ../../../target/phone-test
if [[ $# == 1 ]]; then
    # Pass the one-use credential through a pipe, never through argv or logs.
    ../../../target/release/latchet-server --json --data "$1/server" admin key create --ttl 5m |
        python3 -c 'import json, sys; print(json.load(sys.stdin)["token"])' |
        ../../../target/phone-test "$@"
else
    ../../../target/phone-test "$@"
fi
