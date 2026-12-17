#!/bin/bash
# Run state and tunnel tests on Apple silicon. Pass the apple-network.sh directory for live DNS and TCP.
set -eu
cd "$(dirname "$0")"
cargo rustc --release --target aarch64-apple-darwin -p latchet-ffi --features packet-extension --lib --crate-type staticlib
swiftc -O -I Native -L ../../../target/aarch64-apple-darwin/release -lc++ -framework Security \
    ../Sources/Latchet/*.swift Shared/*.swift Tunnel/Packets.swift Tunnel/Resolver.swift Tests/Probe.swift -o ../../../target/phone-test
../../../target/phone-test "$@"
