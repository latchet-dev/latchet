#!/bin/bash
# Build the packet-enabled library and iPhone app. Run ./build.sh [iphonesimulator].
set -eu
cd "$(dirname "$0")"
sdk=${1:-iphoneos}
target=aarch64-apple-ios
if [[ $sdk == iphonesimulator ]]; then target+=-sim; fi
export IPHONEOS_DEPLOYMENT_TARGET=16.0
cargo rustc --release --target "$target" -p latchet-ffi --features packet-extension --lib --crate-type staticlib
xcodebuild -project Latchet.xcodeproj -scheme Latchet -sdk "$sdk" -derivedDataPath ../../../target/phone CODE_SIGNING_ALLOWED=NO build
