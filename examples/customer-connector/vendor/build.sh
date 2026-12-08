#!/usr/bin/env bash
# Build the vendor-side program as a static Linux binary the verification script
# can run in a container.
#
# Usage: examples/customer-connector/vendor/build.sh
# Output: target/vendor/x86_64-unknown-linux-musl/release/customer-vendor
set -euo pipefail
source "$(dirname "$0")/../../../lab/lib.sh"
lab_dev_run /work/examples/customer-connector/vendor cargo build --release --target x86_64-unknown-linux-musl --target-dir /work/target/vendor
