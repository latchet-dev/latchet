#!/usr/bin/env bash
# Build the two example programs as static Linux binaries the verification
# script can run in containers.
#
# Usage: examples/agent-sandbox/build.sh
# Output: target/vendor/x86_64-unknown-linux-musl/release/agent-orchestrator
#         target/vendor/x86_64-unknown-linux-musl/release/agent-sandbox
set -euo pipefail
source "$(dirname "$0")/../../lab/lib.sh"
lab_dev_run /work/examples/agent-sandbox cargo build --release --target x86_64-unknown-linux-musl --bins --target-dir /work/target/vendor
