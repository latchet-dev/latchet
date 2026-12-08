#!/usr/bin/env bash
# Build the two example programs as static Linux binaries the lab scenario
# and the verification script can run in containers.
#
# Usage: examples/agent-subagents/build.sh
# Output: target/vendor/x86_64-unknown-linux-musl/release/subagent-orchestrator
#         target/vendor/x86_64-unknown-linux-musl/release/subagent-worker
set -euo pipefail
source "$(dirname "$0")/../../lab/lib.sh"
lab_dev_run /work/examples/agent-subagents cargo build --release --target x86_64-unknown-linux-musl --bins
