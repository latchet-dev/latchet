#!/usr/bin/env bash
# Upload finalized Latchet download artifacts or documentation to S3-compatible object storage.
#
# Wrapper around scripts/publish-r2.py. Credentials stay strictly in environment
# variables (R2_ACCESS_KEY_ID, R2_SECRET_ACCESS_KEY, R2_ENDPOINT, R2_BUCKET).
#
# Usage:
#   scripts/publish-r2.sh --installer-dir dist/installer --version 0.1.0 [--sdk-dir dist/sdk] [--dry-run]
#   scripts/publish-r2.sh --docs-dir dist/site [--dry-run]
#   scripts/publish-r2.sh --android-apk latchet-universal.apk [--dry-run]
#   scripts/publish-r2.sh --self-test
set -euo pipefail
SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P)"
if [ ! -f "$SCRIPT_DIR/publish-r2.py" ]; then
    echo "publish-r2.sh: sibling publish-r2.py not found in $SCRIPT_DIR" >&2
    exit 1
fi
exec python3 "$SCRIPT_DIR/publish-r2.py" "$@"
