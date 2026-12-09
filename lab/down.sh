#!/usr/bin/env bash
# Stop the lab and remove its containers and networks. Volumes are never
# removed; the lab does not use any.
# Usage: lab/down.sh
set -euo pipefail
source "$(dirname "$0")/lib.sh"
lab_compose down --remove-orphans
