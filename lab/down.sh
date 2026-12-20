#!/usr/bin/env bash
# Stop the lab and remove its containers and networks. Volumes are never
# removed; the lab does not use any.
# Usage: lab/down.sh
set -euo pipefail
source "$(dirname "$0")/lib.sh"
# Between scenarios the slot keeps its private bridges. Removing all the
# containers gives each router fresh routes, conntrack state and firewall rules.
if [[ ${LAB_PHASE:-} == scenario ]]; then
    lab_compose ps -aq | xargs -r docker rm -f
else
    lab_compose down --remove-orphans
fi
