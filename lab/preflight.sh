#!/usr/bin/env bash
# Fail fast when the host cannot run the full lab matrix.
#
# The full matrix costs roughly an hour. This preflight checks the environment
# that scenarios assume, so a missing image or an exhausted kernel resource is
# reported in seconds instead of after a long run. Set LATCHET_SKIP_PREFLIGHT=1
# only when an operator has verified the same conditions by hand.
# Usage: lab/preflight.sh
set -uo pipefail
source "$(dirname "$0")/lib.sh"

failures=0
fail() {
    printf 'preflight: %s\n' "$1" >&2
    failures=$((failures + 1))
}

# Docker daemon and compose are required by every scenario.
if ! command -v docker >/dev/null 2>&1; then
    fail "docker is not on PATH"
elif ! docker info >/dev/null 2>&1; then
    fail "the Docker daemon is not reachable"
fi

# The lab lock protects the whole matrix. run-all already holds it; a direct
# preflight must at least confirm nobody else does.
lock_file="$LAB_LOCK"
if [ "${LAB_LOCK_HELD:-0}" != "1" ]; then
    if ! (exec 9>"$lock_file"; flock -n 9); then
        fail "the lab lock $lock_file is held; wait or use lab/lock.sh"
    fi
fi

# A topology left by another worktree would make run-all reuse its binaries
# and secrets. Refuse to continue until the operator removes it.
if command -v docker >/dev/null 2>&1; then
    for container in $(docker ps -q --filter "label=com.docker.compose.project=${LATCHET_LAB_PROJECT}" 2>/dev/null); do
        working_dir=$(docker inspect -f '{{index .Config.Labels "com.docker.compose.project.working_dir"}}' "$container" 2>/dev/null || true)
        case "$working_dir" in
            ""|"$LAB_DIR"|"$ROOT_DIR"/lab/*) ;;
            *)
                fail "topology from another worktree is running ($working_dir); run its lab/down.sh first"
                break
                ;;
        esac
    done
fi

# Leave room for images, build caches and the scenario work directory.
available_kb=$(df -Pk "$ROOT_DIR" | awk 'NR==2 {print $4}')
if [[ ${available_kb:-0} -lt $((10 * 1024 * 1024)) ]]; then
    fail "less than 10 GiB free on the filesystem holding $ROOT_DIR (${available_kb:-0} KiB)"
fi

# wireguard-go creates an inotify instance for its UAPI socket. Several agent
# workspaces can exhaust the default limit, which then looks like a product
# failure inside the tunnel scenario.
limit=$(cat /proc/sys/fs/inotify/max_user_instances 2>/dev/null || echo 0)
if [[ ${limit:-0} -lt 256 ]]; then
    fail "fs.inotify.max_user_instances is $limit; set it to at least 256"
fi

# Base images the scenarios pull from, or build their own images from.
for image in "$LATCHET_LAB_IMAGE" node:26-slim node:22-slim; do
    if ! docker image inspect "$image" >/dev/null 2>&1; then
        fail "image $image is missing; pull it or build the lab image first"
    fi
done

# The sandbox scenario builds its wheel-based image, but needs the test image.
if ! docker image inspect latchet-lab-python-test:local >/dev/null 2>&1; then
    fail "image latchet-lab-python-test:local is missing; run lab/build-image.sh"
fi

if (( failures > 0 )); then
    printf 'preflight: %d problem(s); fix them before running the full lab.\n' "$failures" >&2
    exit 1
fi
printf 'preflight: ok\n'
