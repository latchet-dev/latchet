#!/usr/bin/env bash
# Start the Agent Kit fixture: its own compose project with a control plane, a
# checker node, an outside container and the three sample project containers.
# Then record the baseline effective policy so the validation can prove that the
# run changed nothing.
#
# Usage: lab/agent-kit/setup.sh [--no-build]
#
# Takes the shared lab lock (LAB_LOCK, like the rest of the lab). Join keys
# follow the lab convention: a file at /lab-secrets/join.token inside the
# containers, written to target/lab-work/agent-kit/lab-secrets/join.token on the host
# with mode 0600. Nothing here is pushed anywhere and no host port is published.
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

AK_DIR="$(cd "$(dirname "$0")" && pwd)"
SCRATCH="$LAB_WORK_DIR/agent-kit"
SECRETS="$SCRATCH/lab-secrets"
WORKSPACE="$SCRATCH/workspace"
LOGS="$SCRATCH/logs"
COMPOSE_PROJECT="${LAB_AGENT_KIT_PROJECT:-${LATCHET_LAB_PROJECT}-agent-kit}"
export LAB_AGENT_KIT_PROJECT="$COMPOSE_PROJECT"
export LAB_AGENT_KIT_PYTHON_IMAGE="${LAB_AGENT_KIT_PYTHON_IMAGE:-${LATCHET_LAB_PROJECT}-agent-kit-python:local}"
export LAB_AGENT_KIT_NODE_IMAGE="${LAB_AGENT_KIT_NODE_IMAGE:-${LATCHET_LAB_PROJECT}-agent-kit-node:local}"
BIN="/latchet-target/x86_64-unknown-linux-gnu/release"
SERVER="$BIN/latchet-server"
LATCHET="$BIN/latchet"
DATA="/tmp/srv"

die() { echo "agent-kit setup: $*" >&2; exit 1; }

# One lab user at a time, like every other lab script.
if [ "${LAB_LOCK_HELD:-0}" != "1" ]; then
    exec "$ROOT_DIR/lab/lock.sh" "$0" "$@"
fi


ak_compose() {
    docker compose -p "$COMPOSE_PROJECT" -f "$AK_DIR/compose.yml" "$@"
}

ak_exec() {
    local service="$1"
    shift
    ak_compose exec -T "$service" "$@"
}

wait_containers() {
    local deadline=$((SECONDS + 120))
    while :; do
        local total running
        total=$(ak_compose ps --services 2>/dev/null | wc -l)
        running=$(ak_compose ps --services --status running 2>/dev/null | wc -l)
        if [ "$total" -gt 0 ] && [ "$total" = "$running" ]; then
            return 0
        fi
        if [ "$SECONDS" -ge "$deadline" ]; then
            ak_compose ps >&2 || true
            return 1
        fi
        sleep 1
    done
}

# Wait until a command can actually run in every service. "running" in compose
# status can be reported a moment before an exec into the container succeeds, and
# a detached exec that fails must not be mistaken for a broken node.
wait_exec() {
    local deadline=$((SECONDS + 60)) service
    while :; do
        local all=1
        for service in $(ak_compose ps --services 2>/dev/null); do
            if ! ak_compose exec -T "$service" true >/dev/null 2>&1; then
                all=0
                break
            fi
        done
        if [ "$all" -eq 1 ]; then
            return 0
        fi
        if [ "$SECONDS" -ge "$deadline" ]; then
            ak_compose ps >&2 || true
            return 1
        fi
        sleep 0.5
    done
}

wait_socket() {
    local service="$1" path="$2" timeout="$3"
    # Separate from the line above: a later word on a local assignment line is
    # expanded before the earlier ones are set, and set -u makes that fatal.
    local deadline=$((SECONDS + timeout))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if ak_compose exec -T "$service" test -S "$path" >/dev/null 2>&1; then
            return 0
        fi
        sleep 0.3
    done
    return 1
}

mkdir -p "$SECRETS" "$WORKSPACE" "$LOGS"
chmod 700 "$SECRETS"

if [ "${1:-}" != "--no-build" ]; then
    bash "$AK_DIR/build.sh" || die "the fixture images did not build"
fi

echo "agent-kit setup: starting the fixture compose project"
ak_compose down --remove-orphans >/dev/null 2>&1 || true
ak_compose up -d || die "the fixture containers did not start"
wait_containers || die "the fixture containers did not become ready"
wait_exec || die "a fixture container does not accept commands"

# The control plane, its admin socket and the embedded relay live in the net
# container. Only that container can run administration commands.
ak_compose exec -T net sh -c "rm -rf $DATA /tmp/server.out /tmp/server.log; mkdir -p $DATA" || die "could not reset the control plane data"
init="$(ak_exec net "$SERVER" --json --data "$DATA" init \
    --listen 0.0.0.0:7300 --relay 0.0.0.0:7301 --advertise net)" \
    || die "latchet-server init failed"
token="$(printf '%s' "$init" | python3 -c 'import json,sys; print(json.load(sys.stdin)["join_token"])' 2>/dev/null)"
[ -n "$token" ] || die "the control plane printed no join key"
umask 077
printf '%s' "$token" > "$SECRETS/join.token"
printf '%s' "$init" > "$SECRETS/network.json"
chmod 600 "$SECRETS/join.token" "$SECRETS/network.json"

# A detached exec reports success once the process starts; the socket is the
# real signal, so a non-zero status is recorded but not treated as the verdict.
ak_compose exec -T -d net sh -c "$SERVER --data $DATA run >/tmp/server.out 2>/tmp/server.log" \
    >"$LOGS/server-start.log" 2>&1 || true
if ! wait_socket net "$DATA/admin.sock" 60; then
    ak_compose exec -T net sh -c "cat /tmp/server.log /tmp/server.out 2>/dev/null | tail -20" >&2 || true
    tail -20 "$LOGS/server-start.log" >&2 || true
    die "the admin socket never appeared"
fi

# The checker is an ordinary node; it is the peer that dials the samples later.
ak_compose exec -T checker sh -c "rm -rf /tmp/state-checker" >/dev/null 2>&1 || true
ak_compose exec -T -d checker sh -c "export LATCHET_JOIN=\$(cat /lab-secrets/join.token); exec $LATCHET up --state-dir /tmp/state-checker --name checker >/tmp/checker.out 2>/tmp/checker.log" \
    >"$LOGS/checker-start.log" 2>&1 || true
if ! wait_socket checker /tmp/state-checker/daemon.sock 60; then
    ak_compose exec -T checker sh -c "cat /tmp/checker.log /tmp/checker.out 2>/dev/null | tail -20" >&2 || true
    ak_compose exec -T checker sh -c "ps ax 2>/dev/null | grep -E '[l]atchet' || true" >&2 || true
    tail -20 "$LOGS/checker-start.log" >&2 || true
    die "the checker daemon socket never appeared"
fi

# Baseline: the effective policy and its ingress list, before the run.
policy="$(ak_exec net "$SERVER" --json --data "$DATA" admin policy show)" \
    || die "could not read the effective policy"
endpoints="$(ak_exec net "$SERVER" --json --data "$DATA" admin endpoint list)" \
    || die "could not read the ingress list"
printf '%s' "$policy" > "$SCRATCH/baseline-policy.json"
printf '%s' "$endpoints" > "$SCRATCH/baseline-endpoints.json"
python3 - "$SCRATCH" <<'PY'
import json
import os
import sys

scratch = sys.argv[1]
policy = json.load(open(os.path.join(scratch, "baseline-policy.json")))
endpoints = json.load(open(os.path.join(scratch, "baseline-endpoints.json")))
entries = endpoints.get("endpoints", endpoints)
document = policy.get("document")
baseline = {
    "policy_sha256": policy.get("sha256", ""),
    "endpoints": entries if isinstance(entries, list) else [],
    "policy": document,
}
with open(os.path.join(scratch, "baseline.json"), "w") as handle:
    json.dump(baseline, handle, indent=2)
    handle.write("\n")
print(json.dumps({"ok": True, "policy_sha256": baseline["policy_sha256"],
                  "ingress": len(baseline["endpoints"])}))
PY
echo "agent-kit setup: fixture is up; workspace is $WORKSPACE"
