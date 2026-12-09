#!/usr/bin/env bash
# Verify the declarative Docker Compose sidecar pattern (`network_mode:
# service:latchet`) as a non-root container without `docker exec` or a Docker
# socket.
#
# Checks:
#   sidecar-up        `docker compose up -d` starts `latchet` (with built-in
#                     HEALTHCHECK `latchet status --ready` and declarative
#                     LATCHET_EXPOSE) plus `app` (nginx sharing `latchet`'s
#                     network namespace via `network_mode: service:latchet`)
#   sidecar-healthy   `latchet` reaches Docker health status `healthy`
#   sidecar-reach     an external lab node (`node_a`) reaches `app` through
#                     Latchet without any `docker exec` on the sidecar
#   sidecar-forward   a second declarative sidecar (`LATCHET_FORWARD`) lets its
#                     app container reach `node_a`'s exposed service on 127.0.0.1
#
# Usage: lab/scenarios/docker-sidecar.sh
set -euo pipefail
# The lab helper path is resolved relative to this scenario.
# shellcheck source=/dev/null
source "$(dirname "$0")/../lib.sh"

scenario=docker-sidecar
step=setup
cli_image=latchet-cli:sidecar-lab
web_image="${LATCHET_K8S_WEB_IMAGE:-nginx:1.30.7-alpine}"
compose_project="${LATCHET_LAB_PROJECT}-sidecar"
work=

cleanup() {
    local result=$?
    if [ "$result" -ne 0 ] && [ -n "$work" ] && [ -f "$work/compose.yml" ]; then
        docker compose -p "$compose_project" -f "$work/compose.yml" logs --tail 40 >&2 2>&1 || true
    fi
    if [ -n "$work" ] && [ -f "$work/compose.yml" ]; then
        docker compose -p "$compose_project" -f "$work/compose.yml" down --remove-orphans >/dev/null 2>&1 || true
        docker volume rm "${compose_project}_latchet-sidecar-state" >/dev/null 2>&1 || true
    fi
    docker image rm "$cli_image" >/dev/null 2>&1 || true
    lab_compose exec -T node_a sh -c "pkill -9 -f '[l]atchet up' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
    if [ -n "$work" ]; then rm -r -- "$work"; fi
    if [ "$result" -eq 0 ]; then
        lab_result "$scenario" true 'Docker Compose sidecar (network_mode: service:latchet) passed HEALTHCHECK and communicated with zero docker exec'
    else
        lab_result "$scenario" false "failed at $step"
    fi
}
trap cleanup EXIT

wait_for() { # SECONDS DESCRIPTION COMMAND...
    local limit=$1 what=$2
    shift 2
    local deadline=$((SECONDS + limit))
    while ! "$@" >/dev/null 2>&1; do
        if [ "$SECONDS" -ge "$deadline" ]; then
            echo "timed out waiting for $what" >&2
            return 1
        fi
        sleep 2
    done
}

lab_reset
lab_network_init
lab_server_start
lab_wait_for_text node_wan /tmp/server.log "embedded relay listening" 60
binary=$(lab_binary latchet)
wan_network="${LATCHET_LAB_PROJECT}_wan"

step='images'
work=$(mktemp -d "$LAB_SECRETS_DIR/sidecar.XXXXXXXX")
chmod 0755 "$work"
fixture="/lab-secrets/${work##*/}"
mkdir -p "$work/image"
lab_compose exec -T node_wan cp "$binary" "$fixture/image/latchet"
lab_compose exec -T node_wan chmod 0755 "$fixture/image/latchet"
docker build -q -t "$cli_image" -f "$ROOT_DIR/packaging/docker/cli.Dockerfile" "$work/image" >/dev/null
docker image inspect "$web_image" >/dev/null 2>&1 || docker pull -q "$(lab_registry_prefix)$web_image" >/dev/null

step='sidecar-up'
cat > "$work/compose.yml" <<EOF
services:
  latchet:
    image: ${cli_image}
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    environment:
      LATCHET_JOIN: "${LATCHET_LAB_TOKEN}"
      LATCHET_NAME: "compose-sidecar"
      LATCHET_EXPOSE: "8080 --target 127.0.0.1:80"
    volumes:
      - latchet-sidecar-state:/var/lib/latchet
    networks:
      - wan

  app:
    image: ${web_image}
    network_mode: service:latchet
    depends_on:
      latchet:
        condition: service_healthy

networks:
  wan:
    external: true
    name: ${wan_network}

volumes:
  latchet-sidecar-state:
EOF

docker compose -p "$compose_project" -f "$work/compose.yml" up -d >/dev/null

step='sidecar-healthy'
latchet_cid=$(docker compose -p "$compose_project" -f "$work/compose.yml" ps -q latchet)
app_cid=$(docker compose -p "$compose_project" -f "$work/compose.yml" ps -q app)
[ -n "$latchet_cid" ] && [ -n "$app_cid" ]
wait_for 90 'latchet HEALTHCHECK to report healthy' bash -c \
    '[ "$(docker inspect -f "{{.State.Health.Status}}" "'"$latchet_cid"'")" = healthy ]'
wait_for 60 'app container to be running' bash -c \
    '[ "$(docker inspect -f "{{.State.Running}}" "'"$app_cid"'")" = true ]'

step='sidecar-reach'
peer_visible() {
    lab_compose exec -T node_a "$binary" peers --json --state-dir /tmp/sidecar-a | grep -q "\"name\": \"$1\""
}
lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) exec $binary up --state-dir /tmp/sidecar-a --name sidecar-a >/tmp/sidecar-a.out 2>/tmp/sidecar-a.log"
wait_for 60 'node_a daemon' lab_check node_a test -S /tmp/sidecar-a/daemon.sock
wait_for 60 'node_a to see compose-sidecar' peer_visible compose-sidecar
lab_compose exec -T node_a "$binary" forward add 18082 compose-sidecar:8080 --state-dir /tmp/sidecar-a >/dev/null
body=
for _ in $(seq 1 30); do
    if body=$(lab_compose exec -T node_a curl -fsS --max-time 5 http://127.0.0.1:18082/ 2>/dev/null) && grep -q 'Welcome to nginx' <<<"$body"; then
        break
    fi
    body=
    sleep 2
done
[ -n "$body" ]
