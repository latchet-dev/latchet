#!/usr/bin/env bash
# Verify self-hosted Docker Compose deployment from a clean environment using
# the release images built by scripts/build-images.sh, following
# docs/operator/server.md ("With Docker Compose"):
#   - Unmodified packaging/docker/compose.yml parses with LATCHET_SERVER_KEY unset.
#   - `compose run --rm server --data /data init --no-relay --advertise HOST:PORT`
#     succeeds before LATCHET_SERVER_KEY exists, emits unambiguous `join_key_id`
#     and `join_key` JSON fields (no `join_token`), and creates 0600 data files
#     including audit-leaves.bin.
#   - `compose up -d server` starts cleanly without starting relay.
#   - `LATCHET_SERVER_KEY=... LATCHET_RELAY_ADVERTISE=... compose up -d relay`
#     starts on a fresh named volume as uid 10001 with zero anonymous volumes
#     and prints relay-key / relay-udp / relay-tcp.
#   - `compose exec server latchet-server admin relay add` registers the relay.
#   - Two release-image nodes (web + client, non-root uid 10001, default
#     LATCHET_STATE_DIR=/var/lib/latchet) join, publish/forward an HTTP service,
#     and exchange HTTP 200 end-to-end.
#   - `latchet version` and `latchet version --json` work inside the CLI image.
#   - `admin suffix set` propagates live to already-online nodes without restart.
#   - Passing an unwritable custom `--state-dir` as uid 10001 emits an
#     actionable hint mentioning uid 10001 and /var/lib/latchet.
#
# Usage: lab/scenarios/selfhost-compose.sh
set -euo pipefail
# shellcheck source=/dev/null
source "$(dirname "$0")/../lib.sh"

scenario=selfhost-compose
step=setup
slot="${LAB_SLOT:-0}"
image_tag="selfhost-lab-${slot}"
cli_image="latchet-cli:${image_tag}"
server_image="latchet-server:${image_tag}"
relay_image="latchet-relay:${image_tag}"
web_image="${LATCHET_K8S_WEB_IMAGE:-nginx:1.30.7-alpine}"
compose_project="${LATCHET_LAB_PROJECT}-selfhost"
net="${compose_project}_net"
ctl_port=$((17600 + slot * 10))
relay_port=$((17601 + slot * 10))
web_ctr="${compose_project}-web"
web_app_ctr="${compose_project}-web-app"
client_ctr="${compose_project}-client"
neg_state_ctr="${compose_project}-neg-state"
web_vol="${compose_project}_web-state"
client_vol="${compose_project}_client-state"
neg_vol="${compose_project}_neg-state"
work=

cleanup_stale_resources() {
    local stale
    docker rm -f "${compose_project}-old-cli" "$web_app_ctr" "$web_ctr" "$client_ctr" "$neg_state_ctr" "${compose_project}-relay-ver" >/dev/null 2>&1 || true
    if [ -n "$work" ] && [ -f "$work/compose.yml" ]; then
        docker compose -p "$compose_project" -f "$work/compose.yml" down --remove-orphans >/dev/null 2>&1 || true
    fi
    stale="$(docker ps -aq --filter "label=com.docker.compose.project=${compose_project}" 2>/dev/null || true)"
    if [ -n "$stale" ]; then
        # shellcheck disable=SC2086
        docker rm -f $stale >/dev/null 2>&1 || true
    fi
    docker volume rm \
        "${compose_project}_latchet-server-data" \
        "${compose_project}_latchet-relay-data" \
        "${compose_project}_latchet-cli-state" \
        "$web_vol" "$client_vol" "$neg_vol" >/dev/null 2>&1 || true
    docker network rm "$net" >/dev/null 2>&1 || true
}

cleanup() {
    local result=$?
    if [ "$result" -ne 0 ]; then
        echo "=== selfhost-compose failure diagnostics (step=$step) ===" >&2
        if [ -n "$work" ] && [ -f "$work/compose.yml" ]; then
            docker compose -p "$compose_project" -f "$work/compose.yml" logs --tail 50 >&2 2>&1 || true
        fi
        docker logs --tail 50 "$web_ctr" >&2 2>&1 || true
        docker logs --tail 50 "$client_ctr" >&2 2>&1 || true
    fi
    cleanup_stale_resources
    docker image rm "$cli_image" "$server_image" "$relay_image" "latchet-operator:$image_tag" >/dev/null 2>&1 || true
    if [ -n "$work" ]; then
        rm -rf -- "$work" || true
    fi
    if [ "$result" -eq 0 ]; then
        lab_result "$scenario" true 'Release images passed clean self-hosted Compose flow (init without LATCHET_SERVER_KEY, 0600 audit-leaves.bin, standalone relay volume & advertise, relay doctor check, web/client HTTP 200, live suffix propagation, version --json, and non-root state-dir hint)'
    else
        lab_result "$scenario" false "failed at $step"
    fi
    return "$result"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

wait_for() { # TIMEOUT LABEL CMD...
    local timeout="$1" label="$2"
    shift 2
    local deadline=$((SECONDS + timeout))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if "$@" >/dev/null 2>&1; then
            return 0
        fi
        sleep 0.5
    done
    echo "timed out after ${timeout}s waiting for: $label" >&2
    return 1
}

resolve_host_binary() {
    local name="$1"
    if [ -n "${LATCHET_SELFHOST_DIST:-}" ] && [ -x "$LATCHET_SELFHOST_DIST/bin/$name" ]; then
        printf '%s' "$LATCHET_SELFHOST_DIST/bin/$name"
        return 0
    fi
    local in_container host_path
    in_container="$(lab_binary "$name")"
    host_path="${in_container/#\/latchet-target/$ROOT_DIR/target}"
    if [ -x "$host_path" ]; then
        printf '%s' "$host_path"
        return 0
    fi
    if [ -x "$ROOT_DIR/target/release/$name" ]; then
        printf '%s' "$ROOT_DIR/target/release/$name"
        return 0
    fi
    echo "missing host binary for $name (checked $host_path and $ROOT_DIR/target/release/$name)" >&2
    return 1
}

# Pick a non-loopback IPv4 reachable from both host and bridge containers.
detect_host_ip() {
    local gw
    gw="$(docker network inspect "$net" --format '{{(index .IPAM.Config 0).Gateway}}')"
    [ -n "$gw" ] || { echo "could not read bridge gateway for $net" >&2; return 1; }
    printf '%s' "$gw"
}

mkdir -p "$LAB_WORK_DIR"
work="$(mktemp -d "$LAB_WORK_DIR/selfhost.XXXXXXXX")"
chmod 0755 "$work"
cleanup_stale_resources

step='check-official-compose'
# Official compose.yml must parse cleanly with LATCHET_SERVER_KEY and
# LATCHET_RELAY_ADVERTISE unset so `init` is not blocked before a server key exists.
env -u LATCHET_SERVER_KEY -u LATCHET_RELAY_ADVERTISE -u LATCHET_JOIN \
    docker compose -f "$ROOT_DIR/packaging/docker/compose.yml" config >/dev/null

step='images'
mkdir -p "$work/dist/bin"
for bin_name in latchet latchet-server latchet-relay latchet-k8s-operator; do
    src="$(resolve_host_binary "$bin_name")"
    cp "$src" "$work/dist/bin/$bin_name"
    chmod 0755 "$work/dist/bin/$bin_name"
done
DIST="$work/dist" TAG="$image_tag" bash "$ROOT_DIR/scripts/build-images.sh" >/dev/null
if ! docker image inspect "$web_image" >/dev/null 2>&1; then
    prefixed="$(lab_registry_prefix)$web_image"
    docker pull -q "$prefixed" >/dev/null
    if [ "$prefixed" != "$web_image" ]; then
        docker tag "$prefixed" "$web_image"
    fi
fi

# Create an isolated bridge network for the client/web containers and use its
# host gateway IP so bridge containers reach the host-published 7300 and
# host-networked relay port without touching public interfaces.
docker network create "$net" >/dev/null
host_ip="$(detect_host_ip)"

step='render-compose'
# Derive our test compose file directly from the official compose.yml, changing
# only project/container names, local image tags, and non-conflicting host ports.
python3 - "$ROOT_DIR/packaging/docker/compose.yml" "$work/compose.yml" \
    "$compose_project" "$server_image" "$relay_image" "$cli_image" \
    "$ctl_port" "$relay_port" <<'PY'
import pathlib, re, sys

src, dst, project, srv_img, rel_img, cli_img, ctl_port, rel_port = sys.argv[1:]
text = pathlib.Path(src).read_text(encoding="utf-8")
text = re.sub(r"^name:\s*.*$", f"name: {project}", text, flags=re.M)
text = text.replace("container_name: latchet-package-server", f"container_name: {project}-server")
text = text.replace("container_name: latchet-package-relay", f"container_name: {project}-relay")
text = text.replace("container_name: latchet-package-cli", f"container_name: {project}-cli")
text = re.sub(r"ghcr\.io/latchet-dev/latchet-server:\S+", srv_img, text)
text = re.sub(r"ghcr\.io/latchet-dev/latchet-relay:\S+", rel_img, text)
text = re.sub(r"ghcr\.io/latchet-dev/latchet:\S+", cli_img, text)
text = text.replace('"7300:7300"', f'"{ctl_port}:7300"')
text = text.replace("0.0.0.0:7301", f"0.0.0.0:{rel_port}")
pathlib.Path(dst).write_text(text, encoding="utf-8")
PY

step='compose-init'
# Follow docs/operator/server.md verbatim with LATCHET_SERVER_KEY unset.
# Also exercises --advertise HOST:PORT.
init_json="$(env -u LATCHET_SERVER_KEY -u LATCHET_RELAY_ADVERTISE \
    docker compose -p "$compose_project" -f "$work/compose.yml" run --rm server \
    --json --data /data init --no-relay --advertise "${host_ip}:${ctl_port}")"

python3 - "$init_json" <<'PY'
import json, sys
doc = json.loads(sys.argv[1])
assert doc.get("join_key_id") == "k1", doc
assert "join_token" not in doc, doc
assert isinstance(doc.get("join_key"), str) and doc["join_key"].startswith("latchet1."), doc
assert isinstance(doc.get("server_key"), str) and len(doc["server_key"]) == 64, doc
PY

server_key="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["server_key"])' "$init_json")"
join_key="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["join_key"])' "$init_json")"

step='audit-perms'
# Verify /data is 0700 and every data file created by init (including audit-leaves.bin) is 0600.
docker compose -p "$compose_project" -f "$work/compose.yml" run --rm --entrypoint sh server -c '
dir_mode="$(stat -c "%a" /data)"
[ "$dir_mode" = "700" ] || { echo "/data has mode $dir_mode, expected 700" >&2; exit 1; }
for f in server.key server.json audit.key audit-leaves.bin audit-checkpoint.txt; do
    mode="$(stat -c "%a" "/data/$f")"
    [ "$mode" = "600" ] || { echo "/data/$f has mode $mode, expected 600" >&2; exit 1; }
done
'

step='compose-server-up'
env -u LATCHET_SERVER_KEY -u LATCHET_RELAY_ADVERTISE \
    docker compose -p "$compose_project" -f "$work/compose.yml" up -d server >/dev/null
wait_for 30 'compose server admin ready' \
    docker compose -p "$compose_project" -f "$work/compose.yml" exec -T server \
    latchet-server --json --data /data admin status

step='upgrade-cli-tun'
old="${compose_project}-old-cli"
# Register as the old image user. The old image lacks the tools to bring up TUN.
docker run -d --name "$old" --network "$net" -e LATCHET_JOIN="$join_key" \
    -e LATCHET_NAME=upgrade-tun -v "${compose_project}_latchet-cli-state:/var/lib/latchet" \
    ghcr.io/latchet-dev/latchet:0.2.0 --state-dir /var/lib/latchet up >/dev/null
wait_for 45 '0.2.0 node ready' docker exec "$old" latchet --state-dir /var/lib/latchet status --ready
docker exec "$old" latchet --state-dir /var/lib/latchet set router on >/dev/null
old_id=$(docker exec "$old" latchet --state-dir /var/lib/latchet --json status | python3 -c 'import json,sys; print(json.load(sys.stdin)["node"])')
docker stop "$old" >/dev/null
env -u LATCHET_JOIN docker compose -p "$compose_project" -f "$work/compose.yml" up -d cli-tun
wait_for 45 'upgraded TUN node ready' docker exec "${compose_project}-cli" latchet status --ready
docker exec "${compose_project}-cli" latchet --json status | python3 -c '
import json,sys
s=json.load(sys.stdin)
assert s["node"] == sys.argv[1] and s["settings"]["router"] and s["access"]["mode"] == "tun"
assert s["control"]["state"] == "registered"
' "$old_id"

step='compose-relay-up'
# Start standalone relay on a brand-new named volume with LATCHET_SERVER_KEY
# and LATCHET_RELAY_ADVERTISE.
LATCHET_SERVER_KEY="$server_key" LATCHET_RELAY_ADVERTISE="${host_ip}:${relay_port}" \
    docker compose -p "$compose_project" -f "$work/compose.yml" up -d relay >/dev/null

wait_for 30 'relay prints startup lines' sh -c \
    "docker compose -p '$compose_project' -f '$work/compose.yml' logs relay 2>&1 | grep -q 'relay-tcp: '"

# Verify relay container has exactly 1 mount (the named volume, zero anonymous volumes)
# and wrote /data/relay.key as uid 10001 with mode 0600.
relay_mounts="$(docker inspect -f '{{len .Mounts}}' "${compose_project}-relay")"
[ "$relay_mounts" -eq 1 ] || { echo "relay leaked anonymous volume (mounts=$relay_mounts)" >&2; exit 1; }
key_stat="$(docker compose -p "$compose_project" -f "$work/compose.yml" exec -T relay stat -c '%a %u' /data/relay.key)"
[ "$key_stat" = "600 10001" ] || { echo "/data/relay.key has stat '$key_stat', expected '600 10001'" >&2; exit 1; }
relay_arena="$(docker compose -p "$compose_project" -f "$work/compose.yml" exec -T relay printenv MALLOC_ARENA_MAX || true)"
[ "$relay_arena" = "2" ] || { echo "relay MALLOC_ARENA_MAX='$relay_arena', expected '2'" >&2; exit 1; }
ver_ctr="${compose_project}-relay-ver"
docker run --name "$ver_ctr" "$relay_image" --version >/dev/null
ver_mounts="$(docker inspect -f '{{len .Mounts}}' "$ver_ctr")"
docker rm -f "$ver_ctr" >/dev/null 2>&1 || true
[ "$ver_mounts" -eq 0 ] || { echo "relay --version leaked anonymous volume (mounts=$ver_mounts)" >&2; exit 1; }

relay_logs="$(docker compose -p "$compose_project" -f "$work/compose.yml" logs --no-log-prefix relay 2>&1)"
relay_key="$(printf '%s\n' "$relay_logs" | sed -n 's/^relay-key: //p' | tr -d '\r' | head -n 1)"
relay_udp="$(printf '%s\n' "$relay_logs" | sed -n 's/^relay-udp: //p' | tr -d '\r' | head -n 1)"
relay_tcp="$(printf '%s\n' "$relay_logs" | sed -n 's/^relay-tcp: //p' | tr -d '\r' | head -n 1)"
[ "${#relay_key}" -eq 64 ] || { echo "bad relay-key: $relay_key" >&2; exit 1; }
[ "$relay_udp" = "${host_ip}:${relay_port}" ] || { echo "unexpected relay-udp: $relay_udp" >&2; exit 1; }
[ "$relay_tcp" = "${host_ip}:${relay_port}" ] || { echo "unexpected relay-tcp: $relay_tcp" >&2; exit 1; }

step='register-relay'
docker compose -p "$compose_project" -f "$work/compose.yml" exec -T server \
    latchet-server --data /data admin relay add main "$relay_key" \
    --udp "$relay_udp" --tcp "$relay_tcp" >/dev/null

step='cli-version-json'
ver_json="$(docker run --rm "$cli_image" version --json)"
python3 - "$ver_json" <<'PY'
import json, sys
v = json.loads(sys.argv[1])
assert v.get("version") and v.get("commit"), v
PY

step='nodes-e2e'
# Join two release-image nodes (non-root uid 10001, default LATCHET_STATE_DIR=/var/lib/latchet,
# no --state-dir flag passed) and verify HTTP traffic end-to-end.
docker run -d --name "$web_ctr" --network "$net" \
    --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    -e LATCHET_JOIN="$join_key" \
    -e LATCHET_NAME=web \
    -e LATCHET_EXPOSE='8080 --target 127.0.0.1:80' \
    -v "${web_vol}:/var/lib/latchet" \
    "$cli_image" up >/dev/null

docker run -d --name "$web_app_ctr" --network "container:${web_ctr}" \
    "$web_image" >/dev/null

docker run -d --name "$client_ctr" --network "$net" \
    --read-only --cap-drop ALL --security-opt no-new-privileges:true \
    -e LATCHET_JOIN="$join_key" \
    -e LATCHET_NAME=client \
    -e LATCHET_FORWARD='18080 web:8080' \
    -v "${client_vol}:/var/lib/latchet" \
    "$cli_image" up >/dev/null

wait_for 45 'web node ready' docker exec "$web_ctr" latchet status --ready
wait_for 45 'client node ready' docker exec "$client_ctr" latchet status --ready

wait_for 30 'client reaches web:8080 through forward' \
    docker run --rm --network "container:${client_ctr}" "$web_image" \
    sh -c 'wget -qO- http://127.0.0.1:18080/ | grep -qi nginx'

step='relay-doctor'
# Verify the client node actually sees and probes the registered standalone relay.
doc_json="$(docker exec "$client_ctr" latchet doctor --json)"
python3 - "$doc_json" <<'PY'
import json, sys
doc = json.loads(sys.argv[1])
assert doc.get("ok") is True, doc
checks = {c["name"]: c for c in doc.get("checks", [])}
relay_check = checks.get("relay")
assert relay_check is not None and relay_check.get("verdict") == "ok", checks
assert "Relay main answered" in relay_check.get("message", ""), relay_check
PY

step='suffix-propagate'
# Change suffix while nodes remain online; both must receive int.example.com without restart.
docker compose -p "$compose_project" -f "$work/compose.yml" exec -T server \
    latchet-server --json --data /data admin suffix set int.example.com >/dev/null

has_suffix() { # CONTAINER EXPECTED_SUFFIX
    local out
    out="$(docker exec "$1" latchet status --json 2>/dev/null || true)"
    python3 - "$out" "$2" <<'PY'
import json, sys
try:
    doc = json.loads(sys.argv[1])
except Exception:
    sys.exit(1)
sys.exit(0 if (doc.get("network") or {}).get("suffix") == sys.argv[2] else 1)
PY
}
wait_for 20 'web receives new suffix live' has_suffix "$web_ctr" int.example.com
wait_for 20 'client receives new suffix live' has_suffix "$client_ctr" int.example.com

step='nonroot-statedir-hint'
# Custom unwritable --state-dir on uid 10001 must emit actionable hint.
neg_out="$(docker run --rm --name "$neg_state_ctr" \
    -e LATCHET_JOIN="$join_key" \
    -v "${neg_vol}:/state" \
    "$cli_image" up --json --state-dir /state --name neg 2>&1 || true)"
python3 - "$neg_out" <<'PY'
import json, sys
text = sys.argv[1].strip()
# Parse the last JSON line if any warnings preceded it.
doc = None
for line in reversed(text.splitlines()):
    line = line.strip()
    if line.startswith("{"):
        doc = json.loads(line)
        break
assert doc is not None, f"expected JSON error, got: {text!r}"
hint = doc.get("hint", "")
assert "10001" in hint and "/var/lib/latchet" in hint, doc
PY
