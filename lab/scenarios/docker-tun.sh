#!/usr/bin/env bash
# Verify TUN mode in the release Docker image built by scripts/build-images.sh
# (not the lab image) for both documented patterns:
#   - Mode 2b: TUN inside the latchet container's own network namespace, shared
#     with an application container via `network_mode: service:latchet`, with
#     DNS via `--dns=resolv-conf`, restart recovery (preserving node ID), and
#     least privilege (`--user 0 --cap-drop ALL --cap-add NET_ADMIN --security-opt no-new-privileges:true`).
#   - Mode 2a: host-wide access via `network_mode: host` + TUN + `/etc/hosts`
#     bind mount, host name resolution, direct host UDP DNS reachability,
#     real HTTP reachability from the host, restart recovery (preserving node ID),
#     and clean teardown of host `/etc/hosts` and the TUN device.
#
# Also verifies that:
#   - Default unprivileged non-TUN sidecar (`cap_drop: [ALL]`, `read_only: true`,
#     `no-new-privileges:true`) still works on the updated release image.
#   - TUN containers create zero anonymous volumes.
#   - Missing privileges, missing `/dev/net/tun`, and root-vs-`/var/lib/latchet`
#     report actionable Docker hints.
#
# Usage: lab/scenarios/docker-tun.sh
set -euo pipefail
# shellcheck source=/dev/null
source "$(dirname "$0")/../lib.sh"

scenario=docker-tun
step=setup
slot="${LAB_SLOT:-0}"
image_tag="dockertun-lab-${slot}"
cli_image="latchet-cli:${image_tag}"
server_image="latchet-server:${image_tag}"
relay_image="latchet-relay:${image_tag}"
web_image="${LATCHET_K8S_WEB_IMAGE:-nginx:1.30.7-alpine}"
compose_project="${LATCHET_LAB_PROJECT}-dockertun"
net="${compose_project}_net"
server_ctr="${compose_project}-server"
host_tun_ctr="${compose_project}-host-tun"
neg1_ctr="${compose_project}-neg-nonroot"
neg2_ctr="${compose_project}-neg-nodev"
neg3_ctr="${compose_project}-neg-statedir"
server_vol="${compose_project}_latchet-server-data"
host_tun_vol="${compose_project}_latchet-host-tun-state"
peer_name="dtunweb${slot}"
suffix="$(sed -n 's/^pub const DOMAIN_SUFFIX: &str = "\(.*\)";/\1/p' "$ROOT_DIR/crates/latchet-proto/src/naming.rs")"
work=
host_lock_fd=
host_instance_tag="$(python3 -c 'import hashlib; print(hashlib.sha256(b"/var/lib/latchet-tun").hexdigest()[:8])')"

cleanup_stale_resources() {
    local stale
    docker stop -t 15 "$host_tun_ctr" >/dev/null 2>&1 || true
    docker rm -f "$host_tun_ctr" "$neg1_ctr" "$neg2_ctr" "$neg3_ctr" "$server_ctr" >/dev/null 2>&1 || true
    if [ -n "$work" ] && [ -f "$work/compose.yml" ]; then
        docker compose -p "$compose_project" -f "$work/compose.yml" down --remove-orphans >/dev/null 2>&1 || true
    fi
    stale="$(docker ps -aq --filter "label=com.docker.compose.project=${compose_project}" 2>/dev/null || true)"
    if [ -n "$stale" ]; then
        # shellcheck disable=SC2086
        docker rm -f $stale >/dev/null 2>&1 || true
    fi
    docker volume rm \
        "$server_vol" \
        "${compose_project}_latchet-peer-state" \
        "${compose_project}_latchet-tun-state" \
        "$host_tun_vol" >/dev/null 2>&1 || true
    docker network rm "$net" >/dev/null 2>&1 || true
}

strip_leftover_hosts_block() {
    if ! grep -q "# latchet\[${host_instance_tag}\]:" /etc/hosts 2>/dev/null; then
        return 0
    fi
    if [ -w /etc/hosts ]; then
        python3 - "$host_instance_tag" <<'PY' || true
import pathlib, sys
tag = sys.argv[1]
begin = f"# latchet[{tag}]: managed host names below, do not edit"
end = f"# latchet[{tag}]: end of managed host names"
p = pathlib.Path("/etc/hosts")
lines = p.read_text(encoding="utf-8").splitlines(keepends=True)
out = []
inside = False
for line in lines:
    s = line.strip()
    if s == begin:
        inside = True
        continue
    if inside and s == end:
        inside = False
        continue
    if not inside:
        out.append(line)
p.write_text("".join(out), encoding="utf-8")
PY
    elif docker image inspect "$cli_image" >/dev/null 2>&1; then
        docker run --rm --user 0 --entrypoint sh -v /etc/hosts:/etc/hosts "$cli_image" -c '
tag="$1"
begin="# latchet[$tag]: managed host names below, do not edit"
end="# latchet[$tag]: end of managed host names"
tmp="$(mktemp)"
awk -v b="$begin" -v e="$end" '\''
  $0 == b { skip=1; next }
  skip && $0 == e { skip=0; next }
  !skip { print }
'\'' /etc/hosts > "$tmp" && cat "$tmp" > /etc/hosts
rm -f "$tmp"
' sh "$host_instance_tag" >/dev/null 2>&1 || true
    fi
}

cleanup() {
    local result=$?
    if [ "$result" -ne 0 ]; then
        echo "=== docker-tun failure diagnostics (step=$step) ===" >&2
        if [ -n "$work" ] && [ -f "$work/compose.yml" ]; then
            docker compose -p "$compose_project" -f "$work/compose.yml" logs --tail 50 >&2 2>&1 || true
        fi
        docker logs --tail 50 "$server_ctr" >&2 2>&1 || true
        docker logs --tail 50 "$host_tun_ctr" >&2 2>&1 || true
        docker logs --tail 50 "$neg1_ctr" >&2 2>&1 || true
        docker logs --tail 50 "$neg2_ctr" >&2 2>&1 || true
        docker logs --tail 50 "$neg3_ctr" >&2 2>&1 || true
    fi
    cleanup_stale_resources
    strip_leftover_hosts_block
    if [ -n "$host_lock_fd" ]; then
        eval "exec ${host_lock_fd}>&-" >/dev/null 2>&1 || true
    fi
    docker image rm "$cli_image" "$server_image" "$relay_image" "latchet-operator:$image_tag" >/dev/null 2>&1 || true
    if [ -n "$work" ]; then
        rm -rf -- "$work" || true
    fi
    if [ "$result" -eq 0 ]; then
        lab_result "$scenario" true 'Release CLI image TUN passed mode 2b (service:latchet + resolv-conf + restart), mode 2a (host network + /etc/hosts + host DNS + restart + cleanup), unprivileged sidecar, zero anonymous volumes, and Docker hints'
    else
        lab_result "$scenario" false "failed at $step"
    fi
}
trap 'exit 130' INT
trap 'exit 143' TERM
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
        sleep 1
    done
}

is_healthy() { # CONTAINER
    [ "$(docker inspect -f '{{.State.Health.Status}}' "$1" 2>/dev/null)" = "healthy" ]
}

is_running() { # CONTAINER
    [ "$(docker inspect -f '{{.State.Running}}' "$1" 2>/dev/null)" = "true" ]
}

has_fallback_reason() { # CONTAINER
    local out
    out="$(docker exec "$1" latchet status --json 2>/dev/null)" || return 1
    python3 - "$out" <<'PY'
import json, sys
s = json.loads(sys.argv[1])
raise SystemExit(0 if s.get("access", {}).get("reason_code") else 1)
PY
}

assert_no_anon_volumes() { # CONTAINER EXPECTED_MOUNT_COUNT
    local cid="$1" expected="$2" count
    count="$(docker inspect -f '{{len .Mounts}}' "$cid")"
    [ "$count" -eq "$expected" ] || {
        echo "container $cid has $count mounts, expected $expected (anonymous volume leaked?)" >&2
        docker inspect -f '{{json .Mounts}}' "$cid" >&2
        return 1
    }
}

resolve_host_binary() {
    local name="$1"
    if [ -n "${LATCHET_DOCKER_TUN_DIST:-}" ] && [ -x "$LATCHET_DOCKER_TUN_DIST/bin/$name" ]; then
        printf '%s' "$LATCHET_DOCKER_TUN_DIST/bin/$name"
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

check_least_privilege() { # CONTAINER
    local cid="$1" status_text
    status_text="$(docker exec "$cid" sh -c 'grep -E "^(Uid|CapEff|CapBnd|NoNewPrivs):" /proc/1/status')"
    grep -q '^Uid:[[:space:]]*0[[:space:]]' <<<"$status_text"
    grep -q '^CapEff:[[:space:]]*0000000000001000$' <<<"$status_text"
    grep -q '^CapBnd:[[:space:]]*0000000000001000$' <<<"$status_text"
    grep -q '^NoNewPrivs:[[:space:]]*1$' <<<"$status_text"
}

check_udp_dns() { # SERVER_IP QUERY_NAME
    python3 - "$1" "$2" <<'PY'
import socket, struct, sys

server_ip = sys.argv[1]
qname = sys.argv[2].rstrip(".")
txid = 0x4242
header = struct.pack("!HHHHHH", txid, 0x0100, 1, 0, 0, 0)
question = b"".join(bytes([len(p)]) + p.encode("ascii") for p in qname.split(".")) + b"\x00"
question += struct.pack("!HH", 1, 1)  # QTYPE=A, QCLASS=IN

sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
sock.settimeout(5.0)
sock.sendto(header + question, (server_ip, 53))
data, _ = sock.recvfrom(512)
sock.close()

r_txid, flags, qd, an, _, _ = struct.unpack("!HHHHHH", data[:12])
rcode = flags & 0x0F
if r_txid != txid or rcode != 0 or an < 1:
    raise SystemExit(f"unexpected DNS reply: rcode={rcode} an={an}")
PY
}

[ -n "$suffix" ]
mkdir -p "$LAB_WORK_DIR"
work="$(mktemp -d "$LAB_WORK_DIR/dockertun.XXXXXXXX")"
chmod 0755 "$work"
cleanup_stale_resources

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

step='server-init'
# Explicitly specify --subnet so `docker run --ip` works on Docker < 29.0.4
# (including GitHub Actions ubuntu-latest with Docker 28.x).
subnet=
for octet in $(( (slot * 3 + 10) % 240 + 10 )) $(seq 10 250); do
    candidate="10.251.${octet}.0/24"
    if docker network create --subnet "$candidate" "$net" >/dev/null 2>&1; then
        subnet="$candidate"
        break
    fi
done
[ -n "$subnet" ] || { echo "could not allocate subnet for $net" >&2; exit 1; }
server_ip="$(python3 -c 'import ipaddress,sys; net=ipaddress.ip_network(sys.argv[1]); print(net.network_address + 11)' "$subnet")"
init_json="$(docker run --rm -v "${server_vol}:/data" "$server_image" \
    --json --data /data init --listen 0.0.0.0:17300 --relay 0.0.0.0:17301 --advertise "$server_ip")"
join_key="$(python3 -c 'import json,sys; print(json.loads(sys.argv[1])["join_key"])' "$init_json")"

docker run -d --name "$server_ctr" --network "$net" --ip "$server_ip" \
    -v "${server_vol}:/data" \
    "$server_image" --data /data run >/dev/null
wait_for 30 'control server ready' sh -c \
    "docker logs '$server_ctr' 2>&1 | grep -q 'embedded relay listening'"

step='negative-hints'
# 1) Non-root container with --cap-add NET_ADMIN must explain why and how to fix it.
docker run -d --name "$neg1_ctr" --network "$net" \
    --cap-add NET_ADMIN --device /dev/net/tun \
    --tmpfs /var/lib/latchet:uid=10001,gid=10001,mode=0700 \
    -e LATCHET_JOIN="$join_key" -e LATCHET_NAME="neg-nonroot-${slot}" \
    "$cli_image" up --tun >/dev/null
wait_for 30 'neg-nonroot fallback reason' has_fallback_reason "$neg1_ctr"
neg1_json="$(docker exec "$neg1_ctr" latchet status --json)"
python3 - "$neg1_json" <<'PY'
import json, sys
s = json.loads(sys.argv[1])
acc = s["access"]
assert acc["reason_code"] == "no_permission", acc
assert "CAP_NET_ADMIN" in acc["hint"], acc
assert "--user 0" in acc["hint"], acc
assert "LATCHET_STATE_DIR=/var/lib/latchet-tun" in acc["hint"], acc
PY
wait_for 10 'neg-nonroot log hint' sh -c \
    "docker logs '$neg1_ctr' 2>&1 | grep -q 'hint:.*--user 0'"
docker rm -f "$neg1_ctr" >/dev/null

# 2) Root + CAP_NET_ADMIN without /dev/net/tun must explain --device /dev/net/tun.
docker run -d --name "$neg2_ctr" --network "$net" \
    --user 0 --cap-drop ALL --cap-add NET_ADMIN --security-opt no-new-privileges:true \
    --tmpfs /var/lib/latchet-tun:uid=0,gid=0,mode=0700 \
    -e LATCHET_STATE_DIR=/var/lib/latchet-tun \
    -e LATCHET_JOIN="$join_key" -e LATCHET_NAME="neg-nodev-${slot}" \
    "$cli_image" up --tun >/dev/null
wait_for 30 'neg-nodev fallback reason' has_fallback_reason "$neg2_ctr"
neg2_json="$(docker exec "$neg2_ctr" latchet status --json)"
python3 - "$neg2_json" <<'PY'
import json, sys
s = json.loads(sys.argv[1])
acc = s["access"]
assert acc["reason_code"] == "device_failed", acc
assert "--device /dev/net/tun" in acc["hint"], acc
PY
docker rm -f "$neg2_ctr" >/dev/null

# 3) Root + cap-drop ALL + cap-add NET_ADMIN on default /var/lib/latchet must hint LATCHET_STATE_DIR=/var/lib/latchet-tun.
neg3_out="$(timeout 30 docker run --name "$neg3_ctr" --network "$net" \
    --user 0 --cap-drop ALL --cap-add NET_ADMIN --security-opt no-new-privileges:true \
    --device /dev/net/tun \
    -e LATCHET_JOIN="$join_key" -e LATCHET_NAME="neg-statedir-${slot}" \
    "$cli_image" up --tun 2>&1 || true)"
grep -q 'LATCHET_STATE_DIR=/var/lib/latchet-tun' <<<"$neg3_out"
docker rm -f "$neg3_ctr" >/dev/null

step='mode-2b-up'
cat > "$work/compose.yml" <<EOF
services:
  web-peer:
    image: ${cli_image}
    read_only: true
    cap_drop:
      - ALL
    security_opt:
      - no-new-privileges:true
    environment:
      LATCHET_JOIN: "${join_key}"
      LATCHET_NAME: "${peer_name}"
      LATCHET_EXPOSE: "8080 --target 127.0.0.1:80"
    volumes:
      - latchet-peer-state:/var/lib/latchet
    networks:
      - lab

  web-nginx:
    image: ${web_image}
    network_mode: service:web-peer
    depends_on:
      web-peer:
        condition: service_healthy

  latchet-tun:
    image: ${cli_image}
    user: "0"
    cap_drop:
      - ALL
    cap_add:
      - NET_ADMIN
    security_opt:
      - no-new-privileges:true
    devices:
      - /dev/net/tun
    command: ["up", "--tun", "--dns=resolv-conf"]
    environment:
      LATCHET_STATE_DIR: /var/lib/latchet-tun
      LATCHET_JOIN: "${join_key}"
      LATCHET_NAME: "dtun-sidecar-${slot}"
    volumes:
      - latchet-tun-state:/var/lib/latchet-tun
    networks:
      - lab

  app:
    image: ${web_image}
    command: ["sh", "-c", "exec sleep 600"]
    network_mode: service:latchet-tun
    depends_on:
      latchet-tun:
        condition: service_healthy

networks:
  lab:
    external: true
    name: ${net}

volumes:
  latchet-peer-state:
  latchet-tun-state:
EOF

docker compose -p "$compose_project" -f "$work/compose.yml" up -d >/dev/null
peer_cid="$(docker compose -p "$compose_project" -f "$work/compose.yml" ps -q web-peer)"
tun_cid="$(docker compose -p "$compose_project" -f "$work/compose.yml" ps -q latchet-tun)"
app_cid="$(docker compose -p "$compose_project" -f "$work/compose.yml" ps -q app)"
[ -n "$peer_cid" ] && [ -n "$tun_cid" ] && [ -n "$app_cid" ]

wait_for 90 'web-peer healthy' is_healthy "$peer_cid"
wait_for 90 'latchet-tun healthy' is_healthy "$tun_cid"
wait_for 60 'app running' is_running "$app_cid"

step='mode-2b-verify'
assert_no_anon_volumes "$tun_cid" 1
check_least_privilege "$tun_cid"
tun_status="$(docker exec "$tun_cid" latchet status --json)"
tun_node_id="$(python3 -c 'import json,sys; s=json.loads(sys.argv[1]); assert s["access"]["mode"]=="tun", s["access"]; assert s["tun"]["dns"]=="resolv.conf", s["tun"]; print(s["node"])' "$tun_status")"

wait_for 60 'mode-2b DNS resolution in app' docker exec "$app_cid" getent hosts "${peer_name}.${suffix}"
docker exec "$app_cid" getent hosts "${peer_name}" >/dev/null
docker exec "$app_cid" nslookup "${peer_name}.${suffix}" >/dev/null
wait_for 60 'mode-2b HTTP via full name' sh -c \
    "docker exec '$app_cid' wget -qO- -T 5 'http://${peer_name}.${suffix}:8080/' | grep -q 'Welcome to nginx'"
wait_for 30 'mode-2b HTTP via short name' sh -c \
    "docker exec '$app_cid' wget -qO- -T 5 'http://${peer_name}:8080/' | grep -q 'Welcome to nginx'"

step='mode-2b-restart'
# In Docker, restarting a container recreates its network namespace, so any
# container attached via `network_mode: service:<name>` must be restarted after
# it to re-attach to the new namespace.
docker compose -p "$compose_project" -f "$work/compose.yml" restart latchet-tun >/dev/null
wait_for 90 'latchet-tun healthy after restart' is_healthy "$tun_cid"
tun_node_id_after="$(docker exec "$tun_cid" latchet status --json | python3 -c 'import json,sys; s=json.load(sys.stdin); assert s["access"]["mode"]=="tun", s["access"]; print(s["node"])')"
[ "$tun_node_id" = "$tun_node_id_after" ]
docker compose -p "$compose_project" -f "$work/compose.yml" restart app >/dev/null
wait_for 60 'app running after restart' is_running "$app_cid"
wait_for 60 'mode-2b DNS after restart' docker exec "$app_cid" nslookup "${peer_name}.${suffix}"
wait_for 60 'mode-2b HTTP after restart' sh -c \
    "docker exec '$app_cid' wget -qO- -T 5 'http://${peer_name}.${suffix}:8080/' | grep -q 'Welcome to nginx'"

step='mode-2a-up'
# Serialize host-network TUN runs across parallel LAB_SLOT executions so two
# slots do not share the same /etc/hosts instance tag simultaneously.
exec {host_lock_fd}>/tmp/latchet-dockertun-host.lock
flock "$host_lock_fd"

docker run -d --name "$host_tun_ctr" \
    --network host \
    --user 0 --cap-drop ALL --cap-add NET_ADMIN --security-opt no-new-privileges:true \
    --device /dev/net/tun \
    -e LATCHET_STATE_DIR=/var/lib/latchet-tun \
    -e LATCHET_JOIN="$join_key" \
    -e LATCHET_NAME="dtun-host-${slot}" \
    -v "${host_tun_vol}:/var/lib/latchet-tun" \
    -v /etc/hosts:/etc/hosts \
    "$cli_image" up --tun >/dev/null

wait_for 90 'host-tun healthy' is_healthy "$host_tun_ctr"

step='mode-2a-verify'
assert_no_anon_volumes "$host_tun_ctr" 2
check_least_privilege "$host_tun_ctr"
host_status="$(docker exec "$host_tun_ctr" latchet status --json)"
host_node_id="$(python3 -c 'import json,sys; s=json.loads(sys.argv[1]); assert s["access"]["mode"]=="tun", s["access"]; print(s["node"])' "$host_status")"
host_tun_dev="$(python3 -c 'import json,sys; s=json.loads(sys.argv[1]); print(s["tun"]["device"])' "$host_status")"
host_tun_dns="$(python3 -c 'import json,sys; s=json.loads(sys.argv[1]); print(s["tun"]["dns_address"])' "$host_status")"

wait_for 60 'mode-2a host /etc/hosts resolution' getent hosts "${peer_name}.${suffix}"
getent hosts "${peer_name}" >/dev/null
wait_for 30 'mode-2a host UDP DNS to TUN answerer' check_udp_dns "$host_tun_dns" "${peer_name}.${suffix}"
wait_for 60 'mode-2a host HTTP via full name' sh -c \
    "curl -fsS --max-time 5 'http://${peer_name}.${suffix}:8080/' | grep -q 'Welcome to nginx'"
wait_for 30 'mode-2a host HTTP via short name' sh -c \
    "curl -fsS --max-time 5 'http://${peer_name}:8080/' | grep -q 'Welcome to nginx'"

step='mode-2a-restart'
docker restart "$host_tun_ctr" >/dev/null
wait_for 90 'host-tun healthy after restart' is_healthy "$host_tun_ctr"
host_status_after="$(docker exec "$host_tun_ctr" latchet status --json)"
host_node_id_after="$(python3 -c 'import json,sys; s=json.loads(sys.argv[1]); assert s["access"]["mode"]=="tun", s["access"]; print(s["node"])' "$host_status_after")"
[ "$host_node_id" = "$host_node_id_after" ]
host_tun_dev="$(python3 -c 'import json,sys; s=json.loads(sys.argv[1]); print(s["tun"]["device"])' "$host_status_after")"
host_tun_dns="$(python3 -c 'import json,sys; s=json.loads(sys.argv[1]); print(s["tun"]["dns_address"])' "$host_status_after")"
wait_for 60 'mode-2a host DNS after restart' check_udp_dns "$host_tun_dns" "${peer_name}.${suffix}"
wait_for 60 'mode-2a host HTTP after restart' sh -c \
    "curl -fsS --max-time 5 'http://${peer_name}.${suffix}:8080/' | grep -q 'Welcome to nginx'"

step='mode-2a-cleanup'
docker stop -t 15 "$host_tun_ctr" >/dev/null
wait_for 30 'mode-2a host /etc/hosts peer removed' sh -c \
    "! grep -q '${peer_name}\\.${suffix}' /etc/hosts"
wait_for 30 'mode-2a host /etc/hosts marker block removed' sh -c \
    "! grep -q '# latchet\\[${host_instance_tag}\\]:' /etc/hosts"
wait_for 30 'mode-2a host TUN device removed' sh -c \
    "! ip link show dev '${host_tun_dev}' >/dev/null 2>&1"
