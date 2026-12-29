# shellcheck shell=bash
# Shared helpers for the lab scripts. Source this file from a script in lab/ or
# lab/scenarios/.
#
# The lab is disposable: lab/down.sh removes its containers and networks. It
# never removes volumes and never touches anything not named by the compose
# file in this directory.

# Optional slot (1..55) to run multiple independent labs in parallel without
# colliding on subnets, container names, lock files, or work directories.
# Operators can also set LAB_SUBNET_PREFIX (e.g. "10.210"), LAB_SUBNET6_PREFIX
# (e.g. "fd10"), LATCHET_LAB_PROJECT, LAB_LOCK, and LAB_WORK_SUBDIR directly.
if [ -n "${LAB_SLOT:-}" ] && [ "${LAB_SLOT}" != "0" ]; then
    LATCHET_LAB_PROJECT="${LATCHET_LAB_PROJECT:-latchet-lab-${LAB_SLOT}}"
    LAB_SUBNET_PREFIX="${LAB_SUBNET_PREFIX:-10.$((200 + LAB_SLOT))}"
    LAB_SUBNET6_PREFIX="${LAB_SUBNET6_PREFIX:-$(printf 'fd%02x' "$LAB_SLOT")}"
    LAB_WORK_SUBDIR="${LAB_WORK_SUBDIR:-lab-work-${LAB_SLOT}}"
fi

LATCHET_LAB_PROJECT="${LATCHET_LAB_PROJECT:-latchet-lab}"
LATCHET_LAB_IMAGE="${LATCHET_LAB_IMAGE:-latchet-lab:local}"
LAB_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
ROOT_DIR="$(cd "$LAB_DIR/.." && pwd)"

if [ -z "${LAB_WORK_SUBDIR:-}" ]; then
    if [ "$LATCHET_LAB_PROJECT" = "latchet-lab" ]; then
        LAB_WORK_SUBDIR="lab-work"
    else
        LAB_WORK_SUBDIR="lab-work-${LATCHET_LAB_PROJECT}"
    fi
fi
LAB_WORK_DIR="${LAB_WORK_DIR:-$ROOT_DIR/target/$LAB_WORK_SUBDIR}"
LAB_SECRETS_DIR="${LAB_SECRETS_DIR:-$LAB_WORK_DIR/lab}"
LAB_LOCK="${LAB_LOCK:-/tmp/${LATCHET_LAB_PROJECT}.lock}"

# Per-network /24 prefixes (three octets, no trailing dot). When
# LAB_SUBNET_PREFIX is unset, each network keeps its default 172.N.0 prefix.
# When LAB_SUBNET_PREFIX (two octets, e.g. 10.201) is set, every /24 lives
# inside that /16 block as ${LAB_SUBNET_PREFIX}.N.0/24 so parallel labs never
# collide with each other or with Docker's default 172.17-31 bridge pools.
_lab_v4_net() { # SUBNET_INDEX
    if [ -n "${LAB_SUBNET_PREFIX:-}" ]; then
        printf '%s.%s' "$LAB_SUBNET_PREFIX" "$1"
    else
        printf '172.%s.0' "$1"
    fi
}

LAB_NET_WAN="${LAB_NET_WAN:-$(_lab_v4_net 30)}"
LAB_NET_LAN_A="${LAB_NET_LAN_A:-$(_lab_v4_net 31)}"
LAB_NET_LAN_B="${LAB_NET_LAN_B:-$(_lab_v4_net 32)}"
LAB_NET_LAN_C="${LAB_NET_LAN_C:-$(_lab_v4_net 33)}"
LAB_NET_LAN_D="${LAB_NET_LAN_D:-$(_lab_v4_net 34)}"
LAB_NET_LAN_E="${LAB_NET_LAN_E:-$(_lab_v4_net 35)}"
LAB_NET_LAN_F="${LAB_NET_LAN_F:-$(_lab_v4_net 36)}"
LAB_NET_LAN_G="${LAB_NET_LAN_G:-$(_lab_v4_net 37)}"
LAB_NET_LAN_H="${LAB_NET_LAN_H:-$(_lab_v4_net 38)}"
LAB_NET_LAN_DS="${LAB_NET_LAN_DS:-$(_lab_v4_net 41)}"
LAB_NET_LAN_I="${LAB_NET_LAN_I:-$(_lab_v4_net 42)}"
LAB_NET_LAN_J="${LAB_NET_LAN_J:-$(_lab_v4_net 43)}"
LAB_NET_LAN_K="${LAB_NET_LAN_K:-$(_lab_v4_net 44)}"
LAB_NET_LAN_L="${LAB_NET_LAN_L:-$(_lab_v4_net 45)}"
LAB_NET_LAN_M="${LAB_NET_LAN_M:-$(_lab_v4_net 46)}"
LAB_NET_LAN_N="${LAB_NET_LAN_N:-$(_lab_v4_net 47)}"
LAB_NET_MID_N="${LAB_NET_MID_N:-$(_lab_v4_net 48)}"
LAB_NET_LAN_O="${LAB_NET_LAN_O:-$(_lab_v4_net 49)}"
LAB_NET_MID_O="${LAB_NET_MID_O:-$(_lab_v4_net 50)}"
LAB_NET_LAN_P="${LAB_NET_LAN_P:-$(_lab_v4_net 51)}"
if [ -n "${LAB_SUBNET_PREFIX:-}" ]; then
    LAB_NET_PROFILES="${LAB_NET_PROFILES:-${LAB_SUBNET_PREFIX}.53}"
else
    LAB_NET_PROFILES="${LAB_NET_PROFILES:-172.43.0}"
fi

LAB_SUBNET6_PREFIX="${LAB_SUBNET6_PREFIX:-fd00}"
LAB_NET6_WAN="${LAB_NET6_WAN:-${LAB_SUBNET6_PREFIX}:40}"
LAB_NET6_LAN_V6="${LAB_NET6_LAN_V6:-${LAB_SUBNET6_PREFIX}:41}"
LAB_NET6_LAN_DS="${LAB_NET6_LAN_DS:-${LAB_SUBNET6_PREFIX}:42}"

# The proxy host the restricted-network scenarios route through.
LATCHET_LAB_PROXY_IP="${LATCHET_LAB_PROXY_IP:-${LAB_NET_WAN}.30}"
# The address of the host that runs the control plane and the relay.
LATCHET_LAB_WAN_IP="${LATCHET_LAB_WAN_IP:-${LAB_NET_WAN}.20}"
# The IPv6 side of the dual-stack WAN and the LAN prefix used by the v6 NAT.
LATCHET_LAB_WAN6_IP="${LATCHET_LAB_WAN6_IP:-${LAB_NET6_WAN}::20}"
LATCHET_LAB_CIDR6="${LATCHET_LAB_CIDR6:-${LAB_NET6_LAN_V6}::/64}"

# Export so docker compose and child scripts inherit the exact same topology.
export LATCHET_LAB_PROJECT LATCHET_LAB_IMAGE LAB_LOCK LAB_WORK_SUBDIR LAB_WORK_DIR LAB_SECRETS_DIR
export LAB_SUBNET_PREFIX LAB_SUBNET6_PREFIX
export LAB_NET_WAN LAB_NET_LAN_A LAB_NET_LAN_B LAB_NET_LAN_C LAB_NET_LAN_D LAB_NET_LAN_E LAB_NET_LAN_F
export LAB_NET_LAN_G LAB_NET_LAN_H LAB_NET_LAN_DS LAB_NET_LAN_I LAB_NET_LAN_J LAB_NET_LAN_K LAB_NET_LAN_L
export LAB_NET_LAN_M LAB_NET_LAN_N LAB_NET_MID_N LAB_NET_LAN_O LAB_NET_MID_O LAB_NET_LAN_P LAB_NET_PROFILES
export LAB_NET6_WAN LAB_NET6_LAN_V6 LAB_NET6_LAN_DS
export LATCHET_LAB_PROXY_IP LATCHET_LAB_WAN_IP LATCHET_LAB_WAN6_IP LATCHET_LAB_CIDR6

# Container name for one compose service in the active lab project.
lab_container() {
    printf '%s-%s' "$LATCHET_LAB_PROJECT" "$(printf '%s' "$1" | tr '_' '-')"
}

# Docker network name for one compose network in the active lab project.
lab_network() {
    printf '%s_%s' "$LATCHET_LAB_PROJECT" "$1"
}

# Escape dots in an IPv4 prefix so it can be embedded in awk/grep regexes.
lab_regex_escape() {
    printf '%s' "${1//./\\.}"
}

# Prefix Docker Hub base images with an optional registry mirror.
lab_registry_prefix() {
    if [ -n "${LATCHET_REGISTRY_MIRROR:-}" ]; then
        printf '%s/' "${LATCHET_REGISTRY_MIRROR%/}"
    fi
}

lab_dev_run() {
    local workdir="$1"
    shift
    bash "$LAB_DIR/build-dev-image.sh" >&2 || return
    docker run --rm -v "$ROOT_DIR":/work -w "$workdir" \
        -v latchet-cargo-registry:/usr/local/cargo/registry \
        -v latchet-cargo-git:/usr/local/cargo/git \
        -e CARGO_TERM_COLOR=never -e LATCHET_DATA_PLANE_THREAD \
        "${LATCHET_DEV_IMAGE:-latchet-lab-dev:local}" "$@"
}

lab_compose() {
    # Every service has an explicit container name. Avoid loading the whole
    # compose model for each poll. Leave option parsing to Compose.
    # A bare return in an EXIT trap would return the pre-trap status
    # instead of the command status (notably in firewall cleanup loops).
    if [[ ${LAB_PARALLEL:-0} == 1 && $1 == exec && ${2:-} == -T && ${3:-} =~ ^[a-z][a-z0-9_]*$ ]]; then
        docker exec -i "$LATCHET_LAB_PROJECT-${3//_/-}" "${@:4}"
    elif [[ ${LAB_PARALLEL:-0} == 1 && $1 == exec && ${2:-} == -T && ${3:-} == -d && ${4:-} =~ ^[a-z][a-z0-9_]*$ ]]; then
        docker exec -d "$LATCHET_LAB_PROJECT-${4//_/-}" "${@:5}"
    else
        docker compose -p "$LATCHET_LAB_PROJECT" -f "$LAB_DIR/compose.yml" "$@"
    fi
}

# Runs a lab command with a wall clock limit. `timeout` cannot run a shell
# function, so the compose invocation is repeated here instead of wrapping
# lab_compose.
lab_compose_timeout() {
    local seconds="$1"
    shift
    timeout "$seconds" docker compose -p "$LATCHET_LAB_PROJECT" -f "$LAB_DIR/compose.yml" "$@"
}

lab_build_image() {
    bash "$LAB_DIR/build-image.sh"
}

# Wait until every lab container is running.
lab_wait_ready() {
    local deadline=$((SECONDS + 120))
    while :; do
        local running total
        total=$(lab_compose ps --services 2>/dev/null | wc -l)
        running=$(lab_compose ps --services --status running 2>/dev/null | wc -l)
        if [ "$total" -gt 0 ] && [ "$total" = "$running" ]; then
            return 0
        fi
        if [ "$SECONDS" -ge "$deadline" ]; then
            echo "lab containers did not become ready" >&2
            return 1
        fi
        sleep 1
    done
}

# Print the name of the interface in $1 whose address starts with $2.
lab_iface_for_addr() {
    local re
    re="$(lab_regex_escape "$2")"
    lab_compose exec -T "$1" sh -c "ip -o -4 addr show | awk '\$4 ~ /^$re/ {print \$2}'" | tr -d '\r' | head -1
}

# Print the name of the interface in $1 whose IPv6 address starts with $2.
lab_iface6_for_addr() {
    lab_compose exec -T "$1" sh -c "ip -o -6 addr show | awk '\$4 ~ /^$2/ {print \$2}'" | tr -d '\r' | head -1
}

# Point the default route of container $1 at $2.
lab_set_default_route() {
    lab_compose exec -T "$1" sh -c "ip route replace default via $2"
}

# Point the IPv6 default route of container $1 at $2.
lab_set_default_route6() {
    lab_compose exec -T "$1" sh -c "ip -6 route replace default via $2"
}

# Start the lab proxy on the WAN host. $1 is the HTTP Basic credential pair,
# $2 the SOCKS5 one; either may be empty to accept unauthenticated clients.
lab_proxy_start() {
    local basic="${1:-}" socks="${2:-}"
    lab_exec_detached proxy sh -c '
        exec env "PROXY_BASIC_AUTH=$1" "PROXY_SOCKS_AUTH=$2" \
            python3 /lab/proxy.py >/tmp/proxy.out 2>/tmp/proxy.err
    ' sh "$basic" "$socks"
    local deadline=$((SECONDS + 30))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if lab_check proxy sh -c 'ss -ltn | grep -q ":3128 "'; then
            return 0
        fi
        sleep 0.5
    done
    echo "the lab proxy did not start" >&2
    lab_compose exec -T proxy cat /tmp/proxy.err >&2 2>/dev/null || true
    return 1
}

# Install an nftables file from lab/nft with placeholders substituted.
lab_apply_nft() {
    local service="$1" file="$2" wan_if="$3" lan_if="$4" cidr="$5" wan_ip="$6" lan_host="$7"
    local cidr6="${8:-$LATCHET_LAB_CIDR6}"
    # Flush first so re-running up.sh is idempotent. The routers run no other
    # nftables rules of their own.
    lab_compose exec -T "$service" nft flush ruleset
    sed -e "s|__WAN_IF__|${wan_if}|g" -e "s|__LAN_IF__|${lan_if}|g" -e "s|__CIDR__|${cidr}|g" \
        -e "s|__WAN_IP__|${wan_ip}|g" -e "s|__LAN_HOST__|${lan_host}|g" \
        -e "s|__PROXY_IP__|${LATCHET_LAB_PROXY_IP}|g" \
        -e "s|__CIDR6__|${cidr6}|g" -e "s|__WAN6_IP__|${LATCHET_LAB_WAN6_IP}|g" \
        "$LAB_DIR/nft/${file}" | lab_compose exec -T "$service" nft -f -
}

# Host path of a published release CLI (0.1.1 unless a release is named), for
# scenarios that check how this build treats what that release wrote or how it
# is treated by this control plane. OLD_NODE_BINARY names a binary to use
# instead of 0.1.1; otherwise the published linux archive is downloaded once
# into target/old-release and checked against the release's SHA256SUMS.
# Nothing is published or installed. ARCHIVE picks another build of the same
# release, such as latchet-linux-amd64-musl.tar.gz.
# Usage: lab_old_node_binary [RELEASE [ARCHIVE]]
lab_old_node_binary() {
    local release="${1:-0.1.1}"
    if [ -z "${1:-}" ] && [ -n "${OLD_NODE_BINARY:-}" ]; then
        printf '%s' "$OLD_NODE_BINARY"
        return 0
    fi
    local dir="$ROOT_DIR/target/old-release/$release"
    local base="${LATCHET_DOWNLOAD_BASE:-https://get.latchet.dev}/$release"
    local archive=latchet-linux-amd64.tar.gz
    if [ -n "${2:-}" ]; then
        # Its own directory: a scenario that fetched the default build of this
        # release must not be handed to one that asked for another.
        archive="$2"
        dir="$dir/${2%.tar.gz}"
    fi
    if [ ! -x "$dir/latchet" ]; then
        mkdir -p "$dir" || return 1
        curl -fsSL "$base/$archive" -o "$dir/$archive" || return 1
        curl -fsSL "$base/SHA256SUMS" -o "$dir/SHA256SUMS" || return 1
        local expected actual
        expected="$(awk -v name="$archive" '$2 == name {print $1}' "$dir/SHA256SUMS")"
        actual="$(sha256sum "$dir/$archive" | awk '{print $1}')"
        [ -n "$expected" ] && [ "$expected" = "$actual" ] || { echo "the $release archive did not match its checksum" >&2; return 1; }
        tar -xzf "$dir/$archive" -C "$dir" latchet || return 1
    fi
    printf '%s' "$dir/latchet"
}

# Where the build of the current tree is mounted inside every container.
LAB_TARGET_DIR="${LAB_TARGET_DIR:-/latchet-target/x86_64-unknown-linux-gnu/release}"
# Per-role binary directories, so a measurement can run another build of one
# role (for example the memory-first node build). The defaults all point at the
# current build.
LAB_SERVER_BIN_DIR="${LAB_SERVER_BIN_DIR:-$LAB_TARGET_DIR}"
LAB_RELAY_BIN_DIR="${LAB_RELAY_BIN_DIR:-$LAB_TARGET_DIR}"
LAB_NODE_BIN_DIR="${LAB_NODE_BIN_DIR:-$LAB_TARGET_DIR}"

# Path of a lab binary inside the containers, e.g. lab_binary latchet-server.
lab_binary() {
    case "$1" in
        latchet-server) echo "$LAB_SERVER_BIN_DIR/$1" ;;
        latchet-relay) echo "$LAB_RELAY_BIN_DIR/$1" ;;
        *) echo "$LAB_NODE_BIN_DIR/$1" ;;
    esac
}

# Run a command in a lab container.
lab_exec() {
    local service="$1"; shift
    lab_compose exec -T "$service" "$@"
}

# The down RPC replies before the daemon removes its routes. Wait for
# the named device, since another TUN daemon may share the namespace.
lab_wait_tun_down() {
    lab_compose_timeout 20 exec -T "$1" sh -c '
        while ip -o link show dev "$1" >/dev/null 2>&1; do sleep 0.1; done
    ' sh "$2"
}

# Print one JSON result line.
lab_result() {
    python3 -c 'import json, sys
name, ok, detail = sys.argv[1:]
print(json.dumps({"scenario": name, "ok": ok == "true", "detail": detail}, separators=(",", ":")))' "$1" "$2" "$3"
}

# Start a command detached inside a lab container.
lab_exec_detached() {
    local service="$1"
    shift
    lab_compose exec -T -d "$service" "$@"
}

# Prepare the systemd container: wait until systemd reached a
# runnable state (running or degraded; a failed unit on the side must not stop
# the scenario), make sure systemd-resolved is active and the stub resolver
# file is in place.
lab_systemd_boot() {
    local deadline=$((SECONDS + 120))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if lab_check systemd sh -c 'systemctl is-system-running >/dev/null 2>&1 || test "$(systemctl is-system-running 2>/dev/null)" = degraded'; then
            return 0
        fi
        sleep 1
    done
    echo "the systemd container did not reach a runnable state" >&2
    lab_compose logs systemd 2>&1 | tail -10 >&2 || true
    return 1
}

# Make sure systemd-resolved is active and /etc/resolv.conf points at its
# stub. Docker bind-mounts /etc/resolv.conf into the container, so the stub
# file has to be bound over it instead of symlinked.
lab_systemd_resolved_up() {
    lab_compose exec -T systemd sh -c '
        systemctl enable --now systemd-resolved >/dev/null 2>&1 || true
    ' >/dev/null 2>&1
    local deadline=$((SECONDS + 30))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if lab_check systemd sh -c 'systemctl is-active --quiet systemd-resolved && test -e /run/systemd/resolve/stub-resolv.conf'; then
            break
        fi
        sleep 0.5
    done
    lab_compose exec -T systemd sh -c '
        if ! grep -q "^nameserver 127.0.0.53" /etc/resolv.conf 2>/dev/null; then
            mount --bind /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf
        fi
    ' >/dev/null 2>&1
    if lab_check systemd sh -c 'grep -q "^nameserver 127.0.0.53" /etc/resolv.conf'; then
        return 0
    fi
    echo "systemd-resolved did not come up or the stub file is not in place" >&2
    return 1
}

# Wait until FILE inside SERVICE contains PATTERN (fixed string) or the timeout
# expires. Prints the file on timeout to make failures diagnosable.
lab_wait_for_text() {
    local service="$1" file="$2" pattern="$3" timeout="${4:-30}"
    local deadline=$((SECONDS + timeout))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if lab_compose exec -T "$service" grep -qF "$pattern" "$file" 2>/dev/null; then
            return 0
        fi
        sleep 0.5
    done
    echo "timed out waiting for the expected text in $service:$file" >&2
    lab_compose exec -T "$service" tail -20 "$file" >&2 2>/dev/null || true
    return 1
}

# True when the command inside SERVICE succeeds.
lab_check() {
    local service="$1"
    shift
    lab_compose exec -T "$service" "$@" >/dev/null 2>&1
}

# Stop every lab helper process in SERVICE without matching this shell.
# The bracket trick keeps pkill from matching its own command line, which would
# kill the shell before it kills anything else.
lab_stop_helpers() {
    local service
    for service in "$@"; do
        if [[ -n ${LAB_SERVICES:-} && " $LAB_SERVICES " != *" $service "* ]]; then continue; fi
        lab_compose exec -T "$service" sh -c "
            pkill -9 -f '[l]atchet-server' >/dev/null 2>&1
            pkill -9 -f '[l]atchet-relay' >/dev/null 2>&1
            pkill -9 -f '[n]ode-listen' >/dev/null 2>&1
            pkill -9 -f '[n]ode-dial' >/dev/null 2>&1
            pkill -9 -f '[n]ode-wait' >/dev/null 2>&1
            pkill -9 -f '[n]ode-sdk' >/dev/null 2>&1
            pkill -9 -f '[n]ode-pin' >/dev/null 2>&1
            pkill -9 -f '[n]ode-gateway' >/dev/null 2>&1
            pkill -9 -f '[l]atchet-mcu-gateway' >/dev/null 2>&1
            pkill -9 -f '[m]cu-device' >/dev/null 2>&1
            pkill -9 -f '[n]ode-fleet' >/dev/null 2>&1
            pkill -9 -f '[a]gent-orchestrator' >/dev/null 2>&1
            pkill -9 -f '[a]gent-sandbox' >/dev/null 2>&1
            pkill -9 -f '[t]cpdump' >/dev/null 2>&1
            pkill -9 -f '[h]ttp_probe' >/dev/null 2>&1
            pkill -9 -f '[p]roxy.py' >/dev/null 2>&1
            pkill -9 -f '[i]dentity_http.py' >/dev/null 2>&1
            pkill -9 -f '[u]dp_echo.py' >/dev/null 2>&1
            true
            " >/dev/null 2>&1 || true
    done
}

# --- Control plane and node helpers for the scenario scripts -----------------
LATCHET_LAB_DATA="${LATCHET_LAB_DATA:-/tmp/srv}"
LATCHET_LAB_TOKEN=""
LATCHET_LAB_SERVER_KEY=""
LATCHET_LAB_RELAYS=""
# Set LAB_LOCKED=1 to run the v0.1 scenarios on a locked network. The network
# is initialised with a network key kept in the shared secrets directory, and
# every admin create/apply in a scenario passes that key.
LAB_LOCKED="${LAB_LOCKED:-0}"
LAB_NETWORK_KEY=""

# --- Control plane selection: embedded server or a cloud adapter ------------
#
# By default the lab runs its own control plane in the WAN container:
# latchet-server init/run and the local admin socket. Setting LAB_SERVER=cloud
# asks an external adapter to provide the same five operations instead, so the
# same scenario scripts can drive the hosted control plane. The adapter is an
# executable named by LAB_CLOUD_ADAPTER; the lab never guesses where it lives.
#
# The five subcommands below are the whole contract. Every call is:
#
#     printf '%s' "$json" | "$LAB_CLOUD_ADAPTER" <subcommand...>
#
# One JSON object on stdin, one JSON object on stdout, human diagnostics on
# stderr. Exit 0 means success; any non-zero exit fails the scenario step. The
# lab keeps the join key in /lab-secrets/join.token exactly as in embedded
# mode, so a node does not know which control plane it joined.
#
#   init        argv: init
#     stdin:  {"args": [...], "listen": "0.0.0.0:7300", "advertise": [...],
#              "relay": "0.0.0.0:7301" or null, "no_relay": bool,
#              "locked": bool,
#              "network": {"name": "", "suffix": "", "cidr": "", "overlay": ""}}
#     stdout: {"join_token": "<token>", "server_key": "<64 hex>" or null,
#              "control_endpoints": ["host:7300"], "network_id": "<opaque>"}
#     args is the raw flag list the scenario passed (--lock, --overlay, ...;
#     the adapter may ignore what it does not support); the fields next to it
#     are the parsed form of the flags the lab itself relies on. server_key is
#     the ticket signing key a local lab relay would need; null means the
#     adapter keeps it and lab_relay_start must not be used in cloud mode.
#
#   run         argv: run
#     stdin:  {"args": [...], "gateway": bool, "listen": "0.0.0.0:7300"}
#     stdout: {"ready": true, "control_endpoints": ["host:7300"]}
#     The adapter owns the control-plane process: the lab starts nothing
#     locally and then polls status until the control plane is ready.
#
#   key create  argv: key create
#     stdin:  {"args": [...], "tags": ["gateway"], "ttl": "2s" or null,
#              "reusable": bool, "ephemeral": bool, "max_uses": int or null}
#     stdout: {"token": "<join key>"}
#
#   policy apply argv: policy apply
#     stdin:  {"args": [...], "document": {...}, "dry_run": bool,
#              "proposal_id": "<id>" or null}
#     stdout: {"id": "<proposal id>", "applied": bool}
#     dry_run=true is the lab's propose step and must not change the network;
#     dry_run=false with a proposal_id is the reviewed apply step. The lab
#     remembers the policy document between the two calls, so the adapter does
#     not have to store the draft itself.
#
#   status      argv: status
#     stdin:  {}
#     stdout: {"ready": true, "nodes": <int> or null}
#
# Any other argv word is not part of the contract and an adapter may reject it.
# Admin-socket-only operations (stats, node list, policy suggest, relay add)
# and the control server's in-process gateway are not part of the contract:
# scenarios that need them keep their embedded-only steps and report that
# clearly in cloud mode instead of pretending they worked.
LAB_SERVER="${LAB_SERVER:-embedded}"
LAB_CLOUD_ADAPTER="${LAB_CLOUD_ADAPTER:-}"
LAB_CLOUD_NETWORK_NAME="${LAB_CLOUD_NETWORK_NAME:-}"
LAB_CLOUD_NETWORK_SUFFIX="${LAB_CLOUD_NETWORK_SUFFIX:-}"
LAB_CLOUD_NETWORK_CIDR="${LAB_CLOUD_NETWORK_CIDR:-}"
LAB_CLOUD_PROPOSAL_DIR="$LAB_SECRETS_DIR/proposals"

# True when the lab should use the cloud adapter instead of its own server.
lab_cloud_mode() {
    [ "$LAB_SERVER" = "cloud" ]
}

# Fail early with a message that names the missing setting.
lab_cloud_require() {
    if ! lab_cloud_mode; then
        return 0
    fi
    if [ -z "$LAB_CLOUD_ADAPTER" ] || [ ! -x "$LAB_CLOUD_ADAPTER" ]; then
        echo "LAB_SERVER=cloud needs LAB_CLOUD_ADAPTER to point at an executable adapter, got '${LAB_CLOUD_ADAPTER:-}'" >&2
        return 1
    fi
}

# Send one JSON document to the adapter on stdin and pass its stdout through.
lab_cloud_call() { # SUBCOMMAND [args...]
    lab_cloud_require || return 1
    "$LAB_CLOUD_ADAPTER" "$@"
}

# Build the JSON document for one adapter subcommand from the raw lab flags.
lab_cloud_json() { # MODE [flags...]
    python3 - "$@" <<'PY'
import json, os, sys

mode, args = sys.argv[1], sys.argv[2:]
network = {
    "name": os.environ.get("LAB_CLOUD_NETWORK_NAME", ""),
    "suffix": os.environ.get("LAB_CLOUD_NETWORK_SUFFIX", ""),
    "cidr": os.environ.get("LAB_CLOUD_NETWORK_CIDR", ""),
    "overlay": "",
}
data = {"args": args}
i = 0
while i < len(args):
    flag = args[i]
    value = args[i + 1] if i + 1 < len(args) else None
    if flag in ("--listen", "--relay", "--overlay", "--advertise", "--tags", "--ttl", "--max-uses") and value is not None:
        if flag == "--listen":
            data["listen"] = value
        elif flag == "--relay":
            data["relay"] = value
        elif flag == "--overlay":
            network["overlay"] = value
        elif flag == "--advertise":
            data.setdefault("advertise", []).append(value)
        elif flag == "--tags":
            data["tags"] = [tag for tag in value.split(",") if tag]
        elif flag == "--ttl":
            data["ttl"] = value
        elif flag == "--max-uses":
            data["max_uses"] = int(value)
        i += 2
        continue
    if flag == "--no-relay":
        data["no_relay"] = True
    elif flag == "--lock":
        data["locked"] = True
    elif flag == "--gateway":
        data["gateway"] = True
    elif flag == "--reusable":
        data["reusable"] = True
    elif flag == "--ephemeral":
        data["ephemeral"] = True
    i += 1

if mode == "init":
    data.setdefault("listen", "0.0.0.0:7300")
    data.setdefault("advertise", [])
    data["network"] = network
elif mode == "run":
    data.setdefault("listen", "0.0.0.0:7300")
    data.setdefault("gateway", False)
elif mode == "key":
    data.setdefault("tags", [])
    data.setdefault("ttl", None)
    data.setdefault("reusable", False)
    data.setdefault("ephemeral", False)
    data.setdefault("max_uses", None)
json.dump(data, sys.stdout)
sys.stdout.write("\n")
PY
}

# Initialise the control-plane network and print its JSON
# ({"join_token": ..., "server_key": ...}).
lab_control_init() { # [init flags...]
    if lab_cloud_mode; then
        local payload
        payload="$(lab_cloud_json init "$@")" || return 1
        printf '%s' "$payload" | lab_cloud_call init
    else
        lab_compose exec -T node_wan "$(lab_binary latchet-server)" --json --data "$LATCHET_LAB_DATA" init "$@"
    fi
}

# Start the control plane and wait until it is usable.
lab_control_run() { # [run flags...]
    if lab_cloud_mode; then
        local payload
        payload="$(lab_cloud_json run "$@")" || return 1
        # The run answer only says the adapter accepted the request; the status
        # poll below is what the scenario depends on.
        printf '%s' "$payload" | lab_cloud_call run >/dev/null || return 1
        local deadline=$((SECONDS + 60))
        while [ "$SECONDS" -lt "$deadline" ]; do
            if lab_control_status >/dev/null 2>&1; then
                return 0
            fi
            sleep 0.5
        done
        echo "the cloud control plane never became ready" >&2
        return 1
    fi
    # An empty RUST_LOG would silence the default INFO log level, and the
    # scenarios wait for startup lines in the log; only set it when asked for.
    local server_log=""
    if [ -n "${LAB_SERVER_LOG:-}" ]; then
        server_log="RUST_LOG=$LAB_SERVER_LOG "
    fi
    lab_exec_detached node_wan sh -c "${server_log}$(lab_binary latchet-server) --data $LATCHET_LAB_DATA run $* >/tmp/server.out 2>/tmp/server.log"
    local deadline=$((SECONDS + 60))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if lab_check node_wan test -S "$LATCHET_LAB_DATA/admin.sock"; then
            return 0
        fi
        sleep 0.5
    done
    echo "the admin socket never appeared" >&2
    lab_compose exec -T node_wan tail -20 /tmp/server.log >&2 2>/dev/null || true
    return 1
}

# Print the control plane status JSON ({"ready": true, ...} in cloud mode).
lab_control_status() {
    if lab_cloud_mode; then
        printf '%s' '{}' | lab_cloud_call status
    else
        lab_compose exec -T node_wan "$(lab_binary latchet-server)" --json --data "$LATCHET_LAB_DATA" admin status
    fi
}

# Create one join key and print its JSON ({"token": ...}).
lab_control_key_create() { # [key flags...]
    if lab_cloud_mode; then
        local payload
        payload="$(lab_cloud_json key "$@")" || return 1
        printf '%s' "$payload" | lab_cloud_call key create
    else
        lab_compose exec -T node_wan "$(lab_binary latchet-server)" --json --data "$LATCHET_LAB_DATA" admin key create "$@"
    fi
}

# Write a policy proposal from a policy file inside the WAN container and print
# the JSON the server or adapter returned ({"id": ..., ...}).
lab_control_policy_propose() { # POLICY_FILE
    local file="$1"
    if lab_cloud_mode; then
        local document payload out id
        document="$(lab_compose exec -T node_wan cat "$file")" || return 1
        payload="$(python3 - "$document" <<'PY'
import json, sys
print(json.dumps({"args": [], "document": json.loads(sys.argv[1]), "dry_run": True, "proposal_id": None}))
PY
)" || return 1
        out="$(printf '%s' "$payload" | lab_cloud_call policy apply)" || return 1
        id="$(printf '%s' "$out" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("id",""))' 2>/dev/null)"
        if [ -n "$id" ]; then
            mkdir -p "$LAB_CLOUD_PROPOSAL_DIR"
            printf '%s' "$document" >"$LAB_CLOUD_PROPOSAL_DIR/$id"
        fi
        printf '%s\n' "$out"
    else
        lab_compose exec -T node_wan "$(lab_binary latchet-server)" --json --data "$LATCHET_LAB_DATA" admin policy propose "$file"
    fi
}

# Apply one reviewed policy proposal. Extra flags are forwarded to the embedded
# admin command and to the adapter for the reviewer's benefit.
lab_control_policy_apply() { # PROPOSAL_ID [extra flags...]
    local id="$1"
    shift
    if lab_cloud_mode; then
        local document payload
        document="$(cat "$LAB_CLOUD_PROPOSAL_DIR/$id" 2>/dev/null)" || {
            echo "unknown cloud proposal $id; propose it before applying it" >&2
            return 1
        }
        payload="$(python3 - "$document" "$id" "$@" <<'PY'
import json, sys
print(json.dumps({"args": sys.argv[3:], "document": json.loads(sys.argv[1]), "dry_run": False, "proposal_id": sys.argv[2]}))
PY
)" || return 1
        printf '%s' "$payload" | lab_cloud_call policy apply
    else
        lab_embedded_policy_apply "$(lab_binary latchet-server)" "$LATCHET_LAB_DATA" "$id" "$@"
    fi
}

# Approve the policy fixture reviewed by the local signer in a locked network.
lab_embedded_policy_apply() { # SERVER DATA PROPOSAL_ID [--network-key FILE]
    local server="$1" data="$2" id="$3" review digest
    shift 3
    if [ "$#" -eq 0 ]; then
        lab_compose exec -T node_wan "$server" --data "$data" admin policy apply "$id" --yes-i-reviewed "$id"
        return
    fi
    review="$(lab_compose exec -T node_wan "$server" --json --data "$data" admin policy diff "$id" "$@")" || return 1
    digest="$(printf '%s' "$review" | python3 -c 'import json,sys; print(json.load(sys.stdin)["signed_digest"])')" || return 1
    lab_compose exec -T node_wan "$server" --data "$data" admin policy apply "$id" "$@" --reviewed-digest "$digest"
}

# The network key flag for admin commands that sign in a locked lab network.
lab_lock_args() {
    if [ -n "$LAB_NETWORK_KEY" ]; then
        printf '%s\n' --network-key "$LAB_NETWORK_KEY"
    fi
}

# Recreate the topology and stop every helper process in every container.
lab_reset() {
    if [ -n "${SCENARIO:-}" ]; then
        rm -rf "$LAB_WORK_DIR/fail-logs/$SCENARIO"
    fi
    bash "$LAB_DIR/down.sh" >/dev/null 2>&1 || true
    bash "$LAB_DIR/up.sh" --no-check >/dev/null || return 1
    # Newly created containers have no helpers to stop.
    if [[ ${LAB_PHASE:-} == scenario ]]; then return 0; fi
    local service
    for service in node_wan node_a node_a2 node_b node_b2 node_c node_c2 node_d node_e node_f \
        node_g node_h node_ll node_ds node_v6 proxy; do
        lab_stop_helpers "$service"
    done
}

# Initialise a network on the WAN node and remember the token and server key.
# Extra arguments are passed to latchet-server init.
lab_network_init() {
    if [ "$LAB_LOCKED" = "1" ]; then
        LAB_NETWORK_KEY=/lab-secrets/network.key
        lab_network_init_full --listen 0.0.0.0:7300 --advertise "$LATCHET_LAB_WAN_IP" \
            --lock --network-key-out "$LAB_NETWORK_KEY" "$@"
    else
        lab_network_init_full --listen 0.0.0.0:7300 --advertise "$LATCHET_LAB_WAN_IP" "$@"
    fi
}

# Initialise a network with explicit control and relay addresses.
lab_network_init_full() {
    lab_stop_helpers node_wan
    lab_compose exec -T node_wan sh -c "rm -rf $LATCHET_LAB_DATA /tmp/server.out /tmp/server.log /tmp/server2.out /tmp/server2.log /tmp/relay1.out /tmp/relay1.log /tmp/relay2.out /tmp/relay2.log /tmp/node-*.log /tmp/node-*.out" >/dev/null 2>&1 || true
    local out
    out="$(lab_control_init "$@")"
    # Before 0.2.0, init answered join_key with the key id ("k1") and the key
    # itself in join_token; take whichever field holds the key.
    LATCHET_LAB_TOKEN=$(printf '%s' "$out" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(next((v for v in (d.get("join_key"), d.get("join_token")) if isinstance(v, str) and v.startswith("latchet1")), ""))')
    LATCHET_LAB_SERVER_KEY=$(printf '%s' "$out" | python3 -c 'import json,sys; print(json.load(sys.stdin).get("server_key") or "")')
    if [ -z "$LATCHET_LAB_TOKEN" ] || { ! lab_cloud_mode && [ -z "$LATCHET_LAB_SERVER_KEY" ]; }; then
        echo "server init failed: $out" >&2
        return 1
    fi
    # Secrets never go on a command line: they would show up in process
    # listings and shell history. The containers share a writable directory
    # and read them from files inside the container instead.
    mkdir -p "$LAB_SECRETS_DIR"
    printf '%s' "$LATCHET_LAB_TOKEN" | lab_compose exec -T node_wan sh -c 'umask 077; cat > /lab-secrets/join.token'
    # A cloud adapter may keep the signing key; only an embedded or lab-relay
    # setup needs it written into the shared secrets directory.
    if [ -n "$LATCHET_LAB_SERVER_KEY" ]; then
        printf '%s' "$LATCHET_LAB_SERVER_KEY" | lab_compose exec -T node_wan sh -c 'umask 077; cat > /lab-secrets/server.key'
    fi
}

# Start the control plane and wait until it is usable. The cloud adapter owns
# the process in cloud mode; the embedded server starts in the WAN container.
lab_server_start() { # [run flags...]
    lab_control_run "$@"
}

# Start one lab harness node in a container.
# Usage: lab_node_start SERVICE BINARY NAME [extra args...]
lab_node_start() {
    local service="$1" binary="$2" name="$3"
    shift 3
    local node_env=""
    if [ -n "${LAB_NODE_LOG:-}" ]; then
        node_env="RUST_LOG=$LAB_NODE_LOG "
    fi
    # Keep the RSS fixture's runtime size independent of slot width.
    if [[ $binary == node-pin && -n ${LAB_CPUSET:-} ]]; then
        node_env+="TOKIO_WORKER_THREADS=$(nproc) "
    fi
    lab_exec_detached "$service" sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) ${node_env}$(lab_binary "$binary") --name $name $* >/tmp/$binary-$service.out 2>/tmp/$binary-$service.log"
}

# Start a standalone relay (for scenarios that need more than one relay).
# Usage: lab_relay_start RELAY_ID LISTEN_PORT [extra args...]
#
# With the embedded server the relay signs its tickets with the key in
# /lab-secrets/server.key and is registered through the local admin socket. A
# cloud adapter can hand the lab the same signing key in its init answer; when
# it does, the relay process starts the same way and the adapter's control plane
# is responsible for adding it to the network map. Set
# LATCHET_LAB_RELAY_ADVERTISE to override the address the relay advertises
# (the default matches the embedded lab WAN address).
lab_relay_start() {
    local id="$1" port="$2"
    shift 2
    local out_log="/tmp/relay-$id.out"
    local err_log="/tmp/relay-$id.log"
    local advertise="${LATCHET_LAB_RELAY_ADVERTISE:-${LATCHET_LAB_WAN_IP}:$port}"
    if lab_cloud_mode; then
        if [ -z "$LATCHET_LAB_SERVER_KEY" ]; then
            echo "cloud mode: the adapter returned no server_key, so a stand-alone lab relay cannot sign tickets; use the adapter deployment relay instead" >&2
            return 1
        fi
        lab_exec_detached node_wan sh -c "$(lab_binary latchet-relay) run --server-key '$LATCHET_LAB_SERVER_KEY' --listen 0.0.0.0:$port --advertise $advertise --key-file /tmp/relay-$id.key $* >$out_log 2>$err_log"
    else
        lab_exec_detached node_wan sh -c "$(lab_binary latchet-relay) run --server-key \$(cat /lab-secrets/server.key) --listen 0.0.0.0:$port --advertise $advertise --key-file /tmp/relay-$id.key $* >$out_log 2>$err_log"
    fi
    lab_wait_for_text node_wan "$out_log" "relay-key:" 30 || return 1
    local key
    key="$(lab_compose exec -T node_wan sh -c "grep '^relay-key: ' $out_log | head -1 | cut -d' ' -f2")"
    if lab_cloud_mode; then
        echo "cloud mode: relay $id is running with the adapter key; the adapter's control plane must add $key to the network map" >&2
    else
        lab_compose exec -T node_wan "$(lab_binary latchet-server)" --data "$LATCHET_LAB_DATA" admin relay add "$id" "$key" --udp "$advertise" --tcp "$advertise" >/dev/null 2>&1
    fi
    LATCHET_LAB_RELAYS="$LATCHET_LAB_RELAYS $id"
}

# Read the last reported path of one peer from a node-wait log.
# Returns a JSON string ("direct", "relay:r1", "relay-tcp:r1") or null.
lab_last_path() {
    local service="$1" file="$2" peer="$3"
    lab_compose exec -T "$service" python3 -c "
import json
last = None
for line in open('$file'):
    line = line.strip()
    if not line.startswith('{'):
        continue
    try:
        row = json.loads(line)
    except ValueError:
        continue
    for entry in row.get('peers', []):
        if entry.get('name') == '$peer':
            last = entry.get('path')
print(json.dumps(last))
" 2>/dev/null | tail -1
}

# Save recent server, relay, and node logs from running lab containers into
# $LAB_WORK_DIR/fail-logs/<scenario>/ when a scenario fails.
lab_collect_fail_logs() { # SCENARIO [SERVICE...]
    local scenario="${1:-unknown}"
    shift || true
    local dest="$LAB_WORK_DIR/fail-logs/$scenario"
    mkdir -p "$dest/containers"
    local -a services=()
    if [ "$#" -gt 0 ]; then
        services=("$@")
    else
        local svc
        while IFS= read -r svc; do
            case "$svc" in
                "" | router_*) continue ;;
                *) services+=("$svc") ;;
            esac
        done < <(lab_compose ps --services --status running 2>/dev/null || true)
    fi
    local service container out_file
    for service in "${services[@]}"; do
        container="$(lab_container "$service")"
        if ! docker inspect -f '{{.State.Running}}' "$container" 2>/dev/null | grep -qx 'true'; then
            continue
        fi
        out_file="$dest/containers/${service}.log"
        docker exec "$container" sh -c '
            find /tmp -maxdepth 3 -type f \( -name "*.log" -o -name "*.out" -o -name "*.err" \) 2>/dev/null \
                | LC_ALL=C sort \
                | while IFS= read -r path; do
                    [ -f "$path" ] || continue
                    printf "=== %s ===\n" "$path"
                    tail -n 1000 "$path" 2>/dev/null || true
                done
        ' >"$out_file" 2>/dev/null || rm -f "$out_file"
        [ -s "$out_file" ] || rm -f "$out_file"
    done
    return 0
}
