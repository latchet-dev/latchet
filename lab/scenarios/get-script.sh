#!/usr/bin/env bash
# Exercise the public node installer, service restarts and ephemeral cleanup.
# Usage: lab/scenarios/get-script.sh
set -euo pipefail
# The lab helper path is resolved relative to this scenario.
# shellcheck source=/dev/null
source "$(dirname "$0")/../lib.sh"

scenario=get-script
step=setup
suffix=$(sed -n 's/^pub const DOMAIN_SUFFIX: &str = "\(.*\)";/\1/p' "$ROOT_DIR/crates/latchet-proto/src/naming.rs")
[ -n "$suffix" ]
alpine="${LATCHET_LAB_PROJECT}-get-alpine"
debian11="${LATCHET_LAB_PROJECT}-get-debian11"
container="${LATCHET_LAB_PROJECT}-get-container"
image=latchet-cli:get-script
work=
fixture=
cleanup() {
    local result=$?
    docker rm -fv "$alpine" "$debian11" "$container" >/dev/null 2>&1 || true
    docker image rm "$image" >/dev/null 2>&1 || true
    lab_compose exec -T systemd systemctl stop latchet.service >/dev/null 2>&1 || true
    lab_compose exec -T systemd pkill -f '[d]evice_login_mock' >/dev/null 2>&1 || true
    lab_compose exec -T node_wan sh -c "pkill -f '[l]atchet up --name tun-peer'" >/dev/null 2>&1 || true
    if [ -n "$fixture" ]; then
        # shellcheck disable=SC2016
        lab_compose exec -T node_wan sh -c '
            if [ -r "$1/http.pid" ]; then kill "$(cat "$1/http.pid")"; fi
            rm -rf "$1/container-state"
        ' sh "$fixture" >/dev/null 2>&1 || true
    fi
    if [ -n "$work" ]; then rm -r -- "$work"; fi
    if [ "$result" -eq 0 ]; then
        lab_result "$scenario" true 'Debian and Alpine install, upgrade, checksums, key handling, restarts, TUN and installer flags passed'
    else
        lab_result "$scenario" false "failed at $step"
    fi
}
trap cleanup EXIT

key() {
    lab_control_key_create "${lock_args[@]}" "$@" |
        python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])'
}

identity() {
    python3 -c 'import json,sys; s=json.load(sys.stdin); assert s["control"]["state"] == "registered"; print(s["node"], s["ip6"])'
}

wait_identity() {
    local state
    for _ in $(seq 1 60); do
        if state=$("$@" 2>/dev/null | identity 2>/dev/null); then
            printf '%s\n' "$state"
            return
        fi
        sleep 1
    done
    return 1
}

# Unlike a leading "!", this stops the scenario under errexit.
not() { if "$@"; then return 1; fi; }

# The installer's outputs, kept so they can be read in full after the run.
record() { # NAME TEXT
    { printf '===== %s =====\n' "$1"; printf '%s\n\n' "$2"; } >> "${INSTALL_OUTPUT_LOG:-$ROOT_DIR/target/install-output.log}"
}

# TEXT has HEADING on a line of its own, then a blank line, then COMMAND
# indented four spaces on its own line with nothing after it, then a blank line
# or the end: a command (or a link) a person can copy as a whole line.
check_block() { # TEXT HEADING COMMAND
    python3 -c '
import sys
lines = sys.argv[1].splitlines()
heading, command = sys.argv[2], "    " + sys.argv[3]
for i, line in enumerate(lines):
    if line == heading:
        assert i + 2 < len(lines) and lines[i + 1] == "" and lines[i + 2] == command, lines[i:i + 3]
        assert i + 3 == len(lines) or lines[i + 3] == "", lines[i:i + 4]
        sys.exit(0)
sys.exit("missing paragraph: " + heading)
' "$1" "$2" "$3"
}

check_secret() {
    local key_value=$1 text=$2
    if grep -Fqf <(printf '%s\n' "$key_value") <<<"$text"; then
        echo 'The join key appeared in installer output or process arguments.' >&2
        return 1
    fi
}

# The stand-in login server's answer depends on its mode, so a previous one must be
# gone, port included, before the next starts; otherwise the old one keeps answering.
stop_login_mock() {
    lab_compose exec -T systemd pkill -f '[d]evice_login_mock' || true
    lab_compose exec -T systemd sh -c 'for _ in $(seq 1 30); do pgrep -f "[d]evice_login_mock" >/dev/null || exit 0; sleep 0.2; done; exit 1'
}

start_login_mock() {
    stop_login_mock
    lab_exec_detached systemd sh -c 'exec python3 /lab/device_login_mock.py 127.0.0.1 7400 "$1" get-login "$2" >/tmp/login-mock.log 2>&1' sh "$fixture/login.key" "$1"
    lab_compose exec -T systemd sh -c 'for _ in $(seq 1 30); do curl -s -o /dev/null http://127.0.0.1:7400/ && exit 0; sleep 0.5; done; exit 1'
}

# On a failed sign-in step, show what the installer, the mock and the service said.
login_diagnostics() {
    printf '%s\n' "$1" >&2
    lab_compose exec -T systemd cat /tmp/login-mock.log >&2 || true
    lab_compose exec -T systemd journalctl -u latchet --no-pager -n 40 >&2 || true
    lab_compose exec -T node_wan tail -n 40 /tmp/server.log >&2 || true
}

lab_reset
lab_systemd_boot
lab_network_init
lab_server_start
mapfile -t lock_args < <(lab_lock_args)
wan_base="http://$LATCHET_LAB_WAN_IP:8088"
binary=$(lab_binary latchet)
server=$(lab_binary latchet-server)

remove_node() {
    local name=$1 nodes
    nodes=$(lab_compose exec -T node_wan "$server" --json --data "$LATCHET_LAB_DATA" admin node list 2>/dev/null) || return 0
    if python3 -c 'import json,sys; assert any(n["name"] == sys.argv[1] for n in json.load(sys.stdin)["nodes"])' "$name" <<<"$nodes" 2>/dev/null; then
        lab_compose exec -T node_wan "$server" --data "$LATCHET_LAB_DATA" admin node remove "$name" >/dev/null
    fi
}

step='release-fixture'
# The same staging command used to prepare local download artifacts. The lab
# mounts the prebuilt glibc binary under /latchet-target in each node container;
# the static musl binary comes from the host build directory.
musl_binary="$ROOT_DIR/target/x86_64-unknown-linux-musl/release/latchet"
[ -x "$musl_binary" ] || bash "$LAB_DIR/build-binaries.sh" musl >&2
work=$(mktemp -d "$LAB_SECRETS_DIR/get-script.XXXXXXXX")
chmod 0755 "$work"
fixture="/lab-secrets/${work##*/}"
mkdir -p "$work/http/real" "$work/http/bad" "$work/http/badsig" "$work/image"
lab_compose exec -T node_wan cp "$binary" "$fixture/image/latchet"
lab_compose exec -T node_wan chmod 0755 "$fixture/image/latchet"
cp "$musl_binary" "$work/image/latchet-musl"
chmod 0755 "$work/image/latchet-musl"
# The signing fixture key is unique to this run and stays outside both served roots.
docker run --rm --name "${LATCHET_LAB_PROJECT}-get-stage" \
    -v "$ROOT_DIR:/src:ro" -v "$work:/fixture" -w /src \
    -e INSTALLER_DIST=/fixture/http/real "$LATCHET_LAB_IMAGE" bash -ec '
        scripts/build-release.sh --stage-installer x86_64-unknown-linux-gnu /fixture/image/latchet
        scripts/build-release.sh --stage-installer x86_64-unknown-linux-musl /fixture/image/latchet-musl
        ssh-keygen -q -t ed25519 -N "" -f /fixture/lab.key
        printf "release@latchet.dev namespaces=\"latchet-release\" %s\n" "$(cut -d" " -f1,2 /fixture/lab.key.pub)" > /fixture/lab.signers
        SIGN_KEY=/fixture/lab.key SIGN_PUBLIC_KEY=/fixture/lab.signers \
            scripts/build-release.sh --finalize-installer
        cp /fixture/http/real/* /fixture/http/bad/
        printf x >> /fixture/http/bad/latchet-linux-amd64.tar.gz
        printf x >> /fixture/http/bad/latchet-linux-amd64-musl.tar.gz
        cp /fixture/http/real/* /fixture/http/badsig/
        # Change the first digit of the first checksum to a different one: the
        # hash starts with 0 in one run of sixteen, and writing 0 over it would
        # leave the list as signed.
        sed -i "1{s/^0/1/;t;s/^./0/}" /fixture/http/badsig/SHA256SUMS
        if cmp -s /fixture/http/real/SHA256SUMS /fixture/http/badsig/SHA256SUMS; then exit 1; fi
        chmod 0644 /fixture/http/real/* /fixture/http/bad/* /fixture/http/badsig/*
    ' >/dev/null
# shellcheck disable=SC2016
lab_exec_detached node_wan sh -c '
    printf "%s\n" "$$" > "$1/http.pid"
    exec python3 -m http.server 8088 --bind "$2" --directory "$1/http"
' sh "$fixture" "$LATCHET_LAB_WAN_IP"
lab_compose exec -T node_wan curl --retry 10 --retry-connrefused --retry-delay 1 -fsS "$wan_base/real/get.sh" -o /dev/null

step='debian-install'
# Read a key from stdin, then fetch the installer on its own stdin.
# shellcheck disable=SC2016
install_cmd='IFS= read -r LATCHET_JOIN; export LATCHET_JOIN; export LATCHET_DOWNLOAD_BASE="$1"; shift; curl -fsSL "$LATCHET_DOWNLOAD_BASE/get.sh" | sh -s -- "$@"'
# A changed checksum list under the old signature must fail the signature check
# before anything is unpacked.
if printf '\n' | lab_compose exec -T systemd sh -c "$install_cmd" sh "$wan_base/badsig" --name get-badsig >"$work/badsig.log" 2>&1; then
    echo 'The installer accepted a checksum list the signature does not cover.' >&2
    cat "$work/badsig.log" >&2
    exit 1
fi
if ! grep -q 'release signature did not match' "$work/badsig.log"; then
    echo 'The installer rejected the changed checksum list for another reason:' >&2
    cat "$work/badsig.log" >&2
    exit 1
fi
record 'A checksum list the signature does not cover' "$(cat "$work/badsig.log")"
lab_compose exec -T systemd test ! -e /usr/local/bin/latchet
result=0
output=$(printf 'not-a-key\n' | lab_compose exec -T systemd sh -c "$install_cmd" sh "$wan_base/real" 2>&1) || result=$?
[ "$result" -ne 0 ]
record 'A join key that is not a key' "$output"
result=0
output=$(printf '\n' | lab_compose exec -T systemd sh -c "$install_cmd" sh "$wan_base/real" --bogus 2>&1) || result=$?
[ "$result" -ne 0 ]
record 'An unknown option' "$output"
debian_key=$(key)
output=$(printf '%s\n' "$debian_key" | lab_compose exec -T systemd sh -c "$install_cmd" sh "$wan_base/real" --name get-debian --router --no-tun 2>&1)
check_secret "$debian_key" "$output"
# Which libc archive was chosen is not the user's business.
not grep -Fq 'Using the' <<<"$output"
grep -Eq '^Installed Latchet [0-9][^ ]*\.$' <<<"$output"
# ssh-keygen is present here, so the signature was checked and no fallback notice appears.
not grep -Fq 'Verified SHA-256 only' <<<"$output"
not grep -Fq 'is not on your PATH' <<<"$output"
check_block "$output" 'Reach a port on another node, then open http://localhost:8080:' 'latchet forward add 8080 NODE:8080'
check_block "$output" 'The node starts at boot. To stop it:' 'systemctl disable --now latchet.service'
grep -Eq '^Connected as get-debian\.$' <<<"$output"
record 'Debian with systemd, system service, join key' "$output"
[ "$(lab_compose exec -T systemd sha256sum /usr/local/bin/latchet | cut -d' ' -f1)" = "$(sha256sum "$work/image/latchet" | cut -d' ' -f1)" ]
check_secret "$debian_key" "$(lab_compose exec -T systemd ps ax -o args=)"
check_secret "$debian_key" "$(lab_compose exec -T systemd journalctl -u latchet --no-pager)"
lab_compose exec -T systemd test ! -e /etc/latchet/join.env
system_status=(lab_compose exec -T systemd /usr/local/bin/latchet status --json --state-dir /var/lib/latchet)
before=$(wait_identity "${system_status[@]}")

system_pid() { lab_compose exec -T systemd systemctl show -p MainPID --value latchet; }
system_unit=/etc/systemd/system/latchet.service.d/installer.conf
system_setting() { # NAME: what the running node reports (True, False, an address or None)
    "${system_status[@]}" | python3 -c 'import json, sys; print((json.load(sys.stdin).get("settings") or {}).get(sys.argv[1]))' "$1"
}
# The installer's options become settings of the node; the service only ever
# runs the plain start command.
check_plain_unit() {
    lab_compose exec -T systemd grep -Fxq 'ExecStart=/usr/local/bin/latchet up --state-dir /var/lib/latchet --json' "$system_unit"
    # The daemon tells the script's unit apart by this line.
    lab_compose exec -T systemd grep -q '^# Written by the Latchet install script' "$system_unit"
    # Readable like the unit it amends, so `systemctl cat` works without root.
    [ "$(lab_compose exec -T systemd stat -c %a "$system_unit" | tr -d '\r')" = 644 ]
}
check_system_router() {
    [ "$(system_pid)" -gt 0 ]
    wait_identity "${system_status[@]}" >/dev/null
    [ "$(system_setting router)" = True ]
    check_plain_unit
}
check_system_router

step='systemctl-restart'
lab_compose exec -T systemd systemctl restart latchet
[ "$(wait_identity "${system_status[@]}")" = "$before" ]
check_system_router

step='debian-upgrade'
# Same version first, then an older one (a stand-in binary that only reports its version).
output=$(printf '\n' | lab_compose exec -T systemd sh -c "$install_cmd" sh "$wan_base/real" 2>&1)
record 'Debian with systemd, run again with the same version' "$output"
grep -Eq '^Latchet [0-9][^ ]* is already installed\.$' <<<"$output"
lab_compose exec -T systemd sh -c 'printf "#!/bin/sh\necho \"latchet 0.0.1 (stand-in)\"\n" > /usr/local/bin/latchet.stub && chmod 0755 /usr/local/bin/latchet.stub && mv -f /usr/local/bin/latchet.stub /usr/local/bin/latchet'
output=$(printf '\n' | lab_compose exec -T systemd sh -c "$install_cmd" sh "$wan_base/real" 2>&1)
record 'Debian with systemd, upgrade from an older version' "$output"
grep -Eq '^Upgraded Latchet from 0\.0\.1 to [0-9][^ ]*\.$' <<<"$output"
grep -Eq '^Connected as get-debian\.$' <<<"$output"
not grep -Eq '^(Kept|Turned off) ' <<<"$output"
[ "$(wait_identity "${system_status[@]}")" = "$before" ]
check_system_router

step='debian-rejoin-rejected'
replacement_key=$(key)
old_pid=$(system_pid)
result=0
output=$(printf '%s\n' "$replacement_key" | lab_compose exec -T systemd sh -c "$install_cmd" sh "$wan_base/real" --name get-rejoined 2>&1) || result=$?
[ "$result" -ne 0 ]
check_secret "$replacement_key" "$output"
grep -Fxq 'This machine is already the node get-debian.' <<<"$output"
check_block "$output" 'To rejoin with a new key, run this first:' 'sudo latchet logout --state-dir /var/lib/latchet'
record 'Debian with systemd, a key given to a machine that already is a node' "$output"
[ "$(wait_identity "${system_status[@]}")" = "$before" ]
[ "$(system_pid)" = "$old_pid" ]
check_system_router
lab_compose exec -T systemd test ! -e /etc/latchet/join.env

step='debian-rejoin-after-logout'
lab_compose exec -T systemd /usr/local/bin/latchet logout --state-dir /var/lib/latchet
for _ in $(seq 1 30); do
    [ "$(system_pid)" != 0 ] || break
    sleep 1
done
[ "$(system_pid)" = 0 ]
lab_compose exec -T systemd test ! -e /var/lib/latchet/state.json
output=$(printf '%s\n' "$replacement_key" | lab_compose exec -T systemd sh -c "$install_cmd" sh "$wan_base/real" --name get-rejoined 2>&1)
check_secret "$replacement_key" "$output"
[ "$(wait_identity "${system_status[@]}")" != "$before" ]
"${system_status[@]}" | python3 -c 'import json,sys; assert json.load(sys.stdin)["name"] == "get-rejoined"'

step='debian-logout-without-daemon'
current=$(wait_identity "${system_status[@]}")
lab_compose exec -T systemd systemctl stop latchet.service
for _ in $(seq 1 30); do
    [ "$(system_pid)" != 0 ] || break
    sleep 1
done
[ "$(system_pid)" = 0 ]
lab_compose exec -T systemd /usr/local/bin/latchet logout --state-dir /var/lib/latchet
lab_compose exec -T systemd test ! -e /var/lib/latchet/state.json
lab_compose exec -T systemd test ! -e /var/lib/latchet/node.key
# A permanent node's record outlives a logout and keeps its name; remove it so
# the rejoin can assert the same name is assigned again.
remove_node get-rejoined
step_key=$(key)
output=$(printf '%s\n' "$step_key" | lab_compose exec -T systemd sh -c "$install_cmd" sh "$wan_base/real" --name get-rejoined 2>&1)
check_secret "$step_key" "$output"
[ "$(wait_identity "${system_status[@]}")" != "$current" ]
"${system_status[@]}" | python3 -c 'import json,sys; assert json.load(sys.stdin)["name"] == "get-rejoined"'

step='debian-logout-after-server-removal'
current=$(wait_identity "${system_status[@]}")
remove_node get-rejoined
lab_compose exec -T systemd /usr/local/bin/latchet logout --state-dir /var/lib/latchet
lab_compose exec -T systemd test ! -e /var/lib/latchet/state.json
lab_compose exec -T systemd test ! -e /var/lib/latchet/node.key
step_key=$(key)
output=$(printf '%s\n' "$step_key" | lab_compose exec -T systemd sh -c "$install_cmd" sh "$wan_base/real" --name get-rejoined 2>&1)
check_secret "$step_key" "$output"
[ "$(wait_identity "${system_status[@]}")" != "$current" ]
"${system_status[@]}" | python3 -c 'import json,sys; assert json.load(sys.stdin)["name"] == "get-rejoined"'
step='debian-default-name'
# The control server allows 10 registrations per minute per address and the
# steps above restart this node many times; let the window drain first.
sleep 60
# The one-line command has no --name: a service-managed daemon must still take
# the machine's name, not "unknown".
current=$(wait_identity "${system_status[@]}")
remove_node get-rejoined
lab_compose exec -T systemd /usr/local/bin/latchet logout --state-dir /var/lib/latchet
step_key=$(key)
output=$(printf '%s\n' "$step_key" | lab_compose exec -T systemd sh -c "$install_cmd" sh "$wan_base/real" 2>&1)
check_secret "$step_key" "$output"
[ "$(wait_identity "${system_status[@]}")" != "$current" ]
machine=$(lab_compose exec -T systemd hostname | tr -d '\r' | tr 'A-Z' 'a-z')
"${system_status[@]}" | python3 -c 'import json,sys; name = json.load(sys.stdin)["name"]; assert name == sys.argv[1], (name, sys.argv[1])' "$machine"

step='debian-login-denied'
# No key: the installer signs in through the device login. The stand-in server
# runs inside the container, because plain http is only accepted on loopback.
# shellcheck disable=SC2016
login_cmd='base=$1; server=$2; shift 2; export LATCHET_DOWNLOAD_BASE="$base" LATCHET_LOGIN_SERVER="$server"; curl -fsSL "$base/get.sh" | sh -s -- "$@"'
current=$(wait_identity "${system_status[@]}")
lab_compose exec -T systemd /usr/local/bin/latchet logout --state-dir /var/lib/latchet
lab_compose exec -T systemd test ! -e /var/lib/latchet/state.json
login_key=$(key)
printf '%s\n' "$login_key" > "$work/login.key"
chmod 0644 "$work/login.key"
start_login_mock deny
result=0
output=$(lab_compose exec -T systemd sh -c "$login_cmd" sh "$wan_base/real" http://127.0.0.1:7400 </dev/null 2>&1) || result=$?
[ "$result" -ne 0 ]
check_secret "$login_key" "$output"
grep -Fxq 'Your code: BCDF-GHJK' <<<"$output"
check_block "$output" 'Open this link to sign in:' 'http://127.0.0.1:7400/device?code=BCDF-GHJK'
grep -Fq 'refused in the browser' <<<"$output"
grep -Fq 'Sign-in did not finish' <<<"$output"
record 'Debian with systemd, account login refused in the browser' "$output"
lab_compose exec -T systemd test ! -e /var/lib/latchet/state.json
lab_compose exec -T systemd test ! -e /etc/latchet/join.env
stop_login_mock

step='debian-login-approved'
# The control server accepts 10 registration attempts per source address per minute, and
# the steps above restart this one container many times. On a fast host the node registered
# inside that budget; on a slower or busier one the first start was refused for up to 30
# seconds and the service gave up. Let the window drain before this step registers again.
sleep 60
start_login_mock approve
# The panel's install command carries --network; the sign-in request must carry it too.
network_id=3f2b8c1e-9d4a-4c6e-8f10-2a7b5d9e0c11
lab_compose exec -T systemd rm -f /tmp/login-mock.network /tmp/login-mock.kind
result=0
output=$(lab_compose exec -T systemd sh -c "$login_cmd" sh "$wan_base/real" http://127.0.0.1:7400 --network "$network_id" </dev/null 2>&1) || result=$?
check_secret "$login_key" "$output"
if [ "$result" -ne 0 ]; then login_diagnostics "$output"; exit 1; fi
check_secret "$login_key" "$(lab_compose exec -T systemd ps ax -o args=)"
check_secret "$login_key" "$(lab_compose exec -T systemd journalctl -u latchet --no-pager)"
[ "$(lab_compose exec -T systemd cat /tmp/login-mock.network)" = "$network_id" ]
lab_compose exec -T systemd test ! -e /tmp/login-mock.kind
grep -Fxq 'Your code: BCDF-GHJK' <<<"$output"
grep -Fxq 'Waiting for you to confirm in the browser...' <<<"$output"
check_block "$output" 'Open this link to sign in:' 'http://127.0.0.1:7400/device?code=BCDF-GHJK'
grep -Eq '^Connected to .+ as get-login(-[0-9]+)?\.$' <<<"$output"
# A name still held by an earlier node is given out with a suffix, and the installer says so.
if grep -Fq ' as get-login-2.' <<<"$output"; then
    grep -Fxq 'The name get-login was taken, so this node got get-login-2.' <<<"$output"
fi
not grep -Fq 'Confirmed. Joining' <<<"$output"
record 'Debian with systemd, system service, account login' "$output"
[ "$(wait_identity "${system_status[@]}")" != "$current" ]
"${system_status[@]}" | python3 -c 'import json,sys; assert json.load(sys.stdin)["name"] == "get-login"'
lab_compose exec -T systemd test ! -e /etc/latchet/join.env
stop_login_mock
# The service, not the installer's shell, now owns the node: it survives a restart.
lab_compose exec -T systemd systemctl restart latchet
wait_identity "${system_status[@]}" >/dev/null

step='alpine-checksum'
wan_network="${LATCHET_LAB_PROJECT}_wan"
docker run -d --name "$alpine" --network "$wan_network" "$(lab_registry_prefix)alpine:3.22" sleep infinity >/dev/null
docker exec "$alpine" apk add --no-cache curl >/dev/null
if printf '\n' | docker exec -i "$alpine" sh -c "$install_cmd" sh "$wan_base/bad" >"$work/corrupt.log" 2>&1; then
    echo 'The installer accepted a changed archive.' >&2
    exit 1
fi
grep -q 'archive checksum did not match' "$work/corrupt.log"
record 'A changed archive' "$(cat "$work/corrupt.log")"
docker exec "$alpine" test ! -e /usr/local/bin/latchet

step='alpine-install'
alpine_key=$(key)
output=$(printf '%s\n' "$alpine_key" | docker exec -i "$alpine" sh -c "$install_cmd" sh "$wan_base/real" --no-tun --name get-alpine 2>&1)
check_secret "$alpine_key" "$output"
# Alpine has no glibc, so the static musl archive is the one installed.
not grep -Fq 'Using the' <<<"$output"
record 'Alpine without systemd, system install run as root, join key' "$output"
[ "$(docker exec "$alpine" sha256sum /usr/local/bin/latchet | cut -d' ' -f1)" = "$(sha256sum "$work/image/latchet-musl" | cut -d' ' -f1)" ]
check_secret "$alpine_key" "$(docker exec "$alpine" ps -o args)"
alpine_status=(docker exec "$alpine" /usr/local/bin/latchet status --json --state-dir /var/lib/latchet)
before=$(wait_identity "${alpine_status[@]}")
step='alpine-upgrade'
output=$(printf '\n' | docker exec -i "$alpine" sh -c "$install_cmd" sh "$wan_base/real" 2>&1)
record 'Alpine without systemd, upgrade (run again with no key)' "$output"
grep -Eq '^Connected as get-alpine\.$' <<<"$output"
[ "$(wait_identity "${alpine_status[@]}")" = "$before" ]

step='non-root-user'
docker exec "$alpine" adduser -D installer
user_key=$(key)
output=$(printf '%s\n' "$user_key" | docker exec -i -u installer -e HOME=/home/installer -e SHELL=/bin/zsh "$alpine" sh -c "$install_cmd" sh "$wan_base/real" --user --name get-user 2>&1)
check_secret "$user_key" "$output"
# The container PATH lacks ~/.local/bin: the installer gives the line for the
# login shell and uses the full path in the next step.
# shellcheck disable=SC2088
check_block "$output" '~/.local/bin is not on your PATH (the installer does not edit your shell profile). To run latchet by name, run this and open a new terminal:' "echo 'export PATH=\"\$HOME/.local/bin:\$PATH\"' >> ~/.zshrc"
check_block "$output" 'Reach a port on another node, then open http://localhost:8080:' '/home/installer/.local/bin/latchet forward add 8080 NODE:8080'
# Alpine has no systemd, so the node runs in the background and the installer
# says it will not come back after a reboot.
check_block "$output" 'This node runs in the background and will not start again after a reboot. To stop it:' '/home/installer/.local/bin/latchet --state-dir /home/installer/.latchet down'
record 'Alpine without systemd, --user, join key, ~/.local/bin not on PATH' "$output"
user_cli=(docker exec -u installer -e HOME=/home/installer "$alpine" /home/installer/.local/bin/latchet)
wait_identity "${user_cli[@]}" status --json >/dev/null
"${user_cli[@]}" status --json | python3 -c '
import json, sys
doc = json.load(sys.stdin)
assert doc["control"]["state"] == "registered", doc
assert doc["ready"] is True, doc
assert doc["state_dir"] == "/home/installer/.latchet", doc
'
docker exec -u installer "$alpine" test -f /home/installer/.latchet/node.key
"${user_cli[@]}" down

step='tun-user-rejected'
# TUN needs root: the combination must fail at once, before any download.
result=0
output=$(printf '\n' | docker exec -i -u installer -e HOME=/home/installer "$alpine" sh -c "$install_cmd" sh "$wan_base/real" --tun --user 2>&1) || result=$?
[ "$result" -ne 0 ]
[ "$output" = 'TUN needs root. Drop --user to install system-wide.' ]

step=ephemeral
ephemeral_key=$(key --ephemeral)
# This run has ~/.local/bin on the PATH already, so there is no PATH hint and
# the next step names the command plainly.
alpine_path=$(docker exec "$alpine" sh -c 'printf %s "$PATH"')
output=$(printf '%s\n' "$ephemeral_key" | docker exec -i -u installer -e HOME=/home/installer -e "PATH=/home/installer/.local/bin:$alpine_path" "$alpine" sh -c "$install_cmd" sh "$wan_base/real" --user --ephemeral --name get-ephemeral 2>&1)
check_secret "$ephemeral_key" "$output"
not grep -Fq 'is not on your PATH' <<<"$output"
runtime=$(sed -n 's/^    .* --state-dir \([^ ]*\) down$/\1/p' <<<"$output")
[ -n "$runtime" ]
# An ephemeral node keeps its state in a temporary directory, so the hints name it.
check_block "$output" 'Reach a port on another node, then open http://localhost:8080:' "latchet forward add 8080 NODE:8080 --state-dir $runtime"
record 'Alpine without systemd, --user --ephemeral, join key' "$output"
docker exec "$alpine" test ! -e "$runtime/node.key"
docker exec "$alpine" test ! -e "$runtime/state.json"
list_nodes() {
    lab_compose exec -T node_wan "$server" --json --data "$LATCHET_LAB_DATA" admin node list
}
if ! lab_cloud_mode; then
    list_nodes | python3 -c 'import json,sys; assert any(n["name"]=="get-ephemeral" and n["ephemeral"] for n in json.load(sys.stdin)["nodes"])'
fi
docker exec -u installer "$alpine" /home/installer/.local/bin/latchet --state-dir "$runtime" down
if ! lab_cloud_mode; then
    for _ in $(seq 1 10); do
        nodes=$(list_nodes)
        if python3 -c 'import json,sys; assert all(n["name"]!="get-ephemeral" for n in json.load(sys.stdin)["nodes"])' <<<"$nodes" 2>/dev/null; then
            break
        fi
        sleep 1
    done
    python3 -c 'import json,sys; assert all(n["name"]!="get-ephemeral" for n in json.load(sys.stdin)["nodes"])' <<<"$nodes"
fi

step='glibc-floor'
# The glibc build is linked on Debian 11, so it must start and join on the
# oldest glibc the installer accepts (2.31).
docker run -d --name "$debian11" --network "$wan_network" "$(lab_registry_prefix)debian:11" sleep infinity >/dev/null
docker cp "$work/image/latchet" "$debian11:/usr/local/bin/latchet"
floor_key=$(key --ephemeral)
printf '%s\n' "$floor_key" | docker exec -i "$debian11" sh -c '
    IFS= read -r LATCHET_JOIN
    export LATCHET_JOIN
    nohup latchet up --state-dir /tmp/node --name get-debian11 --ephemeral </dev/null >/tmp/node.log 2>&1 &
'
wait_identity docker exec "$debian11" latchet status --json --state-dir /tmp/node >/dev/null
docker exec "$debian11" sh -c 'getconf GNU_LIBC_VERSION' | grep -Fq 'glibc 2.31'
docker exec "$debian11" latchet down --state-dir /tmp/node

step='container-restart'
# Provision the image with a one-time stdin key delivered via a private file.
# The container starts the packaged default command without a key on restart.
docker build -q -t "$image" -f "$ROOT_DIR/packaging/docker/cli.Dockerfile" "$work/image" >/dev/null
key_file="$work/container.join"
(umask 077; key > "$key_file")
chmod 0400 "$key_file"
# Root owns this short-lived mount; hand it to the CLI image's fixed UID.
mkdir -p "$work/container-state"
chmod 0700 "$work/container-state"
lab_compose exec -T node_wan chown 10001:10001 "$fixture/container.join" "$fixture/container-state"
# Bind-mount /var/lib/latchet into the throwaway work directory so the image's
# VOLUME directive never creates an anonymous volume while state still survives
# docker restart below.
docker run -d --name "$container" --network "$wan_network" \
    --mount "type=bind,src=$work,dst=/bootstrap" \
    --mount "type=bind,src=$work/container-state,dst=/var/lib/latchet" \
    --entrypoint /bin/sh "$image" -c '
        if [ ! -f /var/lib/latchet/state.json ]; then
            LATCHET_JOIN=$(cat /bootstrap/container.join)
            export LATCHET_JOIN
        fi
        exec /usr/local/bin/latchet "$@"
    ' sh up --state-dir /var/lib/latchet >/dev/null
container_status=(docker exec "$container" /usr/local/bin/latchet status --json --state-dir /var/lib/latchet)
before=$(wait_identity "${container_status[@]}")
rm -f -- "$key_file"
docker restart -t 30 "$container" >/dev/null
[ "$(wait_identity "${container_status[@]}")" = "$before" ]

step='container-non-root-auto-discover'
# The published image runs the daemon as a non-root user, and the documented
# `docker exec <name> latchet status` names no state directory: it must find the
# system directory at /var/lib/latchet on its own.
[ "$(docker exec "$container" id -u)" != 0 ]
docker exec "$container" latchet status --json | python3 -c '
import json, sys
doc = json.load(sys.stdin)
assert doc["state_dir"] == "/var/lib/latchet", doc
assert doc["control"]["state"] == "registered", doc
assert doc["ready"] is True, doc
'
# The human line says the same word the JSON does.
docker exec "$container" latchet status | grep -Fx 'control  registered' >/dev/null
# Another user that cannot open the socket is told what to do, never given a
# throwaway node and never escalated.
denied=$(docker exec -u 12345 "$container" latchet status --json 2>&1 || true)
python3 -c '
import json, sys
doc = json.loads(sys.argv[1])
assert doc["code"] == "permission_denied", doc
assert "owner of the state directory" in doc["hint"], doc
assert "service account" in doc["hint"], doc
' "$denied"

step='debian-auto-discover-system-daemon'
# Root running client commands without --state-dir must auto-discover the
# system service at /var/lib/latchet (status, expose, services, doctor).
auto_status=$(lab_compose exec -T systemd /usr/local/bin/latchet status --json)
printf '%s' "$auto_status" | python3 -c '
import json, sys
doc = json.load(sys.stdin)
assert doc["control"]["state"] == "registered", doc
assert doc["state_dir"] == "/var/lib/latchet", doc
'
auto_doctor=$(lab_compose exec -T systemd /usr/local/bin/latchet doctor --json)
printf '%s' "$auto_doctor" | python3 -c '
import json, sys
doc = json.load(sys.stdin)
assert doc["mode"] == "daemon", doc
assert doc["ok"] is True, doc
assert not doc.get("temporary_node"), doc
'
auto_expose=$(lab_compose exec -T systemd /usr/local/bin/latchet expose add 18089 --target 127.0.0.1:18089 --json)
printf '%s' "$auto_expose" | python3 -c '
import json, sys
doc = json.load(sys.stdin)
assert doc["overlay_port"] == 18089, doc
assert doc["local"] == "127.0.0.1:18089", doc
'
auto_services=$(lab_compose exec -T systemd /usr/local/bin/latchet services --json)
printf '%s' "$auto_services" | python3 -c '
import json, sys
doc = json.load(sys.stdin)
assert any(item["port"] == 18089 for item in doc["published"]), doc
'
# Without TUN or the gateway, the service holds no capabilities.
default_pid=$(system_pid)
default_capbnd=$(lab_compose exec -T systemd awk '/^CapBnd:/{print $2}' "/proc/$default_pid/status" | tr -d '\r')
default_capeff=$(lab_compose exec -T systemd awk '/^CapEff:/{print $2}' "/proc/$default_pid/status" | tr -d '\r')
[ "$default_capbnd" = "0000000000000000" ]
[ "$default_capeff" = "0000000000000000" ]
# When the installed system service is stopped, `latchet doctor` without
# --state-dir must report not_running + systemctl hint instead of quietly
# diagnosing a throwaway node.
lab_compose exec -T systemd systemctl stop latchet.service
stopped_doc=$(lab_compose exec -T systemd /usr/local/bin/latchet doctor --json 2>&1 || true)
printf '%s' "$stopped_doc" | python3 -c '
import json, sys
doc = json.load(sys.stdin)
assert doc["code"] == "not_running", doc
assert "/var/lib/latchet" in doc["message"], doc
assert "systemctl start latchet" in doc["hint"], doc
'
lab_compose exec -T systemd systemctl start latchet.service
wait_identity "${system_status[@]}" >/dev/null
# Explicit --state-dir pointing at an empty directory must NOT fall back to /var/lib/latchet.
explicit_out=$(lab_compose exec -T systemd /usr/local/bin/latchet status --json --state-dir /tmp/latchet-empty-check 2>&1 || true)
printf '%s' "$explicit_out" | python3 -c '
import json, sys
doc = json.load(sys.stdin)
assert doc["code"] == "not_running", doc
assert "/tmp/latchet-empty-check" in doc["message"], doc
'
# Non-root user without a user daemon gets a direct permission_denied + sudo hint
# when /var/lib/latchet is root-owned (for both status and doctor).
denied_out=$(docker exec -u installer -e HOME=/home/installer "$alpine" /usr/local/bin/latchet status --json 2>&1 || true)
printf '%s' "$denied_out" | python3 -c '
import json, sys
doc = json.load(sys.stdin)
assert doc["code"] == "permission_denied", doc
assert "sudo" in doc["hint"], doc
'
denied_doc=$(docker exec -u installer -e HOME=/home/installer "$alpine" /usr/local/bin/latchet doctor --json 2>&1 || true)
printf '%s' "$denied_doc" | python3 -c '
import json, sys
doc = json.load(sys.stdin)
assert doc["code"] == "permission_denied", doc
assert "sudo" in doc["hint"], doc
'

step='debian-gateway-low-port'
# Opt-in --gateway turns the gateway setting on and grants strictly
# CAP_NET_BIND_SERVICE (0x400) so a gateway ingress can bind port 443.
printf '\n' | lab_compose exec -T systemd sh -c "$install_cmd" sh "$wan_base/real" --gateway >/dev/null
wait_identity "${system_status[@]}" >/dev/null
gw_pid=$(system_pid)
[ "$(system_setting gateway)" = True ]
check_plain_unit
gw_capbnd=$(lab_compose exec -T systemd awk '/^CapBnd:/{print $2}' "/proc/$gw_pid/status" | tr -d '\r')
gw_capeff=$(lab_compose exec -T systemd awk '/^CapEff:/{print $2}' "/proc/$gw_pid/status" | tr -d '\r')
[ "$gw_capbnd" = "0000000000000400" ]
[ "$gw_capeff" = "0000000000000400" ]
if ! lab_cloud_mode && [ "${LAB_LOCKED:-0}" != "1" ]; then
    gw_name=$(lab_compose exec -T systemd /usr/local/bin/latchet status --json | python3 -c 'import json,sys; print(json.load(sys.stdin)["name"])')
    lab_compose exec -T node_wan "$server" --data "$LATCHET_LAB_DATA" admin node tags "$gw_name" --add gateway >/dev/null
    printf '{"rules":[{"src":["*"],"dst":["*"],"ports":["*"]}],"tests":[],"endpoints":[{"name":"gw8443","gateway":"node:%s","listen":"tcp:8443","target":"node:get-alpine","port":"tcp:18089","allow_cidrs":["0.0.0.0/0"]}]}\n' "$gw_name" > "$work/gw-policy.json"
    gw_pid_prop=$(lab_compose exec -T node_wan "$server" --json --data "$LATCHET_LAB_DATA" admin policy propose "$fixture/gw-policy.json" | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
    lab_embedded_policy_apply "$server" "$LATCHET_LAB_DATA" "$gw_pid_prop" "${lock_args[@]}" >/dev/null
    bound_8443=false
    for _ in $(seq 1 30); do
        if lab_compose exec -T systemd awk 'NR>1 && $4 == "0A" && $2 ~ /:20FB$/ {found=1} END{exit !found}' /proc/net/tcp 2>/dev/null; then
            bound_8443=true
            break
        fi
        sleep 0.5
    done
    [ "$bound_8443" = true ]
fi

step='debian-no-tun'
# Reinstalls preserve the original --no-tun choice.
not lab_check systemd ip link show latchet0
not lab_compose exec -T systemd grep -Fq -e '--tun' -e 'net/tun' -e '/etc/hosts' /etc/systemd/system/latchet.service.d/installer.conf

step='debian-tun'
# --tun: the system service gets the device, DNS and the two things the sandbox
# must allow for them. Another node answers a ping by name from this machine.
tun_unit=/etc/systemd/system/latchet.service.d/installer.conf
tun_peer_key=$(key)
printf '%s\n' "$tun_peer_key" > "$work/peer.join"
# shellcheck disable=SC2016
lab_exec_detached node_wan sh -c 'LATCHET_JOIN=$(cat "$1/peer.join") exec "$2" up --name tun-peer --state-dir /tmp/tun-peer >/tmp/tun-peer.log 2>&1' sh "$fixture" "$binary"
wait_identity lab_compose exec -T node_wan "$binary" status --json --state-dir /tmp/tun-peer >/dev/null
rm -f -- "$work/peer.join"

check_tun_install() {
    local pid capbnd ok=false
    check_plain_unit
    lab_compose exec -T systemd grep -Eq '^AmbientCapabilities=.*CAP_NET_ADMIN' "$tun_unit"
    lab_compose exec -T systemd grep -Eq '^CapabilityBoundingSet=.*CAP_NET_ADMIN' "$tun_unit"
    lab_compose exec -T systemd grep -Fxq 'DeviceAllow=/dev/net/tun rw' "$tun_unit"
    wait_identity "${system_status[@]}" >/dev/null
    pid=$(system_pid)
    [ "$(system_setting tun)" = True ]
    capbnd=$(lab_compose exec -T systemd awk '/^CapBnd:/{print $2}' "/proc/$pid/status" | tr -d '\r')
    python3 -c 'import sys; assert int(sys.argv[1], 16) & 0x1000, sys.argv[1]' "$capbnd"
    for _ in $(seq 1 30); do
        lab_check systemd ip link show latchet0 && break
        sleep 1
    done
    lab_check systemd ip link show latchet0
    for _ in $(seq 1 30); do
        if lab_compose exec -T systemd ping -c 2 -W 2 "tun-peer.$suffix" >/dev/null 2>&1; then
            ok=true
            break
        fi
        sleep 1
    done
    [ "$ok" = true ] || exit 1
}

# The managed block reached the real /etc/hosts through the unit's sandbox,
# with the peer's name in it.
check_hosts_block() {
    local ok=false
    for _ in $(seq 1 30); do
        if lab_compose exec -T systemd grep -Fq 'managed host names below' /etc/hosts &&
            lab_compose exec -T systemd grep -Fq "tun-peer.$suffix" /etc/hosts; then
            ok=true
            break
        fi
        sleep 1
    done
    [ "$ok" = true ]
}

# First without systemd-resolved: the node names go into /etc/hosts, so the
# installer must let the unit write that file, and no other file under /etc.
# The daemon looks for systemd-resolved's runtime directory, so remove it too.
lab_compose exec -T systemd sh -c 'systemctl mask --now systemd-resolved >/dev/null 2>&1 || true; rm -rf /run/systemd/resolve'
output=$(printf '\n' | lab_compose exec -T systemd sh -c "$install_cmd" sh "$wan_base/real" --tun 2>&1)
# With TUN the next step is plain names, not forward.
check_block "$output" 'Reach other nodes by name, for example:' 'ping NAME'
check_block "$output" 'Publish a port so others can reach it:' 'latchet expose add PORT'
record 'Debian with systemd, --tun' "$output"
not grep -Fq 'latchet forward' <<<"$output"
lab_compose exec -T systemd grep -Fxq 'ReadWritePaths=-/etc/hosts' "$tun_unit"
not lab_compose exec -T systemd grep -Fxq 'ReadWritePaths=/etc' "$tun_unit"
check_tun_install
check_hosts_block

# Then with systemd-resolved: the same, the daemon still names its peers in the
# hosts file and uses resolvectl.
lab_compose exec -T systemd systemctl unmask systemd-resolved
lab_systemd_resolved_up
printf '\n' | lab_compose exec -T systemd sh -c "$install_cmd" sh "$wan_base/real" --tun >/dev/null
lab_compose exec -T systemd grep -Fxq 'ReadWritePaths=-/etc/hosts' "$tun_unit"
not lab_compose exec -T systemd grep -Fxq 'ReadWritePaths=/etc' "$tun_unit"
check_tun_install
check_hosts_block
lab_compose exec -T systemd grep -Fq '"tun":true' /var/lib/latchet/node-config.json

step='debian-tun-stays-on-upgrade'
printf '\n' | lab_compose exec -T systemd sh -c "$install_cmd" sh "$wan_base/real" >/dev/null
lab_compose exec -T systemd grep -Eq '^AmbientCapabilities=.*CAP_NET_ADMIN' "$tun_unit"
check_tun_install

step='debian-tun-unavailable'
lab_exec systemd sh -c 'printf "[Service]\nPrivateDevices=yes\n" > /etc/systemd/system/latchet.service.d/private.conf'
output=$(printf '\n' | lab_compose exec -T systemd sh -c "$install_cmd" sh "$wan_base/real" --tun 2>&1)
lab_exec systemd rm /etc/systemd/system/latchet.service.d/private.conf
lab_exec systemd latchet status --json --state-dir /var/lib/latchet |
    python3 -c 'import json,sys; assert json.load(sys.stdin)["access"]["mode"] == "local-proxy"'
not grep -Fq 'ping NAME' <<<"$output"
grep -Fq 'TUN is off' <<<"$output"

step='debian-uninstall'
# Run the documented Linux system uninstall one-liner (without sudo as root)
# and confirm binary, service, and state are removed while app files stay intact.
lab_compose exec -T systemd sh -c 'printf "keep-app-data\n" > /var/tmp/latchet-keep-check.txt'
# shellcheck disable=SC2016
lab_compose exec -T systemd sh -c 'latchet logout --state-dir /var/lib/latchet 2>/dev/null || true; if command -v systemctl >/dev/null 2>&1; then systemctl disable --now latchet.service 2>/dev/null || true; fi; rm -rf /etc/systemd/system/latchet.service /etc/systemd/system/latchet.service.d /usr/local/bin/latchet /var/lib/latchet /etc/latchet; if command -v systemctl >/dev/null 2>&1; then systemctl daemon-reload 2>/dev/null || true; fi'
lab_compose exec -T systemd test ! -e /usr/local/bin/latchet
lab_compose exec -T systemd test ! -e /var/lib/latchet
lab_compose exec -T systemd test ! -e /etc/latchet
lab_compose exec -T systemd test ! -e /etc/systemd/system/latchet.service
lab_compose exec -T systemd test ! -e /etc/systemd/system/latchet.service.d
not lab_check systemd ip link show latchet0
[ "$(lab_compose exec -T systemd cat /var/tmp/latchet-keep-check.txt | tr -d '\r')" = "keep-app-data" ]
lab_compose exec -T systemd rm -f /var/tmp/latchet-keep-check.txt

step='user-uninstall'
# Run the documented Linux --user uninstall one-liner on the non-root user.
docker exec -u installer -e HOME=/home/installer "$alpine" sh -c 'printf "keep-user-data\n" > "$HOME/latchet-keep-check.txt"'
# shellcheck disable=SC2016
docker exec -u installer -e HOME=/home/installer "$alpine" sh -c '"$HOME/.local/bin/latchet" logout --state-dir "$HOME/.latchet" 2>/dev/null || true; rm -rf "$HOME/.local/bin/latchet" "$HOME/.latchet"'
docker exec -u installer -e HOME=/home/installer "$alpine" test ! -e /home/installer/.local/bin/latchet
docker exec -u installer -e HOME=/home/installer "$alpine" test ! -e /home/installer/.latchet
[ "$(docker exec -u installer -e HOME=/home/installer "$alpine" cat /home/installer/latchet-keep-check.txt | tr -d '\r')" = "keep-user-data" ]

step='local-proxy-peer'
# A node on the WAN side serves a page under its private DNS name. The installs
# below must reach it through the local proxy, and only that way.
lab_exec_detached node_wan sh -c 'cd /tmp && exec python3 -m http.server 8001 --bind 127.0.0.1 >/dev/null 2>&1'
lab_compose exec -T node_wan "$binary" --json --state-dir /tmp/tun-peer expose add 8001 --target 127.0.0.1:8001 >/dev/null
peer_url="http://tun-peer.$suffix:8001/"

reaches_peer() { # EXEC-PREFIX...: curl through the local proxy until the peer answers
    local ok=false
    for _ in $(seq 1 40); do
        if "$@" curl -sS -m 5 -o /dev/null -x http://127.0.0.1:7378 "$peer_url" 2>/dev/null; then
            ok=true
            break
        fi
        sleep 1
    done
    [ "$ok" = true ] || exit 1
}

step='local-proxy-system'
# System install in the systemd container (the previous uninstall left it clean).
lp_system_key=$(key)
output=$(printf '%s\n' "$lp_system_key" | lab_compose exec -T systemd sh -c "$install_cmd" sh "$wan_base/real" --local-proxy --name get-lp-system 2>&1)
check_secret "$lp_system_key" "$output"
grep -Fq 'http://127.0.0.1:7378/latchet/proxy.pac' <<<"$output"
not grep -Fq 'eval "$(latchet local-proxy --env)"' <<<"$output"
record 'Debian with systemd, --local-proxy' "$output"
check_plain_unit
not lab_compose exec -T systemd grep -Fq -- 'net/tun' "$system_unit"
wait_identity "${system_status[@]}" >/dev/null
[ "$(system_setting local_proxy)" = 127.0.0.1:7378 ]
reaches_peer lab_compose exec -T systemd
# The printed next step works as written.
lab_compose exec -T systemd sh -c 'eval "$(latchet local-proxy --env)"; curl -sS -m 10 -o /dev/null "$1"' sh "$peer_url"
# Without the proxy a private name does not resolve here.
not lab_compose exec -T systemd curl -sS -m 5 -o /dev/null "$peer_url"
# An upgrade without the option changes no setting: the proxy stays on.
printf '\n' | lab_compose exec -T systemd sh -c "$install_cmd" sh "$wan_base/real" >/dev/null
wait_identity "${system_status[@]}" >/dev/null
[ "$(system_setting local_proxy)" = 127.0.0.1:7378 ]
reaches_peer lab_compose exec -T systemd
lab_compose exec -T systemd sh -c 'latchet logout --state-dir /var/lib/latchet 2>/dev/null || true; systemctl disable --now latchet.service 2>/dev/null || true; rm -rf /etc/systemd/system/latchet.service /etc/systemd/system/latchet.service.d /usr/local/bin/latchet /var/lib/latchet /etc/latchet; systemctl daemon-reload 2>/dev/null || true'

step='settings-system'
# The installer's options turn settings of the node on; a re-run only upgrades.
# latchet set turns a setting off on the running node, and the next re-run takes
# away the permission no setting needs any more. The checks look at the running
# daemon, the device, the proxy port and the capabilities, not only at words.
listens_7378() { lab_compose exec -T systemd sh -c 'ss -ltn "sport = :7378" | grep -q LISTEN'; }
wait_until() { # COMMAND...: retry for up to 30 seconds
    local _
    for _ in $(seq 1 30); do
        if "$@" >/dev/null 2>&1; then return 0; fi
        sleep 1
    done
    return 1
}
modes_capeff() { # PID
    lab_compose exec -T systemd awk '/^CapEff:/{print $2}' "/proc/$1/status" | tr -d '\r'
}
system_set() { # NAME VALUE: latchet set on the system node, as root
    lab_compose_timeout 90 exec -T systemd /usr/local/bin/latchet set "$1" "$2" --json --state-dir /var/lib/latchet
}
check_settings_all() { # the daemon runs with TUN, the local proxy and the gateway
    check_plain_unit
    wait_identity "${system_status[@]}" >/dev/null
    [ "$(system_setting tun)" = True ]
    [ "$(system_setting gateway)" = True ]
    [ "$(system_setting local_proxy)" = 127.0.0.1:7378 ]
    # CAP_NET_ADMIN (0x1000) for the device, CAP_NET_BIND_SERVICE (0x400) for ports below 1024.
    [ "$(modes_capeff "$(system_pid)")" = 0000000000001400 ]
    wait_until lab_check systemd ip link show latchet0
    wait_until listens_7378
}
# The control server takes 10 registrations per minute from one address, and
# each step below starts the node again; begin with a drained window.
sleep 60
settings_key=$(key)
output=$(printf '%s\n' "$settings_key" | lab_compose exec -T systemd sh -c "$install_cmd" sh "$wan_base/real" --tun --local-proxy --gateway --name get-modes 2>&1)
check_secret "$settings_key" "$output"
check_settings_all
settings_identity=$(wait_identity "${system_status[@]}")

step='settings-system-rerun'
output=$(printf '\n' | lab_compose exec -T systemd sh -c "$install_cmd" sh "$wan_base/real" 2>&1)
not grep -Eq '^(Kept|Turned off) ' <<<"$output"
check_settings_all
[ "$(wait_identity "${system_status[@]}")" = "$settings_identity" ]

step='settings-system-set-off'
# Turned off on the running node: the device and the gateway go, the proxy stays.
system_set tun off >/dev/null
system_set gateway off >/dev/null
[ "$(wait_identity "${system_status[@]}")" = "$settings_identity" ]
[ "$(system_setting tun)" = False ]
[ "$(system_setting gateway)" = False ]
not lab_check systemd ip link show latchet0
wait_until listens_7378
# The next re-run takes away the permissions no setting needs.
printf '\n' | lab_compose exec -T systemd sh -c "$install_cmd" sh "$wan_base/real" >/dev/null
wait_identity "${system_status[@]}" >/dev/null
[ "$(modes_capeff "$(system_pid)")" = 0000000000000000 ]
not lab_compose exec -T systemd grep -Fq 'net/tun' "$system_unit"
wait_until listens_7378

step='settings-system-no-permission'
sleep 60
# Without the permission the command fails with the installer's way back and
# the node keeps running with the settings it had. A service that starts with
# TUN saved as on but without the permission runs on the local proxy, status
# says why, and turning the setting off ends the fall back.
access_field() { # FIELD: one field of the access object of the system node
    "${system_status[@]}" | python3 -c 'import json, sys; print(json.load(sys.stdin)["access"].get(sys.argv[1], ""))' "$1"
}
access_is() { [ "$(access_field mode)" = "$1" ]; }
tun_is_off() { [ "$(system_setting tun)" = False ] && [ -z "$(access_field reason_code)" ]; }
if refused="$(system_set tun on 2>&1)"; then exit 1; fi
grep -Fq '"permission_denied"' <<<"$refused"
grep -Fq 'Run the install script again with --tun: curl -fsSL ' <<<"$refused"
[ "$(wait_identity "${system_status[@]}")" = "$settings_identity" ]
[ "$(system_setting tun)" = False ]
wait_until listens_7378
lab_compose exec -T systemd sed -i 's/"router":/"tun":true,"router":/' /var/lib/latchet/node-config.json
lab_compose exec -T systemd systemctl restart latchet.service
wait_until access_is local-proxy
[ "$(access_field wanted)" = tun ]
[ "$(access_field reason_code)" = no_permission ]
# The service the installer set up gets the installer's way back, never a hint
# about starting without TUN, and doctor gives the same one.
hint="$(access_field hint)"
grep -Fq 'Run the install script again with --tun: curl -fsSL ' <<<"$hint"
grep -Fq -- '| sh -s -- --tun' <<<"$hint"
not grep -Fq 'CAP_NET_ADMIN' <<<"$hint"
not grep -Fq 'without --tun' <<<"$hint"
grep -Fq -- "$hint" <<<"$(lab_compose exec -T systemd latchet doctor --json --state-dir /var/lib/latchet)"
[ "$(wait_identity "${system_status[@]}")" = "$settings_identity" ]
[ "$(system_setting tun)" = True ]
wait_until listens_7378
system_set tun off >/dev/null
wait_until tun_is_off
not lab_compose exec -T systemd grep -Fq '"tun":true' /var/lib/latchet/node-config.json
wait_until listens_7378

step='settings-system-proxy-off'
system_set local-proxy off >/dev/null
not wait_until listens_7378
printf '\n' | lab_compose exec -T systemd sh -c "$install_cmd" sh "$wan_base/real" >/dev/null
wait_identity "${system_status[@]}" >/dev/null
[ "$(system_setting local_proxy)" = None ]
not wait_until listens_7378
lab_compose exec -T systemd sh -c 'latchet logout --state-dir /var/lib/latchet 2>/dev/null || true; systemctl disable --now latchet.service 2>/dev/null || true; rm -rf /etc/systemd/system/latchet.service /etc/systemd/system/latchet.service.d /usr/local/bin/latchet /var/lib/latchet /etc/latchet; systemctl daemon-reload 2>/dev/null || true'
remove_node get-modes

step='state-old'
# A node whose saved state this release cannot read must say so, once, and not
# be restarted; and a service whose state directory was moved away must leave
# the directory empty so the installer can sign in again.
# The control server allows 10 registrations per minute per address.
sleep 60
old_key=$(key)
printf '%s\n' "$old_key" | lab_compose exec -T systemd sh -c "$install_cmd" sh "$wan_base/real" --name get-state-old >/dev/null 2>&1
wait_identity "${system_status[@]}" >/dev/null
[ "$(system_setting tun)" = True ]
lab_compose exec -T systemd grep -Fxq 'RestartPreventExitStatus=78' /etc/systemd/system/latchet.service
lab_compose exec -T systemd systemctl stop latchet.service
# A format older than the first one this release reads.
lab_compose exec -T systemd python3 -c '
import json
path = "/var/lib/latchet/state.json"
state = json.load(open(path))
state["version"] = 0
json.dump(state, open(path, "w"))
'
# The installer run that upgrades over it: the daemon cannot start, and the
# installer says why in the daemon'"'"'s own words.
result=0
output=$(printf '\n' | lab_compose exec -T systemd sh -c "$install_cmd" sh "$wan_base/real" 2>&1) || result=$?
[ "$result" -ne 0 ]
grep -Fq 'was written by an older Latchet' <<<"$output"
grep -Fq 'Remove this node from the network' <<<"$output"
record 'An upgrade over state from an older release' "$output"
not grep -Fq 'Timed out' <<<"$output"
not grep -Fq 'state_corrupt' <<<"$output"
# The service manager does not retry what cannot succeed.
sleep 12
[ "$(lab_compose exec -T systemd systemctl show -p NRestarts --value latchet | tr -d '\r')" = 0 ]
[ "$(lab_compose exec -T systemd systemctl show -p ActiveState --value latchet | tr -d '\r')" = failed ]
# Run by hand: the code, the words and the exit status.
result=0
output=$(lab_compose exec -T systemd /usr/local/bin/latchet --json up --state-dir /var/lib/latchet 2>&1) || result=$?
[ "$result" -eq 78 ]
printf '%s' "$output" | python3 -c '
import json, sys
error = json.loads(sys.stdin.read().strip().splitlines()[-1])
assert error["code"] == "state_old", error
assert "was written by an older Latchet" in error["message"], error
assert "missing field" not in error["message"], error
assert "join again" in error["hint"], error
'
# Real damage is still damage.
lab_compose exec -T systemd cp /var/lib/latchet/state.json /var/tmp/state-old.json
lab_compose exec -T systemd sh -c 'printf "{ not json" > /var/lib/latchet/state.json'
result=0
output=$(lab_compose exec -T systemd /usr/local/bin/latchet --json up --state-dir /var/lib/latchet 2>&1) || result=$?
[ "$result" -eq 78 ]
printf '%s' "$output" | python3 -c '
import json, sys
error = json.loads(sys.stdin.read().strip().splitlines()[-1])
assert error["code"] == "state_corrupt", error
'

step='state-moved-away-then-login'
# The owner moves the state away and runs the installer again. The service
# manager has been starting a daemon with no identity and no key; that must not
# leave a node key behind, or the sign-in refuses with "already a node".
remove_node get-state-old
lab_compose exec -T systemd sh -c 'rm -rf /var/lib/latchet.moved /var/tmp/state-old.json; mv /var/lib/latchet /var/lib/latchet.moved'
lab_compose exec -T systemd systemctl reset-failed latchet.service
lab_compose exec -T systemd systemctl restart latchet.service || true
sleep 12
lab_compose exec -T systemd test ! -e /var/lib/latchet/node.key
lab_compose exec -T systemd test ! -e /var/lib/latchet/state.json
[ "$(lab_compose exec -T systemd systemctl show -p NRestarts --value latchet | tr -d '\r')" = 0 ]
login_key=$(key)
printf '%s\n' "$login_key" > "$work/login.key"
chmod 0644 "$work/login.key"
start_login_mock approve
result=0
output=$(lab_compose exec -T systemd sh -c "$login_cmd" sh "$wan_base/real" http://127.0.0.1:7400 --kind server </dev/null 2>&1) || result=$?
check_secret "$login_key" "$output"
if [ "$result" -ne 0 ]; then login_diagnostics "$output"; exit 1; fi
[ "$(lab_compose exec -T systemd cat /tmp/login-mock.kind)" = server ]
not grep -Fq 'already a node' <<<"$output"
grep -Fxq 'Your code: BCDF-GHJK' <<<"$output"
grep -Eq '^Connected to .+ as get-login(-[0-9]+)?\.$' <<<"$output"
# A name still held by an earlier node is given out with a suffix, and the installer says so.
if grep -Fq ' as get-login-2.' <<<"$output"; then
    grep -Fxq 'The name get-login was taken, so this node got get-login-2.' <<<"$output"
fi
wait_identity "${system_status[@]}" >/dev/null
stop_login_mock
# A half state (a key and no registration) does not block the sign-in either.
lab_compose exec -T systemd systemctl stop latchet.service
lab_compose exec -T systemd /usr/local/bin/latchet logout --state-dir /var/lib/latchet >/dev/null 2>&1 || true
lab_compose exec -T systemd sh -c 'rm -rf /var/lib/latchet.moved; latchet logout --state-dir /var/lib/latchet 2>/dev/null || true; systemctl disable --now latchet.service 2>/dev/null || true; rm -rf /etc/systemd/system/latchet.service /etc/systemd/system/latchet.service.d /usr/local/bin/latchet /var/lib/latchet /etc/latchet; systemctl daemon-reload 2>/dev/null || true'

step='name-conflict'
# Two installs ask for the same name: the second is told why its name changed.
taken_key=$(key)
printf '%s\n' "$taken_key" | lab_compose exec -T systemd sh -c "$install_cmd" sh "$wan_base/real" --name get-taken >/dev/null 2>&1
wait_identity "${system_status[@]}" >/dev/null
second_key=$(key)
output=$(printf '%s\n' "$second_key" | docker exec -i -u installer -e HOME=/home/installer "$alpine" sh -c "$install_cmd" sh "$wan_base/real" --user --name get-taken 2>&1)
check_secret "$second_key" "$output"
grep -Eq '^Connected as get-taken-2\.$' <<<"$output"
grep -Fxq 'The name get-taken was taken, so this node got get-taken-2.' <<<"$output"
record 'Alpine without systemd, --user, join key, the name was taken' "$output"
docker exec -u installer -e HOME=/home/installer "$alpine" /home/installer/.local/bin/latchet logout --state-dir /home/installer/.latchet >/dev/null 2>&1 || true
docker exec -u installer "$alpine" rm -rf /home/installer/.local/bin/latchet /home/installer/.latchet
lab_compose exec -T systemd sh -c 'latchet logout --state-dir /var/lib/latchet 2>/dev/null || true; systemctl disable --now latchet.service 2>/dev/null || true; rm -rf /etc/systemd/system/latchet.service /etc/systemd/system/latchet.service.d /usr/local/bin/latchet /var/lib/latchet /etc/latchet; systemctl daemon-reload 2>/dev/null || true'

step='user-login-background'
# An account login for a plain user without a user service: the node runs in the
# background. The stand-in login server is in this container, so the user is too.
lab_compose exec -T systemd sh -c 'id installer >/dev/null 2>&1 || useradd -m installer'
sleep 20
login_key=$(key)
printf '%s\n' "$login_key" > "$work/login.key"
chmod 0644 "$work/login.key"
start_login_mock approve
result=0
output=$(lab_compose exec -T -u installer -e HOME=/home/installer -e SHELL=/bin/bash systemd sh -c "$login_cmd" sh "$wan_base/real" http://127.0.0.1:7400 --user </dev/null 2>&1) || result=$?
check_secret "$login_key" "$output"
if [ "$result" -ne 0 ]; then login_diagnostics "$output"; exit 1; fi
check_block "$output" 'Open this link to sign in:' 'http://127.0.0.1:7400/device?code=BCDF-GHJK'
grep -Eq '^Connected to .+ as get-login(-[0-9]+)?\.$' <<<"$output"
# A name still held by an earlier node is given out with a suffix, and the installer says so.
if grep -Fq ' as get-login-2.' <<<"$output"; then
    grep -Fxq 'The name get-login was taken, so this node got get-login-2.' <<<"$output"
fi
check_block "$output" 'This node runs in the background and will not start again after a reboot. To stop it:' '/home/installer/.local/bin/latchet --state-dir /home/installer/.latchet down'
record 'Debian without a user service, --user, account login' "$output"
stop_login_mock
lab_compose exec -T -u installer -e HOME=/home/installer systemd /home/installer/.local/bin/latchet logout --state-dir /home/installer/.latchet >/dev/null 2>&1 || true
lab_compose exec -T systemd rm -rf /home/installer/.local/bin/latchet /home/installer/.latchet

step='local-proxy-user'
# User install (no root, no systemd in Alpine: background mode) with the proxy.
lp_key=$(key)
output=$(printf '%s\n' "$lp_key" | docker exec -i -u installer -e HOME=/home/installer -e SHELL=/bin/zsh "$alpine" sh -c "$install_cmd" sh "$wan_base/real" --user --local-proxy --name get-lp-user 2>&1)
check_secret "$lp_key" "$output"
grep -Fq 'http://127.0.0.1:7378/latchet/proxy.pac' <<<"$output"
not grep -Fq 'local-proxy --env' <<<"$output"
lp_user_cli=(docker exec -u installer -e HOME=/home/installer "$alpine")
wait_identity "${lp_user_cli[@]}" /home/installer/.local/bin/latchet status --json >/dev/null
reaches_peer "${lp_user_cli[@]}"
"${lp_user_cli[@]}" grep -Fq '"local_proxy":"127.0.0.1:7378"' /home/installer/.latchet/node-config.json
"${lp_user_cli[@]}" /home/installer/.local/bin/latchet logout --state-dir /home/installer/.latchet >/dev/null 2>&1 || true
docker exec -u installer "$alpine" rm -rf /home/installer/.local/bin/latchet /home/installer/.latchet

step='settings-background'
# No systemd: a user install on Alpine runs the node in the background with the
# plain start command; the options became settings, and a re-run that turns one
# on starts the running node again with it.
bg_cli=(docker exec -u installer -e HOME=/home/installer "$alpine")
bg_latchet=/home/installer/.local/bin/latchet
bg_args() { # the running daemon's arguments on one line
    # shellcheck disable=SC2016
    docker exec "$alpine" sh -c 'for f in /proc/[0-9]*/cmdline; do tr "\000" " " < "$f" 2>/dev/null; echo; done' |
        grep -F "$bg_latchet up " || true
}
bg_listens_7378() {
    docker exec "$alpine" awk 'NR>1 && $4 == "0A" && $2 ~ /:1CD2$/ {found=1} END{exit !found}' /proc/net/tcp /proc/net/tcp6
}
bg_wait_until() {
    local _
    for _ in $(seq 1 30); do
        if "$@" >/dev/null 2>&1; then return 0; fi
        sleep 1
    done
    return 1
}
bg_setting() { # NAME
    "${bg_cli[@]}" "$bg_latchet" status --json | python3 -c 'import json, sys; print((json.load(sys.stdin).get("settings") or {}).get(sys.argv[1]))' "$1"
}
bg_key=$(key)
output=$(printf '%s\n' "$bg_key" | docker exec -i -u installer -e HOME=/home/installer "$alpine" sh -c "$install_cmd" sh "$wan_base/real" --user --gateway --name get-modes-bg 2>&1)
check_secret "$bg_key" "$output"
bg_identity=$(wait_identity "${bg_cli[@]}" "$bg_latchet" status --json)
[ "$(bg_setting gateway)" = True ]
not grep -Fq -- ' --gateway' <<<"$(bg_args)"
not bg_wait_until bg_listens_7378
output=$(printf '\n' | docker exec -i -u installer -e HOME=/home/installer "$alpine" sh -c "$install_cmd" sh "$wan_base/real" --user --local-proxy 2>&1)
grep -Fq 'http://127.0.0.1:7378/latchet/proxy.pac' <<<"$output"
not grep -Fq 'local-proxy --env' <<<"$output"
[ "$(wait_identity "${bg_cli[@]}" "$bg_latchet" status --json)" = "$bg_identity" ]
bg_wait_until bg_listens_7378
[ "$(bg_setting gateway)" = True ]
[ "$(bg_setting local_proxy)" = 127.0.0.1:7378 ]
not grep -Fq -- ' --local-proxy' <<<"$(bg_args)"
"${bg_cli[@]}" "$bg_latchet" logout --state-dir /home/installer/.latchet >/dev/null 2>&1 || true
docker exec -u installer "$alpine" rm -rf /home/installer/.local/bin/latchet /home/installer/.latchet
remove_node get-modes-bg

step='local-proxy-ephemeral'
# --ephemeral is accepted with --local-proxy: `latchet up` takes both.
eph_key=$(key --ephemeral)
output=$(printf '%s\n' "$eph_key" | docker exec -i -u installer -e HOME=/home/installer "$alpine" sh -c "$install_cmd" sh "$wan_base/real" --user --ephemeral --local-proxy --name get-lp-eph 2>&1)
check_secret "$eph_key" "$output"
grep -Fq 'http://127.0.0.1:7378/latchet/proxy.pac' <<<"$output"
not grep -Fq 'local-proxy --env' <<<"$output"
reaches_peer "${lp_user_cli[@]}"
docker exec -u installer "$alpine" /home/installer/.local/bin/latchet down >/dev/null 2>&1 || true

step='bad-key-fast-fail'
# An invalid/revoked join key must make get.sh fail fast (well under 60s)
# instead of waiting for the full 60s watchdog, naming the daemon log path and
# never leaking the raw join key.
bad_key=$(key --ephemeral)
bad_id=$(lab_compose exec -T node_wan "$server" --json --data "$LATCHET_LAB_DATA" admin key list | python3 -c 'import json,sys; keys=json.load(sys.stdin)["keys"]; print(keys[-1]["id"])')
lab_compose exec -T node_wan "$server" --data "$LATCHET_LAB_DATA" admin key revoke "$bad_id" "${lock_args[@]}" >/dev/null
t0=$SECONDS
bad_rc=0
bad_out=$(printf '%s\n' "$bad_key" | docker exec -i -u installer -e HOME=/home/installer "$alpine" sh -c "$install_cmd" sh "$wan_base/real" --user --name get-badkey 2>&1) || bad_rc=$?
elapsed=$((SECONDS - t0))
[ "$bad_rc" -ne 0 ]
[ "$elapsed" -lt 20 ]
check_secret "$bad_key" "$bad_out"
grep -Fq '/home/installer/.latchet/latchet.log' <<<"$bad_out"
record 'A join key the control server refuses' "$bad_out"
# Clean up the failed user state dir created by the fast-fail check.
docker exec -u installer -e HOME=/home/installer "$alpine" sh -c 'rm -rf "$HOME/.local/bin/latchet" "$HOME/.latchet"'
