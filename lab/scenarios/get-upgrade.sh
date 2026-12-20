#!/usr/bin/env bash
# get-upgrade: the installer upgrades a machine whose node daemon still runs the
# previous release, which speaks another version of the local protocol and
# cannot be asked to stop by this release's commands.
#
# The previous release is the published 0.1.1 CLI (lab_old_node_binary in
# lab/lib.sh; OLD_NODE_BINARY overrides it) and a 0.1.1 control plane
# (OLD_SERVER_BINARY, a latchet-server built from the last 0.1.1 commit):
#   git clone https://github.com/latchet-dev/latchet-server DIR && git -C DIR checkout 21d03fd &&
#     (cd DIR && cargo build --release -p latchet-server)
#
#   background    a 0.1.1 node runs in the background of a user without a user
#                 service; the installer replaces it, the new node comes back
#                 with the identity it had, and only one daemon holds the state
#                 directory. The daemon runs with a umask other programs can
#                 read files created under.
#   global-flags  the same, for a node started by hand with the global options
#                 before the subcommand (`latchet --state-dir DIR up`): the
#                 installer finds it in the process list and replaces it.
#   usersystemd   the same node, but the user has a service manager now: the
#                 installer stops the background node and the user service
#                 takes over.
#   odd-home      a home directory with a space, quotes and the characters
#                 systemd and the shell expand: the generated user unit starts.
#   user-to-system  a user who installed with --user (service running) runs the
#                 system install: the user service is stopped and removed, the
#                 user's command is deleted, the state directory stays, and the
#                 latchet the user types is the system one. A --user install on
#                 top of that system install leaves it alone and says so.
#   base-address  an address that is not http:// or https:// is refused.
#
# Usage: OLD_SERVER_BINARY=DIR/target/release/latchet-server lab/scenarios/get-upgrade.sh
set -euo pipefail
# shellcheck source=/dev/null
source "$(dirname "$0")/../lib.sh"

SCENARIO=get-upgrade
OLD_SERVER_BINARY="${OLD_SERVER_BINARY:?set OLD_SERVER_BINARY to a 0.1.1 latchet-server binary}"
OLD_NODE_BINARY="$(lab_old_node_binary)"
OLD_SERVER_DIR=/tmp/old-server
step=setup
work=
fixture=
cleanup() {
    local result=$?
    lab_compose exec -T systemd sh -c '
        pkill -u installer -f "[l]atchet.* up " >/dev/null 2>&1
        pkill -u installer -f "[s]ystemd --user" >/dev/null 2>&1
        pkill -u installer dbus-daemon >/dev/null 2>&1
        systemctl disable --now latchet.service >/dev/null 2>&1
        true' >/dev/null 2>&1 || true
    if [ -n "$fixture" ]; then
        # shellcheck disable=SC2016
        lab_compose exec -T node_wan sh -c '
            if [ -r "$1/http.pid" ]; then kill "$(cat "$1/http.pid")"; fi
        ' sh "$fixture" >/dev/null 2>&1 || true
    fi
    lab_stop_helpers node_wan
    if [ -n "$work" ]; then rm -r -- "$work"; fi
    if [ "$result" -eq 0 ]; then
        lab_result "$SCENARIO" true 'background, global-flag and user-service upgrades from 0.1.1, user install replaced by system install, odd home, bad address'
    else
        lab_result "$SCENARIO" false "failed at $step"
    fi
}
trap cleanup EXIT

not() { if "$@"; then return 1; fi; }
sysx() { lab_compose exec -T systemd "$@"; }
HOME_DIR=/home/installer
STATE=$HOME_DIR/.latchet
BIN=$HOME_DIR/.local/bin/latchet
# What the installer is run with: no key (the node is registered), a user install.
# shellcheck disable=SC2016
install_cmd='export LATCHET_DOWNLOAD_BASE="$1"; shift; curl -fsSL "$LATCHET_DOWNLOAD_BASE/get.sh" | sh -s -- "$@"'

lab_reset
lab_systemd_boot
lab_compose exec -T node_wan mkdir -p "$OLD_SERVER_DIR"
docker cp "$OLD_SERVER_BINARY" "${LATCHET_LAB_PROJECT}-node-wan:$OLD_SERVER_DIR/latchet-server"
lab_compose exec -T node_wan chmod 0755 "$OLD_SERVER_DIR/latchet-server"
wan_base="http://$LATCHET_LAB_WAN_IP:8088"
binary=$(lab_binary latchet)

step=release-fixture
musl_binary="$ROOT_DIR/target/x86_64-unknown-linux-musl/release/latchet"
[ -x "$musl_binary" ] || bash "$LAB_DIR/build-binaries.sh" musl >&2
work=$(mktemp -d "$LAB_SECRETS_DIR/get-upgrade.XXXXXXXX")
chmod 0755 "$work"
fixture="/lab-secrets/${work##*/}"
mkdir -p "$work/http/real" "$work/image"
lab_compose exec -T node_wan cp "$binary" "$fixture/image/latchet"
lab_compose exec -T node_wan chmod 0755 "$fixture/image/latchet"
cp "$musl_binary" "$work/image/latchet-musl"
chmod 0755 "$work/image/latchet-musl"
docker run --rm --name "${LATCHET_LAB_PROJECT}-upgrade-stage" \
    -v "$ROOT_DIR:/src:ro" -v "$work:/fixture" -w /src \
    -e INSTALLER_DIST=/fixture/http/real "$LATCHET_LAB_IMAGE" bash -ec '
        scripts/build-release.sh --stage-installer x86_64-unknown-linux-gnu /fixture/image/latchet
        scripts/build-release.sh --stage-installer x86_64-unknown-linux-musl /fixture/image/latchet-musl
        ssh-keygen -q -t ed25519 -N "" -f /fixture/lab.key
        printf "release@latchet.dev namespaces=\"latchet-release\" %s\n" "$(cut -d" " -f1,2 /fixture/lab.key.pub)" > /fixture/lab.signers
        SIGN_KEY=/fixture/lab.key SIGN_PUBLIC_KEY=/fixture/lab.signers \
            scripts/build-release.sh --finalize-installer
        chmod 0644 /fixture/http/real/*
    ' >/dev/null
# shellcheck disable=SC2016
lab_exec_detached node_wan sh -c '
    printf "%s\n" "$$" > "$1/http.pid"
    exec python3 -m http.server 8088 --bind "$2" --directory "$1/http"
' sh "$fixture" "$LATCHET_LAB_WAN_IP"
lab_compose exec -T node_wan curl --retry 10 --retry-connrefused --retry-delay 1 -fsS "$wan_base/real/get.sh" -o /dev/null

step=old-node-files
sysx sh -c 'id installer >/dev/null 2>&1 || useradd -m installer'
docker cp "$OLD_NODE_BINARY" "${LATCHET_LAB_PROJECT}-systemd:/var/tmp/latchet-0.1.1"
sysx chmod 0755 /var/tmp/latchet-0.1.1

# Put the 0.1.1 CLI where its installer left it and start its node in the
# background, as that installer did when no user service was there.
start_old_node() { # HOME NAME [global]
    local home=$1 name=$2 style=${3:-plain}
    sysx sh -c '
        rm -rf "$1/.latchet" "$1/.local/bin/latchet"
        install -d -o installer -g installer -m 0755 "$1/.local" "$1/.local/bin"
        install -o installer -g installer -m 0755 /var/tmp/latchet-0.1.1 "$1/.local/bin/latchet"
        install -d -o installer -g installer -m 0700 "$1/.latchet"
    ' sh "$home"
    lab_compose exec -T -d -u installer -e "HOME=$home" systemd sh -c '
        export LATCHET_JOIN=$(cat /var/tmp/upgrade.join)
        if [ "$3" = global ]; then
            exec "$1/.local/bin/latchet" --state-dir "$1/.latchet" --json up --name "$2" >"$1/.latchet/latchet.log" 2>&1
        fi
        exec "$1/.local/bin/latchet" up --name "$2" --state-dir "$1/.latchet" --json >"$1/.latchet/latchet.log" 2>&1
    ' sh "$home" "$name" "$style"
    local deadline=$((SECONDS + 40))
    until old_status "$home" | grep -q registered; do
        [ "$SECONDS" -lt "$deadline" ] || { sysx cat "$home/.latchet/latchet.log" >&2 || true; return 1; }
        sleep 0.5
    done
}
old_status() { # HOME
    lab_compose exec -T -u installer systemd "$1/.local/bin/latchet" --json --state-dir "$1/.latchet" status 2>/dev/null |
        python3 -c 'import json,sys; s=json.load(sys.stdin); print(s["control"]["state"], s["node"], s["name"])' 2>/dev/null || true
}
# A daemon holds the state directory when "up" and the directory are both on
# its command line, in either order.
daemon_count() { # HOME: processes that hold the state directory
    sysx sh -c 'pgrep -u installer -fc "latchet.*( up .*--state-dir $1/.latchet( |\$)|--state-dir $1/.latchet .*up )" || true' sh "$1" | tr -d '\r'
}
daemon_pid() { # HOME
    sysx sh -c 'pgrep -u installer -f "latchet.*( up .*--state-dir $1/.latchet( |\$)|--state-dir $1/.latchet .*up )" | head -n 1' sh "$1" | tr -d '\r'
}
# The control plane that goes with the new release takes over the data of the
# old one, as an operator's upgrade does.
switch_control_plane() {
    lab_stop_helpers node_wan
    lab_compose exec -T node_wan rm -f "$LATCHET_LAB_DATA/admin.sock"
    sleep 2
    lab_server_start
}

# A network on a 0.1.1 control plane, with its join token readable by the
# installer user.
old_network() {
    lab_stop_helpers node_wan
    LAB_SERVER_BIN_DIR="$OLD_SERVER_DIR" lab_network_init --no-relay
    LAB_SERVER_BIN_DIR="$OLD_SERVER_DIR" lab_server_start
    sysx sh -c 'cat /lab-secrets/join.token > /var/tmp/upgrade.join && chmod 0644 /var/tmp/upgrade.join'
}

step=background
old_network
start_old_node "$HOME_DIR" upg-bg
before=$(old_status "$HOME_DIR")
old_pid=$(daemon_pid "$HOME_DIR")
[ -n "$old_pid" ]
[ "$(sysx "$BIN" --version | awk '{print $2}' | tr -d '\r')" = 0.1.1 ]
switch_control_plane
# Without the fix the new binary cannot stop this node (version_unsupported) and
# its own start stops at "already running".
result=0
output=$(lab_compose exec -T -u installer -e "HOME=$HOME_DIR" systemd sh -c "$install_cmd" sh "$wan_base/real" --user 2>&1 </dev/null) || result=$?
printf '%s\n' "$output" >&2
[ "$result" -eq 0 ]
grep -Eq '^Upgraded Latchet from 0\.1\.1 to [0-9][^ ]*\.$' <<<"$output"
grep -Eq '^Connected as upg-bg\.$' <<<"$output"
not grep -Fq 'already' <<<"$output"
new_pid=$(daemon_pid "$HOME_DIR")
[ -n "$new_pid" ] && [ "$new_pid" != "$old_pid" ]
not sysx kill -0 "$old_pid"
[ "$(daemon_count "$HOME_DIR")" = 1 ]
status=$(old_status "$HOME_DIR")
[ "${status#registered }" = "${before#registered }" ]
# A daemon started by the installer keeps the files it creates readable by others.
sysx grep -q '^Umask:[[:space:]]*0022$' "/proc/$new_pid/status"
lab_compose exec -T -u installer systemd "$BIN" --state-dir "$STATE" down >/dev/null
for _ in $(seq 1 30); do
    [ -z "$(daemon_pid "$HOME_DIR")" ] && break
    sleep 1
done
[ -z "$(daemon_pid "$HOME_DIR")" ]

step=global-flags
# The state directory comes before the subcommand on the command line.
old_network
start_old_node "$HOME_DIR" upg-gf global
before=$(old_status "$HOME_DIR")
old_pid=$(daemon_pid "$HOME_DIR")
[ -n "$old_pid" ]
sysx sh -c 'tr "\0" " " < "/proc/$1/cmdline"' sh "$old_pid" | grep -Fq -- "latchet --state-dir $STATE --json up "
switch_control_plane
result=0
output=$(lab_compose exec -T -u installer -e "HOME=$HOME_DIR" systemd sh -c "$install_cmd" sh "$wan_base/real" --user 2>&1 </dev/null) || result=$?
printf '%s\n' "$output" >&2
[ "$result" -eq 0 ]
grep -Eq '^Upgraded Latchet from 0\.1\.1 to [0-9][^ ]*\.$' <<<"$output"
grep -Eq '^Connected as upg-gf\.$' <<<"$output"
not grep -Fq 'already' <<<"$output"
new_pid=$(daemon_pid "$HOME_DIR")
[ -n "$new_pid" ] && [ "$new_pid" != "$old_pid" ]
not sysx kill -0 "$old_pid"
[ "$(daemon_count "$HOME_DIR")" = 1 ]
status=$(old_status "$HOME_DIR")
[ "${status#registered }" = "${before#registered }" ]
lab_compose exec -T -u installer systemd "$BIN" --state-dir "$STATE" down >/dev/null
for _ in $(seq 1 30); do
    [ -z "$(daemon_pid "$HOME_DIR")" ] && break
    sleep 1
done
[ -z "$(daemon_pid "$HOME_DIR")" ]

step=usersystemd
# The user has a service manager now; the old node still runs in the background.
# The lab image has no login manager, so the user's systemd is started by hand
# in a control group of its own, which is all a service manager needs.
uid=$(sysx id -u installer | tr -d '\r')
sysx sh -c 'install -d -o installer -g installer -m 0700 "/run/user/$1"; mkdir -p /sys/fs/cgroup/user-installer && chown -R installer:installer /sys/fs/cgroup/user-installer' sh "$uid"
lab_compose exec -T -d -u installer -e "XDG_RUNTIME_DIR=/run/user/$uid" systemd \
    dbus-daemon --session "--address=unix:path=/run/user/$uid/bus" --nofork
sleep 1
# shellcheck disable=SC2016
lab_compose exec -T -d systemd sh -c '
    echo $$ > /sys/fs/cgroup/user-installer/cgroup.procs
    exec setpriv --reuid="$1" --regid="$1" --init-groups env "HOME=/home/installer" "XDG_RUNTIME_DIR=/run/user/$1" \
        "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/$1/bus" /usr/lib/systemd/systemd --user
' sh "$uid"
for _ in $(seq 1 40); do
    lab_compose exec -T -u installer -e "XDG_RUNTIME_DIR=/run/user/$uid" systemd systemctl --user show-environment >/dev/null 2>&1 && break
    sleep 0.5
done
lab_compose exec -T -u installer -e "XDG_RUNTIME_DIR=/run/user/$uid" systemd systemctl --user show-environment >/dev/null
old_network
start_old_node "$HOME_DIR" upg-us
before=$(old_status "$HOME_DIR")
old_pid=$(daemon_pid "$HOME_DIR")
[ -n "$old_pid" ]
switch_control_plane
user_env=(-e "HOME=$HOME_DIR" -e "XDG_RUNTIME_DIR=/run/user/$uid")
result=0
output=$(lab_compose exec -T -u installer "${user_env[@]}" systemd sh -c "$install_cmd" sh "$wan_base/real" --user 2>&1 </dev/null) || result=$?
printf '%s\n' "$output" >&2
[ "$result" -eq 0 ]
grep -Eq '^Upgraded Latchet from 0\.1\.1 to [0-9][^ ]*\.$' <<<"$output"
grep -Eq '^Connected as upg-us\.$' <<<"$output"
grep -Fxq 'The node starts when you log in. To stop it:' <<<"$output"
not sysx kill -0 "$old_pid"
[ "$(daemon_count "$HOME_DIR")" = 1 ]
lab_compose exec -T -u installer "${user_env[@]}" systemd systemctl --user is-active --quiet latchet.service
status=$(old_status "$HOME_DIR")
[ "${status#registered }" = "${before#registered }" ]
lab_compose exec -T -u installer "${user_env[@]}" systemd systemctl --user disable --now latchet.service >/dev/null 2>&1

step=user-to-system
# The user installed for themselves (service running); now the machine gets the
# system install, run through sudo, so the installer runs as root and knows the
# user only from SUDO_USER.
result=0
output=$(lab_compose exec -T -u installer "${user_env[@]}" systemd sh -c "$install_cmd" sh "$wan_base/real" --user 2>&1 </dev/null) || result=$?
printf '%s\n' "$output" >&2
[ "$result" -eq 0 ]
lab_compose exec -T -u installer "${user_env[@]}" systemd systemctl --user is-active --quiet latchet.service
sysx test -x "$BIN"
UNIT=$HOME_DIR/.config/systemd/user/latchet.service
sysx test -f "$UNIT"
step=user-to-system-failure
sysx touch /etc/systemd/system/latchet.service.d
if lab_compose exec -T -e SUDO_USER=installer -e "LATCHET_JOIN=$(sysx cat /var/tmp/upgrade.join | tr -d '\r')" systemd \
    sh -c "$install_cmd" sh "$wan_base/real" --name upg-sys </dev/null; then
    exit 1
fi
sysx rm /etc/systemd/system/latchet.service.d
sysx test -x "$BIN"
sysx test -f "$UNIT"
lab_compose exec -T -u installer "${user_env[@]}" systemd systemctl --user is-active --quiet latchet.service
step=user-to-system
result=0
output=$(lab_compose exec -T -e SUDO_USER=installer -e "LATCHET_JOIN=$(sysx cat /var/tmp/upgrade.join | tr -d '\r')" systemd \
    sh -c "$install_cmd" sh "$wan_base/real" --name upg-sys 2>&1 </dev/null) || result=$?
printf '%s\n' "$output" >&2
[ "$result" -eq 0 ]
grep -Eq '^Removed the earlier per-user install of Latchet \(the latchet command in /home/installer/\.local/bin and its login service\), so this machine runs one node\. Its settings are still in /home/installer/\.latchet\.$' <<<"$output"
grep -Eq '^Connected as upg-sys\.$' <<<"$output"
# The user service is stopped and gone, nothing of the user's runs, and their
# command is deleted; the state they made is still there.
not lab_compose exec -T -u installer "${user_env[@]}" systemd systemctl --user is-active --quiet latchet.service
not lab_compose exec -T -u installer "${user_env[@]}" systemd systemctl --user is-enabled --quiet latchet.service
not sysx test -e "$UNIT"
not sysx test -e "$BIN"
[ "$(daemon_count "$HOME_DIR")" = 0 ]
sysx test -f "$STATE/state.json"
# What the user types, with ~/.local/bin first on PATH as on a workstation, is the system release.
typed=$(lab_compose exec -T -u installer systemd sh -c 'PATH=/home/installer/.local/bin:/usr/local/bin:/usr/bin:/bin; command -v latchet; latchet --version' | tr -d '\r')
[ "$(sed -n 1p <<<"$typed")" = /usr/local/bin/latchet ]
[ "$(sed -n 2p <<<"$typed")" = "$(sysx /usr/local/bin/latchet --version | tr -d '\r')" ]
sysx systemctl is-active --quiet latchet.service
# A user install on top of the system one changes nothing of the system install and says so.
system_sum=$(sysx sha256sum /usr/local/bin/latchet)
result=0
output=$(lab_compose exec -T -u installer "${user_env[@]}" -e 'PATH=/usr/local/bin:/home/installer/.local/bin:/usr/bin:/bin' systemd sh -c "$install_cmd" sh "$wan_base/real" --user 2>&1 </dev/null) || result=$?
printf '%s\n' "$output" >&2
[ "$result" -eq 0 ]
grep -Fq 'A system-wide Latchet is also installed in /usr/local/bin and was left as it is; typing latchet finds /usr/local/bin/latchet first on PATH instead of /home/installer/.local/bin/latchet.' <<<"$output"
[ "$(sysx sha256sum /usr/local/bin/latchet)" = "$system_sum" ]
sysx systemctl is-active --quiet latchet.service
lab_compose exec -T -u installer "${user_env[@]}" systemd systemctl --user disable --now latchet.service >/dev/null 2>&1
sysx sh -c '
    systemctl disable --now latchet.service >/dev/null 2>&1
    rm -rf /var/lib/latchet /usr/local/bin/latchet /etc/systemd/system/latchet.service /etc/systemd/system/latchet.service.d/installer.conf
    rmdir /etc/systemd/system/latchet.service.d
    systemctl daemon-reload'

step=odd-home
# Characters a home directory may hold: the unit has to quote them for systemd.
odd_home="$HOME_DIR/odd home \"q\"\$x%y"
# The user's service manager reads units from the home it was started with, so
# that directory is pointed at the odd home's.
sysx sh -c '
    rm -rf "$1" /home/installer/.config/systemd/user
    install -d -o installer -g installer -m 0755 "$1" "$1/.config" "$1/.config/systemd" "$1/.config/systemd/user"
    ln -s "$1/.config/systemd/user" /home/installer/.config/systemd/user
' sh "$odd_home"
result=0
output=$(lab_compose exec -T -u installer -e "HOME=$odd_home" -e LATCHET_JOIN="$(sysx cat /var/tmp/upgrade.join | tr -d '\r')" \
    -e "XDG_RUNTIME_DIR=/run/user/$uid" \
    systemd sh -c "$install_cmd" sh "$wan_base/real" --user --name upg-odd 2>&1 </dev/null) || result=$?
printf '%s\n' "$output" >&2
[ "$result" -eq 0 ]
grep -Eq '^Connected as upg-odd\.$' <<<"$output"
lab_compose exec -T -u installer "${user_env[@]}" systemd systemctl --user is-active --quiet latchet.service
lab_compose exec -T -u installer "${user_env[@]}" systemd systemctl --user disable --now latchet.service >/dev/null 2>&1

step=base-address
for bad in 'file:///tmp' 'ftp://example.invalid' '-oFoo' 'https://exa mple.invalid'; do
    result=0
    output=$(lab_compose exec -T -u installer -e "HOME=$HOME_DIR" systemd sh -c '
        curl -fsSL "'"$wan_base"'/real/get.sh" | LATCHET_DOWNLOAD_BASE="$1" sh -s -- --user' sh "$bad" 2>&1 </dev/null) || result=$?
    [ "$result" -ne 0 ]
    grep -Eq '^LATCHET_DOWNLOAD_BASE (must be|contains)' <<<"$output"
done
