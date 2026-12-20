#!/usr/bin/env bash
# Exercise reinstall, dual-daemon, and duplicate-key scenarios (a-f):
#   a) Already-joined node -> re-run get.sh (keeping same state dir):
#      - healthy node upgrades in place without losing identity;
#      - removed-on-server node clears stale identity, avoids systemd restart
#        loop, and automatically signs in again when get.sh runs without a key.
#   b) State directory removed -> reinstall via get.sh + login (same name):
#      - new identity joins with the exact same name (no -2 suffix) and old
#        record is replaced.
#   c) User install (--user) <-> system install swap (same name):
#      - user -> system retires user install and replaces node under same name;
#      - system -> user with leftover ~/.latchet recovers stale state, joins
#        under same name, and causes the old system daemon to exit cleanly.
#   d) Old node online vs offline in server when same-name reinstall happens:
#      - online old daemon receives NodeRemoved ("replaced"), prints a
#        one-sentence explanation, clears its dead identity, and exits cleanly;
#      - offline old node is cleanly replaced without leaving a ghost entry.
#
# Usage: lab/scenarios/reinstall.sh
set -euo pipefail
# shellcheck source=/dev/null
source "$(dirname "$0")/../lib.sh"

scenario=reinstall
step=setup
work=
fixture=
out=
cleanup() {
    local result=$?
    if [ "$result" -ne 0 ] && [ -n "$out" ]; then
        printf -- '--- last output at %s ---\n%s\n' "$step" "$out" >&2
    fi
    lab_compose exec -T systemd systemctl disable --now latchet.service >/dev/null 2>&1 || true
    lab_compose exec -T systemd pkill -f '[d]evice_login_mock' >/dev/null 2>&1 || true
    lab_compose exec -T systemd pkill -f '[l]atchet up' >/dev/null 2>&1 || true
    lab_compose exec -T systemd rm -rf /tmp/old-online /tmp/old-online.log /tmp/login-mock.log /tmp/dup-a /tmp/dup-b /tmp/dup-a.log /tmp/dup-b.log /tmp/root-up.log /root/.local/state/latchet >/dev/null 2>&1 || true
    if [ -n "$fixture" ]; then
        # shellcheck disable=SC2016
        lab_compose exec -T node_wan sh -c '
            if [ -r "$1/http.pid" ]; then kill "$(cat "$1/http.pid")"; fi
        ' sh "$fixture" >/dev/null 2>&1 || true
    fi
    if [ -n "$work" ]; then rm -rf -- "$work"; fi
    if [ "$result" -eq 0 ]; then
        lab_result "$scenario" true 'reinstall scenarios a-f (stale state recovery, same-name replacement, user/system swap, online/offline old daemon, dual-daemon guard, duplicate-key notice) passed'
    else
        lab_result "$scenario" false "failed at $step"
    fi
}
trap cleanup EXIT

lab_reset
lab_systemd_boot
lab_network_init --no-relay
lab_server_start

wan_base="http://$LATCHET_LAB_WAN_IP:8088"
binary=$(lab_binary latchet)
server=$(lab_binary latchet-server)

step='release-fixture'
work=$(mktemp -d "$LAB_SECRETS_DIR/reinstall.XXXXXXXX")
chmod 0755 "$work"
fixture="/lab-secrets/${work##*/}"
mkdir -p "$work/http/real" "$work/image"
lab_compose exec -T node_wan cp "$binary" "$fixture/image/latchet"
lab_compose exec -T node_wan chmod 0755 "$fixture/image/latchet"
docker run --rm --name "${LATCHET_LAB_PROJECT}-reinstall-stage" \
    -v "$ROOT_DIR:/src:ro" -v "$work:/fixture" -w /src \
    -e INSTALLER_DIST=/fixture/http/real "$LATCHET_LAB_IMAGE" bash -ec '
        scripts/build-release.sh --stage-installer x86_64-unknown-linux-gnu /fixture/image/latchet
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

key() {
    lab_control_key_create "$@" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])'
}

node_names() {
    lab_compose exec -T node_wan "$server" --json --data "$LATCHET_LAB_DATA" admin node list | \
        python3 -c 'import json,sys; print(" ".join(sorted(n["name"] for n in json.load(sys.stdin)["nodes"])))'
}

node_id_of() {
    lab_compose exec -T node_wan "$server" --json --data "$LATCHET_LAB_DATA" admin node list | \
        python3 -c 'import json,sys
for n in json.load(sys.stdin)["nodes"]:
    if n["name"] == sys.argv[1]:
        print(n.get("node_id") or n.get("id") or n.get("key") or "")
        break' "$1"
}

stop_login_mock() {
    lab_compose exec -T systemd pkill -f '[d]evice_login_mock' || true
    # shellcheck disable=SC2016
    lab_compose exec -T systemd sh -c 'for _ in $(seq 1 20); do pgrep -f "[d]evice_login_mock" >/dev/null || exit 0; sleep 0.2; done; exit 1'
}

start_login_mock() { # NAME [replace]
    local name=$1 replace=${2:-replace} k
    stop_login_mock
    if [ "$replace" = replace ]; then
        k=$(key --max-uses 1 --replace-name "$name")
    else
        k=$(key --max-uses 1)
    fi
    printf '%s\n' "$k" > "$work/login.key"
    chmod 0644 "$work/login.key"
    # shellcheck disable=SC2016
    lab_exec_detached systemd sh -c 'exec python3 /lab/device_login_mock.py 127.0.0.1 7400 "$1" "$2" approve >/tmp/login-mock.log 2>&1' sh "$fixture/login.key" "$name"
    # shellcheck disable=SC2016
    lab_compose exec -T systemd sh -c 'for _ in $(seq 1 20); do curl -s -o /dev/null http://127.0.0.1:7400/ && exit 0; sleep 0.2; done; exit 1'
}

install_system_login() {
    # shellcheck disable=SC2016
    lab_compose exec -T "$@" systemd sh -c 'export LATCHET_DOWNLOAD_BASE="$1"; export LATCHET_LOGIN_SERVER="http://127.0.0.1:7400"; curl -fsSL "$LATCHET_DOWNLOAD_BASE/get.sh" | sh -s --' sh "$wan_base/real" 2>&1
}

installer_home=/tmp/installer-home
lab_compose exec -T systemd useradd -m -d "$installer_home" installer
lab_compose exec -T systemd sh -c 'echo "installer ALL=(ALL) NOPASSWD: ALL" > /etc/sudoers.d/installer'

install_user_login() {
    # shellcheck disable=SC2016
    lab_compose exec -T -u installer -e "HOME=$installer_home" systemd sh -c 'export LATCHET_DOWNLOAD_BASE="$1"; export LATCHET_LOGIN_SERVER="http://127.0.0.1:7400"; curl -fsSL "$LATCHET_DOWNLOAD_BASE/get.sh" | sh -s -- --user' sh "$wan_base/real" 2>&1
}

wait_no_proc() { # pattern
    local pat=$1
    for _ in $(seq 1 30); do
        if ! lab_compose exec -T systemd pgrep -f "$pat" >/dev/null 2>&1; then
            return 0
        fi
        sleep 0.5
    done
    return 1
}

# --- Scenario (a): existing state dir -> healthy upgrade + removed recovery ---
step='scenario-a-initial'
start_login_mock box-a
out=$(install_system_login)
grep -Fq 'Connected to lab net as box-a.' <<<"$out"
id_a1=$(node_id_of box-a)
[ -n "$id_a1" ]

step='scenario-a-rerun-healthy'
out=$(install_system_login)
grep -Fq 'Connected as box-a.' <<<"$out"
[ "$(node_id_of box-a)" = "$id_a1" ]

step='scenario-a-removed-while-running'
lab_compose exec -T systemd /usr/local/bin/latchet --state-dir /var/lib/latchet set tun off
lab_compose exec -T node_wan "$server" --data "$LATCHET_LAB_DATA" admin node remove box-a >/dev/null
wait_no_proc '[l]atchet up --state-dir /var/lib/latchet'
# Running daemon exited cleanly (0), systemd did not restart-loop, and stale state.json was cleared.
sleep 3
[ "$(lab_compose exec -T systemd systemctl show -p NRestarts --value latchet.service | tr -d '\r')" = 0 ]
lab_compose exec -T systemd test ! -e /var/lib/latchet/state.json
lab_compose exec -T systemd journalctl -u latchet.service -n 20 --no-pager -o cat | grep -Fq '"event":"removed"'

step='scenario-a-removed-while-stopped-get-sh-recovers'
start_login_mock box-a
out=$(install_system_login -e DISPLAY=:0)
lab_compose exec -T systemd /usr/local/bin/latchet --state-dir /var/lib/latchet --json status | python3 -c 'import json,sys; assert json.load(sys.stdin)["settings"]["tun"] is False'
grep -Fq 'Connected to lab net as box-a.' <<<"$out"
id_a2=$(node_id_of box-a)
[ -n "$id_a2" ] && [ "$id_a2" != "$id_a1" ]
lab_compose exec -T systemd systemctl stop latchet.service
lab_compose exec -T node_wan "$server" --data "$LATCHET_LAB_DATA" admin node remove box-a >/dev/null
# state.json is still on disk (removed while daemon was stopped).
lab_compose exec -T systemd test -f /var/lib/latchet/state.json
start_login_mock box-a
out=$(install_system_login -u installer -e "HOME=$installer_home") || { printf '%s\n' "$out" >&2; exit 1; }
grep -Fq 'This node was removed on the server. Signing in to rejoin...' <<<"$out"
grep -Fq 'Connected to lab net as box-a.' <<<"$out"
id_a3=$(node_id_of box-a)
[ -n "$id_a3" ] && [ "$id_a3" != "$id_a2" ]
[ "$(node_names)" = "box-a" ]

# --- Scenario (b) + (d-offline): wipe state dir, reinstall + login (same name) ---
step='scenario-b-offline-replace'
lab_compose exec -T systemd systemctl stop latchet.service
lab_compose exec -T systemd rm -rf /var/lib/latchet
start_login_mock box-a
out=$(install_system_login)
grep -Fq 'Connected to lab net as box-a.' <<<"$out"
id_b1=$(node_id_of box-a)
[ -n "$id_b1" ] && [ "$id_b1" != "$id_a3" ]
[ "$(node_names)" = "box-a" ]

# --- Scenario (b) + (d-online): old daemon still online when reinstalled ---
step='scenario-b-online-replace'
lab_compose exec -T systemd sh -c 'systemctl stop latchet.service || true; rm -rf /var/lib/latchet'
lab_compose exec -T node_wan "$server" --data "$LATCHET_LAB_DATA" admin node remove box-a >/dev/null
k_old=$(key --max-uses 1)
# shellcheck disable=SC2016
lab_compose exec -T -d systemd sh -c 'LATCHET_JOIN="$1" exec /usr/local/bin/latchet up --state-dir /tmp/old-online --name box-d --json >/tmp/old-online.log 2>&1' sh "$k_old"
for _ in $(seq 1 30); do
    [ -n "$(node_id_of box-d)" ] && break
    sleep 0.5
done
id_d1=$(node_id_of box-d)
[ -n "$id_d1" ]
start_login_mock box-d
out=$(install_system_login)
grep -Fq 'Connected to lab net as box-d.' <<<"$out"
id_d2=$(node_id_of box-d)
[ -n "$id_d2" ] && [ "$id_d2" != "$id_d1" ]
[ "$(node_names)" = "box-d" ]
# Old online daemon must exit cleanly with a replacement message and clear its own state.
wait_no_proc '[o]ld-online'
lab_compose exec -T systemd grep -Fq '"reason":"replaced"' /tmp/old-online.log
lab_compose exec -T systemd test ! -e /tmp/old-online/state.json

# --- Scenario (c): user install <-> system install swap (same name) ---
step='scenario-c-user-to-system'
# Drain the 1-minute per-IP registration rate window before the final swap steps.
sleep 60
# shellcheck disable=SC2016
lab_compose exec -T systemd sh -c 'systemctl disable --now latchet.service 2>/dev/null || true; rm -rf /var/lib/latchet /etc/systemd/system/latchet.service* /usr/local/bin/latchet; if id installer >/dev/null 2>&1; then usermod -d "$1" installer; else useradd -M -d "$1" installer; fi; rm -rf "$1"; mkdir -p "$1"; chown installer:installer "$1"; chmod 0700 "$1"' sh "$installer_home"
lab_compose exec -T node_wan "$server" --data "$LATCHET_LAB_DATA" admin node remove box-d >/dev/null

start_login_mock box-c
out=$(install_user_login) || { printf '%s\n' "$out" >&2; exit 1; }
grep -Fq 'Connected to lab net as box-c.' <<<"$out"
id_c1=$(node_id_of box-c)
[ -n "$id_c1" ]

migration_timeout() {
    started=$SECONDS
    key --max-uses 1 > "$work/migration.key"
    lab_exec systemd iptables -I OUTPUT -p tcp --dport 7300 -j DROP
    # shellcheck disable=SC2016
    if out=$(lab_compose exec -T -e SUDO_USER=installer systemd sh -c '
        export LATCHET_DOWNLOAD_BASE="$1" LATCHET_JOIN="$(cat "$2")"
        curl -fsSL "$1/get.sh" | sh -s -- --name box-new
    ' sh "$wan_base/real" "$fixture/migration.key" 2>&1); then exit 1; fi
    lab_exec systemd iptables -D OUTPUT -p tcp --dport 7300 -j DROP
    [ "$((SECONDS - started))" -ge 60 ]
    grep -Fq 'could not open a connection' <<<"$out"
    if lab_check systemd systemctl is-active --quiet latchet.service ||
        lab_check systemd systemctl is-enabled --quiet latchet.service; then
        echo 'The failed migration left the system service running or enabled.' >&2
        exit 1
    fi
}

step='migration-timeout'
migration_timeout
lab_compose_timeout 30 exec -T -u installer systemd sh -c '
    until "$1/.local/bin/latchet" --state-dir "$1/.latchet" status --ready; do sleep 0.5; done
' sh "$installer_home"

step='migration-timeout-stopped'
lab_compose exec -T -u installer systemd "$installer_home/.local/bin/latchet" --state-dir "$installer_home/.latchet" down
wait_no_proc "$installer_home/.latchet"
migration_timeout
lab_exec systemd test -x "$installer_home/.local/bin/latchet"
wait_no_proc "$installer_home/.latchet"

step='scenario-c-user-to-system'
start_login_mock box-c
out=$(install_system_login -e SUDO_USER=installer) || { printf '%s\n' "$out" >&2; exit 1; }
grep -Fq 'Connected to lab net as box-c.' <<<"$out"
id_c2=$(node_id_of box-c)
[ -n "$id_c2" ] && [ "$id_c2" != "$id_c1" ]
[ "$(node_names)" = "box-c" ]

step='scenario-c-system-to-user'
# $installer_home/.latchet still holds the old (now revoked) state.json;
# get.sh --user must recover automatically, join as box-c, and cause the
# running system daemon to exit cleanly.
lab_compose exec -T systemd test -f "$installer_home/.latchet/state.json"
start_login_mock box-c
out=$(install_user_login) || { printf '%s\n' "$out" >&2; exit 1; }
grep -Fq 'Connected to lab net as box-c.' <<<"$out"
id_c3=$(node_id_of box-c)
[ -n "$id_c3" ] && [ "$id_c3" != "$id_c2" ]
[ "$(node_names)" = "box-c" ]
wait_no_proc '/var/lib/latchet'
lab_compose exec -T systemd test ! -e /var/lib/latchet/state.json
lab_compose exec -T systemd journalctl -u latchet.service -n 20 --no-pager -o cat | grep -Fq '"reason":"replaced"'

# --- Scenario (e): dual daemons on same host (/root/.local/state/latchet vs /var/lib/latchet) ---
step='scenario-e-dual-daemon-guard'
sleep 60
lab_compose exec -T systemd sh -c 'systemctl disable --now latchet.service 2>/dev/null || true; pkill -f "[l]atchet up" 2>/dev/null || true; rm -rf /var/lib/latchet /root/.local/state/latchet /root/.latchet /tmp/dup-a /tmp/dup-b'
lab_compose exec -T node_wan "$server" --data "$LATCHET_LAB_DATA" admin node remove box-c >/dev/null || true

start_login_mock box-e
out=$(install_system_login) || { printf '%s\n' "$out" >&2; exit 1; }
grep -Fq 'Connected to lab net as box-e.' <<<"$out"
# While system service in /var/lib/latchet is running, bare `latchet up` (no --state-dir,
# which would default to /root/.local/state/latchet) MUST refuse with already_running.
set +e
out=$(lab_compose exec -T systemd /usr/local/bin/latchet up --json 2>&1)
rc=$?
set -e
[ "$rc" -ne 0 ]
grep -Fq '"code":"already_running"' <<<"$out"
grep -Fq '/var/lib/latchet' <<<"$out"

# If a second daemon IS explicitly started in /root/.local/state/latchet alongside
# /var/lib/latchet, bare `latchet status` warns on stderr about the second daemon.
k_e2=$(key --max-uses 1)
# shellcheck disable=SC2016
lab_compose exec -T -d systemd sh -c 'LATCHET_JOIN="$1" exec /usr/local/bin/latchet up --state-dir /root/.local/state/latchet --name box-e-extra --json >/tmp/root-up.log 2>&1' sh "$k_e2"
for _ in $(seq 1 30); do
    lab_compose exec -T systemd /usr/local/bin/latchet --state-dir /root/.local/state/latchet status --ready >/dev/null 2>&1 && break
    sleep 0.5
done
out=$(lab_compose exec -T systemd /usr/local/bin/latchet status 2>&1)
grep -Fq 'warning: another Latchet daemon is also running in /var/lib/latchet' <<<"$out"
# And re-running get.sh warns about the extra daemon in /root/.local/state/latchet.
out=$(install_system_login) || { printf '%s\n' "$out" >&2; exit 1; }
grep -Fq 'Another Latchet daemon is running in /root/.local/state/latchet.' <<<"$out"
lab_compose exec -T systemd /usr/local/bin/latchet --state-dir /root/.local/state/latchet down >/dev/null 2>&1 || true
wait_no_proc '/root/.local/state/latchet'

# --- Scenario (f): duplicate node.key across two state directories/processes ---
step='scenario-f-duplicate-key'
lab_compose exec -T systemd systemctl stop latchet.service
lab_compose exec -T systemd rm -rf /tmp/dup-a /tmp/dup-b
k_dup=$(key --max-uses 1)
# shellcheck disable=SC2016
lab_compose exec -T -d systemd sh -c 'LATCHET_JOIN="$1" exec /usr/local/bin/latchet up --state-dir /tmp/dup-a --name box-dup --json >/tmp/dup-a.log 2>&1' sh "$k_dup"
for _ in $(seq 1 30); do
    lab_compose exec -T systemd /usr/local/bin/latchet --state-dir /tmp/dup-a status --ready >/dev/null 2>&1 && break
    sleep 0.5
done
lab_compose exec -T systemd sh -c 'mkdir -p /tmp/dup-b && chmod 0700 /tmp/dup-b && cp /tmp/dup-a/node.key /tmp/dup-a/state.json /tmp/dup-b/'
# shellcheck disable=SC2016
lab_compose exec -T -d systemd sh -c 'exec /usr/local/bin/latchet up --state-dir /tmp/dup-b --json >/tmp/dup-b.log 2>&1'
for _ in $(seq 1 30); do
    lab_compose exec -T systemd /usr/local/bin/latchet --state-dir /tmp/dup-b status --ready >/dev/null 2>&1 && break
    sleep 0.5
done
out=$(lab_compose exec -T systemd /usr/local/bin/latchet --state-dir /tmp/dup-b status 2>&1)
grep -Fq 'Duplicate node key detected' <<<"$out"
# First daemon MUST NOT be revoked and remains registered.
out=$(lab_compose exec -T systemd /usr/local/bin/latchet --state-dir /tmp/dup-a status 2>&1)
grep -Fq 'control  registered' <<<"$out"
lab_compose exec -T systemd /usr/local/bin/latchet --state-dir /tmp/dup-b down >/dev/null 2>&1 || true
lab_compose exec -T systemd /usr/local/bin/latchet --state-dir /tmp/dup-a down >/dev/null 2>&1 || true
wait_no_proc '/tmp/dup-'

stop_login_mock
