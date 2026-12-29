#!/usr/bin/env bash
# Moves an installed node to the latest release with `latchet update`.
#
# The systemd container has a system install made by the installer. Its binary
# is this build with the version number in it lowered by one, so this build is
# the newer release that the control plane and the download site name.
#
#   current       an unprivileged user on the latest release is told so, not asked
#                 for administrator rights
#   notice        latchet status names the newer release and the command
#   needs-root    without a terminal an unprivileged user is told to use sudo,
#                 and nothing changes
#   not-installed a copy the installer did not make says it cannot update itself
#   packaged      our container image is replaced as a whole, so it says the same
#   signed-out    a machine without a node is told to sign in, and nothing changes
#   changed-release  a changed installer, a changed list and this release under
#                 another number are refused, and nothing changes
#   own-session   the update is started in a terminal session that runs through
#                 the node itself. Stopping the node ends the session, and the
#                 update still finishes: new binary, node back, same identity
#   installer     the same for the installer run by hand in such a session
#   up-to-date    a second update changes nothing and does not restart the node
#   signed-out-current  a signed-out machine already on the latest release still
#                 answers updated: false
#
# Usage: lab/scenarios/update.sh
set -euo pipefail
# shellcheck source=/dev/null
source "$(dirname "$0")/../lib.sh"

SCENARIO=update
LATCHET=$(lab_binary latchet)
BIN=/usr/local/bin/latchet
STATE=/var/lib/latchet
SESSION_PORT=2222
step=setup
work=
fixture=
cleanup() {
    local result=$?
    if [ "$result" -ne 0 ]; then
        sysx journalctl -u latchet.service -n 30 --no-pager -o cat >&2 || true
        # shellcheck disable=SC2016
        sysx sh -c 'cat /tmp/latchet-update.*/log' >&2 2>/dev/null || true
    fi
    # shellcheck disable=SC2016
    sysx sh -c 'systemctl disable --now latchet.service; pkill -f "[s]ocat TCP-LISTEN:$1"; true' sh "$SESSION_PORT" >/dev/null 2>&1 || true
    if [ -n "$fixture" ]; then
        # shellcheck disable=SC2016
        lab_compose exec -T node_wan sh -c '
            if [ -r "$1/http.pid" ]; then kill "$(cat "$1/http.pid")"; fi
        ' sh "$fixture" >/dev/null 2>&1 || true
    fi
    lab_stop_helpers node_a
    lab_stop_helpers node_wan
    if [ -n "$work" ]; then rm -r -- "$work"; fi
    if [ "$result" -eq 0 ]; then
        lab_result "$SCENARIO" true 'notice, root check, foreign copy, container image, signed out, changed release, update and installer through their own session, up to date'
    else
        lab_result "$SCENARIO" false "failed at $step"
    fi
}
trap cleanup EXIT

not() { if "$@"; then return 1; fi; }
sysx() { lab_compose exec -T systemd "$@"; }
field() { python3 -c 'import json,sys; d=json.load(sys.stdin); print(eval("d" + sys.argv[1]))' "$1"; }
status() { sysx "$BIN" --json --state-dir "$STATE" status 2>/dev/null; }
installed() { sysx "$BIN" --version | awk '{print $2}' | tr -d '\r'; }
service_pid() { sysx systemctl show -p MainPID --value latchet.service | tr -d '\r'; }
wait_registered() {
    local deadline=$((SECONDS + 60))
    until status | grep -Eq '"state": ?"registered"'; do
        [ "$SECONDS" -lt "$deadline" ] || return 1
        sleep 0.5
    done
}

lab_reset
lab_systemd_boot
lab_network_init
lab_server_start
wan_base="http://$LATCHET_LAB_WAN_IP:8088/real"

step=release-fixture
new=$(lab_compose exec -T node_wan "$LATCHET" --version | awk '{print $2}' | tr -d '\r')
# The same length, so that it can replace the number inside the binary.
old=${new%?}$((${new: -1} - 1))
work=$(mktemp -d "$LAB_SECRETS_DIR/update.XXXXXXXX")
chmod 0755 "$work"
fixture="/lab-secrets/${work##*/}"
mkdir -p "$work/http/real" "$work/image"
lab_compose exec -T node_wan install -m 0755 "$LATCHET" "$fixture/image/latchet"
musl_binary="$ROOT_DIR/target/x86_64-unknown-linux-musl/release/latchet"
[ -x "$musl_binary" ] || bash "$LAB_DIR/build-binaries.sh" musl-cli >&2
install -m 0755 "$musl_binary" "$work/image/latchet-musl"
docker run --rm --name "${LATCHET_LAB_PROJECT}-update-stage" \
    -v "$ROOT_DIR:/src:ro" -v "$work:/fixture" -w /src \
    -e INSTALLER_DIST=/fixture/http/real -e INSTALLER_VERSIONED=1 "$LATCHET_LAB_IMAGE" bash -ec '
        ssh-keygen -q -t ed25519 -N "" -f /fixture/lab.key
        printf "release@latchet.dev namespaces=\"latchet-release\" %s\n" "$(cut -d" " -f1,2 /fixture/lab.key.pub)" > /fixture/lab.signers
        # The programs trust the lab key in place of the release keys.
        python3 - <<"PY"
from pathlib import Path
release = Path("crates/latchet-cli/src/release-signers").read_bytes()
lab = Path("/fixture/lab.signers").read_bytes().ljust(len(release), b"\n")
for program in Path("/fixture/image").iterdir():
    data = program.read_bytes()
    assert data.count(release) == 1, program
    program.write_bytes(data.replace(release, lab))
PY
        mkdir -p /fixture/http/real
        echo "{}" > "/fixture/http/real/latchet-$1.cdx.json"
        scripts/build-release.sh --stage-installer x86_64-unknown-linux-gnu /fixture/image/latchet
        scripts/build-release.sh --stage-installer x86_64-unknown-linux-musl /fixture/image/latchet-musl
        SIGN_KEY=/fixture/lab.key SIGN_PUBLIC_KEY=/fixture/lab.signers \
            scripts/build-release.sh --finalize-installer
        chmod -R a+rX /fixture/http/real
        printf "tag v%s\nversion %s\n" "$1" "$1" > /fixture/http/real/VERSION
    ' sh "$new" >/dev/null
# shellcheck disable=SC2016
lab_exec_detached node_wan sh -c '
    printf "%s\n" "$$" > "$1/http.pid"
    exec python3 -m http.server 8088 --bind "$2" --directory "$1/http"
' sh "$fixture" "$LATCHET_LAB_WAN_IP"
lab_compose exec -T node_wan curl --retry 10 --retry-connrefused --retry-delay 1 -fsS "$wan_base/VERSION" >/dev/null

step=install
# shellcheck disable=SC2016
sysx sh -c '
    export LATCHET_JOIN=$(cat /lab-secrets/join.token) LATCHET_DOWNLOAD_BASE=$1
    curl -fsSL "$1/get.sh" | sh -s -- --no-tun --name target' sh "$wan_base" >&2
make_old() {
    sysx systemctl stop latchet.service
    sysx sed -i "s/${new//./\\.}/$old/g" "$BIN"
    [ "$(installed)" = "$old" ]
    sysx systemctl start latchet.service
    wait_registered
}

# Finding nothing to update needs no administrator rights.
step=current
sysx sh -c 'id installer >/dev/null 2>&1 || useradd -m installer'
current=$(lab_compose exec -T -u installer -e "LATCHET_DOWNLOAD_BASE=$wan_base" systemd "$BIN" --json update)
[ "$(field '["updated"]' <<<"$current")" = False ]

step=old
make_old

step=notice
[ "$(status | field '["update_available"]')" = "$new" ]
sysx "$BIN" --state-dir "$STATE" status | grep -Fx "update   $new is available, run: latchet update"

step=needs-root
refused=$(lab_compose exec -T -u installer -e "LATCHET_DOWNLOAD_BASE=$wan_base" systemd "$BIN" --json update 2>&1) && exit 1
[ "$(field '["code"]' <<<"$refused")" = permission_denied ]
grep -Fq 'with sudo or as root' <<<"$refused"

step=not-installed
sysx cp "$BIN" /tmp/latchet-copy
refused=$(lab_compose exec -T -e "LATCHET_DOWNLOAD_BASE=$wan_base" systemd /tmp/latchet-copy --json update 2>&1) && exit 1
[ "$(field '["code"]' <<<"$refused")" = unsupported ]
[ "$(installed)" = "$old" ]

step=packaged
packaged=/usr/local/share/latchet/packaged
sysx install -D /dev/null "$packaged"
refused=$(lab_compose exec -T -e "LATCHET_DOWNLOAD_BASE=$wan_base" systemd "$BIN" --json update 2>&1) && exit 1
[ "$(field '["code"]' <<<"$refused")" = unsupported ]
sysx rm "$packaged"
[ "$(installed)" = "$old" ]

step=signed-out
sysx systemctl stop latchet.service
sysx mv "$STATE/state.json" "$STATE/state.json.aside"
refused=$(lab_compose exec -T -e "LATCHET_DOWNLOAD_BASE=$wan_base" systemd "$BIN" --json update 2>&1) && exit 1
[ "$(field '["code"]' <<<"$refused")" = not_running ]
[ "$(installed)" = "$old" ]
sysx mv "$STATE/state.json.aside" "$STATE/state.json"
sysx systemctl start latchet.service
wait_registered

# The release keys in the program decide what it installs, whatever the site says.
step=changed-release
refuses() { # [OPTION...]: the update is refused and changes nothing
    local answer
    answer=$(lab_compose exec -T -e "LATCHET_DOWNLOAD_BASE=$wan_base" systemd "$BIN" --json update "$@" 2>&1) && return 1
    [ "$(field '["code"]' <<<"$answer")" = io_error ]
    grep -Fq 'so nothing was changed' <<<"$answer"
    [ "$(installed)" = "$old" ]
}
on_site() { lab_compose exec -T node_wan sh -c "cd '$fixture/http/real' && $1"; }
on_site "cp '$new/get.sh' get.sh.aside && echo '# changed' >> '$new/get.sh'"
refuses
on_site "mv get.sh.aside '$new/get.sh' && cp '$new/SHA256SUMS' sums.aside && echo '# changed' >> '$new/SHA256SUMS'"
refuses
on_site "mv sums.aside '$new/SHA256SUMS' && cp -r '$new' 9.9.9"
refuses --version 9.9.9

# A root shell on a terminal of its own, as an SSH login gives, reached through
# the node. When the connection ends the terminal hangs up.
step=session
lab_exec_detached systemd socat "TCP-LISTEN:$SESSION_PORT,bind=127.0.0.1,fork,reuseaddr" \
    'EXEC:bash -i,pty,setsid,ctty,stderr'
sysx "$BIN" --state-dir "$STATE" expose add "$SESSION_PORT" >/dev/null
# shellcheck disable=SC2016
lab_exec_detached node_a sh -c '
    LATCHET_JOIN=$(cat /lab-secrets/join.token) exec "$1" up --name operator --state-dir /tmp/update-a >/tmp/update-a.log 2>&1' sh "$LATCHET"
for _ in $(seq 1 60); do
    lab_compose exec -T node_a "$LATCHET" --state-dir /tmp/update-a forward add "$SESSION_PORT" "target:$SESSION_PORT" >/dev/null 2>&1 && break
    sleep 0.5
done
in_session() { # COMMAND: typed into the session, which stays open until it is cut
    local command=$1
    # shellcheck disable=SC2016
    lab_compose exec -T node_a sh -c '
        { printf "%s\n" "$2"; sleep 45; } | timeout 50 socat - "TCP:127.0.0.1:$1"' sh "$SESSION_PORT" "$command" >"$work/session.log" 2>&1 || true
    cat "$work/session.log" >&2
}
updated() { # IDENTITY: the new binary runs and the node is who it was
    local deadline=$((SECONDS + 60))
    until [ "$(installed)" = "$new" ] && [ "$(sysx systemctl is-active latchet.service | tr -d '\r')" = active ]; do
        [ "$SECONDS" -lt "$deadline" ] || return 1
        sleep 1
    done
    wait_registered
    [ "$(status | field '["version"]')" = "$new" ]
    [ "$(status | field '["node"]')" = "$1" ]
}
identity=$(status | field '["node"]')

step=own-session
in_session "tty; LATCHET_DOWNLOAD_BASE=$wan_base latchet update"
grep -Fq /dev/pts/ "$work/session.log"
grep -Fq "Updating Latchet $old to $new." "$work/session.log"
updated "$identity"
not grep -q update_available <<<"$(status)"

step=installer
make_old
in_session "export LATCHET_DOWNLOAD_BASE=$wan_base; curl -fsSL $wan_base/get.sh | sh"
updated "$identity"

step=up-to-date
before=$(service_pid)
answer=$(lab_compose exec -T -e "LATCHET_DOWNLOAD_BASE=$wan_base" systemd "$BIN" --json update)
[ "$(field '["updated"]' <<<"$answer")" = False ]
[ "$(service_pid)" = "$before" ]

step=signed-out-current
sysx systemctl stop latchet.service
sysx mv "$STATE/state.json" "$STATE/state.json.aside"
answer=$(lab_compose exec -T -e "LATCHET_DOWNLOAD_BASE=$wan_base" systemd "$BIN" --json update)
[ "$(field '["updated"]' <<<"$answer")" = False ]
answer=$(lab_compose exec -T -e "LATCHET_DOWNLOAD_BASE=$wan_base" systemd "$BIN" --json update --version "$new")
[ "$(field '["updated"]' <<<"$answer")" = False ]
sysx mv "$STATE/state.json.aside" "$STATE/state.json"
