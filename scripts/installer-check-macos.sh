#!/usr/bin/env bash
# Check install, upgrade and uninstall of the system service on a real macOS
# machine, with the installer pointed at a release served from this machine.
# Usage: scripts/installer-check-macos.sh setup OLD_LATCHET NEW_LATCHET SERVER
#        scripts/installer-check-macos.sh a|b|c|d|e|f|h
# OLD_LATCHET and NEW_LATCHET are two builds with different version numbers and
# SERVER is latchet-server. It installs and removes Latchet as root, so it runs
# only on a throwaway GitHub-hosted runner.
set -euo pipefail

[ "${RUNNER_ENVIRONMENT:-}" = github-hosted ] || {
    echo 'This script changes the system it runs on; it runs only on GitHub-hosted runners.' >&2
    exit 2
}

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
W="$RUNNER_TEMP/installer"
export LATCHET_DOWNLOAD_BASE=http://127.0.0.1:18090
PLIST=/Library/LaunchDaemons/com.latchet.daemon.plist
BIN=/usr/local/bin/latchet
COPY=/Library/Latchet/latchet
STATE=/var/lib/latchet
SUFFIX=latchet.internal

fail() { echo "::error::$*"; exit 1; }

publish() { # DIRECTORY BINARY
    local stage="$W/stage" arch=arm64 archive
    [ "$(uname -m)" != x86_64 ] || arch=amd64
    archive="latchet-darwin-$arch.tar.gz"
    rm -rf "$stage"
    mkdir -p "$stage/launchd" "$1"
    cp "$2" "$stage/latchet"
    cp "$ROOT/packaging/launchd/com.latchet.daemon.plist" "$stage/launchd/"
    tar -czf "$1/$archive" -C "$stage" latchet launchd
    (cd "$1" && shasum -a 256 "$archive" > SHA256SUMS)
    ssh-keygen -q -Y sign -f "$W/key" -n latchet-release "$1/SHA256SUMS"
}

setup() { # OLD NEW SERVER
    mkdir -p "$W"
    cp "$3" "$W/latchet-server"
    cp "$1" "$W/latchet"
    "$1" --version | awk '{print $2}' > "$W/old-version"
    "$2" --version | awk '{print $2}' > "$W/new-version"
    ssh-keygen -q -t ed25519 -N '' -C smoke -f "$W/key"
    publish "$W/release" "$1"
    publish "$W/release/new" "$2"
    sed "s|@LATCHET_ALLOWED_SIGNERS@|smoke namespaces=\"latchet-release\" $(awk '{print $1" "$2}' "$W/key.pub")|" \
        "$ROOT/scripts/get.sh" > "$W/get.sh"
    nohup python3 -m http.server 18090 --bind 127.0.0.1 --directory "$W/release" > "$W/web.log" 2>&1 &
    "$W/latchet-server" --json --data "$W/server" init \
        --listen 127.0.0.1:17300 --relay 127.0.0.1:17301 --advertise 127.0.0.1 > "$W/network.json"
    python3 -c 'import json,sys;print(json.load(open(sys.argv[1]))["join_key"])' "$W/network.json" > "$W/join-key"
    nohup "$W/latchet-server" --data "$W/server" run > "$W/server.log" 2>&1 &
    for _ in $(seq 1 60); do
        curl -fsS "$LATCHET_DOWNLOAD_BASE/new/SHA256SUMS" >/dev/null 2>&1 && return
        sleep 1
    done
    fail 'the release server did not start'
}

# Runs the installer; its output is shown and kept in $W/out.
install_latchet() {
    local status=0
    sh "$W/get.sh" "$@" </dev/null > "$W/out" 2>&1 || status=$?
    sed 's/^/    | /' "$W/out"
    echo "installer exit: $status"
    return "$status"
}
join_and_install() { LATCHET_JOIN="$(cat "$W/join-key")" install_latchet --tun "$@"; }

status_json() { sudo "$BIN" status --json --state-dir "$STATE" 2>/dev/null; }
field() { status_json | python3 -c 'import json,sys;v=json.load(sys.stdin)
for k in sys.argv[1].split("."): v=v[k]
print(v)' "$1"; }
wait_registered() {
    for _ in $(seq 1 60); do
        [ "$(field control.state 2>/dev/null || true)" != registered ] || return 0
        sleep 1
    done
    fail 'the node is not registered'
}
loaded() { sudo launchctl print system/com.latchet.daemon >/dev/null 2>&1; }
daemon_pid() { pgrep -f "^$COPY up" | head -1 || true; }
version_of() { "$1" --version | awk '{print $2}'; }

# Nothing of an earlier case stays.
reset_machine() {
    sudo chflags nouchg "$COPY" 2>/dev/null || true
    if [ -x "$BIN" ]; then sudo "$BIN" uninstall --purge --yes >/dev/null 2>&1 || true; fi
    sudo launchctl bootout system/com.latchet.daemon >/dev/null 2>&1 || true
    sudo pkill -f "^$COPY up" || true
    sudo rm -rf /Library/Latchet /var/lib/latchet /etc/latchet
    sudo rm -f "$PLIST" "$BIN" /var/log/latchet.log
}

assert_removed() {
    [ -z "$(daemon_pid)" ] || fail 'the daemon is still running'
    ! loaded || fail 'launchd still has the job'
    [ ! -e "$PLIST" ] || fail 'the plist is left'
    [ ! -e "$BIN" ] || fail "$BIN is left"
    [ ! -e /Library/Latchet ] || fail '/Library/Latchet is left'
}

case_a() {
    join_and_install --name mac-a || fail 'the first install failed'
    wait_registered
    local id pid
    id="$(field node)"
    pid="$(daemon_pid)"
    echo "node $id, daemon $pid"
    install_latchet || fail 'running the installer again failed'
    wait_registered
    [ "$(field node)" = "$id" ] || fail 'the node ID changed after running the installer again'
    [ -n "$(daemon_pid)" ] || fail 'no daemon after running the installer again'
    pid="$(daemon_pid)"
    LATCHET_VERSION=new install_latchet || fail 'the upgrade failed'
    wait_registered
    [ "$(field node)" = "$id" ] || fail 'the node ID changed in the upgrade'
    [ "$(version_of "$COPY")" = "$(cat "$W/new-version")" ] || fail 'the service does not have the new program'
    [ "$(daemon_pid)" != "$pid" ] || fail 'the daemon was not restarted'
    echo "same node ID after a second run and an upgrade to $(version_of "$COPY")"

    # A stopped service: the command the CLI names brings it back.
    sudo launchctl bootout system/com.latchet.daemon
    for _ in $(seq 1 30); do loaded || break; sleep 1; done
    # shellcheck disable=SC2024 # the file belongs to this user
    sudo "$BIN" status > "$W/out" 2>&1 && fail 'status succeeded with the service stopped'
    cat "$W/out"
    grep -q 'sudo latchet up' "$W/out" || fail 'the message does not say how to start the service'
    sudo "$BIN" up </dev/null || fail 'sudo latchet up failed'
    wait_registered
    loaded || fail 'the node does not run as the service'
    [ "$(field node)" = "$id" ] || fail 'the node ID changed'
}

case_b() {
    join_and_install --name mac-b || fail 'the first install failed'
    wait_registered
    sudo chflags uchg "$COPY"
    local status=0
    LATCHET_VERSION=new install_latchet || status=$?
    [ "$status" -ne 0 ] || fail 'the upgrade succeeded although the program cannot be replaced'
    grep -q "$COPY" "$W/out" || fail 'the message does not name what could not be replaced'
    grep -q 'Started the node again' "$W/out" || fail 'the message does not say the node was started again'
    wait_registered
    [ -n "$(daemon_pid)" ] || fail 'no daemon is running'
    [ "$(version_of "$COPY")" = "$(cat "$W/old-version")" ] || fail 'the program changed although it is immutable'
}

# Runs a command in a terminal of its own and answers its question, as the
# person who copied it would.
answer_yes() { # COMMAND
    python3 -c '
import os, pty, select, sys, time
pid, fd = pty.fork()
if pid == 0:
    os.execvp("sh", ["sh", "-c", sys.argv[1]])
seen, sent, deadline = b"", False, time.time() + 60
while time.time() < deadline:
    if not select.select([fd], [], [], 1)[0]:
        continue
    try:
        data = os.read(fd, 1024)
    except OSError:
        data = b""
    if not data:
        sys.exit(os.waitstatus_to_exitcode(os.waitpid(pid, 0)[1]))
    sys.stdout.buffer.write(data)
    sys.stdout.flush()
    seen += data
    if not sent and b"Proceed? [y/N]" in seen:
        time.sleep(1)
        os.write(fd, b"y\n")
        sent = True
print("\nthe command did not end", flush=True)
os.system("ps ax -o pid,ppid,pgid,tpgid,tty,stat,command | grep -E \"[s]udo|[l]atchet\"; stty -a < /dev/$(ps -o tty= -p %d)" % pid)
os.system("sudo pkill -9 -f \"latchet uninstall\"")
sys.exit(5)
' "$1"
}

case_c() {
    local key='latchet1_aebagbafaydqqcikbmga2dqpca.lropxugvofkmpwcqqufmu5pmde.join.invalid' status=0 command
    LATCHET_JOIN="$key" install_latchet --tun || status=$?
    [ "$status" -ne 0 ] || fail 'a bad join key was accepted'
    ! grep -q "$key" "$W/out" || fail 'the join key was printed'
    [ ! -e "$PLIST" ] || fail 'the plist is left, so the node starts at the next boot'
    ! loaded || fail 'launchd still has the job'
    [ -z "$(daemon_pid)" ] || fail 'the daemon is still running'
    command="$(sed -n 's/^    \(sudo .*uninstall.*\)$/\1/p' "$W/out" | head -1)"
    [ -n "$command" ] || fail 'the installer printed no command to remove it'
    echo "running the printed command: $command"
    answer_yes "$command" || fail "the printed command failed with $?"
    assert_removed
}

case_d() {
    [ ! -e /usr/local/bin.saved ] || fail '/usr/local/bin.saved is in the way'
    sudo mv /usr/local/bin /usr/local/bin.saved
    trap 'sudo rm -f /usr/local/bin/latchet; sudo rmdir /usr/local/bin 2>/dev/null; sudo mv /usr/local/bin.saved /usr/local/bin; dump' EXIT
    join_and_install --name mac-d || fail 'the install failed without /usr/local/bin'
    wait_registered
    local mode
    mode="$(stat -f '%Lp %Su' /usr/local/bin)"
    echo "/usr/local/bin: $mode"
    [ "$mode" = '755 root' ] || fail "/usr/local/bin was created as $mode"
    sudo "$BIN" uninstall --yes
}

case_e() {
    join_and_install --name mac-e || fail 'the install failed'
    wait_registered
    sudo rm "$PLIST"
    sudo "$BIN" uninstall --yes || fail 'uninstall failed'
    assert_removed
}

utuns() { ifconfig -l | tr ' ' '\n' | grep '^utun' | sort || true; }

case_f() {
    local before new device
    before="$(utuns)"
    join_and_install --name mac-f || fail 'the install failed'
    wait_registered
    for _ in $(seq 1 30); do [ -f "/etc/resolver/$SUFFIX" ] && break; sleep 1; done
    [ -f "/etc/resolver/$SUFFIX" ] || fail 'no resolver file was written, so this check would prove nothing'
    new="$(comm -13 <(echo "$before") <(utuns))"
    [ -n "$new" ] || fail 'no utun device appeared, so this check would prove nothing'
    echo "devices added: $new"
    netstat -rn | grep -E "$(echo "$new" | paste -sd'|' -)" || true
    sudo "$BIN" uninstall --yes || fail 'uninstall failed'
    assert_removed
    sleep 3
    for device in $new; do
        ! ifconfig "$device" >/dev/null 2>&1 || { ifconfig "$device"; fail "$device is left"; }
        ! netstat -rn | grep -w "$device" || fail "routes through $device are left"
    done
    ! grep -ls '^# latchet[^:]*:' /etc/resolver/* /etc/hosts || fail 'DNS settings are left'
    ! scutil --dns | grep -n "$SUFFIX" || fail 'the suffix is still in the resolver configuration'
    curl -fsS -o /dev/null --max-time 20 --retry 2 https://github.com/robots.txt || fail 'the machine lost the internet'
    echo 'routes, DNS settings and the device are gone; the internet is reachable'
}

case_h() {
    join_and_install --name mac-h || fail 'the install failed'
    wait_registered
    admin() { "$W/latchet-server" --json --data "$W/server" admin "$@"; }
    rm -rf "$W/db"
    LATCHET_JOIN="$(cat "$W/join-key")" nohup "$W/latchet" up --state-dir "$W/db" --name db > "$W/db.log" 2>&1 &
    trap 'sudo "$BIN" set exit-node off --state-dir "$STATE" || true; "$W/latchet" down --state-dir "$W/db" || true; dump' EXIT
    for _ in $(seq 1 60); do "$W/latchet" status --json --state-dir "$W/db" 2>/dev/null | grep -q '"registered"' && break; sleep 1; done
    "$W/latchet" set router on --state-dir "$W/db"
    echo '{"rules":[{"src":["*"],"dst":["*"],"ports":["*"]}],"tests":[],"endpoints":[],"routes":[{"name":"exit","via":"node:db","targets":["0.0.0.0/0"],"ports":["tcp:8080"],"src":["*"]}]}' > "$W/policy.json"
    local id gateway tunnel
    id="$(admin policy propose "$W/policy.json" | python3 -c 'import json,sys;print(json.load(sys.stdin)["id"])')"
    admin policy apply "$id" --yes-i-reviewed "$id"
    for _ in $(seq 1 30); do sudo "$BIN" routes --state-dir "$STATE" | grep -q '0\.0\.0\.0/0' && break; sleep 1; done
    leaves_by() { route -n get -inet "$1" | awk '/interface:/ {print $2}'; }
    # GitHub cancels a run whose machine it cannot reach for a while, so all
    # but the range of the address checked here and private ranges keeps a
    # direct way.
    gateway="$(route -n get -inet default | awk '/gateway:/ {print $2}')"
    sudo bash -c '
        for n in $(seq 2 223); do
            case $n in 9|10|100|127|169|172|192) ;; *) route -qn add -net "$n.0.0.0/8" "$1" ;; esac
        done
        route -qn add -net 172.128.0.0/9 "$1"
        route -qn add -net 192.30.252.0/22 "$1"
    ' _ "$gateway" > /dev/null
    sudo "$BIN" set exit-node on --state-dir "$STATE"
    for _ in $(seq 1 30); do case "$(leaves_by 9.9.9.9)" in utun*) break ;; esac; sleep 1; done
    tunnel="$(leaves_by 9.9.9.9)"
    case "$tunnel" in utun*) ;; *) fail "the exit node is not in use: 9.9.9.9 leaves by $tunnel" ;; esac
    # The half as this device holds it, not the one scoped to the network card.
    half_there() { netstat -rn -f inet | awk -v d="$tunnel" '$1 == "0/1" && $3 !~ /I/ && $4 == d { found = 1 } END { exit !found }'; }
    half_there || { netstat -rn -f inet | head -20; fail 'the 0.0.0.0/1 route is not in the table'; }
    sudo route -n delete -net 0.0.0.0/1
    ! half_there || fail 'the route was not removed, so this check would prove nothing'
    local started=$SECONDS
    while ! half_there; do
        [ $((SECONDS - started)) -lt 30 ] || { netstat -rn -f inet | head -20; fail 'the removed 0.0.0.0/1 route did not come back within 30 s'; }
        sleep 1
    done
    echo "0.0.0.0/1 came back on $tunnel after $((SECONDS - started)) s"
    sudo "$BIN" set exit-node off --state-dir "$STATE"
}

dump() {
    local status=$?
    [ "$status" -ne 0 ] || return 0
    for f in /var/log/latchet.log "$W/server.log" "$W/db.log"; do
        [ -f "$f" ] && { echo "== $f"; sudo tail -n 40 "$f"; }
    done
    return "$status"
}

if [ "$1" = setup ]; then
    setup "$2" "$3" "$4"
else
    trap dump EXIT
    reset_machine
    "case_$1"
    echo "case $1 passed"
fi
