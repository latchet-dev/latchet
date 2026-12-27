#!/usr/bin/env bash
# systemd: the packaged service units in a real systemd environment.
#
# The lab's systemd container boots systemd as PID 1 (see the privileged note
# in lab/compose.yml) and runs systemd-resolved. The scenario installs the
# units from the repository checkout, mounted at /latchet-packaging, and runs
# the binaries from the shared target build: the same unit files
# scripts/package.sh ships in the release archives.
#
#   daemon       latchet.service joins the lab network with --tun --dns, the
#                per-link resolver configuration points the latchet0 link at
#                the reserved answerer, /etc/resolv.conf keeps pointing at the
#                resolved stub, a panic (test-panic build) exits with 101 and
#                leaves no core, a panic or a SIGABRT or SIGKILL is followed by
#                a systemd restart that comes back with its link
#                configuration, and systemctl stop removes the per-link
#                configuration again
#   hardening    inside the daemon's own mount namespace /etc is not writable
#                except the hosts file, and the state directory is, with the
#                unit's default ReadWritePaths; the daemon's managed block is
#                in /etc/hosts; the packaged drop-in is what grants all of /etc
#   no-resolved  with systemd-resolved stopped, the drop-in is installed and
#                the daemon, asked for --dns=resolv-conf, takes the managed
#                resolver block path: the block
#                lands in /etc/resolv.conf, the answerer answers on the
#                reserved address, /etc is writable in the namespace, and a
#                stop restores the file byte for byte
#   server       latchet-server.service starts and stops
#   relay        latchet-relay.service starts and stops
#   security     systemd-analyze security scores of the units, recorded in the
#                detail string; the daemon score is taken with the default unit
#                (no drop-in) and once more with the drop-in installed
#
# The control plane runs on node_wan as in every scenario; the systemd
# container only hosts the three units.
#
# Usage: lab/scenarios/systemd.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="systemd"
LATCHET="$(lab_binary latchet)"
SERVER="$(lab_binary latchet-server)"
SUFFIX="$(sed -n "s/^pub const DOMAIN_SUFFIX: &str = \"\(.*\)\";/\1/p" "$ROOT_DIR/crates/latchet-proto/src/naming.rs")"
RESOLVER_ADDR="$(sed -n "s/^pub const DNS_OVERLAY_ADDR: Ipv4Addr = Ipv4Addr::new(\(.*\));/\1/p" "$ROOT_DIR/crates/latchet-proto/src/naming.rs" | tr -d ' ')"
RESOLVER="$(printf '%s' "$RESOLVER_ADDR" | awk -F, '{print $1"."$2"."$3"."$4}')"
DATA="$LATCHET_LAB_DATA"
SECRETS="$LAB_SECRETS_DIR"
# Inside the systemd container: the checkout's packaging directory and the
# binaries from the shared target build.
UNITS_SRC="/latchet-packaging"
UNIT_DIR="/etc/systemd/system"
STATE_SERVER="/var/lib/latchet-server"

detail=""
ok=true
pass_step() { detail="${detail}$1:ok;"; }
fail_step() { detail="${detail}$1:FAIL($2);"; ok=false; }

json_field() {
    python3 -c "import json,sys; print(json.load(sys.stdin).get('$1',''))" 2>/dev/null
}

# Print the overall exposure score systemd-analyze reports for one unit; empty
# when the unit cannot be analysed.
security_score() { # UNIT
    lab_compose exec -T systemd sh -c "systemd-analyze security $1 2>/dev/null" \
        | tr -d "$(printf '\\r')" | sed -n 's/.*Overall exposure level for [^:]*: //p'
}

# MainPID of the daemon unit, empty when the unit is not running.
main_pid_of() {
    lab_compose exec -T systemd systemctl show -p MainPID --value latchet.service 2>/dev/null \
        | tr -d "$(printf '\\r')"
}

cleanup() {
    lab_compose exec -T systemd sh -c "
        systemctl stop latchet.service latchet-server.service latchet-relay.service >/dev/null 2>&1
        rm -f $UNIT_DIR/latchet.service $UNIT_DIR/latchet-server.service $UNIT_DIR/latchet-relay.service /etc/latchet/join.env /etc/latchet/relay.env
        rm -rf $UNIT_DIR/latchet.service.d
        rm -f /etc/latchet-nsenter-probe /var/lib/latchet/nsenter-probe
        systemctl unmask systemd-resolved.service >/dev/null 2>&1
        systemctl daemon-reload >/dev/null 2>&1
        rm -rf /etc/latchet
    " >/dev/null 2>&1 || true
    for service in systemd node_wan; do
        lab_stop_helpers "$service" || true
    done
}
trap cleanup EXIT

# --- 0. prerequisites that need no container ---------------------------------
if [ -z "$SUFFIX" ] || [ -z "$RESOLVER" ]; then
    lab_result "$SCENARIO" false "naming.rs has no suffix or reserved address"
    exit 1
fi

# --- 1. topology, control plane, systemd boot --------------------------------
mkdir -p "$SECRETS"
lab_reset
if ! lab_systemd_boot; then
    lab_result "$SCENARIO" false "the systemd container did not boot; a privileged container is required (see lab/compose.yml)"
    exit 1
fi
# Everything below runs inside the systemd container, so the image has to
# carry the packages and the checkout has to carry the units.
for unit in latchet latchet-server latchet-relay; do
    if ! lab_compose exec -T systemd test -f "$UNITS_SRC/systemd/$unit.service"; then
        lab_result "$SCENARIO" false "packaging/systemd/$unit.service is missing from the /latchet-packaging mount"
        exit 1
    fi
done
if ! lab_compose exec -T systemd test -f "$UNITS_SRC/systemd/latchet.service.d/resolv-conf.conf"; then
    lab_result "$SCENARIO" false "packaging/systemd/latchet.service.d/resolv-conf.conf is missing from the /latchet-packaging mount"
    exit 1
fi
if ! lab_compose exec -T systemd "$LATCHET" up --help 2>/dev/null | grep -q -- '--dns'; then
    lab_result "$SCENARIO" false "the latchet binary has no --dns flag"
    exit 1
fi
if ! lab_compose exec -T systemd sh -c 'command -v resolvectl >/dev/null && command -v systemd-analyze >/dev/null && command -v nsenter >/dev/null'; then
    lab_result "$SCENARIO" false "the lab image has no systemd-resolved, systemd-analyze or nsenter; run lab/build-image.sh --force"
    exit 1
fi
if ! lab_systemd_resolved_up; then
    lab_result "$SCENARIO" false "systemd-resolved did not start"
    exit 1
fi
if ! lab_network_init || ! lab_server_start; then
    lab_result "$SCENARIO" false "the control plane did not start"
    exit 1
fi
# Each line is one argument: --network-key and its path, or neither.
mapfile -t lock_args < <(lab_lock_args)
node_token="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin key create --tags saas --reusable "${lock_args[@]}" | json_field token)"
if [ -z "$node_token" ]; then
    lab_result "$SCENARIO" false "the join key was not created"
    exit 1
fi
printf '%s' "$node_token" > "$SECRETS/s45-join.token"

# --- 2. install the packaged units --------------------------------------------
# The daemon unit is User=root; the server and relay units run as their own
# users. The container has no fixed users, so create the service accounts the
# units name. The daemon unit resolves the join key through its
# EnvironmentFile; a state directory from an earlier run would not need it, but
# a fresh container does. The resolver drop-in is deliberately not installed
# here: the default unit is the configuration under test first.
if ! lab_compose exec -T systemd sh -s <<'SH'
for name in latchet latchet-server latchet-relay; do
    id -u "$name" >/dev/null 2>&1 || useradd --system --no-create-home --shell /usr/sbin/nologin "$name"
done
install -d -m 0755 /etc/latchet
install -m 0755 /latchet-target/x86_64-unknown-linux-gnu/release/latchet /usr/local/bin/latchet
install -m 0755 /latchet-target/x86_64-unknown-linux-gnu/release/latchet-server /usr/local/bin/latchet-server
install -m 0755 /latchet-target/x86_64-unknown-linux-gnu/release/latchet-relay /usr/local/bin/latchet-relay
printf 'LATCHET_JOIN=%s\nLATCHET_DATA_PLANE_THREAD=%s\n' \
    "$(cat /lab-secrets/s45-join.token)" "$LATCHET_DATA_PLANE_THREAD" > /etc/latchet/join.env
chown root:root /etc/latchet/join.env && chmod 0600 /etc/latchet/join.env
printf 'LATCHET_SERVER_KEY=%s\nLATCHET_RELAY_ADVERTISE=%s.40:7301\n' "$(cat /lab-secrets/server.key)" "${LAB_NET_WAN:-172.30.0}" > /etc/latchet/relay.env
chmod 0600 /etc/latchet/relay.env
install -m 0644 /latchet-packaging/systemd/latchet.service /etc/systemd/system/latchet.service
install -m 0644 /latchet-packaging/systemd/latchet-server.service /etc/systemd/system/latchet-server.service
install -m 0644 /latchet-packaging/systemd/latchet-relay.service /etc/systemd/system/latchet-relay.service
systemctl daemon-reload
SH
then
    lab_result "$SCENARIO" false "the units could not be installed"
    exit 1
fi
pass_step "units-installed"

# --- 3. the daemon unit with per-link DNS --------------------------------------
# systemd-resolved rewrites /etc/resolv.conf to its stub (or the container
# image shipped one); the baseline is taken right before the daemon starts.
resolv_before="$(lab_compose exec -T systemd sh -c 'md5sum /etc/resolv.conf' 2>/dev/null | tr -d "$(printf '\\r')")"
if ! lab_compose exec -T systemd sh -c 'systemctl start latchet.service'; then
    lab_compose exec -T systemd journalctl -u latchet --no-pager -n 30 >&2 2>/dev/null || true
    fail_step "daemon.start" "systemctl start latchet failed"
    lab_result "$SCENARIO" "$ok" "$detail"
    exit 1
fi
pass_step "daemon.start"

# 3a. the daemon came up and registered.
name=""
for _ in $(seq 1 60); do
    out="$(lab_compose exec -T systemd "$LATCHET" --json --state-dir /var/lib/latchet status 2>/dev/null || true)"
    # The status document nests the control state under "control"."state";
    # grep is enough to see that the daemon registered.
    if printf '%s' "$out" | grep -q '"state": *"registered"'; then
        name="$(printf '%s' "$out" | json_field name)"
        break
    fi
    sleep 0.5
done
if [ -n "$name" ]; then
    pass_step "daemon.registered"
else
    fail_step "daemon.registered" "the daemon did not register; status: $(printf '%s' "$out" | head -c 200)"
fi

# 3b. the default unit keeps /etc read-only inside the daemon's own mount
# namespace, while the state directory stays writable. The probe enters the
# mount namespace of the running MainPID, so it sees exactly the read-only
# remounts the daemon sees.
main_pid=""
for _ in $(seq 1 20); do
    main_pid="$(main_pid_of)"
    if [ -n "$main_pid" ] && [ "$main_pid" != "0" ]; then
        break
    fi
    sleep 0.25
done
if [ -z "$main_pid" ] || [ "$main_pid" = "0" ]; then
    fail_step "hardening.etc-read-only" "latchet.service reports no MainPID"
else
    if lab_compose exec -T systemd sh -c "nsenter -t $main_pid -m -- sh -c 'printf probe > /var/lib/latchet/nsenter-probe'"; then
        lab_compose exec -T systemd rm -f /var/lib/latchet/nsenter-probe >/dev/null 2>&1 || true
        pass_step "hardening.state-dir-writable"
    else
        fail_step "hardening.state-dir-writable" "the state directory is not writable inside the daemon mount namespace"
    fi
    if probe="$(lab_compose exec -T systemd sh -c "nsenter -t $main_pid -m -- sh -c 'printf probe > /etc/latchet-nsenter-probe' 2>&1")"; then
        lab_compose exec -T systemd rm -f /etc/latchet-nsenter-probe >/dev/null 2>&1 || true
        fail_step "hardening.etc-read-only" "writing /etc succeeded inside the daemon mount namespace"
    else
        case "$probe" in
            *"Read-only file system"*|*"Permission denied"*|*"Operation not permitted"*)
                pass_step "hardening.etc-read-only" ;;
            *)
                fail_step "hardening.etc-read-only" "the /etc write failed for an unexpected reason: $probe" ;;
        esac
    fi
    # The one file the daemon may edit under /etc is the hosts file, and it can
    # only be edited in place: a rename needs the read-only directory.
    if lab_compose exec -T systemd sh -c "nsenter -t $main_pid -m -- sh -c 'cat /etc/hosts > /dev/null && : >> /etc/hosts'" 2>/dev/null; then
        pass_step "hardening.hosts-writable"
    else
        fail_step "hardening.hosts-writable" "/etc/hosts is not writable inside the daemon mount namespace"
    fi
    if lab_compose exec -T systemd sh -c "nsenter -t $main_pid -m -- sh -c 'printf x > /etc/.latchet-hosts-probe'" >/dev/null 2>&1; then
        lab_compose exec -T systemd rm -f /etc/.latchet-hosts-probe >/dev/null 2>&1 || true
        fail_step "hardening.hosts-only" "a new file in /etc could be created next to the hosts file"
    else
        pass_step "hardening.hosts-only"
    fi
fi
# The daemon wrote its managed block of node names into the hosts file through
# the sandbox, and did not report the file as read-only.
if lab_compose exec -T systemd grep -q 'managed host names below' /etc/hosts; then
    pass_step "daemon.hosts-block-written"
else
    fail_step "daemon.hosts-block-written" "the managed block is not in /etc/hosts"
fi
if lab_compose exec -T systemd sh -c "journalctl -u latchet.service -o cat --no-pager | grep -q 'managed hosts block could not be written'"; then
    fail_step "daemon.hosts-no-warning" "the daemon reported that it could not write the hosts file"
else
    pass_step "daemon.hosts-no-warning"
fi

# 3c. the per-link configuration exists: the latchet0 link points at the
# answerer and routes the network suffix.
installed=false
for _ in $(seq 1 40); do
    state="$(lab_compose exec -T systemd resolvectl status latchet0 2>/dev/null | tr -d "$(printf '\\r')")"
    # The suffix is both a routing and a search domain, and resolved shows a
    # domain that is both without the routing mark.
    if printf '%s' "$state" | grep -q "$RESOLVER" && printf '%s' "$state" | grep -Eq "(^|[[:space:]])~?$SUFFIX([[:space:]]|$)"; then
        installed=true
        break
    fi
    sleep 0.5
done
if [ "$installed" = true ]; then
    pass_step "daemon.link-dns"
else
    fail_step "daemon.link-dns" "$(lab_compose exec -T systemd resolvectl status latchet0 2>&1 | tr '\n' ' ' | head -c 200)"
fi

# 3d. /etc/resolv.conf still names the resolved stub.
stub="$(lab_compose exec -T systemd sh -c 'grep "^nameserver" /etc/resolv.conf' 2>/dev/null | tr -d "$(printf '\\r')" | head -1)"
case "$stub" in
    *127.0.0.53*) pass_step "daemon.resolv-conf-is-stub" ;;
    *) fail_step "daemon.resolv-conf-is-stub" "resolv.conf nameserver: $stub" ;;
esac
resolv_after="$(lab_compose exec -T systemd sh -c 'md5sum /etc/resolv.conf' 2>/dev/null | tr -d "$(printf '\\r')")"
if [ -n "$resolv_before" ] && [ "$resolv_before" = "$resolv_after" ]; then
    pass_step "daemon.resolv-conf-untouched"
else
    fail_step "daemon.resolv-conf-untouched" "before=$resolv_before after=$resolv_after"
fi

# 3e. the split DNS path answers: the stub forwards the suffix to the link,
# and the link forwards it to the daemon's answerer.
peer_answer="$(lab_compose exec -T systemd sh -c "dig +short +time=3 +tries=2 @127.0.0.53 '$name.$SUFFIX' 2>/dev/null" | tr -d "$(printf '\\r')" | head -1)"
if [ -n "$peer_answer" ]; then
    pass_step "daemon.stub-answers-suffix"
else
    fail_step "daemon.stub-answers-suffix" "answer=$peer_answer for $name.$SUFFIX via stub"
fi

# 3f. a daemon that dies is started again by systemd, and a panic leaves no
# core file. The release CLI is built with panic=abort, and its panic hook
# exits with status 101 before the abort, so a panic must look like an ordinary
# failed exit; SIGABRT (what an abort without the hook would be) and SIGKILL are
# the ways to die without any cleanup. After each, systemd starts a new process,
# which registers again and puts the per-link resolver configuration back on a
# fresh latchet0. A drop-in lifts the core size limit for these checks, so an
# abort would leave a core where core_pattern points; the SIGABRT kill is the
# control that shows such a core is found.
SYS_CR="$(printf '\r')"
sysd() { lab_compose exec -T systemd "$@" | tr -d "$SYS_CR"; }
core_pattern="$(sysd cat /proc/sys/kernel/core_pattern)"
case "$core_pattern" in
    '|'*) core_dir="" ;;
    /*) core_dir="$(dirname "$core_pattern")" ;;
    *) core_dir=/var/lib/latchet ;;  # relative to the daemon's working directory
esac
core_count() { sysd sh -c "ls -1 '$core_dir' 2>/dev/null | grep -c '^core' || true"; }
clear_cores() { sysd sh -c "rm -f '$core_dir'/core*" >/dev/null 2>&1 || true; }
exits_101() { sysd sh -c "journalctl -u latchet.service -o cat --no-pager | grep -c 'code=exited, status=101' || true"; }
restarts() { sysd systemctl show -p NRestarts --value latchet.service; }

# Waits until the daemon is registered and latchet0 points at the answerer.
wait_recovered() {
    for _ in $(seq 1 60); do
        out="$(sysd "$LATCHET" --json --state-dir /var/lib/latchet status 2>/dev/null || true)"
        state="$(sysd resolvectl status latchet0 2>/dev/null || true)"
        if printf '%s' "$out" | grep -q '"state": *"registered"' && printf '%s' "$state" | grep -q "$RESOLVER"; then
            return 0
        fi
        sleep 0.5
    done
    return 1
}

# Waits for a MainPID other than $1; prints it, or nothing after 30 s.
wait_new_pid() {
    local pid
    for _ in $(seq 1 60); do
        pid="$(main_pid_of)"
        if [ -n "$pid" ] && [ "$pid" != 0 ] && [ "$pid" != "$1" ]; then
            printf '%s' "$pid"
            return
        fi
        sleep 0.5
    done
}

# Checks the restarted daemon: registered, one latchet0, names answer.
check_recovered() { # STEP
    local relinked=true links answer
    wait_recovered || relinked=false
    links="$(sysd sh -c 'ip -o link show | grep -c "latchet0"')"
    answer="$(sysd sh -c "dig +short +time=3 +tries=2 @127.0.0.53 '$name.$SUFFIX' 2>/dev/null" | head -1)"
    if [ "$relinked" = true ] && [ "$links" = 1 ] && [ -n "$answer" ]; then
        pass_step "$1.recovered"
    else
        fail_step "$1.recovered" "registered+link-dns=$relinked latchet0-links=$links answer=$answer"
    fi
}

# Swaps the daemon binary and restarts the unit on it.
run_binary() { # PATH
    lab_compose exec -T systemd sh -c "install -m 0755 '$1' /usr/local/bin/latchet && systemctl restart latchet.service" &&
        wait_recovered
}

crash_restart() { # SIGNAL
    local signal="$1" old_pid new_pid before after cores
    old_pid="$(main_pid_of)"
    before="$(restarts)"
    clear_cores
    if [ -z "$old_pid" ] || [ "$old_pid" = 0 ]; then
        fail_step "crash.$signal" "latchet.service reports no MainPID"
        return
    fi
    lab_compose exec -T systemd kill -s "$signal" "$old_pid"
    new_pid="$(wait_new_pid "$old_pid")"
    after="$(restarts)"
    if [ -z "$new_pid" ] || [ "$after" != "$((before + 1))" ]; then
        fail_step "crash.$signal.restarted" "pid $old_pid -> ${new_pid:-none}, NRestarts $before -> $after"
        return
    fi
    pass_step "crash.$signal.restarted"
    if [ "$signal" = ABRT ]; then
        cores="$(core_count)"
        if [ -n "$core_dir" ] && [ "${cores:-0}" -ge 1 ]; then
            pass_step "crash.ABRT.core-control"
        else
            fail_step "crash.ABRT.core-control" "an abort left no core in '${core_dir:-?}' (core_pattern $core_pattern), so the panic check cannot see one either"
        fi
        clear_cores
    fi
    check_recovered "crash.$signal"
}

panic_restart() {
    local test_build=/latchet-target/panic-test/x86_64-unknown-linux-gnu/release/latchet
    local old_pid new_pid before after exits_before exits_after cores
    if ! sysd test -x "$test_build"; then
        fail_step "panic" "no test-panic build; run lab/build-binaries.sh panic-test"
        return
    fi
    if ! run_binary "$test_build"; then
        fail_step "panic.start" "the test-panic build did not come up"
        return
    fi
    old_pid="$(main_pid_of)"
    before="$(restarts)"
    exits_before="$(exits_101)"
    clear_cores
    sysd touch /var/lib/latchet/test-panic
    new_pid="$(wait_new_pid "$old_pid")"
    after="$(restarts)"
    exits_after="$(exits_101)"
    cores="$(core_count)"
    if [ "$exits_after" = "$((exits_before + 1))" ]; then
        pass_step "panic.exit-101"
    else
        fail_step "panic.exit-101" "$(sysd sh -c 'journalctl -u latchet.service -o cat --no-pager | grep "Main process exited" | tail -1')"
    fi
    if [ -n "$core_dir" ] && [ "${cores:-0}" = 0 ]; then
        pass_step "panic.no-core"
    else
        fail_step "panic.no-core" "cores=$cores in '${core_dir:-?}' (core_pattern $core_pattern)"
    fi
    if [ -n "$new_pid" ] && [ "$after" = "$((before + 1))" ]; then
        pass_step "panic.restarted"
        check_recovered "panic"
    else
        fail_step "panic.restarted" "pid $old_pid -> ${new_pid:-none}, NRestarts $before -> $after"
    fi
}

lab_compose exec -T systemd sh -c "mkdir -p $UNIT_DIR/latchet.service.d && printf '[Service]\nLimitCORE=infinity\n' > $UNIT_DIR/latchet.service.d/core.conf && systemctl daemon-reload"
panic_restart
if ! run_binary /latchet-target/x86_64-unknown-linux-gnu/release/latchet; then
    fail_step "crash.start" "the release build did not come back up"
fi
crash_restart ABRT
crash_restart KILL
clear_cores
lab_compose exec -T systemd sh -c "rm -f $UNIT_DIR/latchet.service.d/core.conf && systemctl daemon-reload"

# 3g. stopping the unit removes the per-link setting again.
if lab_compose exec -T systemd sh -c 'systemctl stop latchet.service'; then
    pass_step "daemon.stop"
else
    fail_step "daemon.stop" "systemctl stop failed"
fi
reverted=false
for _ in $(seq 1 40); do
    state="$(lab_compose exec -T systemd resolvectl status latchet0 2>/dev/null | tr -d "$(printf '\\r')")"
    if [ -z "$state" ] || ! printf '%s' "$state" | grep -q "$RESOLVER"; then
        reverted=true
        break
    fi
    sleep 0.5
done
if [ "$reverted" = true ]; then
    pass_step "daemon.revert-on-stop"
else
    fail_step "daemon.revert-on-stop" "$(lab_compose exec -T systemd resolvectl status latchet0 2>&1 | tr '\n' ' ' | head -c 200)"
fi
resolv_restored="$(lab_compose exec -T systemd sh -c 'md5sum /etc/resolv.conf' 2>/dev/null | tr -d "$(printf '\\r')")"
if [ "$resolv_before" = "$resolv_restored" ]; then
    pass_step "daemon.resolv-conf-restored"
else
    fail_step "daemon.resolv-conf-restored" "resolv.conf changed across the stop"
fi

# --- 4. a host without systemd-resolved needs the drop-in ---------------------
# The default unit leaves /etc read-only, and on a host without
# systemd-resolved the daemon keeps the resolver configuration in
# /etc/resolv.conf. The drop-in from the checkout is the supported way to give
# it that access. Stop resolved, hide the runtime directory the daemon probes
# and install the drop-in, then run the same daemon work on the managed-block
# path.
# The daemon unit Wants systemd-resolved.service, so the unit is masked as
# well: starting latchet must not bring the resolver back. A host without
# systemd-resolved has no such unit at all, which is what masking emulates.
# The stub file bind-mounted over /etc/resolv.conf is unmounted too: a machine
# without systemd-resolved keeps its own resolver file instead of a mount of
# the resolved stub. The stub is owned by systemd-resolve and the daemon runs
# without DAC_OVERRIDE, so writing through it would test the container, not a
# real host.
if ! lab_compose exec -T systemd sh -c '
    systemctl stop systemd-resolved
    systemctl mask systemd-resolved
    umount /etc/resolv.conf 2>/dev/null || true
    rm -rf /run/systemd/resolve
    rm -f /etc/resolv.conf.latchet*.bak
    test ! -d /run/systemd/resolve
    test -w /etc/resolv.conf
'; then
    lab_result "$SCENARIO" false "systemd-resolved could not be stopped"
    exit 1
fi
pass_step "no-resolved.detected"
if ! lab_compose exec -T systemd sh -c '
    install -d -m 0755 /etc/systemd/system/latchet.service.d
    install -m 0644 /latchet-packaging/systemd/latchet.service.d/resolv-conf.conf \
        /etc/systemd/system/latchet.service.d/resolv-conf.conf
    # A host with no per-domain resolver gets only the hosts file by default;
    # the resolver file is rewritten when the daemon is asked to, and this leg
    # tests that path, so it asks.
    printf "[Service]\nExecStart=\nExecStart=/usr/local/bin/latchet up --state-dir /var/lib/latchet --tun --dns=resolv-conf --json\n" \
        > /etc/systemd/system/latchet.service.d/10-resolv-conf-mode.conf
    systemctl daemon-reload
'; then
    lab_result "$SCENARIO" false "the resolver drop-in could not be installed"
    exit 1
fi
pass_step "no-resolved.drop-in-installed"
resolv_before="$(lab_compose exec -T systemd sh -c 'md5sum /etc/resolv.conf' 2>/dev/null | tr -d "$(printf '\\r')")"
if ! lab_compose exec -T systemd sh -c 'systemctl start latchet.service'; then
    lab_compose exec -T systemd journalctl -u latchet --no-pager -n 40 >&2 2>/dev/null || true
    fail_step "no-resolved.daemon.start" "systemctl start failed with the drop-in installed"
    lab_result "$SCENARIO" "$ok" "$detail"
    exit 1
fi
pass_step "no-resolved.daemon.start"

# 4a. the daemon registers without a resolver to configure per link.
name=""
out=""
for _ in $(seq 1 60); do
    out="$(lab_compose exec -T systemd "$LATCHET" --json --state-dir /var/lib/latchet status 2>/dev/null || true)"
    if printf '%s' "$out" | grep -q '"state": *"registered"'; then
        name="$(printf '%s' "$out" | json_field name)"
        break
    fi
    sleep 0.5
done
if [ -n "$name" ]; then
    pass_step "no-resolved.registered"
else
    fail_step "no-resolved.registered" "the daemon did not register; status: $(printf '%s' "$out" | head -c 200)"
fi

# 4b. the managed resolver block replaces the per-link configuration: the
# reserved answerer is the first name server and the network suffix is in the
# search list.
managed=false
for _ in $(seq 1 40); do
    if lab_compose exec -T systemd sh -c "grep -q 'latchet.*: managed resolver block below' /etc/resolv.conf"; then
        managed=true
        break
    fi
    sleep 0.5
done
if [ "$managed" = true ]; then
    first_ns="$(lab_compose exec -T systemd sh -c 'grep -m1 "^nameserver" /etc/resolv.conf' 2>/dev/null | tr -d "$(printf '\\r')")"
    search_line="$(lab_compose exec -T systemd sh -c 'grep -m1 "^search" /etc/resolv.conf' 2>/dev/null | tr -d "$(printf '\\r')")"
    case "$first_ns" in
        *"$RESOLVER"*)
            case "$search_line" in
                *"$SUFFIX"*) pass_step "no-resolved.managed-block" ;;
                *) fail_step "no-resolved.managed-block" "the search list does not name the suffix: $search_line" ;;
            esac
            ;;
        *) fail_step "no-resolved.managed-block" "the first nameserver is not the answerer: $first_ns" ;;
    esac
else
    fail_step "no-resolved.managed-block" "$(lab_compose exec -T systemd sh -c 'head -5 /etc/resolv.conf' 2>&1 | tr '\n' ' ' | head -c 200)"
fi

# 4c. the answerer answers the network suffix on the reserved address.
peer_answer="$(lab_compose exec -T systemd sh -c "dig +short +time=3 +tries=2 @$RESOLVER '$name.$SUFFIX' 2>/dev/null" | tr -d "$(printf '\\r')" | head -1)"
if [ -n "$peer_answer" ]; then
    pass_step "no-resolved.answerer-answers"
else
    fail_step "no-resolved.answerer-answers" "answer=$peer_answer for $name.$SUFFIX via $RESOLVER"
fi

# 4d. the drop-in does what it says: the same /etc write that the default unit
# refuses now succeeds inside the daemon mount namespace.
main_pid=""
for _ in $(seq 1 20); do
    main_pid="$(main_pid_of)"
    if [ -n "$main_pid" ] && [ "$main_pid" != "0" ]; then
        break
    fi
    sleep 0.25
done
if [ -n "$main_pid" ] && [ "$main_pid" != "0" ] \
    && lab_compose exec -T systemd sh -c "nsenter -t $main_pid -m -- sh -c 'printf probe > /etc/latchet-nsenter-probe'" \
    && lab_compose exec -T systemd test -f /etc/latchet-nsenter-probe; then
    lab_compose exec -T systemd rm -f /etc/latchet-nsenter-probe >/dev/null 2>&1 || true
    pass_step "no-resolved.drop-in-writes-etc"
else
    fail_step "no-resolved.drop-in-writes-etc" "writing /etc still fails with the drop-in installed"
fi

# 4e. the daemon unit's score with the drop-in installed, for the report.
score="$(security_score latchet.service)"
if [ -n "$score" ]; then
    pass_step "security.latchet-resolv-conf"
    detail="${detail}score.latchet-resolv-conf:$(printf '%s' "$score" | tr ' :' '__');"
else
    fail_step "security.latchet-resolv-conf" "systemd-analyze security produced no score for the unit with the drop-in"
fi

# 4f. a stop restores the resolver file byte for byte and drops the backup.
if lab_compose exec -T systemd sh -c 'systemctl stop latchet.service'; then
    pass_step "no-resolved.stop"
else
    fail_step "no-resolved.stop" "systemctl stop failed on the managed-block path"
fi
restored=false
for _ in $(seq 1 40); do
    resolv_restored="$(lab_compose exec -T systemd sh -c 'md5sum /etc/resolv.conf' 2>/dev/null | tr -d "$(printf '\\r')")"
    if [ -n "$resolv_before" ] && [ "$resolv_before" = "$resolv_restored" ] \
        && ! lab_compose exec -T systemd sh -c "grep -q 'latchet.*: managed resolver block below' /etc/resolv.conf"; then
        restored=true
        break
    fi
    sleep 0.5
done
if [ "$restored" = true ]; then
    pass_step "no-resolved.resolv-conf-restored"
else
    fail_step "no-resolved.resolv-conf-restored" "before=$resolv_before after=$resolv_restored"
fi
if lab_compose exec -T systemd sh -c 'ls /etc/resolv.conf.latchet*.bak' >/dev/null 2>&1; then
    fail_step "no-resolved.backup-removed" "a resolv.conf backup survived the stop"
else
    pass_step "no-resolved.backup-removed"
fi

# The drop-in is removed again so the security score below is the shipped
# default configuration, which is what the release documents.
lab_compose exec -T systemd sh -c '
    rm -f /etc/systemd/system/latchet.service.d/resolv-conf.conf /etc/systemd/system/latchet.service.d/10-resolv-conf-mode.conf
    rmdir /etc/systemd/system/latchet.service.d 2>/dev/null
    systemctl daemon-reload
' >/dev/null 2>&1 || true

# --- 5. server and relay units --------------------------------------------------
# The unit expects an initialised data directory, so create one first through
# the same binary, as a host admin would, and hand it to the service user.
if lab_compose exec -T systemd sh -c "
    rm -rf $STATE_SERVER
    $SERVER --data $STATE_SERVER init --no-relay >/dev/null 2>&1
    chown -R latchet-server:latchet-server $STATE_SERVER
    systemctl start latchet-server.service
" \
    && lab_compose exec -T systemd sh -c 'systemctl is-active --quiet latchet-server.service'; then
    pass_step "server.start"
else
    lab_compose exec -T systemd journalctl -u latchet-server --no-pager -n 20 >&2 2>/dev/null || true
    fail_step "server.start" "the server unit did not start"
fi
if lab_compose exec -T systemd sh -c 'systemctl start latchet-relay.service' \
    && lab_compose exec -T systemd sh -c 'systemctl is-active --quiet latchet-relay.service'; then
    pass_step "relay.start"
else
    lab_compose exec -T systemd journalctl -u latchet-relay --no-pager -n 20 >&2 2>/dev/null || true
    fail_step "relay.start" "the relay unit did not start"
fi
relay_env="$(lab_compose exec -T systemd systemctl show -p Environment --value latchet-relay.service 2>/dev/null | tr -d "$(printf '\\r')")"
case " $relay_env " in
    *" MALLOC_ARENA_MAX=2 "*) pass_step "relay.malloc-arena-max" ;;
    *) fail_step "relay.malloc-arena-max" "Environment='$relay_env'" ;;
esac
if lab_compose exec -T systemd sh -c 'systemctl stop latchet-server.service latchet-relay.service' \
    && ! lab_compose exec -T systemd sh -c 'systemctl is-active --quiet latchet-server.service' \
    && ! lab_compose exec -T systemd sh -c 'systemctl is-active --quiet latchet-relay.service'; then
    pass_step "services.stop"
else
    fail_step "services.stop" "a unit kept running after stop"
fi

# --- 6. systemd-analyze security -------------------------------------------------
# The scores go into the detail string so target/lab-work/lab.json records them. The
# daemon is scored on its default unit: the drop-in was removed again above.
for unit in latchet latchet-server latchet-relay; do
    score="$(security_score "$unit.service")"
    if [ -n "$score" ]; then
        pass_step "security.$unit"
        detail="${detail}score.$unit:$(printf '%s' "$score" | tr ' :' '__');"
    else
        fail_step "security.$unit" "systemd-analyze security produced no score"
    fi
done

lab_result "$SCENARIO" "$ok" "$detail"
[ "$ok" = true ]
