#!/usr/bin/env bash
# up-guard: `latchet up` never starts a second daemon when a system or
# per-user installation already exists unless `--state-dir` is explicit, and
# foreground daemons print next-step or connected-network lines.
#
#   system-running   after a systemd system install is running, root running
#                    `latchet up` without `--state-dir` exits non-zero, says the
#                    system service is running, and creates no second socket
#   system-stopped   when the system service of a joined node is stopped,
#                    `latchet up` starts that service and no second daemon
#   system-unjoined  when the system service is installed, stopped, and has not
#                    joined a network yet, `latchet up` gives `latchet login` and
#                    the installer command that takes a join key
#   system-deleted   after deleting `/var/lib/latchet` and restarting
#                    `latchet.service` (exits 78 `join_secret_required`),
#                    `latchet status` without `--state-dir` identifies the
#                    stopped unjoined system service (`latchet login` or the
#                    installer with a join key, never `/root/.local/state/latchet`),
#                    `latchet login` without `--state-dir` writes identity into
#                    `/var/lib/latchet` and starts `latchet.service`, and
#                    `latchet status` then succeeds
#   explicit-dir     with explicit `--state-dir`, `latchet up` starts normally
#                    even beside a system install and prints the network it
#                    connected to; explicit `--state-dir` / `LATCHET_STATE_DIR`
#                    overrides the installed-service default
#   user-install     with a per-user install in `~/.latchet` (running or
#                    stopped) or a user systemd unit with deleted `~/.latchet`,
#                    `latchet up` refuses and `latchet status` points to
#                    `~/.latchet` with `latchet login`
#   unjoined-fg      a foreground daemon started unjoined with `--join-file`
#                    names the file and says to stop before login
#                    instead of hanging silently; without any key it exits 78
#                    with both ways to join
#
# Usage: lab/scenarios/up-guard.sh
set -uo pipefail
# shellcheck source=/dev/null
source "$(dirname "$0")/../lib.sh"

SCENARIO="up-guard"
LATCHET="$(lab_binary latchet)"
SERVER="$(lab_binary latchet-server)"
SUFFIX="$(sed -n 's/^pub const DOMAIN_SUFFIX: &str = "\(.*\)";/\1/p' "$ROOT_DIR/crates/latchet-proto/src/naming.rs")"
DATA="$LATCHET_LAB_DATA"
SECRETS="$LAB_SECRETS_DIR"
UNIT_DIR="/etc/systemd/system"

detail=""
ok=true
result_emitted=0

finish() {
    if [ "$result_emitted" -eq 0 ]; then
        result_emitted=1
        local where
        where="$(printf '%s' "${BASH_COMMAND:-unknown}" | tr '\n' ' ' | tr -d '"' | cut -c1-160)"
        lab_result "$SCENARIO" false "the scenario stopped before the end (last step: ${detail:-none}; near: ${where})"
    fi
}

pass_step() { detail="${detail}$1:ok;"; }
fail_step() { detail="${detail}$1:FAIL($2);"; ok=false; }

json_field() {
    python3 -c "import json,sys; print(json.load(sys.stdin).get('$1',''))" 2>/dev/null
}

wait_socket() {
    local service="$1" path="$2" deadline=$((SECONDS + 30))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if lab_check "$service" test -S "$path"; then
            return 0
        fi
        sleep 0.2
    done
    return 1
}

cleanup() {
    lab_compose exec -T systemd sh -c "
        pkill -9 -f '[d]evice_login_mock' >/dev/null 2>&1 || true
        systemctl stop latchet.service >/dev/null 2>&1 || true
        pkill -9 -f '[l]atchet up' >/dev/null 2>&1 || true
        rm -f $UNIT_DIR/latchet.service /etc/latchet/join.env /tmp/upguard-login-mock.log
        rm -rf $UNIT_DIR/latchet.service.d /etc/latchet /var/lib/latchet /root/.local/state/latchet /tmp/upguard-explicit /tmp/upguard-explicit.log /tmp/upguard-explicit-check
        systemctl daemon-reload >/dev/null 2>&1 || true
    " >/dev/null 2>&1 || true
    lab_compose exec -T node_a sh -c "
        pkill -9 -f '[l]atchet up' >/dev/null 2>&1 || true
        rm -rf /root/.latchet /root/.local/state/latchet /root/.config/systemd/user/latchet.service /tmp/upguard-unjoined /tmp/upguard-nokey /tmp/upguard-wait.log /tmp/upguard-user.log /tmp/upguard-missing.token
    " >/dev/null 2>&1 || true
    for service in systemd node_a node_wan; do
        lab_stop_helpers "$service" || true
    done
}
trap 'finish; cleanup' EXIT

# --- 1. topology, control plane, systemd boot --------------------------------
mkdir -p "$SECRETS"
lab_reset
if ! lab_systemd_boot; then
    result_emitted=1
    lab_result "$SCENARIO" false "the systemd container did not boot"
    exit 1
fi
if ! lab_systemd_resolved_up; then
    result_emitted=1
    lab_result "$SCENARIO" false "systemd-resolved did not start"
    exit 1
fi
if ! lab_network_init || ! lab_server_start; then
    result_emitted=1
    lab_result "$SCENARIO" false "the control plane did not start"
    exit 1
fi

mapfile -t lock_args < <(lab_lock_args)
node_token="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin key create --tags saas --reusable "${lock_args[@]}" | json_field token)"
if [ -z "$node_token" ]; then
    result_emitted=1
    lab_result "$SCENARIO" false "the join key was not created"
    exit 1
fi
printf '%s' "$node_token" > "$SECRETS/upguard-join.token"

# --- 2. install and start system service -------------------------------------
if ! lab_compose exec -T systemd sh -s <<'SH'
install -d -m 0755 /etc/latchet
install -m 0755 /latchet-target/x86_64-unknown-linux-gnu/release/latchet /usr/local/bin/latchet
printf 'LATCHET_JOIN=%s\n' "$(cat /lab-secrets/upguard-join.token)" > /etc/latchet/join.env
chmod 0600 /etc/latchet/join.env
install -m 0644 /latchet-packaging/systemd/latchet.service /etc/systemd/system/latchet.service
systemctl daemon-reload
systemctl start latchet.service
SH
then
    fail_step "system.install" "could not install and start latchet.service"
    result_emitted=1
    lab_result "$SCENARIO" "$ok" "$detail"
    exit 1
fi

registered=false
for _ in $(seq 1 60); do
    if lab_compose exec -T systemd /usr/local/bin/latchet --json --state-dir /var/lib/latchet status 2>/dev/null | grep -q '"state": *"registered"'; then
        registered=true
        break
    fi
    sleep 0.5
done
if [ "$registered" = true ]; then
    pass_step "system.install"
else
    fail_step "system.install" "system service did not register"
fi

# A user who cannot reach the system service cannot start a second default daemon.
denied="$(lab_compose exec -T systemd setpriv --reuid=65534 --regid=65534 --clear-groups \
    env HOME=/tmp /usr/local/bin/latchet status --json 2>&1)"
hint="$(printf '%s' "$denied" | json_field hint)"
second="$(lab_compose exec -T systemd setpriv --reuid=65534 --regid=65534 --clear-groups \
    env HOME=/tmp /usr/local/bin/latchet up --json 2>&1)"
if [ "$(printf '%s' "$denied" | json_field code)" = permission_denied ] \
    && [ "$(printf '%s' "$second" | json_field code)" = already_running ] \
    && [[ $hint == *sudo* && $hint != *"latchet up"* ]]; then
    pass_step "system.permission-hint"
else
    fail_step "system.permission-hint" "$hint (up: $(printf '%s' "$second" | json_field code))"
fi

# --- 3. root running `latchet up` without --state-dir is refused -------------
# Reproduce the exact owner flow: root in /var/lib/latchet runs `latchet up`.
up_rc=0
up_out="$(lab_compose exec -T systemd sh -c 'cd /var/lib/latchet && unset LATCHET_STATE_DIR LATCHET_JOIN && /usr/local/bin/latchet up' 2>&1)" || up_rc=$?
up_json_rc=0
up_json="$(lab_compose exec -T systemd sh -c 'cd /var/lib/latchet && unset LATCHET_STATE_DIR LATCHET_JOIN && /usr/local/bin/latchet --json up' 2>&1)" || up_json_rc=$?
if [ "$up_rc" -ne 0 ] && [ "$up_json_rc" -ne 0 ] \
    && printf '%s' "$up_out" | grep -qi 'system service.*already running' \
    && printf '%s' "$up_out" | grep -q -- '--state-dir' \
    && printf '%s' "$up_json" | grep -q '"code": *"already_running"' \
    && ! lab_check systemd test -S /root/.local/state/latchet/daemon.sock; then
    pass_step "system-running.refused"
else
    fail_step "system-running.refused" "rc=$up_rc json_rc=$up_json_rc out=$(printf '%s' "$up_out" | tr '\n' ' ' | head -c 160)"
fi

# --- 4. explicit --state-dir still starts normally and prints network --------
lab_compose exec -T systemd sh -c "
    LATCHET_JOIN='$node_token' /usr/local/bin/latchet up --state-dir /tmp/upguard-explicit --name explicit-node > /tmp/upguard-explicit.log 2>&1 &
"
if wait_socket systemd /tmp/upguard-explicit/daemon.sock; then
    explicit_ready=false
    for _ in $(seq 1 40); do
        if lab_compose exec -T systemd /usr/local/bin/latchet status --ready --state-dir /tmp/upguard-explicit >/dev/null 2>&1; then
            explicit_ready=true
            break
        fi
        sleep 0.5
    done
    explicit_log="$(lab_compose exec -T systemd cat /tmp/upguard-explicit.log 2>/dev/null || true)"
    if [ "$explicit_ready" = true ] \
        && printf '%s' "$explicit_log" | grep -q "Connected to network.*$SUFFIX"; then
        pass_step "explicit-dir.connected"
    else
        fail_step "explicit-dir.connected" "ready=$explicit_ready log=$(printf '%s' "$explicit_log" | tr '\n' ' ' | head -c 160)"
    fi
    lab_compose exec -T systemd /usr/local/bin/latchet down --state-dir /tmp/upguard-explicit >/dev/null 2>&1 || true
else
    explicit_log="$(lab_compose exec -T systemd cat /tmp/upguard-explicit.log 2>/dev/null || true)"
    fail_step "explicit-dir.connected" "socket did not appear; log=$(printf '%s' "$explicit_log" | tr '\n' ' ' | head -c 160)"
fi

# --- 5. stopped system service (joined) is started again --------------------
lab_compose exec -T systemd systemctl stop latchet.service >/dev/null 2>&1 || true
stop_rc=0
stop_out="$(lab_compose exec -T systemd sh -c 'cd /var/lib/latchet && unset LATCHET_STATE_DIR LATCHET_JOIN && /usr/local/bin/latchet up' 2>&1)" || stop_rc=$?
stop_active="$(lab_compose exec -T systemd systemctl is-active latchet.service 2>/dev/null | tr -d '\r\n')"
stop_daemons="$(lab_compose exec -T systemd pgrep -fc '^[^ ]*latchet up' 2>/dev/null | tr -d '\r\n')"
if [ "$stop_rc" -eq 0 ] \
    && printf '%s' "$stop_out" | grep -q 'started Latchet system service' \
    && [ "$stop_active" = active ] && [ "$stop_daemons" = 1 ]; then
    pass_step "system-stopped.started"
else
    fail_step "system-stopped.started" "active=$stop_active daemons=$stop_daemons rc=$stop_rc out=$(printf '%s' "$stop_out" | tr '\n' ' ' | head -c 160)"
fi

# --- 6. stopped unjoined system service prompts `latchet login` --------------
lab_compose exec -T systemd systemctl stop latchet.service >/dev/null 2>&1 || true
lab_compose exec -T systemd sh -c 'rm -f /var/lib/latchet/state.json /var/lib/latchet/node.key /var/lib/latchet/daemon.sock' >/dev/null 2>&1 || true
unjoined_sys_rc=0
unjoined_sys_out="$(lab_compose exec -T systemd sh -c 'unset LATCHET_STATE_DIR LATCHET_JOIN && /usr/local/bin/latchet up' 2>&1)" || unjoined_sys_rc=$?
if [ "$unjoined_sys_rc" -ne 0 ] \
    && printf '%s' "$unjoined_sys_out" | grep -q 'LATCHET_JOIN=KEY sh' \
    && printf '%s' "$unjoined_sys_out" | grep -q 'latchet login'; then
    pass_step "system-unjoined.login-hint"
else
    fail_step "system-unjoined.login-hint" "rc=$unjoined_sys_rc out=$(printf '%s' "$unjoined_sys_out" | tr '\n' ' ' | head -c 160)"
fi

# --- 6b. deleted /var/lib/latchet -> service exits 78 -> status & login ------
# Reproduce the exact production incident: remove join.env and /var/lib/latchet,
# restart latchet.service (which exits 78 join_secret_required), then run
# `latchet status` and `latchet login` as root without --state-dir.
lab_compose exec -T systemd sh -c '
    systemctl stop latchet.service >/dev/null 2>&1 || true
    rm -f /etc/latchet/join.env
    rm -rf /var/lib/latchet /root/.local/state/latchet
    systemctl reset-failed latchet.service >/dev/null 2>&1 || true
    systemctl start latchet.service >/dev/null 2>&1 || true
' >/dev/null 2>&1 || true

exited_78=false
for _ in $(seq 1 30); do
    svc_active="$(lab_compose exec -T systemd systemctl show -p ActiveState --value latchet.service 2>/dev/null | tr -d '\r\n')"
    svc_status="$(lab_compose exec -T systemd systemctl show -p ExecMainStatus --value latchet.service 2>/dev/null | tr -d '\r\n')"
    if [ "$svc_active" != "active" ] && [ "$svc_active" != "activating" ] && [ "$svc_status" = "78" ]; then
        exited_78=true
        break
    fi
    sleep 0.2
done

del_status_rc=0
del_status_out="$(lab_compose exec -T systemd sh -c 'unset LATCHET_STATE_DIR LATCHET_JOIN && /usr/local/bin/latchet status' 2>&1)" || del_status_rc=$?
del_status_json_rc=0
del_status_json="$(lab_compose exec -T systemd sh -c 'unset LATCHET_STATE_DIR LATCHET_JOIN && /usr/local/bin/latchet --json status' 2>&1)" || del_status_json_rc=$?

# Also check when /var/lib/latchet does not exist on disk at all.
lab_compose exec -T systemd rm -rf /var/lib/latchet >/dev/null 2>&1 || true
gone_status_rc=0
gone_status_out="$(lab_compose exec -T systemd sh -c 'unset LATCHET_STATE_DIR LATCHET_JOIN && /usr/local/bin/latchet status' 2>&1)" || gone_status_rc=$?

if [ "$exited_78" = true ] \
    && [ "$del_status_rc" -ne 0 ] && [ "$del_status_json_rc" -ne 0 ] && [ "$gone_status_rc" -ne 0 ] \
    && printf '%s' "$del_status_out" | grep -q '/var/lib/latchet' \
    && ! printf '%s' "$del_status_out" | grep -q '/root/.local/state/latchet' \
    && ! printf '%s' "$del_status_out" | grep -q 'latchet up' \
    && printf '%s' "$del_status_out" | grep -q 'latchet login' \
    && printf '%s' "$del_status_out" | grep -q 'LATCHET_JOIN=KEY sh' \
    && printf '%s' "$del_status_json" | grep -q '"code": *"not_running"' \
    && printf '%s' "$gone_status_out" | grep -q '/var/lib/latchet' \
    && printf '%s' "$gone_status_out" | grep -q 'latchet login' \
    && ! printf '%s' "$gone_status_out" | grep -q '/root/.local/state/latchet'; then
    pass_step "system-deleted.status-hint"
else
    fail_step "system-deleted.status-hint" "exited78=$exited_78 rc=$del_status_rc gone_rc=$gone_status_rc out=$(printf '%s' "$del_status_out" | tr '\n' ' ' | head -c 200)"
fi

# Explicit --state-dir and LATCHET_STATE_DIR still override the system service default.
exp_flag_out="$(lab_compose exec -T systemd sh -c 'unset LATCHET_STATE_DIR && /usr/local/bin/latchet --json status --state-dir /tmp/upguard-explicit-check' 2>&1)" || true
exp_env_out="$(lab_compose exec -T systemd sh -c 'LATCHET_STATE_DIR=/tmp/upguard-explicit-check /usr/local/bin/latchet --json status' 2>&1)" || true
if printf '%s' "$exp_flag_out" | grep -q '/tmp/upguard-explicit-check' \
    && printf '%s' "$exp_env_out" | grep -q '/tmp/upguard-explicit-check'; then
    pass_step "system-deleted.explicit-override"
else
    fail_step "system-deleted.explicit-override" "flag=$(printf '%s' "$exp_flag_out" | tr '\n' ' ' | head -c 100) env=$(printf '%s' "$exp_env_out" | tr '\n' ' ' | head -c 100)"
fi

# The service runs the plain start command, so an option that is not a saved
# setting would be lost. Reject it before sign-in.
unsupported=$(lab_compose exec -T systemd env -u LATCHET_JOIN /usr/local/bin/latchet login --tun --bypass-mark 0x4c54 --json --no-browser --server http://127.0.0.1:7400)
if [[ $? != 0 && $unsupported == *'"invalid_argument"'* ]]; then
    pass_step "system-login.start-options"
else
    fail_step "system-login.start-options" "expected rejection before contacting the login server"
fi

# Run `latchet login` without --state-dir against the local mock sign-in server:
# it must write identity to /var/lib/latchet (not /root/.local/state/latchet),
# start latchet.service, exit cleanly, and `latchet status` must then succeed.
lab_compose exec -T systemd pkill -9 -f '[d]evice_login_mock' >/dev/null 2>&1 || true
lab_exec_detached systemd sh -c 'exec python3 /lab/device_login_mock.py 127.0.0.1 7400 /lab-secrets/upguard-join.token relogin-node approve >/tmp/upguard-login-mock.log 2>&1'
mock_up=false
for _ in $(seq 1 30); do
    if lab_compose exec -T systemd python3 -c "import socket; s=socket.create_connection(('127.0.0.1',7400),0.2); s.close()" >/dev/null 2>&1; then
        mock_up=true
        break
    fi
    sleep 0.2
done

login_rc=0
login_out=""
if [ "$mock_up" = true ]; then
    login_out="$(lab_compose exec -T systemd sh -c 'unset LATCHET_STATE_DIR LATCHET_JOIN && timeout 45 /usr/local/bin/latchet login --relay off --no-browser --server http://127.0.0.1:7400' 2>&1)" || login_rc=$?
else
    login_rc=99
    login_out="device_login_mock did not listen on 127.0.0.1:7400"
fi
lab_compose exec -T systemd pkill -9 -f '[d]evice_login_mock' >/dev/null 2>&1 || true

relogin_ok=false
if [ "$login_rc" -eq 0 ] \
    && lab_check systemd test -f /var/lib/latchet/state.json \
    && lab_check systemd test -f /var/lib/latchet/node.key \
    && ! lab_check systemd test -e /root/.local/state/latchet/state.json \
    && ! lab_check systemd test -e /root/.local/state/latchet/node.key; then
    for _ in $(seq 1 40); do
        if lab_compose exec -T systemd sh -c 'unset LATCHET_STATE_DIR && /usr/local/bin/latchet --json status' 2>/dev/null | grep -q '"state": *"registered"'; then
            if [ "$(lab_compose exec -T systemd systemctl is-active latchet.service 2>/dev/null | tr -d '\r\n')" = "active" ]; then
                relogin_ok=true
                break
            fi
        fi
        sleep 0.5
    done
fi
if [ "$relogin_ok" = true ]; then
    pass_step "system-deleted.login-and-start"
    if lab_compose exec -T systemd /usr/local/bin/latchet --state-dir /var/lib/latchet --json status | python3 -c 'import json,sys; assert json.load(sys.stdin)["settings"]["relay"] is False'; then
        pass_step "system-deleted.relay-off"
    else
        fail_step "system-deleted.relay-off" "login did not preserve --relay off"
    fi
else
    svc_now="$(lab_compose exec -T systemd systemctl is-active latchet.service 2>/dev/null | tr -d '\r\n' || true)"
    has_sys_state="$(lab_check systemd test -f /var/lib/latchet/state.json && echo yes || echo no)"
    has_root_state="$(lab_check systemd test -e /root/.local/state/latchet/state.json && echo yes || echo no)"
    fail_step "system-deleted.login-and-start" "rc=$login_rc svc=$svc_now sys_state=$has_sys_state root_state=$has_root_state out=$(printf '%s' "$login_out" | tr '\n' ' ' | head -c 160)"
fi

# --- 7. per-user installation (~/.latchet) guard on node_a -------------------
lab_compose exec -T node_a sh -c "
    rm -rf /root/.latchet /root/.local/state/latchet
    LATCHET_JOIN='$node_token' '$LATCHET' up --state-dir /root/.latchet --name user-inst --relay off > /tmp/upguard-user.log 2>&1 &
"
# The socket appears before registration publishes the effective relay setting.
if lab_compose exec -T node_a timeout 30 sh -c '
    until test -S /root/.latchet/daemon.sock && "$1" --state-dir /root/.latchet status --ready >/dev/null 2>&1; do
        sleep 0.2
    done
' sh "$LATCHET"; then
    if lab_compose exec -T node_a "$LATCHET" --state-dir /root/.latchet status | grep -F 'relay    off' | grep -Fq 'start command'; then
        pass_step "user-install.declared-relay"
    else
        fail_step "user-install.declared-relay" "status should explain where to change relay"
    fi
    user_run_rc=0
    user_run_out="$(lab_compose exec -T node_a sh -c "unset LATCHET_STATE_DIR LATCHET_JOIN && '$LATCHET' up" 2>&1)" || user_run_rc=$?
    if [ "$user_run_rc" -ne 0 ] \
        && printf '%s' "$user_run_out" | grep -qi 'user.*already running' \
        && printf '%s' "$user_run_out" | grep -q -- '--state-dir'; then
        pass_step "user-install.running-refused"
    else
        fail_step "user-install.running-refused" "rc=$user_run_rc out=$(printf '%s' "$user_run_out" | tr '\n' ' ' | head -c 160)"
    fi

    # Wait briefly until state.json is written so the stopped check sees the registration.
    for _ in $(seq 1 30); do
        if lab_check node_a test -f /root/.latchet/state.json; then
            break
        fi
        sleep 0.5
    done
    lab_compose exec -T node_a "$LATCHET" down --state-dir /root/.latchet >/dev/null 2>&1 || true
    sleep 0.5

    user_stop_rc=0
    user_stop_out="$(lab_compose exec -T node_a sh -c "unset LATCHET_STATE_DIR LATCHET_JOIN && '$LATCHET' up" 2>&1)" || user_stop_rc=$?
    if [ "$user_stop_rc" -ne 0 ] \
        && printf '%s' "$user_stop_out" | grep -qi 'user.*not running' \
        && printf '%s' "$user_stop_out" | grep -q -- '--state-dir'; then
        pass_step "user-install.stopped-refused"
    else
        fail_step "user-install.stopped-refused" "rc=$user_stop_rc out=$(printf '%s' "$user_stop_out" | tr '\n' ' ' | head -c 160)"
    fi
else
    fail_step "user-install.running-refused" "user daemon did not become ready"
fi

# User systemd service installed with deleted ~/.latchet: status points to ~/.latchet.
user_del_rc=0
user_del_out="$(lab_compose exec -T node_a sh -c "
    rm -rf /root/.latchet /root/.local/state/latchet
    mkdir -p /root/.config/systemd/user
    printf '[Unit]\nDescription=Latchet node\n' > /root/.config/systemd/user/latchet.service
    unset LATCHET_STATE_DIR LATCHET_JOIN
    '$LATCHET' status
" 2>&1)" || user_del_rc=$?
lab_compose exec -T node_a rm -f /root/.config/systemd/user/latchet.service >/dev/null 2>&1 || true
if [ "$user_del_rc" -ne 0 ] \
    && printf '%s' "$user_del_out" | grep -q '/root/.latchet' \
    && ! printf '%s' "$user_del_out" | grep -q '/root/.local/state/latchet' \
    && printf '%s' "$user_del_out" | grep -q 'latchet login' \
    && printf '%s' "$user_del_out" | grep -q 'LATCHET_JOIN=KEY sh -s -- --user'; then
    pass_step "user-service.deleted-status"
else
    fail_step "user-service.deleted-status" "rc=$user_del_rc out=$(printf '%s' "$user_del_out" | tr '\n' ' ' | head -c 160)"
fi

# --- 8. unjoined foreground daemon prints next-step hints --------------------
lab_compose exec -T node_a sh -c "
    rm -rf /tmp/upguard-unjoined /tmp/upguard-missing.token /tmp/upguard-wait.log
    unset LATCHET_JOIN
    '$LATCHET' up --state-dir /tmp/upguard-unjoined --join-file /tmp/upguard-missing.token > /tmp/upguard-wait.log 2>&1 &
"
if wait_socket node_a /tmp/upguard-unjoined/daemon.sock; then
    sleep 0.5
    wait_log="$(lab_compose exec -T node_a cat /tmp/upguard-wait.log 2>/dev/null || true)"
    if printf '%s' "$wait_log" | grep -q 'latchet down.*latchet login' \
        && printf '%s' "$wait_log" | grep -Fq '/tmp/upguard-missing.token' \
        && printf '%s' "$wait_log" | grep -q 'write a join key'; then
        pass_step "unjoined-fg.waiting-hint"
    else
        fail_step "unjoined-fg.waiting-hint" "log=$(printf '%s' "$wait_log" | tr '\n' ' ' | head -c 160)"
    fi
    lab_compose exec -T node_a "$LATCHET" down --state-dir /tmp/upguard-unjoined >/dev/null 2>&1 || true
else
    wait_log="$(lab_compose exec -T node_a cat /tmp/upguard-wait.log 2>/dev/null || true)"
    fail_step "unjoined-fg.waiting-hint" "socket did not appear; log=$(printf '%s' "$wait_log" | tr '\n' ' ' | head -c 160)"
fi

nokey_rc=0
nokey_out="$(lab_compose exec -T node_a sh -c "rm -rf /tmp/upguard-nokey && unset LATCHET_JOIN && '$LATCHET' up --state-dir /tmp/upguard-nokey" 2>&1)" || nokey_rc=$?
if [ "$nokey_rc" -eq 78 ] \
    && printf '%s' "$nokey_out" | grep -q 'latchet login' \
    && printf '%s' "$nokey_out" | grep -q -- '--join-file'; then
    pass_step "unjoined-fg.nokey-hint"
else
    fail_step "unjoined-fg.nokey-hint" "rc=$nokey_rc out=$(printf '%s' "$nokey_out" | tr '\n' ' ' | head -c 160)"
fi

result_emitted=1
lab_result "$SCENARIO" "$ok" "$detail"
[ "$ok" = true ]
