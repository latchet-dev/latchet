#!/usr/bin/env bash
# uninstall: verify `latchet uninstall` for system-wide and per-user installs,
# including service removal, binary removal, system proxy restoration, TUN hosts
# cleanup, default state preservation, --purge full removal, privilege refusal,
# and symlink/foreign-file safety checks.
#
# Usage: lab/scenarios/uninstall.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="uninstall"
LATCHET="$(lab_binary latchet)"
SERVER="$(lab_binary latchet-server)"
DATA="$LATCHET_LAB_DATA"
SECRETS="$LAB_SECRETS_DIR"
GSETTINGS_DIR=/tmp/uninstall-gsettings
GSETTINGS_STORE="$GSETTINGS_DIR/store.json"
USER_NAME="uninstalluser"
USER_HOME="/home/$USER_NAME"
PRECIOUS_FILE="/tmp/uninstall-precious-target"

detail=""
ok=true
pass_step() { detail="${detail}$1:ok;"; }
fail_step() { detail="${detail}$1:FAIL($2);"; ok=false; }

json_field() {
    python3 -c "import json,sys; d=json.load(sys.stdin); v=d.get('$1',''); print(str(v).lower() if isinstance(v,bool) else v)" 2>/dev/null
}

a() { lab_compose exec -T node_a "$@"; }
a_user() { lab_compose exec -T -u "$USER_NAME" node_a "$@"; }
s() { lab_compose exec -T systemd "$@"; }

cleanup() {
    s sh -c "
        systemctl disable --now latchet.service >/dev/null 2>&1 || true
        rm -f /etc/systemd/system/latchet.service /usr/local/bin/latchet
        rm -rf /etc/systemd/system/latchet.service.d /var/lib/latchet /etc/latchet
        systemctl daemon-reload >/dev/null 2>&1 || true
    " >/dev/null 2>&1 || true
    a sh -c "
        pkill -9 -f '[l]atchet up' >/dev/null 2>&1 || true
        if [ -e /usr/bin/gsettings.lab-real ]; then
            mv -f /usr/bin/gsettings.lab-real /usr/bin/gsettings
        elif [ -e /usr/bin/gsettings ] && grep -q 'uninstall-standin' /usr/bin/gsettings 2>/dev/null; then
            rm -f /usr/bin/gsettings
        fi
        rm -rf '$GSETTINGS_DIR' '$PRECIOUS_FILE' /tmp/uninstall-root-victim /tmp/uninstall-join.token \
            '$USER_HOME/.local' '$USER_HOME/.config' '$USER_HOME/.latchet' '$USER_HOME/uninstall.log' '$USER_HOME/symlink-state' '$USER_HOME/real-dir'
    " >/dev/null 2>&1 || true
    for service in systemd node_a node_wan; do
        lab_stop_helpers "$service" || true
    done
}
trap cleanup EXIT

# --- 0. Topology, control plane, systemd boot --------------------------------
mkdir -p "$SECRETS"
lab_reset
if ! lab_systemd_boot; then
    lab_result "$SCENARIO" false "the systemd container did not boot"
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
lab_wait_for_text node_wan /tmp/server.log "embedded relay listening" 60

mapfile -t lock_args < <(lab_lock_args)
join_token="$(lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin key create --tags saas --reusable "${lock_args[@]}" | json_field token)"
if [ -z "$join_token" ]; then
    lab_result "$SCENARIO" false "join key was not created"
    exit 1
fi
printf '%s' "$join_token" > "$SECRETS/uninstall-join.token"

# --- 1. System-wide install -> join -> uninstall -> verify -> --purge --------
if ! s sh -s <<'SH'
id -u nonroot >/dev/null 2>&1 || useradd -m -s /bin/sh nonroot
install -d -m 0755 /etc/latchet
install -m 0755 /latchet-target/x86_64-unknown-linux-gnu/release/latchet /usr/local/bin/latchet
printf 'LATCHET_JOIN=%s\nLATCHET_DATA_PLANE_THREAD=%s\n' \
    "$(cat /lab-secrets/uninstall-join.token)" "${LATCHET_DATA_PLANE_THREAD:-}" > /etc/latchet/join.env
chown root:root /etc/latchet/join.env && chmod 0600 /etc/latchet/join.env
install -m 0644 /latchet-packaging/systemd/latchet.service /etc/systemd/system/latchet.service
install -d -m 0755 /etc/systemd/system/latchet.service.d
cat > /etc/systemd/system/latchet.service.d/installer.conf <<'CONF'
# Written by the Latchet install script; it replaces this file.
[Service]
ExecStart=
ExecStart=/usr/local/bin/latchet up --state-dir /var/lib/latchet --tun --dns --json
AmbientCapabilities=
CapabilityBoundingSet=
AmbientCapabilities=CAP_NET_ADMIN
CapabilityBoundingSet=CAP_NET_ADMIN
DeviceAllow=
DeviceAllow=/dev/net/tun rw
ReadWritePaths=
ReadWritePaths=/var/lib/latchet
ReadWritePaths=-/etc/hosts
CONF
chmod 0644 /etc/systemd/system/latchet.service.d/installer.conf
systemctl daemon-reload
systemctl enable --now latchet.service
SH
then
    fail_step "system.install" "could not set up systemd service"
    lab_result "$SCENARIO" "$ok" "$detail"
    exit 1
fi

sys_registered=false
for _ in $(seq 1 60); do
    out="$(s /usr/local/bin/latchet --json --state-dir /var/lib/latchet status 2>/dev/null || true)"
    if printf '%s' "$out" | grep -q '"state": *"registered"'; then
        sys_registered=true
        break
    fi
    sleep 0.5
done
if [ "$sys_registered" = true ]; then
    pass_step "system.join"
else
    fail_step "system.join" "system node did not register"
fi

# Unprivileged user running system uninstall must get permission_denied with sudo hint.
nopriv_out="$(lab_compose exec -T -u nonroot systemd /usr/local/bin/latchet uninstall --yes --json 2>/dev/null || true)"
if [ "$(printf '%s' "$nopriv_out" | json_field code)" = "permission_denied" ] &&
    printf '%s' "$nopriv_out" | grep -qi "sudo"; then
    pass_step "system.nopriv-refused"
else
    fail_step "system.nopriv-refused" "expected permission_denied with sudo hint, got: $nopriv_out"
fi

# System uninstall without --purge (auto-detects system install).
sys_uninst="$(s /usr/local/bin/latchet uninstall --yes --json 2>/dev/null || true)"
if [ "$(printf '%s' "$sys_uninst" | json_field scope)" = "system" ] &&
    [ "$(printf '%s' "$sys_uninst" | json_field uninstalled)" = "true" ] &&
    [ "$(printf '%s' "$sys_uninst" | json_field service_removed)" = "true" ] &&
    [ "$(printf '%s' "$sys_uninst" | json_field binary_removed)" = "true" ] &&
    [ "$(printf '%s' "$sys_uninst" | json_field state_dir_kept)" = "true" ] &&
    [ "$(printf '%s' "$sys_uninst" | json_field state_dir_removed)" = "false" ]; then
    pass_step "system.uninstall-json"
else
    fail_step "system.uninstall-json" "unexpected output: $sys_uninst"
fi

if s sh -c '
    ! test -e /usr/local/bin/latchet &&
    ! test -e /etc/systemd/system/latchet.service &&
    ! test -e /etc/systemd/system/latchet.service.d &&
    ! systemctl is-active --quiet latchet.service &&
    ! grep -q "managed host names below" /etc/hosts &&
    test -f /var/lib/latchet/state.json &&
    test -f /var/lib/latchet/node.key &&
    test -d /etc/latchet
'; then
    pass_step "system.uninstall-state-kept"
else
    fail_step "system.uninstall-state-kept" "post-uninstall state mismatch"
fi

# Second pass with --purge auto-detects system state/config and deletes all of it.
sys_purge="$(s "$LATCHET" uninstall --purge --yes --json 2>/dev/null || true)"
if [ "$(printf '%s' "$sys_purge" | json_field scope)" = "system" ] &&
    [ "$(printf '%s' "$sys_purge" | json_field purge)" = "true" ] &&
    [ "$(printf '%s' "$sys_purge" | json_field logged_out)" = "true" ] &&
    [ "$(printf '%s' "$sys_purge" | json_field state_dir_removed)" = "true" ] &&
    [ "$(printf '%s' "$sys_purge" | json_field config_dir_removed)" = "true" ] &&
    s sh -c '! test -e /var/lib/latchet && ! test -e /etc/latchet'; then
    pass_step "system.purge"
else
    fail_step "system.purge" "unexpected purge output or leftover files: $sys_purge"
fi

# Purge while the control plane is offline can stop the daemon but cannot log out.
offline_purge() {
    lab_exec_detached systemd sh -c 'export LATCHET_JOIN="$(cat /lab-secrets/uninstall-join.token)"; exec "$1" up --state-dir /var/lib/latchet --name "$2"' sh "$1" "$3"
    for _ in {1..60}; do
        if s "$LATCHET" --state-dir /var/lib/latchet --json status | grep -q '"registered"'; then break; fi
        sleep 0.5
    done
    s "$LATCHET" --state-dir /var/lib/latchet down
    lab_compose_timeout 10 exec -T systemd sh -c 'while test -S /var/lib/latchet/daemon.sock; do sleep 0.1; done'
    lab_exec systemd iptables -I OUTPUT -p tcp --dport 7300 -j DROP
    lab_exec_detached systemd "$1" up --state-dir /var/lib/latchet
    for _ in {1..30}; do
        connecting=$(s "$LATCHET" --state-dir /var/lib/latchet --json status)
        if grep -q '"connecting"' <<<"$connecting"; then break; fi
        sleep 0.5
    done
    offline=$(s "$LATCHET" uninstall --system --purge --yes --json)
    lab_exec systemd iptables -D OUTPUT -p tcp --dport 7300 -j DROP
    if grep -q '"connecting"' <<<"$connecting" && [ "$(json_field daemon_stopped <<<"$offline")" = true ] && [ "$(json_field logged_out <<<"$offline")" = false ]; then
        pass_step "$2"
    else
        fail_step "$2" "logged_out=$(json_field logged_out <<<"$offline")"
    fi
}
offline_purge "$LATCHET" system.offline-purge purge-offline
# Protocol 2 also accepts the stop-only reply from a connecting 0.2.0 daemon.
if docker run --rm --entrypoint cat ghcr.io/latchet-dev/latchet:0.2.0 /usr/local/bin/latchet |
    s sh -c 'cat > /tmp/latchet-old && chmod +x /tmp/latchet-old'; then
    offline_purge /tmp/latchet-old system.legacy-offline-purge purge-legacy
else
    fail_step system.legacy-offline-purge "could not copy the 0.2.0 daemon"
fi

# A supervised SDK reconnects while purge waits for an offline control server.
if s sh -es -- "$(lab_binary node-wait)" "$LATCHET" <<'SH'
dir=/tmp/sdk-restart
systemd-run --unit=sdk-restart -p Restart=always -p RestartSec=2 \
    sh -c 'export LATCHET_JOIN="$(cat /lab-secrets/uninstall-join.token)"; exec "$1" --state-dir "$2" --name sdk-restart --once' sh "$1" "$dir"
trap 'systemctl stop sdk-restart' EXIT
timeout 30 sh -c 'until test -s /tmp/sdk-restart/state.json && systemctl show sdk-restart -p SubState --value | grep -q auto-restart; do sleep 0.1; done'
iptables -I OUTPUT -p tcp --dport 7300 -j DROP
trap 'systemctl stop sdk-restart; iptables -D OUTPUT -p tcp --dport 7300 -j DROP' EXIT
"$2" uninstall --user --state-dir "$dir" --purge --yes --json
journalctl -u sdk-restart -o cat --no-pager | grep '"code":"already_running"'
test ! -e "$dir/node.key"
SH
then
    pass_step sdk.restart-during-purge
else
    fail_step sdk.restart-during-purge "SDK restart was not excluded during purge"
fi

# --- 2. Per-user install (--user) -> join -> proxy set -> uninstall -> purge -
a sh -c '
if [ -e /usr/bin/gsettings ] && ! grep -q uninstall-standin /usr/bin/gsettings 2>/dev/null; then
    mv /usr/bin/gsettings /usr/bin/gsettings.lab-real
fi
cat > /usr/bin/gsettings <<"EOF"
#!/usr/bin/env python3
# uninstall-standin
import json, os, sys
store = os.environ.get("UNINSTALL_GSETTINGS_STORE", "/tmp/uninstall-gsettings/store.json")
defaults = {
    ("org.gnome.system.proxy", "mode"): "none",
    ("org.gnome.system.proxy", "autoconfig-url"): "",
    ("org.gnome.system.proxy.http", "host"): "",
    ("org.gnome.system.proxy.http", "port"): 0,
    ("org.gnome.system.proxy.https", "host"): "",
    ("org.gnome.system.proxy.https", "port"): 0,
    ("org.gnome.system.proxy.socks", "host"): "",
    ("org.gnome.system.proxy.socks", "port"): 0,
}
data = {}
if os.path.exists(store):
    with open(store) as f:
        data = json.load(f)
cmd, schema, key = sys.argv[1], sys.argv[2], sys.argv[3]
full = f"{schema}:{key}"
if cmd == "get":
    val = data.get(full, defaults[(schema, key)])
    if isinstance(val, int):
        print(val)
    else:
        print(f"\x27{val}\x27")
elif cmd == "set":
    val = sys.argv[4]
    if isinstance(defaults[(schema, key)], int):
        val = int(val)
    data[full] = val
    with open(store, "w") as f:
        json.dump(data, f)
EOF
chmod 0755 /usr/bin/gsettings
'

a sh -c "
id -u '$USER_NAME' >/dev/null 2>&1 || useradd -m -s /bin/sh '$USER_NAME'
cp /lab-secrets/uninstall-join.token /tmp/uninstall-join.token
chown '$USER_NAME:$USER_NAME' /tmp/uninstall-join.token
chmod 0400 /tmp/uninstall-join.token
rm -rf '$GSETTINGS_DIR' '$USER_HOME/.local' '$USER_HOME/.config' '$USER_HOME/.latchet'
mkdir -p '$GSETTINGS_DIR' '$USER_HOME/.local/bin' '$USER_HOME/.config/systemd/user/default.target.wants' '$USER_HOME/.latchet'
install -m 0755 '$LATCHET' '$USER_HOME/.local/bin/latchet'
cat > '$USER_HOME/.config/systemd/user/latchet.service' <<EOF
[Unit]
Description=Latchet node

[Service]
Type=simple
ExecStart=\"$USER_HOME/.local/bin/latchet\" up --state-dir \"$USER_HOME/.latchet\" --json

[Install]
WantedBy=default.target
EOF
ln -s ../latchet.service '$USER_HOME/.config/systemd/user/default.target.wants/latchet.service'
chown -R '$USER_NAME:$USER_NAME' '$GSETTINGS_DIR' '$USER_HOME/.local' '$USER_HOME/.config' '$USER_HOME/.latchet'
"

lab_compose exec -T -d -u "$USER_NAME" node_a \
    env HOME="$USER_HOME" XDG_CURRENT_DESKTOP=GNOME UNINSTALL_GSETTINGS_STORE="$GSETTINGS_STORE" \
    sh -c '
        export LATCHET_JOIN="$(cat /tmp/uninstall-join.token)"
        exec "$HOME/.local/bin/latchet" up --state-dir "$HOME/.latchet" --name uninstall-u --local-proxy >"$HOME/uninstall.log" 2>&1
    '

user_registered=false
for _ in $(seq 1 60); do
    out="$(a_user env HOME="$USER_HOME" "$USER_HOME/.local/bin/latchet" --json --state-dir "$USER_HOME/.latchet" status 2>/dev/null || true)"
    if printf '%s' "$out" | grep -q '"state": *"registered"'; then
        user_registered=true
        break
    fi
    sleep 0.5
done
if [ "$user_registered" = true ]; then
    pass_step "user.join"
else
    fail_step "user.join" "user node did not register"
fi

proxy_mode_before="$(a_user env UNINSTALL_GSETTINGS_STORE="$GSETTINGS_STORE" gsettings get org.gnome.system.proxy mode 2>/dev/null | tr -d '\r')"
proxy_pac_before="$(a_user env UNINSTALL_GSETTINGS_STORE="$GSETTINGS_STORE" gsettings get org.gnome.system.proxy autoconfig-url 2>/dev/null | tr -d '\r')"
if [ "$proxy_mode_before" = "'auto'" ] && printf '%s' "$proxy_pac_before" | grep -q "/latchet/proxy.pac"; then
    pass_step "user.proxy-applied"
else
    fail_step "user.proxy-applied" "expected auto PAC, got mode=$proxy_mode_before pac=$proxy_pac_before"
fi

# Root running against another user's preserved HOME (sudo misuse) must refuse
# without touching the user's running daemon or files.
sudo_auto_err="$(a env HOME="$USER_HOME" "$USER_HOME/.local/bin/latchet" uninstall --yes --json 2>/dev/null || true)"
sudo_user_err="$(a env HOME="$USER_HOME" "$LATCHET" uninstall --user --yes --json 2>/dev/null || true)"
user_still_up="$(a_user env HOME="$USER_HOME" "$USER_HOME/.local/bin/latchet" --json --state-dir "$USER_HOME/.latchet" status 2>/dev/null || true)"
if [ "$(printf '%s' "$sudo_auto_err" | json_field code)" = "permission_denied" ] &&
    printf '%s' "$sudo_auto_err" | grep -qi "sudo" &&
    [ "$(printf '%s' "$sudo_user_err" | json_field code)" = "permission_denied" ] &&
    printf '%s' "$user_still_up" | grep -q '"state": *"registered"' &&
    a_user test -f "$USER_HOME/.local/bin/latchet"; then
    pass_step "safety.root-refuses-user-home"
else
    fail_step "safety.root-refuses-user-home" "auto=$sudo_auto_err user=$sudo_user_err status=$user_still_up"
fi

# Run user uninstall without --purge (auto-detects user scope from binary path).
user_uninst="$(a_user env HOME="$USER_HOME" UNINSTALL_GSETTINGS_STORE="$GSETTINGS_STORE" \
    "$USER_HOME/.local/bin/latchet" uninstall --yes --json 2>/dev/null || true)"
proxy_mode_after="$(a_user env UNINSTALL_GSETTINGS_STORE="$GSETTINGS_STORE" gsettings get org.gnome.system.proxy mode 2>/dev/null | tr -d '\r')"
if [ "$(printf '%s' "$user_uninst" | json_field scope)" = "user" ] &&
    [ "$(printf '%s' "$user_uninst" | json_field uninstalled)" = "true" ] &&
    [ "$(printf '%s' "$user_uninst" | json_field daemon_stopped)" = "true" ] &&
    [ "$(printf '%s' "$user_uninst" | json_field service_removed)" = "true" ] &&
    [ "$(printf '%s' "$user_uninst" | json_field system_proxy)" = "restored" ] &&
    [ "$(printf '%s' "$user_uninst" | json_field binary_removed)" = "true" ] &&
    [ "$(printf '%s' "$user_uninst" | json_field state_dir_kept)" = "true" ] &&
    [ "$proxy_mode_after" = "'none'" ]; then
    pass_step "user.uninstall-and-proxy-restored"
else
    fail_step "user.uninstall-and-proxy-restored" "proxy=$proxy_mode_after out=$user_uninst"
fi

if a_user sh -c "
    ! test -e '$USER_HOME/.local/bin/latchet' &&
    ! test -e '$USER_HOME/.config/systemd/user/latchet.service' &&
    ! test -L '$USER_HOME/.config/systemd/user/default.target.wants/latchet.service' &&
    test -f '$USER_HOME/.latchet/state.json' &&
    test -f '$USER_HOME/.latchet/node.key'
"; then
    pass_step "user.state-kept"
else
    fail_step "user.state-kept" "user files after uninstall did not match expectations"
fi

# Now --purge removes the preserved ~/.latchet state directory and logs out.
user_purge="$(a_user env HOME="$USER_HOME" UNINSTALL_GSETTINGS_STORE="$GSETTINGS_STORE" \
    "$LATCHET" uninstall --user --purge --yes --json 2>/dev/null || true)"
if [ "$(printf '%s' "$user_purge" | json_field purge)" = "true" ] &&
    [ "$(printf '%s' "$user_purge" | json_field logged_out)" = "true" ] &&
    [ "$(printf '%s' "$user_purge" | json_field state_dir_removed)" = "true" ] &&
    a_user sh -c "! test -e '$USER_HOME/.latchet'"; then
    pass_step "user.purge"
else
    fail_step "user.purge" "unexpected purge output or leftover ~/.latchet: $user_purge"
fi

# --- 3. Safety checks: symlinks, foreign files, dangerous --state-dir --------
a sh -c "
printf 'precious-data\n' > '$PRECIOUS_FILE'
chown '$USER_NAME:$USER_NAME' '$PRECIOUS_FILE'
mkdir -p '$USER_HOME/.local/bin' '$USER_HOME/.config/systemd/user' '$USER_HOME/.latchet' '$USER_HOME/real-dir'
ln -s '$PRECIOUS_FILE' '$USER_HOME/.local/bin/latchet'
cat > '$USER_HOME/.config/systemd/user/latchet.service' <<'EOF'
[Unit]
Description=Custom unrelated service
[Service]
ExecStart=/bin/sleep 60
EOF
printf 'dummy-key' > '$USER_HOME/.latchet/node.key'
printf 'user-notes\n' > '$USER_HOME/.latchet/user-notes.txt'
ln -s '$PRECIOUS_FILE' '$USER_HOME/.latchet/precious-link'
ln -s '$USER_HOME/real-dir' '$USER_HOME/symlink-state'
chown -R '$USER_NAME:$USER_NAME' '$USER_HOME/.local' '$USER_HOME/.config' '$USER_HOME/.latchet' '$USER_HOME/real-dir'
chown -h '$USER_NAME:$USER_NAME' '$USER_HOME/.local/bin/latchet' '$USER_HOME/.latchet/precious-link' '$USER_HOME/symlink-state'
"

safety_out="$(a_user env HOME="$USER_HOME" "$LATCHET" uninstall --user --purge --yes --json 2>/dev/null || true)"
if [ "$(printf '%s' "$safety_out" | json_field binary_removed)" = "false" ] &&
    [ "$(printf '%s' "$safety_out" | json_field service_removed)" = "false" ] &&
    [ "$(printf '%s' "$safety_out" | json_field state_dir_removed)" = "false" ] &&
    a_user sh -c "
        test -f '$PRECIOUS_FILE' &&
        test -L '$USER_HOME/.local/bin/latchet' &&
        test -f '$USER_HOME/.config/systemd/user/latchet.service' &&
        ! test -e '$USER_HOME/.latchet/node.key' &&
        test -f '$USER_HOME/.latchet/user-notes.txt' &&
        test -L '$USER_HOME/.latchet/precious-link'
    "; then
    pass_step "safety.symlinks-and-foreign-preserved"
else
    fail_step "safety.symlinks-and-foreign-preserved" "safety check failed: $safety_out"
fi

# Foreign regular file at ~/.local/bin/latchet must also be preserved.
a_user sh -c "rm -f '$USER_HOME/.local/bin/latchet' && printf '#!/bin/sh\necho other\n' > '$USER_HOME/.local/bin/latchet' && chmod +x '$USER_HOME/.local/bin/latchet'"
foreign_bin_out="$(a_user env HOME="$USER_HOME" "$LATCHET" uninstall --user --yes --json 2>/dev/null || true)"
if [ "$(printf '%s' "$foreign_bin_out" | json_field binary_removed)" = "false" ] &&
    a_user test -f "$USER_HOME/.local/bin/latchet"; then
    pass_step "safety.foreign-binary-preserved"
else
    fail_step "safety.foreign-binary-preserved" "foreign binary was touched: $foreign_bin_out"
fi

# Dangerous --state-dir values (/etc, /var/lib/., and symlink) must fail with invalid_argument.
etc_err="$(a_user env HOME="$USER_HOME" "$LATCHET" uninstall --user --purge --yes --json --state-dir /etc 2>/dev/null || true)"
dot_err="$(a_user env HOME="$USER_HOME" "$LATCHET" uninstall --user --purge --yes --json --state-dir /var/lib/. 2>/dev/null || true)"
link_err="$(a_user env HOME="$USER_HOME" "$LATCHET" uninstall --user --purge --yes --json --state-dir "$USER_HOME/symlink-state" 2>/dev/null || true)"
if [ "$(printf '%s' "$etc_err" | json_field code)" = "invalid_argument" ] &&
    [ "$(printf '%s' "$dot_err" | json_field code)" = "invalid_argument" ] &&
    [ "$(printf '%s' "$link_err" | json_field code)" = "invalid_argument" ]; then
    pass_step "safety.bad-state-dir-rejected"
else
    fail_step "safety.bad-state-dir-rejected" "etc=$etc_err dot=$dot_err link=$link_err"
fi

# Root running --system with a user-owned --state-dir containing a crafted KDE
# system-proxy.json must skip it without touching any target file.
a sh -c "
printf 'root-secret\n' > /tmp/uninstall-root-victim
chmod 0600 /tmp/uninstall-root-victim
cat > '$USER_HOME/.latchet/system-proxy.json' <<'EOF'
{\"version\":1,\"pac_url\":\"http://127.0.0.1:41580/latchet/proxy.pac\",\"saved\":{\"kind\":\"kde\",\"path\":\"/tmp/uninstall-root-victim\",\"existed\":false,\"proxy_type\":null,\"proxy_config_script\":null}}
EOF
chown '$USER_NAME:$USER_NAME' '$USER_HOME/.latchet/system-proxy.json'
"
root_foreign_out="$(a env HOME=/root "$LATCHET" uninstall --system --state-dir "$USER_HOME/.latchet" --purge --yes --json 2>/dev/null || true)"
if [ "$(printf '%s' "$root_foreign_out" | json_field system_proxy)" = "not_needed" ] &&
    [ "$(printf '%s' "$root_foreign_out" | json_field state_dir_removed)" = "false" ] &&
    [ "$(a cat /tmp/uninstall-root-victim 2>/dev/null || true)" = "root-secret" ] &&
    a test -d "$USER_HOME/.latchet"; then
    pass_step "safety.root-skips-foreign-state-dir"
else
    fail_step "safety.root-skips-foreign-state-dir" "out=$root_foreign_out"
fi

lab_result "$SCENARIO" "$ok" "$detail"
[ "$ok" = true ]
