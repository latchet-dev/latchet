#!/usr/bin/env bash
# local-proxy-pac: starting --local-proxy configures the desktop user's PAC URL
# automatically, leaves an existing proxy untouched, restores the original
# setting on shutdown, and serves a PAC that sends private DNS names to the
# proxy and public hosts direct.
#
# Usage: lab/scenarios/local-proxy-pac.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="local-proxy-pac"
LATCHET="$(lab_binary latchet)"
SUFFIX="$(sed -n "s/^pub const DOMAIN_SUFFIX: &str = \"\(.*\)\";/\1/p" "$ROOT_DIR/crates/latchet-proto/src/naming.rs")"
PROXY=127.0.0.1:7378
PAC_URL="http://$PROXY/latchet/proxy.pac"
NODE_IMAGE="${LATCHET_NODE_IMAGE:-node:22-bookworm-slim}"
GSETTINGS_DIR=/tmp/lp-pac-gsettings
GSETTINGS_STORE="$GSETTINGS_DIR/store.json"
KDE_CFG=/tmp/lp-pac-kde
STATE_A=/tmp/lp-pac-a
STATE_B=/tmp/lp-pac-b

detail=""
ok=true
work=""
pass_step() { detail="${detail}$1:ok;"; }
fail_step() { detail="${detail}$1:FAIL($2);"; ok=false; }

a() { lab_compose exec -T node_a "$@"; }
a_user() { lab_compose exec -T -u pacuser node_a "$@"; }

cleanup() {
    for service in node_a node_b; do
        lab_compose exec -T "$service" sh -c "pkill -9 -f '[l]atchet up' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
    done
    a sh -c "
        if [ -e /usr/bin/gsettings.lab-real ]; then
            mv -f /usr/bin/gsettings.lab-real /usr/bin/gsettings
        elif [ -e /usr/bin/gsettings ] && grep -q 'lp-pac-standin' /usr/bin/gsettings 2>/dev/null; then
            rm -f /usr/bin/gsettings
        fi
        rm -rf '$GSETTINGS_DIR' '$KDE_CFG' '$STATE_A' '$STATE_A.log' '$STATE_A.cross.log' '$STATE_B' '$STATE_B.log' /tmp/lp-pac-join.token
    " >/dev/null 2>&1 || true
    lab_compose exec -T node_b rm -rf "$STATE_B" >/dev/null 2>&1 || true
    [ -z "$work" ] || rm -rf -- "$work"
}
trap cleanup EXIT

wait_registered() { # SERVICE STATE
    local deadline=$((SECONDS + 40))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if lab_compose exec -T "$1" "$LATCHET" --json --state-dir "$2" status 2>/dev/null \
            | python3 -c 'import json,sys; sys.exit(json.load(sys.stdin)["control"]["state"] != "registered")' 2>/dev/null; then
            return 0
        fi
        sleep 0.5
    done
    return 1
}

start_node_b() {
    lab_compose exec -T node_b rm -rf "$STATE_B"
    lab_exec_detached node_b sh -c '
        export LATCHET_JOIN="$(cat /lab-secrets/join.token)"
        exec "$1" up --state-dir "$2" --name pac-web >"$2.log" 2>&1
    ' sh "$LATCHET" "$STATE_B"
    wait_registered node_b "$STATE_B"
}

wait_registered_user() { # STATE
    local deadline=$((SECONDS + 40))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if a_user "$LATCHET" --json --state-dir "$1" status 2>/dev/null \
            | python3 -c 'import json,sys; sys.exit(json.load(sys.stdin)["control"]["state"] != "registered")' 2>/dev/null; then
            return 0
        fi
        sleep 0.5
    done
    return 1
}

start_node_a() { # DESKTOP [EXTRA_ENV...]
    local desktop="$1"
    shift
    a sh -c "rm -rf '$STATE_A' '$STATE_A.log'; mkdir -p '$STATE_A'; chown -R pacuser:pacuser '$STATE_A'"
    lab_compose exec -T -d -u pacuser node_a env XDG_CURRENT_DESKTOP="$desktop" "$@" sh -c '
        export LATCHET_JOIN="$(cat /tmp/lp-pac-join.token)"
        exec "$1" up --state-dir "$2" --name pac-client --local-proxy >"$2.log" 2>&1
    ' sh "$LATCHET" "$STATE_A"
    wait_registered_user "$STATE_A"
}

lab_reset
lab_network_init
lab_server_start
lab_wait_for_text node_wan /tmp/server.log "embedded relay listening" 60
work="$(mktemp -d)"

# Install a stateful stand-in gsettings backed by a JSON file so the GNOME code
# path runs end-to-end inside the headless container without rebuilding the image.
a sh -c '
if [ -e /usr/bin/gsettings ] && ! grep -q lp-pac-standin /usr/bin/gsettings 2>/dev/null; then
    mv /usr/bin/gsettings /usr/bin/gsettings.lab-real
fi
cat > /usr/bin/gsettings <<"EOF"
#!/usr/bin/env python3
# lp-pac-standin
import json, os, sys
store = os.environ.get("LP_PAC_GSETTINGS_STORE", "/tmp/lp-pac-gsettings/store.json")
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
rm -rf "'"$GSETTINGS_DIR"'"
'

a sh -c "
id -u pacuser >/dev/null 2>&1 || useradd -m -s /bin/sh pacuser
cp /lab-secrets/join.token /tmp/lp-pac-join.token
chown pacuser:pacuser /tmp/lp-pac-join.token
chmod 0400 /tmp/lp-pac-join.token
rm -rf '$GSETTINGS_DIR'
mkdir -p '$GSETTINGS_DIR'
printf '{}' > '$GSETTINGS_STORE'
chown -R pacuser:pacuser '$GSETTINGS_DIR'
chmod 0755 '$GSETTINGS_DIR'
chmod 0644 '$GSETTINGS_STORE'
"

if ! start_node_b; then
    fail_step "start.node_b" "pac-web did not register"
    lab_result "$SCENARIO" false "$detail"
    exit 1
fi

# ------------------------------------------------------------------ GNOME apply + PAC + restore
if ! start_node_a GNOME; then
    fail_step "gnome.start" "pac-client did not register"
else
    mode="$(a gsettings get org.gnome.system.proxy mode)"
    url="$(a gsettings get org.gnome.system.proxy autoconfig-url)"
    [ "$mode" = "'auto'" ] && pass_step "gnome.mode-auto" || fail_step "gnome.mode-auto" "$mode"
    [ "$url" = "'$PAC_URL'" ] && pass_step "gnome.pac-url" || fail_step "gnome.pac-url" "$url"

    lp_json="$(a_user env XDG_CURRENT_DESKTOP=GNOME "$LATCHET" --json --state-dir "$STATE_A" local-proxy)"
    is_latchet="$(printf '%s' "$lp_json" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["detected"]["system_proxy_is_latchet"], d["detected"]["system_proxy"]["source"], (d.get("system_proxy") or {}).get("state"))')"
    [ "$is_latchet" = "True gnome applied" ] && pass_step "gnome.detected" || fail_step "gnome.detected" "$is_latchet"

    doc_verdict="$(a_user env XDG_CURRENT_DESKTOP=GNOME "$LATCHET" --json --state-dir "$STATE_A" doctor | python3 -c 'import json,sys; checks={c["name"]:c["verdict"] for c in json.load(sys.stdin)["checks"]}; print(checks.get("proxy-app"))')"
    [ "$doc_verdict" = "ok" ] && pass_step "gnome.doctor-ok" || fail_step "gnome.doctor-ok" "$doc_verdict"

    # Evaluate PAC: private node name -> PROXY, public host -> DIRECT.
    a curl -sS "$PAC_URL" > "$work/proxy.pac"
    evaluated="$(docker run --rm -i --network none -v "$LAB_DIR/helpers/pac_eval.js:/pac_eval.js:ro" "$NODE_IMAGE" node /pac_eval.js \
        "http://pac-web:8080/" "https://pac-web.$SUFFIX/" "https://example.com/" < "$work/proxy.pac" 2>&1)"
    pick() { printf '%s\n' "$evaluated" | awk -v u="$1" '$1 == u { $1 = ""; sub(/^ /, ""); print }'; }
    [ "$(pick "http://pac-web:8080/")" = "PROXY $PROXY" ] && pass_step "pac.private-short" || fail_step "pac.private-short" "$(pick "http://pac-web:8080/")"
    [ "$(pick "https://pac-web.$SUFFIX/")" = "PROXY $PROXY" ] && pass_step "pac.private-fqdn" || fail_step "pac.private-fqdn" "$(pick "https://pac-web.$SUFFIX/")"
    [ "$(pick "https://example.com/")" = "DIRECT" ] && pass_step "pac.public-direct" || fail_step "pac.public-direct" "$(pick "https://example.com/")"

    # Shutting down restores the original GNOME proxy setting immediately.
    a_user env XDG_CURRENT_DESKTOP=GNOME "$LATCHET" --state-dir "$STATE_A" down >/dev/null
    mode_after="$(a gsettings get org.gnome.system.proxy mode)"
    url_after="$(a gsettings get org.gnome.system.proxy autoconfig-url)"
    [ "$mode_after" = "'none'" ] && [ "$url_after" = "''" ] \
        && pass_step "gnome.restored" || fail_step "gnome.restored" "mode=$mode_after url=$url_after"
fi

# ------------------------------------------------------------------ crash recovery via --restore-system-proxy --state-dir (including cross-desktop)
if ! start_node_a GNOME; then
    fail_step "crash.start" "pac-client did not start for crash recovery"
else
    a sh -c "pkill -9 -f '[l]atchet up' >/dev/null 2>&1 || true"
    # Starting under KDE while a stale GNOME backup exists in the same state-dir
    # must refuse to touch kioslaverc, preserve the GNOME backup, and emit the
    # GNOME recovery command.
    a sh -c "rm -rf '$KDE_CFG'; mkdir -p '$KDE_CFG'; printf '[Proxy Settings]\nProxyType=0\n' > '$KDE_CFG/kioslaverc'; chown -R pacuser:pacuser '$KDE_CFG'"
    lab_compose exec -T -d -u pacuser node_a env XDG_CURRENT_DESKTOP=KDE XDG_CONFIG_HOME="$KDE_CFG" sh -c '
        export LATCHET_JOIN="$(cat /tmp/lp-pac-join.token)"
        exec "$1" up --state-dir "$2" --name pac-client --local-proxy >"$2.cross.log" 2>&1
    ' sh "$LATCHET" "$STATE_A"
    if ! wait_registered_user "$STATE_A"; then
        fail_step "cross.apply-refused" "pac-client did not start under KDE with stale GNOME backup"
    else
        cross_sum="$(a_user env XDG_CURRENT_DESKTOP=KDE XDG_CONFIG_HOME="$KDE_CFG" "$LATCHET" --state-dir "$STATE_A" local-proxy --summary)"
        kio_cross="$(a cat "$KDE_CFG/kioslaverc")"
        if grep -Fq 'gsettings set org.gnome.system.proxy mode' <<<"$cross_sum" \
            && grep -Fq 'ProxyType=0' <<<"$kio_cross" \
            && ! grep -Fq 'ProxyType=2' <<<"$kio_cross"; then
            pass_step "cross.apply-refused"
        else
            fail_step "cross.apply-refused" "sum=$cross_sum kio=$kio_cross"
        fi
        a sh -c "pkill -9 -f '[l]atchet up' >/dev/null 2>&1 || true"
    fi

    # Now restore with XDG_CURRENT_DESKTOP=KDE: uses saved.backend (GNOME) and
    # restores GNOME cleanly.
    a_user env XDG_CURRENT_DESKTOP=KDE "$LATCHET" --state-dir "$STATE_A" local-proxy --restore-system-proxy >/dev/null
    mode_crash="$(a gsettings get org.gnome.system.proxy mode)"
    url_crash="$(a gsettings get org.gnome.system.proxy autoconfig-url)"
    [ "$mode_crash" = "'none'" ] && [ "$url_crash" = "''" ] \
        && pass_step "crash.restore-state-dir-cross-desktop" || fail_step "crash.restore-state-dir-cross-desktop" "mode=$mode_crash url=$url_crash"
fi

# ------------------------------------------------------------------ GNOME conflict avoidance
a_user gsettings set org.gnome.system.proxy mode manual
a_user gsettings set org.gnome.system.proxy.http host 127.0.0.1
a_user gsettings set org.gnome.system.proxy.http port 7890
if ! start_node_a GNOME; then
    fail_step "conflict.start" "pac-client did not start with existing proxy"
else
    mode="$(a gsettings get org.gnome.system.proxy mode)"
    [ "$mode" = "'manual'" ] && pass_step "conflict.preserved" || fail_step "conflict.preserved" "$mode"
    lp_json="$(a_user env XDG_CURRENT_DESKTOP=GNOME "$LATCHET" --json --state-dir "$STATE_A" local-proxy)"
    state="$(printf '%s' "$lp_json" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["detected"]["system_proxy_is_latchet"], (d.get("system_proxy") or {}).get("state"))')"
    [ "$state" = "False conflict" ] && pass_step "conflict.reported" || fail_step "conflict.reported" "$state"
    a_user env XDG_CURRENT_DESKTOP=GNOME "$LATCHET" --state-dir "$STATE_A" down >/dev/null
    mode_after="$(a gsettings get org.gnome.system.proxy mode)"
    [ "$mode_after" = "'manual'" ] && pass_step "conflict.kept-after-down" || fail_step "conflict.kept-after-down" "$mode_after"
fi
a_user gsettings set org.gnome.system.proxy mode none

# ------------------------------------------------------------------ KDE kioslaverc apply + restore
a sh -c "rm -rf '$KDE_CFG'; mkdir -p '$KDE_CFG'; printf '[General]\nKeep=yes\n\n[Proxy Settings]\nProxyType=0\n' > '$KDE_CFG/kioslaverc'; chown -R pacuser:pacuser '$KDE_CFG'"
if ! start_node_a KDE XDG_CONFIG_HOME="$KDE_CFG"; then
    fail_step "kde.start" "pac-client did not start under KDE"
else
    kio="$(a cat "$KDE_CFG/kioslaverc")"
    if grep -Fq 'ProxyType=2' <<<"$kio" && grep -Fq "Proxy Config Script=$PAC_URL" <<<"$kio" && grep -Fq 'Keep=yes' <<<"$kio"; then
        pass_step "kde.applied"
    else
        fail_step "kde.applied" "$kio"
    fi
    lp_json="$(a_user env XDG_CURRENT_DESKTOP=KDE XDG_CONFIG_HOME="$KDE_CFG" "$LATCHET" --json --state-dir "$STATE_A" local-proxy)"
    kde_det="$(printf '%s' "$lp_json" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["detected"]["system_proxy_is_latchet"], d["detected"]["system_proxy"]["source"])')"
    [ "$kde_det" = "True kde" ] && pass_step "kde.detected" || fail_step "kde.detected" "$kde_det"
    a_user env XDG_CURRENT_DESKTOP=KDE XDG_CONFIG_HOME="$KDE_CFG" "$LATCHET" --state-dir "$STATE_A" down >/dev/null
    kio_after="$(a cat "$KDE_CFG/kioslaverc")"
    if grep -Fq 'ProxyType=0' <<<"$kio_after" && ! grep -Fq 'Proxy Config Script=' <<<"$kio_after" && grep -Fq 'Keep=yes' <<<"$kio_after"; then
        pass_step "kde.restored"
    else
        fail_step "kde.restored" "$kio_after"
    fi

    # KDE crash recovery with no desktop env vars at all (SSH/TTY) must still
    # restore kioslaverc via the path recorded in saved.backend.
    if ! start_node_a KDE XDG_CONFIG_HOME="$KDE_CFG"; then
        fail_step "kde.headless-start" "pac-client did not start for headless KDE restore"
    else
        a sh -c "pkill -9 -f '[l]atchet up' >/dev/null 2>&1 || true"
        a_user env -u XDG_CURRENT_DESKTOP -u KDE_FULL_SESSION -u XDG_CONFIG_HOME "$LATCHET" --state-dir "$STATE_A" local-proxy --restore-system-proxy >/dev/null
        kio_headless="$(a cat "$KDE_CFG/kioslaverc")"
        if grep -Fq 'ProxyType=0' <<<"$kio_headless" && ! grep -Fq 'Proxy Config Script=' <<<"$kio_headless" && grep -Fq 'Keep=yes' <<<"$kio_headless"; then
            pass_step "kde.headless-restore"
        else
            fail_step "kde.headless-restore" "$kio_headless"
        fi
    fi
fi

# ------------------------------------------------------------------ Scope: root and --ephemeral never touch system proxy
a_user gsettings set org.gnome.system.proxy mode none
a_user gsettings set org.gnome.system.proxy autoconfig-url ''
a rm -rf "$STATE_A" "$STATE_A.log"
lab_exec_detached node_a env XDG_CURRENT_DESKTOP=GNOME sh -c '
    export LATCHET_JOIN="$(cat /lab-secrets/join.token)"
    exec "$1" up --state-dir "$2" --name pac-root --local-proxy >"$2.log" 2>&1
' sh "$LATCHET" "$STATE_A"
if ! wait_registered node_a "$STATE_A"; then
    fail_step "root.start" "pac-root did not register"
else
    mode_root="$(a gsettings get org.gnome.system.proxy mode)"
    state_root="$(a env XDG_CURRENT_DESKTOP=GNOME "$LATCHET" --json --state-dir "$STATE_A" local-proxy | python3 -c 'import json,sys; print((json.load(sys.stdin).get("system_proxy") or {}).get("state"))')"
    [ "$mode_root" = "'none'" ] && [ "$state_root" = "unsupported" ] \
        && pass_step "root.unchanged" || fail_step "root.unchanged" "mode=$mode_root state=$state_root"
    a "$LATCHET" --state-dir "$STATE_A" down >/dev/null
fi

a sh -c "rm -rf '$STATE_A' '$STATE_A.log'; mkdir -p '$STATE_A'; chown -R pacuser:pacuser '$STATE_A'"
lab_compose exec -T -d -u pacuser node_a env XDG_CURRENT_DESKTOP=GNOME sh -c '
    export LATCHET_JOIN="$(cat /tmp/lp-pac-join.token)"
    exec "$1" up --state-dir "$2" --name pac-eph --ephemeral --local-proxy >"$2.log" 2>&1
' sh "$LATCHET" "$STATE_A"
if ! wait_registered_user "$STATE_A"; then
    fail_step "ephemeral.start" "pac-eph did not register"
else
    mode_eph="$(a gsettings get org.gnome.system.proxy mode)"
    state_eph="$(a_user env XDG_CURRENT_DESKTOP=GNOME "$LATCHET" --json --state-dir "$STATE_A" local-proxy | python3 -c 'import json,sys; print((json.load(sys.stdin).get("system_proxy") or {}).get("state"))')"
    [ "$mode_eph" = "'none'" ] && [ "$state_eph" = "unsupported" ] \
        && pass_step "ephemeral.unchanged" || fail_step "ephemeral.unchanged" "mode=$mode_eph state=$state_eph"
    a_user "$LATCHET" --state-dir "$STATE_A" down >/dev/null
fi

if [ "$ok" = true ]; then
    lab_result "$SCENARIO" true "$detail"
else
    lab_result "$SCENARIO" false "$detail"
    exit 1
fi
