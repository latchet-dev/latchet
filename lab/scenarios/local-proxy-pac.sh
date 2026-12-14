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
GSETTINGS_STORE=/tmp/lp-pac-gsettings.json
KDE_CFG=/tmp/lp-pac-kde
STATE_A=/tmp/lp-pac-a
STATE_B=/tmp/lp-pac-b

detail=""
ok=true
work=""
pass_step() { detail="${detail}$1:ok;"; }
fail_step() { detail="${detail}$1:FAIL($2);"; ok=false; }

a() { lab_compose exec -T node_a "$@"; }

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
        rm -rf '$GSETTINGS_STORE' '$KDE_CFG' '$STATE_A' '$STATE_B'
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

start_node_a() { # DESKTOP [EXTRA_ENV...]
    local desktop="$1"
    shift
    a rm -rf "$STATE_A"
    lab_exec_detached node_a env XDG_CURRENT_DESKTOP="$desktop" "$@" sh -c '
        export LATCHET_JOIN="$(cat /lab-secrets/join.token)"
        exec "$1" up --state-dir "$2" --name pac-client --local-proxy >"$2.log" 2>&1
    ' sh "$LATCHET" "$STATE_A"
    wait_registered node_a "$STATE_A"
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
store = os.environ.get("LP_PAC_GSETTINGS_STORE", "/tmp/lp-pac-gsettings.json")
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
rm -f "'"$GSETTINGS_STORE"'"
'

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

    lp_json="$(a env XDG_CURRENT_DESKTOP=GNOME "$LATCHET" --json --state-dir "$STATE_A" local-proxy)"
    is_latchet="$(printf '%s' "$lp_json" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["detected"]["system_proxy_is_latchet"], d["detected"]["system_proxy"]["source"], (d.get("system_proxy") or {}).get("state"))')"
    [ "$is_latchet" = "True gnome applied" ] && pass_step "gnome.detected" || fail_step "gnome.detected" "$is_latchet"

    doc_verdict="$(a env XDG_CURRENT_DESKTOP=GNOME "$LATCHET" --json --state-dir "$STATE_A" doctor | python3 -c 'import json,sys; checks={c["name"]:c["verdict"] for c in json.load(sys.stdin)["checks"]}; print(checks.get("proxy-app"))')"
    [ "$doc_verdict" = "ok" ] && pass_step "gnome.doctor-ok" || fail_step "gnome.doctor-ok" "$doc_verdict"

    # Evaluate PAC: private node name -> PROXY, public host -> DIRECT.
    a curl -sS "$PAC_URL" > "$work/proxy.pac"
    evaluated="$(docker run --rm -i --network none -v "$LAB_DIR/helpers/pac_eval.js:/pac_eval.js:ro" "$NODE_IMAGE" node /pac_eval.js \
        "http://pac-web:8080/" "https://pac-web.$SUFFIX/" "https://example.com/" < "$work/proxy.pac" 2>&1)"
    pick() { printf '%s\n' "$evaluated" | awk -v u="$1" '$1 == u { $1 = ""; sub(/^ /, ""); print }'; }
    [ "$(pick "http://pac-web:8080/")" = "PROXY $PROXY" ] && pass_step "pac.private-short" || fail_step "pac.private-short" "$(pick "http://pac-web:8080/")"
    [ "$(pick "https://pac-web.$SUFFIX/")" = "PROXY $PROXY" ] && pass_step "pac.private-fqdn" || fail_step "pac.private-fqdn" "$(pick "https://pac-web.$SUFFIX/")"
    [ "$(pick "https://example.com/")" = "DIRECT" ] && pass_step "pac.public-direct" || fail_step "pac.public-direct" "$(pick "https://example.com/")"

    # Shutting down restores the original GNOME proxy setting.
    a env XDG_CURRENT_DESKTOP=GNOME "$LATCHET" --state-dir "$STATE_A" down >/dev/null
    mode_after="$(a gsettings get org.gnome.system.proxy mode)"
    url_after="$(a gsettings get org.gnome.system.proxy autoconfig-url)"
    [ "$mode_after" = "'none'" ] && [ "$url_after" = "''" ] \
        && pass_step "gnome.restored" || fail_step "gnome.restored" "mode=$mode_after url=$url_after"
fi

# ------------------------------------------------------------------ GNOME conflict avoidance
a gsettings set org.gnome.system.proxy mode manual
a gsettings set org.gnome.system.proxy.http host 127.0.0.1
a gsettings set org.gnome.system.proxy.http port 7890
if ! start_node_a GNOME; then
    fail_step "conflict.start" "pac-client did not start with existing proxy"
else
    mode="$(a gsettings get org.gnome.system.proxy mode)"
    [ "$mode" = "'manual'" ] && pass_step "conflict.preserved" || fail_step "conflict.preserved" "$mode"
    lp_json="$(a env XDG_CURRENT_DESKTOP=GNOME "$LATCHET" --json --state-dir "$STATE_A" local-proxy)"
    state="$(printf '%s' "$lp_json" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["detected"]["system_proxy_is_latchet"], (d.get("system_proxy") or {}).get("state"))')"
    [ "$state" = "False conflict" ] && pass_step "conflict.reported" || fail_step "conflict.reported" "$state"
    a env XDG_CURRENT_DESKTOP=GNOME "$LATCHET" --state-dir "$STATE_A" down >/dev/null
    mode_after="$(a gsettings get org.gnome.system.proxy mode)"
    [ "$mode_after" = "'manual'" ] && pass_step "conflict.kept-after-down" || fail_step "conflict.kept-after-down" "$mode_after"
fi
a gsettings set org.gnome.system.proxy mode none

# ------------------------------------------------------------------ KDE kioslaverc apply + restore
a sh -c "mkdir -p '$KDE_CFG'; printf '[General]\nKeep=yes\n\n[Proxy Settings]\nProxyType=0\n' > '$KDE_CFG/kioslaverc'"
if ! start_node_a KDE XDG_CONFIG_HOME="$KDE_CFG"; then
    fail_step "kde.start" "pac-client did not start under KDE"
else
    kio="$(a cat "$KDE_CFG/kioslaverc")"
    if grep -Fq 'ProxyType=2' <<<"$kio" && grep -Fq "Proxy Config Script=$PAC_URL" <<<"$kio" && grep -Fq 'Keep=yes' <<<"$kio"; then
        pass_step "kde.applied"
    else
        fail_step "kde.applied" "$kio"
    fi
    lp_json="$(a env XDG_CURRENT_DESKTOP=KDE XDG_CONFIG_HOME="$KDE_CFG" "$LATCHET" --json --state-dir "$STATE_A" local-proxy)"
    kde_det="$(printf '%s' "$lp_json" | python3 -c 'import json,sys; d=json.load(sys.stdin); print(d["detected"]["system_proxy_is_latchet"], d["detected"]["system_proxy"]["source"])')"
    [ "$kde_det" = "True kde" ] && pass_step "kde.detected" || fail_step "kde.detected" "$kde_det"
    a env XDG_CURRENT_DESKTOP=KDE XDG_CONFIG_HOME="$KDE_CFG" "$LATCHET" --state-dir "$STATE_A" down >/dev/null
    kio_after="$(a cat "$KDE_CFG/kioslaverc")"
    if grep -Fq 'ProxyType=0' <<<"$kio_after" && ! grep -Fq 'Proxy Config Script=' <<<"$kio_after" && grep -Fq 'Keep=yes' <<<"$kio_after"; then
        pass_step "kde.restored"
    else
        fail_step "kde.restored" "$kio_after"
    fi
fi

if [ "$ok" = true ]; then
    lab_result "$SCENARIO" true "$detail"
else
    lab_result "$SCENARIO" false "$detail"
    exit 1
fi
