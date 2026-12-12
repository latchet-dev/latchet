#!/usr/bin/env bash
# tun-device-lost: when the TUN device goes away under a running daemon, the
# daemon notices, cleans up and falls back to the local proxy; and a start that
# cannot create the device does not remember a local address block.
#
# node_b publishes an identity page (TCP 8000). node_a runs
# `latchet up --tun --local-proxy`, once in the default mode and once with
# --tun-userspace. In each mode:
#
#   before       access.mode is tun and node_b answers by name through TUN
#   fell-back    after `ip link del latchet0`, status --json says access.mode
#                local-proxy with reason_code device_failed and no tun object,
#                within 20 seconds
#   says-why     the human status says the device went away
#   hint         status --json and doctor --json give the same hint, and it
#                does not tell the user to start without --tun
#   cleaned      the policy rule and the managed hosts block of the block are
#                gone
#   proxy        a request by name through the local proxy reaches node_b
#   proxy-dns    the proxy's DNS port now answers itself: `local-proxy --json`
#                shows placeholder answers and a query for node_b's name gets
#                the placeholder address
#   tun-kept     the `tun` setting is still on
#   exit-0       `latchet down` stops the daemon and `latchet up` exits with 0
#
# Then, with a fresh state directory:
#
#   unsaved      a start without CAP_NET_ADMIN falls back (no_permission),
#                node-config.json holds no local_block, and the hint in status
#                and doctor is the same and asks for the permission
#   saved        the next start that runs TUN mode keeps its block
#   stale-hosts  that daemon is killed with SIGKILL, so its hosts block stays;
#                a start without CAP_NET_ADMIN, which falls back, removes it,
#                and it stays gone after `latchet down`
#   stale-resolv a daemon with --dns=resolv-conf is killed with SIGKILL, so
#                /etc/resolv.conf keeps its answerer; a start without
#                CAP_NET_ADMIN (plain --tun), which falls back, restores the
#                file byte for byte and drops the backup
#   stale-resolv-no-tun  the same, with a start without --tun
#
# Usage: lab/scenarios/tun-device-lost.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"
# shellcheck disable=SC2034 # read by tl_finish in tun-lib.sh
SCENARIO="tun-device-lost"
source "$(dirname "$0")/../tun-lib.sh"

STATE_A=/tmp/tdl-a
STATE_B=/tmp/tdl-b
PLACEHOLDER="$(sed -n 's/^pub const LOCAL_PROXY_PLACEHOLDER_ADDR: Ipv4Addr = Ipv4Addr::new(\([0-9]*\), \([0-9]*\), \([0-9]*\), \([0-9]*\));/\1.\2.\3.\4/p' "$ROOT_DIR/crates/latchet-proto/src/naming.rs")"

stop_a() {
    lab_compose exec -T node_a "$LATCHET" down --state-dir "$STATE_A" >/dev/null 2>&1 || true
    lab_wait_for_text node_a /tmp/tdl-a.rc . 20 >/dev/null 2>&1 || true
}

cleanup() {
    stop_a
    # A failed stale-resolv step must not leave the container's DNS broken.
    lab_compose exec -T node_a sh -c '[ -f /tmp/tdl-resolv.orig ] && cat /tmp/tdl-resolv.orig >/etc/resolv.conf && rm -f /tmp/tdl-resolv.orig /etc/resolv.conf.latchet*.bak' >/dev/null 2>&1 || true
    tl_down node_b "$STATE_B"
    lab_stop_helpers node_b
}
trap 'cleanup; tl_finish' EXIT

# A field of node_a's status document, by a Python expression over `d`.
status_expr() { # EXPR
    lab_compose exec -T node_a "$LATCHET" --json --state-dir "$STATE_A" status 2>/dev/null | tr -d '\r' \
        | python3 -c 'import json,sys
try:
    d = json.load(sys.stdin)
    print(eval(sys.argv[1]))
except Exception:
    print("")' "$1"
}

# The hint of the tun-access check of node_a's doctor.
doctor_hint() {
    lab_compose exec -T node_a "$LATCHET" --json --state-dir "$STATE_A" doctor 2>/dev/null | tr -d '\r' \
        | python3 -c 'import json,sys
try:
    print(next(c.get("hint", "") for c in json.load(sys.stdin)["checks"] if c["name"] == "tun-access"))
except Exception:
    print("")'
}

# Starts node_a, optionally through a wrapper, and records the exit status of
# `latchet up` in /tmp/tdl-a.rc.
start_a() { # WRAPPER FLAGS...
    local wrapper="$1"
    shift
    lab_compose exec -T node_a sh -c "rm -f /tmp/tdl-a.out /tmp/tdl-a.log /tmp/tdl-a.rc" >/dev/null 2>&1
    lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) RUST_LOG=info $wrapper $LATCHET up --name a --state-dir $STATE_A --json $* >/tmp/tdl-a.out 2>/tmp/tdl-a.log; echo \$? >/tmp/tdl-a.rc"
    lab_wait_for_text node_a /tmp/tdl-a.out '"event":"started"' 60
}

run_mode() { # LABEL [FLAGS...]
    local label="$1"
    shift
    lab_compose exec -T node_a sh -c "rm -rf $STATE_A" >/dev/null 2>&1
    if ! start_a "" --tun --local-proxy "$@"; then
        fail_step "$label.starts" "$(lab_compose exec -T node_a tail -3 /tmp/tdl-a.log 2>/dev/null | tr '\n' ' ' | head -c 300)"
        stop_a
        return
    fi
    local block mode body
    block="$(tl_block node_a "$STATE_A")"
    mode="$(status_expr 'd["access"]["mode"]')"
    body="$(tl_identity node_a "b.$SUFFIX")"
    if [ "$mode" = tun ] && [ -n "$block" ] && [ "$body" = b ]; then
        pass_step "$label.before"
    else
        fail_step "$label.before" "mode=$mode block=$block body=$body"
        stop_a
        return
    fi

    lab_compose exec -T node_a ip link del latchet0 >/dev/null 2>&1
    local deadline=$((SECONDS + 20)) reason="" tun=""
    while [ "$SECONDS" -lt "$deadline" ]; do
        mode="$(status_expr 'd["access"]["mode"]')"
        [ "$mode" = local-proxy ] && break
        sleep 0.5
    done
    reason="$(status_expr 'd["access"].get("reason_code", "")')"
    tun="$(status_expr 'd.get("tun")')"
    if [ "$mode" = local-proxy ] && [ "$reason" = device_failed ] && [ "$tun" = None ]; then
        pass_step "$label.fell-back"
    else
        fail_step "$label.fell-back" "mode=$mode reason=$reason tun=$tun log=$(lab_compose exec -T node_a tail -3 /tmp/tdl-a.log 2>/dev/null | tr '\n' ' ' | head -c 300)"
    fi

    local human
    human="$(lab_compose exec -T node_a "$LATCHET" --state-dir "$STATE_A" status 2>/dev/null | tr -d '\r')"
    if printf '%s' "$human" | grep -q 'TUN is off: The TUN device went away while the daemon ran'; then
        pass_step "$label.says-why"
    else
        fail_step "$label.says-why" "$(printf '%s' "$human" | grep -i tun | tr '\n' ' ' | head -c 300)"
    fi

    local hint doctor
    hint="$(status_expr 'd["access"].get("hint", "")')"
    doctor="$(doctor_hint)"
    if [ -n "$hint" ] && [ "$hint" = "$doctor" ] && ! printf '%s' "$hint" | grep -q 'without --tun'; then
        pass_step "$label.hint"
    else
        fail_step "$label.hint" "status=$hint doctor=$doctor"
    fi

    local rules hosts
    rules="$(lab_compose exec -T node_a ip rule show 2>/dev/null | tr -d '\r')"
    hosts="$(lab_compose exec -T node_a cat /etc/hosts 2>/dev/null | tr -d '\r')"
    if ! printf '%s' "$rules" | grep -q "to $block lookup main" \
        && ! printf '%s' "$hosts" | grep -q 'managed host names below'; then
        pass_step "$label.cleaned"
    else
        fail_step "$label.cleaned" "rules=$(printf '%s' "$rules" | grep "$block" | tr '\n' ' ') hosts-block=$(printf '%s' "$hosts" | grep -c 'managed host names')"
    fi

    local proxy
    proxy="$(status_expr 'd["access"].get("local_proxy", "")')"
    body=""
    for _ in $(seq 1 20); do
        body="$(lab_compose exec -T node_a curl -sS --max-time 5 -x "http://$proxy" "http://b.$SUFFIX:8000/" 2>/dev/null | tr -d '\r\n')"
        [ "$body" = b ] && break
        sleep 1
    done
    [ "$body" = b ] && pass_step "$label.proxy" || fail_step "$label.proxy" "body=$body proxy=$proxy"

    local answers answer
    answers="$(lab_compose exec -T node_a "$LATCHET" --json --state-dir "$STATE_A" local-proxy 2>/dev/null | tr -d '\r' \
        | python3 -c 'import json,sys
try:
    print((json.load(sys.stdin).get("dns") or {}).get("answers", ""))
except Exception:
    print("")')"
    answer="$(lab_compose exec -T node_a dig +time=3 +tries=1 +short -p "${proxy##*:}" @127.0.0.1 "b.$SUFFIX" A 2>&1 | tr -d '\r')"
    if [ "$answers" = placeholder ] && [ "$answer" = "$PLACEHOLDER" ]; then
        pass_step "$label.proxy-dns"
    else
        fail_step "$label.proxy-dns" "answers=$answers answer=$answer"
    fi

    [ "$(status_expr 'd["settings"]["tun"]')" = True ] && pass_step "$label.tun-kept" \
        || fail_step "$label.tun-kept" "settings.tun=$(status_expr 'd["settings"]["tun"]')"

    stop_a
    local rc
    rc="$(lab_compose exec -T node_a cat /tmp/tdl-a.rc 2>/dev/null | tr -d '\r\n')"
    [ "$rc" = 0 ] && pass_step "$label.exit-0" || fail_step "$label.exit-0" "rc=$rc"
}

tl_setup
tl_peer node_b b "$STATE_B" || { fail_step "peer-b" "node_b did not start"; exit 1; }

run_mode system
run_mode userspace --tun-userspace

lab_compose exec -T node_a sh -c "rm -rf $STATE_A" >/dev/null 2>&1
if start_a "setpriv --bounding-set -net_admin --" --tun; then
    reason="$(status_expr 'd["access"].get("reason_code", "")')"
    saved="$(tl_saved_block node_a "$STATE_A")"
    hint="$(status_expr 'd["access"].get("hint", "")')"
    doctor="$(doctor_hint)"
    if [ "$reason" = no_permission ] && [ -z "$saved" ] && [ "$hint" = "$doctor" ] \
        && printf '%s' "$hint" | grep -q 'CAP_NET_ADMIN' && ! printf '%s' "$hint" | grep -q 'without --tun'; then
        pass_step "unsaved"
    else
        fail_step "unsaved" "reason=$reason saved=$saved hint=$hint doctor=$doctor"
    fi
else
    fail_step "unsaved" "the daemon did not start"
fi
stop_a
if start_a "" --tun; then
    block="$(tl_block node_a "$STATE_A")"
    saved="$(tl_saved_block node_a "$STATE_A")"
    if [ -n "$block" ] && [ "$saved" = "${block%/*}" ]; then
        pass_step "saved"
    else
        fail_step "saved" "block=$block saved=$saved"
    fi
else
    fail_step "saved" "the daemon did not start"
fi

hosts_block() { lab_compose exec -T node_a grep -c 'managed host names below' /etc/hosts 2>/dev/null | tr -d '\r\n'; }
tl_wait_addr node_a "b.$SUFFIX" 30 >/dev/null 2>&1 || true
lab_compose exec -T node_a sh -c "pkill -9 -x latchet" >/dev/null 2>&1
lab_wait_for_text node_a /tmp/tdl-a.rc . 20 >/dev/null 2>&1 || true
left="$(hosts_block)"
if [ "${left:-0}" -ge 1 ] && start_a "setpriv --bounding-set -net_admin --" --tun; then
    after_start="$(hosts_block)"
    stop_a
    after_down="$(hosts_block)"
    if [ "${after_start:-0}" = 0 ] && [ "${after_down:-0}" = 0 ]; then
        pass_step "stale-hosts"
    else
        fail_step "stale-hosts" "left=$left after-start=$after_start after-down=$after_down"
    fi
else
    fail_step "stale-hosts" "left=$left (the killed daemon left no block, or the next start failed)"
    stop_a
fi

resolv_sum() { lab_compose exec -T node_a md5sum /etc/resolv.conf 2>/dev/null | tr -d '\r' | cut -d' ' -f1; }
lab_compose exec -T node_a cp /etc/resolv.conf /tmp/tdl-resolv.orig >/dev/null 2>&1
resolv_before="$(resolv_sum)"

# Kills a daemon with --dns=resolv-conf, starts the node again with WRAPPER and
# FLAGS, and checks that the start and the stop after it leave resolv.conf as
# it was before. REASON is the reason_code status gives, or "" for none.
stale_resolv() { # LABEL REASON WRAPPER FLAGS...
    local label="$1" want="$2" wrapper="$3" left="" block="" reason after_start after_down
    shift 3
    if start_a "" --tun --dns=resolv-conf; then
        block="$(tl_block node_a "$STATE_A")"
        for _ in $(seq 1 40); do
            [ "$(resolv_sum)" != "$resolv_before" ] && break
            sleep 0.25
        done
        lab_compose exec -T node_a sh -c "pkill -9 -x latchet" >/dev/null 2>&1
        lab_wait_for_text node_a /tmp/tdl-a.rc . 20 >/dev/null 2>&1 || true
        if [ "$(resolv_sum)" != "$resolv_before" ] && lab_check node_a sh -c 'ls /etc/resolv.conf.latchet-*.bak'; then
            left=yes
        fi
    fi
    if [ "$left" = yes ] && start_a "$wrapper" "$@"; then
        after_start="$(resolv_sum)"
        reason="$(status_expr 'd["access"].get("reason_code") or ""')"
        stop_a
        after_down="$(resolv_sum)"
        if [ "$reason" = "$want" ] && [ "$after_start" = "$resolv_before" ] && [ "$after_down" = "$resolv_before" ] \
            && ! lab_check node_a sh -c 'ls /etc/resolv.conf.latchet*.bak'; then
            pass_step "$label"
        else
            fail_step "$label" "reason=$reason block=$block after-start=$after_start after-down=$after_down before=$resolv_before $(lab_compose exec -T node_a sh -c 'grep nameserver /etc/resolv.conf; ls /etc/resolv.conf*' 2>/dev/null | tr '\n' ' ')"
        fi
    else
        fail_step "$label" "left=$left block=$block (the killed daemon left the file unchanged, or the next start failed)"
        stop_a
    fi
}

stale_resolv stale-resolv no_permission "setpriv --bounding-set -net_admin --" --tun
stale_resolv stale-resolv-no-tun "" ""
lab_compose exec -T node_a rm -f /tmp/tdl-resolv.orig >/dev/null 2>&1 || true
