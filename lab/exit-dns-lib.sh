# shellcheck shell=bash
# The topology of the scenarios for name lookups through an exit node.
#
# systemd (real systemd-resolved) is the client. Its LAN DNS server runs on
# node_wan, answers every name with 10.66.66.66 and logs what it is asked.
# node_d is the exit node; the names it knows are in its hosts file, and its
# exit route allows tcp:443 only.
#
# Usage: source "$(dirname "$0")/../exit-dns-lib.sh" after lab/lib.sh and
# lab/tun-lib.sh, set SCENARIO, then call ed_setup.

ED_CLIENT=/tmp/ed-client
ED_EXIT=/tmp/ed-exit
ED_LAN_DNS="${LAB_NET_WAN}.20"
ED_FORGED=10.66.66.66
ED_KNOWN=203.0.113.9
ED_NAME=site.exitonly.test

on_client() { lab_compose exec -T systemd "$@"; }
on_exit() { lab_compose exec -T node_d "$@"; }

ed_cleanup() {
    tl_down systemd "$ED_CLIENT"
    on_exit "$LATCHET" --state-dir "$ED_EXIT" down >/dev/null 2>&1 || true
    on_exit sh -c "pkill -9 -f '[u]p --name edexit' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
    lab_compose exec -T node_wan sh -c "pkill -9 -f '[f]ixed_dns.py'; true" >/dev/null 2>&1 || true
    lab_stop_helpers node_wan
}

# The names the exit node's own resolver gives.
ed_exit_hosts() { # with|without
    local known="$ED_NAME $ED_NAME. example.com example.com."
    [ "$1" = with ] || known=""
    # Docker mounts the file, so it is rewritten in place.
    on_exit sh -c "grep -v exitonly /etc/hosts | grep -v example.com >/tmp/hosts.new
        if [ -n '$known' ]; then echo '$ED_KNOWN $known' >>/tmp/hosts.new; fi
        echo '10.9.9.9 secret.exitonly.test secret.exitonly.test.' >>/tmp/hosts.new
        cat /tmp/hosts.new >/etc/hosts"
}

ed_start_exit() { # BINARY
    on_exit sh -c "rm -rf $ED_EXIT" >/dev/null 2>&1
    lab_exec_detached node_d sh -c "LATCHET_JOIN=\$(cat /lab-secrets/ed-exit.token) $1 up --name edexit --router --state-dir $ED_EXIT >/tmp/ed-exit.out 2>/tmp/ed-exit.log"
}

ed_setup() {
    tl_setup
    if ! lab_systemd_boot || ! lab_systemd_resolved_up; then
        fail_step "environment" "the systemd container or its systemd-resolved did not start"
        exit 1
    fi
    local lock_args token role
    mapfile -t lock_args < <(lab_lock_args)
    for role in exit client; do
        token="$(lab_compose exec -T node_wan "$TL_SERVER" --json --data "$LATCHET_LAB_DATA" admin key create --tags "$role" "${lock_args[@]}" | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')"
        [ -n "$token" ] || { fail_step "environment" "no join key"; exit 1; }
        printf '%s' "$token" | lab_compose exec -T node_wan sh -c "umask 077; cat > /lab-secrets/ed-$role.token"
    done
    cat >"$LAB_SECRETS_DIR/ed-policy.json" <<JSON
{"rules": [], "tests": [], "endpoints": [],
 "routes": [{"name": "exit", "via": "node:edexit", "targets": ["0.0.0.0/0"],
             "ports": ["tcp:443"], "src": ["tag:client"]}]}
JSON
    ed_exit_hosts with
    lab_exec_detached node_wan sh -c "python3 -u /lab/fixed_dns.py $ED_FORGED >/tmp/ed-dns.log 2>&1"
    ed_start_exit "${ED_EXIT_BINARY:-$LATCHET}"
    lab_wait_for_text node_d /tmp/ed-exit.log "registered" 60 >/dev/null 2>&1 || sleep 5
    local proposal
    proposal="$(lab_compose exec -T node_wan "$TL_SERVER" --json --data "$LATCHET_LAB_DATA" admin policy propose /lab-secrets/ed-policy.json | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')"
    if ! lab_embedded_policy_apply "$TL_SERVER" "$LATCHET_LAB_DATA" "$proposal" "${lock_args[@]}" >/dev/null 2>&1; then
        fail_step "environment" "the exit route was not applied"
        exit 1
    fi
    on_client sh -c "rm -rf $ED_CLIENT; resolvectl dns eth0 $ED_LAN_DNS; resolvectl flush-caches" >/dev/null 2>&1
    lab_exec_detached systemd sh -c "LATCHET_JOIN=\$(cat /lab-secrets/ed-client.token) $LATCHET up --name edclient --tun --dns --state-dir $ED_CLIENT --json >/tmp/daemon-edclient.out 2>/tmp/daemon-edclient.log"
    if ! lab_wait_for_text systemd /tmp/daemon-edclient.out '"event":"started"' 60; then
        fail_step "environment" "the client did not start"
        exit 1
    fi
    # Switched on as a user does it, so the scenario can switch it off again.
    local deadline=$((SECONDS + 60))
    until on_client "$LATCHET" set exit-node on --state-dir "$ED_CLIENT" >/dev/null 2>&1; do
        [ "$SECONDS" -lt "$deadline" ] || { fail_step "environment" "the exit node could not be switched on"; exit 1; }
        sleep 2
    done
}

# What status says about names: "state reason".
ed_names() {
    on_client "$LATCHET" --json --state-dir "$ED_CLIENT" status 2>/dev/null | tr -d '\r' \
        | python3 -c 'import json,sys
try:
    dns = json.load(sys.stdin)["exit_node"]["dns"]
    print(dns["state"], dns.get("reason", ""))
except Exception:
    print("")'
}

ed_wait_names() { # STATE [SECONDS]
    local deadline=$((SECONDS + ${2:-40})) now=""
    while [ "$SECONDS" -lt "$deadline" ]; do
        now="$(ed_names)"
        [ "${now%% *}" = "$1" ] && return 0
        sleep 1
    done
    echo "names: $now" >&2
    return 1
}

# The first IPv4 address programs get for a name, past the system's cache.
ed_addr() { # NAME
    on_client resolvectl flush-caches >/dev/null 2>&1
    tl_addr systemd "$1"
}

# The response code for a question asked of systemd-resolved.
ed_code() { # NAME TYPE
    on_client resolvectl flush-caches >/dev/null 2>&1
    on_client dig +tries=1 +time=8 @127.0.0.53 "$1" "$2" 2>/dev/null | tr -d '\r' \
        | sed -n 's/.*status: \([A-Z]*\),.*/\1/p' | head -1
}

# How often the LAN's DNS server was asked for a name that holds TEXT.
ed_lan_asked() { # TEXT
    lab_compose exec -T node_wan grep -c -- "$1" /tmp/ed-dns.log 2>/dev/null | tr -d '\r'
}
