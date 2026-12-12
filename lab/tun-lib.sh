# shellcheck shell=bash
# Helpers for the scenarios that check TUN mode's local addresses: peers that
# publish a web server, a UDP echo and an identity page, a TUN node, and
# readers for the block and the addresses it chose.
#
# Usage: source "$(dirname "$0")/../tun-lib.sh" from a scenario in
# lab/scenarios/, after lab/lib.sh. Every helper takes the container service
# first. Scenarios record steps with pass_step/fail_step and finish with
# tl_finish.

LATCHET="$(lab_binary latchet)"
TL_SERVER="$(lab_binary latchet-server)"
# shellcheck disable=SC2034 # read by the scenarios that source this file
SUFFIX="$(sed -n "s/^pub const DOMAIN_SUFFIX: &str = \"\(.*\)\";/\1/p" "$ROOT_DIR/crates/latchet-proto/src/naming.rs")"
TL_DETAIL=""
TL_OK=true

pass_step() { TL_DETAIL="${TL_DETAIL}$1:ok;"; }
fail_step() { TL_DETAIL="${TL_DETAIL}$1:FAIL($2);"; TL_OK=false; }
check_step() { # NAME CONDITION_STATUS DETAIL
    if [ "$2" = 0 ]; then pass_step "$1"; else fail_step "$1" "$3"; fi
}

# Reports the result and, when a step failed, exits non-zero. Scenarios call
# it from an EXIT trap, where a failing last command does not change the exit
# status, so the exit has to be explicit.
tl_finish() {
    lab_result "$SCENARIO" "$TL_OK" "$TL_DETAIL"
    [ "$TL_OK" = true ] || exit 1
}

# Brings up a fresh topology and control plane; exits the scenario on failure.
tl_setup() {
    lab_reset
    if ! lab_network_init "$@" || ! lab_server_start; then
        lab_result "$SCENARIO" false "the control plane did not start"
        exit 1
    fi
}

# Starts the local services of a peer: an identity page on 8080 that answers
# with NAME, and a UDP echo on 9000.
tl_services() { # SERVICE NAME
    lab_exec_detached "$1" sh -c "python3 -u /lab/identity_http.py $2 8080 >/tmp/identity-$2.out 2>&1"
    lab_exec_detached "$1" sh -c "python3 -u /lab/udp_echo.py 9000 >/tmp/udp-echo-$2.out 2>&1"
}

# Starts a daemon and waits until it reports that it started. TL_ENV, when
# set, is put in front of the command (for example RUST_LOG=info).
tl_up() { # SERVICE NAME STATE [extra up flags...]
    local service="$1" name="$2" state="$3"
    shift 3
    lab_exec_detached "$service" sh -c "${TL_ENV:-} LATCHET_JOIN=\$(cat /lab-secrets/join.token) $LATCHET up --name $name --state-dir $state --json $* >/tmp/daemon-$name.out 2>/tmp/daemon-$name.log"
    if ! lab_wait_for_text "$service" "/tmp/daemon-$name.out" '"event":"started"' 60; then
        lab_compose exec -T "$service" tail -5 "/tmp/daemon-$name.log" >&2 2>/dev/null || true
        return 1
    fi
}

# Starts a peer that publishes TCP 8000 (identity page) and UDP 9000 (echo).
tl_peer() { # SERVICE NAME STATE [extra up flags...]
    local service="$1" name="$2" state="$3"
    shift 3
    lab_compose exec -T "$service" sh -c "rm -rf $state" >/dev/null 2>&1
    tl_services "$service" "$name"
    tl_up "$service" "$name" "$state" "$@" || return 1
    lab_compose exec -T "$service" "$LATCHET" expose add 8000 --target 127.0.0.1:8080 --state-dir "$state" >/dev/null 2>&1 || return 1
    lab_compose exec -T "$service" "$LATCHET" expose add 9000 --udp --target 127.0.0.1:9000 --state-dir "$state" >/dev/null 2>&1 || return 1
}

# Stops a daemon and waits until its device is gone.
tl_down() { # SERVICE STATE
    lab_compose exec -T "$1" "$LATCHET" down --state-dir "$2" >/dev/null 2>&1 || true
    local deadline=$((SECONDS + 20))
    while lab_compose exec -T "$1" ip -o link show latchet0 >/dev/null 2>&1; do
        [ "$SECONDS" -lt "$deadline" ] || break
        sleep 0.3
    done
}

# The block the TUN bridge runs on, as status shows it.
tl_block() { # SERVICE STATE
    lab_compose exec -T "$1" "$LATCHET" --json --state-dir "$2" status 2>/dev/null | tr -d '\r' \
        | python3 -c 'import json,sys
try:
    print((json.load(sys.stdin).get("tun") or {}).get("local_block", ""))
except Exception:
    print("")'
}

# The block kept in node-config.json.
tl_saved_block() { # SERVICE STATE
    lab_compose exec -T "$1" sh -c "cat $2/node-config.json 2>/dev/null" | tr -d '\r' \
        | python3 -c 'import json,sys
try:
    print(json.load(sys.stdin).get("local_block", ""))
except Exception:
    print("")'
}

# The first IPv4 address the system resolver gives for NAME.
tl_addr() { # SERVICE NAME
    lab_compose exec -T "$1" getent ahostsv4 "$2" 2>/dev/null | tr -d '\r' | awk 'NR==1 {print $1}'
}

# Waits until NAME resolves on SERVICE, then prints the address.
tl_wait_addr() { # SERVICE NAME [SECONDS]
    local deadline=$((SECONDS + ${3:-30})) address=""
    while [ "$SECONDS" -lt "$deadline" ]; do
        address="$(tl_addr "$1" "$2")"
        [ -n "$address" ] && break
        sleep 0.5
    done
    printf '%s' "$address"
}

# The body of the identity page at HOST (a name or an address), retried until
# it answers or the time is up.
tl_identity() { # SERVICE HOST [SECONDS]
    local deadline=$((SECONDS + ${3:-30})) body=""
    while [ "$SECONDS" -lt "$deadline" ]; do
        body="$(lab_compose exec -T "$1" curl -sS --max-time 5 "http://$2:8000/" 2>/dev/null | tr -d '\r\n')"
        [ -n "$body" ] && break
        sleep 1
    done
    printf '%s' "$body"
}

# True when one UDP round trip to HOST:9000 succeeds, retried.
tl_udp() { # SERVICE HOST [SECONDS]
    local deadline=$((SECONDS + ${3:-20}))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if lab_compose exec -T "$1" python3 /lab/udp_roundtrip.py "$2" 9000 2 >/dev/null 2>&1; then
            return 0
        fi
        sleep 1
    done
    return 1
}

# True when an ICMP echo to HOST is answered.
tl_ping() { # SERVICE HOST
    lab_compose exec -T "$1" ping -c 2 -W 3 -q "$2" >/dev/null 2>&1
}

# True when a TCP connection to HOST:PORT is refused at once (not timed out).
tl_refused() { # SERVICE HOST PORT
    local out
    out="$(lab_compose exec -T "$1" python3 -c '
import socket, sys
s = socket.socket()
s.settimeout(5)
try:
    s.connect((sys.argv[1], int(sys.argv[2])))
    print("connected")
except ConnectionRefusedError:
    print("refused")
except OSError as error:
    print("other", error)
' "$2" "$3" 2>&1 | tr -d '\r')"
    [ "$out" = refused ]
}

# The IPv4 routes that point at latchet0.
tl_routes() { # SERVICE
    lab_compose exec -T "$1" ip -4 route show dev latchet0 2>/dev/null | tr -d '\r'
}

# Writes a fixed address seed into node-config.json before the first start.
tl_seed() { # SERVICE STATE HEX32
    lab_compose exec -T "$1" sh -c "mkdir -p $2 && printf '{\"local_addr_seed\":\"%s\"}' $3 > $2/node-config.json"
}

# Runs an admin command on the control plane.
tl_admin() { # ARGS...
    lab_compose exec -T node_wan "$TL_SERVER" --json --data "$LATCHET_LAB_DATA" admin "$@"
}

# Waits until NAME is gone from SERVICE's hosts file, or the time is up.
tl_wait_gone() { # SERVICE NAME [SECONDS]
    local deadline=$((SECONDS + ${3:-30}))
    while [ "$SECONDS" -lt "$deadline" ]; do
        lab_compose exec -T "$1" grep -qE "[[:space:]]$2([[:space:]]|\$)" /etc/hosts 2>/dev/null || return 0
        sleep 0.5
    done
    return 1
}

# Waits until NAME resolves on SERVICE to an address other than OLD.
tl_wait_changed() { # SERVICE NAME OLD [SECONDS]
    local deadline=$((SECONDS + ${4:-30})) address=""
    while [ "$SECONDS" -lt "$deadline" ]; do
        address="$(tl_addr "$1" "$2")"
        [ -n "$address" ] && [ "$address" != "$3" ] && break
        sleep 0.5
    done
    printf '%s' "$address"
}

# Stops the identity page and the UDP echo tl_services started.
tl_stop_services() { # SERVICE
    lab_compose exec -T "$1" sh -c "pkill -9 -f '[i]dentity_http.py' >/dev/null 2>&1; pkill -9 -f '[u]dp_echo.py' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
}

# The notes name resolution left for the user, one "level|place" per line,
# read from the status of the daemon only so that a note that never reaches
# status fails the scenario. The log argument is kept for the callers.
tl_notes() { # SERVICE STATE [LOGFILE]
    lab_compose exec -T "$1" "$LATCHET" --json --state-dir "$2" status 2>/dev/null | tr -d '\r' | python3 -c '
import json, sys
text = sys.stdin.read()
seen = []
try:
    status = json.JSONDecoder().raw_decode(text[text.find("{"):])[0]
    for note in (status.get("tun") or {}).get("checks", {}).get("notes", []):
        seen.append("%s|%s" % (note.get("level", "hint"), note["place"]))
except ValueError:
    pass
print("\n".join(dict.fromkeys(seen)))'
}

# What doctor says about name resolution, one "verdict|message" per line.
tl_doctor_names() { # SERVICE STATE
    lab_compose exec -T "$1" "$LATCHET" doctor --json --state-dir "$2" 2>/dev/null | tr -d '\r' | python3 -c '
import json, sys
text = sys.stdin.read()
try:
    report = json.JSONDecoder().raw_decode(text[text.find("{"):])[0]
except ValueError:
    raise SystemExit
for check in report.get("checks", []):
    if check.get("name") == "tun-names":
        print("%s|%s" % (check.get("verdict", ""), check.get("message", "")))'
}
