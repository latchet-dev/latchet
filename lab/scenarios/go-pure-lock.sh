#!/usr/bin/env bash
# lab: dedicated
# go-pure-lock: a pure-Go (CGO_ENABLED=0) node in a locked network.
#
# Exercises the full end-to-end locked-network lifecycle against the real
# control plane and the hostile control plane:
#   1. static-build:   go-member is built with CGO_ENABLED=0 and no libc linkage
#   2. join:           pure-Go server (gosvc) and client (app1) join a locked
#                      network and exchange verified TCP traffic
#   3. revoke:         revoking app1's grant and signing policy v2 blocks app1
#                      on gosvc (and persists the revocation in lock.json) while
#                      unrevoked app2 still connects
#   4. older-map:      offering an older signed policy from latchet-evil-server
#                      causes netmap_rejected and pauses new outbound sessions
#                      with code netmap_invalid (not peer_unreachable)
#   5. restart:        restarting gosvc from its state-dir (lock.json, no join
#                      key) reconnects, serves app2, still refuses revoked app1,
#                      and refuses to start if lock.json is removed
#
# Usage: bash lab/lock.sh bash lab/scenarios/go-pure-lock.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="go-pure-lock"
SERVER="$(lab_binary latchet-server)"
EVIL="$(lab_binary latchet-evil-server)"
DATA="$LATCHET_LAB_DATA"
GO_IMAGE="${LATCHET_GO_IMAGE:-latchet-lab-go:local}"
PROGRAMS=/latchet-target/go-pure
MEMBER="$PROGRAMS/go-member"
SECRETS=/lab-secrets/go-pure-lock
KEY="$SECRETS/network.key"
STATE_SVC=/tmp/go-pure-lock-gosvc
STATE_APP1=/tmp/go-pure-lock-app1
STATE_APP2=/tmp/go-pure-lock-app2
TCP=9310

detail=""
ok=true
fail_step() { detail="${detail}$1:FAIL($(printf '%s' "$2" | tail -c 300 | tr '\n;' ' ,'));"; ok=false; }
pass_step() { detail="${detail}$1:ok;"; }

cleanup() {
    local service
    for service in node_a node_d node_wan; do
        lab_compose exec -T "$service" sh -c '
            pkill -9 -f "[g]o-member"
            pkill -9 -f "latchet-evil-serve[r]"' >/dev/null 2>&1 || true
    done
    lab_compose exec -T node_wan rm -rf "$SECRETS" >/dev/null 2>&1 || true
    lab_result "$SCENARIO" "$ok" "$detail"
    [ "$ok" = true ] || exit 1
}

json_field() { python3 -c "import json,sys; print(json.load(sys.stdin).get('$1',''))" 2>/dev/null; }
admin() { lab_compose_timeout 20 exec -T node_wan "$SERVER" --json --data "$DATA" admin "$@"; }

last_event() { # EVENT FIELD
    python3 -c '
import json, sys
found = ""
for line in sys.stdin:
    try:
        row = json.loads(line)
    except ValueError:
        continue
    if isinstance(row, dict) and row.get("event") == sys.argv[1]:
        found = row.get(sys.argv[2], "")
print(found)' "$1" "$2"
}

apply_signed_policy() { # JSON_BODY
    local proposal review digest
    lab_compose exec -T node_wan sh -c "cat > /tmp/go-pure-lock-policy.json" <<<"$1"
    proposal="$(admin policy propose /tmp/go-pure-lock-policy.json | json_field id)"
    [ -n "$proposal" ] || return 1
    review="$(admin policy diff "$proposal" --network-key "$KEY")"
    digest="$(printf '%s' "$review" | json_field signed_digest)"
    [ -n "$digest" ] || return 1
    admin policy apply "$proposal" --network-key "$KEY" --reviewed-digest "$digest" >/dev/null
}

# --- build pure-Go member binary ----------------------------------------------

mkdir -p "$ROOT_DIR/target/go-pure"
if [ -z "${LAB_GO_PURE_BUILT:-}" ] && ! docker run --rm -v "$ROOT_DIR":/work -w /work/bindings/go -e CGO_ENABLED=0 \
    -e GOFLAGS=-buildvcs=false "$GO_IMAGE" sh -c '
        go build -trimpath -ldflags "-s -w" -o ../../target/go-pure/go-member ./lab/member' >/tmp/go-pure-lock-build.log 2>&1; then
    lab_result "$SCENARIO" false "build: $(tail -3 /tmp/go-pure-lock-build.log | tr '\n' ' ')"
    exit 1
fi

lab_reset
trap cleanup EXIT

if lab_compose exec -T node_a python3 - "$MEMBER" <<'PY'
import sys
data = open(sys.argv[1], "rb").read()
sys.exit(b"CGO_ENABLED=0" not in data or b"ld-linux" in data)
PY
then pass_step static-build; else fail_step static-build "the program links a C library"; fi

# --- 1. join a locked network -------------------------------------------------

lab_compose exec -T node_wan sh -c "umask 077; mkdir -p $SECRETS"
if ! lab_network_init --lock --network-key-out "$KEY" || ! lab_server_start ||
    ! lab_wait_for_text node_wan /tmp/server.log "embedded relay listening" 60; then
    fail_step locked-init "the locked control plane did not start"
    exit 1
fi

key_gosvc="$(admin key create --network-key "$KEY" --tags svc --name gosvc --reusable)"
printf '%s' "$(printf '%s' "$key_gosvc" | json_field token)" |
    lab_compose exec -T node_wan sh -c "umask 077; cat > $SECRETS/gosvc.token"

key_app1="$(admin key create --network-key "$KEY" --tags app --name app1 --reusable)"
app1_key_id="$(printf '%s' "$key_app1" | json_field id)"
printf '%s' "$(printf '%s' "$key_app1" | json_field token)" |
    lab_compose exec -T node_wan sh -c "umask 077; cat > $SECRETS/app1.token"

key_app2="$(admin key create --network-key "$KEY" --tags app --name app2 --reusable)"
printf '%s' "$(printf '%s' "$key_app2" | json_field token)" |
    lab_compose exec -T node_wan sh -c "umask 077; cat > $SECRETS/app2.token"

policy_json="{\"rules\":[{\"src\":[\"tag:app\"],\"dst\":[\"tag:svc\"],\"ports\":[\"tcp:$TCP\"]}],\"tests\":[],\"endpoints\":[]}"
if ! apply_signed_policy "$policy_json"; then
    fail_step policy-v1 "signed policy v1 was not applied"
    exit 1
fi

lab_compose exec -T node_a rm -rf "$STATE_SVC" /tmp/gosvc.out >/dev/null 2>&1 || true
lab_exec_detached node_a sh -c \
    "LATCHET_JOIN=\$(cat $SECRETS/gosvc.token) exec $MEMBER serve --name gosvc --state-dir $STATE_SVC --port $TCP >/tmp/gosvc.out 2>&1"
if ! lab_wait_for_text node_a /tmp/gosvc.out '"event":"listening"' 60; then
    fail_step join-gosvc "$(lab_compose exec -T node_a tail -5 /tmp/gosvc.out 2>/dev/null)"
    exit 1
fi

lab_compose exec -T node_d rm -rf "$STATE_APP1" /tmp/app1-hold.out >/dev/null 2>&1 || true
out="$(lab_compose_timeout 90 exec -T node_d sh -c \
    "LATCHET_JOIN=\$(cat $SECRETS/app1.token) exec $MEMBER dial --name app1 --state-dir $STATE_APP1 --target gosvc --port $TCP --bytes 65536 --timeout 30s" 2>&1)"
if [ "$(printf '%s' "$out" | last_event dial match)" = True ]; then
    pass_step join-transfer
else
    fail_step join-transfer "$out"
fi

# Keep app1 running with its saved identity through the revocation and gosvc restart.
lab_exec_detached node_d sh -c \
    "unset LATCHET_JOIN; exec $MEMBER hold --state-dir $STATE_APP1 --target gosvc --port $TCP --timeout 10s --redial-every 1s >/tmp/app1-hold.out 2>&1"
if ! lab_wait_for_text node_d /tmp/app1-hold.out '"event":"holding"' 30; then
    fail_step hold-app1 "$(lab_compose exec -T node_d tail -5 /tmp/app1-hold.out 2>/dev/null)"
fi

# --- 2. revoke a peer (app1) --------------------------------------------------

admin key revoke "$app1_key_id" >/dev/null 2>&1 || true
if ! apply_signed_policy "$policy_json"; then
    fail_step policy-v2-revoke "signed policy v2 with revocation was not applied"
else
    # Wait until gosvc persists policy_version >= 2 with non-empty revocations in lock.json.
    deadline=$((SECONDS + 30))
    persisted=false
    while [ "$SECONDS" -lt "$deadline" ]; do
        if lab_compose exec -T node_a python3 - "$STATE_SVC/lock.json" <<'PY' 2>/dev/null
import json, sys
s = json.load(open(sys.argv[1]))
sys.exit(0 if s["policy_version"] >= 2 and len(s["revoked_grants"]) > 0 else 1)
PY
        then
            persisted=true
            break
        fi
        sleep 0.5
    done
    if [ "$persisted" = true ]; then
        pass_step revoke-persisted
    else
        fail_step revoke-persisted "gosvc lock.json did not persist revocation"
    fi

    # Running app1 must lose its connection to gosvc and fail redial with a
    # lock/policy error code (not join_secret_invalid from re-joining).
    if lab_wait_for_text node_d /tmp/app1-hold.out '"event":"redial"' 30; then
        redial_code="$(lab_compose exec -T node_d cat /tmp/app1-hold.out | last_event redial code)"
        if [ "$redial_code" = "netmap_invalid" ] || [ "$redial_code" = "policy_denied" ]; then
            pass_step "revoke-peer-blocked-$redial_code"
        else
            fail_step revoke-peer-blocked "unexpected redial code '$redial_code': $(lab_compose exec -T node_d tail -5 /tmp/app1-hold.out 2>/dev/null)"
        fi
    else
        fail_step revoke-peer-blocked "app1 did not lose connection or redial: $(lab_compose exec -T node_d tail -5 /tmp/app1-hold.out 2>/dev/null)"
    fi

    # Unrevoked app2 must still reach gosvc.
    lab_compose exec -T node_d rm -rf "$STATE_APP2" >/dev/null 2>&1 || true
    app2_out="$(lab_compose_timeout 60 exec -T node_d sh -c \
        "LATCHET_JOIN=\$(cat $SECRETS/app2.token) exec $MEMBER dial --name app2 --state-dir $STATE_APP2 --target gosvc --port $TCP --bytes 65536 --timeout 30s" 2>&1)"
    if [ "$(printf '%s' "$app2_out" | last_event dial match)" = True ]; then
        pass_step revoke-other-peer-ok
    else
        fail_step revoke-other-peer-ok "$app2_out"
    fi
fi

# --- 3. offer an older map (policy rollback via latchet-evil-server) ----------

lab_compose exec -T node_wan sh -c "head -c 32 /dev/urandom > $SECRETS/evil.seed"
lab_compose exec -T node_wan sh -c \
    "$EVIL token --network-key $KEY --seed $SECRETS/evil.seed --endpoint ${LATCHET_LAB_WAN_IP}:7400 --tags app > $SECRETS/evil.token"
lab_exec_detached node_wan sh -c \
    "$EVIL serve --listen 0.0.0.0:7400 --seed $SECRETS/evil.seed --network-key $KEY --attack old-policy >/tmp/evil-go.out 2>/tmp/evil-go.log"
sleep 0.7

evil_out="$(lab_compose_timeout 45 exec -T node_d sh -c \
    "LATCHET_JOIN=\$(cat $SECRETS/evil.token) exec $MEMBER dial --name node --target db --port 8080 --delay 3s --timeout 5s" 2>&1)"
lab_compose exec -T node_wan pkill -9 -f "latchet-evil-serve[r]" >/dev/null 2>&1 || true

if printf '%s' "$evil_out" | grep -qF '"event":"netmap_rejected"' &&
    [ "$(printf '%s' "$evil_out" | last_event error code)" = "netmap_invalid" ]; then
    pass_step older-map-rejected
else
    fail_step older-map-rejected "$evil_out"
fi

# --- 4. restart from state-dir (without join key) -----------------------------

lab_compose exec -T node_a pkill -TERM -f "[g]o-member" >/dev/null 2>&1 || true
sleep 1
lab_compose exec -T node_a rm -f /tmp/gosvc-restart.out >/dev/null 2>&1 || true
lab_exec_detached node_a sh -c \
    "unset LATCHET_JOIN; exec $MEMBER serve --state-dir $STATE_SVC --port $TCP >/tmp/gosvc-restart.out 2>&1"
if ! lab_wait_for_text node_a /tmp/gosvc-restart.out '"event":"listening"' 60; then
    fail_step restart-gosvc "$(lab_compose exec -T node_a tail -5 /tmp/gosvc-restart.out 2>/dev/null)"
else
    restart_out="$(lab_compose_timeout 60 exec -T node_d sh -c \
        "unset LATCHET_JOIN; exec $MEMBER dial --state-dir $STATE_APP2 --target gosvc --port $TCP --bytes 65536 --timeout 30s" 2>&1)"
    if [ "$(printf '%s' "$restart_out" | last_event dial match)" = True ]; then
        pass_step restart-transfer
    else
        fail_step restart-transfer "$restart_out"
    fi

    # Repeat the revoked-peer check after gosvc restarts: app1 is still running
    # with its identity and its subsequent redial must still fail with the
    # expected error code while gosvc accepts zero connections from app1.
    after_lines="$(lab_compose exec -T node_d sh -c 'wc -l < /tmp/app1-hold.out' 2>/dev/null | tr -d '[:space:]')"
    after_lines="${after_lines:-0}"
    deadline=$((SECONDS + 20))
    restart_redial_code=""
    while [ "$SECONDS" -lt "$deadline" ]; do
        restart_redial_code="$(lab_compose exec -T node_d sh -c "tail -n +$((after_lines + 1)) /tmp/app1-hold.out" 2>/dev/null | last_event redial code)"
        if [ -n "$restart_redial_code" ]; then
            break
        fi
        sleep 0.5
    done
    accepted_app1="$(lab_compose exec -T node_a grep -c '"peer":"app1"' /tmp/gosvc-restart.out 2>/dev/null || true)"
    if { [ "$restart_redial_code" = "netmap_invalid" ] || [ "$restart_redial_code" = "policy_denied" ]; } &&
        [ "${accepted_app1:-0}" = 0 ]; then
        pass_step "restart-revoked-peer-blocked-$restart_redial_code"
    else
        fail_step restart-revoked-peer-blocked "code='$restart_redial_code' accepted_app1=${accepted_app1:-0}"
    fi
fi

# Removing lock.json from a locked state-dir must refuse startup with state_corrupt.
lab_compose exec -T node_a pkill -TERM -f "[g]o-member" >/dev/null 2>&1 || true
sleep 1
lab_compose exec -T node_a rm -f "$STATE_SVC/lock.json"
missing_out="$(lab_compose_timeout 20 exec -T node_a sh -c \
    "unset LATCHET_JOIN; exec $MEMBER status --state-dir $STATE_SVC" 2>&1)"
if [ "$(printf '%s' "$missing_out" | last_event error code)" = "state_corrupt" ]; then
    pass_step restart-missing-lock-refused
else
    fail_step restart-missing-lock-refused "$missing_out"
fi
