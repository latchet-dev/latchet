#!/usr/bin/env bash
# profiles: the service profile library, end to end against real services.
#
# Starts the real service images behind the ten profiles in their own compose
# project (latchet-lab-profiles), joins a control plane and eleven nodes, renders
# all ten profiles, merges every rendered fragment into one draft, checks it
# read-only with the control plane, applies it, and then proves what the draft
# says: every published port answers with the real service protocol, and the
# ports the profiles mark as must-not-publish are denied and not published.
#
# Real processes: PostgreSQL and Ollama run the node in their own container;
# Jupyter, Gitea, MinIO, Qdrant and Grafana each run in their own container with
# a lab-image node next to them. The other three profiles (Open WebUI, Redis,
# ComfyUI) have no real process behind them here; their render and policy check
# run against the registered nodes their selectors name.
#
# Ollama is only served: no model is pulled and only /api/version is called.
# The service images are pulled on first run; afterwards the fixture starts in a
# few seconds.
#
# Usage: lab/scenarios/profiles.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="profiles"
SCRATCH="$LAB_WORK_DIR/profiles"
COMPOSE_FILE="$LAB_DIR/profiles/compose.yml"
PROJECT="${LAB_PROFILES_PROJECT:-${LATCHET_LAB_PROJECT}-profiles}"
export LAB_PROFILES_PROJECT="$PROJECT"
SERVER_BIN="/latchet-target/x86_64-unknown-linux-gnu/release/latchet-server"
NODE_BIN="/latchet-target/x86_64-unknown-linux-gnu/release/latchet"
# Official images built on Alpine (postgres here) have no glibc and run the
# static musl build, as the installer would pick on them.
NODE_BIN_MUSL="/latchet-target/x86_64-unknown-linux-musl/release/latchet"
DATA="/profiles-data"
NODE_STATE="/tmp/latchet-profile-state"
PROFILE_TOOL="$ROOT_DIR/agent-kit/skills/latchet/scripts/profile"
PROFILE_DIR="$ROOT_DIR/agent-kit/profiles"
SOURCES=(comfyui gitea grafana jupyter minio ollama open-webui postgresql qdrant redis)
# The profiles with a real process behind the published port. The other three
# (Open WebUI, Redis, ComfyUI) only exist as registered nodes here, so they
# publish nothing and nothing can be forwarded to them.
REAL_SOURCES=(postgresql ollama jupyter gitea minio qdrant grafana)
NODES=(client postgres ollama open-webui redis comfyui jupyter gitea minio qdrant grafana)
JUPYTER_IP="${LAB_NET_PROFILES}.47"
GITEA_IP="${LAB_NET_PROFILES}.48"
MINIO_IP="${LAB_NET_PROFILES}.49"
QDRANT_IP="${LAB_NET_PROFILES}.50"
GRAFANA_IP="${LAB_NET_PROFILES}.51"
JUPYTER_TOKEN="latchet-lab-jupyter-token"

if [ "${LAB_LOCK_HELD:-0}" != "1" ]; then
    exec "$LAB_DIR/lock.sh" "$0" "$@"
fi

detail=""
ok=true

pass_step() {
    detail="${detail}$1:ok;"
}

fail_step() {
    detail="${detail}$1:FAIL($2);"
    ok=false
}

pcompose() {
    docker compose -p "$PROJECT" -f "$COMPOSE_FILE" "$@"
}

pexec() {
    local service="$1"
    shift
    pcompose exec -T "$service" "$@"
}

# Runs a long-lived process in a container and returns at once, so the scenario
# keeps the process only through the container and never through a host shell.
pexec_detached() {
    local service="$1"
    shift
    pcompose exec -T -d "$service" "$@"
}

# Node names that differ from their container's compose service name.
node_service() {
    case "$1" in
        open-webui) echo "webui" ;;
        *) echo "$1" ;;
    esac
}

# The node that runs a service can have a shorter name than the profile: a
# profile is named after the product, a node after the role. The policy draft
# names the node.
node_for_profile() {
    case "$1" in
        postgresql) echo "postgres" ;;
        *) echo "$1" ;;
    esac
}

# The address a node dials for the local service. PostgreSQL and Ollama run the
# node next to the service, so loopback is enough; the five images that have a
# node container of their own are fixed by compose and dial their service
# container.
expose_target() {
    case "$1:$2" in
        jupyter:8888) echo "$JUPYTER_IP:8888" ;;
        gitea:3000) echo "$GITEA_IP:3000" ;;
        minio:9000) echo "$MINIO_IP:9000" ;;
        qdrant:6333) echo "$QDRANT_IP:6333" ;;
        qdrant:6334) echo "$QDRANT_IP:6334" ;;
        grafana:3000) echo "$GRAFANA_IP:3000" ;;
        *) echo "127.0.0.1:$2" ;;
    esac
}

# The listening ports of one profile, as the profile file names them.
profile_ports() {
    python3 - "$PROFILE_DIR/$1.json" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as handle:
    profile = json.load(handle)
print(" ".join(str(record["port"]) for record in profile["listening_ports"]))
PY
}

# The must-not-publish ports of one profile.
profile_must_not() {
    python3 - "$PROFILE_DIR/$1.json" <<'PY'
import json
import sys

with open(sys.argv[1], "r", encoding="utf-8") as handle:
    profile = json.load(handle)
print(" ".join(str(record["port"]) for record in profile["must_not_publish"]))
PY
}

# The client's view of the peers must carry exactly the ports the profiles
# publish, so the expected map comes from the profile files and not from a
# second list in this scenario.
expected_services() {
    python3 - "$PROFILE_DIR" "${REAL_SOURCES[@]}" <<'PY'
import json
import os
import sys

directory, sources = sys.argv[1], sys.argv[2:]
expected = {}
for source in sources:
    path = os.path.join(directory, source + ".json")
    with open(path, "r", encoding="utf-8") as handle:
        profile = json.load(handle)
    ports = sorted(record["port"] for record in profile["listening_ports"])
    if not ports:
        continue
    node = "postgres" if source == "postgresql" else source
    expected[node] = ports
print(json.dumps(expected, sort_keys=True))
PY
}

json_field() {
    python3 -c "import json,sys; print(json.load(sys.stdin).get('$1',''))" 2>/dev/null
}

cleanup() {
    pcompose down --remove-orphans >/dev/null 2>&1 || true
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

# --- fixture ---------------------------------------------------------------

mkdir -p "$SCRATCH/lab-secrets" "$SCRATCH/drafts" "$SCRATCH/server" "$SCRATCH/logs"
pcompose down --remove-orphans >/dev/null 2>&1 || true
# A stale state directory from an earlier run would make the server refuse to
# start, and the bind mount is recreated before the server writes into it.
rm -rf "${SCRATCH:?}/server"/* 2>/dev/null || true
rm -f "$SCRATCH"/drafts/*.json 2>/dev/null || true
if [[ ${LAB_PARALLEL:-0} != 1 ]] && ! bash "$LAB_DIR/build-binaries.sh" musl >"$SCRATCH/logs/build-musl.log" 2>&1; then
    lab_result "$SCENARIO" false "the musl build failed; see target/lab-work/profiles/logs/build-musl.log"
    exit 1
fi
if ! pcompose up -d >"$SCRATCH/logs/up.log" 2>&1; then
    lab_result "$SCENARIO" false "the fixture did not start; see target/lab-work/profiles/logs/up.log"
    exit 1
fi
pass_step "fixture"

postgres_ready=false
ollama_ready=false
jupyter_ready=false
gitea_ready=false
minio_ready=false
qdrant_ready=false
grafana_ready=false
deadline=$((SECONDS + 300))
while [ "$SECONDS" -lt "$deadline" ]; do
    if [ "$postgres_ready" != true ] && pexec postgres pg_isready -h 127.0.0.1 -U postgres -d latchet >/dev/null 2>&1; then
        postgres_ready=true
    fi
    if [ "$ollama_ready" != true ] && pexec net curl -sS -f -m 2 -o /dev/null "http://${LAB_NET_PROFILES}.43:11434/api/version" >/dev/null 2>&1; then
        ollama_ready=true
    fi
    if [ "$jupyter_ready" != true ] && pexec net curl -sS -f -m 2 -o /dev/null "http://$JUPYTER_IP:8888/api/status?token=$JUPYTER_TOKEN" >/dev/null 2>&1; then
        jupyter_ready=true
    fi
    if [ "$gitea_ready" != true ] && pexec net curl -sS -f -m 2 -o /dev/null "http://$GITEA_IP:3000/api/v1/version" >/dev/null 2>&1; then
        gitea_ready=true
    fi
    if [ "$minio_ready" != true ] && pexec net curl -sS -f -m 2 -o /dev/null "http://$MINIO_IP:9000/minio/health/live" >/dev/null 2>&1; then
        minio_ready=true
    fi
    if [ "$qdrant_ready" != true ] && pexec net curl -sS -f -m 2 -o /dev/null "http://$QDRANT_IP:6333/healthz" >/dev/null 2>&1; then
        qdrant_ready=true
    fi
    if [ "$grafana_ready" != true ] && pexec net curl -sS -f -m 2 -o /dev/null "http://$GRAFANA_IP:3000/api/health" >/dev/null 2>&1; then
        grafana_ready=true
    fi
    if [ "$postgres_ready" = true ] && [ "$ollama_ready" = true ] && [ "$jupyter_ready" = true ] \
        && [ "$gitea_ready" = true ] && [ "$minio_ready" = true ] && [ "$qdrant_ready" = true ] \
        && [ "$grafana_ready" = true ]; then
        break
    fi
    sleep 1
done
if [ "$postgres_ready" != true ] || [ "$ollama_ready" != true ] || [ "$jupyter_ready" != true ] \
    || [ "$gitea_ready" != true ] || [ "$minio_ready" != true ] || [ "$qdrant_ready" != true ] \
    || [ "$grafana_ready" != true ]; then
    lab_result "$SCENARIO" false "the service images did not become ready (postgres=$postgres_ready ollama=$ollama_ready jupyter=$jupyter_ready gitea=$gitea_ready minio=$minio_ready qdrant=$qdrant_ready grafana=$grafana_ready)"
    exit 1
fi
pass_step "services-ready"

# --- control plane ---------------------------------------------------------

out="$(pexec net "$SERVER_BIN" --json --data "$DATA" init --listen 0.0.0.0:7300 --advertise "${LAB_NET_PROFILES}.10" 2>&1)"
token="$(printf '%s' "$out" | json_field join_key)"
server_key="$(printf '%s' "$out" | json_field server_key)"
if [ -z "$token" ] || [ -z "$server_key" ]; then
    lab_result "$SCENARIO" false "server init failed: $(printf '%s' "$out" | tail -2 | tr '\n' ' ')"
    exit 1
fi
printf '%s' "$server_key" | pexec net sh -c 'umask 077; cat > /lab-secrets/server.key'
pexec_detached net sh -c "$SERVER_BIN --data $DATA run >/tmp/server.out 2>/tmp/server.log" >/dev/null 2>&1 || true
deadline=$((SECONDS + 60))
while [ "$SECONDS" -lt "$deadline" ]; do
    if [ -S "$SCRATCH/server/admin.sock" ]; then
        break
    fi
    sleep 0.3
done
if [ ! -S "$SCRATCH/server/admin.sock" ]; then
    lab_result "$SCENARIO" false "the control plane did not start; see target/lab-work/profiles/server/server.log"
    exit 1
fi
pass_step "control-plane"

# One join key per node; a token never appears on a command line or in output.
for node in "${NODES[@]}"; do
    token_out="$(pexec net "$SERVER_BIN" --json --data "$DATA" admin key create 2>&1)"
    join_token="$(printf '%s' "$token_out" | json_field token)"
    if [ -z "$join_token" ]; then
        lab_result "$SCENARIO" false "join key creation for $node failed"
        exit 1
    fi
    printf '%s' "$join_token" | pexec net sh -c "umask 077; cat > /lab-secrets/$node.token"
done
pass_step "join-keys"

# --- nodes -----------------------------------------------------------------

# The CLI build that runs in a service's container.
node_bin() {
    if pexec "$1" sh -c 'ls /lib/ld-musl-* >/dev/null 2>&1'; then
        printf '%s' "$NODE_BIN_MUSL"
    else
        printf '%s' "$NODE_BIN"
    fi
}

start_node() {
    local service="$1" node="$2"
    pexec_detached "$service" sh -c "LATCHET_JOIN=\$(cat /lab-secrets/$node.token) $(node_bin "$service") --state-dir $NODE_STATE up --name $node >/tmp/node.out 2>/tmp/node.log" >/dev/null 2>&1 \
        || true
}

wait_daemon() {
    local service="$1" deadline=$((SECONDS + 60))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if pexec "$service" test -S "$NODE_STATE/daemon.sock" >/dev/null 2>&1; then
            return 0
        fi
        sleep 0.3
    done
    return 1
}

for node in "${NODES[@]}"; do
    start_node "$(node_service "$node")" "$node"
done
for node in "${NODES[@]}"; do
    if ! wait_daemon "$(node_service "$node")"; then
        lab_result "$SCENARIO" false "the node $node did not start; see its /tmp/node.log"
        exit 1
    fi
done
pass_step "node-daemons"

admin_nodes() {
    pexec net "$SERVER_BIN" --json --data "$DATA" admin node list 2>/dev/null
}

node_listed() {
    local name="$1"
    admin_nodes | python3 -c "
import json, sys
try:
    rows = json.load(sys.stdin).get('nodes', [])
except ValueError:
    print('no')
    raise SystemExit
print('yes' if any(node.get('name') == '$name' for node in rows) else 'no')
" 2>/dev/null | tr -d '\r' | tail -1
}

deadline=$((SECONDS + 90))
missing=""
while [ "$SECONDS" -lt "$deadline" ]; do
    missing=""
    for node in "${NODES[@]}"; do
        if [ "$(node_listed "$node")" != "yes" ]; then
            missing="${missing}$node "
        fi
    done
    [ -z "$missing" ] && break
    sleep 0.5
done
if [ -n "$missing" ]; then
    lab_result "$SCENARIO" false "nodes did not register: $missing"
    exit 1
fi
pass_step "registered"

# Every profile listening port is published, and only those: the node forwards
# to the service's address.
expose_port() {
    local node="$1" port="$2" target="$3"
    local service out
    service="$(node_service "$node")"
    out="$(pexec "$service" "$(node_bin "$service")" --state-dir "$NODE_STATE" --json expose add "$port" --target "$target" 2>&1)"
    printf '%s' "$out" | python3 -c "import json,sys; data=json.load(sys.stdin); print(data.get('overlay_port',''))" 2>/dev/null
}

exposed_ok=true
for source in "${REAL_SOURCES[@]}"; do
    node="$(node_for_profile "$source")"
    for port in $(profile_ports "$source"); do
        target="$(expose_target "$node" "$port")"
        exposed="$(expose_port "$node" "$port" "$target")"
        if [ "$exposed" != "$port" ]; then
            exposed_ok=false
            fail_step "expose-$node-$port" "the port was not published (got '$exposed')"
        fi
    done
done
if [ "$exposed_ok" != true ]; then
    lab_result "$SCENARIO" false "not every profile listening port was published"
    exit 1
fi
pass_step "exposed"

# The client sees exactly those published ports before the draft is applied, so
# a later change is a change of policy, not of publication.
expected="$(expected_services)"
services_reported=false
deadline=$((SECONDS + 60))
while [ "$SECONDS" -lt "$deadline" ]; do
    services="$(pexec client "$NODE_BIN" --state-dir "$NODE_STATE" --json services 2>/dev/null)"
    if printf '%s' "$services" | python3 -c "
import json, sys
expected = json.loads(sys.argv[1])
try:
    data = json.load(sys.stdin)
except ValueError:
    raise SystemExit(1)
peers = {peer.get('name'): sorted(service.get('port') for service in peer.get('services', []))
         for peer in data.get('peers', [])}
actual = {name: ports for name, ports in peers.items() if ports}
raise SystemExit(0 if actual == expected else 1)
" "$expected" 2>/dev/null; then
        services_reported=true
        break
    fi
    sleep 0.5
done
if [ "$services_reported" != true ]; then
    lab_result "$SCENARIO" false "the client does not see exactly the published profile ports"
    exit 1
fi
pass_step "published"

# --- drafts ----------------------------------------------------------------

for source in "${SOURCES[@]}"; do
    if ! "$PROFILE_TOOL" render "$source" --client node:client \
            --server "node:$(node_for_profile "$source")" \
            >"$SCRATCH/drafts/$source.json" 2>"$SCRATCH/logs/render-$source.log"; then
        lab_result "$SCENARIO" false "the $source profile did not render"
        exit 1
    fi
done
merged_counts="$(python3 - "$SCRATCH/drafts" "${SOURCES[@]}" <<'PY'
import json
import os
import sys

directory, sources = sys.argv[1], sys.argv[2:]
rules, tests = [], []
for source in sources:
    with open(os.path.join(directory, source + ".json"), "r", encoding="utf-8") as handle:
        fragment = json.load(handle)
    rules.extend(fragment["rules"])
    tests.extend(fragment["tests"])
document = {"rules": rules, "tests": tests, "endpoints": [], "routes": []}
with open(os.path.join(directory, "merged.json"), "w", encoding="utf-8") as handle:
    json.dump(document, handle, indent=2)
    handle.write("\n")
print(str(len(rules)) + " " + str(len(tests)))
PY
)"
merged_rules="${merged_counts% *}"
merged_tests="${merged_counts#* }"
if [ -z "$merged_rules" ] || [ -z "$merged_tests" ]; then
    lab_result "$SCENARIO" false "the rendered fragments could not be merged"
    exit 1
fi
pass_step "rendered"

# --- read-only policy check ------------------------------------------------

check_draft() {
    local step="$1" file="$2" expected_tests="$3"
    local out status pairs
    out="$(pexec net "$SERVER_BIN" --json --data "$DATA" admin policy check "/drafts/$file" 2>&1)"
    status=$?
    printf '%s\n' "$out" >"$SCRATCH/logs/check-$file.log"
    pairs="$(printf '%s' "$out" | python3 -c "
import json, sys
try:
    report = json.load(sys.stdin)
except ValueError:
    print('not-json')
    raise SystemExit
values = [test.get('pairs') for test in report.get('tests', [])]
print(json.dumps(values))
" 2>/dev/null | tail -1)"
    if [ "$status" -ne 0 ]; then
        fail_step "$step" "policy check failed: $(printf '%s' "$out" | tr '\n' ' ' | cut -c1-400)"
        return
    fi
    if ! printf '%s' "$pairs" | python3 -c "
import json, sys
values = json.load(sys.stdin)
expected = $expected_tests
raise SystemExit(0 if len(values) == expected and all(isinstance(value, int) and value > 0 for value in values) else 1)
" 2>/dev/null; then
        fail_step "$step" "every test must match at least one node pair, got $pairs for $expected_tests tests"
        return
    fi
    pass_step "$step"
}

for source in "${SOURCES[@]}"; do
    tests="$(python3 -c "import json,sys; print(len(json.load(open(sys.argv[1]))['tests']))" "$SCRATCH/drafts/$source.json")"
    check_draft "check-$source" "$source.json" "$tests"
done
check_draft "merged-check" "merged.json" "$merged_tests"

# --- approval --------------------------------------------------------------

proposal="$(pexec net "$SERVER_BIN" --json --data "$DATA" admin policy propose /drafts/merged.json 2>&1)"
proposal_id="$(printf '%s' "$proposal" | json_field id)"
proposal_sha="$(printf '%s' "$proposal" | json_field policy_sha256)"
if [ -z "$proposal_id" ]; then
    fail_step "proposal" "$(printf '%s' "$proposal" | tail -2 | tr '\n' ' ')"
else
    pass_step "proposal-$proposal_id"
fi
applied=false
if [ -n "$proposal_id" ]; then
    if pexec net "$SERVER_BIN" --data "$DATA" admin policy apply "$proposal_id" \
            --yes-i-reviewed "$proposal_id" >"$SCRATCH/logs/apply.log" 2>&1; then
        applied=true
        pass_step "apply"
    else
        fail_step "apply" "$(tail -2 "$SCRATCH/logs/apply.log" | tr '\n' ' ')"
    fi
fi
if [ "$applied" = true ] && [ -n "$proposal_sha" ]; then
    shown_sha="$(pexec net "$SERVER_BIN" --json --data "$DATA" admin policy show 2>/dev/null | json_field sha256)"
    if [ "$shown_sha" = "$proposal_sha" ]; then
        pass_step "applied-policy-is-the-draft"
    else
        fail_step "applied-policy-is-the-draft" "sha256 $shown_sha is not the proposed $proposal_sha"
    fi
fi

# The client's network map has to carry the new policy before the reachability
# checks mean anything: explain keeps using the effective policy, so wait until
# the client denies the PostgreSQL exporter port.
wait_policy() {
    local deadline=$((SECONDS + 60))
    while [ "$SECONDS" -lt "$deadline" ]; do
        denied="$(pexec client "$NODE_BIN" --state-dir "$NODE_STATE" --json doctor --connect postgres:9187 2>/dev/null \
            | python3 -c "
import json, sys
try:
    report = json.load(sys.stdin)
except ValueError:
    raise SystemExit(0)
checks = [check for check in report.get('checks', []) if check.get('name') == 'connect:postgres:9187']
print('denied' if checks and checks[0].get('verdict') == 'fail' and checks[0].get('code') == 'policy_denied' else 'wait')
" 2>/dev/null | tail -1)"
        if [ "$denied" = "denied" ]; then
            return 0
        fi
        sleep 1
    done
    return 1
}
if wait_policy; then
    pass_step "new-policy-in-effect"
else
    fail_step "new-policy-in-effect" "the client still reaches or does not deny tcp:9187 the same way"
fi

# --- allowed ports answer --------------------------------------------------

forward_port() {
    local local_port="$1" target="$2"
    pexec_detached client sh -c "$NODE_BIN --state-dir $NODE_STATE forward add $local_port $target >/tmp/forward-$local_port.out 2>/tmp/forward-$local_port.log" >/dev/null 2>&1 || true
    local deadline=$((SECONDS + 30))
    while [ "$SECONDS" -lt "$deadline" ]; do
        if pexec client grep -qF "$local_port" "/tmp/forward-$local_port.out" >/dev/null 2>&1; then
            return 0
        fi
        sleep 0.3
    done
    return 1
}

declare -A LOCAL_FORWARD
local_port=19100
for source in "${REAL_SOURCES[@]}"; do
    node="$(node_for_profile "$source")"
    for port in $(profile_ports "$source"); do
        local_port=$((local_port + 1))
        if forward_port "$local_port" "$node:$port"; then
            LOCAL_FORWARD["$node:$port"]="$local_port"
            pass_step "forward-$node-$port"
        else
            fail_step "forward-$node-$port" "the local forward to $node:$port never listened"
        fi
    done
done

# Every published port must answer with the real service protocol. A plain TCP
# connect is not enough: the answer comes from the service, through the network.
pg_local="${LOCAL_FORWARD[postgres:5432]:-}"
if [ -n "$pg_local" ]; then
    pg_reply="$(pexec client python3 -c "
import socket
import sys
try:
    connection = socket.create_connection(('127.0.0.1', int(sys.argv[1])), 10)
    connection.sendall(bytes.fromhex('0000000804d2162f'))
    data = connection.recv(1)
    print(data.decode() if data else 'closed')
except OSError as error:
    print('error ' + str(error))
" "$pg_local" 2>/dev/null | tr -d '\r' | tail -1)"
    if [ "$pg_reply" = "S" ] || [ "$pg_reply" = "N" ]; then
        pass_step "postgres-protocol"
    else
        fail_step "postgres-protocol" "unexpected answer $pg_reply"
    fi
else
    fail_step "postgres-protocol" "no local forward"
fi

ollama_local="${LOCAL_FORWARD[ollama:11434]:-}"
if [ -n "$ollama_local" ]; then
    ollama_version="$(pexec client curl -sS -f -m 10 "http://127.0.0.1:$ollama_local/api/version" 2>/dev/null | tr -d '\r')"
    if printf '%s' "$ollama_version" | python3 -c "
import json, sys
try:
    data = json.load(sys.stdin)
except ValueError:
    raise SystemExit(1)
raise SystemExit(0 if isinstance(data.get('version'), str) and data['version'] else 1)
" 2>/dev/null; then
        pass_step "ollama-api-version"
    else
        fail_step "ollama-api-version" "unexpected answer $(printf '%s' "$ollama_version" | head -c 120)"
    fi
else
    fail_step "ollama-api-version" "no local forward"
fi

jupyter_local="${LOCAL_FORWARD[jupyter:8888]:-}"
if [ -n "$jupyter_local" ]; then
    jupyter_status="$(pexec client curl -sS -f -m 10 "http://127.0.0.1:$jupyter_local/api/status?token=$JUPYTER_TOKEN" 2>/dev/null | tr -d '\r')"
    if printf '%s' "$jupyter_status" | python3 -c "
import json, sys
try:
    data = json.load(sys.stdin)
except ValueError:
    raise SystemExit(1)
raise SystemExit(0 if isinstance(data.get('started'), str) and data['started'] else 1)
" 2>/dev/null; then
        pass_step "jupyter-api-status"
    else
        fail_step "jupyter-api-status" "unexpected answer $(printf '%s' "$jupyter_status" | head -c 120)"
    fi
    jupyter_unauth="$(pexec client curl -sS -m 10 -o /dev/null -w '%{http_code}' "http://127.0.0.1:$jupyter_local/api/status" 2>/dev/null | tr -d '\r' | tail -1)"
    if [ "$jupyter_unauth" = "401" ] || [ "$jupyter_unauth" = "403" ]; then
        pass_step "jupyter-token-required"
    else
        fail_step "jupyter-token-required" "the notebook API answered $jupyter_unauth without a token"
    fi
else
    fail_step "jupyter-api-status" "no local forward"
fi

gitea_local="${LOCAL_FORWARD[gitea:3000]:-}"
if [ -n "$gitea_local" ]; then
    gitea_version="$(pexec client curl -sS -f -m 10 "http://127.0.0.1:$gitea_local/api/v1/version" 2>/dev/null | tr -d '\r')"
    if printf '%s' "$gitea_version" | python3 -c "
import json, sys
try:
    data = json.load(sys.stdin)
except ValueError:
    raise SystemExit(1)
raise SystemExit(0 if isinstance(data.get('version'), str) and data['version'] else 1)
" 2>/dev/null; then
        pass_step "gitea-api-version"
    else
        fail_step "gitea-api-version" "unexpected answer $(printf '%s' "$gitea_version" | head -c 120)"
    fi
else
    fail_step "gitea-api-version" "no local forward"
fi

minio_local="${LOCAL_FORWARD[minio:9000]:-}"
if [ -n "$minio_local" ]; then
    minio_code="$(pexec client curl -sS -m 10 -o /dev/null -w '%{http_code}' "http://127.0.0.1:$minio_local/minio/health/live" 2>/dev/null | tr -d '\r' | tail -1)"
    if [ "$minio_code" = "200" ]; then
        pass_step "minio-api-health"
    else
        fail_step "minio-api-health" "the S3 API answered $minio_code"
    fi
else
    fail_step "minio-api-health" "no local forward"
fi

# The MinIO console is a real, listening service on 9001 inside the service
# container, so the deny for 9001 below describes an exposure that exists: the
# process is there and only the missing publication keeps the network out.
minio_console="$(pexec net python3 -c "
import socket
try:
    socket.create_connection(('$MINIO_IP', 9001), 5).close()
    print('listening')
except OSError:
    print('closed')
" 2>/dev/null | tr -d '\r' | tail -1)"
if [ "$minio_console" = "listening" ]; then
    pass_step "minio-console-listening"
else
    fail_step "minio-console-listening" "the console port 9001 is not serving inside the MinIO container"
fi

qdrant_local="${LOCAL_FORWARD[qdrant:6333]:-}"
if [ -n "$qdrant_local" ]; then
    qdrant_collections="$(pexec client curl -sS -f -m 10 "http://127.0.0.1:$qdrant_local/collections" 2>/dev/null | tr -d '\r')"
    if printf '%s' "$qdrant_collections" | python3 -c "
import json, sys
try:
    data = json.load(sys.stdin)
except ValueError:
    raise SystemExit(1)
result = data.get('result') or {}
raise SystemExit(0 if data.get('status') == 'ok' and isinstance(result.get('collections'), list) else 1)
" 2>/dev/null; then
        pass_step "qdrant-rest-collections"
    else
        fail_step "qdrant-rest-collections" "unexpected answer $(printf '%s' "$qdrant_collections" | head -c 120)"
    fi
else
    fail_step "qdrant-rest-collections" "no local forward"
fi

qdrant_grpc_local="${LOCAL_FORWARD[qdrant:6334]:-}"
if [ -n "$qdrant_grpc_local" ]; then
    grpc_reply="$(pexec client python3 -c "
import socket
import sys
try:
    connection = socket.create_connection(('127.0.0.1', int(sys.argv[1])), 10)
    connection.settimeout(5)
    connection.sendall(b'PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n')
    data = connection.recv(9)
    print('h2' if len(data) >= 9 and data[3] == 0x04 else 'no-settings')
except OSError as error:
    print('error ' + str(error))
" "$qdrant_grpc_local" 2>/dev/null | tr -d '\r' | tail -1)"
    if [ "$grpc_reply" = "h2" ]; then
        pass_step "qdrant-grpc-http2"
    else
        fail_step "qdrant-grpc-http2" "the gRPC port did not answer an HTTP/2 preface ($grpc_reply)"
    fi
else
    fail_step "qdrant-grpc-http2" "no local forward"
fi

grafana_local="${LOCAL_FORWARD[grafana:3000]:-}"
if [ -n "$grafana_local" ]; then
    grafana_health="$(pexec client curl -sS -f -m 10 "http://127.0.0.1:$grafana_local/api/health" 2>/dev/null | tr -d '\r')"
    if printf '%s' "$grafana_health" | python3 -c "
import json, sys
try:
    data = json.load(sys.stdin)
except ValueError:
    raise SystemExit(1)
raise SystemExit(0 if data.get('database') == 'ok' else 1)
" 2>/dev/null; then
        pass_step "grafana-api-health"
    else
        fail_step "grafana-api-health" "unexpected answer $(printf '%s' "$grafana_health" | head -c 120)"
    fi
else
    fail_step "grafana-api-health" "no local forward"
fi

# --- must-not-publish ports -------------------------------------------------

# The profiles mark these ports as must-not-publish. Two independent gates have
# to hold: the draft denies them, and the node never publishes them. The list
# comes from the profile files, so every deny test in the merged draft is
# checked, not a sample.
must_not_denied() {
    local node="$1" port="$2"
    local report code
    report="$(pexec client "$NODE_BIN" --state-dir "$NODE_STATE" --json doctor --connect "$node:$port" 2>/dev/null)"
    code="$(printf '%s' "$report" | python3 -c "
import json, sys
try:
    report = json.load(sys.stdin)
except ValueError:
    print('not-json')
    raise SystemExit
name = 'connect:$node:$port'
checks = [check for check in report.get('checks', []) if check.get('name') == name]
print(checks[0].get('code', '') if checks and checks[0].get('verdict') == 'fail' else 'reachable')
" 2>/dev/null | tail -1)"
    if [ "$code" = "policy_denied" ]; then
        pass_step "denied-$node-$port"
    else
        fail_step "denied-$node-$port" "doctor reported $code"
    fi
    explain="$(pexec net "$SERVER_BIN" --json --data "$DATA" admin policy explain client "$node" "tcp:$port" 2>/dev/null)"
    if printf '%s' "$explain" | python3 -c "
import json, sys
try:
    report = json.load(sys.stdin)
except ValueError:
    raise SystemExit(1)
raise SystemExit(0 if report.get('allowed') is False and report.get('published') is False else 1)
" 2>/dev/null; then
        pass_step "unpublished-$node-$port"
    else
        fail_step "unpublished-$node-$port" "explain says $(printf '%s' "$explain" | head -c 160)"
    fi
}

for source in "${SOURCES[@]}"; do
    node="$(node_for_profile "$source")"
    for port in $(profile_must_not "$source"); do
        must_not_denied "$node" "$port"
    done
done

# The client's own view of the peers must list only the published ports, so a
# peer cannot even ask for a must-not-publish port that some process happens to
# serve on the host.
published_ports_clean() {
    local report expected
    expected="$(expected_services)"
    report="$(pexec client "$NODE_BIN" --state-dir "$NODE_STATE" --json services 2>/dev/null)"
    if printf '%s' "$report" | python3 -c "
import json, sys
expected = json.loads(sys.argv[1])
try:
    data = json.load(sys.stdin)
except ValueError:
    raise SystemExit(1)
peers = {peer.get('name'): sorted(service.get('port') for service in peer.get('services', []))
         for peer in data.get('peers', [])}
actual = {name: ports for name, ports in peers.items() if ports}
raise SystemExit(0 if actual == expected else 1)
" "$expected" 2>/dev/null; then
        pass_step "only-published-ports"
    else
        fail_step "only-published-ports" "the client sees a port the profiles mark must-not-publish"
    fi
}
published_ports_clean

# --- no model was pulled ---------------------------------------------------

# The scenario only serves Ollama: /api/version must not have pulled a model.
models="$(pexec ollama /bin/ollama list 2>&1 | tr -d '\r')"
if printf '%s' "$models" | python3 -c "
import sys
lines = [line for line in sys.stdin.read().splitlines() if line.strip()]
# The first line is the header; a downloaded model adds one line per model.
raise SystemExit(0 if len(lines) <= 1 else 1)
" 2>/dev/null; then
    pass_step "no-model-downloaded"
else
    fail_step "no-model-downloaded" "ollama list is not empty: $(printf '%s' "$models" | head -c 160)"
fi

# --- fast offline check ----------------------------------------------------

if python3 "$LAB_DIR/profiles/unit.py" >"$SCRATCH/logs/unit.log" 2>&1; then
    pass_step "profile-unit"
else
    fail_step "profile-unit" "$(tail -3 "$SCRATCH/logs/unit.log" | tr '\n' ' ')"
fi

lab_result "$SCENARIO" "$ok" "$detail"
[ "$ok" = true ]
