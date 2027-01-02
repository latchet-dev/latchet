#!/usr/bin/env bash
# dns-split: one name, two answers, and names that follow a service.
#
# A public DNS container answers api.example.com with a public address. The
# network gives the same name to the members that can reach the web nodes, so
# those members get the private path and everybody else keeps the public answer
# without any switch. The scenario also covers the rest of the name rules.
#
#   dsclient (systemd container)  TUN daemon on a machine that runs the real
#                                 systemd-resolved: per-link routing domains,
#                                 search domain, reverse zone, DNSSEC settings
#   dsguest  (node_a)             TUN daemon on a machine with no per-domain
#                                 resolver: only the hosts file, and the
#                                 resolver file is left byte for byte alone
#   dssdk    (node_a2)            library path: the loopback proxy resolves the
#                                 name by itself
#   web1, web2 (node_b, node_b2)  the nodes the names point at, plus the
#   ci1, ci2   (second daemons)   tagged nodes a tag target expands to
#   connector1 (node_c)           router into the customer network, whose DNS
#                                 container answers http.corp.internal
#
# The network namespace "ctr" inside the systemd container stands in for a
# Docker container: it has the network and the resolver setting a container has
# (its DNS is the bridge address, and what leaves the bridge gets an address of
# the host) and the sandbox has no Docker daemon of its own to nest. It is the
# only reason the systemd container is used for more than the resolver; see
# lab/compose.yml for why that container is privileged.
#
# Steps (prefix: topic):
#   baseline            before any name, both machines get the public address
#   sdk                 the proxy resolves the name for a member that can reach
#                       the web nodes and refuses it for one that cannot
#   split               getent and curl on the resolved machine reach the
#                       private path; the machine without a policy path gets the
#                       public address; a policy change flips both within a TTL
#   hosts-only          the machine without a resolver writes only the hosts
#                       file (after the policy change) and leaves resolv.conf
#                       untouched
#   typo                a name under the suffix that nobody owns is NXDOMAIN and
#                       the public DNS container never sees it
#   short, reverse      a single label and a node's local address resolve
#   wildcard            *.dev.example.com covers the names below it
#   corp                a host name behind a route resolves and connects
#   migrate             a service name moves to another node, no client change
#   listen              --dns-listen serves a container-like namespace
#   failover            the next connection avoids a target that went away
#   tag                 a tag target follows a newly registered node
#   dnssec              the private names resolve with DNSSEC=yes as well
#   dns-over-tls        and with DNSOverTLS=yes, asked of the answerer itself
#   restore             stopping the daemon reverts the link and the files
#
# Usage: lab/scenarios/dns-split.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="dns-split"
LATCHET="$(lab_binary latchet)"
SERVER="$(lab_binary latchet-server)"
SUFFIX="$(sed -n "s/^pub const DOMAIN_SUFFIX: &str = \"\(.*\)\";/\1/p" "$ROOT_DIR/crates/latchet-proto/src/naming.rs")"
DATA="$LATCHET_LAB_DATA"
SECRETS="$LAB_SECRETS_DIR"
FIXTURE="$LAB_DIR/fixtures/split-dns"
DNS_CONFIG_DIR="$LAB_WORK_DIR/split-dns"
EXAMPLE="$ROOT_DIR/examples/customer-connector"
COMPOSE=(docker compose -p latchet-lab-customer-connector -f "$EXAMPLE/compose.yml")
CUSTOMER_NET="latchet-lab-customer-connector_customer"
DNS_IMAGE="coredns/coredns:1.12.1"
DNS_CONTAINER="${LATCHET_LAB_PROJECT}-split-dns"
DNS_ADDR="${LAB_NET_WAN}.60"
PUBLIC_ADDR="203.0.113.10"
LISTEN_ADDR="10.99.0.1"

detail=""
ok=true
pass_step() { detail="${detail}$1:ok;"; }
fail_step() { detail="${detail}$1:FAIL($2);"; ok=false; }

on_systemd() { lab_compose exec -T systemd "$@"; }
admin() { lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin "$@"; }
json_field() {
    python3 -c "import json,sys; print(json.load(sys.stdin).get('$1',''))" 2>/dev/null
}

# The first IPv4 address the system resolver gives a name on one machine.
addr_of() { # SERVICE NAME
    lab_compose exec -T "$1" getent ahostsv4 "$2" 2>/dev/null | awk 'NR==1 {print $1}' | tr -d '\r'
}

# Fetch one page through the system resolver; the body names the node.
fetch() { # SERVICE URL
    lab_compose exec -T "$1" curl -sS -m 8 "$2" 2>/dev/null | tr -d '\r' | head -1
}

fetch_tail() { # SERVICE URL
    lab_compose exec -T "$1" curl -sS -m 10 "$2" 2>/dev/null | tr -d '\r' | tail -1
}
# The page names this node; NAMES is a regular expression such as web1|web2.
fetch_is() { # SERVICE URL NAMES
    [[ "$(fetch "$1" "$2")" =~ ^($3)$ ]]
}
proxy_is() { # SERVICE PROXY URL NAMES
    [[ "$(lab_compose exec -T "$1" curl -sS -m 8 -x "$2" "$3" 2>/dev/null | tr -d '\r' | head -1)" =~ ^($4)$ ]]
}
has_addr() { # SERVICE NAME
    [ -n "$(addr_of "$1" "$2")" ]
}

# Run a command until it succeeds or the time is up; prints the seconds taken.
until_ok() { # TIMEOUT command...
    local timeout="$1" started="$SECONDS"
    shift
    while [ $((SECONDS - started)) -lt "$timeout" ]; do
        if "$@" >/dev/null 2>&1; then
            echo $((SECONDS - started))
            return 0
        fi
        sleep 0.5
    done
    return 1
}

# An address in one of the local blocks TUN mode chooses from.
is_private() { case "$1" in 100.127.*|198.19.*|198.18.*|10.213.*) return 0 ;; *) return 1 ;; esac; }

# True when the machine resolves the name to a private (pinned or mapped) address.
resolves_private() { # SERVICE NAME
    is_private "$(addr_of "$1" "$2")"
}
resolves_public() { # SERVICE NAME ADDRESS
    [ "$(addr_of "$1" "$2")" = "$3" ]
}

wait_registered() { # SERVICE NAME STATE
    local service="$1" name="$2" state="$3" deadline=$((SECONDS + 90)) out
    while [ "$SECONDS" -lt "$deadline" ]; do
        out="$(lab_compose exec -T "$service" "$LATCHET" --json --state-dir "$state" status 2>/dev/null || true)"
        if printf '%s' "$out" | python3 -c 'import json, sys
try:
    document = json.load(sys.stdin)
except ValueError:
    sys.exit(1)
sys.exit(0 if document.get("control", {}).get("state") == "registered" else 1)' 2>/dev/null; then
            return 0
        fi
        sleep 0.5
    done
    echo "dns-split: $name on $service did not register; status was: $out" >&2
    return 1
}

# Start one daemon. The token file name says which tags the node gets.
start_daemon() { # SERVICE NAME STATE TOKEN [extra arguments...]
    local service="$1" name="$2" state="$3" token="$4"
    shift 4
    lab_exec_detached "$service" sh -c "LATCHET_JOIN=\$(cat /lab-secrets/ds-$token.token) $LATCHET up --name $name --state-dir $state --json $* >$state.out 2>$state.log"
}

stop_daemon() { # SERVICE STATE
    lab_compose exec -T "$1" "$LATCHET" down --state-dir "$2" >/dev/null 2>&1 || true
}

serve_identity() { # SERVICE NAME PORT
    lab_exec_detached "$1" sh -c "python3 -u /lab/identity_http.py $2 $3 >/tmp/ds-http-$2.log 2>&1"
}

policy_apply() { # FILE
    local file="$1" proposal id
    cp "$file" "$SECRETS/ds-policy-proposed.json"
    proposal="$(admin policy propose /lab-secrets/ds-policy-proposed.json 2>&1)"
    id="$(printf '%s' "$proposal" | json_field id)"
    [ -n "$id" ] || { echo "dns-split: policy proposal failed: $proposal" >&2; return 1; }
    lab_embedded_policy_apply "$SERVER" "$DATA" "$id" "${lock_args[@]}" >/dev/null 2>&1
}

hosts_only_checks() {
    local resolv_a_after hosts_text doctor
    resolv_a_after="$(lab_compose exec -T node_a md5sum /etc/resolv.conf | tr -d '\r')"
    hosts_text="$(lab_compose exec -T node_a cat /etc/hosts | tr -d '\r')"
    # The machine sees the web nodes and the name only under the second policy,
    # and only the hosts file carries them: the resolver file stays byte for
    # byte as it was.
    if [ "$resolv_a_before" = "$resolv_a_after" ] \
        && ! lab_check node_a sh -c 'ls /etc/resolv.conf.latchet*.bak' \
        && printf '%s' "$hosts_text" | grep -q "web1.$SUFFIX" && printf '%s' "$hosts_text" | grep -qE '[[:space:]]web1$' \
        && printf '%s' "$hosts_text" | grep -qE '[[:space:]]api\.example\.com$' \
        && ! printf '%s' "$hosts_text" | grep -q 'dev\.example\.com'; then
        pass_step "hosts-only.files"
    else
        fail_step "hosts-only.files" "resolv.conf before=$resolv_a_before after=$resolv_a_after hosts=$(printf '%s' "$hosts_text" | tr '\n' '|' | tail -c 300)"
    fi
    doctor="$(lab_compose exec -T node_a "$LATCHET" --json --state-dir /tmp/ds-guest doctor 2>/dev/null || true)"
    if printf '%s' "$doctor" | grep -q 'no per-domain resolver'; then pass_step "hosts-only.doctor"; else
        fail_step "hosts-only.doctor" "the doctor did not report the missing resolver"
    fi
}

cleanup() {
    docker rm -f "$DNS_CONTAINER" >/dev/null 2>&1 || true
    on_systemd sh -c "ip netns del ctr 2>/dev/null; ip link del vh 2>/dev/null; nft delete table ip ds_ctr 2>/dev/null; rm -rf /etc/netns/ctr /etc/systemd/resolved.conf.d/ds.conf /etc/dnssec-trust-anchors.d/lab.negative; systemctl restart systemd-resolved >/dev/null 2>&1; pkill -9 -f '[l]atchet up' 2>/dev/null; true" >/dev/null 2>&1 || true
    for service in node_a node_a2 node_b node_b2 node_c; do
        lab_compose exec -T "$service" sh -c "pkill -9 -f '[l]atchet up' >/dev/null 2>&1; pkill -9 -f '[i]dentity_http' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
    done
    lab_compose exec -T node_a sh -c 'rm -f /etc/resolv.conf.latchet*.bak' >/dev/null 2>&1 || true
    docker network disconnect -f "$CUSTOMER_NET" "$(lab_container node_c)" >/dev/null 2>&1 || true
    "${COMPOSE[@]}" down >/dev/null 2>&1 || true
    lab_stop_helpers node_a node_a2 node_b node_b2 node_c systemd
}
trap cleanup EXIT

if [ -z "$SUFFIX" ]; then
    lab_result "$SCENARIO" false "naming.rs has no suffix"
    exit 1
fi

# --- 0. Topology, control plane, resolver environment ------------------------
mkdir -p "$SECRETS"
lab_reset
if ! lab_systemd_boot || ! lab_systemd_resolved_up; then
    lab_result "$SCENARIO" false "the systemd container or its systemd-resolved did not start"
    exit 1
fi
"${COMPOSE[@]}" up -d >/dev/null 2>&1 || { lab_result "$SCENARIO" false "the customer network did not start"; exit 1; }
docker network connect "$CUSTOMER_NET" "$(lab_container node_c)" >/dev/null 2>&1 || true
if ! lab_network_init || ! lab_server_start; then
    lab_result "$SCENARIO" false "the control plane did not start"
    exit 1
fi
lab_compose exec -T node_c sh -c 'printf "nameserver 10.20.0.3\n" > /etc/resolv.conf' >/dev/null 2>&1

mkdir -p "$DNS_CONFIG_DIR"
cp "$FIXTURE/Corefile" "$DNS_CONFIG_DIR/Corefile"
sed "s|172\.30\.0\.60|$DNS_ADDR|g" "$FIXTURE/example.com.zone" > "$DNS_CONFIG_DIR/example.com.zone"
docker rm -f "$DNS_CONTAINER" >/dev/null 2>&1 || true
if ! docker run -d --name "$DNS_CONTAINER" --network "$(lab_network wan)" --ip "$DNS_ADDR" \
    -v "$DNS_CONFIG_DIR:/dns:ro" "$DNS_IMAGE" -conf /dns/Corefile >/dev/null 2>&1; then
    lab_result "$SCENARIO" false "the public DNS container did not start"
    exit 1
fi
# node_a and the systemd container use it as their ordinary upstream DNS.
lab_compose exec -T node_a sh -c "printf 'nameserver $DNS_ADDR\n' > /etc/resolv.conf"
# example.com is a real signed domain and the public DNS container is a fake one
# for it, so the resolver gets a negative trust anchor for it; that is a property
# of the fixture, and the private names are checked with validation on below.
on_systemd sh -c "mkdir -p /etc/systemd/resolved.conf.d /etc/dnssec-trust-anchors.d && printf 'example.com\n' > /etc/dnssec-trust-anchors.d/lab.negative && printf '[Resolve]\nDNS=$DNS_ADDR\nDomains=~.\nDNSSEC=allow-downgrade\n' > /etc/systemd/resolved.conf.d/ds.conf && systemctl restart systemd-resolved" >/dev/null 2>&1
lab_systemd_resolved_up >/dev/null 2>&1

mapfile -t lock_args < <(lab_lock_args)
for tags in client guest web ci router; do
    reusable="--reusable"
    token="$(admin key create --tags "$tags" "$reusable" "${lock_args[@]}" | json_field token)"
    [ -n "$token" ] || { lab_result "$SCENARIO" false "the $tags join key was not created"; exit 1; }
    printf '%s' "$token" | lab_compose exec -T node_wan sh -c "umask 077; cat > /lab-secrets/ds-$tags.token"
done

# --- 1. The nodes the names point at, the router and the policy --------------
serve_identity node_b web1 9090
serve_identity node_b2 web2 9090
serve_identity node_b ci1 9091
serve_identity node_b2 ci2 9092
start_daemon node_b web1 /tmp/ds-web1 web
start_daemon node_b2 web2 /tmp/ds-web2 web
start_daemon node_c connector1 /tmp/ds-connector router --router
wait_registered node_b web1 /tmp/ds-web1 && wait_registered node_b2 web2 /tmp/ds-web2 \
    && wait_registered node_c connector1 /tmp/ds-connector || { lab_result "$SCENARIO" false "the web nodes or the router did not register"; exit 1; }
lab_compose exec -T node_b "$LATCHET" expose add 8080 --target 127.0.0.1:9090 --state-dir /tmp/ds-web1 >/dev/null 2>&1
lab_compose exec -T node_b2 "$LATCHET" expose add 8080 --target 127.0.0.1:9090 --state-dir /tmp/ds-web2 >/dev/null 2>&1

cat > "$SECRETS/ds-policy-a.json" <<'JSON'
{
  "rules": [
    {"src": ["tag:client"], "dst": ["tag:web"], "ports": ["tcp:8080"]},
    {"src": ["tag:client"], "dst": ["tag:ci"], "ports": ["tcp:8080"]}
  ],
  "tests": [],
  "endpoints": [],
  "routes": [
    {"name": "corp", "via": "node:connector1", "targets": ["*.corp.internal"],
     "ports": ["tcp:8080"], "src": ["tag:client"]}
  ]
}
JSON
cat > "$SECRETS/ds-policy-b.json" <<'JSON'
{
  "rules": [
    {"src": ["tag:guest"], "dst": ["tag:web"], "ports": ["tcp:8080"]},
    {"src": ["tag:client"], "dst": ["tag:ci"], "ports": ["tcp:8080"]}
  ],
  "tests": [],
  "endpoints": [],
  "routes": [
    {"name": "corp", "via": "node:connector1", "targets": ["*.corp.internal"],
     "ports": ["tcp:8080"], "src": ["tag:client"]}
  ]
}
JSON
if ! policy_apply "$SECRETS/ds-policy-a.json"; then
    lab_result "$SCENARIO" false "the first policy was not applied"
    exit 1
fi

# --- 2. The clients ------------------------------------------------------------
# A network namespace with the container's DNS setting, and the daemon that
# serves it on the bridge address.
on_systemd sh -c "
    ip netns add ctr && ip link add vh type veth peer name vc && ip link set vc netns ctr \
    && ip addr add $LISTEN_ADDR/24 dev vh && ip link set vh up \
    && ip -n ctr addr add 10.99.0.2/24 dev vc && ip -n ctr link set vc up && ip -n ctr link set lo up \
    && ip -n ctr route add default via $LISTEN_ADDR \
    && sysctl -w net.ipv4.ip_forward=1 >/dev/null \
    && nft 'add table ip ds_ctr; add chain ip ds_ctr post { type nat hook postrouting priority 100; }; add rule ip ds_ctr post ip saddr 10.99.0.0/24 oifname != vh masquerade' \
    && mkdir -p /etc/netns/ctr && printf 'nameserver $LISTEN_ADDR\n' > /etc/netns/ctr/resolv.conf" >/dev/null 2>&1 \
    || { lab_result "$SCENARIO" false "the container namespace could not be built"; exit 1; }
# The shared image installs systemd-resolved for the systemd container; this
# container runs without it, and its packaged runtime directory is not a resolver.
lab_compose exec -T node_a rm -rf /run/systemd/resolve
resolv_a_before="$(lab_compose exec -T node_a md5sum /etc/resolv.conf | tr -d '\r')"
start_daemon systemd dsclient /tmp/ds-tun client --tun --dns --dns-listen "$LISTEN_ADDR:53"
start_daemon node_a dsguest /tmp/ds-guest guest --tun --dns
start_daemon node_a2 dssdk /tmp/ds-sdk client
wait_registered systemd dsclient /tmp/ds-tun && wait_registered node_a dsguest /tmp/ds-guest && wait_registered node_a2 dssdk /tmp/ds-sdk \
    || { lab_result "$SCENARIO" false "a client daemon did not register"; exit 1; }
sdk_proxy="$(lab_compose exec -T node_a2 "$LATCHET" --json --state-dir /tmp/ds-sdk proxy 2>/dev/null | json_field socks5_url)"
guest_proxy="$(lab_compose exec -T node_a "$LATCHET" --json --state-dir /tmp/ds-guest proxy 2>/dev/null | json_field socks5_url)"
via_proxy() { # SERVICE PROXY URL
    lab_compose exec -T "$1" curl -sS -m 8 -x "$2" "$3" 2>/dev/null | tr -d '\r' | head -1
}

# --- 3. Before any name -------------------------------------------------------
if resolves_public systemd api.example.com "$PUBLIC_ADDR" && resolves_public node_a api.example.com "$PUBLIC_ADDR"; then
    pass_step "baseline.public-answer"
else
    fail_step "baseline.public-answer" "systemd=$(addr_of systemd api.example.com) node_a=$(addr_of node_a api.example.com)"
fi

# --- 4. The name -------------------------------------------------------------
if ! admin name add api.example.com --node web1 --node web2 >/dev/null 2>&1; then
    lab_result "$SCENARIO" false "the name could not be added"
    exit 1
fi
admin name add '*.dev.example.com' --node web1 --node web2 >/dev/null 2>&1 || fail_step "wildcard.add" "refused"

served=""
until_ok 40 proxy_is node_a2 "$sdk_proxy" http://api.example.com:8080/ 'web1|web2' >/dev/null || true
served="$(via_proxy node_a2 "$sdk_proxy" http://api.example.com:8080/)"
case "$served" in web1|web2) pass_step "sdk.member-reaches-the-nodes" ;; *) fail_step "sdk.member-reaches-the-nodes" "body=$served" ;; esac
blocked="$(via_proxy node_a "$guest_proxy" http://api.example.com:8080/)"
case "$blocked" in web1|web2) fail_step "sdk.blocked-member" "reached $blocked" ;; *) pass_step "sdk.blocked-member" ;; esac

private_seen=""
for _ in $(seq 1 60); do
    private_seen="$(addr_of systemd api.example.com)"
    if is_private "$private_seen"; then break; fi
    sleep 1
done
if is_private "$private_seen"; then pass_step "split.resolved-private-answer"; else
    fail_step "split.resolved-private-answer" "got=$private_seen"
fi
body="$(fetch systemd http://api.example.com:8080/)"
case "$body" in web1|web2) pass_step "split.resolved-curl" ;; *) fail_step "split.resolved-curl" "body=$body" ;; esac
if resolves_public node_a api.example.com "$PUBLIC_ADDR"; then pass_step "split.blocked-member-public"; else
    fail_step "split.blocked-member-public" "got=$(addr_of node_a api.example.com)"
fi

# --- 6. A name nobody owns under the suffix -----------------------------------
status="$(on_systemd dig +noall +comments "typo.$SUFFIX" 2>/dev/null | grep -o 'status: [A-Z]*' | head -1)"
leaked="$(docker logs "$DNS_CONTAINER" 2>&1 | grep -c "typo.$SUFFIX")"
seen_api="$(docker logs "$DNS_CONTAINER" 2>&1 | grep -c 'api.example.com')"
if [ "$status" = "status: NXDOMAIN" ] && [ "$leaked" = 0 ] && [ "$seen_api" -gt 0 ]; then
    pass_step "typo.nxdomain-and-no-leak"
else
    fail_step "typo.nxdomain-and-no-leak" "status=$status leaked=$leaked public_queries_seen=$seen_api"
fi

# --- 7. Short names and reverse lookups ---------------------------------------
web1_ip="$(addr_of systemd "web1.$SUFFIX")"
# The stub file is bind mounted in the lab and does not follow resolved's rewrites.
on_systemd sh -c 'umount /etc/resolv.conf 2>/dev/null; mount --bind /run/systemd/resolve/stub-resolv.conf /etc/resolv.conf' >/dev/null 2>&1
short="$(addr_of systemd web1)"
if [ -n "$web1_ip" ] && [ "$short" = "$web1_ip" ]; then pass_step "short.single-label"; else
    fail_step "short.single-label" "short=$short expected=$web1_ip"
fi
reverse="$(on_systemd getent hosts "$web1_ip" 2>/dev/null | awk '{print $2}' | tr -d '\r')"
if [ "$reverse" = "web1.$SUFFIX" ]; then pass_step "reverse.node-address"; else
    fail_step "reverse.node-address" "got=$reverse"
fi
# An exact custom name is in the hosts block with its target's pinned address,
# which reverses to the node; a name under a wildcard is only ever answered
# with a mapped address, which reverses to that name.
wild_mapped="$(addr_of systemd x.dev.example.com)"
reverse_mapped="$(on_systemd getent hosts "$wild_mapped" 2>/dev/null | awk '{print $2}' | tr -d '\r')"
if [ "$reverse_mapped" = "x.dev.example.com" ]; then pass_step "reverse.mapped-address"; else
    fail_step "reverse.mapped-address" "got=$reverse_mapped"
fi

# --- 8. Wildcard ---------------------------------------------------------------
if resolves_private systemd x.dev.example.com && resolves_private systemd a.b.dev.example.com; then
    body="$(fetch systemd http://x.dev.example.com:8080/)"
    case "$body" in web1|web2) pass_step "wildcard.below-the-name" ;; *) fail_step "wildcard.below-the-name" "body=$body" ;; esac
else
    fail_step "wildcard.below-the-name" "x=$(addr_of systemd x.dev.example.com)"
fi
# The wildcard does not cover the name itself.
if resolves_private systemd dev.example.com; then
    fail_step "wildcard.apex-not-covered" "got=$(addr_of systemd dev.example.com)"
else
    pass_step "wildcard.apex-not-covered"
fi

# --- 9. A host name behind a route --------------------------------------------
for _ in $(seq 1 30); do
    body="$(fetch_tail systemd http://http.corp.internal:8080/dns)"
    case "$body" in *customer-http*) break ;; esac
    sleep 1
done
case "$body" in *customer-http*) pass_step "corp.routed-host-name" ;; *) fail_step "corp.routed-host-name" "body=$body" ;; esac

# --- 10. A service name that moves --------------------------------------------
admin name add "postgres.$SUFFIX" --node web1 >/dev/null 2>&1 || fail_step "migrate.add" "refused"
first=""
for _ in $(seq 1 30); do
    first="$(fetch systemd "http://postgres.$SUFFIX:8080/")"
    [ "$first" = web1 ] && break
    sleep 1
done
admin name remove "postgres.$SUFFIX" >/dev/null 2>&1
admin name add "postgres.$SUFFIX" --node web2 >/dev/null 2>&1
second=""
moved_after="$(until_ok 30 fetch_is systemd "http://postgres.$SUFFIX:8080/" web2)"
second="$(fetch systemd "http://postgres.$SUFFIX:8080/")"
if [ "$first" = web1 ] && [ "$second" = web2 ]; then
    pass_step "migrate.service-name(${moved_after:-?}s)"
else
    fail_step "migrate.service-name" "first=$first second=$second"
fi
# A node that asks for a service name afterwards is numbered instead.
if admin name add "web1.$SUFFIX" --node web2 >/dev/null 2>&1; then
    fail_step "migrate.node-name-protected" "a name equal to a node name was accepted"
else
    pass_step "migrate.node-name-protected"
fi

# --- 11. A container on the same host -----------------------------------------
container_addr="$(on_systemd ip netns exec ctr getent ahostsv4 api.example.com 2>/dev/null | awk 'NR==1 {print $1}' | tr -d '\r')"
container_body="$(on_systemd ip netns exec ctr curl -sS -m 10 http://api.example.com:8080/ 2>/dev/null | tr -d '\r' | head -1)"
if is_private "$container_addr" && { [ "$container_body" = web1 ] || [ "$container_body" = web2 ]; }; then
    pass_step "listen.container-namespace"
else
    fail_step "listen.container-namespace" "addr=$container_addr body=$container_body"
fi

# --- 12. A policy change flips both machines within a TTL ----------------------
if policy_apply "$SECRETS/ds-policy-b.json"; then
    to_public="$(until_ok 75 resolves_public systemd api.example.com "$PUBLIC_ADDR")"
    to_private="$(until_ok 75 resolves_private node_a api.example.com)"
    if [ -n "$to_public" ] && [ -n "$to_private" ]; then
        pass_step "flip.policy-change(public=${to_public}s,private=${to_private}s)"
    else
        fail_step "flip.policy-change" "systemd=$(addr_of systemd api.example.com) node_a=$(addr_of node_a api.example.com)"
    fi
    hosts_only_checks
    policy_apply "$SECRETS/ds-policy-a.json" >/dev/null 2>&1
    back_private="$(until_ok 75 resolves_private systemd api.example.com)"
    back_public="$(until_ok 75 resolves_public node_a api.example.com "$PUBLIC_ADDR")"
    if [ -n "$back_private" ] && [ -n "$back_public" ]; then
        pass_step "flip.policy-restored(private=${back_private}s,public=${back_public}s)"
    else
        fail_step "flip.policy-restored" "systemd=$(addr_of systemd api.example.com) node_a=$(addr_of node_a api.example.com)"
    fi
else
    fail_step "flip.policy-change" "the second policy was not applied"
fi

# --- 13. The next connection avoids a target that went away --------------------
holder=""
for _ in $(seq 1 10); do
    holder="$(fetch systemd http://api.example.com:8080/)"
    case "$holder" in web1|web2) break ;; esac
    sleep 1
done
case "$holder" in
    web1) other=web2; stop_daemon node_b /tmp/ds-web1 ;;
    web2) other=web1; stop_daemon node_b2 /tmp/ds-web2 ;;
    *) other=""; fail_step "failover.holder" "no node served: $holder" ;;
esac
if [ -n "$other" ]; then
    moved="$(until_ok 30 fetch_is systemd http://api.example.com:8080/ "$other")"
    steady=true
    for _ in 1 2 3; do
        [ "$(fetch systemd http://api.example.com:8080/)" = "$other" ] || steady=false
    done
    if [ -n "$moved" ] && [ "$steady" = true ]; then pass_step "failover.next-connection(${moved}s)"; else
        fail_step "failover.next-connection" "moved=$moved steady=$steady"
    fi
fi

# --- 14. A tag target ------------------------------------------------------------
start_daemon node_b ci1 /tmp/ds-ci1 ci
wait_registered node_b ci1 /tmp/ds-ci1 || fail_step "tag.ci1" "ci1 did not register"
lab_compose exec -T node_b "$LATCHET" expose add 8080 --target 127.0.0.1:9091 --state-dir /tmp/ds-ci1 >/dev/null 2>&1
admin name add pool.example.com --tag ci >/dev/null 2>&1 || fail_step "tag.add" "refused"
first_ci="$(until_ok 40 fetch_is systemd http://pool.example.com:8080/ ci1)"
start_daemon node_b2 ci2 /tmp/ds-ci2 ci
wait_registered node_b2 ci2 /tmp/ds-ci2 || fail_step "tag.ci2" "ci2 did not register"
lab_compose exec -T node_b2 "$LATCHET" expose add 8080 --target 127.0.0.1:9092 --state-dir /tmp/ds-ci2 >/dev/null 2>&1
stop_daemon node_b /tmp/ds-ci1
ci_moved="$(until_ok 40 fetch_is systemd http://pool.example.com:8080/ ci2)"
if [ -n "$first_ci" ] && [ -n "$ci_moved" ]; then pass_step "tag.new-node-takes-over(${ci_moved}s)"; else
    fail_step "tag.new-node-takes-over" "first=$first_ci moved=$ci_moved"
fi

# --- 15. DNSSEC validation and DNS over TLS on ------------------------------------
# The private names carry no signatures and the answerer speaks plain DNS. With
# both turned on globally the daemon's link must be exempt. resolved does not
# read the hosts file here, so a query reaches the answerer. The daemon starts
# again because a resolved restart drops the link settings.
stop_daemon systemd /tmp/ds-tun
on_systemd sh -c "printf '[Resolve]\nDNS=$DNS_ADDR\nDomains=~.\nDNSSEC=yes\nDNSOverTLS=yes\nReadEtcHosts=no\n' > /etc/systemd/resolved.conf.d/ds.conf && systemctl restart systemd-resolved" >/dev/null 2>&1
lab_systemd_resolved_up >/dev/null 2>&1
start_daemon systemd dsclient /tmp/ds-tun client --tun --dns
if wait_registered systemd dsclient /tmp/ds-tun; then
    yes_node="$(until_ok 60 has_addr systemd "web1.$SUFFIX")"
    yes_custom="$(until_ok 60 resolves_private systemd api.example.com)"
    if [ -n "$yes_node" ] && [ -n "$yes_custom" ]; then pass_step "dnssec.validation-yes"; else
        fail_step "dnssec.validation-yes" "node=$yes_node custom=$yes_custom"
    fi
    queried="$(on_systemd resolvectl query --legend=no -4 "web1.$SUFFIX" 2>&1 | tr -d '\r' | head -1)"
    if printf '%s' "$queried" | grep -q 'link: latchet0'; then pass_step "dns-over-tls.global-yes"; else
        fail_step "dns-over-tls.global-yes" "$queried"
    fi
else
    fail_step "dnssec.validation-yes" "the daemon did not register again"
fi

# --- 16. Stopping removes what the daemon added --------------------------------
stop_daemon systemd /tmp/ds-tun
stop_daemon node_a /tmp/ds-guest
reverted=false
for _ in $(seq 1 40); do
    link="$(on_systemd resolvectl status latchet0 2>&1 | tr -d '\r')"
    if ! printf '%s' "$link" | grep -Eq '(100\.127|198\.19|198\.18|10\.213)\.255\.53'; then reverted=true; break; fi
    sleep 0.5
done
hosts_after="$(lab_compose exec -T node_a cat /etc/hosts | tr -d '\r')"
if [ "$reverted" = true ] && ! printf '%s' "$hosts_after" | grep -q "web1.$SUFFIX" \
    && [ "$(lab_compose exec -T node_a md5sum /etc/resolv.conf | tr -d '\r')" = "$resolv_a_before" ]; then
    pass_step "restore.link-and-files"
else
    fail_step "restore.link-and-files" "link reverted=$reverted"
fi

lab_result "$SCENARIO" "$ok" "$detail"
[ "$ok" = true ]
