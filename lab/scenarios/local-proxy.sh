#!/usr/bin/env bash
# local-proxy: a browser or a proxy application reaches the private network by
# its own names, without TUN and without touching the system's DNS or proxy.
#
# node_b (lp-web) runs an HTTPS site under the name wiki.example.test, signed by a
# test CA, and a plain HTTP site. The network gives the name to that node.
# node_a (lp-client) runs `latchet up --local-proxy` and no TUN. Every client
# below runs on node_a and talks to 127.0.0.1:7378.
#
# Steps (prefix: topic):
#   endpoints     every document answers 200 with its content type; a wrong Host
#                 header, also a rebound name, is refused; the rule sets name no
#                 node address and no part of the shared range
#   pac           the script is evaluated by a JavaScript engine (it must not ask
#                 the DNS); curl then uses the proxy the script picked
#   proxy         HTTPS through SOCKS5 (socks5h), HTTP CONNECT and an absolute
#                 URI request; the certificate verifies under the same hostname;
#                 a node is reached by its name and not by its 100.64 address
#   public        a request to the proxy's own listener is not dialed; a header with a
#                 bare carriage return or two Content-Length headers gets 400;
#                 a public host (HTTP, HTTPS with certificate checks, git over
#                 HTTPS, by address and by name) is connected directly by every
#                 form, with the proxy set by `local-proxy --env`; a name under
#                 the network suffix that is no node is never sent to the public
#                 resolver
#   dns           the UDP DNS on the same address answers private names with the
#                 reserved address and nothing else
#   update        a name added to the network shows up in the documents
#   config        the address from LATCHET_LOCAL_PROXY and from a config file; a
#                 non-loopback address is refused
#   detect        `latchet local-proxy --json` and `latchet doctor`
#   mihomo        the generated provider, rule set and DNS set load in the real
#                 Mihomo, which then routes the private name through Latchet
#   sing-box      the same with the real sing-box
#   tun           with TUN mode and --dns the DNS answers the mapped address,
#                 also with the userspace stack, and
#                 with --dns-listen on the proxy's own address
#
# Usage: lab/scenarios/local-proxy.sh
set -uo pipefail
source "$(dirname "$0")/../lib.sh"

SCENARIO="local-proxy"
LATCHET="$(lab_binary latchet)"
SERVER="$(lab_binary latchet-server)"
SUFFIX="$(sed -n "s/^pub const DOMAIN_SUFFIX: &str = \"\(.*\)\";/\1/p" "$ROOT_DIR/crates/latchet-proto/src/naming.rs")"
PLACEHOLDER="$(sed -n 's/^pub const LOCAL_PROXY_PLACEHOLDER_ADDR: Ipv4Addr = Ipv4Addr::new(\(.*\));/\1/p' "$ROOT_DIR/crates/latchet-proto/src/naming.rs" | tr -d ' ' | tr ',' '.')"
DATA="$LATCHET_LAB_DATA"
CA=/lab-secrets/lp-ca.pem
PROXY=127.0.0.1:7378
NAME=wiki.example.test
PUBLIC_NAME=public.example.test
PUBLIC_URL="http://${LATCHET_LAB_WAN_IP}:8000/"
NODE_IMAGE="${LATCHET_NODE_IMAGE:-node:22-bookworm-slim}"
MIHOMO_IMAGE="${LATCHET_MIHOMO_IMAGE:-metacubex/mihomo:v1.19.13}"
SINGBOX_IMAGE="${LATCHET_SINGBOX_IMAGE:-ghcr.io/sagernet/sing-box:v1.12.12}"
MIHOMO_NAME="${LATCHET_LAB_PROJECT}-lp-mihomo"
SINGBOX_NAME="${LATCHET_LAB_PROJECT}-lp-singbox"
work=""

detail=""
ok=true
pass_step() { detail="${detail}$1:ok;"; }
fail_step() { detail="${detail}$1:FAIL($2);"; ok=false; }

a() { lab_compose exec -T node_a "$@"; }
cli_a() { a "$LATCHET" --json --state-dir /tmp/lp-a "$@"; }
admin() { lab_compose exec -T node_wan "$SERVER" --json --data "$DATA" admin "$@"; }

cleanup() {
    docker rm -f "$MIHOMO_NAME" "$SINGBOX_NAME" >/dev/null 2>&1 || true
    a ip link del utun9 >/dev/null 2>&1 || true
    lab_compose exec -T node_wan sh -c "pkill -9 -f '[h]ttp.server 8000' >/dev/null 2>&1; pkill -9 -f '[t]ls_static' >/dev/null 2>&1; rm -rf /tmp/pub; true" >/dev/null 2>&1 || true
    lab_compose exec -T node_b sh -c "pkill -9 -f '[t]ls_site' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
    for service in node_a node_b; do
        lab_compose exec -T "$service" sh -c "pkill -9 -f '[l]atchet up' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
    done
    [ -z "$work" ] || rm -rf -- "$work"
}
trap cleanup EXIT

start_daemon() { # SERVICE NAME STATE [EXTRA...]
    local service="$1" name="$2" state="$3"
    shift 3
    lab_exec_detached "$service" sh -c '
        export LATCHET_JOIN="$(cat /lab-secrets/join.token)"
        [ -z "$1" ] || export LATCHET_LOCAL_PROXY="$1"
        shift
        bin=$1; name=$2; state=$3; shift 3
        exec "$bin" up --name "$name" --state-dir "$state" "$@" >"$state.log" 2>&1
    ' sh "${LATCHET_LOCAL_PROXY:-}" "$LATCHET" "$name" "$state" "$@"
}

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

# Run a command until it succeeds or the time is up.
until_ok() { # TIMEOUT command...
    local timeout="$1" started="$SECONDS"
    shift
    while [ $((SECONDS - started)) -lt "$timeout" ]; do
        if "$@" >/dev/null 2>&1; then return 0; fi
        sleep 1
    done
    return 1
}

# curl on node_a trusting the test CA.
via() { a curl -sS -m 15 --cacert "$CA" "$@"; }
status_of() { a curl -sS -m 10 -o /dev/null -w '%{http_code}' "$@" 2>/dev/null; }
expect_body() { # WHAT PATTERN command...
    local what="$1" pattern="$2" body
    shift 2
    body="$("$@" 2>&1 | tr -d '\r')"
    if printf '%s' "$body" | grep -q "$pattern"; then pass_step "$what"; else fail_step "$what" "$(printf '%s' "$body" | head -c 160)"; fi
}

# ---------------------------------------------------------------- setup
lab_reset
lab_network_init
lab_server_start
lab_wait_for_text node_wan /tmp/server.log "embedded relay listening" 60
work="$(mktemp -d "$LAB_SECRETS_DIR/lp.XXXXXXXX")"
WORKBASE="$(basename "$work")"

# A test CA and a certificate for the public name, as the service would have.
lab_compose exec -T node_b sh -c "
    set -e
    mkdir -p /tmp/lp && cd /tmp/lp
    openssl req -x509 -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes -days 2 \
        -keyout ca.key -out ca.pem -subj '/CN=Latchet Lab Test CA' \
        -addext 'basicConstraints=critical,CA:TRUE' -addext 'keyUsage=critical,keyCertSign' >/dev/null 2>&1
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
        -keyout srv.key -out srv.csr -subj '/CN=$NAME' >/dev/null 2>&1
    printf 'subjectAltName=DNS:$NAME,DNS:late.example.test,DNS:lp-web,DNS:lp-web.$SUFFIX\nbasicConstraints=CA:FALSE\n' > srv.ext
    openssl x509 -req -in srv.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile srv.ext -out srv.pem >/dev/null 2>&1
    printf 'subjectAltName=DNS:$PUBLIC_NAME\nbasicConstraints=CA:FALSE\n' > pub.ext
    openssl req -newkey ec -pkeyopt ec_paramgen_curve:prime256v1 -nodes \
        -keyout pub.key -out pub.csr -subj '/CN=$PUBLIC_NAME' >/dev/null 2>&1
    openssl x509 -req -in pub.csr -CA ca.pem -CAkey ca.key -CAcreateserial -days 2 -extfile pub.ext -out pub.pem >/dev/null 2>&1
    cat ca.pem > /lab-secrets/lp-ca.pem
    mkdir -p /lab-secrets/$WORKBASE
    cp pub.pem pub.key /lab-secrets/$WORKBASE/
    chmod 644 /lab-secrets/$WORKBASE/pub.key
" || { lab_result "$SCENARIO" false "the test certificate could not be made"; exit 1; }
lab_compose exec -T node_b sh -c 'cat > /tmp/lp/tls_site.py' < "$LAB_DIR/helpers/tls_site.py"
lab_exec_detached node_b sh -c 'exec python3 /tmp/lp/tls_site.py lp-web /tmp/lp/srv.pem /tmp/lp/srv.key 8443 8080 >/tmp/lp/site.log 2>&1'
lab_wait_for_text node_b /tmp/lp/site.log listening 20 || { lab_result "$SCENARIO" false "the site did not start"; exit 1; }
lab_exec_detached node_wan sh -c 'cd /tmp && exec python3 -m http.server 8000 --bind 0.0.0.0 >/dev/null 2>&1'
# The public side also has an HTTPS site and a git repository served over HTTPS,
# under a name that only node_a's own hosts file knows.
lab_compose exec -T node_wan sh -c '
    set -e
    mkdir -p /tmp/pub/seed /tmp/pub/www && cd /tmp/pub/seed
    git init -q . && git config user.email "$(printf "lab\100example.test")" && git config user.name lab
    echo "public repository" > README && git add README && git commit -q -m seed
    git clone -q --bare . /tmp/pub/www/project.git
    git -C /tmp/pub/www/project.git update-server-info
    echo "public site" > /tmp/pub/www/index.html
' || { lab_result "$SCENARIO" false "the public git repository could not be made"; exit 1; }
lab_compose exec -T node_wan sh -c 'cat > /tmp/pub/tls_static.py' < "$LAB_DIR/helpers/tls_static.py"
lab_exec_detached node_wan sh -c "exec python3 /tmp/pub/tls_static.py /lab-secrets/$WORKBASE/pub.pem /lab-secrets/$WORKBASE/pub.key 8444 /tmp/pub/www >/tmp/pub/site.log 2>&1"
lab_wait_for_text node_wan /tmp/pub/site.log listening 20 || { lab_result "$SCENARIO" false "the public site did not start"; exit 1; }
a sh -c "echo '$LATCHET_LAB_WAN_IP $PUBLIC_NAME' >> /etc/hosts" || { lab_result "$SCENARIO" false "node_a hosts file is not writable"; exit 1; }

LATCHET_LOCAL_PROXY=127.0.0.1:7379 start_daemon node_b lp-web /tmp/lp-b
start_daemon node_a lp-client /tmp/lp-a --local-proxy
wait_registered node_b /tmp/lp-b && wait_registered node_a /tmp/lp-a \
    || { lab_result "$SCENARIO" false "a daemon did not register"; exit 1; }
lab_compose exec -T node_b "$LATCHET" --json --state-dir /tmp/lp-b expose add 8443 --target 127.0.0.1:8443 >/dev/null
lab_compose exec -T node_b "$LATCHET" --json --state-dir /tmp/lp-b expose add 8080 --target 127.0.0.1:8080 >/dev/null
admin name add "$NAME" --node lp-web >/dev/null 2>&1 || { lab_result "$SCENARIO" false "the name could not be added"; exit 1; }
if a ip link show latchet0 >/dev/null 2>&1; then fail_step "setup.no-tun" "a TUN device exists"; else pass_step "setup.no-tun"; fi
# An address of the shared range that no node has.
STRANGER_IP=100.100.0.9

# ------------------------------------------------------------- endpoints
view="$(cli_a local-proxy)"
count="$(printf '%s' "$view" | python3 -c 'import json,sys; print(len(json.load(sys.stdin)["endpoints"]))' 2>/dev/null)"
if [ "$count" = 10 ]; then pass_step "endpoints.listed(10)"; else fail_step "endpoints.listed" "count=$count"; fi
endpoint_paths() { printf '%s' "$view" | python3 -c '
import json, sys
for key, url in sorted(json.load(sys.stdin)["endpoints"].items()):
    print(key, url)'; }
until_ok 60 a curl -sf "http://$PROXY/latchet/proxy.pac" || fail_step "endpoints.pac-reachable" "no answer"
while read -r key url; do
    code="$(status_of "$url" </dev/null)"
    ctype="$(a curl -sS -m 10 -o /dev/null -w '%{content_type}' "$url" 2>/dev/null </dev/null)"
    if [ "$code" = 200 ] && [ -n "$ctype" ]; then pass_step "endpoints.$key($ctype)"; else fail_step "endpoints.$key" "status=$code"; fi
done < <(endpoint_paths)
[ "$(status_of "http://localhost:7378/latchet/proxy.pac")" = 200 ] && pass_step "endpoints.host-localhost" || fail_step "endpoints.host-localhost" "refused"
[ "$(status_of -H 'Host: evil.example:7378' "http://$PROXY/latchet/proxy.pac")" = 403 ] && pass_step "endpoints.wrong-host-403" || fail_step "endpoints.wrong-host-403" "not 403"
[ "$(status_of --resolve evil.example:7378:127.0.0.1 "http://evil.example:7378/latchet/proxy.pac")" = 403 ] && pass_step "endpoints.rebound-name-403" || fail_step "endpoints.rebound-name-403" "not 403"
[ "$(status_of -H 'Host: 127.0.0.1' "http://$PROXY/latchet/proxy.pac")" = 403 ] && pass_step "endpoints.host-without-port-403" || fail_step "endpoints.host-without-port-403" "not 403"
[ "$(status_of "http://$PROXY/latchet/nothing")" = 404 ] && pass_step "endpoints.unknown-404" || fail_step "endpoints.unknown-404" "not 404"
[ "$(status_of -X POST "http://$PROXY/latchet/proxy.pac")" = 405 ] && pass_step "endpoints.post-405" || fail_step "endpoints.post-405" "not 405"
expect_body "endpoints.rules-have-the-name" "DOMAIN,$NAME" a curl -sS "http://$PROXY/latchet/rules/clash.yaml"
expect_body "endpoints.rules-have-the-suffix" "DOMAIN-SUFFIX,$SUFFIX" a curl -sS "http://$PROXY/latchet/rules/surge.list"
if a curl -sS "http://$PROXY/latchet/rules/clash.yaml" | grep -q 'IP-CIDR,100\.'; then
    fail_step "endpoints.rules-have-no-peer-address" "the rule set names a node address"
else
    pass_step "endpoints.rules-have-no-peer-address"
fi
wide="$(for path in rules/clash.yaml rules/sing-box.json rules/surge.list proxy.pac; do a curl -sS "http://$PROXY/latchet/$path"; done 2>&1 | grep -c -e '100\.64\.0\.0' -e '255\.192\.0\.0')"
[ "$wide" = 0 ] && pass_step "endpoints.no-shared-range" || fail_step "endpoints.no-shared-range" "$wide lines name 100.64.0.0/10"

# ------------------------------------------------------------------- pac
docker image inspect "$NODE_IMAGE" >/dev/null 2>&1 || docker pull -q "$(lab_registry_prefix)$NODE_IMAGE" >/dev/null 2>&1
a curl -sS "http://$PROXY/latchet/proxy.pac" > "$work/proxy.pac"
evaluated="$(docker run --rm -i --network none -v "$LAB_DIR/helpers/pac_eval.js:/pac_eval.js:ro" "$NODE_IMAGE" node /pac_eval.js \
    "https://$NAME:8443/" "http://lp-web:8080/" "https://lp-web.$SUFFIX/" "https://example.com/" "http://8.8.8.8/" "http://10.1.2.3/" "http://$STRANGER_IP/" < "$work/proxy.pac" 2>&1)"
pick() { printf '%s\n' "$evaluated" | awk -v url="$1" '$1 == url { $1 = ""; sub(/^ /, ""); print }'; }
for url in "https://$NAME:8443/" "http://lp-web:8080/" "https://lp-web.$SUFFIX/"; do
    [ "$(pick "$url")" = "PROXY $PROXY" ] && pass_step "pac.private($url)" || fail_step "pac.private($url)" "$(pick "$url")"
done
for url in "https://example.com/" "http://8.8.8.8/" "http://10.1.2.3/" "http://$STRANGER_IP/"; do
    [ "$(pick "$url")" = DIRECT ] && pass_step "pac.public-direct($url)" || fail_step "pac.public-direct($url)" "$(pick "$url")"
done
picked="$(pick "https://$NAME:8443/")"
until_ok 60 via --proxy "http://${picked#PROXY }" "https://$NAME:8443/"
body="$(via --proxy "http://${picked#PROXY }" -w '\nverify=%{ssl_verify_result} url=%{url_effective}\n' "https://$NAME:8443/" 2>&1 | tr -d '\r')"
if printf '%s' "$body" | grep -q "^lp-web host=$NAME:8443 sni=$NAME$" && printf '%s' "$body" | grep -q "verify=0 url=https://$NAME:8443/"; then
    pass_step "pac.proxy-from-the-script-reaches-the-site"
else
    fail_step "pac.proxy-from-the-script-reaches-the-site" "$(printf '%s' "$body" | head -c 200)"
fi

# ----------------------------------------------------------------- proxy
check_tls() { # WHAT curl-args...
    local what="$1" out
    shift
    out="$(via -w '\nverify=%{ssl_verify_result} url=%{url_effective}\n' "$@" "https://$NAME:8443/" 2>&1 | tr -d '\r')"
    if printf '%s' "$out" | grep -q "^lp-web host=$NAME:8443 sni=$NAME$" && printf '%s' "$out" | grep -q "verify=0 url=https://$NAME:8443/"; then
        pass_step "$what"
    else
        fail_step "$what" "$(printf '%s' "$out" | head -c 200)"
    fi
}
check_tls "proxy.socks5h-https" --proxy "socks5h://$PROXY"
check_tls "proxy.http-connect-https" --proxy "http://$PROXY" --proxytunnel
# Without the test CA the same request must fail: the certificate really is verified.
if a curl -sS -m 15 --proxy "http://$PROXY" --proxytunnel "https://$NAME:8443/" >/dev/null 2>&1; then
    fail_step "proxy.untrusted-ca-fails" "accepted without the CA"
else
    pass_step "proxy.untrusted-ca-fails"
fi
expect_body "proxy.absolute-uri-http" "^lp-web host=lp-web:8080" a curl -sS -m 15 --proxy "http://$PROXY" "http://lp-web:8080/"
expect_body "proxy.absolute-uri-custom-name" "^lp-web host=$NAME:8080" a curl -sS -m 15 --proxy "http://$PROXY" "http://$NAME:8080/"
expect_body "proxy.socks5h-short-name" "^lp-web host=lp-web:8080" a curl -sS -m 15 --proxy "socks5h://$PROXY" "http://lp-web:8080/"
expect_body "proxy.suffix-name" "^lp-web host=lp-web.$SUFFIX:8080" a curl -sS -m 15 --proxy "http://$PROXY" "http://lp-web.$SUFFIX:8080/"
# An address of the shared range is not reachable: the proxy has no route for
# it, so it is neither tunnelled nor answered by a node.
for form in "http://$PROXY" "socks5h://$PROXY"; do
    addr_body="$(a curl -sS -m 15 --proxy "$form" "http://$STRANGER_IP:8080/" 2>&1 | tr -d '\r')"
    addr_code="$(status_of --proxy "$form" "http://$STRANGER_IP:8080/")"
    if [ "$addr_code" != 200 ] && ! printf '%s' "$addr_body" | grep -q '^lp-web'; then
        pass_step "proxy.node-address-refused($form)"
    else
        fail_step "proxy.node-address-refused($form)" "code=$addr_code $(printf '%s' "$addr_body" | head -c 100)"
    fi
done
# ---------------------------------------------------------------- public
# Everything that is not private is connected directly, so one proxy setting
# can stay on for all traffic.
PUBLIC_TLS="https://$PUBLIC_NAME:8444"
direct="$(a curl -sS -m 10 -o /dev/null -w '%{http_code}' "$PUBLIC_URL" 2>/dev/null)"
[ "$direct" = 200 ] && pass_step "public.service-is-up" || fail_step "public.service-is-up" "direct=$direct"
[ "$(status_of --proxy "http://$PROXY" "$PUBLIC_URL")" = 200 ] && pass_step "public.http-forward" || fail_step "public.http-forward" "not 200"
[ "$(status_of --proxy "http://$PROXY" --proxytunnel "$PUBLIC_URL")" = 200 ] && pass_step "public.connect-tunnel" || fail_step "public.connect-tunnel" "no tunnel"
connect_head="$(printf 'CONNECT %s:8000 HTTP/1.1\r\nHost: x\r\n\r\n' "$LATCHET_LAB_WAN_IP" | a nc -w 3 127.0.0.1 7378 | head -1 | tr -d '\r')"
[ "$connect_head" = "HTTP/1.1 200 Connection Established" ] && pass_step "public.connect-status" || fail_step "public.connect-status" "$connect_head"
[ "$(status_of --proxy "socks5h://$PROXY" "$PUBLIC_URL")" = 200 ] && pass_step "public.socks5-address" || fail_step "public.socks5-address" "not 200"
# The name is known to this machine's resolver only: socks5h hands it to the proxy.
expect_body "public.socks5h-name-https" "^public site" via --proxy "socks5h://$PROXY" "$PUBLIC_TLS/"
expect_body "public.http-connect-https" "^public site" via --proxy "http://$PROXY" --proxytunnel "$PUBLIC_TLS/"
if a curl -sS -m 15 --proxy "http://$PROXY" --proxytunnel "$PUBLIC_TLS/" >/dev/null 2>&1; then
    fail_step "public.untrusted-ca-fails" "accepted without the CA"
else
    pass_step "public.untrusted-ca-fails"
fi
# What the proxy cannot reach is reported, not hidden.
[ "$(status_of --proxy "http://$PROXY" "http://127.0.0.1:81/")" = 502 ] && pass_step "public.unreachable-502" || fail_step "public.unreachable-502" "not 502"
[ "$(status_of --proxy "http://$PROXY" "http://nothing.invalid/")" = 404 ] && pass_step "public.unresolvable-404" || fail_step "public.unresolvable-404" "not 404"
# A name of the network that is no node is refused by the network (403), never
# asked of the public resolver.
for target in "$SUFFIX" "nobody.$SUFFIX"; do
    [ "$(status_of --proxy "http://$PROXY" "http://$target:80/")" = 403 ] && pass_step "public.network-name-not-resolved-publicly($target)" || fail_step "public.network-name-not-resolved-publicly($target)" "not 403"
done
[ "$(status_of -x "http://$PROXY" "ftp://example.com/")" != 200 ] && pass_step "public.other-scheme" || fail_step "public.other-scheme" "answered"
# A direct connection to the proxy's own listener would loop through one
# more tunnel slot each time; it is refused instead of answered by the proxy.
self_dial="$(status_of --proxy "http://$PROXY" "http://127.0.0.1:7378/latchet/proxy.pac")"
[ "$self_dial" = 404 ] && pass_step "public.own-listener-not-dialed" || fail_step "public.own-listener-not-dialed" "status=$self_dial"
# The same through a CONNECT tunnel and a SOCKS5 request: both are refused, not served.
self_connect="$(printf 'CONNECT 127.0.0.1:7378 HTTP/1.1\r\nHost: x\r\n\r\n' | a nc -w 3 127.0.0.1 7378 | head -1 | tr -d '\r')"
[ "$self_connect" = "HTTP/1.1 404 Not Found" ] && pass_step "public.own-listener-not-tunneled" || fail_step "public.own-listener-not-tunneled" "$self_connect"
self_socks="$(status_of --proxy "socks5h://$PROXY" "http://127.0.0.1:7378/latchet/proxy.pac")"
[ "$self_socks" = 000 ] && pass_step "public.own-listener-not-dialed-socks5h" || fail_step "public.own-listener-not-dialed-socks5h" "status=$self_socks"
[ "$(status_of --proxy "http://$PROXY" "$PUBLIC_URL")" = 200 ] && pass_step "public.proxy-still-serves-after-self-dial" || fail_step "public.proxy-still-serves-after-self-dial" "not 200"

# Requests another reader could split differently are refused outright.
raw_status() { # RAW-REQUEST-PRINTF-FORMAT
    a bash -c 'exec 3<>/dev/tcp/127.0.0.1/7378; printf "$1" >&3; head -n1 <&3 | tr -d "\r"' _ "$1" 2>/dev/null
}
[ "$(raw_status 'POST http://lp-web:8080/ HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx')" = "HTTP/1.1 400 Bad Request" ] && pass_step "proxy.two-content-lengths-400" || fail_step "proxy.two-content-lengths-400" "$(raw_status 'POST http://lp-web:8080/ HTTP/1.1\r\nContent-Length: 1\r\nContent-Length: 1\r\n\r\nx')"
[ "$(raw_status 'GET http://lp-web:8080/ HTTP/1.1\r\nA: b\rX-Hidden: 1\r\n\r\n')" = "HTTP/1.1 400 Bad Request" ] && pass_step "proxy.bare-carriage-return-400" || fail_step "proxy.bare-carriage-return-400" "not 400"

# The way a person sets it up: the variables `local-proxy --env` prints, then
# plain curl and git with nothing else configured.
env_out="$(a "$LATCHET" --state-dir /tmp/lp-a local-proxy --env 2>&1)"
for line in "export HTTP_PROXY='http://$PROXY'" "export HTTPS_PROXY='http://$PROXY'" "export ALL_PROXY='socks5h://$PROXY'" "export NO_PROXY='localhost,127.0.0.1'" "export http_proxy='http://$PROXY'" "export all_proxy='socks5h://$PROXY'"; do
    printf '%s\n' "$env_out" | grep -qxF "$line" && pass_step "env.line($line)" || fail_step "env.line($line)" "$(printf '%s' "$env_out" | head -c 160)"
done
env_json="$(cli_a local-proxy --env 2>&1)"
printf '%s' "$env_json" | python3 -c '
import json, sys
e = json.load(sys.stdin)["env"]
assert e["HTTPS_PROXY"] == "http://127.0.0.1:7378" and e["all_proxy"] == "socks5h://127.0.0.1:7378", e
assert e["NO_PROXY"] == "localhost,127.0.0.1" and len(e) == 8, e
' 2>/dev/null && pass_step "env.json" || fail_step "env.json" "$(printf '%s' "$env_json" | head -c 160)"
withenv() { a sh -c 'eval "$('"$LATCHET"' --state-dir /tmp/lp-a local-proxy --env)"; exec "$@"' sh "$@"; }
expect_body "env.curl-public-http" "<html\|Directory listing\|<!DOCTYPE" withenv curl -sS -m 15 "$PUBLIC_URL"
expect_body "env.curl-public-https" "^public site" withenv curl -sS -m 15 --cacert "$CA" "$PUBLIC_TLS/"
expect_body "env.curl-private-https-verified" "^lp-web host=$NAME:8443 sni=$NAME$" withenv curl -sS -m 15 --cacert "$CA" "https://$NAME:8443/"
via_proxy="$(withenv curl -sv -m 15 --cacert "$CA" -o /dev/null "https://$NAME:8443/" 2>&1 | tr -d '\r')"
printf '%s' "$via_proxy" | grep -q "Uses proxy env variable" && pass_step "env.curl-really-used-the-proxy" || fail_step "env.curl-really-used-the-proxy" "no proxy in the curl trace"
expect_body "env.curl-localhost-bypasses" "^HTTP/1.1 200" withenv curl -sS -m 10 -D - -o /dev/null "http://localhost:7378/latchet/proxy.pac"
expect_body "env.git-clone-public" "^public repository" withenv sh -c 'rm -rf /tmp/lp-clone && GIT_SSL_CAINFO='"$CA"' git clone -q "'"$PUBLIC_TLS"'/project.git" /tmp/lp-clone && cat /tmp/lp-clone/README'
expect_body "env.git-clone-public-socks5" "^public repository" a sh -c 'rm -rf /tmp/lp-clone2 && ALL_PROXY=socks5h://'"$PROXY"' GIT_SSL_CAINFO='"$CA"' git clone -q "'"$PUBLIC_TLS"'/project.git" /tmp/lp-clone2 && cat /tmp/lp-clone2/README'

# ------------------------------------------------------------------- dns
ask() { a dig +time=3 +tries=1 +short -p 7378 @127.0.0.1 "$@" 2>&1 | tr -d '\r'; }
[ "$(ask "$NAME" A)" = "$PLACEHOLDER" ] && pass_step "dns.custom-name($PLACEHOLDER)" || fail_step "dns.custom-name" "$(ask "$NAME" A)"
[ "$(ask "lp-web.$SUFFIX" A)" = "$PLACEHOLDER" ] && pass_step "dns.node-name" || fail_step "dns.node-name" "$(ask "lp-web.$SUFFIX" A)"
[ -z "$(ask "$NAME" AAAA)" ] && pass_step "dns.no-aaaa" || fail_step "dns.no-aaaa" "$(ask "$NAME" AAAA)"
status_line() { a dig +time=3 +tries=1 -p 7378 @127.0.0.1 "$@" 2>&1 | sed -n 's/.*status: \([A-Z]*\).*/\1/p' | head -1; }
[ "$(status_line "nobody.$SUFFIX" A)" = NXDOMAIN ] && pass_step "dns.unknown-node-nxdomain" || fail_step "dns.unknown-node-nxdomain" "$(status_line "nobody.$SUFFIX" A)"
[ "$(status_line example.com A)" = REFUSED ] && pass_step "dns.public-name-refused" || fail_step "dns.public-name-refused" "$(status_line example.com A)"
[ "$(status_line "wpad.$SUFFIX" A)" = NXDOMAIN ] && pass_step "dns.own-wpad-nxdomain" || fail_step "dns.own-wpad-nxdomain" "$(status_line "wpad.$SUFFIX" A)"
[ "$(status_line wpad.corp.example A)" = REFUSED ] && pass_step "dns.foreign-wpad-refused" || fail_step "dns.foreign-wpad-refused" "$(status_line wpad.corp.example A)"

# ---------------------------------------------------------------- update
admin name add late.example.test --node lp-web >/dev/null 2>&1
fetch_has() { a curl -sS "http://$PROXY$1" 2>/dev/null | grep -q "$2"; }
if until_ok 40 fetch_has /latchet/proxy.pac late.example.test && until_ok 40 fetch_has /latchet/rules/clash.yaml "DOMAIN,late.example.test"; then
    pass_step "update.new-name-in-documents"
else
    fail_step "update.new-name-in-documents" "not listed after 40 s"
fi
until_ok 20 a curl -sf --proxy "http://$PROXY" "http://late.example.test:8080/" && pass_step "update.new-name-reaches-the-site" || fail_step "update.new-name-reaches-the-site" "no answer"

# ---------------------------------------------------------------- config
# The address comes from the environment (node_b) and from a config file; a
# non-loopback address is refused before the daemon starts.
env_addr="$(lab_compose exec -T node_b "$LATCHET" --json --state-dir /tmp/lp-b local-proxy 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin).get("address",""))' 2>/dev/null)"
[ "$env_addr" = 127.0.0.1:7379 ] && pass_step "config.environment-variable" || fail_step "config.environment-variable" "address=$env_addr"
lab_compose exec -T node_a2 sh -c 'printf "local-proxy 127.0.0.1:7380\n" > /tmp/lp.conf'
start_daemon node_a2 lp-conf /tmp/lp-conf --config /tmp/lp.conf
wait_registered node_a2 /tmp/lp-conf || fail_step "config.file" "the daemon did not register"
file_addr="$(lab_compose exec -T node_a2 "$LATCHET" --json --state-dir /tmp/lp-conf local-proxy 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin).get("address",""))' 2>/dev/null)"
[ "$file_addr" = 127.0.0.1:7380 ] && pass_step "config.file" || fail_step "config.file" "address=$file_addr"
refused="$(a sh -c "LATCHET_JOIN=x $LATCHET up --state-dir /tmp/lp-bad --local-proxy=0.0.0.0:7378 2>&1; echo rc=\$?" | tr '\n' ' ')"
case "$refused" in *rc=0*) fail_step "config.non-loopback-refused" "started" ;; *loopback*) pass_step "config.non-loopback-refused" ;; *) fail_step "config.non-loopback-refused" "$refused" ;; esac
lab_compose exec -T node_a2 "$LATCHET" --json --state-dir /tmp/lp-conf down >/dev/null 2>&1

# ---------------------------------------------------------------- detect
detected="$(a env http_proxy=http://user:topsecret@203.0.113.9:3128 "$LATCHET" --json --state-dir /tmp/lp-a local-proxy 2>&1)"
if printf '%s' "$detected" | python3 -c '
import json, sys
text = sys.stdin.read()
d = json.loads(text)
assert d["enabled"] is True and d["address"] == "127.0.0.1:7378"
assert d["http_url"] == "http://127.0.0.1:7378" and d["socks5_url"] == "socks5h://127.0.0.1:7378"
assert d["dns"]["answers"] == "placeholder"
s = d["detected"]["system_proxy"]
assert s["set"] is True and s["source"] == "environment", s
assert s["settings"] == ["http_proxy http://203.0.113.9:3128"], s
assert "topsecret" not in text
assert d["detected"]["system_proxy_is_latchet"] is False
' 2>/tmp/lp-detect.err; then pass_step "detect.json"; else fail_step "detect.json" "$(head -c 200 /tmp/lp-detect.err)"; fi
doctor="$(a "$LATCHET" --json --state-dir /tmp/lp-a doctor 2>&1)"
verdict() { printf '%s' "$doctor" | python3 -c '
import json, sys
checks = {c["name"]: c for c in json.load(sys.stdin)["checks"]}
print(checks.get(sys.argv[1], {}).get("verdict", "missing"))' "$1" 2>/dev/null; }
[ "$(verdict local-proxy)" = ok ] && pass_step "detect.doctor-local-proxy" || fail_step "detect.doctor-local-proxy" "$(verdict local-proxy)"
[ "$(verdict proxy-app)" = ok ] && pass_step "detect.doctor-proxy-app-clean" || fail_step "detect.doctor-proxy-app-clean" "$(verdict proxy-app)"
# Another program's tunnel carries the way out: doctor names it and the rule.
a sh -c 'ip link add utun9 type dummy && ip link set utun9 up && ip route add 1.1.1.1/32 dev utun9' >/dev/null 2>&1
doctor="$(a "$LATCHET" --json --state-dir /tmp/lp-a doctor 2>&1)"
if [ "$(verdict proxy-app)" = warn ] && printf '%s' "$doctor" | grep -q "utun9" && printf '%s' "$doctor" | grep -q "PROCESS-NAME,latchet,DIRECT"; then
    pass_step "detect.doctor-other-tun-rule"
else
    fail_step "detect.doctor-other-tun-rule" "$(verdict proxy-app)"
fi
a ip link del utun9 >/dev/null 2>&1

# ---------------------------------------------------------------- mihomo
docker image inspect "$MIHOMO_IMAGE" >/dev/null 2>&1 || docker pull -q "$(lab_registry_prefix)$MIHOMO_IMAGE" >/dev/null 2>&1
mkdir -p "$work/mihomo" "$work/singbox"
cat > "$work/mihomo/config.yaml" <<EOF
mixed-port: 7890
mode: rule
log-level: info
proxy-providers:
  latchet:
    type: http
    url: http://127.0.0.1:7378/latchet/providers/clash.yaml
    path: ./latchet-proxy.yaml
    interval: 3600
rule-providers:
  latchet:
    type: http
    behavior: classical
    format: yaml
    url: http://127.0.0.1:7378/latchet/rules/clash.yaml
    path: ./latchet-rules.yaml
    interval: 300
  latchet-names:
    type: http
    behavior: classical
    format: yaml
    url: http://127.0.0.1:7378/latchet/dns/clash.yaml
    path: ./latchet-names.yaml
    interval: 300
proxy-groups:
  - name: Latchet
    type: select
    use:
      - latchet
rules:
  - PROCESS-NAME,latchet,DIRECT
  - RULE-SET,latchet,Latchet
  - MATCH,DIRECT
dns:
  enable: true
  listen: 127.0.0.1:1053
  enhanced-mode: fake-ip
  fake-ip-filter:
    - "rule-set:latchet-names"
  nameserver:
    - system
  nameserver-policy:
    "rule-set:latchet-names": "udp://127.0.0.1:7378"
EOF
chmod -R a+rX "$work"
node_a_id="$(lab_compose ps -q node_a)"
if docker run --rm --network "container:$node_a_id" --tmpfs /root/.config/mihomo -v "$work/mihomo:/cfg:ro" --entrypoint /mihomo "$MIHOMO_IMAGE" -t -d /tmp/mihomo -f /cfg/config.yaml >"$work/mihomo.test" 2>&1; then
    pass_step "mihomo.config-test"
else
    fail_step "mihomo.config-test" "$(tail -3 "$work/mihomo.test" | tr '\n' ' ' | head -c 200)"
fi
docker run --rm -d --name "$MIHOMO_NAME" --network "container:$node_a_id" --tmpfs /root/.config/mihomo -v "$work/mihomo:/cfg:ro" --entrypoint /mihomo "$MIHOMO_IMAGE" -d /tmp/mihomo -f /cfg/config.yaml >/dev/null 2>&1
through_mihomo() { via --proxy "http://127.0.0.1:7890" "$@"; }
if until_ok 40 through_mihomo "https://$NAME:8443/"; then
    body="$(through_mihomo -w '\nverify=%{ssl_verify_result}\n' "https://$NAME:8443/" 2>&1 | tr -d '\r')"
    printf '%s' "$body" | grep -q "^lp-web host=$NAME:8443 sni=$NAME$" && printf '%s' "$body" | grep -q "verify=0" \
        && pass_step "mihomo.private-name-through-latchet" || fail_step "mihomo.private-name-through-latchet" "$(printf '%s' "$body" | head -c 160)"
else
    fail_step "mihomo.private-name-through-latchet" "$(docker logs --tail 5 "$MIHOMO_NAME" 2>&1 | tr '\n' ' ' | head -c 300)"
fi
[ "$(a curl -sS -m 10 -o /dev/null -w '%{http_code}' --proxy http://127.0.0.1:7890 "$PUBLIC_URL" 2>/dev/null)" = 200 ] \
    && pass_step "mihomo.other-traffic-direct" || fail_step "mihomo.other-traffic-direct" "not 200"
mihomo_dns() { a dig +time=3 +tries=1 +short -p 1053 @127.0.0.1 "$@" 2>&1 | tr -d '\r'; }
[ "$(mihomo_dns "$NAME" A)" = "$PLACEHOLDER" ] && pass_step "mihomo.dns-set-asks-latchet" || fail_step "mihomo.dns-set-asks-latchet" "$(mihomo_dns "$NAME" A)"
case "$(mihomo_dns example.com A)" in 198.18.*) pass_step "mihomo.public-name-still-fake-ip" ;; *) fail_step "mihomo.public-name-still-fake-ip" "$(mihomo_dns example.com A)" ;; esac
docker rm -f "$MIHOMO_NAME" >/dev/null 2>&1

# -------------------------------------------------------------- sing-box
docker image inspect "$SINGBOX_IMAGE" >/dev/null 2>&1 || docker pull -q "$(lab_registry_prefix)$SINGBOX_IMAGE" >/dev/null 2>&1
cat > "$work/singbox/config.json" <<EOF
{
  "log": {"level": "info"},
  "dns": {
    "servers": [
      {"type": "local", "tag": "local"},
      {"type": "udp", "tag": "latchet-dns", "server": "127.0.0.1", "server_port": 7378}
    ],
    "rules": [{"rule_set": "latchet-names", "action": "route", "server": "latchet-dns"}],
    "final": "local"
  },
  "inbounds": [{"type": "mixed", "tag": "in", "listen": "127.0.0.1", "listen_port": 7891}],
  "outbounds": [
    {"type": "direct", "tag": "direct"},
    {"type": "http", "tag": "latchet", "server": "127.0.0.1", "server_port": 7378}
  ],
  "route": {
    "default_domain_resolver": "local",
    "rule_set": [
      {"type": "remote", "tag": "latchet", "format": "source", "url": "http://127.0.0.1:7378/latchet/rules/sing-box.json", "download_detour": "direct"},
      {"type": "remote", "tag": "latchet-names", "format": "source", "url": "http://127.0.0.1:7378/latchet/dns/sing-box.json", "download_detour": "direct"}
    ],
    "rules": [
      {"process_name": ["latchet"], "outbound": "direct"},
      {"rule_set": "latchet", "outbound": "latchet"}
    ],
    "final": "direct"
  }
}
EOF
chmod -R a+rX "$work"
if docker run --rm -v "$work/singbox:/cfg:ro" "$SINGBOX_IMAGE" check -c /cfg/config.json >"$work/singbox.check" 2>&1; then
    pass_step "sing-box.config-check"
else
    fail_step "sing-box.config-check" "$(tail -3 "$work/singbox.check" | tr '\n' ' ' | head -c 200)"
fi
docker run --rm -d --name "$SINGBOX_NAME" --network "container:$node_a_id" -v "$work/singbox:/cfg:ro" "$SINGBOX_IMAGE" run -c /cfg/config.json -D /tmp/singbox >/dev/null 2>&1
through_singbox() { via --proxy "socks5h://127.0.0.1:7891" "$@"; }
if until_ok 40 through_singbox "https://$NAME:8443/"; then
    body="$(through_singbox -w '\nverify=%{ssl_verify_result}\n' "https://$NAME:8443/" 2>&1 | tr -d '\r')"
    printf '%s' "$body" | grep -q "^lp-web host=$NAME:8443 sni=$NAME$" && printf '%s' "$body" | grep -q "verify=0" \
        && pass_step "sing-box.private-name-through-latchet" || fail_step "sing-box.private-name-through-latchet" "$(printf '%s' "$body" | head -c 160)"
else
    fail_step "sing-box.private-name-through-latchet" "$(docker logs --tail 5 "$SINGBOX_NAME" 2>&1 | tr '\n' ' ' | head -c 300)"
fi
[ "$(a curl -sS -m 10 -o /dev/null -w '%{http_code}' --proxy socks5h://127.0.0.1:7891 "$PUBLIC_URL" 2>/dev/null)" = 200 ] \
    && pass_step "sing-box.other-traffic-direct" || fail_step "sing-box.other-traffic-direct" "not 200"
docker rm -f "$SINGBOX_NAME" >/dev/null 2>&1

# ------------------------------------------------------------------- tun
# With TUN mode and --dns the answer is the TUN answerer's mapped address, not
# the placeholder, and the proxy still reaches the site.
start_daemon node_a lp-tun /tmp/lp-tun --tun --dns=resolv-conf --local-proxy=127.0.0.1:7381
if wait_registered node_a /tmp/lp-tun; then
    tun_view="$(a "$LATCHET" --json --state-dir /tmp/lp-tun local-proxy 2>/dev/null)"
    printf '%s' "$tun_view" | python3 -c 'import json,sys; sys.exit(json.load(sys.stdin)["dns"]["answers"] != "mapped")' 2>/dev/null \
        && pass_step "tun.dns-says-mapped" || fail_step "tun.dns-says-mapped" "$tun_view"
    mapped="$(a dig +time=3 +tries=1 +short -p 7381 @127.0.0.1 "$NAME" A 2>&1 | tr -d '\r')"
    if python3 - "$mapped" "$PLACEHOLDER" <<'PY'
import ipaddress, sys
answer, placeholder = sys.argv[1:3]
address = ipaddress.ip_address(answer)
sys.exit(0 if answer != placeholder and any(address in ipaddress.ip_network(n) for n in ("198.18.0.0/15", "100.127.128.0/17")) else 1)
PY
    then pass_step "tun.dns-answer-is-a-mapped-address($mapped)"; else fail_step "tun.dns-answer-is-a-mapped-address" "answer=$mapped"; fi
    expect_body "tun.proxy-still-reaches-the-site" "^lp-web host=lp-web:8080" a curl -sS -m 15 --proxy "http://127.0.0.1:7381" "http://lp-web:8080/"
else
    fail_step "tun.daemon" "the TUN daemon did not register"
fi
a "$LATCHET" --json --state-dir /tmp/lp-tun down >/dev/null 2>&1

# The userspace stack serves the proxy's DNS like the system stack: the proxy
# and its DNS share one port, and the DNS answers with the mapped address.
is_mapped() { # ANSWER
    python3 - "$1" "$PLACEHOLDER" <<'PY'
import ipaddress, sys
answer, placeholder = sys.argv[1:3]
try:
    address = ipaddress.ip_address(answer)
except ValueError:
    sys.exit(1)
sys.exit(0 if answer != placeholder and any(address in ipaddress.ip_network(n) for n in ("198.18.0.0/15", "100.127.128.0/17")) else 1)
PY
}
start_daemon node_a lp-tun-us /tmp/lp-tun-us --tun --tun-userspace --dns=resolv-conf --local-proxy=127.0.0.1:7383
if wait_registered node_a /tmp/lp-tun-us; then
    us_view=""
    for _ in $(seq 1 20); do
        us_view="$(a "$LATCHET" --json --state-dir /tmp/lp-tun-us local-proxy 2>/dev/null)"
        printf '%s' "$us_view" | python3 -c 'import json,sys; sys.exit(json.load(sys.stdin)["dns"]["answers"] != "mapped")' 2>/dev/null && break
        sleep 0.5
    done
    us_port="$(printf '%s' "$us_view" | python3 -c 'import json,sys; v=json.load(sys.stdin); p=v["address"].rsplit(":",1)[1]; sys.exit(1) if v["dns"]["address"] != v["address"] else print(p)' 2>/dev/null)"
    if [ "$us_port" = 7383 ]; then pass_step "tun.userspace-dns-on-proxy-port"; else fail_step "tun.userspace-dns-on-proxy-port" "$us_view"; fi
    us_mapped="$(a dig +time=3 +tries=1 +short -p "${us_port:-0}" @127.0.0.1 "$NAME" A 2>&1 | tr -d '\r')"
    is_mapped "$us_mapped" && pass_step "tun.userspace-dns-mapped($us_mapped)" || fail_step "tun.userspace-dns-mapped" "answer=$us_mapped"
    expect_body "tun.userspace-proxy-reaches-the-site" "^lp-web host=lp-web:8080" a curl -sS -m 15 --proxy "http://127.0.0.1:$us_port" "http://lp-web:8080/"
else
    fail_step "tun.userspace-daemon" "the TUN daemon did not register"
fi
a "$LATCHET" --json --state-dir /tmp/lp-tun-us down >/dev/null 2>&1

# The container address may be the proxy's own: TUN mode still starts and the
# one socket answers.
start_daemon node_a lp-tun-same /tmp/lp-tun-same --tun --dns=resolv-conf --local-proxy=127.0.0.1:7382 --dns-listen=127.0.0.1:7382
if wait_registered node_a /tmp/lp-tun-same; then
    mode=""
    for _ in $(seq 1 20); do
        mode="$(a "$LATCHET" --json --state-dir /tmp/lp-tun-same status 2>/dev/null | python3 -c 'import json,sys; print(json.load(sys.stdin)["access"]["mode"])' 2>/dev/null)"
        [ "$mode" = tun ] && break
        sleep 0.5
    done
    [ "$mode" = tun ] && pass_step "tun.same-dns-listen-stays-tun" || fail_step "tun.same-dns-listen-stays-tun" "mode=$mode"
    same_mapped="$(a dig +time=3 +tries=1 +short -p 7382 @127.0.0.1 "$NAME" A 2>&1 | tr -d '\r')"
    is_mapped "$same_mapped" && pass_step "tun.same-dns-listen-mapped($same_mapped)" || fail_step "tun.same-dns-listen-mapped" "answer=$same_mapped"
else
    fail_step "tun.same-dns-listen-daemon" "the TUN daemon did not register"
fi
a "$LATCHET" --json --state-dir /tmp/lp-tun-same down >/dev/null 2>&1

lab_result "$SCENARIO" "$ok" "$detail"
[ "$ok" = true ]
