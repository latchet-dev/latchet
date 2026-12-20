#!/usr/bin/env bash
# Install and operate Latchet nodes in a real Kubernetes cluster (k3s) with
# Helm and declarative ConfigMaps without Pod shell access.
#
# Checks:
#   helm-install-statefulset  install via packaging/helm/latchet, pod logs missing
#                             join key, joins after Secret creation, passes shell-less
#                             liveness + readiness probes, hardening verified from pod spec
#   declarative-expose        in-cluster nginx Service exposed via Helm values / ConfigMap
#                             and reached by an external lab peer with zero exec
#   configmap-live-reload     editing ConfigMap adds a second port and then removes it
#                             without restarting the pod (pod UID unchanged, restartCount 0)
#   statefulset-restart-id    deleting the pod after removing the join key preserves
#                             node identity and IPv6 address
#   secret-mode-restart-id    installing with state.mode=secret (Deployment + least-privilege
#                             resourceNames Role) joins and preserves identity and IPv6 address
#                             across pod deletion and recreation
#
# Usage: lab/scenarios/kubernetes.sh
set -euo pipefail
# The lab helper path is resolved relative to this scenario.
# shellcheck source=/dev/null
source "$(dirname "$0")/../lib.sh"

scenario=kubernetes
step=setup
k3s_image="${LATCHET_K3S_IMAGE:-rancher/k3s:v1.31.4-k3s1}"
web_image="${LATCHET_K8S_WEB_IMAGE:-nginx:1.30.7-alpine}"
helm_image="${LATCHET_HELM_IMAGE:-alpine/helm:3.17.3}"
cli_image=latchet-cli:k8s-lab
k3s="${LATCHET_LAB_PROJECT}-k3s"
work=
sysctl_before=
sysctl_helper="${LATCHET_K8S_SYSCTL_IMAGE:-alpine:3.22}"

bridge_sysctl() {
    docker run --rm --privileged --net=host --name "${LATCHET_LAB_PROJECT}-k3s-sysctl" "$sysctl_helper" sh -c '
        for k in iptables ip6tables; do
            printf "%s=" "$k"
            cat "/proc/sys/net/bridge/bridge-nf-call-$k" 2>/dev/null || echo absent
        done' | paste -sd' ' -
}

restore_bridge_sysctl() {
    local want_ipv4 want_ipv6
    [ -n "$sysctl_before" ] || return 0
    want_ipv4=${sysctl_before#iptables=}
    want_ipv4=${want_ipv4%% *}
    want_ipv6=${sysctl_before##*ip6tables=}
    [ "$want_ipv4" = absent ] && want_ipv4=0
    [ "$want_ipv6" = absent ] && want_ipv6=0
    docker run --rm --privileged --net=host --name "${LATCHET_LAB_PROJECT}-k3s-sysctl" "$sysctl_helper" sh -c '
        for k in iptables ip6tables; do
            if [ "$k" = iptables ]; then v=$1; else v=$2; fi
            if [ -e "/proc/sys/net/bridge/bridge-nf-call-$k" ]; then
                echo "$v" > "/proc/sys/net/bridge/bridge-nf-call-$k"
            fi
        done' sh "$want_ipv4" "$want_ipv6" >/dev/null
}

cleanup() {
    local result=$?
    if [ "$result" -ne 0 ]; then
        kc -n latchet logs latchet-0 --tail 40 >&2 2>&1 || true
        kc -n latchet describe pod latchet-0 >&2 2>&1 | tail -30 || true
        kc -n latchet-secret logs -l app.kubernetes.io/name=latchet --tail 40 >&2 2>&1 || true
        kc -n latchet-secret describe pod -l app.kubernetes.io/name=latchet >&2 2>&1 | tail -30 || true
        docker logs --tail 30 "$k3s" >&2 2>&1 || true
    fi
    docker rm -fv "$k3s" >/dev/null 2>&1 || true
    if restore_bridge_sysctl; then
        echo "bridge sysctl after: $(bridge_sysctl) (before: ${sysctl_before:-not recorded})" >&2
    else
        echo 'the bridge sysctls could not be restored' >&2
    fi
    docker image rm "$cli_image" >/dev/null 2>&1 || true
    lab_compose exec -T node_a sh -c "pkill -9 -f '[l]atchet up' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
    if [ -n "$work" ]; then rm -r -- "$work"; fi
    if [ "$result" -eq 0 ]; then
        lab_result "$scenario" true 'Helm install, live ConfigMap reload (add/remove without restart), StatefulSet + Secret mode restarts all passed without Pod shell access'
    else
        lab_result "$scenario" false "failed at $step"
    fi
}
trap cleanup EXIT

kc() { docker exec -i "$k3s" kubectl "$@"; }
helm_k3s() {
    docker run --rm --network "container:$k3s" \
        -v "$work/kubeconfig:/kubeconfig:ro" \
        -v "$ROOT_DIR/packaging/helm/latchet:/chart:ro" \
        -e KUBECONFIG=/kubeconfig \
        "$helm_image" "$@"
}

pod_running() { [ "$(kc -n "$1" get pod "$2" -o jsonpath='{.status.phase}')" = Running ]; }
pod_ready() {
    [ "$(kc -n "$1" get pod "$2" -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}')" = True ]
}
node_ready() { kc get nodes | grep -q ' Ready '; }
missing_key_logged() { kc -n latchet logs latchet-0 | grep -q 'no join key yet'; }

peer_info() {
    local want="$1"
    lab_compose exec -T node_a "$binary" peers --json --state-dir /tmp/k8s-a | python3 -c '
import json, sys
want = sys.argv[1]
data = json.load(sys.stdin)
for p in data.get("peers", []):
    if p.get("name") == want and p.get("online"):
        ports = sorted(s["proto"] + ":" + str(s["port"]) for s in p.get("services", []))
        print(p["key"], p["ip6"], ",".join(ports))
        sys.exit(0)
sys.exit(1)
' "$want"
}

peer_has_port() {
    local want_name="$1" want_port="$2"
    local info
    info=$(peer_info "$want_name" 2>/dev/null) || return 1
    case ",${info##* }," in
        *,"$want_port",*) return 0 ;;
        *) return 1 ;;
    esac
}

peer_lacks_port() {
    local want_name="$1" want_port="$2"
    local info
    info=$(peer_info "$want_name" 2>/dev/null) || return 1
    case ",${info##* }," in
        *,"$want_port",*) return 1 ;;
        *) return 0 ;;
    esac
}

wait_for() { # SECONDS DESCRIPTION COMMAND...
    local limit=$1 what=$2
    shift 2
    local deadline=$((SECONDS + limit))
    while ! "$@" >/dev/null 2>&1; do
        if [ "$SECONDS" -ge "$deadline" ]; then
            echo "timed out waiting for $what" >&2
            return 1
        fi
        sleep 2
    done
}

lab_reset
lab_network_init
lab_server_start
lab_wait_for_text node_wan /tmp/server.log "embedded relay listening" 60
binary=$(lab_binary latchet)
wan_network="${LATCHET_LAB_PROJECT}_wan"

step='images'
work=$(mktemp -d "$LAB_SECRETS_DIR/kubernetes.XXXXXXXX")
chmod 0755 "$work"
fixture="/lab-secrets/${work##*/}"
mkdir -p "$work/image"
lab_compose exec -T node_wan cp "$binary" "$fixture/image/latchet"
lab_compose exec -T node_wan chmod 0755 "$fixture/image/latchet"
docker build -q -t "$cli_image" -f "$ROOT_DIR/packaging/docker/cli.Dockerfile" "$work/image" >/dev/null
docker image inspect "$k3s_image" >/dev/null 2>&1 || docker pull -q "$k3s_image" >/dev/null
docker image inspect "$web_image" >/dev/null 2>&1 || docker pull -q "$(lab_registry_prefix)$web_image" >/dev/null
docker image inspect "$helm_image" >/dev/null 2>&1 || docker pull -q "$(lab_registry_prefix)$helm_image" >/dev/null
docker save --platform linux/amd64 -o "$work/cli.tar" "$cli_image"
docker save --platform linux/amd64 -o "$work/web.tar" "$web_image"

step='cluster'
docker image inspect "$sysctl_helper" >/dev/null 2>&1 || docker pull -q "$(lab_registry_prefix)$sysctl_helper" >/dev/null
sysctl_before=$(bridge_sysctl)
echo "bridge sysctl before: $sysctl_before" >&2
docker run -d --name "$k3s" --privileged --network "$wan_network" \
    --tmpfs /run --tmpfs /var/run --tmpfs /var/lib/rancher/k3s \
    "$k3s_image" server --disable traefik --disable servicelb \
    --disable metrics-server \
    --kubelet-arg=eviction-hard='nodefs.available<1%,imagefs.available<1%' \
    --kubelet-arg=image-gc-high-threshold=100 >/dev/null
wait_for 240 'the k3s node to be Ready' node_ready
restore_bridge_sysctl
echo "bridge sysctl with the cluster up: $(bridge_sysctl)" >&2
docker cp "$k3s:/etc/rancher/k3s/k3s.yaml" "$work/kubeconfig"
chmod 0644 "$work/kubeconfig"
docker cp "$work/cli.tar" "$k3s:/tmp/cli.tar"
docker cp "$work/web.tar" "$k3s:/tmp/web.tar"
docker exec "$k3s" ctr -n k8s.io images import /tmp/cli.tar >/dev/null
docker exec "$k3s" ctr -n k8s.io images import /tmp/web.tar >/dev/null
manifest_image=$(awk '$1 == "image:" {print $2; exit}' "$ROOT_DIR/packaging/kubernetes/latchet.yaml")
[ -n "$manifest_image" ]
docker exec "$k3s" ctr -n k8s.io images tag "docker.io/library/$cli_image" "$manifest_image" >/dev/null

# Start an external lab peer to verify cluster services and node identities
# without Pod shell access.
step='external-peer'
lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) exec $binary up --state-dir /tmp/k8s-a --name k8s-a >/tmp/k8s-a.out 2>/tmp/k8s-a.log"
wait_for 60 'the node_a daemon' lab_check node_a test -S /tmp/k8s-a/daemon.sock

# Deploy an in-cluster nginx Service that Latchet will publish declaratively.
step='cluster-web'
kc create deployment web --image="$web_image" >/dev/null
kc expose deployment web --port=80 >/dev/null
kc rollout status deployment/web --timeout=120s >/dev/null
restore_bridge_sysctl

step='helm-install-statefulset'
helm_k3s install latchet /chart \
    --namespace latchet --create-namespace \
    --set nodeName=k8s-sts \
    --set-string 'config.expose[0]=8080 --target web.default.svc:80' >/dev/null
wait_for 180 'latchet-0 to run' pod_running latchet latchet-0
wait_for 60 'the missing-key message' missing_key_logged
kc -n latchet logs latchet-0 | grep -q 'kubectl -n latchet create secret generic latchet-join'
uid_before=$(kc -n latchet get pod latchet-0 -o jsonpath='{.metadata.uid}')

# Before creating the join key, readiness must stay False while liveness stays healthy.
[ "$(kc -n latchet get pod latchet-0 -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}')" = False ]

printf '%s' "$LATCHET_LAB_TOKEN" | kc -n latchet create secret generic latchet-join --from-file=LATCHET_JOIN=/dev/stdin >/dev/null
wait_for 300 'latchet-0 readiness probe to pass' pod_ready latchet latchet-0
wait_for 60 'node_a to see k8s-sts with tcp:8080' peer_has_port k8s-sts tcp:8080
read -r id_before ip_before _ < <(peer_info k8s-sts)
[ -n "$id_before" ] && [ -n "$ip_before" ]
if kc -n latchet logs latchet-0 | grep -qF "$LATCHET_LAB_TOKEN"; then
    echo 'the join key appeared in the pod log' >&2
    exit 1
fi

step='pod-hardening'
kc -n latchet get pod latchet-0 -o json | python3 -c '
import json, sys
pod = json.load(sys.stdin)
spec = pod["spec"]
assert spec.get("automountServiceAccountToken") is False, spec.get("automountServiceAccountToken")
psc = spec["securityContext"]
assert psc["runAsNonRoot"] is True
assert psc["runAsUser"] == 10001
assert psc["seccompProfile"]["type"] == "RuntimeDefault"
c = spec["containers"][0]
csc = c["securityContext"]
assert csc["allowPrivilegeEscalation"] is False
assert csc["readOnlyRootFilesystem"] is True
assert csc["capabilities"]["drop"] == ["ALL"]
assert c["livenessProbe"]["exec"]["command"][-2:] == ["status", "--live"]
assert c["readinessProbe"]["exec"]["command"][-2:] == ["status", "--ready"]
'

step='declarative-expose'
lab_compose exec -T node_a "$binary" forward add 18080 k8s-sts:8080 --state-dir /tmp/k8s-a >/dev/null
body=
for _ in $(seq 1 30); do
    if body=$(lab_compose exec -T node_a curl -fsS --max-time 5 http://127.0.0.1:18080/ 2>/dev/null) && grep -q 'Welcome to nginx' <<<"$body"; then
        break
    fi
    body=
    sleep 2
done
[ -n "$body" ]

step='configmap-live-reload-add'
# Add a second port (8081) by updating ConfigMap latchet-config; no pod restart.
kc -n latchet apply -f - >/dev/null <<'EOF'
apiVersion: v1
kind: ConfigMap
metadata:
  name: latchet-config
  namespace: latchet
data:
  node.conf: |
    expose 8080 --target web.default.svc:80
    expose 8081 --target web.default.svc:80
EOF
wait_for 180 'k8s-sts to expose tcp:8081 live without restart' peer_has_port k8s-sts tcp:8081
[ "$(kc -n latchet get pod latchet-0 -o jsonpath='{.metadata.uid}')" = "$uid_before" ]
[ "$(kc -n latchet get pod latchet-0 -o jsonpath='{.status.containerStatuses[0].restartCount}')" = "0" ]

lab_compose exec -T node_a "$binary" forward add 18081 k8s-sts:8081 --state-dir /tmp/k8s-a >/dev/null
body2=
for _ in $(seq 1 20); do
    if body2=$(lab_compose exec -T node_a curl -fsS --max-time 5 http://127.0.0.1:18081/ 2>/dev/null) && grep -q 'Welcome to nginx' <<<"$body2"; then
        break
    fi
    body2=
    sleep 2
done
[ -n "$body2" ]

step='configmap-live-reload-remove'
# Remove port 8081 from ConfigMap; it must be withdrawn without restarting the pod.
kc -n latchet apply -f - >/dev/null <<'EOF'
apiVersion: v1
kind: ConfigMap
metadata:
  name: latchet-config
  namespace: latchet
data:
  node.conf: |
    expose 8080 --target web.default.svc:80
EOF
wait_for 180 'k8s-sts to withdraw tcp:8081 live without restart' peer_lacks_port k8s-sts tcp:8081
[ "$(kc -n latchet get pod latchet-0 -o jsonpath='{.metadata.uid}')" = "$uid_before" ]
[ "$(kc -n latchet get pod latchet-0 -o jsonpath='{.status.containerStatuses[0].restartCount}')" = "0" ]
# Confirm forwarding to the removed port actually fails while 18080 stays live.
for _ in $(seq 1 15); do
    if ! lab_compose exec -T node_a curl -fsS --max-time 5 http://127.0.0.1:18081/ >/dev/null 2>&1; then
        break
    fi
    sleep 1
done
! lab_compose exec -T node_a curl -fsS --max-time 5 http://127.0.0.1:18081/ >/dev/null 2>&1
lab_compose exec -T node_a curl -fsS --max-time 5 http://127.0.0.1:18080/ | grep -q 'Welcome to nginx'

step='statefulset-restart-id'
kc -n latchet delete secret latchet-join >/dev/null
kc -n latchet delete pod latchet-0 --wait=true >/dev/null
wait_for 180 'recreated latchet-0 to become Ready' pod_ready latchet latchet-0
[ "$(kc -n latchet get pod latchet-0 -o jsonpath='{.metadata.uid}')" != "$uid_before" ]
wait_for 60 'node_a to see recreated k8s-sts' peer_has_port k8s-sts tcp:8080
read -r id_after ip_after _ < <(peer_info k8s-sts)
[ "$id_after" = "$id_before" ]
[ "$ip_after" = "$ip_before" ]

step='secret-mode-install'
sec_pod_ready() {
    local exclude="${1:-}" pod
    pod=$(kc -n latchet-secret get pod -l app=latchet-sec -o jsonpath='{.items[0].metadata.name}' 2>/dev/null) || return 1
    [ -n "$pod" ] || return 1
    if [ -n "$exclude" ] && [ "$pod" = "$exclude" ]; then
        return 1
    fi
    [ "$(kc -n latchet-secret get pod "$pod" -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null)" = True ]
}
helm_k3s install latchet-sec /chart \
    --namespace latchet-secret --create-namespace \
    --set state.mode=secret \
    --set nodeName=k8s-sec \
    --set-string 'config.expose[0]=8080 --target web.default.svc:80' >/dev/null
# Another container in the Pod owns the default proxy port across node restarts.
kc -n latchet-secret patch deployment latchet-sec --type=json -p='[
  {"op":"add","path":"/spec/template/spec/containers/-","value":{
    "name":"listener","image":"'"$web_image"'","command":["nc","-l","-p","7378"]
  }}
]' >/dev/null
# Verify least-privilege Role scoped to one Secret with get+patch only.
kc -n latchet-secret get role latchet-sec-state -o json | python3 -c '
import json, sys
role = json.load(sys.stdin)
assert len(role["rules"]) == 1
rule = role["rules"][0]
assert rule["resources"] == ["secrets"]
assert rule["resourceNames"] == ["latchet-sec-state"]
assert sorted(rule["verbs"]) == ["get", "patch"]
'
printf '%s' "$LATCHET_LAB_TOKEN" | kc -n latchet-secret create secret generic latchet-join --from-file=LATCHET_JOIN=/dev/stdin >/dev/null
wait_for 240 'secret-mode pod to become Ready' sec_pod_ready
sec_pod_before=$(kc -n latchet-secret get pod -l app=latchet-sec -o jsonpath='{.items[0].metadata.name}')
sec_uid_before=$(kc -n latchet-secret get pod "$sec_pod_before" -o jsonpath='{.metadata.uid}')
wait_for 60 'node_a to see k8s-sec' peer_has_port k8s-sec tcp:8080
read -r sec_id_before sec_ip_before _ < <(peer_info k8s-sec)
[ -n "$sec_id_before" ] && [ -n "$sec_ip_before" ]

secret_cli() {
    kc -n latchet-secret exec "$1" -c latchet -- /usr/local/bin/latchet --state-dir /var/lib/latchet/node --json "${@:2}"
}
secret_has_optout() {
    kc -n latchet-secret get secret latchet-sec-state -o jsonpath='{.data.node-config\.json}' |
        base64 -d | grep -q '"relay":false'
}
secret_cli "$sec_pod_before" set relay off >/dev/null
wait_for 30 'saved relay opt-out' secret_has_optout

step='secret-mode-failed-change'
if secret_cli "$sec_pod_before" set local-proxy on; then exit 1; fi
secret_cli "$sec_pod_before" status | python3 -c '
import json,sys
s = json.load(sys.stdin)
assert s["ready"] and not s["settings"].get("local_proxy"), s["settings"]
'

step='secret-mode-restart-id'
kc -n latchet-secret delete secret latchet-join >/dev/null
kc -n latchet-secret delete pod "$sec_pod_before" --wait=true >/dev/null
wait_for 180 'recreated secret-mode pod to become Ready' sec_pod_ready "$sec_pod_before"
sec_pod_after=$(kc -n latchet-secret get pod -l app=latchet-sec -o jsonpath='{.items[0].metadata.name}')
sec_uid_after=$(kc -n latchet-secret get pod "$sec_pod_after" -o jsonpath='{.metadata.uid}')
[ "$sec_uid_after" != "$sec_uid_before" ]
wait_for 60 'node_a to see recreated k8s-sec' peer_has_port k8s-sec tcp:8080
read -r sec_id_after sec_ip_after _ < <(peer_info k8s-sec)
[ "$sec_id_after" = "$sec_id_before" ]
[ "$sec_ip_after" = "$sec_ip_before" ]

step='secret-mode-restore-settings'
secret_cli "$sec_pod_after" status | python3 -c 'import json,sys; assert json.load(sys.stdin)["settings"]["relay"] is False'

step='secret-mode-rejoin'
kc -n latchet-secret scale deployment latchet-sec --replicas=0
kc -n latchet-secret wait --for=delete "pod/$sec_pod_after" --timeout=90s
lab_exec node_wan "$(lab_binary latchet-server)" --data "$LATCHET_LAB_DATA" admin node remove k8s-sec
printf '%s' "$LATCHET_LAB_TOKEN" | kc -n latchet-secret create secret generic latchet-join --from-file=LATCHET_JOIN=/dev/stdin >/dev/null
kc -n latchet-secret scale deployment latchet-sec --replicas=1
wait_for 180 'k8s-sec to rejoin after offline removal' sec_pod_ready "$sec_pod_after"
wait_for 60 'new k8s-sec registration' peer_has_port k8s-sec tcp:8080
read -r new_id _ < <(peer_info k8s-sec)
[ -n "$new_id" ] && [ "$new_id" != "$sec_id_after" ]
