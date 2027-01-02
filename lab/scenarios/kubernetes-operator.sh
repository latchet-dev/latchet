#!/usr/bin/env bash
# End-to-end Kubernetes operator test in a real k3s cluster with Helm and
# Pod admission, certificate rotation and policy-gated Connector routing.
#
# Checks:
#   helm-install-operator     install packaging/helm/latchet-operator with reusable
#                             ephemeral join key Secret, verify least-privilege RBAC
#                             (zero secret/exec permissions) and shell-less probes
#   default-deny-enforced     apply annotation-expose, LoadBalancer, and egress
#                             Services; verify each gets its own isolated proxy node
#                             and identity, and all cross-node traffic stays denied
#                             until an administrator applies explicit policy rules
#   annotation-expose         after admin policy allows node:k8s-a -> node:hello-web-default,
#                             node_a reaches cluster nginx through hello-web-default:80
#   loadbalancer-status       type: LoadBalancer + loadBalancerClass: latchet.dev/lb
#                             writes back hostname + Latchet IP to status.loadBalancer
#                             and serves traffic; foreign loadBalancerClass is ignored
#   egress-network-policy     latchet.dev/target + latchet.dev/allow-from lets matching
#                             pod (app=backend) reach private node_a backend via Service
#                             DNS while non-matching pod (app=intruder) is blocked by
#                             NetworkPolicy
#   force-kill-recovery       force-killing a proxy pod (--grace-period=0 --force,
#                             skipping logout) recreates it with the exact same node
#                             name (no -2), leaves zero offline ephemeral ghost, and
#                             keeps node:<name> policy rules working
#   clean-deletion            removing annotation and deleting LoadBalancer + egress
#                             Services removes all proxy resources, Endpoints, and
#                             NetworkPolicies and leaves zero operator nodes on the server
#
# Usage: lab/scenarios/kubernetes-operator.sh
set -euo pipefail
# The lab helper path is resolved relative to this scenario.
# shellcheck source=/dev/null
source "$(dirname "$0")/../lib.sh"

scenario=kubernetes-operator
step=setup
k3s_image="${LATCHET_K3S_IMAGE:-rancher/k3s:v1.31.4-k3s1}"
web_image="${LATCHET_K8S_WEB_IMAGE:-nginx:1.30.7-alpine}"
helm_image="${LATCHET_HELM_IMAGE:-alpine/helm:3.17.3}"
sysctl_helper="${LATCHET_K8S_SYSCTL_IMAGE:-alpine:3.22}"
cli_image=latchet-cli:k8s-op-lab-${LAB_SLOT:-0}
op_image=latchet-k8s-operator:k8s-op-lab-${LAB_SLOT:-0}
k3s="${LATCHET_LAB_PROJECT}-k3s-op"
work=
sysctl_before=

bridge_sysctl() {
    docker run --rm --privileged --net=host --name "${LATCHET_LAB_PROJECT}-k3s-op-sysctl" "$sysctl_helper" sh -c '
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
    docker run --rm --privileged --net=host --name "${LATCHET_LAB_PROJECT}-k3s-op-sysctl" "$sysctl_helper" sh -c '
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
        kc -n latchet-system get pods -o wide >&2 2>&1 || true
        kc -n latchet-system logs -l app.kubernetes.io/name=latchet-operator --tail 60 >&2 2>&1 || true
        kc -n latchet-system logs -l app.kubernetes.io/name=latchet-proxy --tail 30 >&2 2>&1 || true
        kc -n default get svc,ep,pods -o wide >&2 2>&1 || true
        kc -n latchet-system get networkpolicy -o yaml >&2 2>&1 || true
        docker logs --tail 30 "$k3s" >&2 2>&1 || true
    fi
    docker rm -fv "$k3s" >/dev/null 2>&1 || true
    if restore_bridge_sysctl; then
        echo "bridge sysctl after: $(bridge_sysctl) (before: ${sysctl_before:-not recorded})" >&2
    else
        echo 'the bridge sysctls could not be restored' >&2
    fi
    docker image rm "$cli_image" "$op_image" >/dev/null 2>&1 || true
    lab_compose exec -T node_a sh -c "pkill -9 -f '[l]atchet up' >/dev/null 2>&1; pkill -9 -f 'k8s_op_backend.py' >/dev/null 2>&1; true" >/dev/null 2>&1 || true
    if [ -n "$work" ]; then rm -r -- "$work"; fi
    if [ "$result" -eq 0 ]; then
        lab_result "$scenario" true 'Helm operator install, default-deny, annotation expose, LoadBalancer status writeback, egress + NetworkPolicy enforcement, force-kill proxy recovery, and zero-residual deletion all passed'
    else
        lab_result "$scenario" false "failed at $step"
    fi
}
trap cleanup EXIT

kc() { docker exec -i "$k3s" kubectl "$@"; }
helm_k3s() {
    docker run --rm --network "container:$k3s" \
        -v "$work/kubeconfig:/kubeconfig:ro" \
        -v "$ROOT_DIR/packaging/helm/latchet-operator:/chart:ro" \
        -e KUBECONFIG=/kubeconfig \
        "$helm_image" "$@"
}

node_ready() { kc get nodes | grep -q ' Ready '; }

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

server_nodes_json() {
    lab_compose exec -T node_wan "$(lab_binary latchet-server)" --json --data "$LATCHET_LAB_DATA" admin node list
}

server_has_online_node() {
    local want="$1"
    server_nodes_json | python3 -c '
import json, sys
want = sys.argv[1]
data = json.load(sys.stdin)
for n in data.get("nodes", []):
    if n.get("name") == want and n.get("online"):
        sys.exit(0)
sys.exit(1)
' "$want"
}

server_lacks_node() {
    local want="$1"
    server_nodes_json | python3 -c '
import json, sys
want = sys.argv[1]
data = json.load(sys.stdin)
for n in data.get("nodes", []):
    if n.get("name") == want:
        sys.exit(1)
sys.exit(0)
' "$want"
}

server_node_info() {
    local want="$1"
    server_nodes_json | python3 -c '
import json, sys
want = sys.argv[1]
data = json.load(sys.stdin)
for n in data.get("nodes", []):
    if n.get("name") == want:
        tags = ",".join(n.get("tags") or [])
        print(n.get("key", ""), str(n.get("ephemeral", False)).lower(), tags)
        sys.exit(0)
sys.exit(1)
' "$want"
}

peer_ip6() {
    local want="$1"
    lab_compose exec -T node_a "$binary" peers --json --state-dir /tmp/k8s-op-a | python3 -c '
import json, sys
want = sys.argv[1]
data = json.load(sys.stdin)
for p in data.get("peers", []):
    if p.get("name") == want and p.get("online"):
        print(p.get("ip6", ""))
        sys.exit(0)
sys.exit(1)
' "$want"
}

apply_policy_file() {
    local json_body="$1"
    printf '%s\n' "$json_body" | lab_compose exec -T node_wan sh -c 'cat > /tmp/k8s-op-policy.json'
    local proposal_id
    proposal_id=$(lab_control_policy_propose /tmp/k8s-op-policy.json | python3 -c 'import json,sys; print(json.load(sys.stdin)["id"])')
    lab_control_policy_apply "$proposal_id" >/dev/null
}

peer_has_port() {
    local want_name="$1" want_port="$2"
    lab_compose exec -T node_a "$binary" peers --json --state-dir /tmp/k8s-op-a | python3 -c '
import json, sys
want, port = sys.argv[1], sys.argv[2]
data = json.load(sys.stdin)
for p in data.get("peers", []):
    if p.get("name") == want and p.get("online"):
        ports = {s["proto"] + ":" + str(s["port"]) for s in p.get("services", [])}
        if port in ports:
            sys.exit(0)
sys.exit(1)
' "$want_name" "$want_port"
}

lb_status_present() {
    local want_host="$1"
    kc -n default get svc hello-lb -o json | python3 -c '
import json, sys
want_host = sys.argv[1]
svc = json.load(sys.stdin)
ing = svc.get("status", {}).get("loadBalancer", {}).get("ingress") or []
if len(ing) == 1 and ing[0].get("hostname") == want_host and ing[0].get("ip"):
    print(ing[0]["ip"])
    sys.exit(0)
sys.exit(1)
' "$want_host"
}

egress_ep_ready() {
    kc -n default get endpoints private-db -o json | python3 -c '
import json, sys
ep = json.load(sys.stdin)
subsets = ep.get("subsets") or []
if subsets and subsets[0].get("addresses") and subsets[0].get("ports"):
    sys.exit(0)
sys.exit(1)
'
}

run_cluster_http_probe() {
    local pod_name="$1" label_app="$2" url="$3"
    kc -n default delete pod "$pod_name" --ignore-not-found --wait=true >/dev/null 2>&1 || true
    kc -n default apply -f - >/dev/null <<EOF
apiVersion: v1
kind: Pod
metadata:
  name: $pod_name
  namespace: default
  labels:
    app: $label_app
spec:
  restartPolicy: Never
  containers:
    - name: probe
      image: $sysctl_helper
      command: ["wget", "-qO-", "-T", "5", "$url"]
EOF
    local phase deadline=$((SECONDS + 60))
    while [ "$SECONDS" -lt "$deadline" ]; do
        phase=$(kc -n default get pod "$pod_name" -o jsonpath='{.status.phase}' 2>/dev/null || true)
        if [ "$phase" = Succeeded ] || [ "$phase" = Failed ]; then
            break
        fi
        sleep 1
    done
    local out
    out=$(kc -n default logs "$pod_name" 2>/dev/null || true)
    kc -n default delete pod "$pod_name" --ignore-not-found --wait=false >/dev/null 2>&1 || true
    printf '%s' "$out"
    [ "$phase" = Succeeded ]
}

lab_reset
lab_network_init
lab_server_start
lab_wait_for_text node_wan /tmp/server.log "embedded relay listening" 60
binary=$(lab_binary latchet)
op_binary=$(lab_binary latchet-k8s-operator)
wan_network="${LATCHET_LAB_PROJECT}_wan"

# Create a reusable ephemeral join key specifically for the operator proxies.
step='operator-join-key'
op_join_token=$(lab_control_key_create --reusable --ephemeral --tags k8s-svc | python3 -c 'import json,sys; print(json.load(sys.stdin)["token"])')
[ -n "$op_join_token" ]

# Start with strict default-deny (empty rules).
step='default-deny-policy'
apply_policy_file '{"rules":[],"tests":[],"endpoints":[]}'

step='images'
work=$(mktemp -d "$LAB_SECRETS_DIR/kubernetes-op.XXXXXXXX")
chmod 0755 "$work"
fixture="/lab-secrets/${work##*/}"
mkdir -p "$work/cli-image" "$work/op-image"
lab_compose exec -T node_wan cp "$binary" "$fixture/cli-image/latchet"
lab_compose exec -T node_wan chmod 0755 "$fixture/cli-image/latchet"
lab_compose exec -T node_wan cp "$op_binary" "$fixture/op-image/latchet-k8s-operator"
lab_compose exec -T node_wan chmod 0755 "$fixture/op-image/latchet-k8s-operator"
docker build -q -t "$cli_image" -f "$ROOT_DIR/packaging/docker/cli.Dockerfile" "$work/cli-image" >/dev/null
docker build -q -t "$op_image" -f "$ROOT_DIR/packaging/docker/operator.Dockerfile" "$work/op-image" >/dev/null
docker image inspect "$k3s_image" >/dev/null 2>&1 || docker pull -q "$k3s_image" >/dev/null
docker image inspect "$web_image" >/dev/null 2>&1 || docker pull -q "$(lab_registry_prefix)$web_image" >/dev/null
docker image inspect "$helm_image" >/dev/null 2>&1 || docker pull -q "$(lab_registry_prefix)$helm_image" >/dev/null
docker image inspect "$sysctl_helper" >/dev/null 2>&1 || docker pull -q "$(lab_registry_prefix)$sysctl_helper" >/dev/null
docker save --platform linux/amd64 -o "$work/cli.tar" "$cli_image"
docker save --platform linux/amd64 -o "$work/op.tar" "$op_image"
docker save --platform linux/amd64 -o "$work/web.tar" "$web_image"
docker save --platform linux/amd64 -o "$work/alpine.tar" "$sysctl_helper"

step='cluster'
sysctl_before=$(bridge_sysctl)
echo "bridge sysctl before: $sysctl_before" >&2
docker run -d --name "$k3s" --privileged --network "$wan_network" \
    --tmpfs /run --tmpfs /var/run --tmpfs /var/lib/rancher/k3s \
    "$k3s_image" server --disable traefik --disable servicelb \
    --disable metrics-server --cluster-domain=corp.internal \
    --kubelet-arg=eviction-hard='nodefs.available<1%,imagefs.available<1%' \
    --kubelet-arg=image-gc-high-threshold=100 >/dev/null
wait_for 240 'the k3s node to be Ready' node_ready
restore_bridge_sysctl
docker cp "$k3s:/etc/rancher/k3s/k3s.yaml" "$work/kubeconfig"
chmod 0644 "$work/kubeconfig"
for tar in cli.tar op.tar web.tar alpine.tar; do
    docker cp "$work/$tar" "$k3s:/tmp/$tar"
    docker exec "$k3s" ctr -n k8s.io images import "/tmp/$tar" >/dev/null
done

# Start external peer node_a and a private HTTP backend on 127.0.0.1:15432.
step='external-peer'
lab_exec_detached node_a sh -c "cat > /tmp/k8s_op_backend.py <<'PY'
import http.server, socketserver
class H(http.server.BaseHTTPRequestHandler):
    def do_GET(self):
        self.send_response(200)
        self.send_header('Content-Type', 'text/plain')
        self.end_headers()
        self.wfile.write(b'private-peer-ok\n')
    def log_message(self, *args):
        pass
socketserver.TCPServer.allow_reuse_address = True
socketserver.TCPServer(('127.0.0.1', 15432), H).serve_forever()
PY
exec python3 /tmp/k8s_op_backend.py >/tmp/k8s-op-backend.out 2>/tmp/k8s-op-backend.err"
lab_exec_detached node_a sh -c "LATCHET_JOIN=\$(cat /lab-secrets/join.token) exec $binary up --state-dir /tmp/k8s-op-a --name k8s-a --expose '15432 --target 127.0.0.1:15432' >/tmp/k8s-op-a.out 2>/tmp/k8s-op-a.log"
wait_for 60 'node_a daemon socket' lab_check node_a test -S /tmp/k8s-op-a/daemon.sock
wait_for 60 'k8s-a online on server' server_has_online_node k8s-a

step='helm-install-operator'
kc create namespace latchet-system >/dev/null
printf '%s' "$op_join_token" | kc -n latchet-system create secret generic latchet-operator-join \
    --from-file=LATCHET_JOIN=/dev/stdin >/dev/null
helm_k3s install latchet-operator /chart \
    --namespace latchet-system \
    --set injection.namespace=default --set injection.rotateSeconds=30 --set connectors.enabled=true \
    --set proxyResources.requests.memory=512Mi \
    --set clusterName=lab-k3s \
    --set image.repository=docker.io/library/latchet-k8s-operator \
    --set image.tag=k8s-op-lab-${LAB_SLOT:-0} \
    --set image.pullPolicy=Never \
    --set proxyImage.repository=docker.io/library/latchet-cli \
    --set proxyImage.tag=k8s-op-lab-${LAB_SLOT:-0} \
    --set proxyImage.pullPolicy=Never >/dev/null
kc -n latchet-system rollout status deployment/latchet-operator --timeout=120s >/dev/null

# Verify least-privilege operator RBAC (zero secrets, zero pods/exec).
step='operator-rbac-and-hardening'
kc -n latchet-system get role latchet-operator-proxies -o json | python3 -c '
import json, sys
role = json.load(sys.stdin)
for r in role["rules"]:
    assert "secrets" not in r["resources"], r
    assert "pods/exec" not in r["resources"], r
'
kc get clusterrole latchet-operator-services -o json | python3 -c '
import json, sys
cr = json.load(sys.stdin)
for r in cr["rules"]:
    assert "secrets" not in r["resources"], r
    assert "pods/exec" not in r["resources"], r
'
kc -n latchet-system get pod -l app.kubernetes.io/name=latchet-operator -o json | python3 -c '
import json, sys
pod = json.load(sys.stdin)["items"][0]
assert pod["spec"]["securityContext"]["runAsNonRoot"] is True
assert pod["spec"]["securityContext"]["runAsUser"] == 10001
c = pod["spec"]["containers"][0]
assert c["securityContext"]["allowPrivilegeEscalation"] is False
assert c["securityContext"]["readOnlyRootFilesystem"] is True
assert c["securityContext"]["capabilities"]["drop"] == ["ALL"]
'

step=webhook-outage
examples="$ROOT_DIR/packaging/kubernetes/operator-examples"
kc -n latchet-system scale deployment latchet-operator --replicas=0
kc -n latchet-system wait --for=delete pod -l app.kubernetes.io/name=latchet-operator --timeout=60s
sed 's/name: web$/name: missed/' "$examples/04-sidecar.yaml" | kc create -f -
[ "$(kc get pod missed -o jsonpath='{.spec.containers[*].name}')" = missed ]
kc -n latchet-system scale deployment latchet-operator --replicas=1
kc -n latchet-system rollout status deployment/latchet-operator --timeout=120s
has_warning() { kc get events --field-selector involvedObject.name=missed,reason=InjectionSkipped -o name | grep -q injection; }
wait_for 60 'missed injection warning' has_warning
kc delete pod missed --wait=false
bundle() { kc get mutatingwebhookconfiguration latchet-operator.latchet-system -o jsonpath='{.webhooks[0].clientConfig.caBundle}'; }
injected() {
    sed 's/name: web$/name: dryprobe/' "$examples/04-sidecar.yaml" |
        kc create --dry-run=server -f - -o jsonpath='{.spec.containers[*].name}' | grep -q latchet
}
step=missing-join-secret
sed 's/name: web$/name: no-key/' "$examples/04-sidecar.yaml" | kc create -f -
kc wait --for=condition=Ready pod/no-key --timeout=60s
[ "$(kc get pod no-key -o jsonpath='{.spec.containers[*].name}')" = no-key ]
missing_warning() { kc get events --field-selector involvedObject.name=no-key,reason=InjectionSkipped -o name | grep -q injection; }
wait_for 45 'missing credential warning' missing_warning
kc delete pod no-key --wait=false
step=malformed-join-secret
kc create secret generic latchet-sidecar-join --from-literal=LATCHET_JOIN=invalid
sed 's/name: web$/name: malformed/' "$examples/04-sidecar.yaml" | kc create -f -
kc wait --for=condition=Ready pod/malformed --timeout=60s
[ "$(kc get pod malformed -o jsonpath='{.spec.containers[*].name}')" = malformed ]
bad_key_warning() { kc get events --field-selector involvedObject.name=malformed,reason=InjectionSkipped -o name | grep -q injection; }
wait_for 45 'malformed credential warning' bad_key_warning
kc delete pod malformed --wait=false
kc delete secret latchet-sidecar-join
printf '%s' "$op_join_token" | kc create secret generic latchet-sidecar-join --from-file=LATCHET_JOIN=/dev/stdin >/dev/null
# The invalid Deployment request (512Mi > 256Mi) must not enter Pod patches.
step=independent-sidecar-resources
wait_for 45 'admission with invalid proxy memory settings' injected
helm_k3s upgrade latchet-operator /chart --namespace latchet-system --reuse-values \
    --set proxyResources.requests.memory=32Mi >/dev/null
kc -n latchet-system rollout status deployment/latchet-operator --timeout=120s
wait_for 45 'working Pod admission' injected
initial=$(bundle)
[ -n "$initial" ]
step=restricted-account
kc create serviceaccount restricted
kc annotate serviceaccount restricted kubernetes.io/enforce-mountable-secrets=true
sed 's/name: web$/name: restricted/; /^spec:$/a\
  serviceAccountName: restricted' "$examples/04-sidecar.yaml" | kc create -f -
kc wait --for=condition=Ready pod/restricted --timeout=60s
[ "$(kc get pod restricted -o jsonpath='{.spec.containers[*].name}')" = restricted ]
restricted_warning() { kc get events --field-selector involvedObject.name=restricted,reason=InjectionSkipped -o name | grep -q injection; }
wait_for 45 'restricted account warning' restricted_warning
kc delete pod restricted
kc delete serviceaccount restricted
step=cpu-quota
kc create quota sidecar --hard=limits.cpu=100m
kc wait --for=jsonpath='{.status.hard.limits\.cpu}'=100m quota/sidecar --timeout=45s
sed 's/name: web$/name: quota-web/; /image: nginx/a\
      resources: {limits: {cpu: 100m}}' "$examples/04-sidecar.yaml" | kc create -f -
kc wait --for=condition=Ready pod/quota-web --timeout=60s
[ "$(kc get pod quota-web -o jsonpath='{.spec.containers[*].name}')" = quota-web ]
quota_warning() { kc get events --field-selector involvedObject.name=quota-web,reason=InjectionSkipped -o name | grep -q injection; }
wait_for 45 'quota warning' quota_warning
kc delete pod quota-web
kc delete quota sidecar
step=qos-quota
kc create quota qos --hard=pods=0 --scopes=NotBestEffort
kc wait --for=jsonpath='{.status.hard.pods}'=0 quota/qos --timeout=45s
sed 's/name: web$/name: best-effort/' "$examples/04-sidecar.yaml" | kc create -f -
kc wait --for=condition=Ready pod/best-effort --timeout=60s
[ "$(kc get pod best-effort -o jsonpath='{.status.qosClass}')" = BestEffort ]
kc delete pod best-effort
kc delete quota qos
wait_for 45 'injection after quota removal' injected
kc create -f - < "$examples/04-sidecar.yaml"
# Keep the target on the second API page. Empty offers use no router Pods.
step=connector-pagination
for n in 1 2 3 4; do
    sed "s/cluster-router/aa-$n/;s|10.43.0.0/16|10.43.0.1/16|" "$examples/05-connector.yaml" | kc create -f -
done
kc create -f - < "$examples/05-connector.yaml"
step=connector-registration
wait_for 60 'router online' server_has_online_node cluster-router
wait_for 60 'sidecar online' server_has_online_node pod-web-default
step=rotation
rotated() {
    bundle | python3 -c '
import base64, re, sys
def certs(value):
    return set(re.findall(b"-----BEGIN CERTIFICATE-----.*?-----END CERTIFICATE-----", base64.b64decode(value), re.S))
old, new = certs(sys.argv[1]), certs(sys.stdin.read())
sys.exit(0 if old and new and old.isdisjoint(new) else 1)
' "$initial"
}
wait_for 100 'old serving certificate removed from trust bundle' rotated
injected

# Apply the three example workflows + one foreign LoadBalancer Service that must be ignored.
step='apply-services'
kc apply -f - >/dev/null < "$ROOT_DIR/packaging/kubernetes/operator-examples/01-expose-service.yaml"
kc apply -f - >/dev/null < "$ROOT_DIR/packaging/kubernetes/operator-examples/02-loadbalancer-service.yaml"
kc -n default apply -f - >/dev/null <<'EOF'
apiVersion: v1
kind: Service
metadata:
  name: foreign-lb
  namespace: default
spec:
  type: LoadBalancer
  loadBalancerClass: example.com/other
  ports:
    - port: 80
---
apiVersion: v1
kind: Endpoints
metadata:
  name: private-db
subsets:
  - addresses: [{ip: 192.0.2.10}]
    ports: [{name: http, port: 80}]
---
apiVersion: v1
kind: Service
metadata:
  name: private-db
  namespace: default
  annotations:
    latchet.dev/target: "k8s-a:15432"
    latchet.dev/allow-from: "app=backend"
spec:
  type: ClusterIP
  ports:
    - name: http
      port: 80
      protocol: TCP
EOF
kc -n default rollout status deployment/hello-web --timeout=120s >/dev/null
kc -n default rollout status deployment/hello-lb --timeout=120s >/dev/null
restore_bridge_sysctl

# Wait for all three independent service nodes to register on latchet-server.
step='independent-nodes'
wait_for 180 'hello-web-default online' server_has_online_node hello-web-default
wait_for 180 'hello-lb online' server_has_online_node hello-lb
wait_for 180 'private-db-default online' server_has_online_node private-db-default
read -r web_key web_eph web_tags < <(server_node_info hello-web-default)
read -r lb_key lb_eph lb_tags < <(server_node_info hello-lb)
read -r eg_key eg_eph eg_tags < <(server_node_info private-db-default)
[ "$web_key" != "$lb_key" ] && [ "$web_key" != "$eg_key" ] && [ "$lb_key" != "$eg_key" ]
[ "$web_eph" = "true" ] && [ "$lb_eph" = "true" ] && [ "$eg_eph" = "true" ]
[ "$web_tags" = "k8s-svc" ] && [ "$lb_tags" = "k8s-svc" ] && [ "$eg_tags" = "k8s-svc" ]

# Verify foreign LoadBalancer Service was completely ignored.
kc -n default get svc foreign-lb -o json | python3 -c '
import json, sys
svc = json.load(sys.stdin)
assert not svc["metadata"].get("finalizers"), svc["metadata"].get("finalizers")
assert not svc.get("status", {}).get("loadBalancer", {}).get("ingress"), svc.get("status")
'

# Verify every proxy pod is hardened and uses an isolated per-service Deployment + Role.
step='proxy-hardening'
kc -n latchet-system get pods -l app.kubernetes.io/name=latchet-proxy -o json | python3 -c '
import json, sys
pods = json.load(sys.stdin)["items"]
assert len(pods) == 3, len(pods)
sas = set()
for pod in pods:
    spec = pod["spec"]
    sas.add(spec["serviceAccountName"])
    psc = spec["securityContext"]
    assert psc["runAsNonRoot"] is True
    assert psc["runAsUser"] == 10001
    assert psc["seccompProfile"]["type"] == "RuntimeDefault"
    c = spec["containers"][0]
    assert "--ephemeral" in c["args"]
    csc = c["securityContext"]
    assert csc["allowPrivilegeEscalation"] is False
    assert csc["readOnlyRootFilesystem"] is True
    assert csc["capabilities"]["drop"] == ["ALL"]
assert len(sas) == 3, sas
'

# Verify LoadBalancer status writeback carries exact FQDN + Latchet IP.
step='loadbalancer-status-writeback'
wait_for 120 'hello-lb status.loadBalancer writeback' lb_status_present "hello-lb.latchet.internal"
lb_status_ip=$(lb_status_present "hello-lb.latchet.internal")
[ -n "$lb_status_ip" ]
step='manual-endpoints'
kc -n default get endpoints private-db -o json | python3 -c '
import json,sys
ep = json.load(sys.stdin)
assert ep["subsets"][0]["addresses"] == [{"ip":"192.0.2.10"}], ep.get("subsets")
assert "app.kubernetes.io/managed-by" not in ep["metadata"].get("labels", {})
'
kc -n default delete endpoints private-db >/dev/null
# The default-deny map hides k8s-a, so the proxy cannot bind its forward yet.
wait_for 120 'private-db Endpoints created' kc -n default get endpoints private-db
kc -n default get endpoints private-db -o json | python3 -c '
import json,sys
assert not json.load(sys.stdin).get("subsets")
'

# Under default-deny policy, node_a sees zero peers and egress pod cannot reach k8s-a.
step='default-deny-enforced'
lab_compose exec -T node_a "$binary" peers --json --state-dir /tmp/k8s-op-a | python3 -c '
import json, sys
assert len(json.load(sys.stdin).get("peers", [])) == 0
'
if run_cluster_http_probe probe-deny-policy backend http://private-db.default.svc.corp.internal:80/ >/dev/null; then
    echo 'egress succeeded before policy allowed it' >&2
    exit 1
fi

step=connector-denied
cluster_ip=$(kc get svc hello-web -o jsonpath='{.spec.clusterIP}')
route_forward() { lab_compose exec -T node_a "$binary" forward add "$1" --via cluster-router "$cluster_ip:80" --state-dir /tmp/k8s-op-a; }
fetch_web() { lab_compose exec -T node_a curl -fsS --max-time 4 "http://127.0.0.1:$1/" | grep -q 'Welcome to nginx'; }
if route_forward 18101 && fetch_web 18101; then exit 1; fi

# Now administrator applies explicit allow rules on the control server.
step='apply-explicit-policy'
apply_policy_file '{
  "rules": [
    {"src": ["node:k8s-a"], "dst": ["node:pod-web-default"], "ports": ["tcp:80"]},
    {"src": ["node:k8s-a"], "dst": ["node:hello-web-default"], "ports": ["tcp:80"]},
    {"src": ["node:k8s-a"], "dst": ["node:hello-lb"], "ports": ["tcp:80"]},
    {"src": ["node:private-db-default"], "dst": ["node:k8s-a"], "ports": ["tcp:15432"]}
  ],
  "routes": [{"name":"web","via":"node:cluster-router","targets":["'"$cluster_ip"'/32"],"ports":["tcp:80"],"src":["node:k8s-a"]}],
  "tests": [],
  "endpoints": []
}'

wait_for 120 'private-db Endpoints ready' egress_ep_ready

step=sidecar-traffic
wait_for 60 'sidecar publication' peer_has_port pod-web-default tcp:80
lab_compose exec -T node_a "$binary" forward add 18102 pod-web-default:80 --state-dir /tmp/k8s-op-a
wait_for 45 'sidecar HTTP' fetch_web 18102
step=connector-traffic
wait_for 45 'approved route' route_forward 18103
wait_for 45 'ClusterIP via router' fetch_web 18103
kc delete pod web --wait=true
step=withdraw-offer
# Deny the operator NetworkPolicy writes while it withdraws a live offer.
policy_access() {
    kc -n latchet-system get role latchet-operator-proxies -o json | python3 -c '
import json, sys
role = json.load(sys.stdin)
for rule in role["rules"]:
    if "networkpolicies" in rule["resources"]:
        if sys.argv[1] == "deny":
            rule["verbs"].remove("patch")
        else:
            rule["verbs"].append("patch")
json.dump(role, sys.stdout)
' "$1" | kc replace -f -
}
policy_access deny
kc -n latchet-system patch connector cluster-router --type=merge -p '{"spec":{"cidrs":["10.42.0.0/16"]}}'
wait_for 60 'withdrawn second-page router' server_lacks_node cluster-router
if fetch_web 18103; then exit 1; fi
policy_access restore
kc -n latchet-system patch connector cluster-router --type=merge -p '{"spec":{"cidrs":["10.43.0.0/16"]}}'
wait_for 60 'restored online router' server_has_online_node cluster-router
step=delete-online-connector
kc -n latchet-system delete connector cluster-router aa-1 aa-2 aa-3 aa-4
wait_for 60 'sidecar logout' server_lacks_node pod-web-default
wait_for 60 'router logout' server_lacks_node cluster-router
no_router() {
    local remaining
    remaining=$(kc -n latchet-system get deploy,rs,pod,netpol -l latchet.dev/connector -o name) || return 1
    [ -z "$remaining" ]
}
wait_for 60 'router cleanup' no_router
kc delete secret latchet-sidecar-join

step='annotation-expose-traffic'
wait_for 60 'node_a sees hello-web-default tcp:80' peer_has_port hello-web-default tcp:80
lab_compose exec -T node_a "$binary" forward add 18080 hello-web-default:80 --state-dir /tmp/k8s-op-a >/dev/null
body=
for _ in $(seq 1 25); do
    if body=$(lab_compose exec -T node_a curl -fsS --max-time 5 http://127.0.0.1:18080/ 2>/dev/null) && grep -q 'Welcome to nginx' <<<"$body"; then
        break
    fi
    body=
    sleep 2
done
[ -n "$body" ]

step='loadbalancer-traffic'
wait_for 60 'node_a sees hello-lb tcp:80' peer_has_port hello-lb tcp:80
# Confirm status.loadBalancer.ingress[0].ip matches the real Latchet IP seen by peer node_a.
lb_peer_ip=$(peer_ip6 hello-lb)
[ "$lb_status_ip" = "$lb_peer_ip" ]
lab_compose exec -T node_a "$binary" forward add 18081 hello-lb:80 --state-dir /tmp/k8s-op-a >/dev/null
body_lb=
for _ in $(seq 1 25); do
    if body_lb=$(lab_compose exec -T node_a curl -fsS --max-time 5 http://127.0.0.1:18081/ 2>/dev/null) && grep -q 'Welcome to nginx' <<<"$body_lb"; then
        break
    fi
    body_lb=
    sleep 2
done
[ -n "$body_lb" ]

step='egress-allowed-and-network-policy'
# Allowed pod (label app=backend in default namespace) reaches private node_a backend via Service DNS.
egress_body=
for _ in $(seq 1 15); do
    if egress_body=$(run_cluster_http_probe probe-allow backend http://private-db.default.svc.corp.internal:80/) && grep -q 'private-peer-ok' <<<"$egress_body"; then
        break
    fi
    egress_body=
    sleep 2
done
[ -n "$egress_body" ]

# Non-matching pod (label app=intruder in default namespace) MUST be blocked by NetworkPolicy.
if run_cluster_http_probe probe-intruder intruder http://private-db.default.svc.corp.internal:80/ >/dev/null; then
    echo 'NetworkPolicy failed to block unauthorized pod from reaching egress proxy' >&2
    exit 1
fi

# 1) True SIGKILL (zero logout) on the hello-web proxy container via containerd,
#    verifying in-place replacement of the still-registered ephemeral node.
# 2) Force-delete the pod (--grace-period=0 --force) so Deployment recreates a
#    brand-new Pod, verifying name preservation (no -2), zero offline ghost, and
#    continued node:hello-web-default policy enforcement across both paths.
step='force-kill-proxy-recovery'
web_proxy_selector='app.kubernetes.io/name=latchet-proxy,latchet.dev/service-namespace=default,latchet.dev/service-name=hello-web'
old_web_pod=$(kc -n latchet-system get pod -l "$web_proxy_selector" -o jsonpath='{.items[0].metadata.name}')
old_web_uid=$(kc -n latchet-system get pod "$old_web_pod" -o jsonpath='{.metadata.uid}')
old_web_cid=$(kc -n latchet-system get pod "$old_web_pod" -o jsonpath='{.status.containerStatuses[0].containerID}')
old_web_cid=${old_web_cid#containerd://}
[ -n "$old_web_pod" ] && [ -n "$old_web_uid" ] && [ -n "$old_web_cid" ]

# Step A: Literal SIGKILL (cannot be caught, guarantees no graceful logout).
docker exec "$k3s" ctr -n k8s.io tasks kill --signal 9 "$old_web_cid" >/dev/null

server_has_replaced_web() {
    local prev_key="$1"
    server_nodes_json | python3 -c '
import json, sys
prev_key = sys.argv[1]
nodes = json.load(sys.stdin).get("nodes", [])
for n in nodes:
    if n.get("name") == "hello-web-default" and n.get("online") and n.get("key") != prev_key:
        sys.exit(0)
sys.exit(1)
' "$prev_key"
}
wait_for 120 'hello-web-default replaced after SIGKILL' server_has_replaced_web "$web_key"
read -r sigkill_web_key sigkill_web_eph sigkill_web_tags < <(server_node_info hello-web-default)
[ -n "$sigkill_web_key" ] && [ "$sigkill_web_key" != "$web_key" ]
[ "$sigkill_web_eph" = "true" ]
[ "$sigkill_web_tags" = "k8s-svc" ]

assert_web_nodes_clean() {
    local gone_key="$1" live_key="$2"
    server_nodes_json | python3 -c '
import json, sys
gone_key, live_key = sys.argv[1], sys.argv[2]
nodes = json.load(sys.stdin).get("nodes", [])
names = sorted(n["name"] for n in nodes)
assert names == ["hello-lb", "hello-web-default", "k8s-a", "private-db-default"], names
assert all(n["key"] != gone_key for n in nodes), "old ephemeral node still present"
web = [n for n in nodes if n["name"] == "hello-web-default"]
assert len(web) == 1 and web[0]["key"] == live_key and web[0]["online"] is True, web
' "$gone_key" "$live_key"
}

peer_has_replaced_web() {
    local want_key="$1"
    lab_compose exec -T node_a "$binary" peers --json --state-dir /tmp/k8s-op-a | python3 -c '
import json, sys
want_key = sys.argv[1]
for p in json.load(sys.stdin).get("peers", []):
    if p.get("name") == "hello-web-default" and p.get("online") and p.get("key") == want_key:
        ports = {s["proto"] + ":" + str(s["port"]) for s in p.get("services", [])}
        if "tcp:80" in ports:
            sys.exit(0)
sys.exit(1)
' "$want_key"
}

assert_web_nodes_clean "$web_key" "$sigkill_web_key"
wait_for 60 'node_a sees SIGKILL-replaced hello-web-default' peer_has_replaced_web "$sigkill_web_key"
lab_compose exec -T node_a "$binary" forward add 18082 hello-web-default:80 --state-dir /tmp/k8s-op-a >/dev/null
body_after_sigkill=
for _ in $(seq 1 25); do
    if body_after_sigkill=$(lab_compose exec -T node_a curl -fsS --max-time 5 http://127.0.0.1:18082/ 2>/dev/null) && grep -q 'Welcome to nginx' <<<"$body_after_sigkill"; then
        break
    fi
    body_after_sigkill=
    sleep 2
done
[ -n "$body_after_sigkill" ]

# Step B: Force-delete the Pod (--grace-period=0 --force) and verify Deployment
# recreation preserves hello-web-default, leaves zero ghost, and keeps traffic flowing.
kc -n latchet-system delete pod "$old_web_pod" --grace-period=0 --force >/dev/null

replacement_web_pod_ready() {
    local pod uid ready
    pod=$(kc -n latchet-system get pod -l "$web_proxy_selector" -o jsonpath='{.items[0].metadata.name}' 2>/dev/null) || return 1
    [ -n "$pod" ] && [ "$pod" != "$old_web_pod" ] || return 1
    uid=$(kc -n latchet-system get pod "$pod" -o jsonpath='{.metadata.uid}' 2>/dev/null) || return 1
    [ -n "$uid" ] && [ "$uid" != "$old_web_uid" ] || return 1
    ready=$(kc -n latchet-system get pod "$pod" -o jsonpath='{.status.conditions[?(@.type=="Ready")].status}' 2>/dev/null) || return 1
    [ "$ready" = True ]
}
wait_for 180 'recreated hello-web proxy pod to become Ready' replacement_web_pod_ready
wait_for 60 'hello-web-default re-registered with fresh key after force-delete' server_has_replaced_web "$sigkill_web_key"
read -r new_web_key new_web_eph new_web_tags < <(server_node_info hello-web-default)
[ -n "$new_web_key" ] && [ "$new_web_key" != "$sigkill_web_key" ]
[ "$new_web_eph" = "true" ]
[ "$new_web_tags" = "k8s-svc" ]

assert_web_nodes_clean "$sigkill_web_key" "$new_web_key"
wait_for 60 'node_a sees force-deleted replacement hello-web-default via node: policy' peer_has_replaced_web "$new_web_key"
lab_compose exec -T node_a "$binary" forward add 18083 hello-web-default:80 --state-dir /tmp/k8s-op-a >/dev/null
body_after_kill=
for _ in $(seq 1 25); do
    if body_after_kill=$(lab_compose exec -T node_a curl -fsS --max-time 5 http://127.0.0.1:18083/ 2>/dev/null) && grep -q 'Welcome to nginx' <<<"$body_after_kill"; then
        break
    fi
    body_after_kill=
    sleep 2
done
[ -n "$body_after_kill" ]

step='udp-before-target'
kc -n default create -f - <<'EOF'
apiVersion: v1
kind: Service
metadata:
  name: private-dns
  annotations:
    latchet.dev/target: "dns:53"
spec:
  ports: [{port: 53, protocol: UDP}]
EOF
wait_for 90 'DNS proxy registration' server_has_online_node private-dns-default
dns_pod=$(kc -n latchet-system get pod -l latchet.dev/service-name=private-dns -o jsonpath='{.items[0].metadata.name}')
dns_cli() { kc -n latchet-system exec "$dns_pod" -- latchet --state-dir /var/lib/latchet/node --json "$@"; }
dns_registered() { dns_cli status | python3 -c 'import json,sys; assert json.load(sys.stdin)["map_version"] > 0'; }
wait_for 30 'DNS proxy network map' dns_registered
if dns_cli status --ready >/dev/null; then
    echo 'The DNS proxy is ready before it can listen.' >&2
    exit 1
fi
[ -z "$(kc -n default get endpoints private-dns -o jsonpath='{.subsets}')" ]
kc -n default delete service private-dns --timeout=120s
wait_for 90 'DNS proxy removal' server_lacks_node private-dns-default

step='three-proxies'
kc -n default annotate svc hello-web latchet.dev/node-name=web latchet.dev/replicas=3 >/dev/null
for i in 0 1 2; do wait_for 120 "proxy $i" server_has_online_node "web-$i"; done
wait_for 90 'single proxy retired' server_lacks_node hello-web-default
lab_compose exec -T node_wan "$(lab_binary latchet-server)" --json --data "$LATCHET_LAB_DATA" admin name add web.latchet.internal --node web-0 --node web-1 --node web-2 >/dev/null
apply_policy_file '{"rules":[{"src":["node:k8s-a"],"dst":["node:web-0","node:web-1","node:web-2"],"ports":["tcp:80"]}],"tests":[],"endpoints":[]}'
for i in 0 1 2; do wait_for 60 "proxy port $i" peer_has_port "web-$i" tcp:80; done
lab_compose exec -T node_a "$binary" forward add 18084 web:80 --state-dir /tmp/k8s-op-a >/dev/null
probe_replica() { lab_compose exec -T node_a curl -fsS --max-time 5 http://127.0.0.1:18084/ | grep -q 'Welcome to nginx'; }
selected_replica() {
    lab_compose exec -T node_a "$binary" status --json --state-dir /tmp/k8s-op-a |
        python3 -c 'import json,sys; print(dict(json.load(sys.stdin)["replicas"])["web:80"])'
}
before=()
for _ in {1..3}; do probe_replica; before+=("$(selected_replica)"); done
[[ $(printf '%s\n' "${before[@]}" | sort -u | wc -l) -eq 3 ]]
victim=$(kc -n latchet-system get pod -l "$web_proxy_selector" -o jsonpath='{.items[0].metadata.name}')
kc -n latchet-system delete pod "$victim" --wait=false >/dev/null
kc -n latchet-system wait --for=delete "pod/$victim" --timeout=60s >/dev/null
# No request fails meanwhile, and the replacement, which has the node name of the
# lost proxy, serves the shared name again.
after=()
for _ in {1..6}; do probe_replica; after+=("$(selected_replica)"); done
[[ $(printf '%s\n' "${after[@]}" | sort -u | wc -l) -ge 2 ]]
three_replicas_serve() {
    local used=()
    for _ in {1..3}; do probe_replica && used+=("$(selected_replica)") || return 1; done
    [[ $(printf '%s\n' "${used[@]}" | sort -u | wc -l) -eq 3 ]]
}
wait_for 60 'the replaced proxy to serve again' three_replicas_serve

# Clean deletion: remove annotation from hello-web and delete hello-lb & private-db.
step='narrow-watch-namespace'
watch_namespace() {
    helm_k3s upgrade latchet-operator /chart --namespace latchet-system --reuse-values \
        --set "watchNamespace=$1" >/dev/null
    kc -n latchet-system rollout status deployment/latchet-operator --timeout=120s >/dev/null
}
watch_namespace latchet-system
kc -n latchet-system get deployment -l "$web_proxy_selector" -o json |
    python3 -c 'import json,sys; assert len(json.load(sys.stdin)["items"]) == 3'
watch_namespace ''

step='clean-deletion'
kc -n default annotate svc hello-web latchet.dev/expose- >/dev/null
kc -n default delete svc hello-lb private-db --wait=true --timeout=120s >/dev/null

for i in 0 1 2; do
    wait_for 90 "proxy $i removed from server" server_lacks_node "web-$i"
done
web_finalized() {
    local finalizers
    finalizers=$(kc -n default get svc hello-web -o jsonpath='{.metadata.finalizers}') || return 1
    [[ "$finalizers" != *latchet.dev/finalizer* ]]
}
wait_for 90 'all web proxies removed' web_finalized
wait_for 90 'hello-lb removed from server' server_lacks_node hello-lb
wait_for 90 'private-db-default removed from server' server_lacks_node private-db-default

# Verify zero residual proxy resources in latchet-system and zero managed Endpoints in default.
step='zero-residual-check'
kc -n latchet-system get deployments,configmaps,serviceaccounts,roles,rolebindings,networkpolicies \
    -l app.kubernetes.io/managed-by=latchet-operator -o json | python3 -c '
import json, sys
items = json.load(sys.stdin).get("items", [])
assert len(items) == 0, [i["metadata"]["name"] for i in items]
'
if kc -n default get endpoints private-db >/dev/null 2>&1; then
    echo 'managed Endpoints private-db still exists after deletion' >&2
    exit 1
fi
# Only external peer k8s-a remains on the control server.
server_nodes_json | python3 -c '
import json, sys
names = [n["name"] for n in json.load(sys.stdin).get("nodes", [])]
assert names == ["k8s-a"], names
'
