# Latchet Kubernetes Operator Helm Chart

Installs `latchet-k8s-operator` as a non-root `Deployment` that turns annotated
and `LoadBalancer` Kubernetes `Service` resources into isolated Latchet proxy
nodes.

## Install

Create a join key for your network at <https://app.latchet.dev>: on the
**Join keys** tab, turn on **Ephemeral nodes only**, set **Uses** to
**Unlimited** and **Tags** to `k8s-svc`. The operator guide also covers operator
tokens.

Store that key in a Secret in the operator namespace and install the chart:

```sh
kubectl create namespace latchet-system
printf '%s' "$LATCHET_JOIN" | kubectl -n latchet-system create secret generic latchet-operator-join \
  --from-file=LATCHET_JOIN=/dev/stdin
helm install latchet-operator oci://ghcr.io/latchet-dev/charts/latchet-operator \
  --version 0.2.8 --namespace latchet-system
```

## Key values

| Value | Default | Description |
|---|---|---|
| `image.repository` | `ghcr.io/latchet-dev/latchet-operator` | Operator image repository |
| `image.tag` | `Chart.appVersion` (`0.2.8`) | Operator image tag |
| `proxyImage.repository` | `ghcr.io/latchet-dev/latchet` | Proxy node image repository |
| `proxyImage.tag` | `Chart.appVersion` (`0.2.8`) | Proxy node image tag |
| `clusterName` | `default` | Cluster name reported in proxy hostnames (`k8s-svc:<cluster>/<ns>/<svc>`) |
| `watchNamespace` | `""` | Empty watches all namespaces; set one namespace to restrict RBAC to a `Role` |
| `joinSecret.name` | `latchet-operator-join` | Pre-created Secret holding the reusable ephemeral join key |
| `joinSecret.key` | `LATCHET_JOIN` | Secret key name holding the join token |
| `manageNetworkPolicies` | `true` | Create a per-proxy `NetworkPolicy` and an operator pod `NetworkPolicy` |
| `cloud.enabled` | `false` | Use an operator token instead of the join Secret. Services only. |
| `injection.namespace` | `""` | Enable Pod admission in one trusted application namespace (Kubernetes 1.30+). Pre-create `latchet-sidecar-join` there. |
| `injection.rotateSeconds` | `86400` | Replace the in-memory serving key, certificate, and webhook path token every 30 to 604800 seconds. |
| `injection.clientCaSecret.name` | `""` | Optional Secret in the operator namespace holding a PEM CA bundle to require `kube-apiserver` client certificates (mTLS). |
| `injection.clientCaSecret.key` | `ca.crt` | Secret key holding the client CA PEM bundle. |
| `injection.networkPolicy.enabled` | `true` | Render the operator pod `NetworkPolicy` allowing TCP port 8443 ingress when injection is enabled. |
| `injection.networkPolicy.cidrs` | `[]` | Optional control-plane CIDRs allowed to reach port 8443 on the operator pod. |
| `injection.networkPolicy.namespaceSelector` | `{}` | Optional namespace selector for peers allowed to reach port 8443 on the operator pod. |
| `injection.networkPolicy.podSelector` | `{}` | Optional pod selector for peers allowed to reach port 8443 on the operator pod. |
| `connectors.enabled` | `false` | Reconcile Connectors in the release namespace using the static join Secret. |

Both features need the join Secret, not an operator token. Injection grants get on ServiceAccounts and the named sidecar Secret, list on Pods, ResourceQuotas and LimitRanges, and
Event create in the application namespace and patch on the release's named
MutatingWebhookConfiguration. Kubernetes cannot restrict patch to the CA field.
On each rotation the operator patches both `caBundle` and the webhook path to `/inject/<token>`. When optional mTLS (`injection.clientCaSecret.name`) is off, any principal that already holds cluster-wide read RBAC on `MutatingWebhookConfiguration` can read the active path token. For hardened clusters, configure `injection.clientCaSecret.name` to enforce mTLS and set `injection.networkPolicy.cidrs` or selectors to restrict port 8443 ingress to the control plane.
The Pod ServiceAccount must permit the sidecar Secret. Admission skips namespaces with ResourceQuotas or LimitRanges. Connectors add only list on Connectors in the release namespace. Restrict
Connector writes to network operators. Helm installs the CRD on first install.
For upgrades apply `crds/connectors.yaml` first. Before uninstalling, delete
Connectors and stop publishing Services, as the operator guide describes. Helm
retains the CRD.

`proxyResources` configures standalone proxies and routers. Admission skips
Pods with Pod-level resources and uses fixed sidecar requests of 25m CPU
and 32Mi memory with a 256Mi memory limit.

Use a proxy image from the same release as the operator. A CLI without
`--router-cidrs` rejects the Connector command at startup.

See the [operator guide](../../../docs/operator/kubernetes-operator.md).
