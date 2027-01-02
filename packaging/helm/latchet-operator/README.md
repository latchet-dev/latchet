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
  --version 0.2.9 --namespace latchet-system
```

## Key values

| Value | Default | Description |
|---|---|---|
| `image.repository` | `ghcr.io/latchet-dev/latchet-operator` | Operator image repository |
| `image.tag` | `Chart.appVersion` (`0.2.9`) | Operator image tag |
| `proxyImage.repository` | `ghcr.io/latchet-dev/latchet` | Proxy node image repository |
| `proxyImage.tag` | `Chart.appVersion` (`0.2.9`) | Proxy node image tag |
| `clusterName` | `default` | Cluster name reported in proxy hostnames (`k8s-svc:<cluster>/<ns>/<svc>`). Must be unique among the clusters on one network, or they remove each other's nodes. `default` is refused when `cloud.enabled` is true with `injection.namespace` or `connectors.enabled`. |
| `watchNamespace` | `""` | Empty watches all namespaces; set one namespace to restrict RBAC to a `Role` |
| `joinSecret.name` | `latchet-operator-join` | Pre-created Secret holding the reusable ephemeral join key |
| `joinSecret.key` | `LATCHET_JOIN` | Secret key name holding the join token |
| `manageNetworkPolicies` | `true` | Create a per-proxy `NetworkPolicy` |
| `cloud.enabled` | `false` | Use an operator token instead of the join Secret. Works for Services, Connectors (with `operator_connectors: ["cluster-router"]`), and sidecars (with `operator_allow_sidecars`). The operator token itself expires and must be rotated in `cloud.tokenSecretName` before expiry. |
| `injection.namespace` | `""` | Enable Pod admission in one trusted application namespace (Kubernetes 1.30+). Pre-create `latchet-sidecar-join` in static mode, or let cloud mode auto-rotate it. Access rules for injected sidecars must select tags, not node names. |
| `injection.rotateSeconds` | `86400` | Replace the in-memory serving key and certificate every 30 to 604800 seconds. |
| `injection.tags` | `[]` | Tags requested for the auto-rotated sidecar join key in cloud mode (must be allowed by the operator token). |
| `connectors.enabled` | `false` | Reconcile Connectors in the release namespace (uses the join Secret in static mode, or per-Connector minted Secrets in cloud mode). |

Both features work with either a join Secret or an operator token. Injection grants get on ServiceAccounts and get (plus create and patch when `cloud.enabled` is true) on the single named Secret `latchet-sidecar-join`, list on Pods, ResourceQuotas and LimitRanges, and
Event create in the application namespace and patch on the release's named
MutatingWebhookConfiguration. Kubernetes cannot restrict patch to the CA field.
The Pod ServiceAccount must permit the sidecar Secret. Admission skips namespaces with ResourceQuotas or LimitRanges. Connectors add list on Connectors and create on Events in the release namespace. Restrict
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
