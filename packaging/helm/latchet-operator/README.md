# Latchet Kubernetes Operator Helm Chart

Installs `latchet-k8s-operator` as a non-root `Deployment` that turns annotated
and `LoadBalancer` Kubernetes `Service` resources into isolated Latchet proxy
nodes.

## Install (self-hosted server)

Create a reusable ephemeral join key on the control server:

```sh
latchet-server admin key create --reusable --ephemeral --tags k8s-svc
```

Store that key in a Secret in the operator namespace and install the chart:

```sh
kubectl create namespace latchet-system
printf '%s' "$LATCHET_JOIN" | kubectl -n latchet-system create secret generic latchet-operator-join \
  --from-file=LATCHET_JOIN=/dev/stdin
helm install latchet-operator oci://ghcr.io/latchet-dev/charts/latchet-operator \
  --version 0.2.0 --namespace latchet-system
```

## Key values

| Value | Default | Description |
|---|---|---|
| `image.repository` | `ghcr.io/latchet-dev/latchet-operator` | Operator image repository |
| `image.tag` | `Chart.appVersion` (`0.2.0`) | Operator image tag |
| `proxyImage.repository` | `ghcr.io/latchet-dev/latchet` | Proxy node image repository |
| `proxyImage.tag` | `Chart.appVersion` (`0.2.0`) | Proxy node image tag |
| `clusterName` | `default` | Cluster name reported in proxy hostnames (`k8s-svc:<cluster>/<ns>/<svc>`) |
| `watchNamespace` | `""` | Empty watches all namespaces; set one namespace to restrict RBAC to a `Role` |
| `joinSecret.name` | `latchet-operator-join` | Pre-created Secret holding the reusable ephemeral join key |
| `joinSecret.key` | `LATCHET_JOIN` | Secret key name holding the join token |
| `manageNetworkPolicies` | `true` | Create a per-proxy `NetworkPolicy` |
| `cloud.enabled` | `false` | Use hosted-cloud scoped operator token mode (cloud endpoint implemented separately) |
