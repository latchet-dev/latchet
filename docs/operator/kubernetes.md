# Run a Latchet node in Kubernetes

Run a Latchet node in your cluster without root privileges, a virtual network
device, or `NET_ADMIN`. Configure it through Helm values or a `ConfigMap`.

To publish multiple Kubernetes `Service` resources automatically (annotation
expose, `LoadBalancer` with `loadBalancerClass: latchet.dev/lb`, or cluster
egress to private Latchet nodes), see the
[Kubernetes operator](kubernetes-operator.md).

Create a join key on the **Join keys** tab of your network at
<https://app.latchet.dev> and export it as `LATCHET_JOIN` before running the
commands below.

## Choose a setup

Pick the setup that matches what needs to reach what:

- **Publish a cluster service to other nodes:** deploy the chart or manifest below and list each service under `config.expose` in `values.yaml` (or `expose <port> --target <svc>.<ns>.svc.cluster.local:<port>` in the `latchet-config` `ConfigMap`).
- **Let pods reach other private nodes:** run Latchet as a sidecar container in the same pod with `forward <port> <node>:<port>` (`LATCHET_FORWARD`) on `127.0.0.1`, or embed the SDK in the application image.
- **Route a cluster or VPC subnet:** set `config.router: true` in `values.yaml` (or `router on` in `latchet-config`) so the node forwards traffic for policy-allowed routes.
- **Both:** declare `expose` together with `forward` (in a sidecar) or `router` in the same configuration.

## Install with Helm (recommended)

```sh
helm install latchet oci://ghcr.io/latchet-dev/charts/latchet \
  --namespace latchet --create-namespace
printf '%s' "$LATCHET_JOIN" | kubectl -n latchet create secret generic latchet-join \
  --from-file=LATCHET_JOIN=/dev/stdin
```

Add `--version <version>` to pin a chart release. Reading `LATCHET_JOIN` from
standard input keeps the key out of shell history and process arguments.

To declare exposed services or the router role, put them in `values.yaml` and
apply it with `-f`:

```yaml
config:
  router: true
  expose:
    - "8080 --target web.shop.svc.cluster.local:80"
```

```sh
helm upgrade --install latchet oci://ghcr.io/latchet-dev/charts/latchet \
  --namespace latchet --create-namespace -f values.yaml
```

## Install with the standalone manifest

```sh
kubectl apply -f https://get.latchet.dev/k8s.yaml
printf '%s' "$LATCHET_JOIN" | kubectl -n latchet create secret generic latchet-join \
  --from-file=LATCHET_JOIN=/dev/stdin
```

The pod starts at once. Until the `latchet-join` Secret exists, it logs what is
missing (`kubectl -n latchet logs latchet-0`) and waits. A minute or two after
you create the Secret, the node joins.

The node keeps its identity in the `100 Mi` volume. If the pod is deleted or
moved, it comes back as the same node, and the `latchet-join` Secret can be
deleted after first registration.

For an air-gapped cluster or a private registry mirror, override
`image.repository` / `image.tag` in Helm values (or the `image:` field in
`k8s.yaml`).

## Expose services and router role

Edit the `latchet-config` `ConfigMap` (or run `helm upgrade`) to declare exposed
cluster services, local forwards, or router consent:

```yaml
apiVersion: v1
kind: ConfigMap
metadata:
  name: latchet-config
  namespace: latchet
data:
  node.conf: |
    expose 8080 --target web.shop.svc.cluster.local:80
    expose 5353 --udp --target 10.43.0.10:53
    router on
```

`--target` accepts a Kubernetes Service DNS name and port. The node resolves the
name on every new TCP connection so Service IP changes keep working.

Editing the `ConfigMap` takes effect automatically without restarting the pod;
syntax errors are logged and ignored while active ports stay up.

Other nodes reach an exposed port at `<node-name>.<suffix>:8080` once the
network policy allows them.

## Optional: store state in a Kubernetes Secret (Deployment mode)

If your cluster has no `StorageClass` or you prefer a `Deployment` without a
PVC, set `state.mode=secret`:

```sh
helm install latchet oci://ghcr.io/latchet-dev/charts/latchet \
  --namespace latchet --create-namespace \
  --set state.mode=secret
```

In Secret mode:

* The workload is a `Deployment` (`strategy: Recreate`) with an in-memory
  `emptyDir` for `/var/lib/latchet`.
* The chart creates a `Secret` (`latchet-state`) and a `Role` scoped via
  `resourceNames: [latchet-state]` with verbs `[get, patch]`.
* On pod restart or rescheduling, the new pod pulls its identity (`node.key`,
  `state.json`, `node-config.json`) from that Secret and rejoins as the same
  node.

## Readiness and liveness

* **Liveness** (`latchet --state-dir /var/lib/latchet/node status --live`):
  exits `0` while the daemon responds and is not failed or stopped (including
  while waiting for the initial `latchet-join` Secret).
* **Readiness** (`latchet --state-dir /var/lib/latchet/node status --ready`):
  exits `0` only after the node has joined the network and has received its view of it.

Check status with `kubectl`:

```sh
kubectl -n latchet get pods
kubectl -n latchet logs -l app.kubernetes.io/name=latchet
```

## Uninstall

`helm uninstall` stops the node but keeps its identity: the volume claim
`state-latchet-0`, or the Secret `latchet-state` in Secret mode. Installing
again reuses it and comes back as the same node. The join key Secret and the
namespace stay too. To remove everything:

```sh
helm uninstall latchet -n latchet
kubectl -n latchet delete pvc state-latchet-0 --ignore-not-found
kubectl -n latchet delete secret latchet-join latchet-state --ignore-not-found
kubectl delete namespace latchet
```

If you installed the standalone manifest, this one command removes it all,
**including the namespace, the volume with the node identity and every Secret
in the namespace**:

```sh
kubectl delete -f https://get.latchet.dev/k8s.yaml
```

The server still lists the node. Remove it on the **Nodes** tab, and revoke
a reusable join key on the **Join keys** tab.

## Self-hosted

On your own server, create and revoke the key and remove the node with:

```sh
latchet-server --data /var/lib/latchet admin key create
latchet-server --data /var/lib/latchet admin key revoke <id>
latchet-server --data /var/lib/latchet admin node remove <node-name>
```
