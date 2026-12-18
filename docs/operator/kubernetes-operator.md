# Kubernetes operator

`latchet-k8s-operator` turns standard Kubernetes `Service` objects into
isolated Latchet proxy nodes. Each replica runs its own non-root proxy
`Deployment` with its own in-memory Ed25519 identity, its own node name, and
its own Latchet IP.

Access rules still control every connection: the operator cannot edit network
policy or approve access. On a tightened or empty-policy network, an
administrator allows traffic to or from each service node with `node:<name>`
rules on the control plane.

## How credentials work

* **Self-hosted server:** create one reusable ephemeral join key on the control
  server and store it in a Kubernetes `Secret` inside the operator namespace:

  ```sh
  latchet-server admin key create --reusable --ephemeral --tags k8s-svc
  ```

  Every proxy pod mounts that `Secret` read-only and joins with the fixed tags
  of that key. Distinguish services in policy by `node:<name>`. Join-key
  creation stays on the server's local admin socket.

* **Hosted cloud:** set the API base URL to `https://<host>/api`. An owner
  issues a `keys:create` token for one network with `key_ephemeral_only: true`,
  `operator_namespace` set to the Service namespace and `operator_services`
  listing the shared labels. Set `key_allowed_tags` to the tags that Services
  can request with `latchet.dev/tags`. The operator mints a separate join key
  for each replica.

## Install with Helm

Create the namespace and join-key `Secret` from standard input, then install
the chart:

```sh
kubectl create namespace latchet-system
printf '%s' "$LATCHET_JOIN" | kubectl -n latchet-system create secret generic latchet-operator-join \
  --from-file=LATCHET_JOIN=/dev/stdin
helm install latchet-operator oci://ghcr.io/latchet-dev/charts/latchet-operator \
  --namespace latchet-system \
  --set clusterName=prod
```

Pin a release with `--version <version>`. Set `--set watchNamespace=<ns>` to
limit RBAC to a single namespace instead of a cluster-wide `Service` watch.

## 1. Publish a Service with an annotation

Add `latchet.dev/expose: "true"` to any `ClusterIP` or `NodePort` Service. By
default the node name is `<service>-<namespace>`; override it with
`latchet.dev/node-name`.

```yaml
apiVersion: v1
kind: Service
metadata:
  name: hello-web
  namespace: default
  annotations:
    latchet.dev/expose: "true"
spec:
  type: ClusterIP
  selector:
    app: hello-web
  ports:
    - name: http
      port: 80
      targetPort: 80
      protocol: TCP
```

Ready-to-apply manifest: `packaging/kubernetes/operator-examples/01-expose-service.yaml`.

Deleting the Service or removing the annotation stops the proxy pod. Because
the proxy runs with `--ephemeral` and a reusable ephemeral join key, it sends
`logout` on termination and the control plane removes the node immediately. The
operator keeps `latchet.dev/finalizer` on the Service until the proxy pod exits
so no stale node remains in the network.

## 2. Publish a Service as a LoadBalancer

Set `type: LoadBalancer` and `loadBalancerClass: latchet.dev/lb`. Services with
any other `loadBalancerClass` (or none) are ignored.

```yaml
apiVersion: v1
kind: Service
metadata:
  name: hello-lb
  namespace: default
  annotations:
    latchet.dev/node-name: "hello-lb"
spec:
  type: LoadBalancer
  loadBalancerClass: latchet.dev/lb
  selector:
    app: hello-lb
  ports:
    - name: http
      port: 80
      targetPort: 80
      protocol: TCP
```

Ready-to-apply manifest: `packaging/kubernetes/operator-examples/02-loadbalancer-service.yaml`.

Once the proxy registers and receives its network map, it mirrors its public
identity (never its private key) into a per-proxy status `ConfigMap`. The
operator writes the assigned private DNS name and Latchet IP back to
`status.loadBalancer.ingress`:

```sh
kubectl -n default get svc hello-lb -o jsonpath='{.status.loadBalancer.ingress}'
```

## 3. Reach a private Latchet node from pods in the cluster

Create a selector-less `Service` with `latchet.dev/target` set to
`<node>:<port>` (or `<node>` for 1:1 multi-port forwarding). Omit
`spec.selector` so the operator manages the Service's `Endpoints`.

```yaml
apiVersion: v1
kind: Service
metadata:
  name: private-db
  namespace: default
  annotations:
    latchet.dev/target: "db:5432"
    latchet.dev/allow-from: "app=backend"
spec:
  type: ClusterIP
  ports:
    - name: postgres
      port: 5432
      protocol: TCP
```

Ready-to-apply manifest: `packaging/kubernetes/operator-examples/03-egress-private-node.yaml`.

For egress Services, the operator:

1. Starts an isolated proxy Deployment that binds its forward listener to its
   own pod IP (`LATCHET_FORWARD_BIND` from `status.podIP`, never `0.0.0.0`).
   Low Service ports below `1024` are mapped to unprivileged container ports so
   the pod stays non-root with all Linux capabilities dropped.
2. Creates a `NetworkPolicy` allowing ingress to the proxy pod only from pods
   in the Service's namespace (and matching `latchet.dev/allow-from` labels
   when set) on the declared proxy ports.
3. Keeps the Service's `Endpoints` pointed at the ready egress proxy pod IP.

Allowed pods reach the remote private node through ordinary Kubernetes DNS
(`private-db.default.svc.cluster.local:5432`) once network policy allows
`node:private-db-default` to reach `db:5432`.

## Annotations reference

| Annotation | Applies to | Meaning |
|---|---|---|
| `latchet.dev/expose` | ClusterIP, NodePort | Set `"true"` to publish the Service into the Latchet network |
| `latchet.dev/target` | Selector-less Service | Forward cluster traffic to `<node>:<port>` (or `<node>`) in the Latchet network |
| `latchet.dev/node-name` | All modes | Override the default `<service>-<namespace>` Latchet node name |
| `latchet.dev/proxy-protocol` | Expose, LoadBalancer | Set `"true"` to prepend PROXY protocol v2 headers on TCP targets |
| `latchet.dev/allow-from` | Egress (`target`) | Comma-separated `key=value` pod labels allowed by the egress `NetworkPolicy` |
| `latchet.dev/tags` | Hosted cloud mode | Comma-separated tags requested within the operator token's allowed scope (ignored in static join-secret mode) |
| `latchet.dev/replicas` | All modes | Set `"1"` to `"8"`. Each pod uses its own key. Keep the annotation at "1" to retain the shared name and replica zero when scaling down. Omit it for a standalone node. |

## Security model

* **Replica isolation:** each replica gets its own proxy Deployment, its
  own ephemeral in-memory Ed25519 key (never written to disk or Secrets), its
  own `ServiceAccount`, and a `Role` restricted by `resourceNames` to its own
  non-secret status `ConfigMap`.
* **Least-privilege operator RBAC:** in self-hosted mode the operator needs no
  `Secret` permissions at all and never holds `pods/exec`.
* **Default-deny ingress on expose proxies:** expose and LoadBalancer proxies
  receive a deny-all ingress `NetworkPolicy` because they only dial outbound.

## Publish three replicas

If a standalone node already owns `web`, the operator keeps that proxy.
To reuse the name, stop publishing the Service and wait for the old node
to leave. Reserve `web` on the hosted operator token or bind a dedicated
tag on a self-hosted server, then publish with replicas. This interrupts
traffic. For a staged migration, publish a second Service under a different
name and verify a caller can connect before retiring the original.

Set `latchet.dev/replicas: "3"` and `latchet.dev/node-name: "web"`. Wait for
`web-0`, `web-1` and `web-2` to join. On a self-hosted server, bind
`web.latchet.internal` with `latchet-server admin name add web.latchet.internal --node web-0 --node web-1 --node web-2`.
Use your network suffix. An explicit key binding must be updated after a pod
gets a new identity. For automatic replacement, give only those proxies a
dedicated join key tagged `svc-web` and bind the name with `--tag svc-web`.
Never use a tag shared with other services. In a locked network, a signed
policy destination `tag:svc-web` defines the name `web` from verified tags.
Allow the caller only the service port. LoadBalancer status lists the shared
hostname. Use `latchet status --json` on the caller to see the last replica
chosen for each destination in `replicas`.
