# Kubernetes operator

`latchet-k8s-operator` turns standard Kubernetes `Service` objects into
isolated Latchet proxy nodes. Each managed Service runs its own non-root proxy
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

* **Hosted cloud (scoped operator token):** the operator defines the
  `CredentialProvider` HTTP JSON interface (`POST /v1/operator/join-keys` and
  `DELETE /v1/operator/join-keys/{key_id}`) for a scoped API token restricted
  to one network and an allowed tag set, with no policy-edit permission.
  Services can request a subset of those tags with `latchet.dev/tags`. The
  hosted control-plane endpoint is shipped separately.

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
| `latchet.dev/replicas` | All modes | Must be `"1"`; higher values are refused until [Multi-replica services](../spec/multi-replica-services.md) is implemented |

## Security model

* **Per-Service isolation:** each Service gets its own proxy Deployment, its
  own ephemeral in-memory Ed25519 key (never written to disk or Secrets), its
  own `ServiceAccount`, and a `Role` restricted by `resourceNames` to its own
  non-secret status `ConfigMap`.
* **Least-privilege operator RBAC:** self-hosted Service and Connector management
  needs no Secret access. Admission can get only `latchet-sidecar-join` in
  the application namespace. The operator never holds `pods/exec`.
* **Default-deny ingress on expose proxies:** expose and LoadBalancer proxies
  receive a deny-all ingress `NetworkPolicy` because they only dial outbound.

## Inject a sidecar

On Kubernetes 1.30 or later, choose one trusted application namespace.
Anyone who can create Pods there can use its join key. Create a separate
reusable ephemeral key with minimal tags on the self-hosted server. Put it
in `LATCHET_SIDECAR_JOIN` and create the Secret before enabling admission.

```sh
printf '%s' "$LATCHET_SIDECAR_JOIN" | kubectl -n default create secret generic latchet-sidecar-join --from-file=LATCHET_JOIN=/dev/stdin
helm upgrade latchet-operator packaging/helm/latchet-operator -n latchet-system --reset-then-reuse-values --set injection.namespace=default --set connectors.enabled=true
kubectl apply -f packaging/kubernetes/operator-examples/04-sidecar.yaml
```

Only new Pods with `latchet.dev/inject: "true"` get a sidecar. Use long-running
Linux Pods with isolated networking and process namespaces. The example
publishes TCP port 80 on `pod-web-default` and forwards loopback port 15432 to
`k8s-a:15432`. Set `latchet.dev/publish` to comma-separated ports and
`latchet.dev/forward` to comma-separated `local=node:port` entries. Allow
each connection in admin policy. Reserve the container name `latchet` and
volume name `latchet-state`. The sidecar references only the local Secret.
Admission skips injection if its key is missing or the namespace has a
ResourceQuota or LimitRange. Kubernetes checks quotas
after mutation, when a sidecar could prevent the application from starting.
Pods with a Pod-level resource budget also skip injection. Use a separate
Service proxy in these cases. The sidecar requests 25m CPU and 32Mi memory
with a 256Mi memory limit, independently of Helm proxy resource overrides.

The operator generates a fresh TLS key in memory on startup and rotates it
daily. Admission fails open after at most two seconds of webhook waiting.
Check Pod events for `InjectionSkipped` after recovery. Fix the annotations
or webhook and recreate the Pod. A missed Pod already deleted before the
operator sees it cannot receive an event.

## Offer a network through a Connector

Apply `packaging/kubernetes/operator-examples/05-connector.yaml` in the
operator namespace. For an existing release, apply the chart's
`crds/connectors.yaml` before upgrading. Set `spec.cidrs` to your IPv4 Pod,
Service or reachable external networks. The example offers the k3s Service
range. The isolated router joins as `cluster-router`. It accepts only IP
destinations inside its offer, even when policy covers a wider network.

An administrator can add this entry to the server policy's `routes` array
to let one source reach one Service. Replace the example IP with its ClusterIP.

```json
{"name":"web","via":"node:cluster-router","targets":["10.43.1.10/32"],"ports":["tcp:80"],"src":["node:k8s-a"]}
```

If the operator cannot apply its ingress policy, it scales the router to zero.
Delete the Connector to remove its Deployment and ingress-deny NetworkPolicy.
Delete the application Pod to stop its sidecar. Both log out on graceful exit.
Remove unused routes in admin policy. These features use self-hosted keys.
Hosted operation needs scoped ephemeral key issuance for each router and Pod.
