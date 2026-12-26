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

* **Self-hosted server (delegated per-Service keys, recommended on unlocked networks):**
  create one delegable parent join key on the control server's local admin socket
  with the tags, maximum child lifetime, and maximum child count that the cluster
  may mint:

  ```sh
  latchet-server --data /var/lib/latchet admin key create \
    --reusable --ephemeral \
    --delegable-tags svc-web,svc-api,k8s-router \
    --delegable-max-ttl 24h \
    --delegable-max-children 64
  ```

  Store that parent key in a `Secret` mounted **only** into the operator pod
  (never into proxy pods, sidecars, or Connectors). The operator registers its
  own ephemeral control session and mints one single-use, short-lived child key
  per proxy replica and per `Connector` over the control channel, passing each
  workload's `latchet.dev/tags` (or `--delegated-default-tags`). When a Service
  or Connector is removed or rotated, the operator revokes the old child key on
  the server. Requests for tags outside the parent key's delegable scope fail
  closed and emit a Warning Event. Locked networks do not support key
  delegation; use the static shared key mode below on locked networks.

* **Self-hosted server (static shared key):** create one reusable ephemeral join
  key on the control server and store it in a Kubernetes `Secret` inside the
  operator namespace:

  ```sh
  latchet-server --data /var/lib/latchet admin key create --reusable --ephemeral --tags k8s-svc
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

### Hosted cloud

Run the first line in Bash or zsh. Paste the owner's operator token and press
Enter. Then run the remaining commands.

```sh
read -rs LATCHET_OPERATOR_TOKEN
kubectl create namespace latchet-system
printf '%s' "$LATCHET_OPERATOR_TOKEN" | kubectl -n latchet-system create secret generic latchet-operator-cloud-token \
  --from-file=LATCHET_OPERATOR_TOKEN=/dev/stdin
helm install latchet-operator oci://ghcr.io/latchet-dev/charts/latchet-operator \
  --namespace latchet-system --set clusterName=prod \
  --set cloud.enabled=true --set cloud.apiUrl=https://app.latchet.dev/api
```

### Self-hosted server (delegated per-Service keys)

After the first line, paste the delegable parent join key from above and press
Enter. Then run the remaining commands.

```sh
read -rs LATCHET_DELEGATED_JOIN_KEY
kubectl create namespace latchet-system
printf '%s' "$LATCHET_DELEGATED_JOIN_KEY" | kubectl -n latchet-system create secret generic latchet-operator-delegated-key \
  --from-file=LATCHET_JOIN=/dev/stdin
helm install latchet-operator oci://ghcr.io/latchet-dev/charts/latchet-operator \
  --namespace latchet-system \
  --set clusterName=prod \
  --set delegated.enabled=true
```

### Self-hosted server (static shared key)

After the first line, paste the reusable join key from above and press Enter.
Then run the remaining commands.

```sh
read -rs LATCHET_JOIN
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

A ready-made manifest, with a sample workload where one is needed:

```sh
kubectl apply -f https://raw.githubusercontent.com/latchet-dev/latchet/main/packaging/kubernetes/operator-examples/01-expose-service.yaml
```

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

A ready-made manifest, with a sample workload where one is needed:

```sh
kubectl apply -f https://raw.githubusercontent.com/latchet-dev/latchet/main/packaging/kubernetes/operator-examples/02-loadbalancer-service.yaml
```

Once the proxy registers and receives its network map, it mirrors its public
identity (never its private key) into a per-proxy status `ConfigMap`. The
operator writes the assigned private DNS name and Latchet IP back to
`status.loadBalancer.ingress`:

```sh
kubectl -n default get svc hello-lb -o jsonpath='{.status.loadBalancer.ingress}'
```

## 3. Reach a private Latchet node from pods in the cluster

Create a selector-less `Service` with `latchet.dev/target` set to
`<node>:<port>` (or `<node>` for 1:1 multi-port forwarding). If you manage
the Service's `Endpoints` by hand, delete them when you want the operator
to take over.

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

A ready-made manifest, with a sample workload where one is needed:

```sh
kubectl apply -f https://raw.githubusercontent.com/latchet-dev/latchet/main/packaging/kubernetes/operator-examples/03-egress-private-node.yaml
```

For egress Services, the operator:

1. Starts an isolated proxy Deployment that binds its forward listener to its
   own pod IP (`LATCHET_FORWARD_BIND` from `status.podIP`, never `0.0.0.0`).
   Low Service ports below `1024` are mapped to unprivileged container ports so
   the pod stays non-root with all Linux capabilities dropped.
2. Creates a `NetworkPolicy` allowing ingress to the proxy pod only from pods
   in the Service's namespace (and matching `latchet.dev/allow-from` labels
   when set) on the declared proxy ports.
3. Points the Service's `Endpoints` at the proxy pod once it has a network map
   and listens on every configured port. A UDP forward waits for its target
   to appear in the map before listening.

Allowed pods reach the remote private node through ordinary Kubernetes DNS
(`private-db.default.svc.cluster.local:5432`) once network policy allows
`node:private-db-default` to reach `db:5432`.

## When something does not work

The operator puts a Warning Event on the `Service` or `Connector` when its
configuration is wrong, its node name is already used, or its proxy cannot
start, for example because the join key Secret is missing or the key is
rejected:

```sh
kubectl -n default describe service hello-web
kubectl -n latchet-system describe connector cluster-router
```

## Annotations reference

| Annotation | Applies to | Meaning |
|---|---|---|
| `latchet.dev/expose` | ClusterIP, NodePort | Set `"true"` to publish the Service into the Latchet network |
| `latchet.dev/target` | Selector-less Service | Forward cluster traffic to `<node>:<port>` (or `<node>`) in the Latchet network |
| `latchet.dev/node-name` | All modes | Override the default `<service>-<namespace>` Latchet node name |
| `latchet.dev/proxy-protocol` | Expose, LoadBalancer | Set `"true"` to prepend PROXY protocol v2 headers on TCP targets |
| `latchet.dev/allow-from` | Egress (`target`) | Comma-separated `key=value` pod labels allowed by the egress `NetworkPolicy` |
| `latchet.dev/tags` | Hosted cloud or self-hosted delegated mode | Comma-separated tags requested within the operator token or delegable parent key's allowed scope (ignored in static join-secret mode) |
| `latchet.dev/replicas` | All modes | Set `"1"` to `"8"`. Each pod uses its own key. Keep the annotation at "1" to retain the shared name and replica zero when scaling down. Omit it for a standalone node. |

## Security model

* **Replica isolation:** each replica gets its own proxy Deployment, its
  own ephemeral in-memory Ed25519 key (never written to disk or Secrets), its
  own `ServiceAccount`, and a `Role` restricted by `resourceNames` to its own
  non-secret status `ConfigMap`.
* **Least-privilege operator RBAC:** self-hosted static mode needs no Secret
  access. In hosted cloud and self-hosted delegated modes, Secret management
  stays restricted to the operator's `proxyNamespace` (`latchet-system`), and
  the delegable parent key is mounted only into the operator pod. Admission can
  get only `latchet-sidecar-join` in the application namespace. The operator
  never holds `pods/exec`.
* **Default-deny ingress on expose proxies:** expose and LoadBalancer proxies
  receive a deny-all ingress `NetworkPolicy` because they only dial outbound.
* **Who can publish:** anyone who can create or annotate a Service in a watched
  namespace can publish it under any free node name. If you do not trust them
  with a name that your rules mention, write those rules for a tag instead, or
  set `watchNamespace` so the operator reads one namespace.
* **ExternalName Services cannot be published:** the proxy would connect to
  another namespace or host on behalf of whoever wrote the Service.

## Run several replicas behind one name

Set a node name and a replica count from 1 to 8 on the Service:

```yaml
metadata:
  annotations:
    latchet.dev/expose: "true"
    latchet.dev/node-name: "web"
    latchet.dev/replicas: "3"
```

The operator starts `web-0`, `web-1` and `web-2`, each with its own key.
Callers connect to `web.<suffix>`. Each new connection goes to a replica that
is online and allowed, so stopping one replica does not break new
connections. `latchet status --json` on the caller shows the last choice under
`replicas`.

The name `web` must point at the replicas:

* **Hosted cloud:** list `web` in the operator token's `operator_services`.
  New replicas take the name automatically.
* **Self-hosted server:** In delegated mode, add `latchet.dev/tags: "svc-web"`
  to the Service and bind the name to that tag. Each replica receives its own
  ephemeral child key carrying `svc-web`, and new pods keep the binding after a
  restart.

  ```sh
  latchet-server --data /var/lib/latchet admin name add web.latchet.internal --tag svc-web
  ```

  In static shared-key mode where other services share the key, replace
  `--tag svc-web` with `--node web-0 --node web-1 --node web-2`. After a pod
  restarts, run
  `latchet-server --data /var/lib/latchet admin name remove web.latchet.internal`
  before adding the node binding again. In a locked network, a signed policy
  destination `tag:svc-web` does the binding.

If a single node already uses the name `web`, the operator leaves it alone.
Stop publishing that Service first, or publish the replicas under a new name
and move callers over. To scale down to one, set `"1"` rather than removing
the annotation, so the name stays.

## Add Latchet to a Pod as a sidecar

This needs Kubernetes 1.30 or later and a self-hosted server. Choose one
application namespace. Anyone who can create Pods in it can use its join key,
so create a separate key with only the tags these Pods need:

```sh
latchet-server --data /var/lib/latchet admin key create --reusable --ephemeral --tags k8s-sidecar
```

Run the next line, paste the new key and press Enter. Then run the remaining commands.

```sh
read -rs LATCHET_SIDECAR_JOIN
printf '%s' "$LATCHET_SIDECAR_JOIN" | kubectl -n default create secret generic latchet-sidecar-join --from-file=LATCHET_JOIN=/dev/stdin
helm upgrade latchet-operator oci://ghcr.io/latchet-dev/charts/latchet-operator -n latchet-system --reuse-values --set injection.namespace=default
kubectl -n latchet-system rollout status deploy/latchet-operator
kubectl apply -f - <<'EOF'
apiVersion: v1
kind: Pod
metadata:
  name: web
  namespace: default
  annotations:
    latchet.dev/inject: "true"
    latchet.dev/publish: "80"
    latchet.dev/forward: "15432=k8s-a:15432"
spec:
  automountServiceAccountToken: false
  containers:
    - name: web
      image: nginx:1.30.7-alpine
EOF
```

New Pods with `latchet.dev/inject: "true"` get a `latchet` container:

* `latchet.dev/publish: "80"` publishes port 80 on the node `pod-<pod>-<namespace>`.
* `latchet.dev/forward: "15432=k8s-a:15432"` lets the app reach `k8s-a:15432`
  at `127.0.0.1:15432`.

Each connection still needs an allow rule in admin policy.

If the operator is down, Pods are still created, without the sidecar. When it
comes back it adds an `InjectionSkipped` event to those Pods; recreate them to
add the sidecar. Pods are also created without the sidecar, with the same
event, when the namespace has a ResourceQuota or LimitRange or the Pod sets
Pod-level resources, because the extra container could stop the Pod from
starting. Use a Service with `latchet.dev/expose` there instead.

## Offer cluster networks with a Connector

A Connector runs a router node that offers IPv4 ranges the cluster can reach,
such as the Service range, to the private network. In self-hosted delegated
mode, each Connector gets its own minted child key (using `latchet.dev/tags`
or `--delegated-default-tags`) instead of mounting the operator's Secret. In
static mode, it joins with the operator's shared join key:

```sh
helm upgrade latchet-operator oci://ghcr.io/latchet-dev/charts/latchet-operator -n latchet-system --reuse-values --set connectors.enabled=true
kubectl -n latchet-system rollout status deploy/latchet-operator
kubectl apply -f - <<'EOF'
apiVersion: latchet.dev/v1alpha1
kind: Connector
metadata:
  name: cluster-router
  namespace: latchet-system
spec:
  cidrs: ["10.43.0.0/16"]
EOF
```

The example offers `10.43.0.0/16` as the node `cluster-router`. Nothing is
reachable until an administrator approves a route. This entry in the server
policy's `routes` lets `k8s-a` reach one Service on port 80:

```json
{"name":"web","via":"node:cluster-router","targets":["10.43.1.10/32"],"ports":["tcp:80"],"src":["node:k8s-a"]}
```

The router only forwards to addresses inside its offer, even if a route
covers more. Delete the Connector to remove the router; remove its routes from
policy as well. When upgrading an existing release, apply the chart's
`crds/connectors.yaml` first.

## Uninstall

Remove what the operator runs before you remove the operator. `helm uninstall`
on its own leaves the proxies and routers running, so cluster services stay
reachable on the private network, and `kubectl delete service` hangs on the
`latchet.dev/finalizer`.

1. Delete the Connectors:

   ```sh
   kubectl -n latchet-system delete connectors.latchet.dev --all
   ```

2. Find the Services the operator manages:

   ```sh
   kubectl get services -A -o custom-columns=NAMESPACE:.metadata.namespace,NAME:.metadata.name,FINALIZERS:.metadata.finalizers | grep latchet.dev/finalizer
   ```

3. Delete each one, or keep it and stop publishing it. Remove the annotations:

   ```sh
   kubectl -n <namespace> annotate service <name> latchet.dev/expose- latchet.dev/target-
   ```

   A Service with `loadBalancerClass: latchet.dev/lb` needs another type
   instead:

   ```sh
   kubectl -n <namespace> patch service <name> -p '{"spec":{"type":"ClusterIP"}}'
   ```

4. Wait until only the operator Pod is left, then uninstall:

   ```sh
   kubectl -n latchet-system get pods
   ```

   ```sh
   helm uninstall latchet-operator -n latchet-system
   ```

Pods with an injected sidecar keep it until they are recreated. If you already
uninstalled the operator, install it again and follow the steps above.

### What stays

`helm uninstall` leaves these. Remove the ones you no longer need:

```sh
kubectl delete crd connectors.latchet.dev
kubectl -n latchet-system delete secret latchet-operator-join --ignore-not-found
kubectl -n latchet-system delete secret latchet-operator-delegated-key --ignore-not-found
kubectl -n latchet-system delete secret latchet-operator-cloud-token --ignore-not-found
kubectl -n default delete secret latchet-sidecar-join --ignore-not-found
kubectl delete namespace latchet-system
```

Deleting a Secret does not revoke the key in it, and the join keys are
reusable. Revoke them on the **Join keys** tab, or on a self-hosted server:

```sh
latchet-server --data /var/lib/latchet admin key list
latchet-server --data /var/lib/latchet admin key revoke <id>
```

Proxy nodes leave the network when their Pods stop. If one is still listed,
remove it on the **Nodes** tab, or with
`latchet-server --data /var/lib/latchet admin node remove <node-name>`.
