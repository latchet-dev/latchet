# Kubernetes operator

`latchet-k8s-operator` turns standard Kubernetes `Service` objects into
isolated Latchet proxy nodes. Each replica runs its own non-root proxy
`Deployment` with its own in-memory Ed25519 identity, its own node name, and
its own Latchet IP.

Access rules still control every connection: the operator cannot edit network
policy or approve access. On a tightened or empty-policy network, an
administrator allows traffic to or from each service node with `node:<name>`
rules on the **Access** tab.

## How credentials work

The operator joins its nodes with a credential from your network at
<https://app.latchet.dev>. Choose one:

| | Join key | Operator token |
|---|---|---|
| Create it | **Join keys** tab, **New key** | **API tokens**, **New token** (organization owner) |
| Works for | Services, [sidecars](#add-latchet-to-a-pod-as-a-sidecar) and [Connectors](#offer-cluster-networks-with-a-connector) | Services, [sidecars](#add-latchet-to-a-pod-as-a-sidecar) and [Connectors](#offer-cluster-networks-with-a-connector) |
| Tags | The same tags for every node | Each Service requests its own with `latchet.dev/tags`; sidecars request `injection.tags` |
| Lifetime | Up to 90 days. Put a new key in the Secret before then, or restarted Pods cannot join. | Mints and renews short-lived keys per Service replica, Connector, and sidecar namespace. The operator token itself expires and must be rotated in its Secret before expiry, or the operator cannot mint or renew keys. |

For a join key, open **Advanced: node lifetime and options** and turn on
**Ephemeral nodes only**. Set **Uses** to **Unlimited**, **Key expiry** to
**90 days** and **Tags** to `k8s-svc`. Tell services apart in access rules by
`node:<name>`.

For an operator token, choose **New token**, then the **Kubernetes Operator**
preset. Enter the namespace of the Services (and sidecar-injected Pods), the
tags they can request, and the names that replicas share. The panel then shows
the install commands with the token filled in. Through the API, it is a
`keys:create` token for one network with `key_ephemeral_only: true`,
`operator_namespace`, `key_allowed_tags`, and `operator_services`. To use the
same operator token for Connectors or Pod sidecars, explicitly opt in by setting
`operator_connectors: ["cluster-router"]` (listing the approved Connector names)
or `operator_allow_sidecars: true` when creating or rotating the token;
Service-only tokens deny Connector and sidecar minting by default. The operator
token itself expires: rotate it and update
`latchet-operator-cloud-token` before it expires. The operator re-reads the
mounted token file on each request, so updating the Secret does not require
restarting the operator. Rotating the token in the panel or API transfers its
active keys, so running app Pods stay connected. The operator then restarts its
proxies and routers on new keys: replicas behind one name restart one at a
time, while a Service with a single proxy, or a Connector, is unreachable until
its new Pod has joined. A new proxy image rolls out the same way. If the old token was revoked or replaced instead of rotated (or a
sidecar join key was revoked), recreate running app Pods after
`latchet-sidecar-join` is updated so they pick up the new key.

## Install with Helm

Set `clusterName` to a name that no other cluster on the same network uses, with
a join key or an operator token. Two clusters with the same name that publish a
Service or Connector of the same name keep removing each other's node.

### With a join key

Run the first line in Bash or zsh. Paste the join key and press Enter. Then run
the remaining commands.

```sh
read -rs LATCHET_JOIN
kubectl create namespace latchet-system
printf '%s' "$LATCHET_JOIN" | kubectl -n latchet-system create secret generic latchet-operator-join \
  --from-file=LATCHET_JOIN=/dev/stdin
helm install latchet-operator oci://ghcr.io/latchet-dev/charts/latchet-operator \
  --namespace latchet-system \
  --set clusterName=prod
```

### With an operator token

After the first line, paste the operator token and press Enter. Then run the
remaining commands.

```sh
read -rs LATCHET_OPERATOR_TOKEN
kubectl create namespace latchet-system
printf '%s' "$LATCHET_OPERATOR_TOKEN" | kubectl -n latchet-system create secret generic latchet-operator-cloud-token \
  --from-file=LATCHET_OPERATOR_TOKEN=/dev/stdin
helm install latchet-operator oci://ghcr.io/latchet-dev/charts/latchet-operator \
  --namespace latchet-system --set clusterName=prod \
  --set cloud.enabled=true --set cloud.apiUrl=https://app.latchet.dev/api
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
| `latchet.dev/tags` | With an operator token | Comma-separated tags, within the scope of the token. Ignored with a join key. |
| `latchet.dev/replicas` | All modes | Set `"1"` to `"8"`. Each pod uses its own key. Keep the annotation at "1" to retain the shared name and replica zero when scaling down. Omit it for a standalone node. |

## Security model

* **Replica isolation:** each replica gets its own proxy Deployment, its
  own ephemeral in-memory Ed25519 key (never written to disk or Secrets), its
  own `ServiceAccount`, and a `Role` restricted by `resourceNames` to its own
  non-secret status `ConfigMap`.
* **Least-privilege operator RBAC:** with a join key, Service and Connector management
  needs no Secret access and admission can only `get` `latchet-sidecar-join` in
  the application namespace. With an operator token, Secret writes in the
  application namespace remain restricted by `resourceNames` to
  `latchet-sidecar-join`. The operator never holds `pods/exec`.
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

* **With an operator token:** list `web` in its `operator_services`. New replicas
  take the name automatically.
* **With a join key:** open the **DNS** tab and add the custom name
  `web.<suffix>`. If only these replicas carry the tag `svc-web`, set it under
  **Target tags**, and new Pods keep the name after a restart. If other services
  share the key, set **Target nodes** to `web-0, web-1, web-2` instead, and set
  them again after a Pod restarts. In a locked network, a signed policy
  destination `tag:svc-web` does the binding.

If a single node already uses the name `web`, the operator leaves it alone.
Stop publishing that Service first, or publish the replicas under a new name
and move callers over. To scale down to one, set `"1"` rather than removing
the annotation, so the name stays.

## Add Latchet to a Pod as a sidecar

This needs Kubernetes 1.30 or later. Choose one application namespace. Anyone
who can create Pods in it can use its join key.

* **With an operator token:** create the token with `operator_namespace` set to
  the application namespace, `operator_allow_sidecars: true`, and the sidecar
  tags listed in `key_allowed_tags`. Set an explicit, unique `clusterName`
  (other than `default`) and upgrade the chart with
  `--set clusterName=<cluster-name> --set injection.namespace=<ns> --set 'injection.tags={k8s-sidecar}'`
  so two clusters on one network do not renew each other's sidecar key and
  access rules can target injected sidecars by tag. The operator automatically
  mints and rotates `latchet-sidecar-join` in that namespace and revokes
  superseded keys; rotate the operator token itself in
  `latchet-operator-cloud-token` before it expires. If the key leaks, revoke it
  on the **Join keys** tab and then delete `latchet-sidecar-join`: the operator
  makes a new one. Deleting the Secret also makes the operator revoke the old
  key once it has the new one.
* **With a join key:** create a separate key, made like the first one, with only
  the tags these Pods need, such as `k8s-sidecar`, and store it in
  `latchet-sidecar-join` before enabling `injection.namespace`:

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

Each connection still needs an access rule. Access rules for injected sidecars
must select tags (such as `tag:k8s-sidecar`), not node names: a sidecar Pod
gets a new identity on every restart, so a rule tied to its node name does not
follow it.

To take a Pod off the network, delete the Pod. If you only remove its node in the
panel, the sidecar joins again within seconds. To keep every Pod in the namespace
from joining, revoke the sidecar key on the **Join keys** tab. With an operator
token, turn off injection first, or the operator makes a new key at the next
renewal.

If the operator is down, Pods are still created, without the sidecar. When it
comes back it adds an `InjectionSkipped` event to those Pods; recreate them to
add the sidecar. If the join key in `latchet-sidecar-join` is refused (for
example because it was revoked or the operator token was replaced), the
operator records a `SidecarKeyRefused` Warning event on the Pod (and a
`SidecarKeyError` event on the namespace if rotation fails) explaining what
happened and how to fix it. Pods are also created without the sidecar, with the same
event, when the namespace has a ResourceQuota or LimitRange or the Pod sets
Pod-level resources, because the extra container could stop the Pod from
starting. Use a Service with `latchet.dev/expose` there instead.

## Offer cluster networks with a Connector

A Connector runs a router node that offers IPv4 ranges the cluster can reach,
such as the Service range, to the private network. It works with either a
[join key](#with-a-join-key) or an [operator token](#with-an-operator-token)
created with `operator_connectors: ["cluster-router"]` (which mints, renews, and
revokes a dedicated ephemeral Secret per approved Connector; set an explicit
`clusterName` other than `default` when installing in token mode):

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
reachable until an administrator approves a route. This entry in the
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
kubectl -n latchet-system delete secret latchet-operator-cloud-token --ignore-not-found
kubectl -n default delete secret latchet-sidecar-join --ignore-not-found
kubectl delete namespace latchet-system
```

Deleting a Secret does not revoke the key in it, and the join keys are
reusable. Revoke them on the **Join keys** tab.

Proxy nodes leave the network when their Pods stop. If one is still listed,
remove it on the **Nodes** tab.

## Self-hosted

On your own server, install the operator [with a join key](#with-a-join-key).
Create the keys on the server, and use these commands in place of the panel:

```sh
latchet-server --data /var/lib/latchet admin key create --reusable --ephemeral --tags k8s-svc
latchet-server --data /var/lib/latchet admin name add web.latchet.internal --tag svc-web
latchet-server --data /var/lib/latchet admin key list
latchet-server --data /var/lib/latchet admin key revoke <id>
latchet-server --data /var/lib/latchet admin node remove <node-name>
```

Use `--node web-0 --node web-1 --node web-2` in place of `--tag svc-web` to bind
a name to nodes. To bind it again after a Pod restarts, first run
`admin name remove web.latchet.internal`.
