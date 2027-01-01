# latchet-k8s-operator

Kubernetes operator for Latchet. It watches Kubernetes `Service` resources and
reconciles isolated, non-root Latchet proxy Deployments for three workflows:

1. **Annotation expose (`latchet.dev/expose: "true"`)**: publishes a cluster
   `Service` into the Latchet private network as its own node.
2. **LoadBalancer (`type: LoadBalancer`, `loadBalancerClass: latchet.dev/lb`)**:
   publishes the `Service` and writes its assigned private DNS name and Latchet
   IP back to `status.loadBalancer.ingress`.
3. **Cluster egress (`latchet.dev/target: "<node>:<port>"`)**: runs an isolated
   proxy listening on its pod IP (`--forward-bind`), wires `Endpoints` for the
   selector-less `Service`, and creates a `NetworkPolicy` restricting access to
   the allowed source namespace and optional `latchet.dev/allow-from` pod labels.

With either a join key or an operator token, the chart can also inject a sidecar
on Pod creation and run a router for each Connector. See the [operator guide](../../docs/operator/kubernetes-operator.md).

## Implementation choice

This operator is an Apache-2.0 Rust crate in the main workspace rather than a
separate Go module:

* **Shared dependencies:** it reuses `tokio`, `tokio-rustls`,
  `rustls`, `ring`, `serde_json`, `clap`, `tracing`, and `latchet-proto`
  already present in `Cargo.lock`. A Go module using `k8s.io/client-go` or
  `controller-runtime` adds a second toolchain and over 150 transitive modules;
  `kube-rs` adds `hyper`, `tower`, and `k8s-openapi`.
* **Certificate issuance:** the operator uses the existing test dependency
  `rcgen` at runtime with `ring` and its existing dependency `time` for
  short certificate lifetimes. Both allow MIT or Apache-2.0. Neither Rust's
  standard library nor rustls issues X.509 certificates. This keeps private
  keys in memory without an external signer or certificate controller.
* **Small binary footprint:** the stripped Linux release binary stays a few
  megabytes instead of the 35–55 MiB typical of `client-go` operators.
* **Shared validation and single check gate:** `NodeName` parsing, `Proto`
  types, and naming constants come directly from `latchet-proto`, and the crate
  is checked by `make check` (`fmt`, `clippy`, `deny`, `licenses`, `versions`,
  `test`) with `#![forbid(unsafe_code)]`.

## Security boundaries

* **One proxy Deployment per Service:** each Service gets its own ephemeral
  in-memory Ed25519 identity (`--ephemeral`), its own `ServiceAccount`, and a
  `Role` scoped via `resourceNames` to its own non-secret status `ConfigMap`.
  No `node.key` ever leaves a proxy pod's memory.
* **Default deny preserved:** the operator has no admin or policy-edit
  capability. Traffic only passes after an administrator allows it in the
  network policy.
* **Join credentials:**
  * Join key: mounts a pre-created reusable ephemeral join
    key Secret in the operator namespace (tags fixed by that key).
  * Operator token: defines the `CredentialProvider` trait and typed HTTP client
    interface for scoped operator tokens that mint and renew ephemeral keys
    within an allowed tag subset for Services, Connectors (requires explicit
    opt-in via `operator_connectors`), and sidecars (requires explicit opt-in
    via `operator_allow_sidecars: true`; Service-only tokens deny Connector and
    sidecar minting by default). The cloud server endpoint is implemented
    separately.
