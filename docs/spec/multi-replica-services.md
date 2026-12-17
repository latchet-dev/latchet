# Multi-replica services

Status: **Specification (not yet implemented in protocol version 2).** This
document defines how one service name maps to multiple independent nodes, how
callers pick a healthy replica and fail over when one stops, and which trust
and policy rules prevent a node from hijacking another service's name.

The key words MUST, MUST NOT, REQUIRED, SHOULD, SHOULD NOT, MAY and OPTIONAL
are to be interpreted as described in RFC 2119.

## 1. Motivation and scope

Today a node name in a Latchet network identifies exactly one node. A custom
entry in `names[]` ([Network map](netmap.md) section 1.6) already carries up
to eight `targets`, and a peer entry already carries `online`, `paused`, and
per-port TCP `available`, yet four pieces are needed for multi-replica
services:

1. A caller dialing a short name or `<service>.<suffix>` resolves a
   multi-target `names[]` entry when no single node holds that name, and
   `forward` / TUN callers select an eligible replica per connection instead
   of pinning one `NodeId` at startup.
2. Client-side target selection filters by `online`, `paused`, `allow_out`,
   and published-port TCP `available`, and fails over to another replica when
   a dial fails.
3. Policy and control-plane admission control how replicas attach to a shared
   service name without allowing an untrusted node to self-claim a service
   name.
4. Both multi-replica Kubernetes operator proxies and "any node publishing a
   given port" targets use the same underlying mechanism.

Every replica remains an independent node with its own Ed25519 identity key,
its own derived Latchet IP, and its own per-node policy evaluation. Shared
keys across replicas are forbidden.

## 2. Naming and `netmap.names[]` representation

### 2.1 One service name, distinct replica node names

A multi-replica service has:

* One **service name** `<service>` (a valid node-name DNS label, `1..63` chars
  `[a-z0-9-]`, no leading or trailing `-`), published under the network suffix
  as `<service>.<suffix>` (or as a custom multi-label DNS name).
* Two to eight **replica nodes**, each with its own unique node name (for
  example `<service>-0`, `<service>-1`, or `<service>-<pod-hash>`) and its own
  Ed25519 `NodeId`.

The service name appears in `netmap.names[]` with `name = "<service>.<suffix>"`
(or the custom DNS name) and `targets` listing the visible replica `NodeId`s.

### 2.2 Short-name resolution under `<suffix>`

When a caller resolves a single-label target `<label>` (no dots):

1. Check `self.name` and `peers[].name` for an exact match on `<label>` first
   (preserving current node-name precedence).
2. If no single node matches `<label>`, look up `<label>.<suffix>` as an exact
   entry in `names[]`.

When a caller resolves `<label>.<suffix>`, check `self.name` and `peers[].name`
first, then check `names[]` for `<label>.<suffix>`.

### 2.3 Name collisions

A service name under `<suffix>` shares the node-name namespace:

* The control plane MUST reject creating a service name whose `<service>` label
  matches an existing single-node name.
* When a new node requests a `name` that matches an active service name under
  `<suffix>`, an unlocked network assigns `<name>-2`..`<name>-99` (existing
  collision numbering), and a locked network rejects registration with
  `name_taken`.

### 2.4 Target list limit and wire schema

* `names[].targets` keeps the existing `1..8` target limit defined in
  [Network map](netmap.md) section 1.6.
* Multi-replica services reuse the existing `netmap.names[]` wire schema
  unchanged (`targets[].kind = "node"`, with no additional fields on
  `NameEntry`). Short-name fallback under `<suffix>`, health filtering, and
  failover are implemented on top of existing `names[]` and `peers[]` fields.

## 3. Authority, admission, and security invariants

### 3.1 Nodes MUST NOT self-claim a service name

A node MUST NOT attach itself to a service name via `register` parameters. If
a node could declare its own service group during registration, any compromised
node in the network could hijack traffic destined for another service.

Instead, membership in a service name is decided solely by control-plane
authority:

1. **Self-hosted control server (`latchet-server admin name`).** An
   administrator explicitly declares service name membership on the server's
   local admin socket via `latchet-server admin name`. Nodes never mutate
   these bindings.
2. **Hosted control plane (scoped operator token).** A join key minted by a
   scoped operator token MAY carry a server-enforced `service_group` attribute
   within the token's authorized namespace and tag scope. The control plane
   adds nodes admitted by that key to the corresponding `names[]` entry and
   removes them on logout, expiry, or removal.

### 3.2 Default deny and minimisation

Multi-replica resolution MUST preserve every existing security invariant:

1. **Default deny per replica.** Policy is still compiled per `(source,
   replica)` pair. A caller MAY dial a replica only if `allow_out` permits
   `(proto, port)` on that replica and the replica enforces `allow_in` and
   publishes `(proto, port)`.
2. **Minimised `names[].targets`.** When building a network map for node `A`,
   the server MUST filter `names[].targets` to keys that appear in `A.self` or
   `A.peers`. If zero visible targets remain, the server MUST omit that
   `names[]` entry from `A`'s map.
3. **Zero privilege escalation.** If a caller is allowed to reach only a subset
   of replicas (for example by node-specific rules), only those replicas appear
   in `targets`.
4. **Network lock.** In a locked network, every multi-replica `names[]`
   binding under `<suffix>` MUST be derived deterministically from the signed
   policy so the control plane cannot steer traffic to an unauthorized node.
   Unsigned server-side name configuration MUST NOT produce multi-replica
   bindings under `<suffix>` when network lock is enabled.

## 4. Client-side selection and failover

### 4.1 Eligible replica filter and health signal

Health filtering reuses the existing per-TCP-port `available` probe signal
carried by `set_services` (rate-limited at 1 per second). Kubernetes proxy
pods do not feed pod readiness signals into `available`.

Given a resolved `Target` with candidate `NodeId`s `C` and requested
`(proto, port)`, a node computes the eligible subset `E ⊆ C` from its current
network map:

1. Candidate `k` is in `peers[]` (or is `self.key` for loopback self-dial if
   supported).
2. `peer.online == true`.
3. `peer.paused != true`.
4. `peer.allow_out` permits `(proto, port)`.
5. `peer.services` contains `(proto, port)`, and for TCP `service.available` is
   not `Some(false)`.

If `C` is non-empty and `E` is empty:

* If no candidate in `C` permits `(proto, port)` in `allow_out`, fail with
  `access_denied` without opening any stream.
* Otherwise, if every allowed candidate is offline or paused, fail with
  `peer_offline` or `peer_paused`.
* Otherwise, if every allowed online candidate has `available: false` or does
  not publish `(proto, port)`, fail with `service_unavailable` or
  `port_not_published`.

### 4.2 Selection order

Among eligible replicas `E`:

* Each new TCP dial selects a starting replica from `E` by rotating a per-name
  cursor (round-robin) or random permutation, skipping replicas currently in
  the 5-second local failure cooldown unless all eligible replicas are in
  cooldown.
* Established TCP streams stay pinned to the replica that accepted them.

### 4.3 Failover on dial failure

When dialing the chosen replica fails **before** the remote peer accepts the
stream and before any application byte is sent:

* **Retry next eligible replica** on transient or replica-local failures:
  transport connect timeout, session close during open, `peer_offline`,
  `peer_paused`, `service_unavailable`, `port_not_published`, and
  `connection_refused` from the remote service backend.
* **Do NOT retry** on `access_denied` (policy denial) or `invalid_argument`.
* **Bounded attempts:** try at most `min(|E|, 3)` distinct replicas per dial,
  inside the caller's overall dial timeout.
* **Local failure cooldown:** mark a replica that failed with a transient
  error or `connection_refused` in a bounded local cooldown map for 5 seconds
  (cleared early on a network map update) so subsequent dials prefer healthy
  replicas before the next control-plane push arrives.

### 4.4 UDP associations

A UDP association picks one eligible replica using section 4.1–4.2 and pins
datagrams for that association to the chosen replica while it remains online
and eligible. If the pinned replica goes offline or disappears from the
network map, the next outbound datagram re-selects an eligible replica from
`E`.

### 4.5 Dynamic resolution in `forward`, local proxy, and TUN

* `forward_tcp` and UDP `forward` MUST retain the symbolic `Target` (service
  name) and resolve eligible candidates from the current network map on each
  new connection instead of resolving one `NodeId` once at forward creation.
* `--local-proxy` (HTTP CONNECT / SOCKS5) resolves the target name per tunnel
  using section 4.1–4.3.
* TUN mode maps a multi-replica name to a single local mapped IPv4 address
  (from `MAPPED_IPV4_CIDR`) or ULA address; each new TCP flow or UDP
  association to that mapped address selects an eligible replica dynamically.

## 5. Policy interaction

Policy syntax stays unchanged: rules continue using existing `tag:<tag>` and
`node:<name>` selectors, and no `service:<name>` selector is added to the
policy language.

* **Tag-based rules:** give all replicas of a service a shared tag (for
  example `tag:svc-web`) via the admitting join key and write
  `dst: ["tag:svc-web"]`.
* **Per-node rules:** name the replica nodes explicitly with `node:<name>`
  when finer per-replica access control is required.

## 6. Kubernetes operator integration

Until this specification is implemented, `latchet-k8s-operator` runs single
replica proxies (`replicas: 1`) and rejects `latchet.dev/replicas` values
greater than `1` with an explicit error event.

When implemented:

* The operator accepts `latchet.dev/replicas: "<N>"` for `N` in `1..=8`.
* Each replica runs as an independent Pod with its own in-memory Ed25519
  identity (no shared `node.key`) and distinct node name (`<service>-0`,
  `<service>-1`, ...).
* Deleting or crashing one replica Pod causes other callers to fail over to a
  remaining healthy replica within the dial retry window (sub-second on
  graceful `logout`, bounded by the 5-second local cooldown on abrupt crash).
* `Service.status.loadBalancer.ingress` reports the shared private DNS name
  `<service>.<suffix>`.
