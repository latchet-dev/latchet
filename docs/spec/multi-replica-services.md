# Multi-replica services (draft)

Status: **Draft for review.** Nothing in this document is implemented in
protocol version 2 yet. This specification defines how one service name maps
to multiple independent nodes, how callers pick a healthy replica and fail over
when one stops, and which trust and policy rules prevent a node from hijacking
another service's name.

The key words MUST, MUST NOT, REQUIRED, SHOULD, SHOULD NOT, MAY and OPTIONAL
are to be interpreted as described in RFC 2119.

## 1. Motivation and scope

Today a node name in a Latchet network identifies exactly one node. A custom
entry in `names[]` ([Network map](netmap.md) section 1.6) already carries up
to eight `targets`, and a peer entry already carries `online`, `paused`, and
per-port TCP `available`, yet four pieces are missing for multi-replica
services:

1. A caller dialing a short name or `<service>.<suffix>` cannot resolve a
   multi-target `names[]` entry when no single node holds that name, and
   `forward` / TUN callers pin one `NodeId` at startup instead of selecting
   per connection.
2. Client-side target selection does not filter by `online`, `paused`,
   `allow_out`, and published-port availability, nor does it fail over to
   another replica when a dial fails.
3. Policy and control-plane admission do not define how replicas attach to a
   shared service name without allowing an untrusted node to self-claim a
   service name.
4. Both multi-replica Kubernetes operator proxies and "any node publishing a
   given port" targets need the same underlying mechanism.

Every replica remains an independent node with its own Ed25519 identity key,
its own derived Latchet IP, and its own per-node policy evaluation. Shared
keys across replicas are forbidden.

## 2. Naming and `netmap.names[]` representation

### 2.1 One service name, distinct replica node names

A multi-replica service has:

* One **service name** `<service>` (a valid node-name DNS label, `1..63` chars
  `[a-z0-9-]`, no leading or trailing `-`), published under the network suffix
  as `<service>.<suffix>` (or as a custom multi-label DNS name).
* Two or more **replica nodes**, each with its own unique node name (for
  example `<service>-0`, `<service>-1` or `<service>-<pod-hash>`) and its own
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

Open decision for review:

* `netmap.md` section 1.6 currently bounds `names[].targets` to `1..8` entries.
  Raising the cap to `32` covers typical Kubernetes replica counts while
  keeping per-entry size bounded (`32 * 88` bytes ≈ 2.8 KiB).
* Keeping `targets[].kind = "node"` requires no new target kind on the wire.
  Whether `names[]` needs an optional `"mode": "service"` marker or can reuse
  existing `names[]` entries unchanged is listed in section 7 for review.

## 3. Authority, admission, and security invariants

### 3.1 Nodes MUST NOT self-claim a service name

A node MUST NOT attach itself to a service name via `register` parameters. If
a node could declare its own service group during registration, any compromised
node in the network could hijack traffic destined for another service.

Instead, membership in a service name is decided solely by control-plane
authority, through one of two mechanisms:

1. **Control-plane rule or name binding (self-hosted and hosted).** An
   administrator defines a service name binding on the control plane (for
   example binding `<service>.<suffix>` to nodes matching a tag selector
   `tag:<tag>` that publish the service's ports, or to an explicit set of
   nodes). Nodes never mutate these bindings.
2. **Scoped join-key attribute (hosted operator token).** A join key minted by
   a scoped operator token MAY carry a server-enforced `service_group`
   attribute (inside the token's authorized namespace and tag scope). The
   control plane adds nodes admitted by that key to the corresponding
   `names[]` entry and removes them on logout, expiry, or removal.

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
4. **Network lock.** In a locked network, any `names[]` binding under
   `<suffix>` MUST be derived deterministically from the signed policy (for
   example tag-selected service bindings in the signed policy document) so the
   control plane cannot silently steer traffic to an unauthorized node.

## 4. Client-side selection and failover

### 4.1 Eligible replica filter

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
  cursor (round-robin) or random permutation, skipping replicas currently in a
  short local failure cooldown (for example 5 seconds after a transport or
  stream-open failure) unless all eligible replicas are in cooldown.
* Established TCP streams stay pinned to the replica that accepted them.

### 4.3 Failover on dial failure

When dialing the chosen replica fails **before** the remote peer accepts the
stream and before any application byte is sent:

* **Retry next eligible replica** on transient or replica-local failures:
  transport connect timeout, session close during open, `peer_offline`,
  `peer_paused`, `service_unavailable`, `port_not_published`, and
  `connection_refused`.
* **Do NOT retry** on `access_denied` (policy denial) or `invalid_argument`,
  unless policy explicitly permits another candidate (which is already filtered
  out in section 4.1).
* **Bounded attempts:** try at most `min(|E|, 3)` distinct replicas per dial,
  inside the caller's overall dial timeout.
* Mark a replica that failed with a transient error in a local per-node
  cooldown map (bounded in size, cleared on netmap change or after 5 seconds)
  so subsequent connections immediately prefer healthy replicas before the
  next control-plane netmap push arrives.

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

Existing policy syntax supports `to: ["tag:<tag>"]` and `to: ["node:<name>"]`.
Multi-replica services introduce a choice for policy authors:

* **Tag-based rules (works today without policy schema changes):** give all
  replicas of a service a dedicated tag (for example `tag:svc-web`) via the
  hosted scoped join key or self-hosted key, and write `to: ["tag:svc-web"]`.
* **Service-name selector (optional future extension):** `to: ["service:<name>"]`
  expands during compilation to all nodes currently bound to `<name>`. This
  avoids needing a distinct tag per service on a self-hosted server that uses
  one shared reusable join key.

## 6. Kubernetes operator integration (planned follow-up)

Once this specification is accepted and implemented:

* The operator accepts `latchet.dev/replicas: "<N>"` (`N` in `1..=8` or the
  agreed target cap).
* Each replica runs as an independent Pod with its own in-memory Ed25519
  identity (no shared `node.key`) and distinct node name (`<service>-0`,
  `<service>-1`, ...).
* Deleting or crashing one replica Pod causes other callers to fail over to a
  remaining healthy replica within the dial retry window (sub-second on
  graceful `logout`, bounded by local cooldown on abrupt crash).
* `Service.status.loadBalancer.ingress` reports the shared private DNS name
  `<service>.<suffix>` (and optionally the active replica Latchet IPs).

Until this specification is approved, the Kubernetes operator runs single
replica proxies (`replicas: 1`) and rejects `latchet.dev/replicas` values
greater than `1` with an explicit error event.

## 7. Open questions for review

1. **Target cap:** Keep `names[].targets` capped at `8` (zero wire limit
   change) or raise to `16` / `32`?
2. **Wire schema:** Reuse `netmap.names[]` as-is (adding short-name fallback
   under `<suffix>` plus client-side health filter and failover), or add an
   explicit `mode` / `ports` field to `NameEntry`?
3. **Self-hosted binding mechanism:** On a self-hosted server with one shared
   reusable join key (fixed tags), should multi-replica membership be declared
   via `latchet-server admin name` (explicit or prefix/tag match), or should
   policy gain a `service:<name>` selector?
4. **Locked network authorization:** Confirm that in a locked network, service
   name bindings under `<suffix>` MUST be committed in the signed policy rather
   than configured unsigned on the server.
5. **Client failover cooldown & retry cap:** Confirm max `3` replica attempts
   per dial and `5 s` local failure cooldown, and whether `connection_refused`
   from the remote service backend should trigger failover to another replica.
6. **Health signal cadence:** Current `set_services` rate limit is 1 per second
   and carries per-TCP-port `available`. Confirm whether existing TCP probe
   availability suffices or if Kubernetes proxy pods should feed readiness into
   `available`.
