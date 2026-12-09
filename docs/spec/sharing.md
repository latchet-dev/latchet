# Sharing a node (draft)

**Status: draft.** Nothing in this document is implemented yet, and it may
change before it is. The changes it makes to other documents are listed in
section 12; until they land, those documents remain authoritative for
everything else.

A share lets the administrator of one network (the *sharer*) put one of its
nodes into another network (the *receiver*). Inside the receiving network the
shared node is an ordinary node with a name and an address from that network,
and the receiving network's policy decides who reaches it. The sharer decides
which ports are shared and can narrow or revoke the share at any time.

Sharing is for "let a friend or another team reach this one machine". It is
not cross-organization authorization ([Cross-organization
authorization](cross-org.md)): there are no signed artifacts, no connector and
no vendor subjects, and the two mechanisms do not interact (section 10).

The key words MUST, MUST NOT, REQUIRED, SHOULD, SHOULD NOT, MAY and OPTIONAL are
to be interpreted as described in RFC 2119.

## Decisions

| # | Decision | Reason |
|---|---|---|
| 1 | The protocol version becomes 2; version-1 nodes are refused | The protocol has one version and no capability negotiation, and nothing is kept for compatibility before release. |
| 2 | `ports` is a snapshot of the published ports at creation, with a one-step sync | A service published later must not become reachable by another network without the sharer seeing it. |
| 3 | Each share has an offline limit set by the sharer: 1 hour (default), 1 day or none; a node cut off from the control plane longer than that drops the peer | The machine is the sharer's and so is the risk that a revocation goes unheard; the default keeps a fixed bound while surviving short outages, and "none" is an explicit choice that trades the bound away. |
| 4 | The sharer sees receiving nodes as `<node>-<label>` | The sharer needs to recognize who connects to its machine in logs and the PROXY header. |
| 5 | The control plane rewrites or removes `shared:` selectors on rename and end | No rule can point at a share that is gone, and a later share with the same name inherits nothing. |
| 6 | Only the shared node's ticket carries `xn` | Receiving nodes' tickets do not change, and a receiving network is not limited to 8 sharers. |
| 7 | Projected nodes use the sharer's address range; when it is full the pair is hidden on both sides and the share shows as limited | It keeps one address space per network and fails closed instead of half-working. |
| 8 | No new approval log leaf | Acceptance, rename and end already change policy and are logged as policy applications. |

## 1. Terms

| Term | Meaning |
|---|---|
| sharer network (`X`) | The network the shared node belongs to |
| receiver network (`Y`) | The network that accepted the share |
| shared node (`S`) | The node of `X` that is shared; it stays a member of `X` only |
| native node | A node registered in the network being discussed, as opposed to a shared or projected node |
| shared-in node | `S` as seen by `Y`: an entry in `Y` with a `Y` name and a `Y` address |
| projected node | A native node `R` of `Y` as seen by `S`: an entry with an `X` name and an `X` address |
| scope | The ports of `S` the sharer allows `Y` to reach |
| network label | A DNS label of `1..20` bytes in node-name grammar that the control plane assigns to every network and shows to the other side of a share |

Both networks are served by the same control plane. Sharing between networks
of different control planes is out of scope.

## 2. Objects

Shares and acceptances are control plane state, created and changed through
the administration interface only. No method on the control channel, the SDKs
or the node side of the CLI creates, accepts, changes or ends a share; a node
cannot share itself or accept a share (section 11.1).

### 2.1 Share

Owned by the sharer network.

| Field | Type | Limits and meaning |
|---|---|---|
| `id` | 16 bytes | Random; 22 base64url characters in text |
| `network` | network id | `X` |
| `node` | NodeId | `S`; MUST be a registered, non-ephemeral native node of `X` |
| `ports` | port list | `1..64` canonical port specifications ([Policy](policy.md) section 2.2, `icmp` excluded) |
| `created_at` | UNIX seconds | |
| `expires_at` | UNIX seconds or null | Optional end of the share, in the future when set |
| `offline_limit` | integer or null | `3600` (default), `86400`, or null for no limit: how long a node involved in this share keeps using it while cut off from the control plane (section 8.1) |
| `offer_hash` | 32 bytes or null | `SHA-256` of the offer secret; set to null when the share is accepted or ends |
| `offer_expires_at` | UNIX seconds | `created_at + 604800` (7 days) |
| `state` | string | `offered`, `accepted` or `ended` |
| `end_reason` | string or null | `revoked`, `removed`, `expired`, `offer_expired`, `node_removed`, `network_deleted` |

`ports` defaults to the ports `S` publishes when the share is created, written
in canonical form. It is a snapshot: a port `S` publishes later is not shared
until the sharer adds it. A share with no ports cannot be created
(`invalid_argument`).

The offer secret is 16 bytes from the operating system CSPRNG. The control
plane stores only `offer_hash`, compares in constant time, and hands the secret
to the sharer exactly once, inside a link or code whose text form is up to the
administration interface. The secret is single use: the first successful
acceptance consumes it.

### 2.2 Acceptance

Owned by the receiver network. A share has at most one acceptance.

| Field | Type | Limits and meaning |
|---|---|---|
| `share` | share id | |
| `network` | network id | `Y`; MUST differ from `X` |
| `name` | DNS label | Name of `S` in `Y` (section 5) |
| `ip` | IPv4 | Address of `S` in `Y` (section 6) |
| `accepted_at` | UNIX seconds | |

### 2.3 Who can do what

| Action | Sharer administrator | Receiver administrator | `S` (the node) | Other nodes |
|---|---|---|---|---|
| Create a share | yes | | no | no |
| Accept | | yes | no | no |
| Narrow or widen `ports` | yes | no | no | no |
| Set or change `expires_at` | yes | no | no | no |
| Set or change `offline_limit` | yes | no (sees it) | no | no |
| Revoke | yes | | no | no |
| Rename `S` in `Y` | no | yes | no | no |
| Write rules for `S` in `Y` | no | yes (`shared:` selector) | no | no |
| Remove `S` from `Y` | | yes | no | no |
| Make `S` a router, gateway, ingress target or custom-name target in `Y` | no | no | no | no |
| Share `S` onward to a third network | no | no | no | no |

Only native nodes can be shared. A shared-in node cannot be shared again.

### 2.4 Lifecycle

~~~
offered --accept--> accepted --revoke | remove | expire | node removed--> ended
   |
   +--revoke | offer expires | node removed--> ended
~~~

* **Create.** The sharer picks a native node and optionally narrows `ports`
  and sets `expires_at`. The control plane refuses: an ephemeral node
  (`invalid_argument`); a node of a locked network (`share_locked_network`); a
  network over its offer quota (`resource_limit`, section 9).
* **Accept.** The receiver administrator presents the offer secret and picks
  the receiving network. Acceptance is one step: the control plane assigns
  the name (section 5) and the address (section 6), adds the rule of
  section 3.4, and applies everything in one transaction. It refuses: an
  unknown or consumed secret (`share_code_invalid`); a passed
  `offer_expires_at` (`share_expired`); a revoked share (`share_revoked`); a
  receiving network that is locked (`share_locked_network`); `Y == X`, or `S`
  already a native or shared-in node of `Y` (`invalid_argument`); `S` already
  accepted into 8 networks, or `Y` at its shared-in quota (`resource_limit`).
* **Narrow or widen.** The sharer replaces `ports`. Narrowing takes effect
  under the deadlines of section 8. Widening needs no new consent from the
  receiver, because the receiver only gains reach into a machine it does not
  own.
* **Change the offline limit.** The sharer sets `offline_limit` at creation
  or later. The new value reaches nodes in the next map (section 8.1).
* **Revoke.** The sharer ends the share in any state.
* **Remove.** The receiver administrator ends an accepted share.
* **Expire.** At `expires_at` the control plane ends the share as if revoked.
  An offer that is not accepted by `offer_expires_at` ends with
  `offer_expired`.
* **Node removed.** Removing or expiring `S` in `X`, or deleting either
  network, ends the share.

`ended` is terminal. Sharing the node again needs a new share and a new
acceptance.

## 3. Policy

### 3.1 Selectors

The receiver network's policy gains one selector form:

| Form | Matches |
|---|---|
| `shared:<name>` | the shared-in node whose name in this network is `<name>` |

`<name>` follows node-name grammar. The existing forms change meaning only in
that they never match a shared-in node:

| Form | Matches |
|---|---|
| `*` | every native node of this network |
| `tag:<t>` | every native node of this network carrying tag `<t>` |
| `node:<name>` | the native node with name `<name>` |

Shared-in nodes carry no tags in the receiving network, and the sharer's tags
are never carried over. Interfaces that show `*` MUST call it "nodes in this
network" (or a translation), not "all nodes".

Projected nodes are not members of `X` and no selector of `X`'s policy matches
them.

### 3.2 Where `shared:` may appear

| Position | `shared:` allowed |
|---|---|
| `rules[].src`, `rules[].dst` | yes |
| `tests[].src`, `tests[].dst` | yes |
| `routes[].src`, `routes[].via` | no |
| `endpoints[].gateway`, `endpoints[].target` | no |

A policy document fails with `invalid_policy` when:

* `shared:<name>` names no current shared-in node;
* `node:<name>` names a shared-in node (the hint tells the author to use
  `shared:<name>`);
* `shared:` appears where the table above says no;
* one rule has a `shared:` selector in both `src` and `dst`.

Two shared-in nodes never reach each other through the receiver network: even
when they come from the same sharer, nothing in `Y` grants it.

### 3.3 Compilation

For a share of `S` with scope `P`, accepted by `Y`, and every native node `R`
of `Y`:

~~~
allowed(R, S) = allowed_Y(R, S) ∩ P
allowed(S, R) = allowed_Y(S, R)
~~~

`allowed_Y` is the receiver policy's rule evaluation ([Policy](policy.md)
section 4). The sharer's scope limits what reaches `S`; it does not limit what
`S` reaches, because the receiver's policy already decides that and the
default rule of section 3.4 grants nothing in that direction.

When `R` is itself shared into `X` and `S` is native to `X`, the permissions
granted by `X`'s policy for that share are added (union) to the ones above for
the same ordered pair.

No public ingress implicit permission ([Policy](policy.md) section 5) ever
involves a shared-in or projected node.

### 3.4 The rule added on acceptance

Acceptance adds exactly one rule to the receiver policy:

~~~
{"src": ["*"], "dst": ["shared:<name>"], "ports": ["*"]}
~~~

It reads "nodes in this network may reach this machine on the ports it
shares": `ports` is `*` because the scope of section 3.3 already bounds it.
No rule in the other direction is added. The rule is an ordinary rule
afterwards; the receiver administrator may narrow, extend or delete it.

### 3.5 Policy changes made by the control plane

Three events change the receiver policy without a document from the
administrator, each as one policy application ([Approval log](approvals.md)
section 2):

| Event | Change |
|---|---|
| acceptance | add the rule of section 3.4 |
| rename from `<old>` to `<new>` | rewrite every `shared:<old>` to `shared:<new>` |
| share ends | remove every `shared:<name>` selector of that share; remove each rule whose `src` or `dst` becomes empty and each test that names it |

So a rule can never refer to a share that no longer exists, and a later share
that receives the same name never inherits old rules. The administration
interface MUST show the resulting diff when the change is made by the
administrator (accept, rename) and MUST record the cause for the others.

## 4. Network map projection

Each side sees the other in its own namespace. A node never learns the name or
address it has in the other network.

### 4.1 Visibility

For a share of `S` accepted by `Y`, and every native node `R` of `Y`:

* `S` appears in `R.peers` if and only if `allowed(R, S)` or `allowed(S, R)`
  (section 3.3) is non-empty, `R` can be projected into `X` (section 6.2),
  and the share is `accepted`;
* `R` appears in `S.peers` under exactly the same condition. The control plane
  MUST NOT list one side without the other;
* `allow_out` and `allow_in` follow [Network map](netmap.md) section 2: in
  `R.peers`, `S` carries `allow_out = allowed(R, S)` and
  `allow_in = allowed(S, R)`; in `S.peers`, `R` carries the mirror image.

`S` never appears in the map of another shared-in node of `Y`, and no native
node of `X` other than `S` ever sees `R`.

### 4.2 `S` in the map of `R`

| Member | Value |
|---|---|
| `key` | `S`'s NodeId |
| `name` | the acceptance `name` |
| `ip` | the acceptance `ip` |
| `ip6` | derived from `Y`'s network id and `S` ([Identity and credentials](identity.md) section 5.2) |
| `tags` | `[]` |
| `online`, `paused`, `endpoints` | as for a native peer |
| `home_relay` | the id of the relay in `R`'s `relays[]` whose key equals the key of `S`'s home relay, or `null` when there is none |
| `services` | the services `S` publishes, restricted to the scope; nothing outside the scope is listed |
| `allow_in`, `allow_out` | section 4.1 |
| `offers` | absent |
| `shared` | `true` |
| `offline_limit` | the share's `offline_limit` in seconds; absent when it is null (section 8.1) |

### 4.3 `R` in the map of `S`

| Member | Value |
|---|---|
| `key` | `R`'s NodeId |
| `name` | `R`'s projected name in `X` (section 5.2) |
| `ip` | `R`'s projected address in `X` (section 6.2) |
| `ip6` | derived from `X`'s network id and `R` |
| `tags` | `[]` |
| `online`, `paused`, `endpoints` | as for a native peer |
| `home_relay` | as in section 4.2, against `S`'s `relays[]` |
| `services` | the services `R` publishes that `allowed(S, R)` covers, or `[]` |
| `allow_in`, `allow_out` | section 4.1 |
| `offers` | absent |
| `shared` | `true` |
| `offline_limit` | the share's `offline_limit` in seconds; absent when it is null (section 8.1) |

When two shares relate the same pair (`S` shared into `Y` and `R` shared into
`X`), both entries carry the smaller finite `offline_limit` of the two, and
omit it only when both are null.

A foreign node has at most one name and one address in a given network. If
`R` is also shared into `X`, its shared-in name and address are the ones used
here.

### 4.4 Restrictions in every map

A `shared` peer MUST NOT be referenced by `routes_out[].via`,
`routes_in[].src`, `names[].targets` or `endpoints[].target`, and a node MUST
NOT send `MULTIHOP_SEND` to a `shared` peer: cross-network traffic uses direct
paths or single-relay `SEND` only (section 7).

## 5. Names

### 5.1 Name of `S` in `Y`

The name is one DNS label in node-name grammar and lives in `Y`'s node-name
namespace ([Identity and credentials](identity.md) section 3). It resolves as
`<name>` and `<name>.<suffix>` of `Y`. It MUST NOT contain a dot: a name such as
`nas.leo` would make operating systems treat `leo` as a DNS routing domain of
its own and send real queries for that zone to Latchet.

The default name is `<node>-<label>`, where `<node>` is `S`'s name in `X` and
`<label>` is `X`'s network label; `<node>` is truncated so the whole name fits
in 63 bytes. A collision in `Y` is resolved by appending `-2` .. `-99` as for
node names; if all are taken, acceptance fails with `name_taken`. Because every
default name ends in `-<label>`, the sharer never picks a complete label in the
receiver's namespace.

The receiver administrator may rename `S` at acceptance or later to any free
label (`name_taken` otherwise). Renaming rewrites the policy (section 3.5).
Unlike a native node's name, a shared-in name is not fixed for the lifetime
of the key.

### 5.2 Name of `R` in `X`

The projected name is `<node>-<label>`, with `<node>` the name of `R` in `Y`
and `<label>` the network label of `Y`, built and numbered like section 5.1
against `X`'s namespace. It occupies `X`'s namespace while `R` is projected
into `X`, so a native node registering that name later is numbered instead.
The sharer cannot rename projected nodes. When `R` stops being projected into
`X` the name is released.

## 6. Addresses

### 6.1 Address of `S` in `Y`

The acceptance `ip` is allocated from `Y`'s overlay range, from the same pool
as native nodes, and counts toward that pool's capacity and toward any
decision to grow the range. It is released when the share ends, under the same
rules as the address of a removed node. Acceptance fails with `resource_limit`
when the pool is exhausted.

The IPv6 address is derived as for any node. If its suffix collides with a
node already in `Y`, acceptance fails with `invalid_argument`.

### 6.2 Address of `R` in `X`

The projected address is allocated from `X`'s overlay range when `R` first
becomes visible to a node of `X`, counts toward that range's capacity and
growth exactly like a native address, and is released, under the same rules
as a removed node's, when `R` is no longer visible to any node of `X`. When
`X`'s pool cannot supply an address, or the derived IPv6 suffix collides with
a node in `X`, `R` is not projected and, by section 4.1, `R` does not see `S`
either; the administration interface shows the share as limited with
`resource_limit`.

## 7. Relay tickets and forwarding

Relays forward only within one network ([Relay](relay.md) section 7). A share
needs exactly one exception: packets between `S` and native nodes of the
networks `S` is shared into.

### 7.1 The `xn` claim

The relay ticket of `S` gains an optional claim:

| Member | Meaning |
|---|---|
| `xn` | `1..8` network ids, sorted ascending by their text, unique, none equal to `net`: the receiver networks where `S` is accepted |

Only the shared node's ticket carries `xn`. Tickets of receiver nodes do not
change. The lifetime (`exp` minus issue time) of a ticket that carries `xn`
MUST NOT exceed the smallest non-null `offline_limit` among the shares it
lists, so a node cut off from the control plane cannot keep cross-network
relay forwarding beyond that limit. The control plane MUST issue a new ticket in the next map whenever the
set of receiver networks of `S` changes. A node that applies a ticket whose
`xn` lost an entry MUST authenticate again to every relay it holds a session
with, within 5 seconds, so that the relay stops forwarding for the removed
network.

### 7.2 Size

The ticket payload stays limited to 512 bytes, so `AUTH` stays at
`196..707` bytes and nothing else on the relay changes. The control plane MUST
emit tickets without insignificant whitespace. Worst case:

| Part | Bytes |
|---|---:|
| `{"node":"<64 hex>","net":"<22>","exp":<16 digits>}` | 129 |
| `,"aud":[...]` with 4 names of 32 characters | 148 |
| `,"mh":true` | 10 |
| `,"cp":255` | 9 |
| `,"xn":[...]` with 8 network ids (`7 + 8 × 24 + 7 + 1`) | 207 |
| **total** | **503** |

Eight receiver networks per shared node is therefore the protocol limit
(section 9).

### 7.3 Forwarding

A relay keeps the `xn` list with the session. For a `SEND` from an
authenticated session `A` (network `a`, list `A.xn`) to `dst`, the relay
considers the sessions of `dst` and forwards to session `B` when:

1. `B.net == a`; otherwise
2. `a` is in `B.xn` (a native node of a receiver network sending to `S`), or
   `B.net` is in `A.xn` (`S` sending to a native node of a receiver network).

When more than one session matches rule 2, the one whose network id is
smallest in byte order wins. When none matches, the relay behaves exactly as if
`dst` had no session at all (`PEER_GONE` under the existing rate limits), so a
`SEND` cannot be used to learn whether a key is connected in some other
network.

A relay keeps at most 16 sessions per NodeId across networks and refuses
further `AUTH` for that NodeId with `0x06` `rate_limited`. This bounds the
lookup above.

Exit relays keep matching `TRANSIT` on the sender network only ([Relay](relay.md)
section 2.2); multihop never crosses networks.

The relay still only gates who may push packets at whom. Access is decided by
the nodes: `S` and `R` accept a peer session only from a key in their applied
`peers[]` ([Peer sessions (QUIC)](session.md) section 5).

## 8. Revocation and narrowing

| Step | Deadline |
|---|---|
| The control plane pushes new maps to `S` and every affected `R` | within 1 second of the change ([Network map](netmap.md) section 5) |
| Nodes apply and enforce them | within 5 seconds of delivery ([Peer sessions (QUIC)](session.md) section 8) |
| Streams on ports no longer allowed | reset immediately on enforcement with `0x05` `not_allowed` |
| Streams with a removed peer | refused at once; established ones drain at most 1500 ms, then close with `0x01` `peer_unknown` |
| `S` re-authenticates to its relays without the removed network | within 5 seconds of applying the map (section 7.1) |
| Rules naming the share are removed | in the same transaction as the end (section 3.5) |

For connected nodes this stops all traffic within 6.5 seconds of a revoke,
removal, expiry or narrowing. Either side enforces on its own: the sharer's
own node `S` stops accepting `R`, so revocation does not depend on the
receiver's nodes cooperating.

A relay may keep forwarding packets for a node that ignores section 7.1 until
its old ticket expires (section 7.1 bounds that lifetime). Those packets cannot
open a session, because both nodes enforce their maps.

### 8.1 Offline limit

The deadlines above need the node to hear from the control plane. The
`offline_limit` of a share bounds how long a node that cannot hear keeps using
it. It balances availability against the revocation deadline: a short control
plane outage should not cut users off from machines shared with them, and a
revoke should still take effect within a known time.

* **Delivery.** The control plane copies the share's `offline_limit` into the
  peer entry on both sides (`peers[].offline_limit`, sections 4.2 and 4.3) and
  pushes new maps when the sharer changes it. Each node learns the value only
  from its applied map.
* **Enforcement.** A node measures, on a monotonic clock, the time since it
  last received a frame on an authenticated control connection. When that time
  reaches a peer's `offline_limit`, the node MUST treat that peer as removed
  (section 8) until it applies a map received on a new control connection.
  Native peers and `shared` peers without `offline_limit` are not affected.
* **Tickets.** The lifetime of a ticket that carries `xn` is bounded by the
  smallest non-null `offline_limit` (section 7.1), so relay forwarding stops on
  the same schedule.
* **Worst case.** With a limit of `L` seconds, a revoke, removal, expiry or
  narrowing takes effect within `L + 5` seconds even on a node that is cut off
  from the control plane: 3605 seconds with the default, 86405 with one day.
* **No limit.** When `offline_limit` is null, the 6.5-second deadline holds
  only for nodes connected to the control plane. A node that is cut off keeps
  the share working, with every port it had, until it reconnects, however
  long that takes; a direct path between two such nodes needs no relay, so
  ticket expiry does not stop it either. The sharer accepts that cost when it
  chooses no limit.

## 9. Limits and rate limits

| Limit | Value | On excess |
|---|---|---|
| receiver networks per shared node | 8 | `resource_limit` at acceptance |
| open offers per sharer network | 64 | `resource_limit` at creation |
| shared-in nodes per receiver network | 256 | `resource_limit` at acceptance |
| `ports` entries per share | 64 | `invalid_argument` |
| offer lifetime | 7 days | `share_expired` |
| acceptance attempts | 10 per minute per account and per source IP | `rate_limited` |
| relay sessions per NodeId on one relay | 16 | `AUTH_ERR` `0x06` |

Shared-in nodes and projected nodes count toward the `0..10000` peer limit of a
map and toward the address capacity of the network that holds their address.
Relays apply their existing per-source limits to cross-network `SEND`.

## 10. Interaction with other features

| Feature | Rule |
|---|---|
| Network lock ([Network lock (experimental)](lock.md)) | A locked network can neither share nor receive (`share_locked_network`). The control plane refuses to enable lock in a network with a share that is not `ended`, in either direction (`share_locked_network`). |
| Routes | A shared-in node can be neither router nor route source in the receiving network, and a projected node in neither role in the sharer network. `S` keeps its routes in `X`. |
| Public ingress | A shared-in node can be neither gateway nor target in the receiving network. `S` keeps any role it has in `X`. |
| Custom names | `names[]` never targets a shared-in or projected node; the sharer's custom names are not carried over. |
| Delegated keys | Children minted by `S` are native nodes of `X` and are not shared. |
| Cross-organization authorization | Independent. A shared-in or projected node cannot be a connector, and no authorization refers to a share. |
| PROXY protocol header ([PROXY protocol version 2 header](local-services.md)) | The source address and the name TLV carry the peer's name and address in the receiving node's own network; a `shared` peer has no tag TLVs. |

## 11. Security considerations

### 11.1 Who can create access

Only administrators create, accept and end shares. Neither node holds any
credential for the other network: `S` keeps its single membership in `X`, and
the control plane computes every cross-network permission. A compromised node
cannot share itself, accept a share or widen one.

### 11.2 Tag injection

The sharer's tags never reach `Y` and the receiver's tags never reach `X`: both
sides see `tags: []`, `tag:` and `*` never match a shared-in node, and the
PROXY header carries no tags for a `shared` peer. A sharer therefore cannot
borrow a privileged tag in the receiving network, and a rule written for
"every node" never grants anything to or from a foreign machine. Local services
that authorize by name must not trust name patterns: the receiver controls the
names its nodes have in `X` up to the `-<label>` ending.

### 11.3 Port overreach

The receiving network cannot reach ports outside the scope: the control plane
intersects the receiver policy with the scope (section 3.3), `S` enforces
`allow_in` and its own published ports on every stream, and `services` in the
receiver's map lists only scoped ports. Widening the scope requires the
sharer.

### 11.4 Using the shared node as a pivot

`S` cannot be a router, gateway or ingress target in `Y`, so the receiver gets
no path through `S` into `X`'s other nodes or into `S`'s LAN beyond what the
local services on `S` themselves forward. No native node of `X` other than `S`
sees any node of `Y`, and the relay rule of section 7.3 forwards only between
`S` and nodes of `Y`. In the other direction `S` reaches nothing in `Y` until
the receiver writes a rule with `shared:<name>` as source, and two shared-in
nodes never reach each other.

### 11.5 DNS hijacking

Names of shared-in and projected nodes are single labels under the network
suffix (section 5) and cannot be targets of custom names, so a share can never
add a DNS routing domain or answer for a name outside the suffix. Default
names always end in the other network's label, and the receiver sees and can
change the name before the share becomes reachable.

### 11.6 What each side learns

| Learner | Learns | Does not learn |
|---|---|---|
| Receiver network, about `S` | NodeId; name in `X` and `X`'s label (inside the default name); scoped services and their availability; the share's offline limit; online and paused state; endpoints (public addresses, needed for direct paths); home relay | `S`'s tags, its address in `X`, other published ports, any other node or the policy of `X` |
| Sharer network, about `Y` | `Y`'s label and the network that accepted; for each `R` that `S` can reach or that can reach `S`: NodeId, name, online state, endpoints, home relay and the services `S` may reach | `Y`'s policy, tags, other nodes, the name and address `S` has in `Y` |

The NodeId of `S` is the same in every network it is shared into, so receivers
can tell that they received the same machine. Endpoints reveal public IP
addresses in both directions, as they do between native peers.

### 11.7 Quotas and abuse

The offer secret is 128 bits from the CSPRNG, stored hashed, compared in
constant time, single use and valid for 7 days; acceptance attempts are rate
limited per account and source address. The limits of section 9 bound what one
share, node or network can allocate in the other network, and projected nodes
are paid for from the sharer's own address range. Relay state per NodeId is
bounded (section 7.3).

## 12. Changes to other documents

These edits are applied when this draft is accepted. Until then the documents
below stay as they are.

| Document | Section | Change |
|---|---|---|
| [Protocol version](compat.md) | intro, 2 | Protocol version becomes 2. Version-1 nodes are refused at `register` with `version_unsupported`, as for any version mismatch. No mixed mode. |
| [Latchet protocol specification](README.md) | Documents | Add this document. |
| [Latchet protocol specification](README.md) | Terminology | Add *share*, *shared-in node*, *projected node*; *peer* becomes "another node in the same network, or a node visible through a share". |
| [Latchet protocol specification](README.md) | Security invariant 2 | Add: "or is visible through an accepted share ([Sharing a node](sharing.md) section 4)". |
| [Policy](policy.md) | 2.1 | Add `shared:<name>`; `*`, `tag:` and `node:` match native nodes only (section 3.1). |
| [Policy](policy.md) | 2, 3, 6, 7 | Positions where `shared:` is allowed and the new `invalid_policy` cases (section 3.2). |
| [Policy](policy.md) | 5 | Compilation of cross-network pairs (section 3.3); ingress implicit permissions never involve shared or projected nodes. |
| [Network map](netmap.md) | 1.2 | New optional members `shared` (bool, only `true`, absent means `false`) and `offline_limit` (integer `3600` or `86400`, only on `shared` peers). |
| [Network map](netmap.md) | 1.1, 1.5, 1.6 | `routes_out[].via`, `routes_in[].src`, `endpoints[].target` and `names[].targets` MUST NOT name a `shared` peer. |
| [Network map](netmap.md) | 1.4 | Ticket payload may carry `xn` ([Relay](relay.md) section 6). |
| [Network map](netmap.md) | 2 | Visibility and permissions of shared and projected peers (section 4.1). |
| [Network map](netmap.md) | 4 | Nodes MUST NOT use multihop toward a `shared` peer. |
| [Network map](netmap.md) | 6 | New checks: the restrictions of section 4.4; `offline_limit` only on `shared` peers and only `3600` or `86400`; `xn`, when present, is `1..8` sorted unique network ids none equal to `network.id`. |
| [Relay](relay.md) | 6 | Optional claim `xn` (section 7.1); payload limit stays 512 bytes. |
| [Network map](netmap.md) | 1.4 | A ticket carrying `xn` has a lifetime no longer than the smallest non-null `offline_limit` of its shares (section 7.1). |
| [Relay](relay.md) | 7 | Replace "Cross-network forwarding is strictly forbidden" with the rule of section 7.3, including the `PEER_GONE` equivalence and the 16-sessions-per-NodeId bound. |
| [Relay](relay.md) | 2.2 | State that `TRANSIT` never crosses networks. |
| [Path layer](path.md) | 6 | Nodes re-authenticate within 5 seconds when their ticket's `xn` shrinks (section 7.1). |
| [Identity and credentials](identity.md) | 3 | Shared-in names occupy the receiving namespace and may be renamed; projected names occupy the sharer namespace (section 5). |
| [Identity and credentials](identity.md) | 5.1 | Shared-in and projected addresses come from the network's range and count toward its capacity and growth (section 6). |
| [Identity and credentials](identity.md) | 5.2 | `ip6` of a shared or projected peer is derived from the viewing network's id; collisions refuse acceptance or projection. |
| [Peer sessions (QUIC)](session.md) | 8 | Add the offline limit rule for `shared` peers (section 8.1). |
| [PROXY protocol version 2 header](local-services.md) | 2 | A `shared` peer has no `0xE1` TLVs; `0xE0` carries its name in the receiving node's network. |
| [Network lock (experimental)](lock.md) | 6 | Server refuses shares in locked networks and refuses to enable lock while shares exist. |
| [Approval log](approvals.md) | 2 | Policy changes made by the control plane for a share are recorded as policy applications (section 3.5). |
| [Error codes](errors.md) | 2.4 | Add the codes of section 13. |
| [Threat model](../threat-model.md) | new section | Summarize section 11. |

The control channel ([Control channel](control.md)) gains no method: shares
are administered only on the control plane.

## 13. Error codes

| Code | What happened | Hint | Surface |
|---|---|---|---|
| `share_code_invalid` | The share link is not valid or was already used. | Ask the person who shared the machine for a new link. | A |
| `share_expired` | The share or its link has expired. | Ask the person who shared the machine to share it again. | A |
| `share_revoked` | The person who shared the machine revoked the share. | Ask them to share the machine again if you still need it. | A |
| `share_locked_network` | Sharing is not available in a network with network lock. | Use a network without network lock, or end every share before enabling it. | A |

Existing codes cover the rest: `invalid_argument`, `invalid_policy`,
`name_taken`, `resource_limit`, `rate_limited` and `not_found`.

## 14. Administration interface

Not part of the wire protocol; these points keep the protocol's guarantees
visible to people.

* **Sharing.** One action on a machine: the interface shows the ports that will
  be shared (the machine's currently published ports), lets the sharer narrow
  them and set an end date, and produces the link. The list of shares shows
  each one's state, the shared ports, the receiving network once accepted,
  and a revoke action.
* **Keeping ports current.** Because `ports` is a snapshot, each share offers
  one action, "Sync with published ports", that replaces `ports` with the ports
  the machine publishes now. The interface shows which ports it adds and
  removes before applying it.
* **Offline limit.** The default (1 hour) applies without any action and is
  shown on the share. It can be changed only under the share's advanced
  settings, as one line with the choices 1 hour, 1 day and no limit, labelled
  "Stops working after being offline for" (Chinese: 断开多久后自动失效).
  Choosing no limit shows one sentence on its cost: a machine that is offline
  keeps the share working until it reconnects, even after a revoke. The
  receiver sees the value but cannot change it.
* **Accepting.** Opening the link shows who shares which machine and which
  ports. One action accepts it. Before confirming, the interface shows the
  name the machine will get (editable) and the rule that will be added, as a
  diff: "Nodes in this network → `<name>`, on the ports it shares". It adds no
  rule in the other direction.
* **Afterwards.** The machine appears among the receiver's nodes marked as
  shared by the sharer. Rules show `*` as "nodes in this network". Renames
  and removal show the policy diff; ended shares show why they ended.
* **Limits.** A share that cannot be fully projected (section 6.2) is shown as
  limited, in one sentence that says what happened and what to do. Suggested
  text for the sharer: "Some devices in <receiver> can't reach <machine>
  because your network has no free addresses left. Remove unused devices to
  make room." For the receiver: "Some devices in this network can't reach
  <name> because <sharer>'s network is full. Ask <sharer> to make room."
