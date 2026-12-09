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
| 2 | `ports` is a snapshot of the published ports at creation; the interface offers a sync when the machine's published ports differ | A service published later must not become reachable by another network without the sharer seeing it. |
| 3 | Each share has an offline limit set by the sharer: 1 hour (default), 1 day or none; a node that cannot reach the control plane for longer pauses the share and resumes it when it reconnects | The machine is the sharer's and so is the risk that a revocation goes unheard; pausing instead of ending keeps short outages harmless while revocation keeps a fixed bound, and "none" is an explicit choice that trades the bound away. |
| 4 | The sharer sees receiving nodes as `<node>-<label>` | The sharer needs to recognize who connects to its machine in logs and the PROXY header. |
| 5 | Only the receiver administrator's own actions change the receiver policy; a `shared:` name stays reserved while any policy or pending proposal refers to it | The sharer's revoke never depends on the receiver's policy or approval log, every policy change has a real proposal and operator, and a later share can never inherit rules written for an earlier one. |
| 6 | Only the shared node's ticket carries `xn` | Receiving nodes' tickets do not change, and a receiving network is not limited to 8 sharers. |
| 7 | Projected nodes take addresses from a separate block of at most 254 addresses at the top of the sharer's reserved range, never from the pool of its own nodes | A receiving network can never exhaust the sharer's addresses or block its own registrations, and the sharer's map stays bounded. |
| 8 | No new approval log leaf | Acceptance and rename are policy applications by the receiver administrator and are logged as such; ending a share changes no policy. |
| 9 | Sharing is offered by the hosted service only; the open-source `latchet-server` stays single-network | Sharing needs a control plane that serves many networks, and keeping the open-source server to one network keeps it small; the node and relay parts stay open source and tested in the open. |

## Scope

* Sharing needs a control plane that serves more than one network. The
  open-source `latchet-server` serves exactly one network and does not
  implement sharing.
* The node and relay parts of this document (sections 4.5, 7 and 8, and the
  map and ticket members they read) are implemented in the open-source node
  and relay, tested in the open, and covered by `lab/` scenarios.
* The full flow, from creating a share to revoking it across two networks, is
  covered by the hosted service's end-to-end tests.

## 1. Terms

| Term | Meaning |
|---|---|
| sharer network (`X`) | The network the shared node belongs to |
| receiver network (`Y`) | The network that accepted the share |
| shared node (`S`) | The node of `X` that is shared; it stays a member of `X` only |
| native node | A node registered in the network being discussed, as opposed to a shared-in or projected node |
| shared-in node | `S` as seen by `Y`: an entry in `Y` with a `Y` name and a `Y` address |
| projected node | A native node `R` of `Y` as seen by `S`: an entry with an `X` name and an `X` address |
| scope | The ports of `S` the sharer allows `Y` to reach |
| network label | A DNS label of `1..20` bytes in node-name grammar that the control plane assigns to every network and shows to the other side of a share. Labels need not be unique; changing one does not rename existing shared-in or projected nodes |

Both networks are served by the same control plane. Sharing between networks
of different control planes is out of scope. Within one control plane a NodeId
is a native node of at most one network: `register` refuses a key that is
already native to another network or shared into the network it joins
(`invalid_argument`). So a key never appears twice in one map.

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
| `ports` | port list | `1..256` canonical port specifications ([Policy](policy.md) section 2.2, `icmp` excluded) |
| `created_at` | UNIX seconds | |
| `expires_at` | UNIX seconds or null | Optional end of the share, in the future when set |
| `offline_limit` | integer or null | `3600` (default), `86400`, or null for no limit (section 8.1) |
| `offer_hash` | 32 bytes or null | `SHA-256` of the offer secret; set to null when the share is accepted or ends |
| `offer_expires_at` | UNIX seconds | `min(created_at + 604800, expires_at)`: a link is valid for 7 days at most |
| `state` | string | `offered`, `accepted` or `ended` |
| `end_reason` | string or null | `revoked`, `removed`, `expired`, `offer_expired`, `node_removed`, `network_deleted` |

`ports` defaults to the ports `S` publishes when the share is created, written
in canonical form. It is a snapshot: a port `S` publishes later is not shared
until the sharer adds it. When `S` publishes nothing, the sharer picks the
ports. A share with no ports cannot be created (`invalid_argument`).

The offer secret is 16 bytes from the operating system CSPRNG. The link or code
handed to the sharer carries the share `id` and the secret; its text form is
up to the administration interface. The control plane looks the share up by
`id`, compares `SHA-256(secret)` with `offer_hash` in constant time, and stores
only the hash. The secret is single use. Because the lookup uses `id`, a link
to a share that ended still yields the right error (section 2.4).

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
| View an offer, accept | | yes | no | no |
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
  and sets `expires_at` and `offline_limit`. The control plane refuses: an
  ephemeral node (`invalid_argument`); a node of a locked network
  (`share_locked_network`); a network over a quota of section 9
  (`resource_limit`).
* **View.** A signed-in administrator who opens the link sees the sharer's
  label, the machine's name, `ports`, `expires_at` and `offline_limit`.
  Viewing counts toward the acceptance attempt limit (section 9).
* **Accept.** The receiver administrator confirms and picks the receiving
  network (preselected when they have only one). Acceptance is one step:
  the control plane assigns the name (section 5) and the address (section 6),
  and applies the policy change of section 3.4 as a policy application by
  that administrator. It refuses: an unknown `id` or wrong secret
  (`share_code_invalid`); a share that was accepted already
  (`share_code_invalid`); a passed `offer_expires_at` (`share_link_expired`);
  a share that ended by revocation (`share_revoked`) or otherwise
  (`share_expired`); a receiving network that is locked
  (`share_locked_network`); `Y == X`, or `S` already a native or shared-in
  node of `Y` (`invalid_argument`); `S` already accepted into 8 networks, or
  `Y` at its shared-in quota (`resource_limit`); a policy change that
  would be rejected (the error of that rejection, for example
  `invalid_policy` when `Y` already has 4096 rules).
* **Narrow or widen.** The sharer replaces `ports`. Narrowing takes effect
  under the deadlines of section 8. Widening needs no new consent from the
  receiver, because the receiver only gains reach into a machine it does not
  own. A change that would make a compiled list exceed its limit is refused
  (section 3.3).
* **Change the offline limit.** The new value reaches nodes in the next map
  (section 8.1).
* **Revoke.** The sharer ends the share in any state.
* **Remove.** The receiver administrator ends an accepted share.
* **Expire.** At `expires_at` the control plane ends the share as if revoked.
  An offer that is not accepted by `offer_expires_at` ends with
  `offer_expired`.
* **Node removed.** Removing or expiring `S` in `X`, or deleting either
  network, ends the share.

Ending a share changes the state of the share and the maps of `S` and of the
affected nodes of `Y` only. It does not change either network's policy and
does not depend on the receiver's policy or approval log, so nothing on the
receiving side can delay a revoke.

`ended` is terminal. Sharing the node again needs a new share and a new
acceptance.

## 3. Policy

### 3.1 Selectors

The receiver network's policy gains one selector form:

| Form | Matches |
|---|---|
| `shared:<name>` | the shared-in node whose current name in this network is `<name>`, if its share is `accepted`; otherwise nothing |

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

* `shared:<name>` names a name that no share of this network ever had;
* `node:<name>` names a shared-in node (the hint tells the author to use
  `shared:<name>`);
* `shared:` appears where the table above says no;
* one rule has a `shared:` selector in both `src` and `dst`.

A `shared:<name>` whose share has ended stays valid and matches nothing, in
the same way a `node:<name>` of a removed node does. Two shared-in nodes never
reach each other through the receiver network: even when they come from the
same sharer, nothing in `Y` grants it.

Tests evaluate `allowed_Y` only (section 3.3), without the scope, so a sharer
narrowing its ports never makes a receiver's test fail. Policy explanations in
`Y` MUST NOT say whether `S` publishes a port outside the scope: such a port is
reported as outside the share, whatever `S` publishes.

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

Each resulting list obeys the 256-entry limit of [Network map](netmap.md)
section 3. A policy application in either network, a change of `ports` or an
acceptance that would make any compiled cross-network list exceed it is
refused with `resource_limit`. The message says that the combination with a
share is too fragmented and MUST NOT describe the other network's policy or
scope.

No public ingress implicit permission ([Policy](policy.md) section 5) ever
involves a shared-in or projected node.

### 3.4 Policy changes on acceptance and rename

Only two actions change the receiver policy because of a share, and both are
taken by the receiver administrator. Each is one policy application through
the normal path ([Approval log](approvals.md) section 2): it is validated like
any other, carries that administrator's proposal and operator, and fails with
the usual errors when the receiver policy cannot be applied.

| Action | Change |
|---|---|
| acceptance | add `{"src": ["*"], "dst": ["shared:<name>"], "ports": ["*"]}` |
| rename from `<old>` to `<new>` | rewrite every `shared:<old>` in rules and tests to `shared:<new>` |

The added rule reads "nodes in this network may reach this machine on the
ports it shares": `ports` is `*` because the scope already bounds it. No rule
in the other direction is added. Afterwards it is an ordinary rule; the
receiver administrator may narrow, extend or delete it.

Ending a share changes no policy (section 2.4). Its `shared:` selectors match
nothing, and its name stays reserved while they exist (section 5.1).

## 4. Network map projection

Each side sees the other in its own namespace. A node never learns the name or
address it has in the other network.

### 4.1 Visibility

For a share of `S` accepted by `Y`, and every native node `R` of `Y`:

* `S` appears in `R.peers` if and only if the share is `accepted`,
  `allowed(R, S)` or `allowed(S, R)` (section 3.3) is non-empty, and `R` is
  projected into `X` (section 6.2);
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
| `home_relay` | section 4.4 |
| `services` | the services `S` publishes, restricted to the scope; nothing outside the scope is listed |
| `allow_in`, `allow_out` | section 4.1 |
| `offers` | absent |
| `shared` | `true` |
| `offline_limit` | the share's `offline_limit`; absent when it is null (section 8.1) |

### 4.3 `R` in the map of `S`

| Member | Value |
|---|---|
| `key` | `R`'s NodeId |
| `name` | `R`'s projected name in `X` (section 5.2) |
| `ip` | `R`'s projected address in `X` (section 6.2) |
| `ip6` | derived from `X`'s network id and `R` |
| `tags` | `[]` |
| `online`, `paused`, `endpoints` | as for a native peer |
| `home_relay` | section 4.4 |
| `services` | the services `R` publishes that `allowed(S, R)` covers, or `[]` |
| `allow_in`, `allow_out` | section 4.1 |
| `offers` | absent |
| `shared` | `true` |
| `offline_limit` | the share's `offline_limit`; absent when it is null (section 8.1) |

When two shares relate the same pair (`S` shared into `Y` and `R` shared into
`X`), the entries carry the union of the services each share makes visible,
and the smaller non-null `offline_limit` of the two, omitted only when both are
null. A foreign node has one name and one address in a given network: if `R`
is shared into `X`, its shared-in name and address replace the projected ones
while that share is accepted, and the projected address is released. Such a
change is like a rename: sessions are bound to the NodeId and stay open.

### 4.4 Relay of a foreign peer

`home_relay` names a relay the viewer can use. It is the viewer's relay whose
key equals the key of the peer's home relay; when the viewer has none, it is a
relay present in both nodes' `relays[]` chosen by the control plane, with the
lowest relay id winning; and it is `null` only when the two nodes have no
relay in common. The administration interface then shows that the share works
over direct paths only.

### 4.5 Rules every map obeys

A `shared` peer:

* has `tags: []` and no `offers`;
* is not referenced by `routes_out[].via`, `routes_in[].src`,
  `names[].targets` or `endpoints[].target`;
* is never sent `MULTIHOP_SEND`: cross-network traffic uses direct paths or
  single-relay `SEND` only (section 7).

`shared` is either `true` or absent, and `offline_limit` appears only on a
`shared` peer. A node checks these rules on every full map and again on the
map that results from applying a `netmap_delta`, and rejects the map
(`netmap_invalid`) if they fail. A node writes no tag TLV in the PROXY header
for a `shared` peer, whatever the map says.

## 5. Names

### 5.1 Name of `S` in `Y`

The name is one DNS label in node-name grammar and lives in `Y`'s node-name
namespace ([Identity and credentials](identity.md) section 3). It resolves as
`<name>` and `<name>.<suffix>` of `Y`. It MUST NOT contain a dot: a name such as
`nas.leo` would make operating systems treat `leo` as a DNS routing domain of
its own and send real queries for that zone to Latchet.

The default name is `<node>-<label>`, where `<node>` is `S`'s name in `X` and
`<label>` is `X`'s network label. A taken name is numbered `<node>-<label>-2`
up to `-99`; if all are taken, acceptance fails with `name_taken`. To fit 63
bytes only `<node>` is shortened, and a trailing `-` left by shortening is
removed, so the name always ends in `-<label>` or `-<label>-<n>`: the sharer
never picks a complete label in the receiver's namespace.

A name is taken when it is used by a native node, a shared-in node or a
projected node of `Y`; when it is the first label of a custom name under `Y`'s
suffix; or when the effective policy or a pending proposal of `Y` refers to it
with `node:` or `shared:`. The last case keeps a later share or node from
inheriting rules written for an earlier one, as removed nodes already do.

The receiver administrator may rename `S` at acceptance or later to any name
that is not taken (`name_taken` otherwise). Renaming applies the policy change
of section 3.4, keeps `ip`, and leaves established sessions open. Unlike a
native node's name, a shared-in name is not fixed for the lifetime of the key.

### 5.2 Name of `R` in `X`

The projected name is `<node>-<label>`, with `<node>` the name of `R` in `Y`
and `<label>` the network label of `Y`, built and numbered like section 5.1
against `X`'s taken names. It occupies `X`'s namespace while `R` is projected
into `X`, so a native node registering that name later is numbered instead.
The sharer cannot rename projected nodes. When `R` stops being projected into
`X` the name is released.

## 6. Addresses

### 6.1 Address of `S` in `Y`

The acceptance `ip` is allocated from `Y`'s overlay range, from the same pool
as native nodes, and counts toward that pool's capacity and toward any
decision to grow the range. It is released when the share ends, under the same
rules as the address of a removed node. Acceptance fails with `resource_limit`
when the pool is exhausted. The IPv6 address is derived as for any node; if
its suffix collides with a node already in `Y`, acceptance fails with
`invalid_argument`.

### 6.2 Address of `R` in `X`

Every network has a *projection block*: the highest `/24` of its reserved
overlay range. Native addresses and shared-in addresses are never allocated
from it, and a network that grows its range never grows into it. Projected
addresses come only from it, so at most 254 foreign nodes are projected into
one network at a time. Projections never take an address a native node could
use, and native registration never fails because of them. Nodes route the
block like the rest of the overlay range.

A native node `R` of `Y` is *eligible* in `X` while it would be visible to `S`
under section 4.1. Eligible nodes receive addresses in the order they became
eligible, ties broken by NodeId, and keep their address while they stay
eligible. When the block is full, a newly eligible node waits and is not
projected; by section 4.1 it does not see `S` either. A released address is
reused only after every other free address in the block, so an address does
not pass quickly from one foreign machine to another. A node whose derived
IPv6 suffix collides with a node in `X` is not projected.

The administration interface shows a share as limited while any eligible node
waits (section 14).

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
change. A relay rejects a ticket whose `xn` is empty, longer than 8, unsorted,
duplicated, contains `net` or is `null`, with `0x02` `ticket_invalid`.

Rules for the control plane:

* it issues a new ticket in a full `netmap` (not a `netmap_delta`, which
  carries no ticket) within 1 second of any change to the set of receiver
  networks of `S`;
* every ticket it issues to a node has an `exp` strictly greater than that of
  every earlier ticket of the same node, so a ticket's `exp` orders it;
* the lifetime of a ticket that carries `xn` does not exceed the smallest
  non-null `offline_limit` of the shares it lists (section 8.1).

Rules for the node:

* when its ticket's `xn` changes in any way, it authenticates again with the
  new ticket to every relay it holds a session with, within 5 seconds;
* when `xn` lost an entry and that authentication fails, it stops sending
  anything on that relay session, including `KEEPALIVE`, so the relay drops
  the session after 60 seconds of silence.

Rules for the relay: it takes `xn` from the authenticating ticket only when the
ticket's `exp` is greater than or equal to the `exp` of the ticket the session
last took `xn` from, and otherwise keeps the stored list. With the strictly
increasing `exp` above, an older ticket can never put a removed network back,
and a newer ticket always applies, even within the same second.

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

When more than one session matches rule 2 (possible only for a relay that
serves several control planes), the one whose network id is smallest in byte
order wins. When none matches, the relay behaves exactly as if `dst` had no
session at all (`PEER_GONE` under the existing rate limits), so a `SEND`
cannot be used to learn whether a key is connected in some other network.

A forwarded cross-network `SEND` counts as received traffic of network `a`
and as sent traffic of network `B.net`, and is dropped when either network is
over its relay byte budget.

A relay keeps at most 16 sessions per NodeId across networks and refuses
`AUTH` that would create a 17th with `0x06` `rate_limited`. Re-authentication
that replaces a session of the same `(net, node)` takes no new slot. This
bounds the lookup above.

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
| `S` re-authenticates to its relays with the new `xn` | within 5 seconds of applying the map (section 7.1) |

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
it. Reaching the limit *pauses* the share on that node; it does not end the
share. The node resumes it by itself as soon as it reaches the control plane
again and applies a fresh map. The limit balances availability against the
revocation deadline: a short control plane outage should not cut users off
from machines shared with them, and a revoke should still take effect within
a known time on a machine that is running but cannot reach the control plane.

* **Delivery.** The control plane copies the share's `offline_limit` into the
  peer entry on both sides (`peers[].offline_limit`, sections 4.2 and 4.3) and
  pushes new maps when the sharer changes it. Each node learns the value only
  from its applied map.
* **Clock.** A node measures the time since it last received a frame on an
  authenticated control connection, with a clock that keeps counting while the
  device sleeps (for example `CLOCK_BOOTTIME` on Linux or the continuous time
  base on Apple platforms). A node that cannot measure time spent asleep MUST
  treat waking from sleep as reaching every limit.
* **Pause.** When that time reaches a peer's `offline_limit`, the node MUST
  treat the peer as removed (section 8) until it applies a map received on a
  new control connection. The check holds at all times, including when the
  node leaves silent mode or wakes from sleep, before it accepts or opens any
  stream with that peer. Native peers and `shared` peers without
  `offline_limit` are not affected.
* **Tickets.** The lifetime of a ticket that carries `xn` is bounded by the
  smallest non-null `offline_limit` (section 7.1), so relay forwarding stops on
  the same schedule.
* **Worst case.** With a limit of `L` seconds, a revoke, removal, expiry or
  narrowing takes effect within `L + 6.5` seconds even on a node that cannot
  reach the control plane: 3606.5 seconds with the default, 86406.5 with one
  day. The time counts from the last frame received, so detecting the lost
  connection adds nothing.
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
| accepted shares per sharer network | 256 | `resource_limit` at acceptance |
| shared-in nodes per receiver network | 256 | `resource_limit` at acceptance |
| projected nodes per network | 254 (the projection block) | further eligible nodes wait (section 6.2) |
| `ports` entries per share | 256 | `invalid_argument` |
| changes to one share (`ports`, `expires_at`, `offline_limit`) and renames of one shared-in node | 10 per minute | `rate_limited` |
| offer lifetime | at most 7 days | `share_link_expired` |
| ended shares kept | 30 days after ending, then deleted | |
| offer views and acceptance attempts | 10 per minute per account and per source IP | `rate_limited` |
| relay sessions per NodeId on one relay | 16 | `AUTH_ERR` `0x06` |

Shared-in nodes count toward the address capacity of the receiving network.
Shared-in and projected nodes count toward the `0..10000` peer limit of a map;
the projection block bounds what any one node of `X` can see from other
networks to 254 peers. Relays apply their existing per-source limits to
cross-network `SEND`.

## 10. Interaction with other features

| Feature | Rule |
|---|---|
| Network lock ([Network lock (experimental)](lock.md)) | A locked network can neither share nor receive (`share_locked_network`). The control plane refuses to enable lock in a network with a share that is not `ended`, in either direction (`share_locked_network`). A node of a locked network rejects as `netmap_invalid` any map with a `shared` peer or a ticket with `xn`, so a compromised control plane cannot use sharing to get around the lock. |
| Routes | A shared-in node can be neither router nor route source in the receiving network, and a projected node in neither role in the sharer network. `S` keeps its routes in `X`. |
| Public ingress | A shared-in node can be neither gateway nor target in the receiving network. `S` keeps any role it has in `X`. |
| Custom names | `names[]` never targets a shared-in or projected node; the sharer's custom names are not carried over. |
| Delegated keys | Children minted by `S` are native nodes of `X` and are not shared. |
| Policy suggestions | Connection events that involve a `shared` peer never produce suggestions in the sharer network; in the receiving network, suggestions name the shared-in node with `shared:`. |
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
sides see `tags: []`, nodes reject a `shared` peer with tags, `tag:` and `*`
never match a shared-in node, and the PROXY header carries no tags for a
`shared` peer. A sharer therefore cannot borrow a privileged tag in the
receiving network, and a rule written for "every node" never grants anything
to or from a foreign machine. Local services that authorize by name must not
trust name patterns: the receiver controls the names its nodes have in `X` up
to the `-<label>` ending.

### 11.3 Port overreach

The receiving network cannot reach ports outside the scope: the control plane
intersects the receiver policy with the scope (section 3.3), `S` enforces
`allow_in` and its own published ports on every stream, and neither `services`
in the receiver's map nor policy explanations in `Y` reveal ports outside the
scope. Widening the scope requires the sharer.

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
add a DNS routing domain or answer for a name outside the suffix. They never
take the first label of an existing custom name. Default names always end in
the other network's label, and the receiver sees and can change the name
before the share becomes reachable.

### 11.6 What each side learns

| Learner | Learns | Does not learn |
|---|---|---|
| Receiver network, about `S` | NodeId; name in `X` and `X`'s label (inside the default name); scoped services and their availability; the share's offline limit; online and paused state; endpoints (public addresses, needed for direct paths); home relay | `S`'s tags, its address in `X`, other published ports, any other node or the policy of `X` |
| Sharer network, about `Y` | `Y`'s label and the network that accepted; for each projected `R`: NodeId, name, online state, endpoints, home relay and the services `S` may reach; how many eligible nodes wait for an address | `Y`'s policy, tags, other nodes, the name and address `S` has in `Y` |

The NodeId of `S` is the same in every network it is shared into, so receivers
can tell that they received the same machine. Endpoints reveal public IP
addresses in both directions, as they do between native peers. Errors caused
by the combination of the two networks' settings (section 3.3) do not describe
the other network's settings.

### 11.7 Quotas and abuse

The offer secret is 128 bits from the CSPRNG, stored hashed, compared in
constant time, single use and valid for at most 7 days; viewing and accepting
are rate limited per account and source address. The projection block keeps
a receiving network from consuming the sharer's addresses or growing the
sharer's maps beyond 254 foreign peers, and native registration never
competes with it. The limits of section 9 bound what one share, node or
network can allocate in the other network, how often a share can make the
control plane push maps, and how long ended shares are kept. Relay state per
NodeId is bounded (section 7.3), and cross-network relay traffic is charged to
both networks.

## 12. Changes to other documents

These edits are applied when this draft is accepted. Until then the documents
below stay as they are.

| Document | Section | Change |
|---|---|---|
| [Protocol version](compat.md) | intro, 2 | Protocol version becomes 2. Version-1 nodes are refused at `register` with `version_unsupported`, as for any version mismatch. No mixed mode. |
| [Protocol version](compat.md) | 3 | Every relay a control plane uses MUST run version 2 before that control plane accepts any share: a version-1 relay rejects a ticket with `xn`, which would cut `S` off from relays in its own network too. |
| [Latchet protocol specification](README.md) | intro, Protocol version | The version is carried only in `register.protocol`; the ALPN names stay `latchet/1`, `latchet-ctl/1` and `latchet-relay/1` in every version, as [Protocol version](compat.md) section 1 already says. Replace "version 1" with "version 2". |
| [Latchet protocol specification](README.md) | Documents | Add this document. |
| [Latchet protocol specification](README.md) | Terminology | Add *share*, *shared-in node*, *projected node*; *peer* becomes "another node in the same network, or a node visible through a share". |
| [Latchet protocol specification](README.md) | Security invariant 2 | Add: "or is visible through an accepted share ([Sharing a node](sharing.md) section 4)". |
| [Control channel](control.md) | 5, 6.1 | `protocol` is `2`. `register` refuses a key that is native to another network of the control plane or shared into this one (`invalid_argument`). |
| [Identity and credentials](identity.md) | intro | "Version 1" becomes "Version 2". |
| [Identity and credentials](identity.md) | 3 | Shared-in names occupy the receiving namespace and may be renamed; projected names occupy the sharer namespace; the taken-name set of section 5.1 applies to native registration too. |
| [Identity and credentials](identity.md) | 5.1 | Shared-in addresses come from the native pool; the projection block (section 6.2) is excluded from native allocation and from range growth. |
| [Identity and credentials](identity.md) | 5.2 | `ip6` of a shared or projected peer is derived from the viewing network's id; collisions refuse acceptance or projection. |
| [Policy](policy.md) | 2.1 | Add `shared:<name>`; `*`, `tag:` and `node:` match native nodes only (section 3.1). |
| [Policy](policy.md) | 2, 3, 6, 7 | Positions where `shared:` is allowed, the new `invalid_policy` cases and test evaluation (section 3.2). |
| [Policy](policy.md) | 5 | Compilation of cross-network pairs and the 256-entry refusal (section 3.3); ingress implicit permissions never involve shared or projected nodes. |
| [Network map](netmap.md) | 1.2 | New optional members `shared` (only `true`) and `offline_limit` (`3600` or `86400`, only on `shared` peers). |
| [Network map](netmap.md) | 1.4 | The payload may carry `xn`; ticket `exp` strictly increases per node; a ticket with `xn` lives no longer than the smallest non-null `offline_limit` of its shares (section 7.1). |
| [Network map](netmap.md) | 2 | Visibility and permissions of shared and projected peers (section 4.1); relay choice for foreign peers (section 4.4). |
| [Network map](netmap.md) | 4 | Nodes MUST NOT use multihop toward a `shared` peer. |
| [Network map](netmap.md) | 6 | New checks: the rules of section 4.5, also on the result of every delta; `xn`, when present, is `1..8` sorted unique network ids none equal to `network.id`. |
| [Network map](netmap.md) | 7 | A change of `xn` is delivered in a full map. |
| [Relay](relay.md) | 6 | Optional claim `xn` and its validation (section 7.1); payload limit stays 512 bytes. |
| [Relay](relay.md) | 5, 7 | Replace "Cross-network forwarding is strictly forbidden" with the rule of section 7.3: `PEER_GONE` equivalence, traffic charged to both networks, the 16-sessions-per-NodeId bound, and when a re-authentication replaces the stored `xn`. |
| [Relay](relay.md) | 2.2 | State that `TRANSIT` never crosses networks. |
| [Path layer](path.md) | 6 | Nodes re-authenticate within 5 seconds when their ticket's `xn` changes, and fall silent on a session whose re-authentication after a removal failed (section 7.1). |
| [Peer sessions (QUIC)](session.md) | 8 | Add the offline limit rule for `shared` peers, including the clock and the checks on wake and on leaving silent mode (section 8.1). |
| [PROXY protocol version 2 header](local-services.md) | 2 | A `shared` peer has no `0xE1` TLVs; `0xE0` carries its name in the receiving node's network. |
| [Network lock (experimental)](lock.md) | 5 | A node of a locked network rejects any map with a `shared` peer or a ticket with `xn`. |
| [Network lock (experimental)](lock.md) | 6 | The server refuses shares in locked networks and refuses to enable lock while shares exist. |
| [Error codes](errors.md) | 2.4 | Add the codes of section 13. |
| [Threat model](../threat-model.md) | new section | Summarize section 11. |

The control channel gains no method: shares are administered only on the
control plane. New parsing paths get fuzz targets as every network parser
does: the ticket payload with `xn`, maps and deltas with `shared` and
`offline_limit`, and policy documents with `shared:` selectors.

## 13. Error codes

| Code | What happened | Hint | Surface |
|---|---|---|---|
| `share_code_invalid` | The share link is not valid or was already used. | Ask the person who shared the machine for a new link. | A |
| `share_link_expired` | The share link expired before it was accepted. | Ask the person who shared the machine for a new link. | A |
| `share_expired` | The share has reached its end date. | Ask the person who shared the machine to share it again. | A |
| `share_revoked` | The person who shared the machine revoked the share. | Ask them to share the machine again if you still need it. | A |
| `share_locked_network` | Sharing is not available in a network with network lock. | Use a network without network lock, or end every share before enabling it. | A |

Existing codes cover the rest: `invalid_argument`, `invalid_policy`,
`name_taken`, `resource_limit`, `rate_limited` and `not_found`.

## 14. Administration interface

Not part of the wire protocol; these points keep the protocol's guarantees
visible to people.

* **Sharing.** One action on a machine shares its currently published ports
  with no end date and the default offline limit. Narrowing the ports, an end
  date and the offline limit sit in an optional section. When the machine
  publishes nothing, the sharer picks the ports. The list of shares shows
  each one's state, the shared ports, the receiving network once accepted,
  and a revoke action.
* **Keeping ports current.** Because `ports` is a snapshot, the interface
  compares it with what the machine publishes. Only when they differ does
  the share show one line, for example "nas now also publishes tcp:8080. Add
  it to this share?", with a one-step "Sync with published ports" that shows
  which ports it adds and removes. If the machine publishes nothing at that
  moment, the sync keeps the share as it is and says so.
* **Offline limit.** The default is shown on the share and needs no action:
  "Pauses after 1 hour without a connection to Latchet and resumes when the
  connection is back" (Chinese: 连不上 Latchet 超过 1 小时会暂停，恢复连接后自动继续).
  Changing it is one line under the share's advanced settings, labelled
  "Pauses after being offline for" (Chinese: 断开多久后暂停), with the choices
  1 hour, 1 day and no limit. Choosing no limit shows one sentence on its
  cost: "A machine that can't reach Latchet keeps the share working until it
  reconnects, even after you revoke it." The receiver sees the value but
  cannot change it.
* **Accepting.** Opening the link shows, in one sentence, who shares which
  machine and which ports, and that the other side gets no access to the
  receiver's devices. One action accepts it; the network is preselected when
  the administrator has only one. Before confirming, the interface shows the
  name the machine will get (editable) and the rule that will be added: "Nodes
  in this network → `<name>`, on the ports it shares".
* **Afterwards.** The machine appears among the receiver's nodes marked as
  shared by the sharer. Rules show `*` as "nodes in this network" and the
  rule's `*` ports as "the ports it shares". Choosing a machine in a rule
  editor writes `shared:` or `node:` for the user. Renaming needs no diff: it
  says that the rules follow the new name. A rule naming an ended share is
  shown as "matches nothing: the share ended", with a one-step removal. Ended
  shares show why they ended.
* **Direct paths only.** When the two networks have no relay in common
  (section 4.4), both sides see: "This machine can only be reached directly;
  connections may fail on some networks."
* **Limits.** While some eligible devices wait for an address (section 6.2),
  both sides see one sentence that says what happened and what to do. To the
  receiver: "<n> devices in this network can't reach <name> yet: at most 254
  devices from other networks can connect to <sharer>'s network. Allow only
  the devices that need it." with a link to the rule. To the sharer: "<n>
  devices in <receiver> can't reach <machine> yet: at most 254 devices from
  other networks can connect to your network at once. The other side can
  allow fewer devices, or you can stop other shares."
