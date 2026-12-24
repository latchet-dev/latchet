# Sharing a node

A share lets the administrator of one network (the *sharer*) make one of its
nodes reachable from another network (the *receiver*). In the receiving network
the shared node looks like an ordinary node with a name from that network, and
the receiving network's policy decides who reaches it. The sharer decides which
ports are shared and can end the share at any time. The shared node can never
open a connection into the receiving network.

Sharing is for "let a friend or another team use this one machine". It is not
cross-organization authorization ([Cross-organization
authorization](cross-org.md)); the two do not interact.

Sharing needs a control plane that serves many networks. The hosted service
implements it; the open-source `latchet-server` serves one network and does not.
The node and relay parts are open source.

The key words MUST, MUST NOT, REQUIRED, SHOULD, SHOULD NOT, MAY and OPTIONAL are
to be interpreted as described in RFC 2119.

## 1. Terms

| Term | Meaning |
|---|---|
| `X` | The sharer network |
| `Y` | The receiver network |
| `S` | The shared node; it stays a member of `X` only |
| `R` | A node registered in `Y` |
| foreign node | A node seen in a network it is not registered in: `S` in `Y`, `R` in `X` |
| scope | The ports of `S` that `Y` may be allowed to reach |
| label | The first label of a network's suffix, cut to 20 bytes without a trailing `-` |

Both networks belong to the same control plane. A node key is registered in at
most one network of a control plane.

Only `S` and the relays need to know about sharing. `R` sees `S` as an ordinary
peer without tags, so a node of the receiving network needs no particular
release.

## 2. The share

Shares are state of the control plane, managed only through its administration
interface. No control channel method, SDK call or node-side command creates,
accepts, changes or ends one.

| Field | Meaning |
|---|---|
| `id` | Random identifier for the administration interface; never part of the link |
| `X`, `S` | Sharer network and shared node |
| `ports` | Scope: `1..64` single ports, each `tcp:<port>` or `udp:<port>`, or `*` alone for every port `S` publishes |
| `secret_hash` | `SHA-256` of the link secret; deleted when the share is accepted or ends |
| `link_expires_at` | 7 days after creation |
| `expires_at` | Optional end of the share |
| `created_by` | The administrator who created it |
| `Y`, `name`, `accepted_by`, `accepted_at` | Set on acceptance; `name` is `S`'s name in `Y` |
| `ended_at`, `end_reason` | `revoked`, `removed`, `expired` or `node_removed` |

* `ports` defaults to the single ports `S` publishes when the share is created.
  It is a snapshot: a port published later is not shared until the sharer adds
  it. A shared port stays shared when another service on `S` uses it later.
* `*` follows what `S` publishes: a port published later is reachable for `Y`
  too, also through `latchet expose add all`. It MUST be chosen explicitly, and
  an interface that offers it says so. `S` still refuses every port it does not
  publish. Port ranges MUST be refused.
* The secret is 16 bytes from the operating system CSPRNG. It is carried in the
  fragment of the link and sent only in a request body, so it does not reach
  access logs. The control plane finds the share by the hash of the secret.
* A link is single use. An unknown, used, expired or revoked link always answers
  `share_link_invalid`.

### 2.1 Who may act

Every action needs a signed-in person who is an administrator of the network it
changes. API tokens cannot act on shares.

| Action | Who |
|---|---|
| Create, change `ports` or `expires_at`, revoke | administrator of `X` |
| View a link, accept, remove | administrator of `Y`, holding the link for the first two |
| Write rules for `S` in `Y` | whoever may change the policy of `Y` |

Creating, viewing, accepting, changing and ending a share are written to the
audit log of `X`; accepting, changes and ending also to that of `Y`. An entry
never describes the other network's policy.

### 2.2 Creating

The control plane refuses:

* an ephemeral, expired or removed node, or a foreign node (`invalid_argument`);
* a locked network, on either side, now or when accepting (`invalid_argument`);
* a node that has not declared `accept_shared_peers` (section 4.1). The error
  says to upgrade that machine;
* a network that uses a dedicated relay that does not support sharing, and a
  network over a limit of section 8 (`resource_limit`).

### 2.3 Accepting

Before accepting, the administrator sees the sharer's organization and network,
the machine's name, the ports, the end date, the name the machine will get, the
rule that will be added, and what the sharer will learn (section 7.3).

Accepting is one transaction. It locks both networks in the order of their ids,
checks the share again, assigns the name (section 5), records the acceptance and
applies one policy change to `Y`:

~~~
{"src": ["*"], "dst": ["shared:<name>"], "ports": ["*"]}
~~~

`ports` is `*` because the scope already bounds it. The change needs the same
permission, validation, version and history entry as any other policy change by
that administrator. If the policy cannot be applied, nothing is accepted and the
link stays usable. Afterwards the rule is an ordinary rule.

The control plane refuses `Y == X`; an `S` already shared into `Y`
(`invalid_argument`); and a limit of section 8 (`resource_limit`).

### 2.4 Ending

A share ends when either side ends it, at `expires_at`, or when `S` is removed,
logs out, expires or registers again with a new key, or either network is
deleted. Turning on the network lock of either network ends its shares, because
no locked network accepts a foreign node. An ended share never becomes active
again.

While the organization of either network is suspended the share is inactive: it
has the effect of an ended share, and works again when the suspension is lifted.

Ending a share does not change `Y`'s policy. Rules that name it match nothing.

## 3. Policy

`Y`'s policy gains one selector, `shared:<name>`, which matches the foreign node
of that name while its share is active.

* It is allowed only in `rules[].dst` and `tests[].dst`; anywhere else the
  document fails with `invalid_policy`.
* `*`, `tag:` and `node:` match only nodes registered in the network. They never
  match a foreign node, in any position.
* A name that no share of the network ever had, and `node:` with the name of a
  foreign node, fail with `invalid_policy`. The names of ended shares MUST stay
  valid, so that ending a share never blocks a later policy change.
* An interface that shows `*` calls it "nodes in this network".

For every `R`, `R` may reach `S` on the ports that `Y`'s policy allows and that
are also in the scope. Nothing allows the other direction. `X`'s policy has no
part in it.

Tests evaluate `Y`'s policy without the scope. An explanation for a port outside
the scope says that the port is not shared, whether or not `S` publishes it. An
access request for `S` is answered the same way in both cases, and approving one
writes `shared:`, not `node:`.

A foreign node is never a router, route source, gateway, public ingress target,
custom name target, connector, or parent of delegated keys in the network it is
foreign to. The control plane MUST refuse a request that would make it one. It
never plans a peer relay for a foreign node. An unmodified `R` may
probe one; the probe fails and the path is not used. `S` ignores peer relay
messages from a foreign peer.

## 4. Network maps

### 4.1 `accept_shared_peers`

`S` calls the control method `accept_shared_peers` (parameters `{}`, result
`{}`) once per connection, before `watch_netmap`, and does not wait for the
answer. An older server answers `unknown_method`; the node carries on.

A node that does not know the member `shared` rejects the whole map. Therefore,
on a connection that has not called the method, the control plane MUST NOT send
a foreign peer, a `shared` relay or a ticket with `xn`, and MUST leave `S` out of every `R`'s map.
The control plane remembers the declaration per node, so `R`'s maps stay the same
while `S` reconnects. A declaration it fails to record still counts as made: it
tries again at `watch_netmap` and withdraws nothing. `watch_netmap` on a connection that has not declared clears
it; `register` and a disconnect do not. A node that was downgraded therefore
loses its shares until it is upgraded, not its own network.

### 4.2 Entries

When `R` may reach `S` on at least one port, each appears in the other's map.
When not, neither does.

| Member | `S` in `R`'s map | `R` in `S`'s map |
|---|---|---|
| `key`, `online`, `paused`, `endpoints` | as for any peer | as for any peer |
| `name` | the share's `name` | section 5 |
| `ip6` | derived from `Y`'s network id | derived from `X`'s network id |
| `tags` | `[]` | `[]` |
| `services` | published services within the scope | `[]` |
| `allow_out` | the allowed ports | `[]` |
| `allow_in` | `[]` | the allowed ports |
| `offers` | absent | absent |
| `shared` | absent | `true` |

`home_relay` is the viewer's entry for the peer's home relay, or, when the
viewer does not have that relay, the relay with the lowest id that both have.
The relays added to `S`'s list below count as relays of `S`.

Two networks may be served by different relays. When the lists of `S` and `Y`
have no relay in common, the control plane adds to `relays[]` of `S` the relay of
`Y` with the lowest id, marked `"shared": true`. It takes a relay dedicated to
`Y`'s organization only when there is no other, and a relay already added for
another share counts as common. It adds only a relay that supports `xn`
(section 6). `S` connects to it only to be reachable by
foreign peers: it MUST NOT choose it as its home relay, use it for a peer of its
own network, or use it for multihop. The lists of `R` never change, so sharing
gives no network access to relays it does not otherwise have.

When `R` is itself shared into `X`, `S` and `R` see one entry for each other. It
carries the name from the share and the permissions of both shares, and `shared`
is `true` for each node that has a foreign peer it may accept from.

### 4.3 Rules for `S`

`S` checks every full map and the result of every delta, and rejects the map
when a peer with `shared`:

* has tags or `offers`;
* is named by `routes_out[].via`, `routes_out[].standby`, `routes_in[].src`,
  `names[].targets` or `endpoints[].target`.

A node of a locked network rejects a map with a `shared` peer.

`S` shows a foreign peer as `shared` in its status output, in the peer
information of an accepted connection, and in the PROXY header as TLV `0xE2` with
the value `0x01` ([PROXY protocol version 2 header](local-services.md)). Applications MUST use
that mark, not the shape of a name, to tell a foreign peer from one of their own
network.

The receiving network chooses the names of foreign peers. `S` MUST NOT offer the
name of a foreign peer with an empty `allow_out` to the rest of its machine: not
in the hosts file, a resolver, or the rules of its local proxy.

When the scope is `*`, the rules of `Y` for `S` may name at most 256 different
ports and ranges. A policy above that is refused, and rules above it that were
applied before the scope became `*` have no effect.

`S` MUST NOT use multihop toward a foreign peer.

### 4.4 Delivery

These changes reach the other side's maps: accepting, changing or ending a share,
suspension, `Y`'s policy, the nodes of `Y`, the name, services, addresses, home
relay and state of `S`, and the relay list of either network.

One share can also change another. A relay added for one receiving network may
serve a second one, and the shares divide the room in `S`'s map (section 8).
When the relays added to `S` or the nodes left out of its map change, the control
plane MUST also send new maps to every other receiving network of `S` in which
the `home_relay` of `S` changes, or a node starts or stops seeing `S`.

* Accepting, narrowing, ending and suspending commit together with the
  notification of both networks, which are locked in the order of their ids.
  Every other change commits in its own network first and reaches the other side
  through a separate step that survives a restart. No node request waits for a
  lock of another network.
* A change that takes access away is sent at once. Other changes are combined to
  at most one map per second and receiving node, over all its shares; changes
  only to state, addresses or services are combined over 10 seconds.
* A change in `Y` wakes `S` only, not the rest of `X`.
* A map sent to `S` always has a higher `version` than any map sent to `S`
  before, also after a share ends. Versions of other nodes do not change.
* `S` receives full maps. The change history of `Y` includes its foreign nodes,
  so the nodes of `Y` keep receiving deltas and learn when a foreign node leaves.
* Like every node, `S` receives a full map with a new ticket well before the old
  one expires, even when nothing changed ([Network map](netmap.md)).

## 5. Names

The name of `S` in `Y` is a single label in node name grammar. The default is
`<node>-<label>` with `S`'s name and `X`'s label; the administrator of `Y` can
change it before accepting. The name of `R` in `X` is `<node>-<label>` with
`R`'s name and `Y`'s label. `<node>` is shortened to fit 63 bytes, and a taken
name gets `-2`, `-3` and so on.

When a share is accepted, its name must be free: not used by a node, a foreign
node, a custom name or a managed service of the network, not named by the policy
or a pending proposal with `node:` or `shared:`, not a reserved node name, and
never used by an earlier share of the network. Registering, renaming and creating
names keep their own rules and in addition treat the name of a share that has not
ended as taken, so no later machine inherits rules written for an earlier one.
The control plane has to enforce all of this; nodes do not check it.
Names of `R` in `X` do not block registration: a node of `X` that registers such
a name gets it, and the foreign node is numbered instead.

## 6. Relays

The ticket of `S` gains the optional claim `xn`: `1..8` network ids in text
form, sorted by that text, unique and different from `net`. They are the networks `S` is
shared into. No other node's ticket changes, and the payload stays within 512
bytes. A relay rejects a malformed `xn` with `ticket_invalid`.

An older relay rejects a ticket with `xn`, which would cut `S` off from that
relay in its own network too. While any relay of `X` does not support `xn`, all
shares of `S` are inactive and its ticket carries no `xn`. When `S` and `Y` have
no relay in common and none of `Y`'s can be added, only the share with `Y` is
inactive, and `xn` does not name `Y`. A relay is marked as supporting `xn` before
use, and unmarked before it is downgraded.

* When `xn` gains or loses a network, `S` authenticates again to every relay it is
  connected to within 5 seconds, and retries until it succeeds.
* A relay takes `xn` from a ticket whose `exp` is at least that of the ticket it
  last took it from.
* A `SEND` from a session of network `a` reaches the session `B` of the target
  key when `B.net == a`; otherwise when `a` is in `B.xn` or `B.net` is in the
  sender's `xn`. Otherwise the relay answers as if the target were not
  connected. The exit relay of a multihop path knows only the sender's network,
  so it delivers when that is `B.net` or in `B.xn`; this is enough because `S`
  never uses multihop toward a foreign peer.
* Traffic counts against the network that sent it, as within a network. What
  receivers download from `S` through a relay therefore counts against `X`; the
  interface shows it with the share.
* A peer relay never forwards for a foreign node.

The relay only decides whose packets may be passed on. `S` decides access: it
accepts a session only from a key in its applied map, on ports that map allows.

## 7. Security

### 7.1 Ending access

After a share is ended or its ports are narrowed, the control plane sends `S` its
new map within 1 second and a connected `S` enforces it within 5 seconds:
connections on ports no longer shared are reset, and connections of a removed
peer are closed. `S` enforces this alone; nothing depends on the receiver's
nodes.

`S` may be running without a connection to the control plane. It MUST drop every
foreign peer when the relay ticket of its applied map expires, checked by a
timer as well as on wake from sleep, before it accepts another stream. The time
left is `exp - server_time` of the map, counted from its arrival; elapsed time is
the larger of the monotonic and the wall clock difference, so sleep counts and a
wrong clock does not matter. A map that carries the same ticket again does not
extend the time. This is a local change that keeps the applied version, so `S`
applies the next map even when it has that version, and the peers are back. A ticket lives at most 1 hour, so
ending a share takes effect within about an hour in the worst case. Peers of
`S`'s own network are not affected.

Withdrawing a published port on `S` stops new connections and leaves open ones,
as it does within a network. Removing the port from the share closes them.

### 7.2 What cannot happen

* A compromised node cannot share itself, accept a share or widen one.
* `Y` gets nothing in `X` except `S`, and nothing on `S` outside the scope. `S`'s
  routes, gateways and peer relay role are not available to `Y`.
* `S` can reach no port, route or service in `Y`, even when compromised. It can at
  most hold an authenticated session with, and ping, a node that may reach it.
  Only a share in the other direction changes that.
* Tags do not cross. A rule written for `*` or a tag never applies to a foreign
  node.
* Names are single labels under the network's own suffix, so a share cannot
  answer for a domain outside it.
* Someone who intercepts an unused link can accept it into their own network. The
  link works once and for 7 days; the sharer sees at once which network accepted
  and can end the share.

### 7.3 What each side learns

| Side | Learns |
|---|---|
| `Y`, about `S` | its key, name, shared services, online state, public and local network addresses, and the sharer's organization and network name |
| `X`, about `Y` | the receiving organization and network name, and for every node of `Y` allowed to reach `S`: its key, name, online state, public and local network addresses |

With the rule added on acceptance that is every node of `Y`, so the accept page
says so. Neither side learns the other's policy, tags or other nodes. Two
receivers of the same machine can recognize it by its key.

Connections to `S` appear in the connection events of `X` with the name and
network label of the foreign node.

## 8. Limits

| Limit | Value |
|---|---|
| ports per share, unless it is `*` | 64 |
| receiving networks per node | 8 |
| unaccepted links per network | 64 |
| accepted shares per network, in each direction | 256 |
| relays added to the map of a shared node | 8 |
| foreign nodes in the map of one shared node | 1000, taken in turn from each share, the earliest registered first |
| link lifetime | 7 days |
| views and acceptance attempts | 30 per 15 minutes and address |

Shares do not count toward either network's node limit. A node left out by the
limit does not see `S`, and both sides' interfaces say so. Foreign peers are left
out before `S`'s map would exceed a limit of [Network map](netmap.md), so sharing
never costs `S` its own network. Ended shares are kept as long as `Y` exists.
