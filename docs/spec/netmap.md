# Network map

The network map (netmap) carries a node's view of reachable peers, relays,
compiled permissions, routes, custom names, and public ingress over the control
channel ([Control channel](control.md)). Full `netmap` events replace the node's
entire view atomically.

## 1. Structure

~~~
{
  "version": 42,
  "network": {"id": "u7Ql2mYb9Xe4Tz1pRc3aBw", "suffix": "<suffix>"},
  "self": {"key": "<64 hex>", "name": "api", "ip6": "<derived address>",
           "tags": ["svc"], "expires_at": null},
  "peers": [
    {
      "key": "<64 hex>",
      "name": "db",
      "ip6": "<derived address>",
      "tags": ["db"],
      "online": true,
      "endpoints": [{"addr": "203.0.113.9:41000", "kind": "reflexive"}],
      "home_relay": "r1",
      "services": [{"proto": "tcp", "port": 5432}],
      "allow_in": ["tcp:5432"],
      "allow_out": []
    }
  ],
  "relays": [
    {"id": "r1", "key": "<64 hex>", "udp": ["198.51.100.1:7301"],
     "tcp": ["198.51.100.1:7301"], "region": "default"}
  ],
  "relay_ticket": {"payload": "<base64url>", "sig": "<base64url>"},
  "endpoints": [],
  "server_time": 1760000000
}
~~~

Top-level objects use a strict schema with those eight required members plus the
optional members below, which are omitted when they have no value. Invalid maps
MUST NOT be applied (section 6).

| Member | Type | Limits | Meaning |
|---|---|---|---|
| `version` | integer | `1..(2^53-1)` | Monotonic map version |
| `network` | object | | `{"id": 22 base64url chars, "suffix": 1..253 chars}` |
| `self` | object | | Receiving node's identity and attributes |
| `peers` | array | `0..10000` | Visible peers, sorted by `name` ascending (byte order) |
| `relays` | array | `0..64` | Relays sorted by `id` ascending |
| `relay_ticket` | object | | Node's current relay ticket |
| `endpoints` | array | `0..256` | Assigned public ingress (empty unless gateway) |
| `server_time` | integer | | UNIX seconds when produced |
| `server_key_next` | object | optional | Next server key announcement ([Identity and credentials](identity.md) section 7.4) |
| `names` | array | optional, `0..1024` | Visible custom names |
| `multihop_offers` | array | optional, `0..1024` | Eligible directed relay offers (`mh: true` ticket only) |

### 1.1 `self`

| Member | Type | Limits | Meaning |
|---|---|---|---|
| `key` | string | 64 lowercase hex | Node's NodeId |
| `name` | string | `1..63` chars | Assigned node name |
| `ip6` | string | IPv6 text | Derived IPv6 overlay address |
| `tags` | array of string | `0..16`, sorted, unique | Granted tags |
| `expires_at` | integer or null | | UNIX seconds expiry or null |
| `routes_out` | array | optional, `0..256` | Approved routes usable by this node; absent when none applies |
| `routes_in` | array | optional, `0..256` | Approved routes served as router; absent when none applies |

#### Route objects

```json
{"name": "crm-db", "via": "<64 hex>", "standby": ["<64 hex>"],
 "targets": ["10.20.0.5", "10.20.0.0/24", "*.corp.internal"],
 "ports": ["tcp:5432"]}
```

```json
{"name": "crm-db", "src": ["<64 hex>", "<64 hex>"],
 "targets": ["10.20.0.5", "10.20.0.0/24", "*.corp.internal"],
 "ports": ["tcp:5432"]}
```

| Member | Meaning |
|---|---|
| `name` | Unique route name (`1..63` chars) |
| `via` | Preferred router NodeId (MUST appear in `peers[]`) |
| `standby` | Optional, `routes_out` only: the route's other router NodeIds in order of preference, `1..7` entries, each in `peers[]`, distinct and different from `via`; absent when the route has one router or the connection did not call `accept_route_standby` ([Control channel](control.md) section 6.14). See [Policy](policy.md) section 7.1 |
| `src` | Authorized source NodeIds (sorted ascending, unique) |
| `targets` | Canonical sorted unique targets: IPv4 addresses (byte order), then IPv4 CIDRs `(network, prefix)`, then host names or `*.` patterns (lowercase byte order) |
| `ports` | Canonical port specifications (section 3, plus optional `icmp`) |

Approved routes keep source and router nodes visible in each other's `peers[]`
even when both `allow_in` and `allow_out` are empty.

### 1.2 `peers[]`

| Member | Type | Limits | Meaning |
|---|---|---|---|
| `key` | string | 64 lowercase hex | Peer NodeId |
| `name` | string | `1..63` chars | Peer name |
| `ip6` | string | IPv6 text | Peer derived IPv6 overlay address |
| `tags` | array of string | `0..16`, sorted, unique | Display tags |
| `online` | bool | | Whether peer holds an active control connection |
| `paused` | bool | optional | `true` when peer paused in silent mode (absent = `false`) |
| `endpoints` | array | `0..16` | Reachability candidates sorted by `(kind_rank, ip_octets, port)` |
| `home_relay` | string or null | | Peer's chosen relay id or null |
| `services` | array | `0..256` | Published ports sorted by `(proto, port)` |
| `allow_in` | array of string | `0..256` | Ports this peer may reach on this node |
| `allow_out` | array of string | `0..256` | Ports this node may reach on this peer |
| `offers` | array of string | optional, sorted, unique | Peer-advertised consented roles; the only role is `router` |
| `shared` | bool | optional | `true` for a node of another network that this node is shared with (absent = `false`); see [Sharing a node](sharing.md) section 4 |

Endpoint kinds rank as `host` (0), `reflexive` (1), `manual` (2); duplicate or
unsorted endpoints are invalid.

`services[].proto` is `tcp` or `udp` (`port` `1..65535`).

* A `tcp` service entry may carry `"available": <bool>`. A `udp` entry that
  carries `available` MUST be rejected.
* Absent `available` means no health status.
* A node that receives `available: false` or `paused: true` fails dials locally
  with `service_unavailable` or `peer_paused` before opening a stream
  ([Peer sessions (QUIC)](session.md)).

### 1.3 `relays[]`

| Member | Type | Limits | Meaning |
|---|---|---|---|
| `id` | string | `1..63` chars `[a-z0-9][a-z0-9-]*` | Unique relay identifier |
| `key` | string | 64 lowercase hex | Relay Ed25519 public key |
| `udp` | array of string | `0..2` | UDP endpoints (`<ip>:<port>` or `[<ipv6>]:<port>` with `ipv6`) |
| `tcp` | array of string | `0..2` | TCP/TLS fallback endpoints |
| `region` | string | `1..32` chars `[a-z0-9-]` | Operator region label |
| `shared` | bool | optional | `true` for a relay that is only there to reach nodes of other networks (absent = `false`). A node MUST NOT choose it as its home relay |

`shared` appears in either list only on a connection that called
`accept_shared_peers` ([Control channel](control.md) section 6.15).

At least one of `udp` or `tcp` is non-empty.

### 1.4 `relay_ticket`

| Member | Type | Meaning |
|---|---|---|
| `payload` | string | canonical unpadded base64url of ticket JSON bytes |
| `sig` | string | canonical unpadded base64url 64-byte Ed25519 signature |

Payload JSON: `{"node": "<64 hex>", "net": "<network id>", "exp": <integer>}`
(plus optional claims in [Relay](relay.md) section 6). `node` MUST equal
`self.key`, `net` MUST equal `network.id`, and `sig` MUST verify under the
pinned server key over `relay-ticket/1 || 0x00 || payload bytes`
([signing purposes](README.md#ed25519-signing-purposes)).

Default lifetime is 3600 seconds; servers push refreshed full maps after
`max(lifetime - 2100, lifetime / 3, 5)` seconds (1500 seconds by default).

### 1.5 `endpoints[]`

Present only for nodes carrying the `gateway` tag; each entry specifies a
compiled public ingress:

| Member | Type | Limits | Meaning |
|---|---|---|---|
| `name` | string | `1..63` chars | Unique ingress name |
| `listen` | string | `tcp:<port>` | Gateway public listen port |
| `target` | string | 64 lowercase hex | Target peer NodeId |
| `port` | string | `tcp:<port>` | Port on target node |
| `allow_cidrs` | array of string | `1..64` | Allowed IPv4 source CIDRs |
| `expires_at` | integer or null | | UNIX seconds expiry or null |

Gateways open listeners within 5 seconds of map delivery and close them within
5 seconds of removal or expiry.

### 1.6 `names[]`

~~~
"names": [
  {"name": "api.example.com",
   "targets": [{"kind": "node", "key": "<64 hex>"}, {"kind": "node", "key": "<64 hex>"}]}
]
~~~

| Member | Type | Limits | Meaning |
|---|---|---|---|
| `name` | string | lowercase DNS name (`>= 2` labels, <= 253 bytes; optional leading `*.`) | Resolved name |
| `targets` | array | `1..8` entries, sorted by `key`, unique | Visible target nodes (`self.key` or in `peers[]`) |
| `targets[].kind` | string | `node` | Unknown kinds MUST be rejected |
| `targets[].key` | string | 64 lowercase hex | Target NodeId |

Resolution checks node names (short or `<name>.<suffix>`) before custom names;
among custom names, exact matches precede the longest matching wildcard. Custom
names under `<suffix>` share the node-name namespace: collisions trigger `-2..-99`
numbering in unlocked networks, or `name_taken` in locked networks
([Identity and credentials](identity.md) section 3, [Network lock (experimental)](lock.md) section 1.2).

## 2. Minimisation

For every ordered pair of distinct nodes `(A, B)`, let `allowed(A, B)` be the
ports policy permits `A` to reach on `B` (plus any public ingress permission
`gateway -> target:port`):

* `B` appears in `A.peers` if and only if `allowed(A, B)` is non-empty,
  `allowed(B, A)` is non-empty, or `(A, B)` share an approved policy route as
  source and router.
* In `A.peers`, `B` carries `allow_out = allowed(A, B)` and
  `allow_in = allowed(B, A)`. Servers MUST compile both sides consistently from
  the same effective policy (`allow_out` on A equals `allow_in` on B).
* A peer with empty `allow_in` and `allow_out` MUST NOT appear unless `(A, B)`
  share an approved route.

## 3. Port specifications in `allow_in` and `allow_out`

| Form | Meaning |
|---|---|
| `tcp:<n>` | single TCP port |
| `udp:<n>` | single UDP port |
| `tcp:<lo>-<hi>` | TCP port range (`lo < hi`) |
| `udp:<lo>-<hi>` | UDP port range (`lo < hi`) |
| `*` | all TCP and UDP ports |

Canonical normalisation: expand into `(proto, port)` pairs, merge touching or
overlapping ranges (`lo == hi` written as single port), sort `tcp` before `udp`
and by `lo` ascending, collapse full `1..65535` TCP+UDP coverage into `*`.
Non-canonical lists, uppercase protocols, port 0, or duplicates MUST be rejected.

## 4. Relay inputs and multihop offers

`relays[]` and `relay_ticket` feed platform relay selection
([Path layer](path.md) and [Relay](relay.md)). Peer relays are NOT placed in
`relays[]` and do NOT use `relay_ticket`; they are delivered separately via the
additive `peer_relays` control event with domain-separated `peer-relay-ticket/1`
tickets so 0.2.x strict netmap parsing stays unchanged
([Peer relay](peer-relay.md) section 4 and section 5.4).

### 4.1 Multihop offers

Present only when the ticket carries `mh: true`.
Sorted strictly ascending by `(entry, exit)`, unique, at most 1024 entries:

```json
{"entry": "<16 lowercase hex>", "exit": "<16 lowercase hex>", "predicted_ms": 20, "share": 1000}
```

| Field | Limits | Meaning |
|---|---|---|
| `entry` | 16 lowercase hex | 8-byte entry relay wire ID ([Relay](relay.md) section 2.2); MUST exist in `relays[]` and differ from `exit` |
| `exit` | 16 lowercase hex | 8-byte exit relay wire ID; MUST exist in `relays[]` |
| `predicted_ms` | integer, `0..65535` | Backbone latency estimate in milliseconds |
| `share` | integer, `0..1000` | Eligible fraction in thousandths |

## 5. Refresh and delivery rules

Servers push new maps within 1 second of state changes (registration, disconnect,
endpoint/service/policy/relay/ingress changes, or ticket refresh). Nodes MUST
ignore updates with `version <= applied_version` (unless sent in response to
`netmap_resync`) and enforce newly applied maps within 5 seconds. A node that
dropped the peers of other networks on its own applies a map of the same version
again ([Sharing a node](sharing.md) section 7.1).

## 6. Validation by the node

Before applying a map, a node MUST verify all checks below. If any check fails,
the node MUST NOT apply the rejected map, MUST retain its previous valid map
for established connections (which may keep opening streams until their last
verified lock deadlines expire; keepalive `PING` is still answered, and
already-open streams continue until a newer map removes the peer or its access,
which closes the connection) while keeping the control channel open to receive
a replacement map, MUST report the failure (`netmap_invalid`), and in a locked
network MUST refuse new inbound and outbound peer sessions until a verified
higher-version map is applied ([Network lock (experimental)](lock.md) section
5):

1. Object schema matches sections 1–3 with all bounds, sorting, uniqueness, and
   string grammars enforced.
2. `self.key` equals this node's NodeId.
3. `relay_ticket` parses, `node == self.key`, `net == network.id`, and `sig`
   verifies under the pinned server key.
4. Every peer's `allow_in` and `allow_out` are canonical port lists.
5. No duplicate peer keys or relay IDs; every `home_relay` names a relay in
   `relays[]`.
6. Present `routes_out` and `routes_in` lists are sorted by `name`, unique,
   <= 256 entries, reference peers in `peers[]` (every `via` and `standby`
   router), and use canonical sorted `targets` and `ports` (with sorted unique
   `src`); a present `standby` list has `1..7` distinct entries other than
   `via`.
7. Present `peers[].offers` lists are sorted, unique, and name only defined
   roles.
8. Present `names` lists are sorted by `name`, unique, <= 1024 entries, valid
   DNS/wildcard grammar, and point solely to `self.key` or peers in `peers[]`
   (`1..8` sorted unique targets).
9. `self.ip6` and every `peers[].ip6` equals the address derived from
   `network.id` and that key ([Identity and credentials](identity.md) section
   5).
10. Present `multihop_offers` lists have <= 1024 entries sorted by
    `(entry, exit)` naming distinct relays from `relays[]` with `share` in
    `0..=1000`.
11. A peer with `shared` has no tags and no `offers` and is not named by a
    route, a custom name or a public ingress entry, and the network is not
    locked ([Sharing a node](sharing.md) section 4.3). This holds for a full map
    and for the result of every delta.

## 7. Incremental delivery

Servers MAY emit `netmap_delta` ([Control channel](control.md) section 7.2)
whenever only `peers[]` changed since `base`.

* Every `upsert` entry MUST match the byte-identical whole-map entry for that
  version (including lock and `ip6` fields).
* Nodes apply a delta only when `base == applied_version`; any mismatch triggers
  `netmap_resync`.
