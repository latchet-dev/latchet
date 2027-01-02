# Peer relay

A peer relay is an ordinary daemon node that forwards opaque ciphertext between
other nodes of its own network when direct peer-to-peer paths fail or perform
worse than a relayed hop. It reuses the node's existing data-plane UDP socket,
requires no extra listening port, and enforces the same ciphertext-only,
zero-pre-auth-state, and anti-amplification rules as dedicated platform relays
([Relay](relay.md)).

The key words MUST, MUST NOT, REQUIRED, SHOULD, SHOULD NOT, MAY and OPTIONAL are
to be interpreted as described in RFC 2119.

## 1. Overview and principles

* **Default on, opt-out only narrows.** Peer-relay hosting is enabled by default
  on eligible daemon nodes. Both the local node operator
  (`latchet set relay off`) and the network administrator (server admin CLI or
  hosted panel/API) may opt a node out. Opt-out switches ONLY narrow: neither
  side can force an ineligible or opted-out node to host peer relaying.
* **Automatic candidate selection.** The control plane picks peer-relay
  candidates automatically from nodes that already hold verified direct paths or
  NAT-traversable UDP reachability; no manual port forwarding or policy grant is
  required.
* **Single-network isolation.** A peer relay forwards ONLY for its own network
  and ONLY after verifying a control-plane-signed ticket bound to that network
  and to that specific peer-relay NodeId.
* **No policy widening.** Acting as a peer relay confers zero application-level
  access (`allow_in` / `allow_out`) and does NOT add relayed clients to the
  host's `peers[]` list.
* **Shared Apache-2.0 forwarding core.** Ticket verification, stateless cookie
  checks, session management, rate limiters, and in-place `SEND -> RECV`
  forwarding live in a dedicated Apache-2.0 crate (`latchet-relay-core`) shared
  by `latchet-cli` and `latchet-relay`. SDK crates (`latchet`, `latchet-ffi`)
  NEVER link relay-host code (section 12).

## 2. Eligibility and automatic selection

### 2.1 Node eligibility

A node `R` is eligible to host peer relaying if and only if ALL of the following
hold:

1. **Daemon node only.** `R` runs as a Latchet daemon (`latchet` CLI on Linux,
   macOS, or Windows). SDK processes (`latchet`, `latchet-ffi`, language
   bindings) and mobile devices (iOS, Android) are strictly client-only: they
   MAY use peer relays, MUST announce `offer_host: false`, and MUST NOT host
   peer relaying.
2. **Local consent.** `R`'s local relay setting is `on` (the daemon default).
   Nodes opted out via `latchet set relay off`, `latchet up --relay=off`, or
   declarative config `relay: false` MUST announce `offer_host: false`.
3. **Administrator permission.** Neither the network-wide peer-relay switch nor
   the per-node exclusion for `R` is set to off by an administrator.
4. **Online and active.** `R` holds an active control connection, is not paused
   (`paused: false`), and is not removed or expired.
5. **Direct-path / UDP reachability.** `R` has published at least one valid UDP
   candidate in `set_endpoints` and passes the control plane's reachability
   check (section 2.2).

Effective hosting state is therefore the logical conjunction (matching
`host_allowed` in section 5.4):

~~~
host_active = is_daemon && !is_mobile && online && !paused
              && local_relay_enabled
              && admin_network_peer_relay_enabled
              && !admin_node_excluded
              && server_eligible
~~~

### 2.2 Automatic candidate selection by the control plane

The control plane evaluates eligible nodes within each network using the
direct-path reports (`report_paths`, section 5.2), published UDP candidates
(`set_endpoints`), and platform relay reachability (`home_relay`):

1. **Tier 1 — Pair-direct candidate (highest priority).** For two visible
   peer-relay-capable nodes `(A, B)`, an eligible node `R` (`R != A`, `R != B`)
   that already reports verified direct UDP paths to BOTH `A` and `B` (or both
   `A` and `B` report verified direct UDP paths to `R`). Both NAT mappings are
   already open; no extra hole punching is needed.
2. **Tier 2 — Bridge-to-platform-relay candidate (chaining).** An eligible node
   `R` that has a verified direct UDP path (or reachable UDP candidate) to one
   end `A` AND reports `udp_relay_ok: true` with a platform `home_relay` `P`
   that can reach the other end `B` directly or via platform multihop (`0x2B` /
   `0x2C`). This covers topologies such as a node behind cross-border packet
   loss or UDP blocking reaching an overseas peer via a nearby peer relay
   chained into a platform relay.
3. **Tier 3 — Network-direct candidate (general NAT-traversable fallback).** An
   eligible node `R` that has published at least one UDP candidate and either
   (a) reports at least one verified direct UDP path to another peer in the
   network (proving its NAT or firewall allows direct UDP), (b) publishes a
   globally routable unicast `host` UDP candidate, or (c) publishes a
   platform-relay-observed `reflexive` UDP candidate with `udp_relay_ok: true`.

A node with zero UDP candidates, or a node that reports `udp_relay_ok: false`
with zero verified direct UDP paths (for example behind a UDP-blocking firewall
using platform TCP/TLS fallback only), is automatically disqualified.

To bound client probing and host load:

* For any client node, the control plane proactively selects at most **4**
  peer-relay candidates in a `peer_relays` event, ranked by tier
  (Tier 1 > Tier 2 > Tier 3), sum of reported direct RTTs where known, and load
  spreading (preferring hosts with fewer currently assigned clients). When a
  Tier 1 or Tier 2 candidate `R` is selected for a pair `(A, B)`, the server
  SHOULD assign `R` symmetrically to both `A` and `B`. On-demand wake requests
  (section 5.3) MAY temporarily add up to **4** additional peer-relay entries
  for the woken peer (at most **8** entries total in `peer_relays.relays[]`),
  ensuring the woken peer always holds `R` and a valid ticket even when `R` was
  not in its proactive Top-4 set.
* The control plane SHOULD avoid concentrating an entire large network onto one
  peer relay when multiple eligible daemons exist, spreading assignments across
  eligible candidates deterministically.
* A node MUST NOT receive itself as a peer-relay candidate.

## 3. Transport and socket reuse

### 3.1 Reusing the data-plane UDP socket

A peer-relay host MUST NOT open an additional UDP or TCP listening port. All
peer-relay host traffic shares the daemon's existing data-plane UDP socket
([Path layer](path.md)).

* **UDP only.** Peer relays do NOT accept TCP/TLS fallback connections. A client
  that cannot reach a peer relay over UDP either chains through a platform relay
  (section 6) or falls back to a platform relay directly (which provides
  TCP/TLS fallback).
* **Disjoint first-byte demultiplexing.** Within the `0x20..0x2F` relay message
  range ([Relay](relay.md) section 2), node-to-relay requests and relay-to-node
  responses occupy strictly disjoint message type bytes:

| First byte(s) | Direction / Role | Dispatch on a daemon node |
|---|---|---|
| `0x40..0xFF` | QUIC datagram | Direct peer QUIC engine ([Path layer](path.md) section 1) |
| `0x01..0x03` | Path `PING` / `PONG` / `CALLME` | Direct path state machine ([Path layer](path.md) section 3) |
| `0x20`, `0x23`, `0x26`, `0x29` | Node-to-relay (`HELLO`, `AUTH`, `SEND`, `KEEPALIVE`) | Peer-relay host handler if hosting is active; otherwise drop silently |
| `0x21`, `0x24`, `0x25`, `0x27`, `0x28`, `0x2A`, `0x2E` | Relay-to-node (`CHALLENGE`, `AUTH_OK`, `AUTH_ERR`, `RECV`, `PEER_GONE`, `KEEPALIVE_ACK`, `NAT_PROBE_ECHO`) | Match source address against known platform relays and active peer relays; pass to the corresponding relay client; otherwise drop silently |
| `0x2B`, `0x2C`, `0x2D`, `0x30..0x35`, `0x22`, `0x2F`, other | Multihop, transit, NAT probe, inter-relay links, reserved | Drop silently on a peer-relay host |

Because client-side and host-side relay type bytes never overlap, a daemon node
can simultaneously use platform relays, use another peer relay, and host peer
relaying on the same UDP socket with zero ambiguity.

### 3.2 Payload ceiling (MTU)

Relayed payloads sent through a peer relay (whether single-hop `A <-> R <-> B`
or chained `A <-> R <-> P <-> B`) MUST cap the inner QUIC or path-control
payload at **1280 bytes** (`MAX_PEER_RELAY_PAYLOAD = 1280`).

Verification of worst-case datagram sizes across all legs:

| Leg | Framing | Maximum size (bytes) | Ceiling (bytes) |
|---|---|---:|---:|
| `A -> R` direct UDP | `0x26 SEND` (49) + payload (1280) | 1329 | 1400 |
| `R -> B` direct UDP | `0x27 RECV` (33) + payload (1280) | 1313 | 1400 |
| `R -> P_r` chained platform `SEND` (`R -> B`) | outer `0x26` (49) + inner `0x27` (33) + payload (1280) | 1362 | 1400 |
| `B -> P_r` chained platform `SEND` (`B -> R`) | outer `0x26` (49) + inner `0x26` (49) + payload (1280) | 1378 | 1400 |
| `B -> P_entry` chained `0x2B MULTIHOP_SEND` (`B -> R`) | outer `0x2B` (41) + inner `0x26` (49) + payload (1280) | 1370 | 1400 |
| `P_entry -> P_exit (= P_r)` inter-relay `0x2C TRANSIT` | `0x2C TRANSIT` (86) + inner `0x26` (49) + payload (1280) | 1415 | 1436 |

Using one fixed 1280-byte ceiling across direct and chained peer-relay legs
exceeds QUIC v1's 1200-byte minimum datagram requirement while eliminating
asymmetric MTU blackholes when either leg transitions between direct UDP and
platform-relay chaining.

### 3.3 Reaching a peer relay behind NAT

A peer relay behind a NAT works without manual port forwarding:

1. **Direct attempt first.** Client `A` sends `HELLO` (`0x20`) directly to the
   peer relay `R`'s published UDP candidates (`udp` from `peer_relays`). If
   `R` already holds an open direct path to `A` (Tier 1), has a public IP, or
   sits behind an endpoint-independent NAT with an open mapping, `R` replies
   directly with `CHALLENGE` (`0x21`) in one RTT.
2. **Control-coordinated NAT punch.** If direct `HELLO` goes unanswered for
   **300 ms** (for example when `R` is behind an address- or port-restricted
   cone NAT without an open pinhole to `A`), `A` sends a rate-limited
   `peer_relay_wake` request (section 5.3) to the control plane naming `R`, the
   target peer `B`, and `A`'s fresh 16-byte `HELLO` nonce.
   * The control plane verifies that `R` is currently assigned to `A` and that
     `B` is in `A.peers[]`.
   * The control plane sends a `peer_relay_punch` event (section 5.5) to `R`
     carrying `A`'s `NodeId`, `nonce`, and up to **4** of `A`'s validated
     unicast UDP candidates (`addrs` from `A`'s `set_endpoints`). Both the
     control plane when building `addrs` and `R` before sending MUST reject
     unspecified (`0.0.0.0`, `::`), loopback (`127.0.0.0/8`, `::1`),
     link-local (`169.254.0.0/16`, `fe80::/10`), multicast, broadcast
     (`255.255.255.255`), port `0`, and any of `R`'s own local or published
     addresses. Any globally routable IPv4/IPv6 candidate MUST match `A`'s
     control-connection source IP address; private/ULA `host` candidates are
     included only when `A` and `R` share the same control-connection source IP.
   * Upon receiving `peer_relay_punch`, if hosting is active and within `R`'s
     outbound punch rate limit (section 9.1), `R` emits one stateless
     `CHALLENGE` (`0x21`, 40 bytes IPv4 / 52 bytes IPv6) from its data-plane
     UDP socket to each address in `addrs`. Sending `CHALLENGE` opens `R`'s NAT
     pinhole toward `A` while storing zero per-client state on `R`.
   * `A` continues sending `HELLO` to `R`'s candidates and accepts the
     `CHALLENGE` matching its outstanding `nonce`, then completes `AUTH` (`0x23`)
     and receives `AUTH_OK` (`0x24`) directly over UDP.
3. **No reflexive poisoning.** A client MUST ignore `observed_addr` returned in
   `CHALLENGE`, `AUTH_OK`, or `KEEPALIVE_ACK` by a peer relay for reflexive
   candidate discovery (`set_endpoints`). Only platform relays and
   platform-confirmed direct peer `PONG`s MAY feed `set_endpoints`.

## 4. Peer-relay ticket

Peer relays MUST NOT accept platform relay tickets (`relay-ticket/1`). They use
a separate, domain-separated ticket scoped to one network and one specific
peer-relay node.

### 4.1 Format and signing

~~~
payload = {
  "node": "<64 lowercase hex client NodeId>",
  "net": "<22 base64url NetworkId>",
  "relay": "<64 lowercase hex peer-relay NodeId>",
  "exp": <UNIX seconds>
}
sig = ed25519(server_key, "peer-relay-ticket/1" || 0x00 || payload_bytes)
~~~

Rules:

* Strict wire JSON (`<= 512` bytes, following
  [Latchet protocol specification](README.md#json-profile) with no unknown
  members).
* `node`, `net`, `relay`, and `exp` are all required.
* `node` MUST NOT equal `relay` (a node never relays to itself).
* The signing purpose tag is `peer-relay-ticket/1`
  ([signing purposes](README.md#ed25519-signing-purposes)). Because the tag is
  distinct from `relay-ticket/1`, a platform ticket is rejected by every peer
  relay and a peer-relay ticket is rejected by every platform relay.
* `AUTH` (`0x23`) and `AUTH_OK` (`0x24`) keep the exact wire layout of
  [Relay](relay.md) section 2.1 and section 5, carrying the peer-relay ticket
  JSON bytes in `AUTH.payload` and the `peer-relay-ticket/1` signature in
  `AUTH.ticket_sig`. `AUTH.node_sig` signs
  `"latchet-relay-auth" || cookie[16] || R_node_id[32] || nonce[16]`.
  `AUTH_OK.signature` is signed by `R`'s own node identity key over
  `"latchet-relay-ok/1" || nonce[16] || client_node_id[32] || R_node_id[32] || observed_addr || keepalive_secs u16_be`.

### 4.2 Verification order

On receiving `AUTH` (`0x23`), a peer-relay host MUST verify in exact order so
unauthenticated packets fail cheaply before any Ed25519 verification (matching
the pre-authentication defense in `latchet-relay`):

1. `cookie` matches `(source, AUTH.node)` in the current or previous 30-second
   time slice; else `AUTH_ERR(0x01 bad_cookie)` (does NOT charge the per-source
   limiter or auth-failure budget, because an unverified cookie may come from a
   spoofed source IP).
2. `PreAuthLimiter` per-source datagram rate and `10/min` failed-`AUTH` gate
   (keyed by `PreAuthSourceKey::{UdpIp(IpAddr), PlatformPeer(NodeId)}`, section
   9.1); if exceeded, drop silently BEFORE performing any Ed25519 signature
   verification.
3. `ticket_sig` verifies under a trusted server key (`ServerKeyTrust`: current,
   announced next, or rotation-grace previous key) over
   `"peer-relay-ticket/1" || 0x00 || payload_bytes`; else record an auth failure
   and reply `AUTH_ERR(0x02 ticket_invalid)`.
4. Ticket payload decodes as strict JSON (`<= 512` bytes) with valid `node`,
   `net`, `relay`, and `exp`; else record an auth failure and reply
   `AUTH_ERR(0x02 ticket_invalid)`.
5. Scope check: `ticket.net == local_network_id`,
   `ticket.relay == local_node_id`, and `ticket.node != local_node_id`; else
   record an auth failure and reply `AUTH_ERR(0x02 ticket_invalid)`.
6. `ticket.node == AUTH.node`; else record an auth failure and reply
   `AUTH_ERR(0x04 node_mismatch)`.
7. `ticket.exp > unix_secs`; else record an auth failure and reply
   `AUTH_ERR(0x03 ticket_expired)`.
8. `node_sig` verifies under `AUTH.node` over
   `"latchet-relay-auth" || cookie[16] || local_node_id[32] || nonce[16]`; else
   record an auth failure and reply `AUTH_ERR(0x05 node_sig_invalid)`.
9. Session capacity (`max_sessions`) permits admission (re-authenticating an
   existing session does not consume a new slot). When all are taken, the session
   that has carried no QUIC packet for the longest time, and for at least 60
   seconds, gives up its slot, so nodes that only measure the relay do not keep
   others out. If there is none, reply `AUTH_ERR(0x06 rate_limited)`.

### 4.3 Issuance, lifetime, refresh, and revocation

* **Issuance:** The control plane issues peer-relay tickets ONLY for currently
  eligible, non-excluded peer-relay hosts and delivers them inside the
  `peer_relays` push event (section 5.4). Tickets are NEVER placed in `netmap`
  and NEVER logged.
* **Lifetime:** Peer-relay tickets are valid for **1800 seconds** (30 minutes).
  `--ticket-lifetime-secs` controls platform relay tickets only.
* **Refresh:** The control plane pushes new tickets every 1200 seconds.
  Clients re-authenticate on the existing peer-relay session when the
  remaining lifetime drops below 600 seconds and a newer ticket is available.
* **Revocation / opt-out:**
  * Local opt-out (`latchet set relay off`) tears down all hosted sessions on
    `R` immediately (`<= 1 s`).
  * Admin exclusion pushes `host_allowed: false` to `R` and removes `R` from
    peers' `peer_relays` lists; `R` MUST tear down all hosted sessions within
    **5 seconds**.
  * If `R` temporarily lost its control connection, existing hosted sessions
    still end at the earlier of 60 seconds idle or `ticket.exp`, and no new
    tickets are issued for `R`. The control plane SHOULD keep `R` in peers'
    lists for about 10 seconds, so that a reconnect does not interrupt them.

## 5. Control-channel methods and events

All control-plane additions stay within protocol version **2** as additive
methods and push events so `register`, `set_endpoints`, `set_services`,
`netmap`, `netmap_delta`, `netmap_part`, and `netmap.relay_ticket` keep their
exact 0.2.0 strict schemas ([Control channel](control.md),
[Protocol version](compat.md)).

Servers MUST NOT send `peer_relays` or `peer_relay_punch` before the client's
`watch_netmap` request has succeeded, SHOULD send the initial `peer_relays`
event only after pushing the initial `netmap` event, and MUST NOT interleave
`peer_relays` or `peer_relay_punch` events between consecutive `netmap_part`
events ([Control channel](control.md) section 7.3).

### 5.1 `set_peer_relay` (client -> server method)

Sent by a peer-relay-capable node ONLY after `watch_netmap` succeeds (inside
the main control event loop, never before `watch_netmap` finishes) and whenever
its local hosting consent changes.

Parameters (strict):

| Member | Type | Presence | Limits and meaning |
|---|---|---|---|
| `capable` | bool | required | MUST be `true`; indicates the node understands `peer_relays` and `peer_relay_punch` events |
| `offer_host` | bool | required | `true` ONLY for non-mobile daemon nodes with local relay setting `on`; MUST be `false` for SDK processes, mobile devices, and locally opted-out daemons |

Result: `{}`. Rate limit: 1 per second.

Errors: `invalid_params`, `rate_limited`, `unknown_method` (on 0.2.0 servers),
`internal`.

### 5.2 `report_paths` (client -> server method)

Reports the node's currently verified direct peer paths and platform UDP relay
reachability so the control plane can evaluate peer-relay eligibility
automatically. Sent on change (debounced) or at most every 30 seconds while
active.

Parameters (strict):

| Member | Type | Presence | Limits and meaning |
|---|---|---|---|
| `direct_peers` | array of object | required | `0..256` entries, sorted ascending by `peer`, unique: `{"peer": "<64 lowercase hex>", "rtt_ms": <0..65535>}`. Only peers currently in `peers[]` with a verified direct UDP path |
| `udp_relay_ok` | bool | required | `true` when the node holds at least one authenticated UDP session to a platform relay |

Server validation: rejects unsorted, duplicate, or `> 256` entries with
`invalid_params`; silently ignores entries whose `peer` is not currently a
member of the node's network.

Result: `{}`. Rate limit: 1 per 5 seconds.

Errors: `invalid_params`, `rate_limited`, `unknown_method` (on 0.2.0 servers),
`internal`.

### 5.3 `peer_relay_wake` (client -> server method)

Requests NAT hole punching on a peer relay `R` and/or wakes a visible peer `P`
to authenticate on `R` (for cold dials when direct UDP and platform relays
between `self` and `P` are unavailable).

Parameters (strict):

| Member | Type | Presence | Limits and meaning |
|---|---|---|---|
| `relay` | string | required | 64 lowercase hex NodeId of a peer relay currently assigned to the caller |
| `peer` | string | required | 64 lowercase hex NodeId of a peer in the caller's current `peers[]` |
| `nonce` | string | required | 32 lowercase hex chars (16-byte `HELLO` nonce for `R`'s stateless `CHALLENGE`) |
| `in_use` | bool | optional, default `false` | The caller sends to `peer` over `relay`, and does not only measure it. Sent only when `true`. A server that does not know it answers `invalid_params`; the client then stays on a direct path that loses less than 20 %, and sends the request without it |

Behaviour:

* The server verifies that `relay` is an active assigned peer relay for the
  caller and that `peer` is in the caller's compiled `peers[]` (preserving the
  minimised network map invariant). If either check fails, the server returns
  `forbidden` without revealing non-visible nodes.
* If `peer` is in the caller's `peers[]` but is NOT `peer_relay_capable` (for
  example a 0.2.0 node), the server returns `unsupported` so the caller stops
  attempting peer-relay paths to that peer without penalizing `relay`.
* If `peer` is online and `peer_relay_capable` and `relay` is not yet in
  `peer`'s currently pushed `peer_relays` list (for example due to regional
  Top-4 asymmetry), the server first pushes an updated `peer_relays` event to
  `peer` adding `relay` with a fresh `peer-relay-ticket/1` (within the 8-entry
  `relays[]` ceiling), and then sends `peer_relay_punch` (kind `"wake"`) to
  `peer`. The added entry stays for one hour after the last request with `in_use`,
  and for 25 minutes after one without, so that relays which are only kept ready do
  not push out those in use.
* If the caller itself last reported a direct path to `peer` (section 5.2), the
  entry stays for 5 minutes, which is less than the time between two measurements,
  or for 20 minutes if `in_use` is set. It gives way to one of a pair without a
  direct path, and when all places are taken, the server returns `rate_limited`
  instead of adding it. What `peer` reported does not count, as it may notice
  later that the direct path is gone.
* A request with `in_use`, or from a caller without a direct path to `peer`, also
  prolongs an added entry for `relay` in the caller's own list.
* A request with `in_use` also keeps `relay` for the same time in the lists of both
  ends where it is one of the proactive entries, in case other relays become
  shorter. That takes none of the 4 places for added entries. If not all of them fit
  into the list, those that stay the longest go first.
* The server returns `rate_limited` whenever `relay` gets no place in the list of
  `peer`.
* The server sends `peer_relay_punch` (kind `"punch"`) to `relay` (if `relay`
  is online and hosting) and `peer_relay_punch` (kind `"wake"`) to `peer` (if
  `peer` is online and `peer_relay_capable`).
* Rate limit: 1 per 15 seconds per `(caller, relay, peer)` triple and 10 per
  minute per caller.

Result: `{}`.

Errors: `invalid_params`, `forbidden`, `unsupported`, `rate_limited`,
`unknown_method` (on 0.2.0 servers), `internal`.

### 5.4 `peer_relays` (server -> client event)

Pushed to `peer_relay_capable` nodes after `set_peer_relay`, on host
eligibility/exclusion changes, on candidate address changes, and on ticket
refresh.

~~~json
{
  "event": "peer_relays",
  "data": {
    "version": 7,
    "host_allowed": true,
    "relays": [
      {
        "id": "pr-a1b2c3d4e5f60708",
        "key": "<64 lowercase hex peer-relay NodeId>",
        "udp": ["203.0.113.10:41234", "198.51.100.10:41234"],
        "home_relay": "r1",
        "peers": ["<64 lowercase hex peer NodeId>"],
        "ticket": {"payload": "<base64url>", "sig": "<base64url>"}
      }
    ]
  }
}
~~~

Data schema (strict, `#[serde(deny_unknown_fields)]`):

| Member | Type | Limits | Meaning |
|---|---|---|---|
| `version` | integer | `1..(2^53-1)` | Monotonic per-connection `peer_relays` revision; nodes ignore non-increasing versions |
| `host_allowed` | bool | required | `true` iff the server permits this node to host peer relaying (`offer_host && admin_allowed && eligible`). When `false`, the node MUST stop accepting new hosted sessions and drop existing hosted sessions within 5 seconds |
| `relays` | array of object | `0..8` entries (up to 4 proactive plus up to 4 on-demand wake entries), sorted ascending by `key`, unique | Peer-relay candidates this node may use as a client |

Each entry in `relays[]` (strict):

| Member | Type | Limits | Meaning |
|---|---|---|---|
| `id` | string | `"pr-"` + first 16 lowercase hex chars of `key` | Stable display/path identifier matching `RelayId` grammar, never colliding with platform relay IDs and never revealing a non-peer's node name |
| `key` | string | 64 lowercase hex | Peer-relay NodeId; MUST NOT equal `self.key` |
| `udp` | array of string | `1..4` entries | Validated unicast UDP candidates (`<ip>:<port>` or `[<ipv6>]:<port>`), no duplicates |
| `home_relay` | string or null | optional | Platform relay ID where `R` is reachable for chaining (section 6); `null` when unavailable |
| `peers` | array of string | `0..256` entries, sorted ascending, unique | Optional scoping hint listing `peer_relay_capable` peer keys that `R` is specifically selected for. When ALL visible peers in the receiver's `netmap.peers[]` are `peer_relay_capable`, empty `[]` means general candidate; whenever ANY visible peer in `netmap.peers[]` is NOT `peer_relay_capable` (network with 0.2.0 nodes), the server MUST populate `peers` explicitly with ONLY `peer_relay_capable` peer keys (and omit `R` or send `relays: []` when none exist) |
| `ticket` | object | `{"payload": base64url, "sig": base64url}` | Control-plane-signed `peer-relay-ticket/1` ticket where `node == self.key`, `net == network.id`, and `relay == entry.key` |

Validation (layered so `host_allowed: false` revocation never fails on transient
`netmap` skew):

1. Validate top-level strict schema (`version`, `host_allowed`, `relays` count
   `0..8`, unique ascending `key`). If invalid, discard the whole event without
   dropping the control connection. If `version <= last_applied_version`, ignore
   it.
2. Immediately apply `host_allowed` and advance `last_applied_version`. When
   `host_allowed` is `false`, the node MUST stop accepting new hosted sessions
   and tear down active hosted sessions within 5 seconds regardless of any
   per-entry validation outcome below.
3. Validate each entry in `relays[]` independently: strict entry schema,
   `entry.key != self.key`, `entry.id == "pr-" + entry.key[0..16]`, valid `udp`
   unicast addresses (`1..4`, no duplicates), and `ticket` signature and claims
   (`node == self.key`, `net == network.id`, `relay == entry.key`) under
   `ServerKeyTrust`. Any entry failing these checks is dropped individually.
4. Reconcile `home_relay` and `peers` against the node's currently applied
   `netmap` (and re-reconcile whenever a new `netmap` applies): if `home_relay`
   is not present in the current `netmap.relays[]`, treat it as `null` (direct
   UDP only until the matching `netmap` arrives); silently filter out any key in
   `entry.peers` not present in the current `netmap.peers[]`.

### 5.5 `peer_relay_punch` (server -> client event)

Data schema (strict, `#[serde(deny_unknown_fields)]`):

| Member | Type | Limits | Meaning |
|---|---|---|---|
| `kind` | string | `"punch"` or `"wake"` | `"punch"` instructs a peer-relay host `R` to send stateless `CHALLENGE` pinhole openers; `"wake"` instructs a peer `B` to authenticate on peer relay `R` |
| `node` | string | 64 lowercase hex | For `"punch"`: client NodeId (`A`). For `"wake"`: requesting peer NodeId (`A`, MUST exist in `B`'s `netmap.peers[]`) |
| `relay` | string | 64 lowercase hex | Peer-relay NodeId (`R`). For `"punch"`: MUST equal `self.key`. For `"wake"`: MUST appear in `B`'s current `peer_relays` list |
| `nonce` | string | optional, 32 lowercase hex | Required for `"punch"` (16-byte `HELLO` nonce); omitted for `"wake"` |
| `addrs` | array of string | optional, `1..4` validated unicast UDP endpoints (excluding unspecified, loopback, link-local, multicast, broadcast, port 0, and `R`'s own addresses) | Required for `"punch"`; omitted for `"wake"` |

Invalid or unauthorized `peer_relay_punch` events MUST be dropped silently.

## 6. Chaining with platform relays and multi-hop (`0x2B` / `0x2C`)

Peer relays compose cleanly with existing platform relays and platform
inter-relay multihop (`0x2B MULTIHOP_SEND` / `0x2C TRANSIT`, [Relay](relay.md)
section 2.2) without modifying platform relays and without admitting untrusted
peer nodes into the inter-relay backbone.

### 6.1 Supported path topologies

1. **Single-hop peer relay (direct UDP on both legs):**
   `A --(UDP)--> R --(UDP)--> B`
   Both `A` and `B` hold authenticated UDP sessions on `R`. `A` sends
   `0x26 SEND(dst=B, payload)` to `R`; `R` rewrites the header in place to
   `0x27 RECV(src=A, payload)` and sends it to `B`'s UDP session address.
2. **Chained peer relay + platform relay (including platform multihop):**
   `A --(UDP)--> R --(Platform Relay P_r)--> B` (and on the `B -> R` leg,
   optionally `B --(0x2B MULTIHOP_SEND via P_entry --0x2C TRANSIT--> P_r)--> R`)
   * Example: `A` (in mainland China) has a clean direct UDP path to `R` (an
     edge/nearby daemon node) but cannot reach overseas platform relays cleanly;
     `R` has a healthy platform-relay session on `P_r` (`R`'s `home_relay`); `B`
     (overseas) holds an authenticated session on `P_r` (UDP or TCP/TLS — every
     node connects to all relays in `netmap.relays[]`), and when `B`'s own
     `home_relay` `P_entry != P_r` has an eligible multihop offer `(P_entry, P_r)`,
     `B` MAY send its `B -> R` leg via `0x2B MULTIHOP_SEND(exit=wire_id(P_r), dst=R, ...)`.
   * **How `B` attaches to `R` over the platform relay:** If `B` cannot reach
     `R` directly over UDP (after 1 second of unanswered direct `HELLO`s) and
     `R` advertises a non-null `home_relay = P_r` in `peer_relays`, `B` runs the
     standard peer-relay handshake (`HELLO` `0x20`, `AUTH` `0x23`, `KEEPALIVE`
     `0x29`, `SEND` `0x26`) with `R` **encapsulated as the opaque payload** of
     `B`'s platform-relay `0x26 SEND(dst=R, ...)` to `P_r` (or `0x2B MULTIHOP_SEND(exit=wire_id(P_r), dst=R, ...)` when platform multihop applies from `B`'s `home_relay` to `P_r`).
   * **Demultiplexing inside platform `RECV`:**
     * Normally, the payload inside a platform relay's `0x27 RECV(src, payload)`
       starts with `0x40..0xFF` (QUIC) or `0x01..0x03` (path control).
     * When `R` (with hosting active) receives `0x27 RECV(src=B, payload)` from
       an authenticated platform relay `P_r` and `payload[0]` is a node-to-relay
       message (`0x20`, `0x23`, `0x26`, `0x29`), `R` verifies `HELLO.node == B`
       (for `0x20`) and `AUTH.node == B` (for `0x23`), dropping silently on
       mismatch so `B` cannot spoof or probe as another node over the platform
       relay. `R` passes `payload` into its peer-relay `ForwardEngine` with
       session key `SourceKey::ViaPlatformRelay { relay: P_r, peer: B }`.
     * For a chained session, `R` sets `observed_addr` in `CHALLENGE`,
       `AUTH_OK`, and `KEEPALIVE_ACK` to `0x04 || 0.0.0.0 || 0` ("no address
       observed", [Path layer](path.md) section 2) and binds the stateless
       HMAC-SHA256 cookie to `0x00 || P_r_key[32] || B_node_id[32] || time_slice u32_be`
       (domain-separated by leading `0x00` from IPv4 `0x04` and IPv6 `0x06`
       cookies).
     * Because `B` is NOT in `R.peers[]` and `0x27 RECV` carries no peer
       `home_relay`, `R` ALWAYS sends responses (`0x21`, `0x24`, `0x25`,
       `0x27`, `0x28`, `0x2A`) back to `B` on that same platform relay `P_r` as
       the opaque payload of `R`'s `0x26 SEND(dst=B, ...)` (so `B` MUST hold an
       authenticated UDP or TCP/TLS session on `P_r`). `R` never needs to learn
       `B`'s `home_relay`.
     * When `B` receives `0x27 RECV(src=R, payload)` from an authenticated
       platform relay and `payload[0]` is a relay-to-node message (`0x21`,
       `0x24`, `0x25`, `0x27`, `0x28`, `0x2A`), `B` verifies that `R` is in
       `B`'s current `peer_relays` list and delivers `payload` to `B`'s
       peer-relay client for `R`. If `payload` is an inner `0x27 RECV(src=A, inner)`,
       `B` verifies that `A` is in `B.peers[]`, `A != self`, and `inner[0]` is
       QUIC (`0x40..0xFF`) or path control (`0x01..0x03`) — nested relay frames
       (`0x20..0x2F`) inside an inner `RECV` MUST be dropped silently.

### 6.2 Loop prevention and strict hop bounds

* **At least one leg MUST be direct UDP.** A peer relay MUST NOT forward a
  `SEND` arriving on a `ViaPlatformRelay` session to a destination whose session
  is also `ViaPlatformRelay` (it drops the packet and emits `PEER_GONE` subject
  to rate limits). Hairpinning `P -> R -> P` is forbidden.
* **No peer-relay-to-peer-relay chaining.** A client MUST NOT encapsulate a
  peer-relay session inside another peer relay; inner `RECV` payloads with first
  byte `0x20..0x2F` are always dropped.
* **No inter-relay backbone trust.** A peer relay MUST NEVER accept or emit
  `0x2C TRANSIT` or `0x30..0x35` inter-relay link messages. Platform relays
  treat `R` strictly as an ordinary authenticated client node of its network.
* **Platform `PEER_GONE` propagation.** If `R` receives `PEER_GONE(dst=B)` from
  platform relay `P_r`, `R` immediately evicts `B`'s `ViaPlatformRelay` session
  so `A` receives `PEER_GONE(dst=B)` promptly instead of waiting out the 60 s
  idle timer.

## 7. Path selection, failover, and anti-flapping

Clients select per-peer paths continuously across three classes: **direct UDP**,
**peer relay** (direct or chained), and **platform relay** (UDP single-hop,
`0x2B` multihop, or TCP/TLS fallback).

### 7.1 Lazy activation and wake grace window

Clients do NOT keep idle sessions open to every peer relay at all times. A
client activates a peer-relay candidate `R` for peer `P` only when:

* `P` has an active or dialing QUIC connection AND either (a) no verified direct
  UDP path exists to `P`, or (b) the direct path is being compared (section
  7.3); OR
* the client received an authorized `peer_relay_punch` (`kind: "wake"`) naming
  `R` and a visible peer `P`.

When initiating activation of `R` for peer `P`, the client sends
`peer_relay_wake` (section 5.3) and enters a **3-second wake grace window**
(covering the 300 ms NAT punch delay, 1 s chained fallback timer, and `P`'s
handshake RTT). During the wake grace window, `PEER_GONE(dst=P)` from `R` does
NOT count as a failover and does NOT trigger cooldown; the client retries its
probe `PING` after 500 ms until `P` authenticates on `R` or the 3-second grace
expires. If `peer_relay_wake` returns `unsupported`, the client marks `P` as
non-peer-relay-capable for that control connection and stops attempting peer
relays for `P`. If it returns `rate_limited` and there is no direct path to `P`,
the client asks again after 15 seconds, or after 60 seconds while it reaches `P`
over another path. Those 60 seconds double each time in a row, up to 16 minutes, and
each wait is up to twice as long, so that many clients do not ask again at once. A
request after 15 seconds does not double them.

When the client begins to send to `P` over `R`, it sends the request with `in_use`,
so that the server keeps `P` on `R` (section 5.3), and repeats it every 4 minutes
beside a direct path and every 20 minutes without one.
Without a direct path the first of them may wait until 4 minutes after the last
request for `R`. These requests do not start the wake grace window. Without a direct
path to `P` it repeats the request every 20 minutes for relays that it does not use,
and 4 minutes after one that it sent beside a direct path or when that broke. It
also sends the request whenever it begins to measure `R` (section 7.3).

When no active QUIC connection uses `R` for 60 seconds, the client stops sending
`KEEPALIVE` to `R` and lets the session expire naturally.

### 7.2 Measurement and composite path cost

Each candidate path maintains smoothed RTT (`srtt_ms`, EWMA $\alpha = 1/4$) and
packet loss percentage (`loss_pct` in `0.0..100.0`):

* **Direct UDP:** measured via direct `PING`/`PONG` and live QUIC stats. The
  last 9 round trips and whether each of the last 64 probes was answered are
  kept, for a peer relay as well. With at least 8 probes and 2 of them lost, the
  share `q` of lost probes gives the loss one way, `1 - sqrt(1 - q)`. Three lost in a
  row count as a loss of everything. When a direct path comes back, the probes lost
  since it stopped do not count. An unanswered probe of the direct path in use is
  repeated after twice the round trip, but not before 1 and not after 5 seconds.
* **Relayed end-to-end probes (peer relay and platform relay):**
  * To measure end-to-end RTT and loss through a
    peer relay `R` (or platform relay `P_r`), the sender sends a signed path
    `PING` (`0x01`) inside `SEND(dst=P, PING)` on that relay, setting
    `PING.target_addr` to the relay's active UDP (or TCP) endpoint address so it
    satisfies `Ping::decode` non-unspecified validation.
  * A receiver that accepts a `PING` inside an authenticated peer-relay `RECV`
    (verifying framing, `from == RECV.src` in `peers[]`, `to == self.key`,
    `|ts - now| <= 60 s`, and Ed25519 signature — skipping the direct-candidate
    `target_addr` match rule of [Path layer](path.md) section 4 step 3) MUST
    reply with a signed `PONG` (`0x02`) setting `observed_addr` to
    `0x04 || 0.0.0.0 || 0` **through that same peer relay `R`** (never via a
    different platform `home_relay`).
  * When a `PONG` arrives inside an authenticated relay `RECV(src=P, payload)`
    from relay `R` (peer or platform), it MUST NOT enter `DirectPath` candidate
    binding or reflexive discovery. Instead, the relay path prober verifies
    framing, `from == RECV.src` in `peers[]`, `to == self.key`, Ed25519
    signature, and single-use `tx_id` matching an outstanding relayed `PING`
    sent to `(relay_id, from)` within 60 s, then updates that relay path's
    `srtt_ms` and `loss_pct`.
  * Signed `CALLME` (`0x03`) messages arriving inside an authenticated
    peer-relay `RECV` MAY also be accepted under the same validation and rate
    limits as platform-relayed `CALLME` ([Path layer](path.md) section 4 and
    section 5), allowing direct hole-punching recovery even when no platform
    relay is reachable.
* **Active QUIC path stats:** `PeerQuicStats` is extended with
  `sent_packets: u64` (from Quinn `stats.path.sent_packets`) alongside `rtt_us`,
  `lost_packets`, and `acks_rx`. While a path carries an active QUIC flow,
  `loss_pct` is updated from `(delta_lost / delta_sent) * 100.0` only when a
  measurement window carries at least `delta_sent >= 20` packets (avoiding noise
  under idle keepalives); `acks_rx` is used solely for `MIN_ACKS_FOR_SRTT = 3`
  SRTT confirmation and NEVER as a loss denominator.

Every healthy candidate path is scored by a single effective cost (lower wins):

~~~
p       = loss_pct / 100
cost_ms = rtt_ms + rtt_ms * 8 * p / max(1 - 6 * p, 0.1) + datagrams + class_bias_ms
~~~

`datagrams` is `2500 * p` if the connection sent QUIC datagrams in the last 60
seconds, which are not sent again, and `0` otherwise. A lost stream packet costs
round trips, so loss weighs more on a long path. The wait doubles each time the same data is
lost, and small packets that get through hide part of the loss, which is why the
cost rises steeply.

| Path class | `class_bias_ms` | Rationale |
|---|---:|---|
| Direct UDP | `0` | The reference for the others |
| Direct peer relay (`A <-> R <-> B`) | `5` | Small preference for direct on ties |
| Chained peer relay (`A <-> R <-> P <-> B`) | `10` | Prefers direct peer relay over chained |
| Platform relay UDP (single-hop or `0x2B`) | `15` | Prefers healthy local/edge peer relay over equal-RTT shared relay |
| Platform relay TCP/TLS fallback | `50` | Avoids TCP-over-TCP whenever any healthy UDP path exists |

A path with `loss_pct >= 20%` is marked **degraded** and never beats a
non-degraded path.

### 7.3 Anti-flapping and hysteresis

**A direct path that works** is compared with the peer relays every 2 seconds
while the connection is in use. Each end decides for the packets it sends, from
probes of both paths, so both normally decide alike. The platform relay does not
take part.

* **Measuring:** relays are measured when the direct round trip is 20 ms or more
  or the direct path loses packets: two at a time for 40 seconds each, then again
  after a pause of 300 seconds, or sooner when the direct cost has grown by half.
  Measurements for several peers begin at least 20 seconds apart, and the peer
  that has waited longest goes first. They use at most 6 of the 10
  `peer_relay_wake` requests a minute (section 5.3); the others are left to peers
  without a direct path. While a relay is used, it and the two relays measured
  last are probed, also during a cooldown of the relay in use.
* **Changing:** the other path MUST be better in 10 comparisons in a row, in 2
  when the current path loses 20% or more (for a relay also within a single
  comparison), by at least 10 ms, 20% of the current
  cost, and the distance between the quartiles of either path's round trips. The
  round trip of a path is the median of its probes. Above 200 packets a second
  the traffic's own queue hides the round trip, and only a loss of 20% or more
  within a single comparison counts, 4 times in a row: a transfer that begins
  sends too much for some seconds. Its losses do not count afterwards, nor in a
  trial.
* **Trying:** the change is kept only if the real traffic confirms it. After 10
  to 60 seconds QUIC's round trip and loss MUST show at least a quarter of the
  promised gain, as the peer may still answer over the other path. The loss before
  is the larger of what the traffic and the probes saw, as little traffic shows
  none. A loss of 15%
  or more, and more than twice the loss before, ends the trial at once unless a
  bulk transfer is running, and so does data that nobody has acknowledged after 10 seconds. Without enough traffic
  to judge by the change is kept. If a bulk transfer was sent over the old path and
  one is running now, the change is kept if the new path delivers, at its best, at
  least 90% of the packets a second that the old one did.
* **After the trial:** the cost of a peer relay counts the larger of the probes'
  round trip and QUIC's, as a relay can tell probes from traffic. A relay that
  then costs more than three times what its probes promise counts as failed when
  it is left, and the paths are compared even during a bulk transfer.
* **Waiting:** a path that was left, or failed its trial, is not tried again for
  120 seconds. Each failed trial doubles that, up to 30 minutes. A path that was
  left for a better one is free sooner if its cost falls to half. When the relay
  in use loses 20% or more, or costs more than three times what its probes
  promise, the direct path waits 30 seconds at most.
* **Idle:** a connection that carried nothing for 30 seconds goes back to the direct
  path, as the peer may have left the relay by then. When it is used again, the
  relays are measured without the pause.
* **One-sided use:** while the two ends use different paths, each hears nothing
  on its own. QUIC ACK progress then shows that the path works, for a direct path
  as well as for a relay. An end that sends only ACKs is owed no answer: then
  nothing tells against the path, and only its probes tell whether it is alive.
* **Bulk transfers:** after 10 seconds of sending more than 200 packets with data a
  second over a peer relay, the direct path is tried as well, and kept if it carries
  over 10% more packets a second to the peer. If the transfer ends before that is
  known, the relay is used again and the time the direct path waits does not double.

**Without a working direct path**, peer relays and the platform relay are
compared with each other. To prevent route oscillation under jitter:

* **Confirmation samples:** A competing path MUST collect at least **3**
  completed probe samples (or `MIN_ACKS_FOR_SRTT = 3` QUIC ACKs) before it can
  trigger a performance-based switch.
* **Hold window:** After any switch to a healthy path, performance-based
  switching is held for **30 seconds** (`PEER_RELAY_HOLD = 30 s`). Failure or
  stall bypasses the hold window immediately.
* **Hysteresis threshold:** A competing healthy path replaces the active healthy
  path only when BOTH:
  * `new_cost_ms <= active_cost_ms * 0.80` (at least 20% better), AND
  * `active_cost_ms - new_cost_ms >= 10.0` ms (at least 10 ms absolute gain).
* **Continuous direct recovery:** Direct UDP probing (`DirectPath`) keeps
  running while a peer relay is active. When a direct path becomes newly
  verified after previously having no direct path, it is evaluated immediately
  once confirmed — bypassing both the 30-second hold window and the 20% / 10 ms
  hysteresis margin — and upgrades whenever `direct_cost_ms <= active_cost_ms`
  (so a healthy direct path always replaces a peer relay, while a severely lossy
  direct path does not displace a clean peer relay). A direct path that still has to
  wait after a failed trial does not. From then on both are compared as above, and
  what was counted before does not count.

### 7.4 Fast failover and cooldown

A client MUST fail over immediately (bypassing the hold window) to the next best
healthy path (direct UDP, another peer relay, or platform relay) when any of the
following occur on active peer relay `R`:

1. **`PEER_GONE` outside wake grace:** Received for `(R, P)` matching an
   outstanding `SEND` nonce after `R` has carried an established active path for
   `P`, OR upon expiration of the 3-second wake grace window (section 7.1) with
   `P` still absent on `R`.
2. **Relay session loss:** `AUTH_ERR`, `3` missed `KEEPALIVE_ACK`s (15 s at
   default 5 s keepalive), or `R` removed from `peer_relays`.
3. **QUIC stall / blackhole (`clamp(max(2000 ms, 3 * srtt_ms), 2000 ms, 5000 ms)`):**
   QUIC has sent data over `R`, and for the stall window (`2000 ms` on normal
   paths, scaling up to at most `5000 ms` on high-RTT cross-border chained paths
   where `srtt_ms > 667 ms`) the peer has acknowledged nothing. Packets that
   arrive from `R` do not count, as `R` can make them up, and the peer's ACKs may
   arrive over another path. QUIC's own probes do not count as data, as they get
   lost on paths that work. Before there is a connection, `2` to `5` seconds
   without any packet from `P` on `R` count as a stall. This bounds the impact of
   a crashed, overloaded, or silently dropping malicious
   peer relay without false trips on high-RTT links.
4. **Dual-send transition:** On failover from a suspect peer relay to a fallback
   path, small packets (`<= DUAL_SEND_MAX_LEN`) MAY be dual-sent on the fallback
   path for up to 2 seconds; QUIC discards duplicates by packet number.

A peer relay that triggers failover enters exponential cooldown: **30 s**,
doubling per consecutive failure up to **600 s** (10 minutes), capped at 64
tracked cooldown entries per node. Failures while a cooldown runs do not count
again, and one more than 600 s after the last cooldown ended starts at 30 s. Cooldown resets on a host network change or
when the server issues a new `peer_relays` revision with updated `R` endpoints.

## 8. Local opt-out and administrator exclusion

Both opt-out switches strictly narrow eligibility (section 2.1). Opting a node
out of hosting peer relaying never stops that node from using other peer relays
or platform relays as a client.

### 8.1 Local machine opt-out (`latchet` CLI)

* **Runtime setting:** `latchet set relay off` opts the local daemon out of
  hosting; `latchet set relay on` restores local consent (consistent with
  existing settings `router`, `tun`, `gateway`, and `local-proxy`).
* **Start-time / declarative override:** `latchet up --relay=off` (or
  `--relay=on`) and declarative config (`relay off` in line-oriented config or
  `"relay": false` in JSON config) declare the setting. Consistent with existing
  `latchet set` rules, a declared setting wins at every start and `latchet set`
  refuses to change it with `invalid_argument` and an actionable hint.
* **Persistence:** Stored in `node-config.json` as optional `relay: bool`
  (omitted / absent defaults to `true`, preserving full forward/backward
  compatibility with 0.2.0 `node-config.json` files).
* **Immediate effect:** Switching `relay` to `off` immediately clears the local
  peer-relay session table, stops answering host-side `0x20`/`0x23`/`0x26`/
  `0x29` frames, and sends `set_peer_relay { capable: true, offer_host: false }`
  to the control plane.

### 8.2 Self-hosted administrator exclusion (`latchet-server admin`)

Admin controls exist ONLY on the server's owner-only local Unix admin socket
(never on the node control channel or SDK):

* **Per-node exclusion:**
  * CLI: `latchet-server admin node peer-relay <name> off|on [--json]`
  * Admin socket command: `node.peer_relay` with `{"name": "<node>", "allowed": <bool>}`
  * `latchet-server admin node list --json` adds `peer_relay_excluded: bool` and
    `peer_relay_hosting: bool` per node.
* **Network-wide kill switch:**
  * CLI: `latchet-server admin relay peer-relay off|on [--json]`
  * Admin socket command: `relay.peer_relay` with `{"enabled": <bool>}`
  * Default: `enabled: true`.
* **Enforcement:** Persisted in server state, immediately stops issuing
  peer-relay tickets for excluded nodes (or the whole network), pushes updated
  `peer_relays` events removing excluded relays from peers, and sends
  `host_allowed: false` to each excluded node so it drops active hosted sessions
  within 5 seconds.

### 8.3 Hosted cloud panel and REST API

* **Per-node control:** The network Nodes table and node detail view display
  each node's peer-relay state (`forwarding`, `standby`, `disabled_local`,
  `excluded_admin`, `ineligible`) with an admin toggle (`PATCH /api/v1/networks/{network_id}/nodes/{node_id}`,
  body `{"peer_relay_allowed": false|true}`). Turning it on only removes the
  admin exclusion; it never overrides a node's local `relay off` or SDK/mobile
  ineligibility.
* **Network-wide control:** Network settings expose a **"Peer relays"** toggle
  (`PATCH /api/v1/networks/{network_id}/settings`, body
  `{"peer_relay_enabled": false|true}`).
* **Audit:** Every admin toggle records an audit event with actor, network ID,
  target node (if per-node), old value, new value, and timestamp.

## 9. Resource limits and `latchet status` visibility

### 9.1 Peer-relay host resource limits

Peer relays have no fixed bandwidth limit. The daemon gives its own traffic
priority and shares spare capacity among authenticated sender sessions.

| Limit | Default on peer-relay host | Hard ceiling |
|---|---:|---:|
| Concurrent authenticated hosted sessions (`max_sessions`) | 64 | 256 |
| Hosted networks (`network_table_capacity`) | 1 (own network only) | 1 |
| Per-session CPU protection | 80,000 packets/s (burst 1,600) | 80,000 packets/s |
| Pre-auth unproven global datagram rate | 500 pkt/s (burst 1,000) | 2,000 pkt/s |
| Pre-auth source table capacity (`source_table_capacity`, keyed by `PreAuthSourceKey::{UdpIp(IpAddr), PlatformPeer(NodeId)}`) | 256 | 512 |
| Pre-auth per-source datagrams | 50/s (burst 100) | 100/s |
| Failed `AUTH` attempts per source key per minute | 10 / min | 10 / min |
| `PEER_GONE` rate | 1/s per `(src, dst)`, 10/s per `src`, pair table 32 | 1/s / 10/s |
| Control-triggered NAT punch outbound rate | 10 pkt/s global (burst 20), `<= 4` addrs/event | 10 pkt/s |
| TCP/TLS fallback connections (`max_tcp_connections`) | 0 (disabled) | 0 |
| Session idle expiry | 60 s (or `ticket.exp`, whichever arrives first) | 60 s |
| Total worst-case memory footprint of host tables | `< 256 KiB` | `< 512 KiB` |

Host self-protection rules:

* **Non-blocking socket sharing:** Peer-relay sends MUST use non-blocking
  `try_send_to`; on `WouldBlock` or any kernel send error the relayed datagram
  is dropped immediately so the host's own QUIC sessions are never delayed.
* **Fair scheduling:** Use deficit round robin with a 1,500-byte quantum.
  Queue at most eight frames per sender and 96 frames in total. Drop frames
  older than 25 ms. Drop queued frames when the host detects congestion on
  its own traffic. End-to-end QUIC handles the loss.

### 9.2 Visibility in `latchet status` and `latchet peers`

`latchet status --json` adds `"relay": <bool>` to `settings` (and `"relay"` to
`settings.declared` when set via CLI flag or config file) and adds a
`peer_relay` object on daemon nodes:

~~~json
"peer_relay": {
  "state": "forwarding",
  "local_enabled": true,
  "admin_allowed": true,
  "active_sessions": 3,
  "max_sessions": 64,
  "forwarded_bytes_in": 10485760,
  "forwarded_bytes_out": 10485760,
  "forwarded_packets": 18240,
  "rate_bps": 412800,
  "dropped_congestion": 0
}
~~~

| `state` value | Meaning |
|---|---|
| `forwarding` | Hosting is active and `active_sessions > 0` |
| `standby` | Hosting is active and ready, `active_sessions == 0` |
| `disabled_local` | Opted out locally (`latchet set relay off` or start flag/config) |
| `excluded_admin` | The server ruled out hosting because of an administrator setting or network conditions such as a missing UDP address |
| `ineligible` | The node is paused, the server lacks peer relay support, or the first relay update has not arrived |

`admin_allowed` reports the server’s combined decision (`host_allowed`).

Privacy rule: `latchet status` MUST report aggregate counts and rates ONLY; it
MUST NOT list relayed client `NodeId`s, IP addresses, or tickets.

Human-readable `latchet status` shows a single summary line, for example:

* `relay    forwarding (3/64 sessions, 403 KiB/s, 20.0 MiB relayed)`
* `relay    standby (on, 0/64 sessions)`
* `relay    off (disabled locally; run latchet set relay on to enable)`
* `relay    off (change the start command or config file to enable)`
* `relay    ineligible`

In `latchet peers` and `latchet peers --json`, a peer currently reached via a
peer relay reports `path` as `peer-relay:<id>` (direct peer relay) or
`peer-relay-chained:<id>` (chained via platform relay), where `<id>` is
`pr-<16 lowercase hex>`. The corresponding `PathKind::PeerRelay(RelayId)` and
`PathKind::PeerRelayChained(RelayId)` variants are local display/status types
only and MUST NOT appear in control-plane `netmap` wire payloads.

## 10. Security invariants and malicious peer relay model

### 10.1 Wire security invariants

1. **Ciphertext only.** A peer relay forwards opaque bytes and MUST NOT inspect,
   modify, cache, or queue payloads. Application traffic stays end-to-end
   encrypted inside QUIC/TLS 1.3 pinned to the two peers' Ed25519 keys with
   post-quantum hybrid key exchange (`X25519MLKEM768` where supported).
2. **Zero per-client state before authentication.** Before `AUTH` succeeds, the
   peer-relay host stores zero per-client protocol state. `HELLO` returns only a
   stateless 16-byte HMAC-SHA256 cookie; the fixed-capacity source limiter is
   charged only after a valid cookie proves return-routability (with a coarse
   global unproven bucket bounding spoofed floods).
3. **Strict anti-amplification.** Every pre-auth and control reply is no larger
   than its triggering request:

| Triggering message | Size (bytes) | Reply | Reply size (bytes) |
|---|---:|---|---:|
| `HELLO` (`0x20`) | 52 | `CHALLENGE` (`0x21`) | 40 or 52 |
| `AUTH` (`0x23`) | `196..707` | `AUTH_OK` (`0x24`) / `AUTH_ERR` (`0x25`) | 90 or 102 / 18 |
| `KEEPALIVE` (`0x29`) | 36 | `KEEPALIVE_ACK` (`0x2A`) | 24 or 36 |
| `SEND` (`0x26`) | `50..1329` | `PEER_GONE` (`0x28`) | 49 |

4. **Strict per-relay caps.** Bounded sessions (`64`), bounded fair queues,
   per-session CPU protection, and fixed
   table memory (`< 256 KiB`) prevent resource exhaustion on the host daemon.
5. **No reflexive address poisoning.** Clients NEVER publish a peer relay's
   `observed_addr` into `set_endpoints`.

### 10.2 Metadata visible to a peer relay

A peer relay observes the same transport metadata as a platform relay, scoped
strictly to flows routed through it inside its own network:

* `NodeId` of each client that authenticates on it and `dst` `NodeId` of each
  forwarded `SEND`;
* source IP address and UDP port of directly attached clients (or the platform
  relay ID for chained clients);
* packet sizes, timing, counts, direction, and session duration;
* peer-relay ticket fields (`node`, `net`, `relay`, `exp`), excluding platform
  pool `aud`, `mh`/`cp` claims, node names, tags, services, and policy rules.

Minimised network map note: if a peer relay `R` forwards for `(A, B)` where
policy grants no application access between `R` and `A` or `B`, `R` learns that
`A` and `B` are members of the same network and are exchanging ciphertext of
observed timing and volume (without learning their names, tags, published ports,
or plaintext). Operators with strict metadata-isolation boundaries SHOULD
exclude untrusted nodes or disable peer relay for that network (section 8.2,
section 8.3). See also [Threat model](../threat-model.md).

### 10.3 What a malicious peer relay can and cannot do

**Can do:**

* **Observe transport metadata** for flows that actually traverse it (section
  10.2).
* **Disrupt availability on its own path** by dropping, delaying, reordering, or
  corrupting ciphertext, forging `PEER_GONE`, or refusing `AUTH`. Clients detect
  stalls within **2 to 5 seconds** of data that the peer does not acknowledge,
  fail over automatically to direct UDP, another
  peer relay, or a platform relay, and place the host in exponential cooldown
  (`30 s..600 s`).
* **Attract traffic by treating probes better than traffic.** Nodes with a
  working direct path may then move to it. Real traffic has to confirm the
  change, and each failure doubles the time until the next try (section 7.3), so
  the harm is limited to short and ever rarer spells.
* **Misroute ciphertext or forge `RECV.src`** among its sessions. Receiving
  nodes reject mismatched ciphertext cryptographically (QUIC TLS 1.3 pinned peer
  key / AEAD) and verify Ed25519 signatures on all path control messages.

**Cannot do:**

* **Read, alter, or forge application plaintext** (end-to-end QUIC/TLS 1.3).
* **Bypass policy or dial ports on relayed peers** (hosting adds zero
  `allow_in`/`allow_out` entries and never inserts `R` into peers' `peers[]`).
* **Impersonate any peer or platform relay** (holds no other node's key).
* **Relay across networks or accept another relay's tickets** (`peer-relay-ticket/1`
  is signed by the server key and bound to `net` and `relay`).
* **Replay a captured `AUTH` to another relay** (`node_sig` binds `relay_key`,
  `cookie`, and `nonce`).
* **Poison reflexive endpoint discovery** (peer-relay `observed_addr` is never
  published in `set_endpoints`).
* **Subvert network lock** ([Network lock (experimental)](lock.md)): membership
  and policy remain verified solely against the offline network key.

## 11. Protocol version 2 compatibility

Peer relay uses additive protocol version 2 methods and events while leaving
all 0.2.0 strict schemas untouched. Every mixed deployment has deterministic
behavior:

| Deployment pair | Deterministic behavior |
|---|---|
| **New node + 0.2.0 server** | Node registers with `protocol: 2`, calls `watch_netmap`, and after `watch_netmap` succeeds calls `set_peer_relay` inside the main event loop. The 0.2.0 server responds `unknown_method` and keeps the connection open ([Control channel](control.md) section 8). The node disables peer-relay client and host features for that connection (no `report_paths`, no `peer_relay_wake`, `status` shows `ineligible`), does not reconnect, and operates identically to 0.2.0. |
| **0.2.0 node + new server** | The 0.2.0 node never calls `set_peer_relay`. The server marks it `peer_relay_capable = false, offer_host = false`, NEVER selects it as a peer relay, NEVER places peer relays in `netmap.relays[]`, NEVER changes `netmap` or `netmap.relay_ticket`, and NEVER sends `peer_relays` or `peer_relay_punch`. Even if an unknown event arrived after `watch_netmap`, 0.2.0 ignores unknown event names without closing the connection. |
| **New node `A` + 0.2.0 node `B` (on new server)** | Whenever any visible peer in `A`'s `netmap.peers[]` is not `peer_relay_capable`, the server populates `peer_relays.relays[].peers` explicitly with ONLY `peer_relay_capable` peers (never empty wildcard `[]`), omitting 0.2.0 `B`, and returns `unsupported` if `A` calls `peer_relay_wake` naming `B`. `A` and `B` communicate via direct UDP or platform relays exactly as in 0.2.0, while `A` can still use peer relays to reach other new nodes `C`. |
| **New node + 0.2.0 platform relay** | Chained peer-relay traffic rides inside standard `0x26 SEND` / `0x27 RECV` (and `0x2B` / `0x2C` multihop) with payloads `<= 1350` bytes. Unmodified 0.2.0 platform relays carry chained peer-relay traffic transparently. |

## 12. New Apache-2.0 crate boundary (`latchet-relay-core`)

To let the Apache-2.0 `latchet` daemon host peer relaying without depending on
AGPL-3.0 `latchet-relay`, the pure forwarding core is extracted into a new
workspace crate `crates/latchet-relay-core` licensed under **Apache-2.0** with
`#![forbid(unsafe_code)]`.

### 12.1 Code split

| Component | Destination | License |
|---|---|---|
| `clock.rs` (`Clock`, `SystemClock`) | `crates/latchet-relay-core` | Apache-2.0 |
| `cookie.rs` (`CookieSecret`: UDP node cookies, chained platform-relay cookies, inter-relay link cookies) | `crates/latchet-relay-core` | Apache-2.0 |
| `auth.rs` (`Authenticator`, `Grant`, `TicketMode::{Platform, PeerRelay}`) | `crates/latchet-relay-core` | Apache-2.0 |
| `config.rs` core (`ForwardLimits`, `SESSION_EXPIRY_SECS`, `check_server_keys`) | `crates/latchet-relay-core` | Apache-2.0 |
| `limit.rs` core (`TokenBucket`, `SessionRates`, `PeerGoneRates`, `SourceEntry`, `PreAuthLimiter` keyed by `PreAuthSourceKey::{UdpIp(IpAddr), PlatformPeer(NodeId)}`, `NetworkTable`, `TotalByteLimiter`) | `crates/latchet-relay-core` | Apache-2.0 |
| `session.rs` core (`Session<O>`, `SessionTable<O>`, `Inserted<O>`, `SourceKey`) — synchronous, no `tokio` | `crates/latchet-relay-core` | Apache-2.0 |
| `engine.rs` (`ForwardEngine<O>`: `HELLO`/`AUTH`/`SEND`/`KEEPALIVE` state machine, in-place `SEND -> RECV`, `PEER_GONE`, expiry, `ForwardStats`, plus `canonical_sockaddr` moved from `link.rs`) | `crates/latchet-relay-core` | Apache-2.0 |
| `error.rs` (`CoreError`: config validation and RNG errors only) | `crates/latchet-relay-core` | Apache-2.0 |
| Standalone binary (`main.rs`), `RelayConfig` / `DEFAULT_LISTEN` / `DEFAULT_ROUTING_TABLE_POLL_SECS` / `RelayLimits` (wrapping `ForwardLimits` plus `max_tcp_connections` and multihop pair limits), `SO_REUSEPORT` UDP batch loops (`server.rs`), TCP/TLS fallback + `OutQueue`/`Frame`, multihop `0x2B`/`0x2C` + `0x30..0x35` links (`multihop.rs`, `link.rs`, `RelayPairTable`, `DemandTable`), `NAT_PROBE` (`nat_probe.rs`), local stats Unix socket (`stats_socket.rs`), `advertise.rs`, `key.rs` | Remains in `crates/latchet-relay` | AGPL-3.0-only |

`ForwardLimits` parameterizes all values that differ between platform relays
and daemon peer relays (removing hardcoded constants from `latchet-relay`):

* `unproven_packets_per_sec` / `unproven_packets_burst` (replacing the
  hardcoded `10_000` floor in `PreAuthLimiter::new`: platform default derived
  from `source_table_capacity * preauth_packets_per_sec` with `10_000` floor;
  peer-relay default `500` / burst `1_000`);
* `peer_gone_pair_capacity` (replacing hardcoded `PEER_GONE_PAIR_CAPACITY = 64`:
  platform default `64`, peer-relay default `32`);
* `max_payload` (platform default `1350`, peer-relay default `1280`);
* `max_tcp_connections` and multihop `pair_*` / `max_relay_pairs` stay in AGPL
  `latchet-relay::RelayLimits` so `ForwardLimits::validate()` never requires a
  TCP listener.

### 12.2 Dependencies and SDK isolation

* **`latchet-relay-core` dependencies (zero new third-party crates):**
  `latchet-proto`, `ring`, `thiserror`, `tracing`.
* **Forbidden in `latchet-relay-core`:** `tokio`, `rustls`, `tokio-rustls`,
  `quinn`, `clap`, `serde_json`, HTTP frameworks, databases, `openssl`, `unsafe`
  code, or any AGPL crate.
* **Dependency graph:**
  * `latchet-relay` (AGPL-3.0-only) -> `latchet-relay-core` (Apache-2.0)
  * `latchet-cli` (Apache-2.0) -> `latchet-relay-core` (Apache-2.0)
  * `latchet-core` (Apache-2.0) -> does **NOT** depend on `latchet-relay-core`;
    exposes only a minimal `PeerRelayHost` trait hook on `PathLayer` that
    `latchet-cli` installs when constructing a daemon node.
  * `latchet` (Rust SDK) and `latchet-ffi` (C/Python/Node/Go/Swift/Kotlin SDKs
    and mobile builds) -> **NEVER** depend on or link `latchet-relay-core`.
* **CI gates:** `scripts/check-licenses.py` verifies no Apache-2.0 crate depends
  on AGPL; `cargo tree -p latchet -p latchet-ffi` MUST NOT contain
  `latchet-relay-core`; `scripts/check-size-budgets.py` guards SDK binary size.

## 13. Comparison with Tailscale Peer Relays

Tailscale Peer Relays also use tailnet nodes to relay encrypted UDP traffic
around shared platform relays (DERP), but make different trade-offs. The table
below summarizes the differences and why Latchet's design remains safe without
Tailscale's operational constraints:

| Aspect | Tailscale Peer Relays | Latchet Peer Relay | Why Latchet's design is safe |
|---|---|---|---|
| **Activation** | Manual opt-in per relay (`--relay-server-port`) plus explicit ACL `grants` required before use | On by default for eligible daemons; automatic control-plane selection; local (`latchet set relay off`) and admin opt-outs only narrow | Hosting grants zero application policy (`allow_in`/`allow_out`); either opt-out tears down hosted sessions within seconds |
| **Listening ports** | Dedicated static UDP port per peer relay plus manual router port forwarding / cloud firewall rule | Zero extra ports: reuses the node's existing data-plane UDP socket via disjoint first-byte demux | No new internet-facing listening port added to the host |
| **Relay behind NAT** | Relay node itself must be directly reachable on its configured UDP port; fails behind restricted NAT without port forwarding | Works behind NAT via existing verified direct paths (Tier 1) or control-coordinated bounded NAT punching (Tier 2/3) | Punch triggers are server-authorized, capped at 4 validated endpoints, rate-limited on server and host, keep zero pre-auth state, and never amplify |
| **Platform relay / multi-hop chaining** | Single-hop UDP peer relay only; independent fallback to TCP DERP | Chains with platform relays and `0x2B`/`0x2C` multi-hop (`A --UDP--> R --Platform--> B`), capped at 1 peer relay + 1 platform path | End-to-end QUIC/TLS 1.3 ciphertext stays pinned to peer keys; peer relay never joins the trusted inter-relay `0x2C` backbone; unmodified 0.2.0 platform relays enforce network isolation |
| **Ticket & auth scoping** | ACL capability grants + VNI allocation | Control-signed domain-separated `peer-relay-ticket/1` bound to `(node, net, relay, exp)`, 30 min default lifetime, stateless HMAC-SHA256 cookie, `node_sig` bound to `relay_key` | Prevents cross-network, cross-relay, and platform-vs-peer ticket confusion; zero state before `AUTH`; anti-amplification on every reply |
| **SDK / mobile footprint** | Shared client architecture; operators must avoid enabling on constrained devices | SDKs and mobile builds include the peer-relay client | Only the daemon includes the forwarding engine |
| **Host resource caps & failover** | Relies mainly on ACL scoping for access control | Built-in tight host caps (`64` sessions, fair scheduling, host priority, `< 256 KiB` tables, non-blocking drop) + 2–5 s QUIC stall failover + `30 s..600 s` cooldown | Bounds host CPU/RAM/uplink impact and recovers quickly from overloaded or malicious peer relays without trusting peer-relay `observed_addr` |
