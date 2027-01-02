# Control channel

Every node maintains one TLS 1.3 connection to the server for registration,
network maps, endpoint and service announcements, liveness, connection event
batches, and access requests.

## 1. Transport

* TCP to the server's control endpoint.
* Mutual TLS 1.3 ([Identity and credentials](identity.md) section 7). The node verifies the
  server certificate's Ed25519 key against the pinned server key; the server
  extracts the NodeId from the client certificate. TLS 1.2 and earlier and
  0-RTT MUST be rejected.
* Both sides negotiate ALPN `latchet-ctl/1`. A server closes a connection that
  negotiated no ALPN without sending a frame, and a client closes one whose
  server selected none and reports `version_unsupported`
  ([Protocol version](compat.md)).
* The server enforces a 10-second TLS handshake timeout. After a successful
  `register`, the server keeps at most two control connections for the same
  NodeId. A third one takes the place of one that has been silent for more than
  45 seconds; if both are alive, the new one is refused with `rate_limited`.

## 2. Framing

| Field | Type | Size | Encoding |
|---|---|---|---|
| length | u32 | 4 bytes | big-endian length of the JSON payload in bytes |
| payload | bytes | `length` bytes | UTF-8 JSON object |

Rules:

* `length` MUST be between 2 and 1048576 (1 MiB) inclusive. Receivers MUST
  close the connection immediately without an error frame when `length` is out
  of bounds, the payload is invalid JSON, or the payload is not a single JSON
  object conforming to [Latchet protocol specification](README.md).
* Until a connection has registered, the server accepts only a frame no longer
  than the largest legitimate `register` request (under 20 KiB) and closes the
  connection as soon as a longer length is announced.
* Frames are independent and requests, responses, and events may interleave.
  Responses correlate by `id`, not position.
* At most 64 requests may be in flight per connection; excess requests receive
  `resource_limit`.

## 3. Message envelopes

### 3.1 Request

~~~
{"id": <integer>, "method": "<string>", "params": {<object>}}
~~~

* `id`: integer in `1..(2^53-1)`, unique among in-flight requests on the
  connection (reusable after response). Out-of-range, non-integer, or duplicate
  in-flight `id` values elicit `invalid_request` (when recoverable) and close
  the connection.
* `method`: one of the methods in section 6.
* `params`: strict object matching the method's parameters (`{}` when empty);
  unknown parameters produce `invalid_params`.
* Only clients send requests; a server frame shaped as a request triggers a
  connection close. Unknown fields on the request envelope produce
  `invalid_request`.

### 3.2 Response

Success:

~~~
{"id": <integer>, "result": {<object>}}
~~~

Failure:

~~~
{"id": <integer>, "error": {"code": "<string>", "message": "<string>", "hint": "<string>"}}
~~~

* `id` echoes the request `id`. Exactly one of `result` and `error` is present.
* `result` uses a lenient schema: clients MUST ignore unknown fields.
* `error.code` comes from [Error codes](errors.md); unknown codes map to
  `unknown` while retaining `message` and `hint` (each at most 512 bytes and
  free of credentials).
* Clients ignore responses whose `id` is not in flight and treat a request
  without a response after 15 seconds as a failed connection (section 4.4).

### 3.3 Event

~~~
{"event": "<string>", "data": {<object>}}
~~~

* Defined events are `netmap` (section 7), `map_error` (section 7.1),
  `netmap_delta` (section 7.2), `netmap_part` (section 7.3),
  `access_request_update` (section 7.4), `peer_relays`
  ([Peer relay](peer-relay.md) section 5.4), and `peer_relay_punch`
  ([Peer relay](peer-relay.md) section 5.5). Receivers MUST
  ignore unknown event names and unknown envelope members. The `data` of
  `netmap`, `netmap_delta`, `netmap_part`, `map_error`, `access_request_update`, `peer_relays`, and
  `peer_relay_punch` is strict: an unknown
  member at any depth makes the event undecodable, so a receiver cannot
  apply it (an unknown member in `netmap_delta`, `netmap_part`, or `access_request_update` is a protocol
  violation that drops the control connection; an invalid `peer_relays` or
  `peer_relay_punch` event is discarded without dropping the connection).

## 4. Connection lifecycle

### 4.1 Connect

1. Dial control endpoints from the join key in order (`u`, then each `m` entry)
   using a 5-second TCP connect timeout and 10-second TLS 1.3 handshake
   timeout, verifying the pinned server key on each endpoint. When the primary
   endpoint (`u`, or the first entry of `control_endpoints`) fails and a backup
   endpoint succeeds, the node remembers that working backup as its preferred
   entry for 5 minutes so brief reconnects do not stall on an unreachable
   primary, and while connected to a backup it probes the primary endpoint
   every 5 minutes (completing TCP, TLS 1.3, pinned-key verification, and ALPN
   `latchet-ctl/1`) and switches back once the primary recovers.
2. Re-resolve DNS hostnames on every connection attempt.
3. Send `register` as the first request; any other first request fails with
   `unauthorized` and closes the connection.
4. Servers close unauthenticated connections that send no frame within 10
   seconds after TLS handshake completion.

### 4.2 Register outcome

* On success, the node calls `watch_netmap` and starts the 30-second ping
  timer.
* Permanent failures (stop retrying): `join_secret_invalid`,
  `join_secret_expired`, `join_secret_revoked`, `join_secret_exhausted`,
  `invalid_join_token`, `node_removed`, `node_expired`, `node_limit`,
  `version_unsupported`, `name_taken`, `node_key_in_use`.
* Transient failures (retry per section 4.4): `internal`, `rate_limited`,
  `resource_limit`, `control_unavailable`, and TCP/TLS errors.

### 4.3 Liveness

* Nodes send `ping` every 30 seconds.
* Either side declares the connection lost after 90 seconds with no received
  frame, on write failure, or on a 15-second request timeout.
* On `logout`, the server answers `{}` and closes the connection; the node does
  not reconnect automatically.
* On `pause` (silent power mode), the server answers `{}`, marks the node
  offline with `paused: true`, clears its endpoints and `home_relay`, preserves
  registration, and closes the connection.

### 4.4 Reconnect

The first reconnect after connection loss waits a uniform random delay in 0–5 s.
Subsequent attempts wait `1, 2, 4, 8, 16, 32, 60, 60, ...` seconds with ±20%
uniform jitter, capped at 60 s. Backoff resets after a successful `register`.

### 4.5 Disconnect timers

* When the control connection closes, the server immediately marks `online` as
  `false` and clears published endpoints in subsequent maps.
* Ephemeral nodes are deleted 60 seconds after disconnect unless they
  disconnected via `pause` (which preserves membership) or `logout` (which
  deletes immediately). After a server restart the grace is 120 seconds, so
  that a node waiting out its reconnect backoff is not deleted.
* Removed or expired nodes disappear from every peer's map, and their relay
  tickets stop renewing.

## 5. Version check

The version is checked during `register`:

* `protocol` is a required integer: the one protocol version the client speaks
  (`2` for this specification).
* The server reads `protocol` and `version` before it validates the other
  parameters. Unless `protocol` equals its own version, it responds with
  `version_unsupported`, whose `message` names both releases and whose `hint`
  names the side to upgrade and the release to upgrade it to, and closes the
  connection ([Protocol version](compat.md) section 2).

## 6. Methods

All methods are client-to-server requests with strict parameter schemas.

### 6.1 `register`

Parameters:

| Member | Type | Presence | Limits and meaning |
|---|---|---|---|
| `join_secret` | string | optional | `s` member of a join key; required for unknown or removed NodeIds, forbidden for already-registered NodeIds |
| `name` | string | optional | Requested node name (1..63 DNS label chars); ignored when already registered |
| `hostname` | string | required | OS host name, 1..253 printable ASCII (`0x21..0x7E`), informational |
| `os` | string | required | One of `linux`, `macos`, `windows`, `other`; any other value is `invalid_request`. Informational |
| `arch` | string | required | One of `x86_64`, `aarch64`, `armv7`, `x86`, `other`; any other value is `invalid_request`. Informational |
| `version` | string | required | Client software version, 1..32 printable ASCII characters without spaces, informational |
| `ephemeral` | bool | optional | Advisory; the server determines ephemerality from the join key |
| `protocol` | integer | required | The protocol version the client speaks; `2` |

Result:

| Member | Type | Meaning |
|---|---|---|
| `name` | string | Assigned node name |
| `tags` | array of string | Granted tags, sorted and unique |
| `network` | object | `{"id": <22 base64url chars>, "suffix": <string>}`, both required |
| `expires_at` | integer or null | UNIX seconds of node expiry, or null |
| `notice` | string | Optional. One line for the person who runs the node, for example that the node's protocol version will stop being supported. A node shows it in `latchet status` (the `notice` member of `--json`). At most 512 bytes of printable characters: a notice that is longer, or contains a control character (a line break, an escape sequence), is dropped whole and shown as nothing. A self-hosted server leaves it out |
| `network_name` | string | Optional. What people call the network, for a client to show; it can differ from the suffix and never takes part in name lookup. At most 128 bytes of printable characters, otherwise it is dropped whole. A changed name arrives with the next `register`. A self-hosted server leaves it out |
| `latest_version` | string | Optional. The release the control plane suggests its nodes run, such as `0.2.7`. A node that runs an older one says so in `latchet status`; it never updates by itself. A value that is not a release number of at most 32 bytes, or names a pre-release, is ignored. A self-hosted server sends its own release |
| `control_endpoints` | array of string | Optional. The control endpoints (`host:port`, validated like `u` in [Identity and credentials](identity.md) section 6.1) the node keeps for reconnecting, in the order to try them. `1..5` entries; a list that is empty, too long or has an invalid entry is ignored whole |

The optional members are ordinary result members: a node that does not know
them ignores them, and a server that does not send them changes nothing.

A node keeps the control endpoints in its state file, the one that answered
last first, together with which endpoint is the canonical primary when it
registered through a backup, and tries the remembered endpoint first while its
sticky window holds. A `control_endpoints` list replaces the saved list (with
its first entry as the canonical primary) and takes effect for the running
control client as well as for later restarts; the endpoint that just answered
stays first when the new list contains it.

Behaviour:

* MUST be the first request on the connection. Only a new NodeId registration
  consumes one use of a join key.
* If the server has no record (or tombstone) for a `register` without `join_secret`, it
  returns `node_removed` (`unauthorized` is reserved for requests sent before
  `register`).
* Rate limit: 1 per 5 seconds per connection and 10 attempts per minute per
  source IP. A `register` with `join_secret` always counts.
* The per-IP limit slows down joins. It does not count a `register` without
  `join_secret` from a key the server holds as a current node of its network
  (registered, not removed, not expired; the TLS handshake has proved the key).
  Nodes behind one address can therefore all reconnect at once after a control
  plane restart.
* Each such node reconnects free at most 30 times per minute. Past that, the
  attempt counts toward the source IP like any other.
* When the server refuses such a reconnect, the attempt counts toward the source
  IP, and that key reconnects free no more for one minute.
* The server looks a key up for this only while the key still has free
  reconnects in the minute. A source IP may cause at most 30 lookups per minute
  that find no current node. After that, every `register` from it counts
  without a lookup until the minute is over.
* Every per-source-IP limit counts an IPv6 address as its /64, and an
  IPv4-mapped address as the IPv4 address.

Errors: `version_unsupported`, `join_secret_invalid`, `join_secret_expired`,
`join_secret_revoked`, `join_secret_exhausted`, `node_removed`,
`node_expired`, `node_limit`, `name_taken`, `node_key_in_use`, `invalid_params`,
`rate_limited`, `resource_limit`, `unauthorized`, `internal`.

`node_key_in_use` means the node key is registered in a different network. A
control plane that holds one network never sends it. Releases up to 0.2.5 do
not know the code: they treat it as transient and keep retrying, so a control
plane should answer those nodes with `name_taken` and the same hint.

### 6.2 `watch_netmap`

Subscribes to network map pushes. Parameters: `{}`. Result: `{}`.

Immediately after the response, the server sends the current `netmap` event and
subsequently pushes updates as described in section 7. Rate limit: 1 per second.

Errors: `rate_limited`, `internal`.

### 6.3 `set_endpoints`

Publishes reachability candidates and chosen home relay.

Every node MUST call it after registering, including a node that only dials out
and accepts nothing: peers send relayed packets to a node only through its
published `home_relay`, and a node with neither a `home_relay` nor candidates in
the map has no path at all, so peers cannot answer on a connection it opened. An
empty `candidates` list with a `home_relay` is valid. A node publishes again
whenever its candidates or home relay change.

Parameters:

| Member | Type | Presence | Limits and meaning |
|---|---|---|---|
| `candidates` | array of object | required | 0..16 entries: `{"addr": "<ip>:<port>", "kind": "host"\|"reflexive"\|"manual"}` |
| `home_relay` | string or null | required | Chosen relay id or null |

Validation: rejects unspecified (`0.0.0.0`, `::`), multicast, broadcast
(`255.255.255.255`), and port 0 with `address_invalid`; rejects duplicate
addresses with `invalid_endpoint`; requires `home_relay` to match a relay in the
network or null (`invalid_params`). Result: `{}`. Rate limit: a burst of 10
per connection, then 1 per second. A node keeps publishing the current value
until it is accepted.

Errors: `address_invalid`, `invalid_endpoint`, `invalid_params`,
`rate_limited`, `internal`.

### 6.4 `set_services`

Publishes TCP and UDP ports accepted from the network and consented node roles.

Parameters:

| Member | Type | Presence | Limits and meaning |
|---|---|---|---|
| `services` | array of object | required | 0..256 entries: `{"proto": "tcp"\|"udp", "port": <1..65535>, "available": <bool, optional>}` |
| `offers` | array of string | optional | Sorted unique role names; the only role is `router`; omitted means empty |

* Duplicate `(proto, port)` pairs are rejected with `service_invalid`.
* `available` MAY be included only on `tcp` entries (`udp` entries with
  `available` fail with `service_invalid`). Absent `available` means no health
  state, never unavailable.
* `offers` replaces any previous offers as a whole.
* Result: `{}`. Rate limit: a burst of 512 per connection (two lists for each
  of the 256 ports), then 1 per second.

Errors: `service_invalid`, `invalid_params`, `rate_limited`, `internal`.

### 6.5 `ping`

Parameters: `{}`. Result: `{}`. Sent every 30 seconds. Rate limit: 2 per second.

Errors: `rate_limited`, `internal`.

### 6.6 `report_events`

Reports observed connection outcomes (`1..500` entries).

| Member | Type | Meaning |
|---|---|---|
| `peer` | string | Peer NodeId, 64 lowercase hex |
| `dir` | string | Optional. `outbound` (default) when the reporting node opened the connection, `inbound` when `peer` opened it to the reporting node. |
| `proto` | string | `tcp` or `udp` |
| `port` | integer | `1..65535` |
| `result` | string | `allowed`, `denied`, or `not_published` |
| `ts` | integer | UNIX seconds of attempt |

Both ends of one connection report it, each from its own side. A consumer that
shows who connected to whom reads an `inbound` event with the two nodes swapped,
so the same connection reported by both ends with the same result is one
record. Different results stay separate: the opener may see `allowed` where the
receiver saw `not_published`. A node sends `dir` only when it is `inbound`.
The `count` of a record is the number of reports merged into it, so a
connection that both ends report once counts 2. The server drops an `inbound`
event whose `peer` is not another node of the network.

Events older than 7 days or more than 60 seconds in the future are dropped
silently without failing the batch. Result: `{}`. Rate limit: 1 per 5 seconds.

A `ts` ahead of the server's clock is recorded as the server's time. The server
keeps at most 100000 records, and at most 5000 first reported by one node; a
node at that bound loses its own longest unseen record first. After a restart
the server counts a stored record for the node named as its source.

Errors: `invalid_params`, `rate_limited`, `internal`.

### 6.7 `logout`

Parameters: `{}`. Result: `{}`. Server replies and closes; ephemeral nodes are
deleted immediately and persistent nodes marked offline. Errors: `internal`.

### 6.8 `mint_child_key`

Mints a single-level child join key within the caller's delegation scope. A
locked network returns `unsupported`.

Parameters:

| Member | Type | Presence | Limits and meaning |
|---|---|---|---|
| `tags` | array of string | required | 1..16 unique tags inside caller's delegation scope |
| `ttl` | integer | required | `1..2592000` seconds, within caller scope's `max_ttl` |
| `max_uses` | integer | optional | `1..1024`, default `1`, within caller scope's `max_children`; exactly `1` when `persistent` is true |
| `persistent` | bool | optional | Default `false`. When true the token admits one persistent child; the caller's scope must allow persistent children. A client omits the member when it is false |

Result:

| Member | Type | Meaning |
|---|---|---|
| `token` | string | Complete join key ([Identity and credentials](identity.md) section 6.1) |
| `expires_at` | integer or null | UNIX seconds of child expiry, capped at the parent's `expires_at`; for a persistent child, the parent's `expires_at` |
| `key_id` | string | Optional. Parent-scoped identifier for the minted child join key (`k<u64>`), for passing to `revoke_child_key` (section 6.16); omitted by older servers |

Minted tokens admit non-delegable nodes whose membership ends when the parent is
removed or expires. Without `persistent` the node is `ephemeral` and expires
`ttl` seconds after the mint, capped at the parent's expiry. With `persistent`
the node is not ephemeral and has no expiry of its own: it stays a member
across disconnects and restarts until an administrator removes it or its
parent, or the parent expires. `ttl` then bounds only how long the token admits
a node. A persistent request without a persistent scope fails with
`delegation_denied`. The server records the admission of every persistent
child, and its removal alone or with its parent, in the approval log
([Approval log](approvals.md) section 2). When that log is half full, `register`
refuses a new persistent child with `resource_limit`
([Approval log](approvals.md) section 7).
Persistent and ephemeral children count toward the same `max_children` limit,
at most 256.

Rate limit: a burst of 256 per node across reconnects (the largest child limit),
then 1 per second.

Errors: `delegation_denied`, `delegation_tag_denied`, `delegation_ttl_denied`,
`delegation_limit`, `unauthorized`, `node_expired`, `invalid_params`,
`rate_limited`, `unsupported`, `internal`.

### 6.9 `netmap_resync`

Requests a full `netmap` event after discarding an unapplicable `netmap_delta` or
incomplete `netmap_part` sequence.

Parameters: `{}`. Result: `{}`. The server sends a full `netmap` event with the
current map even if its version matches the node's last received version, and
nodes apply it unconditionally. Rate limit: 1 per second.

Errors: `rate_limited`, `internal`.

### 6.10 `pause`

Signals transition into silent power mode before clean disconnect.

Parameters: `{}`. Result: `{}`. Server answers `{}`, marks the node offline
(`online: false`, `paused: true`), clears `endpoints` and `home_relay`, preserves
registration, and updates the peers' maps. The client enters silent mode
whatever the answer.

Errors: `internal`.

### 6.11 Peer relay methods

Three additive protocol version 2 methods support daemon-hosted peer relays:
`set_peer_relay` (called only after `watch_netmap` succeeds), `report_paths`,
and `peer_relay_wake`. Servers MUST NOT push `peer_relays` or
`peer_relay_punch` before `watch_netmap` succeeds or between consecutive
`netmap_part` events. Parameter schemas, rate limits, and 0.2.0 fallback
behavior are specified in [Peer relay](peer-relay.md) section 5 and section 11.

### 6.12 `request_access`

Submits a request from the authenticated node asking an administrator to allow
outbound access from this node to a destination and port.

Security invariants:

* `request_access` MUST NOT modify the active policy, grant any permission,
  publish any service, or alter any peer's network map.
* Approving a request on the administration side MAY only generate a policy
  proposal that goes through the server's existing human review and approval
  flow; it MUST NOT apply policy directly.
* To preserve the minimized network map invariant ([Latchet protocol
  specification](README.md)), `request_access` MUST NOT reveal whether `target`
  matches an existing node or custom name in the network. Any syntactically
  valid `target` is accepted into the `pending` state (subject to rate limits,
  deduplication, and resource caps) without returning a resolved NodeId or
  distinguishing existing from non-existent targets.

Parameters:

| Member | Type | Presence | Limits and meaning |
|---|---|---|---|
| `target` | string | required | Destination node name (`[a-z0-9-]{1,63}` with no leading or trailing `-`), lowercase DNS/custom name (`1..253` ASCII chars of dot-separated labels `[a-z0-9-]{1,63}` with no leading/trailing `-`, no trailing `.`, where a multi-label name MUST NOT consist solely of digits and dots and its last label MUST NOT be all digits), or NodeId (`64` lowercase hex chars). |
| `proto` | string | required | `tcp` or `udp` |
| `port` | integer | required | `1..65535` |
| `reason` | string | required | Human-readable reason, `1..512` UTF-8 bytes, at least one non-whitespace character, containing no Unicode control characters (`Cc`, including line breaks and ESC), no line or paragraph separators (`U+2028`, `U+2029`), and no Unicode `Bidi_Control` characters (`U+061C`, `U+200E`, `U+200F`, `U+202A..U+202E`, `U+2066..U+2069`). |

Result:

| Member | Type | Meaning |
|---|---|---|
| `id` | string | Server-assigned opaque request identifier (`1..64` ASCII chars from `[A-Za-z0-9_-]`) |
| `status` | string | Always `pending` |
| `deduplicated` | bool | `true` when an active `pending` request from this node for the same `(target, proto, port)` already existed and was returned instead of creating a new one; `false` when a new request was created |
| `created_at` | integer | Non-negative UNIX seconds (`>= 0`) when the request was first created |
| `expires_at` | integer | Non-negative UNIX seconds (`>= created_at`) when an undecided `pending` request expires |

Behaviour:

* **Deduplication**: If the requesting node already has an unexpired `pending`
  request with the exact same `(target, proto, port)`, the server MUST NOT
  create a new record. It returns the existing request's `id`, `status`,
  `created_at`, and `expires_at` with `deduplicated: true`. Deduplication
  compares the wire `target` string verbatim (not a server-resolved NodeId) so
  it cannot act as a peer-aliasing oracle.
* **Per-node rate limit**: At most 5 calls per 10 minutes and 20 calls per 24
  hours per node. Deduplicated calls count toward the rate limit. Excess calls
  return `rate_limited` and keep the connection open.
* **Resource caps**: At most 16 active `pending` requests per node, 256 active
  `pending` requests per network, and 1000 stored requests per network. While
  the network has 128 or more active `pending` requests, a node that already has
  one cannot add another. When a pending cap is reached, new (non-deduplicated)
  requests fail with `resource_limit` and keep the connection open. Decided or
  expired records beyond the per-network storage cap are pruned oldest-first.
* **Expiry**: Undecided `pending` requests expire after 7 days (604800 seconds)
  from `created_at`.
* **Audit**: Every newly created request (`deduplicated: false`), approval, and
  denial MUST be recorded in the server's audit log with the request `id`,
  requester NodeId, `target`, `proto`, `port`, `reason`, outcome, and any
  administrator `note`.
* **Client result validation**: The client MUST validate `id`, `status`
  (`pending`), `created_at >= 0`, and `expires_at >= created_at` in the result.
  If validation fails, the client MUST reject the response and return a local
  `internal` error to the caller while keeping the control connection open.

Errors: `invalid_params`, `rate_limited`, `resource_limit`, `unsupported`,
`unknown_method` (from older servers), `internal`.

### 6.13 `list_access_requests`

Returns the authenticated node's own access requests (active `pending` and
recent decided or expired requests) so the node can query request status,
including decisions made while disconnected.

Parameters: `{}`.

Result:

| Member | Type | Meaning |
|---|---|---|
| `requests` | array of object | `0..32` access request records belonging to this node only, ordered newest `created_at` first |

Each entry in `requests` is an object:

| Member | Type | Presence | Limits and meaning |
|---|---|---|---|
| `id` | string | required | Request identifier (`1..64` ASCII chars from `[A-Za-z0-9_-]`) |
| `target` | string | required | Requested destination as submitted (validated by section 6.12 rules) |
| `proto` | string | required | `tcp` or `udp` |
| `port` | integer | required | `1..65535` |
| `reason` | string | required | Submitted reason (validated by section 6.12 rules: `1..512` UTF-8 bytes, at least one non-whitespace character, no control, separator, or `Bidi_Control` characters) |
| `status` | string | required | `pending`, `approved`, `denied`, or `expired` |
| `note` | string | optional | Optional administrator note (for example a denial reason), `1..256` UTF-8 bytes, at least one non-whitespace character, same disallowed character rules as `reason`; omitted when absent |
| `created_at` | integer | required | Non-negative UNIX seconds (`>= 0`) when submitted |
| `expires_at` | integer | required | Non-negative UNIX seconds (`>= created_at`) when the request expires (or expired) |
| `decided_at` | integer | optional | Non-negative UNIX seconds (`>= 0`) when approved or denied; required for `approved` and `denied`, omitted for `pending` and `expired` |

Behaviour:

* The server MUST return only requests submitted by the authenticated caller's
  NodeId.
* Returns at most 32 entries: all active `pending` requests (at most 16), plus
  the most recent decided or expired requests up to 32 total.
* Rate limit: 1 per second per connection.
* **Client result validation**: The client MUST reject a response whose
  `requests` array exceeds 32 entries or whose any entry violates the length,
  format, character, timestamp, or `status`/`decided_at` rules above, returning
  a local `internal` error to the caller while keeping the control connection
  open.

Errors: `invalid_params`, `rate_limited`, `unsupported`, `unknown_method` (from
older servers), `internal`.

### 6.14 `accept_route_standby`

Asks for the standby routers of each route ([Policy](policy.md) section 7.1) in
the maps of this connection. Parameters: `{}`. Result: `{}`.

* From the response on, every `routes_out` entry of a map sent on this
  connection carries its `standby` routers ([Network map](netmap.md) section
  1.1). A connection that never calls it receives no `standby` member, so a
  node that does not know the member keeps decoding its maps.
* A node calls it once per connection, before `watch_netmap`, so the first map
  already carries the standby routers. It does not wait for the answer: the
  answer to `watch_netmap` follows it.
* An older server answers `unknown_method` and keeps the connection open; the
  node then uses `via` alone.

Errors: `invalid_params`, `unknown_method` (from older servers).

### 6.15 `accept_shared_peers`

Tells the control plane that this node understands peers of other networks
([Sharing a node](sharing.md)). Parameters: `{}`. Result: `{}`.

* A node calls it once per connection, before `watch_netmap`, and does not wait
  for the answer.
* Only a connection that called it receives a peer or relay marked `shared`, or
  a relay ticket with `xn`.
* The control plane remembers the declaration for the node. `watch_netmap` on a
  connection that did not call it clears it. A call that failed is not a missing
  call: the control plane tries to record it again at `watch_netmap`.
* The declaration shares nothing. Only an administrator can share a node.
* A control plane that serves one network, like `latchet-server`, and an older
  one answer `unknown_method` and keep the connection open.

Errors: `invalid_params`, `unknown_method`.

### 6.16 `revoke_child_key`

Revokes a child join key previously minted by the calling parent node via
`mint_child_key` (section 6.8). A locked network returns `unsupported`.

Parameters:

| Member | Type | Presence | Limits and meaning |
|---|---|---|---|
| `key_id` | string | required | Child join key identifier (`k<u64>`, at most 24 ASCII bytes) returned by `mint_child_key` |

Result: `{}`.

* Strictly parent-scoped: a node may only revoke child keys whose `parent`
  matches its own `NodeId`. Unknown identifiers, admin-created keys, and child
  keys minted by another node return `not_found`.
* Already-joined live nodes are unaffected; further uses of the key are blocked
  with `join_secret_revoked` and its unused child slot is freed immediately.
* Revoking an already-revoked child key is idempotent and returns `{}`.
* An older server answers `unknown_method` and keeps the connection open.

Rate limit: a burst of 256 per node across reconnects (the largest child limit),
then 1 per second.

Errors: `invalid_params`, `unauthorized`, `node_expired`, `not_found`,
`rate_limited`, `unsupported`, `unknown_method` (from older servers),
`internal`.

There are no other control methods. Unknown methods return `unknown_method` and
keep the connection open; control channels never mutate policy, remove nodes, or
create public ingress.

## 7. The `netmap` event

~~~
{"event": "netmap", "data": {<network map object>}}
~~~

Sent immediately after `watch_netmap`, on relevant membership, service,
endpoint, policy, ingress, or relay changes, and on relay ticket refresh
([Network map](netmap.md)).

* `version` increases monotonically; nodes ignore non-resync updates whose
  `version` is not greater than the last applied version.
* Maps apply atomically and MUST be enforced within 5 seconds.
* Map events exceeding 1 MiB are delivered as `netmap_part` events, up to
  32 MiB; a larger map is answered with `map_error` (`netmap_too_large`).

### 7.1 The `map_error` event

~~~
{"event": "map_error", "data": {<error object>}}
~~~

Sent at most once before closing the connection:

* `netmap_too_large`: map exceeds 32 MiB.
* `node_removed`: node or network removed (permanent; stop reconnecting).
* `node_expired`: node membership expired (permanent; stop reconnecting).

### 7.2 The `netmap_delta` event

~~~
{"event": "netmap_delta", "data": {
   "base": 41, "version": 42,
   "upsert": [{<peer object>}, ...],
   "remove": ["<64 lowercase hex>", ...]}}
~~~

May be sent instead of `netmap` when only `peers[]` changed since `base`.

| Member | Type | Limits | Meaning |
|---|---|---|---|
| `base` | integer | `1..(2^53-2)` | Expected previously applied version |
| `version` | integer | `base+1..(2^53-1)` | Resulting map version |
| `upsert` | array | 0..10000 entries | Peer entries to insert or replace, sorted by `name`, unique by `key` |
| `remove` | array | 0..10000 keys | Peer NodeIds to remove, sorted ascending, disjoint from `upsert` |

If `base` does not match the node's applied version or validation fails, the
node discards the delta, keeps its previous view, and requests `netmap_resync`.
Removing an absent key is a no-op. Delta application preserves unchanged fields
(including `server_time` and `relay_ticket`); whole maps are sent whenever a
ticket refreshes or non-peer fields change.

### 7.3 The `netmap_part` event

~~~
{"event": "netmap_part", "data": {"version": 42, "index": 0, "count": 3,
 "data": "<base64url without padding>"}}
~~~

| Member | Type | Limits | Meaning |
|---|---|---|---|
| `version` | integer | `1..(2^53-1)` | Reassembled event version |
| `index` | integer | `0..count-1` | Zero-based slice index |
| `count` | integer | `1..64` | Total parts in sequence |
| `data` | string | unpadded base64url, at most 700000 decoded bytes (933334 chars) | Raw event JSON payload slice |

Parts `0..count-1` MUST arrive consecutively with no intervening event
(including `peer_relays` and `peer_relay_punch`).
Concatenating decoded `data` yields one serialized `netmap` or `netmap_delta`
event payload (at most 32 MiB). Out-of-order, interrupted, >32 MiB, or timed-out
(30 s) sequences are discarded and trigger `netmap_resync`.

### 7.4 The `access_request_update` event

~~~
{"event": "access_request_update", "data": {
  "id": "ar_01j9x7k2m4p8q3r6s5t1v0w2yz",
  "target": "db",
  "proto": "tcp",
  "port": 5432,
  "status": "denied",
  "note": "Use db-ro instead",
  "created_at": 1700000000,
  "expires_at": 1700604800,
  "decided_at": 1700000120}}
~~~

Sent by the server to the requesting node's active control connection when one
of its access requests leaves the `pending` state. It MUST NOT be sent to any
other node. The server MUST NOT send `access_request_update` on a connection
before answering `watch_netmap` (section 6.2), and MUST NOT interleave it
between frames of a `netmap_part` sequence (section 7.3).

| Member | Type | Presence | Limits and meaning |
|---|---|---|---|
| `id` | string | required | Request identifier (`1..64` ASCII chars from `[A-Za-z0-9_-]`) |
| `target` | string | required | Requested destination as submitted (validated as in section 6.12) |
| `proto` | string | required | `tcp` or `udp` |
| `port` | integer | required | `1..65535` |
| `status` | string | required | `approved`, `denied`, or `expired` (`pending` is rejected as invalid) |
| `note` | string | optional | Optional administrator note, `1..256` UTF-8 bytes, at least one non-whitespace character, same disallowed character rules as `reason` (section 6.12); omitted when absent |
| `created_at` | integer | required | Non-negative UNIX seconds (`>= 0`) when submitted |
| `expires_at` | integer | required | Non-negative UNIX seconds (`>= created_at`) when the request expires |
| `decided_at` | integer | optional | Non-negative UNIX seconds (`>= 0`) when decided; required for `approved` and `denied`, omitted for `expired` |

Behaviour:

* `approved` means an administrator approved the request and generated a policy
  proposal; it does not grant access. Traffic is allowed only after the policy
  proposal is reviewed and applied and the node receives the updated `netmap`.
* `denied` means an administrator rejected the request.
* The node records every received `access_request_update` (`approved`,
  `denied`, or `expired`) in a bounded local cache keyed by `id` (at most 32
  entries; when full, the oldest entry is evicted first).
* Push delivery is best-effort while the node is online. A node that was
  disconnected when a decision happened retrieves the authoritative status via
  `list_access_requests` (section 6.13).
* The `data` object is strict: unknown members, invalid lengths, control,
  separator, or `Bidi_Control` characters, invalid timestamps, or invalid
  `status`/`decided_at` combinations are protocol violations that close the
  control connection.

### 7.5 Compatibility with 0.2.0 nodes and servers

Access requests remain inside protocol version 2 (`register.protocol = 2`) with
deterministic behaviour in both mixed-version directions:

* **0.2.0 node with a new server**: The node registers normally and never calls
  `request_access` or `list_access_requests`. Because the server sends
  `access_request_update` only after answering `watch_netmap` and never inside
  a `netmap_part` sequence (section 7.4), if the server sends one (for example
  after a node identity previously submitted a request and then downgraded), a
  0.2.0 node decodes it in its steady-state loop as an unknown event name
  (section 3.3), ignores it, and keeps the connection open.
* **New node with a 0.2.0 server**: The node registers normally and all
  existing methods and events work unchanged. If the user runs
  `request_access` or `list_access_requests`, the 0.2.0 server replies with
  `unknown_method` and keeps the connection open (section 8). The node MUST
  treat `unknown_method` (and `unsupported`) on these two methods as a
  permanent per-call error without reconnecting and inform the caller that the
  control server does not support access requests.

## 8. Rejection and error behaviour

| Situation | Behaviour |
|---|---|
| frame length out of range, invalid JSON, non-object payload, duplicate JSON key | close connection without response |
| request envelope malformed, unknown member, bad `id` | `invalid_request` (if `id` recoverable), then close |
| unknown method | `unknown_method`, connection stays open |
| invalid params for known method | `invalid_params`, connection stays open |
| pre-`register` method other than `register` | `unauthorized`, then close |
| `register.protocol` differs from the server's version | `version_unsupported` naming the side to upgrade, then close |
| connection negotiated no `latchet-ctl/1` | close after the TLS handshake without a frame |
| `register` over its source address's limit (not a current node's reconnect) | `rate_limited`, then close |
| rate limit exceeded for any other request | `rate_limited`, connection stays open |
| internal server error | `internal` |
| client sends response or event frame | close connection |

## 9. Timers and limits

| Constant | Value |
|---|---|
| TCP connect timeout | 5 s |
| TLS handshake timeout | 10 s |
| backup endpoint sticky window / primary probe interval | 5 min / 5 min |
| maximum frame size | 1 MiB (1048576 bytes) |
| maximum frame size before `register` is accepted | 17464 bytes |
| minimum frame size | 2 bytes |
| maximum in-flight requests per connection | 64 |
| client request timeout | 15 s |
| pre-`register` first-frame deadline | 10 s |
| connections not yet registered | 256; once half are taken, at most 32 per source IP (IPv6 /64) |
| ping interval / rate limit | 30 s / 2 per second |
| liveness idle timeout (no received frame) | 90 s |
| reconnect delay | 0–5 s initial random, then 1, 2, 4, 8, 16, 32, 60 s (±20% jitter, max 60 s) |
| ephemeral disconnect grace (non-paused) | 60 s |
| registration rate limits | 1 per 5 s per connection; 10 per minute per source IP, not counting up to 30 reconnects per minute of each current node; at most 30 lookups per minute per source IP that find no current node |
| maximum candidates / services per node | 16 / 256 |
| maximum events per `report_events` batch | 500 |
| `netmap_resync` rate limit | 1 per second |
| `netmap_part` count / slice / total / timeout | 64 parts / 700000 bytes (933334 b64url chars) / 32 MiB / 30 s |
| `request_access` target / reason / id / note max length | 253 / 512 / 64 / 256 bytes |
| `request_access` rate limit | 5 per 10 minutes and 20 per 24 hours per node |
| `request_access` caps | 16 pending per node / 256 pending per network (1 per node from 128) / 1000 stored per network |
| `request_access` default expiry | 7 days (604800 s) |
| `mint_child_key` rate limit | burst 256, then 1 per second |
| `revoke_child_key` rate limit | burst 256, then 1 per second |
| `list_access_requests` max entries / rate limit | 32 entries / 1 per second |
| node-side cached access request updates | 32 entries |
