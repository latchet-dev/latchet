# Peer sessions (QUIC)

Two nodes communicate over a single mutually authenticated QUIC version 1 (TLS
1.3) connection per peer pair. Application TCP connections use QUIC
bidirectional streams; application UDP associations use QUIC `DATAGRAM` frames
multiplexed by flow ID.

## 1. Transport and handshake

* QUIC version 1 (RFC 9000) with TLS 1.3 (RFC 8446); TLS 1.2 and earlier,
  0-RTT, early data, and session resumption MUST be disabled.
* Key exchange: implementations SHOULD offer the hybrid group
  `X25519MLKEM768` (TLS named group `0x11EC`, ML-KEM-768 plus X25519) ahead of
  `X25519` and MUST support `X25519`. The two ends use the first group both
  offer; no group is required beyond `X25519`, so a peer without the hybrid
  group still connects. The same offer applies to the control channel and the
  TCP relay fallback.
* ALPN MUST be `latchet/1` (`8` bytes); other ALPNs or missing ALPN MUST be
  refused.
* Mutual TLS using each node's self-signed DER Ed25519 certificate (`<= 2048`
  bytes, [Identity and credentials](identity.md) section 7).
* Diallers MUST verify the peer certificate's Ed25519 key equals target NodeId
  before sending application data. Accepters MUST verify client NodeId is in
  their currently applied `netmap.peers[]` (and `!= self.key`), closing
  unlisted peers with `0x01` `peer_unknown`.
* QUIC bit greasing MUST be disabled so every QUIC packet starts with byte
  `>= 0x40` ([Path layer](path.md)).
* `DATAGRAM` extension: peers MUST support `max_datagram_frame_size >= 1200`
  for UDP associations; peers without `DATAGRAM` MAY still open TCP streams,
  while `UDP_ASSOC` / `UDP_ASSOC_VIA` attempts return status `0x04`
  `unsupported`.

## 2. Stream headers

Each bidirectional stream opens with a header up to `259` bytes (`1 + 2 + 1 +
255` maximum):

| Type byte | Name | Header after type byte | Response |
|---|---|---|---|
| `0x01` | `TCP_CONNECT` | `port` u16 big-endian (`3` bytes total) | status byte (`0x00` -> raw bytes) |
| `0x02` | `PING` | `nonce` 8 bytes (`9` bytes total) | exact 8 bytes echoed, no status byte |
| `0x03` | `UDP_ASSOC` | `port` u16 big-endian (`3` bytes total) | status byte (`0x00` -> varint `flow_id`) |
| `0x04` | `TCP_CONNECT_VIA` | `port` u16 big-endian, `len` u8, target `len` bytes | status byte (`0x00` -> raw bytes) |
| `0x05` | `UDP_ASSOC_VIA` | `port` u16 big-endian, `len` u8, target `len` bytes | status byte (`0x00` -> varint `flow_id`) |
| `0x06` | `ICMP_ECHO_VIA` | `len` u8, target `len` bytes, `id` u16, `seq` u16, `ttl` u8, `payload_len` u16 (`<= 1024`), `payload` | status/tag byte (`0x00`: `rtt_us` u32, `payload_len` u16, `payload`; `0x05`: `hop` IPv4[4], `rtt_us` u32) |
| `0x07` | `LOOKUP` | `type` u16 big-endian, `len` u8, name `len` bytes (`<= 253`) | status byte (`0x00` -> `rcode` u8, IPv4[4] × 0–15) |
| `0x10` | reserved | none (`1` byte total) | status `0x04` `unsupported`, close |
| any other | unknown | — | reset stream with `0x01` `unknown_stream_type` |

Malformed headers MUST reset the stream with application error `0x02`
`malformed_header`.

## 3. Status byte

Stream setup replies begin with one status byte (`ICMP_ECHO_VIA` uses the
additional `0x05` TimeExceeded tag defined in section 4.6):

| Value | Name | Meaning |
|---|---|---|
| `0x00` | success | stream or association accepted |
| `0x01` | policy denied | policy refuses source -> destination/target port |
| `0x02` | port not published | destination does not publish port (or router role off) |
| `0x03` | target unreachable | local delivery failed or router limit/timeout hit |
| `0x04` | unsupported | stream type not supported |

Non-`0x00` replies close the stream immediately (except `0x00`/`0x05` payloads
in `ICMP_ECHO_VIA`); on standard stream types (`0x01`, `0x03`, `0x04`, `0x05`,
`0x10`), values `5..255` are treated as `unsupported`.

A node accepts 1024 new streams per second on one connection, with a burst of
the same size; the excess waits.

## 4. Type behaviour

### 4.1 `TCP_CONNECT` (`0x01`)

Status `0x00` is followed by unframed raw application bytes in both directions,
propagating FIN/half-close and stream resets faithfully. QUIC stream reset/close
codes map to string error codes as listed in section 7 and [Error codes](errors.md).

A node that carries a stream to another connection MUST NOT end one side with a
FIN when the other side broke off: it resets it, a QUIC stream with code `0x00`.
A reset discards what the other end has not read, so the node first hands over
what it has:

* A direction that fails, or that the peer stopped with `STOP_SENDING`, ends
  alone. The other direction goes on, so an answer sent before the break arrives.
* The reset follows once nothing has moved for 1 second (3 seconds after more
  than 320 KiB in one direction) and no bytes are known to wait for the reader
  of a local connection.
* The reset follows at the latest 120 seconds after the break.

### 4.2 `PING` (`0x02`)

Echoes the 8 nonce bytes verbatim and closes both sides.

### 4.3 `UDP_ASSOC` (`0x03`)

Status `0x00` is followed by a QUIC varint `flow_id` (unique and never reused on
the connection). After status `0x00`, the stream carries no application bytes and
acts as the association lifetime handle: closing either side releases the flow.

Each QUIC `DATAGRAM` carries one frame:

~~~
type u8 || flow_id varint || [packet u64 || offset u16 || total u16] || payload
~~~

* Types `0xD0`/`0xD1` carry unfragmented UDP payloads (`low bit = 1` when
  opened by connection acceptor). Types `0xD2`/`0xD3` carry fragments with
  big-endian `packet u64`, `offset u16`, `total u16`.
* Maximum original UDP payload: `65,507` bytes.
* Accepters allocate sequential `flow_id`s starting at 0. Exhausting `2^62 - 1`
  closes the connection with `0x04` `too_many_streams`.
* At most 1024 concurrent UDP associations are allowed per connection. Excess
  opens fail with status `0x03`. Each association holds a stream, so a node
  advertises at least 1024 concurrent bidirectional streams, and 1536 where
  memory allows.
* Fragments exceeding `total`, overlapping/conflicting lengths, or >64
  fragments / >1 s partial lifetime are discarded silently without retransmission.
* A receiver holds at most 8 incomplete payloads per association and 256 KiB of
  fragments per connection. A fragment beyond either limit is discarded.

### 4.4 `TCP_CONNECT_VIA` (`0x04`)

Routed TCP via a router peer. Target is a 1..255-byte dotted
IPv4 address or DNS hostname (`[A-Za-z0-9.-]`), never a CIDR, wildcard, or URL.
The router resolves hostnames once after routing validation (section 5.1) and
opens a single TCP stream (`0x02` if router role is off, `0x01` if refused by
route rules, `0x03` on dial/limit failure).

### 4.5 `UDP_ASSOC_VIA` (`0x05`)

Routed UDP via a router peer, following `TCP_CONNECT_VIA`
header/route checks and `UDP_ASSOC` flow/datagram framing. Hostnames resolve to
the first valid permitted address for the association's lifetime.

### 4.6 `ICMP_ECHO_VIA` (`0x06`)

Requests include target,
`id`, `seq`, `ttl` (`0` for default, `1..=255` hop limit), and bounded payload
(`<= 1024` bytes). Router enforces section 5.1 requiring explicit `icmp` in the
route's `ports` (`*` does not grant `icmp`) and at most 20 requests/s per
source, sending an unprivileged ICMP echo (1 s timeout):

* **Reply `0x00`:** `rtt_us` (`u32`), `payload_len` (`u16 <= 1024`), echoed
  `payload`.
* **TimeExceeded tag `0x05`:** router `hop` IPv4 (`4` bytes), `rtt_us` (`u32`)
  (stream-specific outcome tag, distinct from section 3 status codes).
* **`0x03` / `0x01` / `0x02` / `0x04`:** timeout/unreachable, denied, router
  off, or OS refuses unprivileged ICMP / TTL error delivery.

### 4.7 `LOOKUP` (`0x07`)

A node that uses an exit node asks it for the IPv4 addresses of a public name.
Addresses travel, not DNS messages. The only `type` is `1` (A); another one is
answered with `0x04`, and so is any lookup while the exit node itself uses an
exit node. The name is in lower case without a trailing dot: labels of letters,
digits, hyphens and underscores.

After status `0x00` comes `rcode`: `0` with the addresses, or `3` when there is
no such name, which has none. A node that does not know the stream type resets
the stream with `0x01`.

The exit node answers a source only while one of its own exit routes in
`self.routes_in` names it, whatever the ports of that route. It answers `0x01`
otherwise, and also when its router role offers only chosen address ranges or
it takes part in cross-organization access, and `0x02` while the router role is
off. It asks its system resolver without its search domains. It answers
`rcode` `3`, without asking, for a single label, a last label that starts with a
digit, and names under `local`, `internal` and `localhost`. It drops special-use
addresses (`198.18.0.0/15` stays, for a proxy that hands out addresses from it),
the block of its own TUN device and private addresses, except those that an
approved subnet route of the asking node reaches through this exit node; a name
with no address left is answered like one that does not exist. The asking node
drops the same addresses again. The permission is checked again before the
answer is sent.

An exit node runs at most 64 lookups per source and 256 in all at once, holds at
most 512 per source and 2,048 in all, and lets the others wait. It answers
`0x03` beyond what it holds, and when it has no answer after 3 seconds.

### 4.8 Reserved (`0x10`)

One-byte header answered with status `0x04` `unsupported` and immediate close.

## 5. Access check

Accepters check in exact order against the latest applied netmap before writing
a status byte:

1. `peer` MUST remain in `netmap.peers[]`. New streams arriving while a departed
   peer's connection drains are reset immediately with `0x05` `not_allowed`.
2. Port MUST be covered by `peer.allow_in`. Otherwise reply status `0x01`
   `policy denied`.
3. Node MUST publish `(proto, port)` in its local service table. Otherwise reply
   status `0x02` `port not published`.
4. Local delivery MUST succeed. Otherwise reply status `0x03`
   `target unreachable`.

### 5.1 Routed streams

Accepters validate `TCP_CONNECT_VIA`, `UDP_ASSOC_VIA`, and `ICMP_ECHO_VIA`
against `self.routes_in` (after confirming router role is active, else `0x02`):

1. Source peer is in `route.src` and port matches `route.ports` (`icmp` explicit
   for `0x06`).
2. IPv4 literal matches `route.targets`, or hostname matches a host pattern, or
   the hostname resolves into a target range. A hostname is resolved once. When no
   host pattern matches it, each resolved address MUST pass the same checks as that
   address sent as a literal, including rules 3 and 4.
3. Special-use IPv4 addresses (loopback, link-local including `169.254.169.254`,
   multicast, unspecified, `100.64.0.0/10`, reserved space) are refused unless
   explicitly covered by a matching non-catch-all route entry.
4. Exit routes (`>= 50%` of IPv4 space, such as `0.0.0.0/0` or `0.0.0.0/1`)
   additionally refuse private ranges (RFC 1918, CGNAT, ULA) unless another
   route explicitly names them.
5. An address in the block that the router's own TUN device uses is always
   refused, even when a route names it.
6. Per-source router limits (`<= 1024` concurrent routed streams, `<= 512` new
   routed connections/s, `<= 64` hostname resolutions in flight) are satisfied
   (else status `0x03`). A router that reached the first limit ends the routed
   UDP association of that source which has been idle longest and admits the new
   request; it may keep part of the places free of UDP. The source opens the
   association again with its next datagram.

For TCP and UDP, the route MUST still be valid when the router sends the success
reply. A router that lost the route while it was resolving or connecting closes
the target connection and refuses the request.

A router answers within 4 seconds, resolving included; a target that did not
answer by then is unreachable. A node that waited 5 seconds for an answer on a
connection it reuses gives the connection up only when the peer has sent nothing
in the meantime.

## 6. Connection reuse and tie-break

One QUIC connection exists per peer pair for both directions. When both nodes
initiate simultaneously, the connection initiated by the lexicographically
smaller NodeId (32-byte comparison) is kept, and the other MUST be closed with
`0x02` `duplicate_connection`. A connection that arrives more than 15 seconds
after the existing one was opened is not simultaneous: the peer lost the old
one, and the new one replaces it. Dial attempts share one setup per peer with
`1, 2, 4, 8, 10 s` backoff; normal shutdown sends `0x00` `no_error`.

### 6.1 Keepalive and idle close

QUIC-level keepalive is disabled; liveness is checked by the session layer with
`PING` streams ([`PING`](#42-ping-0x02)).

* A connection is *active* while any stream is open, a dial is in progress, or a
  `DATAGRAM` was sent or received in the last 60 seconds.
* Every 15 seconds (the first check one interval after the connection starts) an
  active connection sends a `PING` and waits at most 10 seconds for the echo.
  Inactive connections send nothing.
* A missed echo counts as a failed attempt only if the peer also sent no QUIC
  packet while the `PING` was outstanding; a slow echo on a path that still
  delivers packets resets the failure count.
* Two consecutive failed attempts close the connection with `0x00` `no_error`
  (about 40 seconds after the peer stopped answering).
* A connection with no traffic at all is closed by the QUIC idle timeout of 300
  seconds.
* A node that wants to stay quiet (for example while running in the background)
  MAY close connections without an active flow at the next check instead.

## 7. Application close and reset codes

String mappings are defined in [Error codes](errors.md).

| Connection close code | Name | Meaning |
|---|---|---|
| `0x00` | `no_error` | normal shutdown |
| `0x01` | `peer_unknown` | peer NodeId absent from netmap |
| `0x02` | `duplicate_connection` | closed in favour of smaller NodeId initiator |
| `0x03` | `protocol_violation` | peer violated this specification |
| `0x04` | `too_many_streams` | peer exhausted stream/flow capacity (`> 2^62 - 1` flows) |
| `0x05` | `identity_mismatch` | certificate public key mismatches expected NodeId |

| Stream error code | Name | Meaning |
|---|---|---|
| `0x00` | `no_error` | what the stream carried broke off; the peer did not violate the protocol |
| `0x01` | `unknown_stream_type` | unknown stream type byte |
| `0x02` | `malformed_header` | invalid header length or target syntax |
| `0x03` | `flow_id_exhausted` | reserved stream code (connection closes with `0x04` `too_many_streams`) |
| `0x04` | `udp_payload_too_large` | datagram payload exceeded 65,507 bytes |
| `0x05` | `not_allowed` | access check no longer permits stream |

## 8. Network map enforcement deadlines

Applied map updates MUST be enforced within 5 seconds:

* streams or UDP associations whose port is no longer permitted by `allow_in`,
  or whose route no longer permits them, are reset immediately with `0x05`
  `not_allowed`;
* unpublished ports stop accepting new streams (`0x02`), leaving established
  streams open;
* removed peers stop accepting new streams/datagrams immediately (`0x05`) and
  established streams drain for up to `1500 ms` before closing with `0x01`
  `peer_unknown`.
