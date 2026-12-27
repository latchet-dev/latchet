# Path layer

The path layer runs directly over UDP beneath QUIC sessions, carrying opaque
QUIC ciphertext and signed path control messages (`PING`, `PONG`, `CALLME`), or
relay-encapsulated datagrams ([Relay](relay.md)).

## 1. First-byte demultiplexing

| First byte | Meaning | Action |
|---|---|---|
| `0x40`..`0xFF` | QUIC packet | pass to QUIC engine for the bound peer |
| `0x01` | path `PING` | section 3 |
| `0x02` | path `PONG` | section 3 |
| `0x03` | path `CALLME` | section 3 |
| `0x04`..`0x0F` | reserved path control | drop silently |
| `0x20`..`0x2F` | relay message | section 6; relay-to-node types (`0x21`, `0x24`, `0x25`, `0x27`, `0x28`, `0x2A`, `0x2E`) are accepted only from a platform or peer relay address known to the node; node-to-relay types (`0x20`, `0x23`, `0x26`, `0x29`) are dispatched to the peer-relay host handler when active on a daemon node ([Peer relay](peer-relay.md) section 3.1), otherwise dropped silently |
| anything else | unknown | drop silently |

A QUIC packet that arrives directly is handed to the QUIC engine only when its
source address is bound to a peer. An address becomes bound when a `PONG` verifies
it ([Message handling](#5-message-handling)) and stays bound until probing that
candidate fails or the peer's candidate set drops it; if two peers claim one
address, the first binding wins. A QUIC packet from any other source address is
dropped silently: a QUIC packet alone never creates a binding, so a peer behind
a NAT must first complete a `PING`/`PONG` exchange before its direct packets are
accepted. Relayed QUIC packets are attributed by the `src` of the relay `RECV`
instead.

A node MUST NOT send path control or a relay greeting to an address that the
host's routing sends into the node's own TUN device. The router of a subnet
often reports an address inside that subnet; a probe to it would be answered
through the tunnel, and the tunnel cannot carry itself.

QUIC bit greasing MUST be disabled ([Peer sessions (QUIC)](session.md)) so every QUIC
packet begins with `>= 0x40`. Zero-length datagrams and datagrams whose length
mismatches their type layout MUST be dropped silently.

## 2. Address encoding

`target_addr` (`PING`) and `observed_addr` (`PONG` and relay messages):

| Field | Size | Meaning |
|---|---|---|
| family | 1 byte | `0x04` (IPv4) or `0x06` (IPv6); any other value is invalid |
| address | 4 or 16 bytes | IPv4 or IPv6 address, network byte order |
| port | 2 bytes | UDP port, big-endian |

An observed address of `0x04 || 0.0.0.0 || 0` denotes "no address observed".
`PING.target_addr` MUST carry a non-zero port.

`CALLME` call candidates:

| Kind byte | Meaning | Address | Entry size |
|---|---|---|---|
| `0x01` | `host`, IPv4 | 4 bytes | 7 bytes |
| `0x02` | `reflexive`, IPv4 | 4 bytes | 7 bytes |
| `0x03` | `manual`, IPv4 | 4 bytes | 7 bytes |
| `0x04` | `host`, IPv6 | 16 bytes | 19 bytes |
| `0x05` | `reflexive`, IPv6 | 16 bytes | 19 bytes |
| `0x06` | `manual`, IPv6 | 16 bytes | 19 bytes |

Each entry is `kind u8 || address || port u16` (big-endian). Unknown kind bytes
make the whole `CALLME` invalid. Control-plane JSON encodes candidates as
`<ipv4>:<port>` or `[<ipv6>]:<port>`.

## 3. Path control messages

### 3.1 `PING` (`0x01`), 156 or 168 bytes

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | type `0x01` |
| 1 | 12 | `tx_id`: random transaction id |
| 13 | 32 | `from`: sender NodeId |
| 45 | 32 | `to`: recipient NodeId |
| 77 | 8 | `ts`: UNIX seconds, u64 big-endian |
| 85 | 7 or 19 | `target_addr`: probed address (section 2) |
| 92 or 104 | 64 | `sig`: Ed25519 signature |

### 3.2 `PONG` (`0x02`), 148 or 160 bytes

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | type `0x02` |
| 1 | 12 | `tx_id`: copied from the `PING` |
| 13 | 32 | `from`: `PONG` sender NodeId |
| 45 | 32 | `to`: `PING` sender NodeId |
| 77 | 7 or 19 | `observed_addr`: source address observed for the `PING` |
| 84 or 96 | 64 | `sig`: Ed25519 signature |

### 3.3 `CALLME` (`0x03`), `138 + sum(entry sizes)` bytes, `count` `1..16`

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | type `0x03` |
| 1 | 32 | `from`: sender NodeId |
| 33 | 32 | `to`: recipient NodeId |
| 65 | 8 | `ts`: UNIX seconds, u64 big-endian |
| 73 | 1 | `count`: number of distinct candidates, `1..16` |
| 74 | variable | `candidates`: candidate list (section 2), no duplicates |
| after candidates | 64 | `sig`: Ed25519 signature |

### 3.4 Signature rule

`sig` is the Ed25519 signature by `from` over all message bytes preceding
`sig`, including the leading type byte (no extra domain prefix or length).

## 4. Validation order

Inbound `PING`, `PONG`, and `CALLME` datagrams MUST be validated in order; any
failure drops the datagram silently with no response:

1. **Framing:** exact length for the message type (`156`/`168` for `PING`,
   `148`/`160` for `PONG`, `138 + 7*n4 + 19*n6` for `CALLME` with `1..16` unique
   valid candidates).
2. **Sender identity (`from`):** NodeId present in the applied netmap's `peers[]`
   and not equal to `self.key`.
3. **Recipient (`to` and `target_addr`):** `to == self.key`. For a direct
   `PING`, `target_addr` MUST match one of this node's published addresses
   (`host` or verified `reflexive`) or an `observed_addr` reported by that same
   peer in a verified direct `PONG`. For a `PING` arriving inside an
   authenticated relay `RECV` (platform or peer relay), `from` MUST equal
   `RECV.src` and the direct-candidate `target_addr` match is skipped (framing
   and non-unspecified validation still apply; [Peer relay](peer-relay.md)
   section 7.2).
4. **Timestamp (`ts`) / transaction (`tx_id`):** for `PING` and `CALLME`,
   `|ts - now| <= 60` seconds; for a direct `PONG`, `tx_id` MUST match an
   outstanding unconsumed direct `PING` sent to `(from, source_addr)` within
   the last 60 seconds; for a relayed `PONG` inside an authenticated relay
   `RECV`, `from` MUST equal `RECV.src` and `tx_id` MUST match an outstanding
   unconsumed relayed `PING` sent to `(relay_id, from)` within the last 60
   seconds.
5. **Signature:** Ed25519 signature verifies under `from`.

## 5. Message handling

* **`PING`:** reply with a `PONG` echoing `tx_id`:
  * for a direct `PING`, reply directly over UDP with `observed_addr` set to
    the source address of the `PING`;
  * for a `PING` arriving inside a platform-relay `RECV`, reply via the
    sender's home relay (or the same platform relay for path-measurement
    probes) with `observed_addr` set to `0x04 || 0.0.0.0 || 0`;
  * for a `PING` arriving inside a peer-relay `RECV` from peer relay `R`, reply
    through that **same** peer relay `R` with `observed_addr` set to
    `0x04 || 0.0.0.0 || 0` ([Peer relay](peer-relay.md) section 7.2).
* **`PONG`:** consume `tx_id`. For a direct `PONG`, verify source address
  equals the probed candidate and mark `(peer, candidate)` verified for QUIC
  delivery. For a relayed `PONG` inside an authenticated relay `RECV`, update
  only that relay path's measured RTT and loss; NEVER bind a direct candidate or
  feed reflexive address discovery from a relayed `PONG`.
* **`CALLME`:** MUST ONLY be accepted when delivered inside a verified relay
  `RECV` message from a platform relay in the current netmap or an
  authenticated peer relay in the current `peer_relays` list (direct `CALLME`
  datagrams MUST be dropped). Upon acceptance, probe the supplied candidates
  with `PING`.

## 6. Relay encapsulation

* Relayed packets to a peer are framed in `SEND` (`0x26 || nonce[16] || dst[32] || payload`)
  or, when multihop applies, `MULTIHOP_SEND` (`0x2B || exit[8] || dst[32] || payload`).
* The `SEND` `nonce` is 16 fresh random bytes for every `SEND`; it is never
  reused as a counter. The sender keeps the nonce and `dst` of its last 64
  `SEND` messages for 60 seconds and accepts a `PEER_GONE` only if it echoes one
  of them (each entry matches once), so a forged or late `PEER_GONE` is ignored.
* Relayed packets from a peer arrive in `RECV` (`0x27 || src[32] || payload`).
* Relayed QUIC payloads are capped at `1350` bytes on platform relays so the
  49-byte `SEND` header (or 41-byte `MULTIHOP_SEND` header) fits within the
  relay's `1400`-byte datagram ceiling. On peer-relay paths (direct or chained
  with a platform relay), relayed QUIC payloads are capped at `1280` bytes
  ([Peer relay](peer-relay.md) section 3.2 and section 6).
* Relay TCP/TLS fallback frames each relay message with a 2-byte big-endian
  length (`1..1400`) inside TLS ([Relay](relay.md)).
