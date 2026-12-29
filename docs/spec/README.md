# Latchet protocol specification

This section specifies the Latchet wire protocol, version 2, so that independent
control servers, clients and relays can interoperate.

The key words MUST, MUST NOT, REQUIRED, SHOULD, SHOULD NOT, MAY and OPTIONAL are
to be interpreted as described in RFC 2119.

## Documents

| Document | Contents |
|---|---|
| [Identity and credentials](identity.md) | Keys, NodeId, names, tags, the derived node address, join keys, certificates |
| [Control channel](control.md) | Control channel: mTLS framing, method set, events, liveness, version check |
| [Network map](netmap.md) | Network map: structure, minimisation, endpoints, services, relay tickets, refresh, incremental delivery |
| [Policy](policy.md) | Policy document, selectors, default-deny engine, compiled views, public ingress |
| [Peer sessions (QUIC)](session.md) | Peer sessions: QUIC settings, stream headers, status codes, UDP associations, limits |
| [PROXY protocol version 2 header](local-services.md) | Forwarded local TCP connections: the PROXY protocol v2 header and TLVs |
| [Path layer](path.md) | Path layer: UDP demultiplexing, PING/PONG/CALLME, relay encapsulation |
| [Relay](relay.md) | Relay messages, cookie, authentication, forwarding, TCP fallback |
| [Peer relay](peer-relay.md) | Daemon-hosted peer relays: eligibility, socket reuse, scoped tickets, chaining, path selection, opt-out, limits, crate boundary |
| [Protocol version](compat.md) | The one protocol version, ALPN rules, and how a version mismatch is rejected |
| [Network lock (experimental)](lock.md) | Network lock (experimental): signed grants, member declarations, signed policies, node and server obligations |
| [Approval log](approvals.md) | Approval log: append-only leaves, checkpoints, Merkle tree and verification |
| [Cross-organization authorization](cross-org.md) | Cross-organization authorization: doubly signed grants, revocations, connector validation |
| [Sharing a node](sharing.md) | Sharing one node into another network: the share, policy, network maps, names, relays, security |
| [MCU gateway](mcu-gateway.md) | MCU gateway: device link over TLS 1.3 with pinned ECDSA P-256 keys, enrollment, revocation, limits, default deny at the gateway |
| [Multi-replica services](multi-replica-services.md) | One service name backed by up to 8 independent nodes, health-aware selection and failover |
| [Error codes](errors.md) | Complete wire error code table and numeric code mappings |

When two documents disagree, the interpretation that is more restrictive for an
attacker wins, and the disagreement is a specification defect.

The symbol `<suffix>` stands for the network DNS suffix. Wire constants such as
the join key prefix, ALPN identifiers and relay authentication context appear
literally in the fields that use them.

## Terminology

| Term | Meaning |
|---|---|
| network | One set of nodes, relays and a policy, administered by one server |
| server | The control plane. Issues join keys, compiles policy and hands out the network map and relay tickets |
| relay | Forwards opaque packets between nodes that cannot reach each other directly |
| peer relay | An eligible daemon node that forwards opaque packets for its own network over its existing data-plane UDP socket |
| node | A process that joined the network through the SDK or the daemon |
| peer | Another node, as seen by a node. It is of the same network unless one of the two is shared ([Sharing a node](sharing.md)) |
| NodeId | A node's identity: its ed25519 public key |
| control channel | The mTLS/TCP connection from a node to the server |
| session | The QUIC connection between two nodes |
| path | The route a packet takes between two nodes: direct, peer-relayed (direct or chained), relayed over UDP, or relayed over TCP/TLS |
| stream | A QUIC bidirectional stream carrying one application connection |
| endpoint | A candidate UDP address where a node can be reached |
| service | A TCP or UDP port a node has published to the network |
| public ingress | A transport-layer forwarding entry that publishes an in-network service on a gateway's public address |

## Protocol version

The protocol version is the integer 2. The `protocol` member of the `register`
request on the control channel carries it, and the control plane refuses a node
that sends another value ([Protocol version](compat.md)). The QUIC application
protocol name `latchet/1` names the session framing, not the protocol version; a
node that offers a different name MUST be refused.

Address families:

* Public ingress sources are IPv4.
* Peer candidates and relay addresses may be IPv4 or IPv6.
* Join key control endpoints accept host names, IPv4 addresses and bracketed IPv6 literals.
* Every node has one overlay address, an IPv6 address derived from its key
  ([Identity and credentials](identity.md) section 5).
* The relay handshake supports both address families ([Relay](relay.md)).

ALPN identifiers:

* The control channel negotiates `latchet-ctl/1`.
* The relay TCP fallback negotiates `latchet-relay/1`.
* A connection that negotiates neither is closed.

A `register` request whose `protocol` differs from the control plane's version is
answered with `version_unsupported`, naming the side to upgrade, and the
connection is closed. See [Protocol version](compat.md), [Control
channel](control.md) and [Error codes](errors.md). Relay messages carry no
version field, and a relay drops a message type it does not know.

## Encoding conventions

These rules apply everywhere in this specification unless a document states
otherwise.

### Byte order

All fixed-width integers on the wire are unsigned, big-endian (network byte
order). Text representations in JSON are decimal.

### Varints

Varints use the encoding of RFC 9000 section 16, restated here so no other
document is needed:

| First two bits | Length | Value range | Encoding |
|---|---|---|---|
| `00` | 1 byte | 0 .. 2^6-1 | value in the low 6 bits |
| `01` | 2 bytes | 2^6 .. 2^14-1 | value in the low 14 bits |
| `10` | 4 bytes | 2^14 .. 2^30-1 | value in the low 30 bits |
| `11` | 8 bytes | 2^30 .. 2^62-1 | value in the low 62 bits |

A decoder MUST reject a varint that is not in its shortest form (a value encoded
with more bytes than its magnitude requires) and any value larger than 2^62-1.
Senders MUST emit the shortest form. Varints never exceed 8 bytes; a decoder that
needs more bytes than remain in the input MUST reject the message.

### base64url

Unless a document says otherwise, a byte string carried in JSON is encoded with
the URL- and filename-safe base64 alphabet of RFC 4648 section 5 (A-Z a-z 0-9 -
_) *without* padding. Decoders MUST reject a padded string, a string containing
characters outside the alphabet, and a final group whose unused trailing bits are
not zero (non-canonical encoding). Length limits always apply to the encoded
text.

### Hexadecimal

Hexadecimal text is lowercase only; uppercase is rejected. A fixed-size byte
string is written with exactly twice its length in digits, without a `0x`
prefix.

### JSON profile

Wire JSON (control channel payloads, relay ticket payloads, join key payloads,
policy documents unless stated) follows RFC 8259 with these restrictions:

* the text MUST be valid UTF-8; it MUST be a single JSON object at the top level;
* duplicate member names in one object MUST be rejected (a decoder MUST NOT
  silently keep the first or the last one);
* nesting depth MUST NOT exceed 32; a decoder MUST reject deeper input;
* numbers MUST be integers written without a fraction or exponent, in the range
  -(2^53-1) .. (2^53-1); a decoder MUST reject floats and out-of-range integers;
* a string MUST NOT exceed the control frame size limit unless its field defines
  a smaller limit; a field that carries a base64-encoded slice of a bounded
  payload may use the whole frame, and every other field defines something much
  smaller;
* members that a document does not define MUST be ignored, unless the document
  requires a strict schema. Strict means an unknown member is rejected in the
  object that carries it and in every nested object: request `params` (including
  the objects inside arrays such as `candidates` and `services`), the `data` of
  `netmap`, `netmap_delta`, `netmap_part`, `map_error`, `access_request_update`,
  `peer_relays`, and
  `peer_relay_punch` events (including every
  nested peer, relay, service and endpoint object), the policy document, the
  join key payload and the discovery document. Only response `result` objects
  and the response and event envelopes are lenient;
* a document MUST NOT exceed the size limit of the transport that carries it.

Implementations MUST NOT depend on member order, whitespace or the exact byte
form of equivalent JSON when comparing messages. Where hashing of JSON is
specified, the hash is over the exact bytes that were read or written, as stated
in the paragraph that defines it.

### Text identifiers

| Identifier | Text form | Validation |
|---|---|---|
| NodeId | 64 lowercase hex characters | length exactly 64, lowercase hex only |
| node name | DNS label: `[a-z0-9-]{1,63}` | no leading or trailing `-`, lowercase only |
| tag | `[a-z0-9-]{1,63}` | no leading or trailing `-`, lowercase only; at most 16 tags per node |
| network id | 22 characters of base64url | exactly 22 characters; decodes to 16 bytes |
| relay id | `[a-z0-9][a-z0-9-]{0,62}` | unique inside one network |
| IPv4 address | dotted decimal, four decimal octets, no leading zeros | each octet 0..255 |
| port | decimal | 1..65535 |
| UDP/TCP endpoint in JSON | `<ipv4>:<port>` or `[<ipv6>]:<port>` | IPv4 with one `:` or bracketed IPv6, port `1..65535` |
| overlay address | IPv6 address derived from the network id and the node key | never assigned by the server |

### Time

Wire timestamps are UNIX seconds in UTC (an integer count since 1970-01-01).
Fields named `ts` in binary messages are 64-bit unsigned integers. Human-readable
timestamps in policy documents use RFC 3339 with a trailing `Z` and second
precision (for example `2026-12-01T00:00:00Z`) and are compared as UNIX seconds.

Clocks are not assumed to agree. Every clock comparison that authenticates a
message allows at most 60 seconds of skew. A node with a wrong clock is expected
to fail; the netmap carries `server_time` so that implementations can measure and
report the difference.

### Randomness and secrets

Every random value is drawn from the operating system CSPRNG. Random values have
the exact length stated by their definition. Implementations MUST NOT derive
randomness from timestamps, counters or message content, and MUST NOT implement
cryptographic constructions of their own.

### Errors and rejection

Every parser in this specification is fed by an untrusted peer. The behaviour for
malformed input is fixed by message type, but the general rules are:

* a message that fails a length, encoding or validation rule is dropped or the
  connection carrying it is closed; no error reply is generated for input that
  cannot be attributed to an authenticated peer;
* no parser panics, allocates memory proportional to an unchecked length field,
  or blocks on input;
* every length field and every peer-controlled count has a stated upper bound.

## Permitted cryptography

The complete list of cryptographic primitives protocol version 2 uses:

| Purpose | Primitive | Where |
|---|---|---|
| peer sessions | QUIC version 1 with TLS 1.3 | [Peer sessions (QUIC)](session.md) |
| control channel and relay TCP fallback | TLS 1.3 over TCP | [Control channel](control.md), [Relay](relay.md) |
| key exchange in every TLS 1.3 handshake | `X25519MLKEM768` (ML-KEM-768 plus X25519) offered first, `X25519` as the fallback | [Peer sessions (QUIC)](session.md) section 1 |
| node, server and relay identity; relay tickets; path probes; relay authentication | ed25519 signatures | [Identity and credentials](identity.md), [Path layer](path.md), [Relay](relay.md) |
| relay cookie | HMAC-SHA256, truncated to 16 bytes | [Relay](relay.md) |
| server key fingerprint in a short join key | SHA-256, truncated to 16 bytes | [Identity and credentials](identity.md) |
| every random value | the operating system CSPRNG | any |

Implementations MUST NOT define additional symmetric ciphers, key exchanges, KDFs,
or WebPKI validation; certificates are containers for bare Ed25519 keys
([Identity and credentials](identity.md) section 7).

### Ed25519 signing purposes

For a tagged purpose, the signing input is `tag || 0x00 || body`. The tag is
fixed ASCII. The separator is one zero byte. The tag and separator are part
of the signing input only. Existing prefixes and path type bytes use the
layouts below without an added separator.

| Purpose | Tag or existing prefix | Signed bytes after the tag and separator or existing prefix |
|---|---|---|
| Relay ticket | Tag `relay-ticket/1` | Exact JSON payload bytes as transmitted, before base64url encoding where used. See [netmap §1.4](netmap.md#14-relay_ticket) and [relay §6](relay.md#6-ticket). |
| Peer relay ticket | Tag `peer-relay-ticket/1` | Exact JSON payload bytes as transmitted (`node`, `net`, `relay`, `exp`), before base64url encoding where used. See [peer relay §4](peer-relay.md#4-peer-relay-ticket). |
| Routing table | `routing-table/1` \|\| `0x00` \|\| exact payload bytes | The multihop routing table a relay loads with `--routing-table`. |
| Relay link authentication | Tag `relay-link-auth/1` | Cookie (16 bytes), initiator relay public key (32 bytes), responder relay public key (32 bytes), and request nonce (16 bytes). See [relay §2.3](relay.md#23-inter-relay-links). |
| Relay link confirmation | Tag `relay-link-ok/1` | Request nonce (16 bytes), initiator relay public key (32 bytes), responder relay public key (32 bytes), and family-tagged observed address. See [relay §2.3](relay.md#23-inter-relay-links). |
| Join discovery document | Tag `join-discovery/1` | Exact decoded payload bytes of the document. See [identity §6.4](identity.md#64-short-join-keys). |
| Relay AUTH proof | ASCII `latchet-relay-auth` | Cookie, relay public key, and request nonce. See [relay §5](relay.md#5-authentication). |
| Relay AUTH_OK proof | ASCII `latchet-relay-ok/1` | AUTH nonce, node public key, relay public key, observed address, and keepalive interval. See [relay §5](relay.md#5-authentication). |
| Next server key announcement | ASCII `latchet-server-key-next/1` | Next key (32 bytes), then switch time (8 bytes, big endian). See [identity §7.4](identity.md#74-server-key-rotation). |
| Network lock admission grant | ASCII `latchet-lock-grant-3` | Grant fields. See [network lock §2](lock.md#2-deterministic-encodings). |
| Network lock member declaration | ASCII `latchet-lock-member-2` | Member fields. See [network lock §2](lock.md#2-deterministic-encodings). |
| Network lock signed policy | ASCII `latchet-lock-policy-1` | Policy fields. See [network lock §2](lock.md#2-deterministic-encodings). |
| Network lock key proof | ASCII `latchet-lock-network-key-1` | Network ID bytes. See [network lock §2](lock.md#2-deterministic-encodings). |
| Cross-organisation authorization | ASCII `latchet-cross-org-authorization-1` | Authorization fields, signed separately by both parties. See [cross-organisation §2](cross-org.md#2-the-authorization-object). |
| Cross-organisation revocation | ASCII `latchet-cross-org-revocation-1` | Revocation fields. See [cross-organisation §3](cross-org.md#3-the-revocation-object). |
| Path PING | Type byte `0x01` | Remaining wire bytes before the signature. See [path §3](path.md#3-path-control-messages). |
| Path PONG | Type byte `0x02` | Remaining wire bytes before the signature. See [path §3](path.md#3-path-control-messages). |
| Path CALLME | Type byte `0x03` | Remaining wire bytes before the signature. See [path §3](path.md#3-path-control-messages). |

Each tag and prefix in the table is distinct, and none is a prefix of another.

Certificate signatures follow X.509, handshake signatures follow TLS 1.3, and
approval checkpoints follow the C2SP signed-note format signed with a separate
log key. See [identity §7](identity.md#7-certificates-and-public-key-verification)
and [approvals §4](approvals.md#4-checkpoint).

## Protocol-wide limits

These limits apply to every implementation. Documents add field-specific limits;
the smaller limit wins.

| Limit | Value | Meaning |
|---|---|---|
| control frame size | 1 MiB (1048576 bytes) | larger frames close the control connection |
| wire JSON nesting depth | 32 | deeper input is rejected |
| wire JSON integer range | -(2^53-1) .. (2^53-1) | floats are rejected |
| wire JSON string size | 1 MiB (1048576 bytes) | smaller per-field limits win |
| NodeId | 32 bytes | |
| join key | full join key up to 3584 characters; short join key at most 128 characters | |
| UDP datagram accepted by a relay | 1400 bytes | larger datagrams are dropped |
| UDP payload carried by a UDP association | 65,507 bytes | fragmented to fit the current path |

## Security invariants

The following properties are normative throughout the specification. An
implementation that violates any of them is not compliant, regardless of which
fields it understands.

1. **Default deny.** A connection is established only when the network policy
   allows the source node to reach the destination node on that port *and* the
   destination node has published that port. Neither check can be omitted and
   neither check may be moved to the source.
2. **Minimised network map.** A node only learns about peers with which it has at
   least one allow rule in either direction, or shares an approved route. Nodes
   without such a relationship are not visible to each other.
3. **Timely enforcement.** After a network map change, a node closes traffic that
   is no longer allowed within 5 seconds.
4. **Relay blindness.** A relay never parses, modifies or stores application
   payloads, and never sees plaintext. Before authentication completes it stores
   no per-client state and every reply is no larger than the message that caused
   it.
5. **No WebPKI.** TLS endpoints present self-signed credentials. Verification
   only compares the certificate public key with the expected ed25519 key.
   TLS 1.2, TLS 1.0/1.1 and QUIC 0-RTT are disabled.
