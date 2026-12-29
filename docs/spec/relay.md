# Relay

Relays forward opaque packets between nodes without reading or storing
application payloads. Pre-authentication exchanges keep zero per-client
protocol state and never amplify packet sizes. Daemon-hosted peer relays reuse
the UDP subset of this protocol (`0x20`, `0x21`, `0x23..0x2A`) on their
existing data-plane socket with domain-separated tickets; see
[Peer relay](peer-relay.md).

## 1. Transport and identity

* UDP listener and TCP/TLS fallback listener.
* TLS 1.3 only, without 0-RTT, session resumption, or client certificates
  (`CertificateRequest` MUST NOT be sent). Both sides negotiate ALPN
  `latchet-relay/1`; either side closes a fallback connection that negotiated
  no ALPN without sending a frame ([Protocol version](compat.md)).
* Nodes verify the relay's self-signed X.509 Ed25519 certificate against
  `relays[].key` in the netmap ([Identity and credentials](identity.md) section 7).
* A relay's key can change under the same `relays[].id`: the relay built into the
  server keeps its key in the data directory, and a server restored from a backup
  makes a new one. When the key or the addresses of a relay change in the netmap, the node ends its association and authenticates
  again with the new values.
* One UDP datagram carries one relay message (`<= 1400` bytes for node-to-relay
  messages; transit messages follow section 2.2).
* Inside TLS fallback, each message is framed with a 2-byte big-endian length
  (`1..1400`) followed by exact message bytes.

## 2. Message types

| Type | Name | Direction | Layout |
|---|---|---|---|
| `0x20` | `HELLO` | node to relay | `0x20 \| nonce[16] \| node[32] \| zero[3]` — 52 bytes |
| `0x21` | `CHALLENGE` | relay to node | `0x21 \| nonce[16] \| cookie[16] \| observed_addr` — 40 or 52 bytes |
| `0x23` | `AUTH` | node to relay | see section 2.1 — `196..707` bytes |
| `0x24` | `AUTH_OK` | relay to node | `0x24 \| nonce[16] \| keepalive_secs u16 \| observed_addr \| signature[64]` — 90 or 102 bytes |
| `0x25` | `AUTH_ERR` | relay to node | `0x25 \| nonce[16] \| code u8` — 18 bytes |
| `0x26` | `SEND` | node to relay | `0x26 \| nonce[16] \| dst[32] \| payload` — `50..1399` bytes (49-byte header) |
| `0x27` | `RECV` | relay to node | `0x27 \| src[32] \| payload` — `34..1383` bytes (33-byte header) |
| `0x28` | `PEER_GONE` | relay to node | `0x28 \| nonce[16] \| dst[32]` — 49 bytes |
| `0x29` | `KEEPALIVE` | node to relay | `0x29 \| nonce[16] \| zero[19]` — 36 bytes |
| `0x2A` | `KEEPALIVE_ACK` | relay to node | `0x2A \| nonce[16] \| observed_addr` — 24 or 36 bytes |
| `0x2B` | `MULTIHOP_SEND` | node to entry relay | `0x2B \| exit[8] \| dst[32] \| payload` — `42..1391` bytes (41-byte header) |
| `0x2C` | `TRANSIT` | relay to relay | see section 2.2 — `87..1436` bytes (86-byte header) |
| `0x2D` | `NAT_PROBE` | node to relay | `0x2D \| nonce[16] \| delay_secs u16 \| target_addr` — 26 or 38 bytes |
| `0x2E` | `NAT_PROBE_ECHO` | relay to spare socket | `0x2E \| nonce[16] \| session_idle_secs u16` — 19 bytes |

`0x22`, `0x2F`, and unknown types are dropped silently. Inter-relay messages use
`0x30..0x35` on relay UDP sockets only (section 2.3) and are rejected on node
TLS fallback connections. Padding bytes in `HELLO` (`3` bytes) and `KEEPALIVE`
(`19` bytes) MUST be zero. `observed_addr` and `target_addr` use
[Path layer](path.md) section 2 family-tagged encoding (`7` bytes IPv4, `19` bytes
IPv6). Forwarding payloads are `1..1350` bytes. Nodes validate response nonces
against outstanding requests (and `PEER_GONE.dst` against the sent `dst`).

### 2.1 `AUTH` layout

| Offset | Size | Field |
|---|---|---|
| 0 | 1 | type `0x23` |
| 1 | 16 | `nonce` |
| 17 | 32 | `node`: sender NodeId |
| 49 | 16 | `cookie`: copied from `CHALLENGE` |
| 65 | 2 | `payload_len`: u16 big-endian, `1..512` |
| 67 | `payload_len` | JSON relay ticket bytes (section 6) |
| `67 + payload_len` | 64 | `ticket_sig`: server signature over section 6 input |
| `131 + payload_len` | 64 | `node_sig`: Ed25519 signature by `node` over `"latchet-relay-auth" \|\| cookie[16] \|\| relay_key[32] \|\| nonce[16]` |

### 2.2 Multihop envelopes

Wire identifiers: relay wire ID = first 8 bytes of its Ed25519 public key;
transit network ID = `SHA-256(raw_network_id[16])[0..8]`.

| Offset | Size | `TRANSIT` (`0x2C`) field |
|---|---|---|
| 0 | 1 | type `0x2C` |
| 1 | 4 | path tag, u32 big-endian (`0` = direct entry-to-exit, `1..u32::MAX` = one intermediate hop) |
| 5 | 1 | remaining hops (`1` or `2`; frames with `0` or `> 2` MUST be dropped) |
| 6 | 8 | sender network identifier |
| 14 | 8 | exit relay wire identifier |
| 22 | 32 | source NodeId |
| 54 | 32 | destination NodeId |
| 86 | `1..1350` | opaque payload |

Node-to-entry (`0x2B` `MULTIHOP_SEND`) carries a 41-byte header (**8 bytes
smaller** than `SEND`'s 49-byte header). Inter-relay `0x2C TRANSIT` carries an
86-byte fixed header (`86 + 1350 = 1436` bytes maximum). `0x2B` is accepted over
UDP or TLS fallback from an authenticated session whose ticket grants `mh: true`
when `(u64_be(SHA-256(sender_network[8] || entry[8] || exit[8])[0..8]) % 1000) < share`.
Intermediate relays decrement `remaining_hops` (`2 -> 1`) and forward along
pinned neighbor links; exit relays (`exit == local_relay`) verify an active
destination session for `dst` whose network, or a network in its `xn`, matches
`sender_network`, dropping silently if
absent (never sending `PEER_GONE` across inter-relay links) and delivering `0x27
RECV` on match.

### 2.3 Inter-relay links

| Type | Name | Direction | Layout |
|---|---|---|---|
| `0x30` | `LINK_HELLO` | initiator to responder | `0x30 \| nonce[16] \| src_relay[32] \| dst_relay[32]` — 81 bytes |
| `0x31` | `LINK_CHALLENGE` | responder to initiator | `0x31 \| nonce[16] \| cookie[16] \| observed_addr` — 40 or 52 bytes |
| `0x32` | `LINK_AUTH` | initiator to responder | `0x32 \| nonce[16] \| src_relay[32] \| dst_relay[32] \| cookie[16] \| sig[64]` — 161 bytes |
| `0x33` | `LINK_AUTH_OK` | responder to initiator | `0x33 \| nonce[16] \| observed_addr \| sig[64]` — 88 or 100 bytes |
| `0x34` | `LINK_PROBE` | peer to peer | `0x34 \| seq u64 \| sent_at_us u64 \| zero[47..1435]` — `64..1452` bytes |
| `0x35` | `LINK_PROBE_ACK` | peer to peer | `0x35 \| seq u64 \| echoed_sent_at_us u64 \| peer_rx_at_us u64 \| zero[39..1427]` — `64..1452` bytes |

* **Stateless cookie:** 16-byte HMAC-SHA256 over 30-second time slice:
  `family_byte (4 or 6) || src_ip || src_port u16_be || src_relay[32] || dst_relay[32] || time_slice u32_be`
  (accepted in current or previous slice).
* **`LINK_AUTH.sig`:** Ed25519 by `src_relay` over
  `"relay-link-auth/1" || 0x00 || cookie[16] || src_relay[32] || dst_relay[32] || nonce[16]`.
* **`LINK_AUTH_OK.sig`:** Ed25519 by `dst_relay` over
  `"relay-link-ok/1" || 0x00 || nonce[16] || src_relay[32] || dst_relay[32] || observed_addr`.
* **`LINK_PROBE` / `LINK_PROBE_ACK`:** accepted on authenticated neighbor links
  only; padding bytes MUST be zero, and `LINK_PROBE_ACK` MUST equal the exact
  byte length of its triggering `LINK_PROBE` (up to `1452` bytes for MTU
  checks).

## 3. Pre-authentication rules

Before `AUTH` succeeds, relays MUST maintain zero per-client protocol state,
answer only `HELLO` and `AUTH`, emit at most one reply per request, and ensure
every reply is no larger than its triggering request:

| Request | Size (bytes) | Reply | Reply size (bytes) |
|---|---:|---|---:|
| `HELLO` | 52 | `CHALLENGE` | 40 or 52 |
| `AUTH` | `196..707` | `AUTH_OK` / `AUTH_ERR` | 90 or 102 / 18 |
| `KEEPALIVE` | 36 | `KEEPALIVE_ACK` | 24 or 36 |
| `NAT_PROBE` | 26 or 38 | `NAT_PROBE_ECHO` | 19 |
| `SEND` | `50..1399` | `PEER_GONE` | 49 |

Per-source limits count an IPv6 address as its /64, and an IPv4-mapped address
as the IPv4 address.

## 4. Cookie

~~~
cookie = HMAC-SHA256(relay_secret,
         src_ip_bytes || src_port u16_be || node[32] || time_slice u32_be)[0..16]
time_slice = floor(unix_seconds / 30)
~~~

Accepted for current or previous 30-second slice (at most 60 seconds), binding
source address, port, and NodeId statelessly.

## 5. Authentication

1. Node sends `HELLO`; relay responds with `CHALLENGE` (`cookie`,
   `observed_addr`).
2. Node sends `AUTH`; relay verifies in order, emitting `AUTH_ERR` on failure:
   1. `cookie` (`0x01`);
   2. `ticket_sig` under a trusted server key (`0x02`);
   3. ticket JSON validity and pool authorization (`0x02`);
   4. `ticket.node == AUTH.node` (`0x04`);
   5. `ticket.exp > now` within skew (`0x03`);
   6. `node_sig` under `AUTH.node` (`0x05`).
3. On success, relay creates/updates session and sends `AUTH_OK` signed by
   `relay_key` over:

   ~~~
   "latchet-relay-ok/1" || nonce[16] || node_key[32] || relay_key[32]
                        || observed_addr || keepalive_secs u16_be
   ~~~

Nodes verify `AUTH_OK` nonce and signature under `relays[].key` (ignoring
unsigned `CHALLENGE` and `KEEPALIVE_ACK` addresses for reflexive discovery). On
`AUTH_ERR`, nodes close the relay association, back off **2 seconds**, and retry
from `HELLO`. Re-authenticating from a new source replaces the previous session
for `(net, node)`.
The new session continues with the rate limit budgets the previous one had left.

## 6. Ticket

~~~
payload = {"node": "<64 hex>", "net": "<network id>", "exp": <unix seconds>}
sig     = ed25519(server_key, "relay-ticket/1" || 0x00 || payload_bytes)
~~~

Strict JSON `<= 512` bytes requiring `node`, `net`, `exp`, plus optional:

| Member | Meaning |
|---|---|
| `aud` | `1..4` pool names (`1..32` chars `[a-z0-9-]`); unpooled relays reject `aud`, pooled relays require matching pool name |
| `mh` | boolean; `true` enables multihop forwarding |
| `cp` | integer `0..255` constraint profile (valid only with `mh: true`) |
| `xn` | `1..8` network ids, sorted by their text, unique and different from `net`: the networks this node is shared into ([Sharing a node](sharing.md) section 6) |

`ticket_sig` covers `relay-ticket/1 || 0x00 || payload_bytes`
([signing purposes](README.md#ed25519-signing-purposes)). Platform relays MUST
reject `peer-relay-ticket/1` tickets, and peer relays MUST reject
`relay-ticket/1` tickets ([Peer relay](peer-relay.md) section 4).

## 7. Sessions and forwarding

Authenticated sessions expire 60 seconds after the last valid client frame or
at `ticket.exp`, whichever arrives first. `keepalive_secs` in `AUTH_OK` (`1..60`,
default `5`) sets the relay's announced keepalive cadence.

* A session may re-authenticate with `AUTH` in a burst of 5, then once per
  second; platform and peer relays drop further `AUTH` messages on it
  unanswered.
* `SEND` requires an authenticated session. Matching active sessions in the
  same `net` receive opaque `RECV` (`0x27`); absent peers trigger `PEER_GONE`
  with the `SEND` nonce and `dst` (at most 1/s per `(src, dst)` and 10/s per
  `src`).
* Between two networks a relay forwards only when one of the two sessions names
  the other's network in the `xn` of its ticket ([Sharing a
  node](sharing.md) section 6). The session of the same network comes first.
  In every other case the answer is the same as for an absent peer.
* Traffic counts against the network of the sender.
* Relays MUST NOT inspect, alter, cache, or queue `SEND` payloads.
* Peer-relay chaining ([Peer relay](peer-relay.md) section 6) carries
  encapsulated peer-relay messages inside standard platform `SEND` / `RECV`
  (and `0x2B` / `0x2C` multihop) payloads `<= 1350` bytes; platform relays
  forward those payloads opaquely without modification. Peer relays never join
  inter-relay `0x30..0x35` links or accept `0x2B` / `0x2C` / `0x2D`.

### 7.1 `NAT_PROBE`

Accepted only on authenticated UDP sessions (`delay_secs` in `1..300`, `target_addr`
matching session source IP with non-zero port). After `delay_secs`, if the
session still exists, the relay emits `NAT_PROBE_ECHO` (`nonce`,
`session_idle_secs`) once to `target_addr` from its UDP socket.

## 8. `AUTH_ERR` codes

| Code | Name | Meaning |
|---|---|---|
| `0x01` | `bad_cookie` | missing, malformed, or expired cookie |
| `0x02` | `ticket_invalid` | invalid ticket signature, payload, or pool |
| `0x03` | `ticket_expired` | `exp` is not in the future |
| `0x04` | `node_mismatch` | ticket `node` differs from `AUTH.node` |
| `0x05` | `node_sig_invalid` | `node_sig` failed verification |
| `0x06` | `rate_limited` | relay session or rate limit reached |
| `0x07` | `internal` | relay internal error (`0x08..0xFF` treated identically) |

## 9. TCP/TLS fallback

TCP/TLS fallback carries the same message layouts as UDP, framed by `u16`
big-endian length (`1..1400`, zero or `> 1400` closes immediately). A node
sends `HELLO`, `AUTH`, `SEND`, `KEEPALIVE` and `MULTIHOP_SEND` over it and
receives `CHALLENGE`, `AUTH_OK`, `AUTH_ERR`, `RECV`, `PEER_GONE` and
`KEEPALIVE_ACK`. `NAT_PROBE` is refused (section 7.1), and `NAT_PROBE_ECHO` and
`TRANSIT` never appear on it. Authenticated UDP and TCP sessions for the same
`(net, node)` replace one another on new `AUTH`.

The relay closes a fallback connection that has not authenticated within
10 seconds, and one that does not take a frame it is sending within 10 seconds.
