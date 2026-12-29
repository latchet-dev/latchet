# Identity and credentials

This document defines how nodes, servers, and relays are identified and how
they authenticate over TLS 1.3 and join keys. Protocol version 2 uses Ed25519
signatures; certificates are containers for bare Ed25519 public keys.

## 1. Key material

| Key | Algorithm | Purpose | Lifetime |
|---|---|---|---|
| node key | Ed25519 | Identity of a node on control channel, peer QUIC, and relay AUTH | Until the node leaves the network |
| server key | Ed25519 | Signs relay tickets, key rotations, and discovery docs; presents control cert | Until rotated or replaced |
| relay key | Ed25519 | Presents relay TCP/TLS fallback certificate; signs AUTH_OK | Until the relay key changes |

These three are the core transport identity keys. Optional protocol features
use dedicated Ed25519 keys specified in [network lock](lock.md),
[approval log](approvals.md), and [cross-organization authorization](cross-org.md).
Transient TLS 1.3/QUIC session keys and the stateless relay cookie secret
([Relay](relay.md)) are the only symmetric secrets.

A private identity key is a 32-byte Ed25519 seed drawn from the OS CSPRNG.
Ephemeral nodes hold their key in memory.

## 2. NodeId

A node's NodeId is its 32-byte Ed25519 public key.

* Text form: 64 lowercase hexadecimal characters without separators or prefix
  (used in JSON fields `key`, `peer`, `src`, `dst`, `node`).
* Ordering: lexicographical comparison over the 32 raw bytes, used for duplicate
  connection tie-breaking ([Peer sessions (QUIC)](session.md)).

A NodeId is self-certifying: protocol messages naming a NodeId are trusted only
after verifying a signature or authenticated TLS channel for that public key.
Names and tags are server-assigned labels. The overlay address is derived from
the key (section 5).

## 3. Node names

A node name is a lowercase DNS label:

* 1 to 63 bytes of `a-z`, `0-9`, and `-`, not starting or ending with `-`;
* unique within one network;
* assigned by the server during `register` (in locked networks, signed in the
  member declaration, see [Network lock (experimental)](lock.md)).

In an unlocked network, the server resolves a colliding name deterministically by
appending `-2`, `-3`, up to `-99` (truncating the base if needed to stay within
63 characters), failing with `name_taken` if all 99 candidates are occupied. A
custom service label under the network suffix counts as occupied. In a locked
network, any collision fails with `name_taken` and no suffix is appended.

A registered node's name is fixed for the lifetime of its key. A later
`register` request that carries a different `name` ignores it and returns the
assigned name, so a node that reconnects cannot rename itself.

In an unlocked network the server may assign a different name than the one
requested (`web` becomes `web-2`), and the node logs a warning naming both.

### 3.1 The network suffix

The network suffix is the DNS zone carried in `network.suffix`: lowercase DNS
labels, at most 253 bytes. The suffix is either two or more labels, or one label
that contains a hyphen or a digit (every ASCII top-level domain is letters only,
so such a label never collides with one). The control plane checks this when it
sets the suffix; a node accepts the suffix it receives and applies no stricter
check, so a network that already uses another single-label suffix keeps working.

## 4. Tags

Tags are labels bound to a join key (`0..16` tags, each matching node-name
grammar `1..63` bytes of `[a-z0-9-]`, no leading or trailing `-`, sorted
ascending without duplicates in JSON). Nodes cannot set or modify their own
tags. Tags are assigned on initial registration of a NodeId and remain fixed
across reconnects (an already-registered node MUST NOT send `join_secret` on
subsequent `register` calls, see [Control channel](control.md) section 6.1).

## 5. Overlay address

Every node has exactly one network-wide address: a deterministic ULA IPv6
address derived from the 16-byte raw network ID and the node's 32-byte public
key. The server assigns no address of its own. The address stays the same for
as long as the node keeps its key and the network keeps its ID:

* **Network prefix:** byte `0xfd` followed by the first 40 bits of
  `SHA-256("latchet overlay-ip6 network prefix v1" || network_id[16])` (`/48`).
* **Node address:** the 48-bit prefix followed by the first 80 bits of
  `SHA-256("latchet overlay-ip6 node suffix v1" || node_key[32])`.
* **In the map:** carried in `self.ip6` and `peers[].ip6`. Receivers MUST
  recompute and reject mismatches
  ([Network map](netmap.md) section 6, check 9).
* **Collisions:** registration rejects keys whose derived suffix collides with
  an existing node (`invalid_argument`).

Test vectors (`07..07` and `08..08` are 16-byte network IDs; `01..01` and
`02..02` are 32-byte NodeIds):

| Input | Result |
|---|---|
| prefix of network `07…07` | `fd88:833a:6602::/48` |
| node `01…01` in network `07…07` | `fd88:833a:6602:7b4e:61b8:69b4:5cb:a128` |
| node `02…02` in network `07…07` | `fd88:833a:6602:ed53:8f7b:d3f9:387f:220e` |
| node `01…01` in network `08…08` | `fdc6:6759:36ab:7b4e:61b8:69b4:5cb:a128` |

## 6. Join keys

### 6.1 Format

~~~
latchet1.eyJ1IjoiY29udHJvbC5leGFtcGxlLm5ldDo3MzAwIiwiayI6IjlmOWY5ZjlmOWY5ZjlmOWY5ZjlmOWY5ZjlmOWY5ZjlmOWY5ZjlmOWY5ZjlmOWY5ZjlmOWY5ZjlmOWY5ZjlmOWYiLCJzIjoiWWszcFE3clQxbVo5eFcydkI0bkM2ZEU4ZkcwaEo1a0w3bU4xb1AzcVI1cyJ9
~~~

* Prefix: `latchet1.` (9 ASCII characters).
* Remainder: canonical unpadded base64url ([Latchet protocol specification](README.md)).
* Maximum total token length: 3584 characters; maximum decoded payload: 2560
  bytes.
* Payload JSON object: strict schema requiring `u`, `k`, `s` and optional `m`,
  `n`, `g`, `a`. Malformed, padded, or oversized tokens fail with
  `invalid_join_token`.

| Member | Type | Meaning | Validation |
|---|---|---|---|
| `u` | string | Primary control endpoint (`host:port`) | host: DNS name (`1..253` chars), IPv4, or bracketed IPv6 (`[2001:db8::1]:7300`); port `1..65535`; no scheme/path |
| `k` | string | Server public key | 64 lowercase hex characters |
| `s` | string | Secret part of the join key | `16..128` canonical unpadded base64url chars |
| `m` | array of strings, optional | Backup control endpoints tried after `u` | `1..4` entries, each validated like `u` |
| `n` | string, optional | Network lock: network public key | 64 lowercase hex characters (locked networks only) |
| `g` | string, optional | Network lock: signed admission grant | canonical unpadded base64url of grant object (at most 512 decoded bytes) |
| `a` | string, optional | Network lock: admission private key | canonical unpadded base64url PKCS#8 Ed25519 key (at most 96 decoded bytes) |

Example: decoded 153-byte payload:

~~~
{"u":"control.example.net:7300","k":"9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f9f","s":"Yk3pQ7rT1mZ9xW2vB4nC6dE8fG0hJ5kL7mN1oP3qR5s"}
~~~

encodes to the 213-character token shown at the top of section 6.1. Nodes dial
`u` and `m` entries in order, enforcing the pinned key `k` on every endpoint.

### 6.2 Full and short join keys

* Servers store only `SHA-256(decoded secret)` and verify in constant time.
* A join key fixes `tags`, `ephemeral`, `ttl`, `max_uses` (`1` when
  non-reusable), and an optional `delegable` scope (`tags`, `max_ttl`,
  `max_children`, and `persistent`, which also allows persistent children and
  cannot be combined with `ephemeral`).
* `ttl` is the key's lifetime from creation. A node the key admits expires at
  `first_registration + ttl`.
* Only new NodeId registrations consume a use (`ephemeral: true` in `register` is
  advisory; server policy determines ephemerality).
* Delegated tokens minted via `mint_child_key` ([Control channel](control.md) section
  6.8) are one level deep, never delegable, and revoked when the parent expires
  or is removed. They are `ephemeral` unless the parent's scope allows
  persistent children and the request asks for one: a persistent child token
  admits exactly one node, which is not ephemeral and has no expiry of its own,
  and which an administrator can remove on its own without touching the parent
  or its other children. A locked network supports neither kind.

Errors: `join_secret_invalid`, `join_secret_expired`, `join_secret_revoked`,
`join_secret_exhausted`, `delegation_denied`, `delegation_tag_denied`,
`delegation_ttl_denied`, `delegation_limit` ([Error codes](errors.md)).

### 6.3 Disconnect, logout, and removal

* Disconnecting keeps persistent membership.
* `logout` marks persistent nodes offline and deletes ephemeral memberships
  immediately; un-graceful ephemeral disconnects expire after 60 seconds unless
  paused via `pause`.
* Removal deletes membership and requires a fresh join key to register again.

### 6.4 Short join keys

Short join keys omit control endpoints and the full server key, resolving them
over HTTPS from a signed discovery document:

~~~
latchet1_aebagbafaydqqcikbmga2dqpca.lropxugvofkmpwcqqufmu5pmde.join.example.com
~~~

* Format: `latchet1_` (9 chars) + base32 `secret` (26 lowercase unpadded
  RFC 4648 chars, canonical 16 bytes) + `.` + base32 `fingerprint` (26 chars,
  first 16 bytes of `SHA-256(server public key)`) + `.` + discovery DNS domain
  (`1..64` chars, lowercase DNS name with `>= 2` labels, non-numeric TLD, no IP
  literal/port/path/uppercase/trailing dot).
* Total length MUST be at most 128 characters (rejected with
  `invalid_join_token`). Locked networks MUST NOT use short join keys.
* The node sends the 16 secret bytes as 22-character unpadded base64url in
  `register.join_secret`.

#### Discovery document

Fetched via `GET https://<domain>/.well-known/latchet-join HTTP/1.1` with these
rules:

* `Host: <domain>` and `Connection: close`.
* TLS 1.3 only, no ALPN, no early data.
* 10-second deadline, no redirects, no `Transfer-Encoding`.
* Status line and headers at most 16 KiB and 64 lines; status `200` only.
* Body at most 64 KiB, matching `Content-Length` if set.

WebPKI CA verification is not performed for this fetch. Authenticity rests on the
key fingerprint and Ed25519 signature:

| Member | Type | Meaning |
|---|---|---|
| `payload` | string | unpadded base64url payload JSON (<= 2048 decoded bytes) |
| `signature` | string | unpadded base64url 64-byte Ed25519 signature over `join-discovery/1 \|\| 0x00 \|\| payload bytes` |

Payload strict object:

| Member | Type | Meaning |
|---|---|---|
| `v` | integer | `1` |
| `k` | string | Server public key, 64 lowercase hex characters |
| `u` | array of strings | `1..5` control endpoints validated like `u` in section 6.1 |

Verification checks: `SHA-256(k)[0..16]` equals fingerprint
(`discovery_key_mismatch`), `signature` verifies over exact decoded payload
bytes under `k` (`discovery_signature_invalid`), then endpoints dial as with a
full join key (`discovery_unreachable`, `discovery_too_large`,
`discovery_invalid` on fetch/parse failure). Already-registered nodes whose
pinned server key matches the fingerprint reconnect directly from saved state
without fetching the discovery document.

## 7. Certificates and public key verification

### 7.1 Credential format

Every TLS 1.3 endpoint presents one self-signed X.509 v3 DER certificate
(<= 2048 bytes, without a certificate chain, certificate compression, or PEM encoding):

* SubjectPublicKeyInfo OID: Ed25519 (`1.3.101.112`) carrying the 32-byte public
  key.
* Signature algorithm & TLS `CertificateVerify` signature scheme: Ed25519
  (`0x0807`).
* Subject, issuer, serial number, validity timestamps, and extensions MUST NOT
  be used for identity or authorization.

### 7.2 Verification rule

1. Require TLS 1.3 (reject TLS 1.2 and below, QUIC 0-RTT, and session
   resumption).
2. Extract the single certificate (reject > 2048 bytes or chains > 1).
3. Parse SubjectPublicKeyInfo, require Ed25519 OID and 32-byte key.
4. Require byte-for-byte equality with the expected 32-byte public key.
5. Verify TLS 1.3 `CertificateVerify` with Ed25519 (`0x0807`).

### 7.3 Expected keys per channel

| Channel | Presenter | Expected key | Client certificate |
|---|---|---|---|
| Control channel | server cert + node cert | node verifies pinned server key (and active rotation window); server extracts NodeId | required (mutual TLS) |
| Peer QUIC session | both node certs | dialler checks target NodeId; accepter checks applied `netmap.peers` | required (mutual TLS) |
| Relay TCP fallback | relay cert | node checks `relays[].key` from netmap | none (uses relay `AUTH`) |

### 7.4 Server key rotation

Before switching server identity keys, the server publishes `server_key_next` in
network maps: `{"key": "<64 hex>", "at": <unix seconds>, "sig": "<128 hex>"}`.
`key` is lowercase; a receiver accepts `sig` in either case.

* `sig` is the current server key's Ed25519 signature over the 65-byte input
  `"latchet-server-key-next/1" || key[32] || at_be_u64[8]`.
* Nodes verify `sig` under the currently pinned server key; unverified
  announcements MUST be ignored without failing the map.
* From 1 hour before `at`, nodes MUST accept either the pinned key or `key` on
  control connections and relay ticket signatures, pinning `key` permanently upon
  authenticating a connection presenting it.
* Seven days after `at`, nodes MUST reject the old key on control connections
  and (for ticket verification once `key` is pinned) drop it cleanly.
* Nodes offline across the entire window fail control auth with
  `server_key_changed`.

### 7.5 TLS parameters

TLS 1.3 only, 0-RTT and session resumption disabled, certificate compression
disabled. Control clients send the hostname from `u` or the network suffix when
dialing an IP literal as SNI; QUIC peers send `<peer>.<suffix>`; receivers MUST
NOT fail authentication based on SNI.
