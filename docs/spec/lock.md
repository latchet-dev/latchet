# Network lock (experimental)

Network lock removes the control plane from the trust base for membership and
policy. A locked network's nodes verify signed grants, member declarations, and
signed policy versions locally against a pinned network public key (`NK`).

The key words MUST, MUST NOT, REQUIRED, SHOULD, SHOULD NOT, MAY and OPTIONAL are
to be interpreted as described in RFC 2119.

## 1. Objects and keys

* **Network key (NK):** Ed25519 pair; only the public half is stored on the
  control server. Signs grants and policies offline.
* **Admission key:** Ed25519 pair per join key; public half `grant_pub` is
  inside the signed grant, private half `a` travels in the join key to sign
  the member declaration.
* **Node key:** each member's TLS/QUIC identity key (`node_key`).

Proof chain: `NK -> Grant G -> Member declaration M`.

### 1.1 Grant G

| Field | Type | Meaning |
|---|---|---|
| `id` | 16 bytes | Random grant identifier, unique in the network |
| `tags` | `0..16` tags, sorted, unique | Immutable tags of every node admitted under this grant |
| `ephemeral` | bool | Whether admitted nodes are ephemeral |
| `admit_until` | u64 or absent | UNIX second deadline for admitting new registrations |
| `max_members` | u16, `1..65535` | Maximum distinct keys accepted under this grant (`1` = single-use) |
| `grant_pub` | 32 bytes | Admission public key |
| `policy_version` | u64, `>= 1` | Minimum signed-policy version accepted by nodes joining with this grant |
| `name` | `0..63` bytes or absent | Fixed DNS label that every admitted member declaration MUST sign |

### 1.2 Member declaration M

| Field | Type | Meaning |
|---|---|---|
| `node_key` | 32 bytes | Node public key |
| `grant_id` | 16 bytes | Admitting grant identifier |
| `name` | `0..63` bytes | Declared DNS label (`name` MUST match `grant.name` if fixed; server returns `name_taken` on conflicts rather than numbering) |
| `issued_at` | u64 | UNIX seconds when signed |
| `member_until` | u64 or absent | UNIX second membership deadline |

Ephemeral nodes discard the admission private key immediately after signing `M`.

### 1.3 Signed policy P

| Field | Type | Meaning |
|---|---|---|
| `version` | u64, `>= 1` | Monotonic version; strictly increases on policy updates |
| `policy_bytes` | `1..1048576` | Exact signed policy JSON document bytes ([Policy](policy.md)) |
| `revoked_grants` | `0..4096` ids, sorted, unique | Revoked grant IDs |
| `revoked_nodes` | `0..4096` keys, sorted, unique | Revoked node public keys |
| `not_after` | u64 or absent | UNIX second expiry for the signed policy |
| `revoked_before` | u64 | Revokes member declarations with `issued_at < revoked_before`; MUST NOT decrease |

## 2. Deterministic encodings

Lock objects use big-endian fixed-width binary encoding with exact ASCII type
prefixes. Signatures are 64-byte Ed25519 signatures appended
immediately after the signing input.

### 2.1 Common forms

| Form | Bytes |
|---|---|
| `u8`, `u16`, `u32`, `u64` | big-endian, fixed width |
| byte string | raw bytes, fixed length |
| counted string | `u8 length` followed by `length` bytes |
| `option<u64>` | `0x00`, or `0x01` followed by big-endian `u64` |
| `bool` | `0x00` or `0x01` |
| signature | 64 raw bytes |

Decoders MUST reject trailing bytes, truncated inputs, option tags outside
`{0, 1}`, and unsorted or duplicate lists.

### 2.2 Grant

~~~
"latchet-lock-grant-3"          20 bytes, ASCII
id                             16 bytes
tag_count                      u8
for each tag: length u8, bytes
ephemeral                      bool
admit_until                    option<u64>
max_members                    u16
grant_pub                      32 bytes
policy_version                 u64
name_length                    u8
name                           name_length bytes, ASCII DNS label
~~~

### 2.3 Member declaration

~~~
"latchet-lock-member-2"         21 bytes, ASCII
node_key                       32 bytes
grant_id                       16 bytes
name_length                    u8
name                           name_length bytes, ASCII DNS label
issued_at                      u64
member_until                   option<u64>
~~~

### 2.4 Signed policy

~~~
"latchet-lock-policy-1"         21 bytes, ASCII
version                        u64
policy_length                  u32
policy_bytes                   policy_length bytes
revoked_grant_count            u32
grant ids                      16 bytes each
revoked_node_count             u32
node keys                      32 bytes each
not_after                      option<u64>
revoked_before                 u64
~~~

### 2.5 Network key proof

~~~
"latchet-lock-network-key-1"    26 bytes, ASCII
network_id                     16 bytes
~~~

Signed by the network private key to bind an offline key to a network ID.

## 3. Join key members

Locked join keys carry `n`, `g`, and `a` together ([Identity and credentials](identity.md)
section 6.1): partially present lock fields MUST be rejected (`invalid_join_token`).

Nodes joining with lock tokens MUST:

1. pin `n` permanently and reject any token or map claiming another network key;
2. verify `g` under `n` and verify `a` matches `g.grant_pub` before saving state;
3. sign `M` (including the exact resolved name) with `a`, discarding `a` on
   ephemeral nodes;
4. enforce `policy_version >= g.policy_version` and persist the lock record
   atomically before admitting peer sessions.

## 4. Control channel and map members

`register` sends the signed grant and member declaration; invalid chains fail
with `join_secret_invalid`.

In a locked network, maps include:

* `peers[].lock`: `{"grant": "<b64url>", "member": "<b64url>"}`;
* `lock_policy`: unpadded base64url signed policy object `P`.

A locked node MUST treat maps lacking `lock_policy` or `peers[].lock` as invalid.

## 5. Node obligations

A node in a locked network MUST:

1. Verify every peer chain (`G` under pinned `NK`, `M` under `G.grant_pub`,
   `issued_at < admit_until` if set, `now < member_until` if set,
   `issued_at >= revoked_before`, neither grant nor node revoked, matching map
   name, matching `grant.name` if fixed, and total distinct keys per grant <=
   `max_members` counting the local node). Ignore any peer failing checks.
2. Derive peer tags solely from verified `G.tags` (ignoring `peers[].tags`).
3. Verify `lock_policy` signature under pinned `NK`. Reject expired policies,
   version regressions below the persisted floor, conflicting signed bytes at an
   already-bound version, or omitted prior revocations not covered by an
   advanced `revoked_before`. Persist new floors before opening peer admission.
4. Reject the entire map if `self.name` differs from the node's own declared
   name.
5. Evaluate `allow_in`, `allow_out`, routes, and public ingress locally from
   `P.policy_bytes` and verified member identities, ignoring server-compiled
   permission fields.
6. Treat any name signed by multiple distinct verified peers, or matching this
   node's own name when signed by a peer, as unresolvable across dials,
   selectors, routes, and ingress.

For new inbound and outbound peer sessions, the node MUST enforce `now <
not_after` (policy) and `now < member_until` (both peers). For new inbound and
outbound streams on an existing session, the node MUST enforce those last
verified deadlines (ignoring map-update pause state and version transitions),
resetting disallowed inbound streams with `not_allowed`; keepalive `PING`
streams are still answered, and already-open streams continue until a newer map
removes the peer or its access (which closes the connection). When a new map
update fails verification, the node keeps the last verified map, policy, and
deadlines (allowing established sessions and their streams to continue until
their verified deadlines expire), refuses all new inbound and outbound peer
sessions until a valid higher-version map arrives, and surfaces a rejection
event.

## 6. Server obligations

The control plane in a locked network:

* stores only the public half of `NK`;
* verifies chains identically to nodes before admitting registrations;
* rejects name collisions with `name_taken` (no suffix numbering) and rejects
  `register` refreshes whose stored declaration name differs;
* refuses `mint_child_key` and `revoke_child_key` with `unsupported` and rejects unsigned policy updates;
* refuses a policy whose route names more than one router in `via` ([Policy](policy.md)
  section 7.1): every node evaluates the signed policy itself, and a node of a
  release without standby routers cannot read such a route;
* includes `peers[].lock` and `lock_policy` in every node's map;
* does not give a node name that the policy uses to a new node, unless its
  grant fixes that name or the same ephemeral workload held it before.

A server restored from a backup holds an older signed policy than the nodes do.
The operator's tooling then signs the next policy above the newest version it
signed before, keeping every revocation, and the server accepts revocation lists
that hold more than its own.

See [threat model section 10](../threat-model.md#10-when-the-network-lock-is-enabled)
for the security model of network lock.

## 7. Limits

| Limit | Value |
|---|---|
| tags per grant | 16 |
| signed grant object | 512 bytes |
| signed member declaration | 256 bytes |
| embedded policy document | 1 MiB (1048576 bytes) |
| revoked grants / revoked nodes per policy | 4096 / 4096 |
| whole signed policy object | `1048576 + 1024 + 4096*16 + 4096*32` (1,246,208 bytes) |
| join key (locked) | 3584 characters, payload 2560 bytes |
