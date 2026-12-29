# Approval log

The approval log is an append-only record of policy applications,
cross-organization approvals and revocations, node tag changes, and the
admissions and removals of persistent children. Verified log
snapshots allow offline confirmation that recorded entries match signed
checkpoints in order without gaps.

The key words MUST, MUST NOT, REQUIRED, SHOULD, SHOULD NOT, MAY and OPTIONAL are
to be interpreted as described in RFC 2119.

## 1. Signing key

Checkpoints are signed with a dedicated Ed25519 log key separate from the
server identity key. Replacing the log key starts a new log that cannot verify
consistency against checkpoints signed by an earlier key.

## 2. Leaves

Five entry kinds share one log, each starting with a distinct ASCII type prefix:

| Kind | Prefix | Recorded event |
|---|---|---|
| policy apply | `latchet-approval-log-leaf-1` | policy update |
| cross-org approval | `latchet-cross-org-approval-leaf-1` | cross-org authorization record |
| cross-org revocation | `latchet-cross-org-revocation-leaf-1` | cross-org revocation record |
| node tags | `latchet-node-tags-leaf-1` | node tag change |
| persistent child | `latchet-persistent-child-leaf-1` | persistent child admitted or removed |

A policy leaf records one applied policy update as a binary record:

~~~
"latchet-approval-log-leaf-1"   27 bytes, ASCII
policy_version                 u64, big endian
policy_sha256                  32 bytes
proposal_id                    u64, big endian
applied_at                     u64, big endian, UNIX seconds
operator_uid                   u32, big endian
~~~

| Field | Meaning |
|---|---|
| `policy_version` | Version of the effective policy after this apply (starts at 1; in a locked network, equals the signed policy version) |
| `policy_sha256` | SHA-256 of the applied policy document bytes, or of the [canonical signing input](lock.md#24-signed-policy) for a locked policy |
| `proposal_id` | Approved proposal identifier |
| `applied_at` | UNIX seconds when the policy took effect |
| `operator_uid` | UID of the local administration socket peer from socket credentials |

A node tags leaf records one administrative tag change:

~~~
"latchet-node-tags-leaf-1"      24 bytes, ASCII
node                           32 bytes, NodeId
before_sha256                  32 bytes, SHA-256 of sorted tag list before change
after_sha256                   32 bytes, SHA-256 of sorted tag list after change
operator_uid                   u32, big endian
recorded_at                    u64, big endian, UNIX seconds
~~~

A persistent child leaf records one persistent child that joined, or one that
left because an administrator removed or expired it or its parent, or because
its parent expired ([Control channel](control.md) section 6.8). Minting a token
and reconnecting record nothing:

~~~
"latchet-persistent-child-leaf-1"  31 bytes, ASCII
event                          u8, 1 = child admitted, 2 = child removed
parent                         32 bytes, NodeId of the delegating node
child                          32 bytes, NodeId of the child
key_id                         u64, big endian, the child's join key id
tags_sha256                    32 bytes, SHA-256 of the sorted tags the child carries
operator_uid                   u32, big endian; 4294967295 when no administrator command caused it
recorded_at                    u64, big endian, UNIX seconds
~~~

A cross-organization approval leaf records one doubly signed authorization
([Cross-organization authorization](cross-org.md)):

~~~
"latchet-cross-org-approval-leaf-1"  33 bytes, ASCII
authorization_id               16 bytes
body_sha256                    32 bytes, SHA-256 of the canonical body both signatures cover
authorization_version          u64, big endian
role                           u8, 1 = customer, 2 = vendor
signer_key                     32 bytes, the pinned key the signatures were verified under
operator_uid                   u32, big endian
recorded_at                    u64, big endian, UNIX seconds
~~~

A cross-organization revocation leaf records one publisher-signed revocation:

~~~
"latchet-cross-org-revocation-leaf-1"  35 bytes, ASCII
body_sha256                    32 bytes, SHA-256 of the canonical body the publisher signed
list_version                   u64, big endian
network_id                     16 bytes, the publisher's network id
role                           u8, 1 = customer, 2 = vendor
signer_key                     32 bytes
operator_uid                   u32, big endian
recorded_at                    u64, big endian, UNIX seconds
~~~

Every leaf payload MUST match the exact fixed length of its kind (87 bytes for
policy apply, 132 for node tags, 134 for cross-org approval, 136 for cross-org
revocation, 148 for persistent child). A decoder MUST reject a truncated record,
trailing bytes, a wrong prefix, a role byte other than 1 or 2, an event byte
other than 1 or 2, or any other length. An unrecognized
prefix makes the whole export invalid. No private key material, join key,
relay ticket, authorization body, or application payload appears in a leaf.

Policy and persistent child leaves are saved in the server state together with
the change they record, and written to the log after it. After a crash or a
failed log write the server MUST add the ones the log lacks, each exactly once,
before it writes another leaf or an export. The leaves of one removal are written
as one batch: the log holds all of them or none.

## 3. Leaves file

The leaves stream is a type prefix followed by length-prefixed entries in log
order:

~~~
"latchet-approval-log-leaves-1" 29 bytes, ASCII
for each entry:
  length                       u32, big endian, 1..=256
  payload                      `length` bytes
~~~

A decoder MUST reject a missing or wrong prefix, a length of 0 or above 256, a
truncated entry, trailing bytes after the last entry, more than 1,000,000
entries, and a file larger than 64 MiB. Entries are read in file order; their
order IS the log order.

## 4. Checkpoint

The checkpoint is a C2SP `tlog-checkpoint` note signed with C2SP `signed-note`
and Ed25519. The note text is three non-empty lines, each ending in a newline,
with no extension lines:

~~~
<origin>
<size>
<base64 root hash>
~~~

| Part | Content |
|---|---|
| `origin` | `<network id>/latchet-approvals`, where `<network id>` is the 22-character network identifier |
| `size` | Number of leaves, ASCII decimal, no leading zero unless the value is `0` |
| `root hash` | RFC 6962 Merkle Tree Hash at that size, canonical standard base64 (RFC 4648 section 4) with padding |

The complete signed note is the note text, one empty line, and one signature
line:

~~~
<em dash> <key name> <base64(4-byte key id || 64-byte signature)>
~~~

* The em dash is U+2014 encoded in UTF-8.
* The key name MUST be the origin.
* The key id is the first four bytes, big endian, of
  `SHA-256(origin || 0x0A || 0x01 || 32-byte ed25519 public key)`, where `0x01`
  is the C2SP signed-note Ed25519 signature type.
* The signature is Ed25519 over the note text bytes (origin line, size line, and
  root line, including their newlines).
* Base64 MUST be canonical: non-canonical spellings, missing padding, whitespace,
  or signatures of any other length MUST be rejected.

A verifier MUST reject the note unless the key name and key id match the trusted
log public key and the signature verifies, and MUST reject a size differing from
the leaf count or a root differing from the Merkle tree hash of the leaves.

## 5. Merkle tree

The tree is the RFC 6962 Certificate Transparency tree:

* leaf hash: `SHA-256(0x00 || payload)`;
* internal node: `SHA-256(0x01 || left || right)`;
* empty tree root: `SHA-256("")`;
* the root of `n` leaves is the recursive hash with the split at the largest
  power of two smaller than `n`.

A consistency proof between an earlier tree head and the current one uses the
algorithm of RFC 9162 section 2.1.4.2 (equivalent to RFC 6962):

1. An empty proof fails when extending a non-empty log to a larger size.
2. If the earlier size is a power of two, its root is prepended to the path.
3. Starting from the first path value, fold the path into two hashes, folding
   double on levels where the first tree is a right child; the first MUST equal
   the earlier root, the second the current root, and the walk MUST consume the
   entire path.

## 6. Verification

To verify a log export against a trusted Ed25519 log public key (and an
optional earlier checkpoint):

1. Parse the leaves stream (section 3) and reject malformed inputs.
2. Decode every entry as a leaf (section 2).
3. Parse the checkpoint note (section 4), verify its key id and signature under
   the trusted log public key, and confirm `origin` ends with `/latchet-approvals`.
4. Confirm checkpoint size equals the leaf count and checkpoint root equals the
   tree hash of the leaves.
5. When checking against an earlier checkpoint under the same key, confirm its
   size does not exceed the current size, recompute its root from that prefix of
   leaves, and verify the RFC 6962 consistency proof between both heads.

Failures map to `audit_log_invalid` (invalid export, entry, or checkpoint) or
`audit_inconsistent` (earlier checkpoint is not a prefix of this log).

## 7. Limits

| Limit | Value |
|---|---|
| leaf payload max | 256 bytes (87 policy apply, 132 node tags, 134 cross-org approval, 136 cross-org revocation, 148 persistent child) |
| leaves per log | 1,000,000 |
| leaves stream size | 64 MiB |
| checkpoint note | 4096 bytes |
| signatures per note accepted by parser | 16 |
| origin line | 255 bytes |

The server refuses a change whose leaf would take the log past the leaf count or
the stream size. It keeps room for one removal leaf per persistent child: the
other changes are refused before they use that room. A persistent child is
admitted only while the log, with that room and the leaves of the new child
counted, stays within half of the leaf count and of the stream size. The other
half is left to the other changes. A log that is full or cannot be written never stops an
administrator from removing or expiring a node. The node leaves the network, the
command reports the log problem, and the leaf is written when the log can take
it.
