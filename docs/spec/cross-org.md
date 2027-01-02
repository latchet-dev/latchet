# Cross-organization authorization

A cross-organization authorization allows named vendor node keys to reach exact
customer services for a bounded time through a customer-side connector node. Two
Ed25519 keys, the customer authorization key (CAK) and the vendor authorization
key (VAK), both sign the same canonical authorization body bytes, and either
key can publish signed revocations independently. The connector enforces expiry
and revocations locally; control planes only record verified artifacts.

The key words MUST, MUST NOT, REQUIRED, SHOULD, SHOULD NOT, MAY and OPTIONAL are
to be interpreted as described in RFC 2119.

## 1. Objects and keys

| Key | Algorithm | Held by | Used for |
|---|---|---|---|
| customer authorization key (CAK) | Ed25519 | customer | signing authorizations and customer revocations |
| vendor authorization key (VAK) | Ed25519 | vendor | signing authorizations and vendor revocations |
| connector node key | Ed25519 | connector | connector identity named in `connector_vendor_key` |

One authorization is bound to a single connector key (`connector_vendor_key`).

## 2. The authorization object

An authorization is one canonical body followed by two 64-byte Ed25519
signatures over the exact type-prefixed body bytes: customer signature first,
vendor signature second.

### 2.1 Body fields

| Field | Type | Meaning and constraint |
|---|---|---|
| `authorization_id` | 16 bytes | Random identifier unique between the two networks |
| `version` | u64, at least 1 | Monotonic per `authorization_id` |
| `customer_network_id` | 16 bytes | Customer network ID |
| `vendor_network_id` | 16 bytes | Vendor network ID |
| `connector_vendor_key` | 32 bytes | Connector node public key in the vendor network |
| `not_before` | u64 | UNIX seconds when the grant starts |
| `not_after` | u64 | UNIX seconds when the grant expires; `not_before < not_after <= not_before + 2592000` (30 days) |
| `subject_count` | u16, 1..=256 | Number of authorized vendor node keys |
| subjects | 32 bytes x subject_count | Vendor node public keys, sorted ascending, unique |
| `service_count` | u16, 1..=64 | Number of service entries |
| services | see 2.2 | Service entries in canonical order |
| `max_streams` | u32, 1..=4096 | Maximum concurrent bridged streams |
| `max_new_streams_per_sec` | u16, 1..=1000 | Maximum new bridged streams per second |

### 2.2 Service entries

| Field | Type | Meaning |
|---|---|---|
| `kind` | u8 | 1 = exact IPv4 address, 2 = exact host name |
| `target` | varies | kind 1: 4 address bytes; kind 2: u8 length plus lowercase ASCII host name |
| `proto` | u8 | 1 = TCP |
| `port` | u16, 1..=65535 | Single TCP port |

Service entries accept exact IPv4 addresses, exact host names (DNS names up to
253 lowercase ASCII characters matching label grammar, no trailing dot or
digit/dot-only label), and single TCP ports. CIDRs, wildcards, port ranges, and
UDP are invalid. A host name is resolved once on first use and cached for that
target while adhering to route address-class restrictions.

### 2.3 Canonical encoding

Integers are big-endian fixed width and byte strings are raw without padding.
Wire objects begin with an ASCII type prefix:

| Object | ASCII type prefix | Max encoded size |
|---|---|---|
| Authorization | `latchet-cross-org-authorization-1` (33 bytes) | 16384 bytes |
| Revocation | `latchet-cross-org-revocation-1` (30 bytes) | 524288 bytes |

The authorization signing input is `latchet-cross-org-authorization-1` followed
by the body fields in section 2.1 order. The encoded object is the signing input
followed by the 64-byte customer signature and the 64-byte vendor signature.

Canonical ordering: subjects sort lexicographically by their 32 bytes; service
entries sort by `(kind, target bytes, port)`. Duplicates or unsorted entries are
invalid.

A decoder MUST reject: a wrong or missing type prefix, truncated input, trailing
bytes, total length over 16384 bytes, `version == 0`, an empty/inverted validity
window or one exceeding 30 days, counts outside `[1..=256]` or `[1..=64]`,
unsorted or duplicate subjects/services, unknown `kind`, `proto != 1`,
`port == 0`, `max_streams` outside `1..=4096`, `max_new_streams_per_sec` outside
`1..=1000`, and invalid host names.

A reader MUST verify the customer signature against the pinned CAK public key
and the vendor signature against the pinned VAK public key, rejecting the whole
object if either fails.

## 3. The revocation object

A revocation is one canonical body followed by one 64-byte Ed25519 signature by
its publisher.

### 3.1 Body fields

| Field | Type | Meaning |
|---|---|---|
| `list_version` | u64, at least 1 | Monotonic per publisher |
| `network_id` | 16 bytes | Publisher's network ID |
| `issued_at` | u64 | UNIX seconds when issued (informational) |
| `entry_count` | u32, 0..=4096 | Number of entries |
| entries | see 3.2 | Entries in canonical order |

### 3.2 Entries

| Kind | Content | Allowed publisher | Effect |
|---|---|---|---|
| 1 | `authorization_id`, 16 bytes | customer or vendor | revokes the named authorization |
| 2 | vendor node key, 32 bytes | vendor only | revokes all authorizations for this vendor key |

A revocation list carrying an entry kind disallowed for its publisher MUST be
rejected whole.

The revocation signing input is `latchet-cross-org-revocation-1` followed by the
body fields in section 3.1 order; the encoded object appends the 64-byte
signature and MUST be at most 524288 bytes. Entries sort by `(kind, content bytes)`
without duplicates. Decoders enforce the same structural validation rules as
section 2.3, and verifiers verify the signature under the pinned public key of
the network matching `network_id`.

## 4. Validation order on the connector

The connector validates each object in order and discards invalid objects
individually:

1. **Structure:** rules and bounds of sections 2.3 and 3.2 before allocation.
2. **Signatures:** both signatures under pinned CAK and VAK for authorizations,
   or the publisher signature under the pinned publisher key for revocations.
3. **Binding:** `customer_network_id`, `vendor_network_id`, and
   `connector_vendor_key` MUST match the connector's configured deployment.
4. **Version:** authorizations with `version` below the accepted watermark for
   that `authorization_id` are discarded; at the watermark, only an identical
   signed body is accepted. Revocation lists require `list_version` strictly
   greater than the publisher's watermark and matching `network_id`.
5. **Time:** `not_before <= now < not_after` on the connector's local clock. An
   authorization that has not started yet does not move the version watermark or
   replace the accepted version.
6. **Revocation state:** any authorization matching a kind-1 entry or subject
   matching a kind-2 entry grants no access.

## 5. Revocation and expiry semantics

* Expiry is enforced on the connector's local clock with no grace window.
* Deleting an authorization file ends that authorization on the connector. The
  version watermark is kept.
* Without a newer revocation list, a connector keeps enforcing its last accepted
  list until `not_after`.
* Revocations only narrow access; renewing or widening access requires two fresh
  signatures over a new authorization body or higher version.

## 6. Approval log records and errors

Control planes recording authorizations or revocations verify the object
signatures under their pinned customer/vendor public keys before appending
`CrossOrgApprovalLeaf` or `CrossOrgRevocationLeaf` entries to the approval log
([Approval log](approvals.md) section 2).

Routed requests refused by the cross-organization connector return
`policy_denied` on the wire: missing, expired, or revoked authorizations,
exhausted concurrent stream (`max_streams`) or new-stream rate
(`max_new_streams_per_sec`) limits, and UDP requests to a routed address. For a
gate refusal, the connector logs only at debug level (`RUST_LOG=debug`) with
the reason `Subject` or `Limit` and no authorization id.

The connector silently ignores authorization and revocation files with an
invalid structure, signature, network id, or version, and discards reload
errors after startup. `invalid_argument` is returned only when signing or
recording fails, or when loading the connector at startup fails (pinned keys,
directory, state file, or persisted revocation limit). Both codes are defined
in [Error codes](errors.md).

## 7. Names of the other organization

Other-organization nodes and DNS names never enter `names` or the local network
suffix; a connector exposes only exact authorized services.
