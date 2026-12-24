# PROXY protocol version 2 header

Forwarded connections from a node to a local TCP service may optionally prepend
one PROXY protocol version 2 header (`--proxy-protocol`, TCP only) carrying the
authenticated peer's identity metadata. UDP associations and normal TCP streams
write raw payload only.

The key words MUST, MUST NOT, REQUIRED, SHOULD, SHOULD NOT, MAY and OPTIONAL are
to be interpreted as described in RFC 2119.

## 1. Layout

When enabled on a published TCP port, the header is written once per stream
after the local TCP connection to the target service is established and before
any forwarded application byte. All fixed-width integers are unsigned and
big-endian:

| Offset | Size | Field | Value |
|---|---|---|---|
| 0 | 12 | signature | `0d 0a 0d 0a 00 0d 0a 51 55 49 54 0a` (`\r\n\r\n\0\r\nQUIT\n`) |
| 12 | 1 | version and command | `0x21`: version 2, command `PROXY` |
| 13 | 1 | address family and transport | `0x21`: TCP over IPv6 (address family IPv6, stream) |
| 14 | 2 | length | number of bytes after this field: the 36-byte address block plus TLVs |
| 16 | 16 | source address | peer's overlay IPv6 address |
| 32 | 16 | destination address | receiving node's overlay IPv6 address (`::` if the node has no network map yet) |
| 48 | 2 | source port | `0` |
| 50 | 2 | destination port | overlay port the peer dialled |
| 52 | `length - 36` | TLVs | see section 2 |

`source port` is `0` because a QUIC stream carries no TCP source port. Readers
MUST reject headers whose declared `length` mismatches the received bytes.

## 2. TLV block

Each TLV consists of `type u8`, `length u16` (big-endian), and `value` bytes:

| Type | Name | Value | Count |
|---|---|---|---|
| `0xE0` | peer node name | peer's assigned node name as UTF-8 (`1..=63` bytes) | 1 |
| `0xE1` | peer tag | one peer tag as UTF-8 (`1..=63` bytes) | `0..=16` (one per tag, in netmap order) |
| `0xE2` | peer of another network | `0x01` | 1 when the peer is a node of another network ([Sharing a node](sharing.md)), otherwise absent |

A reader MUST accept `0xE1` TLVs in any position among TLVs and ignore unknown
TLV types as required by PROXY protocol version 2. Maximum `length` is
`36 + (3 + 63) + 16 * (3 + 63) = 1,158` bytes, bounding total header size to
1,174 bytes.

## 3. Trust

The source address, node name, and tags in the header reflect the peer identity
authenticated at the QUIC session layer and validated in the network map; peers
cannot spoof TLV fields on the wire. A name does not say which network the peer
belongs to, so a service that grants access by name MUST check for `0xE2`. Local services MUST still enforce whatever
application authentication or loopback isolation they require, because the header
is unauthenticated once written onto a local loopback socket.
