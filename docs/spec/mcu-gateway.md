# MCU gateway

An MCU gateway is a node that stands in for microcontrollers on its local network.
Each device appears in the network as its own node, with its own name, tags,
published ports and policy grants, but the device itself only speaks a small
TLS protocol to the gateway. This document specifies the device link, how a
device is enrolled and revoked, the limits, and what the gateway enforces.

The key words MUST, MUST NOT, REQUIRED, SHOULD, SHOULD NOT, MAY and OPTIONAL are
to be interpreted as described in RFC 2119.

## 1. Roles

| Role | Meaning |
|---|---|
| device | A microcontroller from any vendor that meets section 2.4 |
| gateway | A node on the device's local network that runs the device listener |
| child | The persistent child node that represents one device ([Control channel](control.md) section 6.8) |
| person | Someone with a shell on the gateway host who approves devices |
| administrator | Someone with the control plane's admin socket or panel |

The gateway joins with a join key whose delegation scope allows persistent
children ([Identity and credentials](identity.md) section 6.2). On a
self-hosted server the administrator creates it with `latchet-server admin key
create --delegable-tags TAGS --delegable-max-ttl TTL --delegable-max-children N
--delegable-persistent`. A locked network does not support a gateway.

For every approved device the gateway mints one persistent child token, generates
the child's Ed25519 node key, and runs the child node in its own process with
the key in the gateway's state directory. The gateway holds every child key; a device
never holds a Latchet key and never talks to the control plane, a relay or a
peer.

## 2. Device link

### 2.1 Transport

* TCP to one address and port the operator configures on the gateway. There is no
  default address and no discovery protocol.
* TLS 1.3 only. TLS 1.2 and below, 0-RTT, session resumption, pre-shared keys
  and certificate compression MUST be refused. The gateway sends no
  `NewSessionTicket`.
* Cipher suite `TLS_AES_128_GCM_SHA256`. Key exchange group `x25519`.
  Signature scheme `ecdsa_secp256r1_sha256` (`0x0403`). Nothing else is offered
  or accepted. A receiver ignores the renegotiation marker `0x00ff` in a
  client's cipher suite list.
* ALPN `latchet-dev/1`. A client that offers only other names fails the
  handshake; one that offers none is closed after it.
* Mutual authentication: the gateway requests a client certificate and a session
  without one is closed.
* `close_notify` is the half-close of each direction. A TCP connection that ends
  without it is a truncated stream and MUST be treated as an error.
* The gateway sends `close_notify` whenever it ends a stream normally. When it
  refuses a certificate or a request, it also closes gracefully: the alert,
  then FIN, without a TCP reset.

This link is the only place Latchet uses ECDSA P-256, because the hardware and
TLS stacks of small devices support it and not Ed25519. Node identities,
sessions and every other channel stay Ed25519.

### 2.2 Keys and pinning

Each side presents one self-signed X.509 v3 DER certificate of at most 1024
bytes carrying an ECDSA P-256 SubjectPublicKeyInfo (`1.2.840.10045.2.1` with
`1.2.840.10045.3.1.7`, uncompressed point). As in [Identity and
credentials](identity.md) section 7, only the public key is used: subject,
issuer, serial number, validity and extensions MUST NOT influence identity or
authorization. The gateway's certificate MUST NOT carry critical extensions,
`keyUsage` or extended key usage, which common device stacks check. A receiver
requires byte-for-byte equality of the
SubjectPublicKeyInfo with the pinned key and verifies `CertificateVerify`.

* The device generates its P-256 key on first boot from its hardware random
  number generator and keeps it in protected storage (section 2.4). A device
  without protected storage SHOULD refuse to enroll.
* The gateway generates its P-256 device-link key once and keeps it in its state
  directory with owner-only permissions. For provisioning, its public key is the
  91-byte SubjectPublicKeyInfo DER, which the gateway prints in hex with its
  fingerprint (section 3).
* The device pins the gateway key. It SHOULD be provisioned with it when the
  firmware is flashed. A device that was not provisioned MUST store the key of
  the gateway after it has verified the gateway's `CertificateVerify` and before
  it sends its own certificate. The claim code (section 3) then covers a gateway
  key that was fixed before the device key was known. Such a device therefore
  remembers the first gateway it completes a handshake with; if the codes
  differ, the person resets the device. Clearing the stored gateway key MUST
  also delete the device key.
* The gateway pins the keys of approved devices. An unknown key is accepted only
  while claim mode is open (section 3) and only for a claim request.

A device presents the same key to the gateway every time; the SNI it sends, if
any, MUST NOT affect authentication.

### 2.3 Sessions and requests

One TLS session carries one stream. Every name in a request or an answer is
1 to 253 bytes of printable ASCII without spaces. There are no multiplexing frames: a device
that needs two streams opens two sessions. The gateway serves at most 2 sessions
of one device at a time. When a device opens a third, the gateway ends that
device's oldest session, without `close_notify` and with a reset of its stream
toward the peer, and serves the new one. A device that restarted is therefore
not held up by the sessions of its last run.

After the handshake the device sends one request, at most 258 bytes, within 10
seconds. All integers are big-endian.

| Byte | Field | Meaning |
|---|---|---|
| 0 | `version` | `1`; any other value closes the session |
| 1 | `kind` | `1` dial, `2` accept, `3` claim; any other value closes the session |

`dial` (`kind` 1) is followed by `port` u16, `len` u8 (`1..253`) and `len`
bytes of target: a node name, a name under the network suffix, or a service
name, as a peer would dial it. `port` is not zero. The
gateway opens a stream from the device's child node to that target and port and
answers with the status byte of [Peer sessions](session.md) section 3. After
`0x00` the session carries the stream's bytes both ways; any other status closes
the session. The status is `0x01` when the child's allow list does not admit the
port of a peer it sees. A peer that no rule relates to the child is not in its
network map, so it answers like an unknown name, `0x03`, as does a child node
that is still starting. A device SHOULD wait at least 30 seconds for the status
byte; the gateway answers or closes within that.

`accept` (`kind` 2) is followed by `port` u16, which MUST be one of the
device's published ports. The session then waits for one inbound stream to
that port. When a peer's stream arrives, the gateway sends `0x00`, `len` u8 and
`len` bytes of the peer's node name, and the session carries that stream. For a
port the device does not publish the gateway answers `0x02` and closes. A
waiting device sends nothing: data, or the end of its sending side, ends the
session. A peer stream that arrives while no accept session waits for its port
is reset at once. The gateway does not buffer it. The child node has answered
the peer's open with success by then, so the peer sees a stream that fails
without a byte.

`claim` (`kind` 3) has no fields. The gateway answers one byte and closes:
`0x00` approved, `0x01` pending, `0x03` refused because the pending list has
no room for this source address (section 6). These claim answers are not the stream status bytes. Section 3 defines
when each is sent. A claim that follows the device's previous one in less than
5 seconds is closed without an answer, as is one that arrives after claim mode
closed.

When the device sends `close_notify`, the gateway half-closes the stream; when
the peer half-closes the stream, the gateway sends `close_notify`. The stream is
over when both directions are closed. A device connection that ends without
`close_notify` resets the stream, and a stream the peer resets ends the device
connection without one. The device opens a new session for the next stream; a device that serves inbound streams keeps
one accept session open. A peer can leave a stream it opened idle, and that stream
holds one of the device's 2 sessions, so a device SHOULD end an inbound stream that
has carried nothing for a while, rather than have the gateway end its oldest
session.

TLS records the gateway sends carry at most 4096 bytes of plaintext, so the
device's receive buffer can stay small. Devices SHOULD send records of the
same size. The gateway accepts records up to the TLS 1.3 maximum.

### 2.4 Device requirements

The device link is plain TLS 1.3 over TCP, so any conforming TLS stack (for
example mbedTLS or wolfSSL) on any TCP/IP stack (for example lwIP, Zephyr's
or a vendor SDK's) can implement it. Nothing in it depends on one vendor's
chips, SDK or storage format. A device needs:

* a TLS 1.3 client with `TLS_AES_128_GCM_SHA256`, `x25519`, ECDSA P-256
  signatures, client certificates, and a hook that checks the peer's public key
  instead of a certificate chain;
* RAM for up to two TLS 1.3 sessions whose receive buffer holds one 4096-byte
  record plus TLS overhead, and flash for the TLS stack and this protocol;
* a hardware random number generator, or a cryptographically secure generator
  seeded from one, for the device key and the TLS handshakes;
* protected storage for the private key and the pinned gateway key: storage that
  keeps the key from being read or replaced without physical tampering, such
  as encrypted flash, a secure element, or a TrustZone-protected key store;
* a way to show the claim code to a person, such as a serial console or a
  display. A device without one MUST be provisioned with the gateway key
  (section 2.2); the person then matches it by the fingerprint of its own
  public key (section 3), for example from a label.

The ESP32 family with ESP-IDF is the first reference
platform; there, NVS with flash encryption is one form of protected storage.

## 3. Enrollment

1. The device boots without an approval and repeatedly opens a session and
   sends `claim`, at most once every 5 seconds.
2. A person opens claim mode on the gateway host, for at most 10 minutes. Opening
   it empties the pending list. Outside claim mode an unknown device key fails the handshake. An unknown key may send
   only a claim, and its session counts as a handshake in progress until the
   request has arrived.
3. In claim mode the gateway records the claim as pending: the device's public
   key, its source address and when it was first and last seen. It answers
   `0x01` (pending) and closes. A repeated claim from the same key refreshes
   the entry instead of adding one. A pending entry expires 10 minutes after
   the last claim. A claim on a session that was opened before its key was
   approved is answered `0x00` and is not listed.
4. Both sides compute the claim code: the first 80 bits of
   `SHA-256(device SPKI DER || gateway SPKI DER)` in RFC 4648 base32, upper case,
   shown as four groups of four characters (`ABCD-EFGH-JKLM-NPQR`). A person may
   type it with or without the dashes and in lower case. The device shows it on its
   console or display, the gateway lists it with the pending entry.
   The gateway also lists the device fingerprint, the first 80 bits of
   `SHA-256(device SPKI DER)` in the same form. A person may compare it, for
   example with a label, instead of the claim code only for a device that was
   provisioned with the gateway key and so cannot have pinned another gateway.
5. The person compares the codes and approves the entry on the gateway host,
   choosing the device's name, tags (inside the gateway's scope) and up to 4
   published ports. A code that differs means the device saw another gateway key;
   the person must not approve it.
6. On approval the gateway mints a persistent child token, generates the child's
   node key, starts the child with the chosen name, tags and published ports,
   and stores the device key with the child. Its next `claim` is answered
   `0x00`. A device that pinned the gateway key during enrollment keeps it from
   then on, and then sends `dial` and `accept` requests.

An approval whose child cannot join is undone, and the device claims again. The
gateway keeps the child's node key from the failed attempt and reuses it, so
one device never gets two child nodes. If the server had already admitted that
node, it keeps the name and tags of the first attempt.

Approval exists only on the gateway host. A device cannot approve itself, and
nothing reachable over the network can approve a device.

## 4. Revocation

* An administrator removes the device's child node (`latchet-server admin node
  remove NAME`, or the panel). The child's control session ends with
  `node_removed`; the gateway then deletes the child's node key and the device's
  pinned key and closes the device's sessions. The device's next handshake
  fails as an unknown key. Peers lose the child within the 5-second map
  enforcement deadline of [Peer sessions](session.md) section 8.
* Removing the gateway node removes all of its children and revokes their unused
  tokens.
* A person can forget a device on the gateway host. The gateway then stops the
  child, deletes the device's pinned key and the child's node key, and prints
  the administrator command that removes the child node; removing a node stays
  on the administrator's side.
* A device that generates a new key enrolls again as a new device.

The admission and the removal of every persistent child are entries in the
[Approval log](approvals.md).

## 5. Default deny at the gateway

* A device acts only as its own child node. The gateway checks each `dial` against
  the child's compiled allow list before it opens the stream, and the
  destination checks it again, as for any node.
* Inbound streams reach a device only on its published ports and only from
  peers its allow list admits.
* Devices never reach each other, the gateway node or the gateway host's own
  network except through the private network under policy. The gateway does not
  bridge or route between devices.
* The device listener is the only socket the gateway opens for devices. It binds
  to the configured local address and is never published into the network.

## 6. Limits

| Limit | Value |
|---|---|
| devices per gateway | 256 (the delegation's `max_children`, at most 256) |
| pending claims | 16, 4 per source address; see below |
| pending claim lifetime | 10 minutes after the last claim |
| claim mode | at most 10 minutes per opening |
| claim requests per device | 1 per 5 seconds |
| sessions per device | 2 |
| TLS handshakes in progress | 128 per gateway, 4 per source address; see below |
| TLS handshake timeout | 10 s |
| request size / deadline | 258 bytes / 10 s after the handshake |
| certificate size | 1024 bytes |
| plaintext per record the gateway sends | 4096 bytes |
| published ports per device | 4 |
| TCP keepalive | after 60 s idle, every 10 s, 3 probes |
| sent bytes without an acknowledgement (Linux) | 90 s, then the connection is dropped |

A source address that holds 4 pending claims gets `0x03` for another one. When
the list holds 16, a new claim replaces the oldest entry of the address that
holds the most entries. When every address in the list holds one, the new claim
is answered `0x03`.

A new connection is never refused for the number of handshakes in progress. It
ends another unfinished one instead: the oldest of its own source address when
that address is at its limit, otherwise, when the gateway is at its limit, one
chosen at random. The gateway chooses among addresses that are not the last
address an approved device connected from, as long as there is one. It keeps
that address in the device's record in its state directory, so it survives a
restart. It writes the address of one device at most once in 10 minutes.

The time limit for unacknowledged bytes also applies to a device that stops
reading for that long while the gateway has bytes for it.

## 7. Security considerations

The gateway holds every child's node key and sees device traffic in plaintext
between the device link and the child's session. See [Threat
model](../threat-model.md) section 6.4 for what a compromised gateway can and
cannot do.
