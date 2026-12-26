# Protocol version

Every node, control plane and relay speaks exactly one wire protocol version.
This document is version **2**. Two sides of different versions do not talk to
each other: the control plane rejects the node at `register` with an error that
says which side to upgrade to which release.

The key words MUST, MUST NOT, REQUIRED, SHOULD, SHOULD NOT, MAY and OPTIONAL are
to be interpreted as described in RFC 2119.

## 1. Transport negotiation

| Transport | ALPN | Without it |
|---|---|---|
| Control channel ([Control channel](control.md)) | `latchet-ctl/1` | The server closes the connection after the TLS handshake; the node fails with `version_unsupported` |
| Relay TCP fallback ([Relay](relay.md)) | `latchet-relay/1` | The relay closes the connection after the TLS handshake |
| Peer session ([Peer sessions (QUIC)](session.md)) | `latchet/1` | The handshake fails |

Rules:

* Each side offers exactly the ALPN of its transport. A client that offers only
  other names is rejected by TLS.
* TLS completes when a client offers no ALPN at all. The server then closes the
  connection without sending a frame.
* A client whose server selected no ALPN also closes the connection without
  sending a frame.
* The ALPN of the control channel (`latchet-ctl/1`) identifies the framing, not
  the protocol version, and stays the same in every protocol version: the
  version is checked in `register` (section 2).
* A later major version that changes the wire format of the peer session or of
  the relay TCP fallback may offer a new ALPN name (`latchet/2`,
  `latchet-relay/2`) next to the old one, so the two sides settle the format in
  the TLS handshake. A node that only speaks the older format keeps offering the
  old names and is served in the older format. The UDP relay has no ALPN: a
  change to its format is a new message type number, and a relay drops the types
  it does not know.

## 2. Version check

The control plane checks the version in `register`, the first request on every
control connection ([Control channel](control.md) section 5):

* `register.params.protocol` carries the client's version.
* The server reads `protocol` and `version` before it applies the strict
  parameter schema, because a client of another version may send members this
  version does not know.
* Unless `protocol` equals the server's version, the server answers
  `version_unsupported` and closes the connection.
* `message` names both releases and their protocol versions. The control
  plane's release carries its build (`Latchet 0.2.0 (build 1a2b3c4d,
  protocol 2)`) so that two builds of one version can be told apart. `hint`
  names the side to upgrade, the release to upgrade it to, and where the steps
  are; for a node it also gives the install command:

| Situation | `hint` |
|---|---|
| The node's version is higher | `The control plane needs Latchet <node release> to work with this node. If you run the control plane yourself, see <docs>/operator/server for the steps.` |
| The node's version is lower, or `protocol` is missing or not an integer | `Upgrade this node to Latchet <server release>, the release the control plane runs. See <docs>/operator/install for the steps, or run: curl -fsSL <download> \| sh -s -- --version <server release>` |

`<docs>` and `<download>` are the documentation and download sites the control
plane is configured with (public ones by default), so a self-hosted control plane
sends its nodes to its own sites.

The node's `version` string is repeated only when it is 1 to 64 printable ASCII
characters (`0x21..0x7E`); otherwise the message says `an unknown Latchet
release`.

How long a hosted service keeps supporting an older version is on [What is
stable](../stability.md). A node on a version that is about to be dropped learns
it ahead of time from the `notice` in the `register` result ([Control
channel](control.md) section 6.1).

The following stay the same in every protocol version, so that two sides of
different versions always reach this answer: TLS 1.3 with the control channel's ALPN of section 1,
the frame format, the request and error response envelopes ([Control
channel](control.md) sections 2 and 3), the `register` method name, its
`protocol` and `version` members, and the `version_unsupported` code.

## 3. Relays and peers

Relays and peers do not exchange a protocol version. A relay serves the nodes
of the network whose control plane issued their tickets, and every node in a
network passed the same control plane's version check, so the nodes of one
network speak one version. Operators upgrade the relays of a network together
with its control plane.

## 4. Optional content

The wire protocol has no capability negotiation. Every member and method in
this specification is part of version 2. Members marked optional are omitted
when they have no value (for example `names` when no custom name is visible to
the receiver), not because the receiver might not understand them.

Additive client-to-server methods and server push events added within version 2
(see `request_access`, `list_access_requests`, and `access_request_update` in
[Control channel](control.md) section 7.5, `accept_route_standby` in [Control
channel](control.md) section 6.14, `accept_shared_peers` in [Control
channel](control.md) section 6.15, `revoke_child_key` in [Control
channel](control.md) section 6.16, and `set_peer_relay`, `report_paths`, `peer_relay_wake`, `peer_relays`,
and `peer_relay_punch` in [Peer relay](peer-relay.md) section 5 and section 11)
degrade without breaking the connection: an older server answers an unknown
method with `unknown_method` and keeps the connection open, and an older node
ignores an unknown event name.

Members added within version 2 that an older node would reject are sent only to
a node that declared it understands them: `standby` after
`accept_route_standby`, and `shared` and the ticket claim `xn` after
`accept_shared_peers`. An older relay rejects a ticket with `xn`, so the control
plane issues one only when every relay in that node's map supports it
([Sharing a node](sharing.md) section 6).
