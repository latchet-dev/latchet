# Error codes

Every recoverable error carries a stable code string, a summary message, and an
actionable hint, so callers can branch on `code` without parsing prose.

## 1. Format

A code string is 3 to 40 ASCII characters from `a-z` and `_`, never starting or
ending with `_`. Codes are part of the wire protocol:

* a code is never renamed, reused, or removed; new codes are only added;
* a reader receiving an unknown code maps it to `unknown` while preserving the
  peer's `message` and `hint` verbatim;
* every code defines a default non-empty `message` and `hint` used when a peer
  omits `hint`.

Wire JSON error object:

~~~
{"code": "<code>", "message": "<what happened>", "hint": "<what to do>"}
~~~

* `message` is one English sentence in the past or present tense describing what
  happened.
* `hint` is one English sentence stating an actionable next step.
* Both are at most 512 bytes and MUST NOT contain private keys, join keys, or relay tickets.

Numeric wire codes in relay `AUTH_ERR` frames ([Relay](relay.md) section 8),
QUIC stream status bytes ([Peer sessions (QUIC)](session.md) section 3), and QUIC
application close codes ([Peer sessions (QUIC)](session.md) section 7) map to these string
codes in section 3.

## 2. The table

"Surface" indicates where a code originates: **S** control server, **C** node
or client, **R** relay error mapping, **A** administration service.

### 2.1 Protocol and request errors

| Code | What happened | Hint | Surface |
|---|---|---|---|
| `invalid_request` | The request was not valid. | Check that the client and server speak the same protocol version and retry. | S C |
| `invalid_params` | A request parameter is missing or invalid. | Check the request fields against the protocol reference and retry. | S |
| `unknown_method` | The requested method does not exist. | Update the client or the server so both support the same methods. | S |
| `unauthorized` | This key is not allowed to perform that operation. | Register this node with a valid join key, or issue administration calls on the control host. | S |
| `forbidden` | The network does not allow that operation for this node. | Ask an administrator to extend the network policy for this node. | S C |
| `not_found` | The requested object was not found. | Check the name or id and retry. | S A |
| `name_taken` | That name is already used by another node in a locked network, or all numbered suffixes are taken. | Pick another name that is not in use. | S |
| `node_key_in_use` | This node key already belongs to another network. | Remove this node from that network, or delete state.json and node.key from its state directory and join again with a new join key. | S |
| `version_unsupported` | The two sides speak different protocol versions. | Upgrade the side that runs the older release so both run the same release. | S C |
| `frame_too_large` | A frame exceeded the maximum frame size. | Reduce the size of the payload to stay within the protocol limit. | S C |
| `rate_limited` | Too many requests were sent. | Wait a moment and retry; the client backs off automatically. | S |
| `resource_limit` | A configured resource limit was reached. | Free unused resources, send smaller batches, or raise the configured limit. | S C |
| `internal` | The server hit an internal error. | Retry once; if it persists, inspect server diagnostics for the same code. | S |

### 2.2 Identity and registration errors

| Code | What happened | Hint | Surface |
|---|---|---|---|
| `join_secret_required` | This node needs a join key to register. | Obtain a valid join key from the network administrator and pass it on registration. | S C |
| `join_secret_invalid` | The join key is not valid. | Verify the join key is complete and unmodified, then retry. | S |
| `join_secret_expired` | The join key has expired. | Ask an administrator for a new join key. | S |
| `join_secret_revoked` | The join key was revoked. | Ask an administrator for a new join key. | S |
| `join_secret_exhausted` | The join key has no uses left. | Ask an administrator for a new join key. | S |
| `node_expired` | This node has expired. | Join again with a fresh join key. | S |
| `node_removed` | This node was removed from the network. | Ask an administrator to re-admit the node, then join with a fresh join key. | S |
| `node_limit` | This network has reached its node limit. | Remove nodes you no longer use, or ask the network's operator to raise the limit. | S |
| `invalid_join_token` | The join key is not valid. | Supply the full join key with its `latchet1.` or `latchet1_` prefix intact. | C |
| `server_key_changed` | The server presented a key this node does not trust after key rotation. | Obtain a new join key carrying the current server key and rejoin. | C |
| `discovery_unreachable` | The discovery document for the short join key could not be downloaded. | Check that the domain serves `/.well-known/latchet-join` over HTTPS, or use a full join key. | C |
| `discovery_too_large` | The discovery document or its headers exceed the size limit. | Serve only the signed discovery document at `/.well-known/latchet-join`. | C |
| `discovery_invalid` | The discovery document is not valid HTTP or JSON. | Serve the signed discovery document unmodified without chunked transfer encoding. | C |
| `discovery_key_mismatch` | The discovery document names a server key that does not match the join key. | Check the domain and obtain a fresh short join key if the server key rotated. | C |
| `discovery_signature_invalid` | The discovery document signature failed verification. | Serve the unmodified discovery document signed by the matching server key. | C |
| `invalid_name` | The name does not follow the naming rules. | Use 1 to 63 lowercase letters, digits, or hyphens with no leading or trailing hyphen. | C S |
| `permission_denied` | The operation is not permitted on the local system. | Check filesystem ownership and permissions on the state directory. | C A |
| `state_corrupt` | Saved local state is unreadable or inconsistent. | Restore local state from backup or rejoin with a fresh join key. | C |
| `state_old` | Saved node state was written by an older release of Latchet, which this one cannot read. | Remove this node in the panel or with `latchet-server admin node remove`, move the state directory away, then join again with `latchet login` or a new join key. | C |
| `delegation_denied` | This node may not mint join keys. | Obtain a delegable join key or create join keys on the administration side. | S C |
| `delegation_tag_denied` | The requested tags are outside the delegation scope. | Have the orchestrator request a non-empty subset of the tags permitted by the parent delegation scope. | S |
| `delegation_ttl_denied` | The requested lifetime exceeds the delegation limit. | Request a lifetime within the maximum allowed by the parent delegation scope. | S |
| `delegation_limit` | This node already holds the maximum number of child nodes. | Wait for a child node to expire or raise the delegation child limit. | S |

### 2.3 Access, path and relay errors

| Code | What happened | Hint | Surface |
|---|---|---|---|
| `policy_denied` | The policy does not allow this access. | Run `latchet request <node>:<port> --reason "..."` to ask an administrator for access, or allow this access in policy. | C R |
| `ambiguous_route` | More than one route reaches this destination. | Select a specific router explicitly or narrow overlapping route targets. | C |
| `port_not_published` | The destination does not publish that port. | Publish that port on the destination node and retry. | C |
| `service_unavailable` | The destination publishes that port, but its local service is unreachable. | Start the local service behind the published port and retry. | C |
| `peer_unreachable` | The peer could not be reached. | Check that the peer is online and a relay is reachable, then retry. | C R |
| `peer_paused` | The peer is paused. | Wait for the peer to resume before dialling again. | C |
| `unsupported` | That operation is not implemented or allowed on this endpoint. | Use a supported operation or upgrade the endpoints. | C R S |
| `relay_unavailable` | No relay is reachable. | Check relay connectivity and UDP reachability, then retry. | C R |
| `relay_auth_failed` | The relay rejected authentication. | Refresh the network map to obtain a current ticket and retry. | C R |
| `ticket_invalid` | The relay ticket is invalid. | Refresh the network map or verify the relay trusts the server public key. | R |
| `ticket_expired` | The relay ticket has expired. | Refresh the network map and re-authenticate with the relay. | R |
| `control_unavailable` | The control plane is unreachable. | Check the server endpoint address and outbound TCP connectivity. | C |
| `tls_invalid` | The peer certificate does not match the expected public key. | Verify the pinned server, peer, or relay key against the network identity. | C |
| `address_invalid` | A reported node address is not usable. | Provide a valid unicast endpoint with a non-zero port. | C S |
| `service_invalid` | A published service is malformed or duplicated. | Publish distinct TCP or UDP ports in `1..65535` without duplicates. | C S |
| `timeout` | The operation timed out. | Check connectivity and retry with a suitable deadline. | C |
| `cancelled` | The operation was cancelled. | Retry the operation if still needed. | C |

### 2.4 Policy, ingress and administration errors

| Code | What happened | Hint | Surface |
|---|---|---|---|
| `invalid_policy` | The policy document is invalid. | Correct the reported rule, route, selector, or port and resubmit. | A |
| `policy_test_failed` | A policy self test failed. | Review the failed case and correct the draft rules. | A |
| `invalid_endpoint` | A public endpoint declaration is invalid. | Check the gateway, target, port, and CIDR list. | S A |
| `endpoint_conflict` | A public ingress conflicts with another ingress or gateway port. | Choose a distinct ingress name, gateway, or listen port. | A |
| `policy_modified` | The active policy document failed its stored integrity check. | Restore a verified policy proposal; the stored policy must only change via apply. | A |
| `confirmation_required` | Applying a proposal requires explicit human confirmation. | Confirm review of the proposal digest before applying. | A |
| `audit_log_invalid` | An approval log stream, entry, or checkpoint failed verification. | Verify the log stream and checkpoint against the trusted log public key. | C A |
| `audit_inconsistent` | An earlier checkpoint is not a prefix of this approval log. | Verify against an earlier checkpoint from the same log and network. | C |
| `cross_org_missing` | No valid cross-organization authorization covers this access. | Sign and provision an authorization covering this node, target, and port. | C |
| `cross_org_invalid` | A cross-organization authorization or revocation failed verification. | Verify the pinned public keys and canonical signature bytes. | C A |
| `cross_org_expired` | The cross-organization authorization has expired. | Issue a newly signed authorization with a valid time window. | C |
| `cross_org_revoked` | A cross-organization authorization or subject was revoked. | Issue a newly signed authorization after resolving the revocation. | C |
| `netmap_invalid` | The network map failed validation. | Report the rejected map to the network administrator; the previous valid map stays active. | C |
| `netmap_too_large` | The network map exceeds the reassembly limit. | Tighten policy to reduce map size. | S C |
| `invalid_argument` | A supplied argument was rejected. | Supply valid arguments matching the interface requirements. | C A |
| `not_running` | The local node service is not running. | Start the node service before issuing requests to it. | C A |
| `already_running` | A node service is already running for this state. | Use the running service or stop it before starting a new instance. | C A |
| `io_error` | A local file or socket operation failed. | Verify path existence, free space, and permissions. | C A |
| `unknown` | The peer reported an unrecognized error code. | Upgrade the receiver to recognize the new error code. | C |

## 3. Mapping from numeric codes

### 3.1 Relay `AUTH_ERR` codes

| Numeric code | Error code |
|---|---|
| `0x01` bad cookie | `relay_auth_failed` |
| `0x02` ticket invalid | `ticket_invalid` |
| `0x03` ticket expired | `ticket_expired` |
| `0x04` node mismatch | `ticket_invalid` |
| `0x05` node signature invalid | `relay_auth_failed` |
| `0x06` rate limited | `rate_limited` |
| `0x07` relay internal | `internal` |
| any other value | `internal` |

### 3.2 Session stream status bytes

| Status byte | Error code |
|---|---|
| `0` success | none |
| `1` policy denied | `policy_denied` |
| `2` port not published | `port_not_published` |
| `3` target unreachable | `peer_unreachable` |
| `4` unsupported | `unsupported` |
| `5` to `255` | `unsupported` |

### 3.3 QUIC application close codes

| Close code | Meaning | Error code reported to the caller |
|---|---|---|
| `0x01` | peer unknown: not in the receiver's network map | `peer_unreachable` |
| `0x02` | duplicate connection, the other one was kept | `cancelled` |
| `0x03` | protocol violation by the peer | `invalid_request` |
| `0x04` | too many streams | `resource_limit` |
| `0x05` | certificate identity mismatch | `tls_invalid` |

## 4. Rules for implementations

* Retry logic MUST derive decisions from `code`, never from message text:
  `rate_limited`, `internal`, `timeout`, `control_unavailable`, and
  `relay_unavailable` are retryable; `join_secret_*`, `node_*`,
  `version_unsupported`, `invalid_*`, `policy_*`, `unauthorized`, `forbidden`,
  `not_found`, and `confirmation_required` are permanent until the caller
  changes input or state.
* Clients MUST NOT substitute a different `code` when relaying a server error,
  and servers MUST NOT include private keys, join keys, or relay tickets in
  `message` or `hint`.
