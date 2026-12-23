<!-- Generated from the agent kit and the protocol specification. Do not edit this copy; edit the source. -->
<!-- Generated from docs/spec/errors.md. Do not edit directly. -->
# Handling errors

Branch on the stable `code`, not on `message` prose. Use `hint` to help the
operator recover, and never log credentials when reporting a failure. Follow
[Guardrails](guardrails.md) when an access is denied.

For step-by-step diagnosis by code, see [troubleshooting](../troubleshooting.md);
for wire encoding and numeric mappings, see [Error codes](../spec/errors.md).

## Protocol and request errors

| Code | Meaning | Action |
|---|---|---|
| `invalid_request` | The request was not valid. | Check that the client and server speak the same protocol version and retry. |
| `invalid_params` | A request parameter is missing or invalid. | Check the request fields against the protocol reference and retry. |
| `unknown_method` | The requested method does not exist. | Update the client or the server so both support the same methods. |
| `unauthorized` | This key is not allowed to perform that operation. | Register this node with a valid join key, or issue administration calls on the control host. |
| `forbidden` | The network does not allow that operation for this node. | Ask an administrator to extend the network policy for this node. |
| `not_found` | The requested object was not found. | Check the name or id and retry. |
| `name_taken` | That name is already used by another node in a locked network, or all numbered suffixes are taken. | Pick another name that is not in use. |
| `node_key_in_use` | This node key already belongs to another network. | Remove this node from that network, or delete state.json and node.key from its state directory and join again with a new join key. |
| `version_unsupported` | The two sides speak different protocol versions. | Upgrade the side that runs the older release so both run the same release. |
| `frame_too_large` | A frame exceeded the maximum frame size. | Reduce the size of the payload to stay within the protocol limit. |
| `rate_limited` | Too many requests were sent. | Wait a moment and retry; the client backs off automatically. |
| `resource_limit` | A configured resource limit was reached. | Free unused resources, send smaller batches, or raise the configured limit. |
| `internal` | The server hit an internal error. | Retry once; if it persists, inspect server diagnostics for the same code. |

## Identity and registration errors

| Code | Meaning | Action |
|---|---|---|
| `join_secret_required` | This node needs a join key to register. | Obtain a valid join key from the network administrator and pass it on registration. |
| `join_secret_invalid` | The join key is not valid. | Verify the join key is complete and unmodified, then retry. |
| `join_secret_expired` | The join key has expired. | Ask an administrator for a new join key. |
| `join_secret_revoked` | The join key was revoked. | Ask an administrator for a new join key. |
| `join_secret_exhausted` | The join key has no uses left. | Ask an administrator for a new join key. |
| `node_expired` | This node has expired. | Join again with a fresh join key. |
| `node_removed` | This node was removed from the network. | Ask an administrator to re-admit the node, then join with a fresh join key. |
| `node_limit` | This network has reached its node limit. | Remove nodes you no longer use, or ask the network's operator to raise the limit. |
| `invalid_join_token` | The join key is not valid. | Supply the full join key with its `latchet1.` or `latchet1_` prefix intact. |
| `server_key_changed` | The server presented a key this node does not trust after key rotation. | Obtain a new join key carrying the current server key and rejoin. |
| `discovery_unreachable` | The discovery document for the short join key could not be downloaded. | Check that the domain serves `/.well-known/latchet-join` over HTTPS, or use a full join key. |
| `discovery_too_large` | The discovery document or its headers exceed the size limit. | Serve only the signed discovery document at `/.well-known/latchet-join`. |
| `discovery_invalid` | The discovery document is not valid HTTP or JSON. | Serve the signed discovery document unmodified without chunked transfer encoding. |
| `discovery_key_mismatch` | The discovery document names a server key that does not match the join key. | Check the domain and obtain a fresh short join key if the server key rotated. |
| `discovery_signature_invalid` | The discovery document signature failed verification. | Serve the unmodified discovery document signed by the matching server key. |
| `invalid_name` | The name does not follow the naming rules. | Use 1 to 63 lowercase letters, digits, or hyphens with no leading or trailing hyphen. |
| `permission_denied` | The operation is not permitted on the local system. | Check filesystem ownership and permissions on the state directory. |
| `state_corrupt` | Saved local state is unreadable or inconsistent. | Restore local state from backup or rejoin with a fresh join key. |
| `state_old` | Saved node state was written by an older release of Latchet, which this one cannot read. | Remove this node in the panel or with `latchet-server admin node remove`, move the state directory away, then join again with `latchet login` or a new join key. |
| `delegation_denied` | This node may not mint join keys. | Obtain a delegable join key or create join keys on the administration side. |
| `delegation_tag_denied` | The requested tags are outside the delegation scope. | Have the orchestrator request a non-empty subset of the tags permitted by the parent delegation scope. |
| `delegation_ttl_denied` | The requested lifetime exceeds the delegation limit. | Request a lifetime within the maximum allowed by the parent delegation scope. |
| `delegation_limit` | This node already holds the maximum number of child nodes. | Wait for a child node to expire or raise the delegation child limit. |

## Access, path and relay errors

| Code | Meaning | Action |
|---|---|---|
| `policy_denied` | The policy does not allow this access. | Run `latchet request <node>:<port> --reason "..."` to ask an administrator for access, or allow this access in policy. |
| `ambiguous_route` | More than one route reaches this destination. | Select a specific router explicitly or narrow overlapping route targets. |
| `port_not_published` | The destination does not publish that port. | Publish that port on the destination node and retry. |
| `service_unavailable` | The destination publishes that port, but its local service is unreachable. | Start the local service behind the published port and retry. |
| `peer_unreachable` | The peer could not be reached. | Check that the peer is online and a relay is reachable, then retry. |
| `peer_paused` | The peer is paused. | Wait for the peer to resume before dialling again. |
| `unsupported` | That operation is not implemented or allowed on this endpoint. | Use a supported operation or upgrade the endpoints. |
| `relay_unavailable` | No relay is reachable. | Check relay connectivity and UDP reachability, then retry. |
| `relay_auth_failed` | The relay rejected authentication. | Refresh the network map to obtain a current ticket and retry. |
| `ticket_invalid` | The relay ticket is invalid. | Refresh the network map or verify the relay trusts the server public key. |
| `ticket_expired` | The relay ticket has expired. | Refresh the network map and re-authenticate with the relay. |
| `control_unavailable` | The control plane is unreachable. | Check the server endpoint address and outbound TCP connectivity. |
| `tls_invalid` | The peer certificate does not match the expected public key. | Verify the pinned server, peer, or relay key against the network identity. |
| `address_invalid` | A reported node address is not usable. | Provide a valid unicast endpoint with a non-zero port. |
| `service_invalid` | A published service is malformed or duplicated. | Publish distinct TCP or UDP ports in `1..65535` without duplicates. |
| `timeout` | The operation timed out. | Check connectivity and retry with a suitable deadline. |
| `cancelled` | The operation was cancelled. | Retry the operation if still needed. |

## Policy, ingress and administration errors

| Code | Meaning | Action |
|---|---|---|
| `invalid_policy` | The policy document is invalid. | Correct the reported rule, route, selector, or port and resubmit. |
| `policy_test_failed` | A policy self test failed. | Review the failed case and correct the draft rules. |
| `invalid_endpoint` | A public endpoint declaration is invalid. | Check the gateway, target, port, and CIDR list. |
| `endpoint_conflict` | A public ingress conflicts with another ingress or gateway port. | Choose a distinct ingress name, gateway, or listen port. |
| `policy_modified` | The active policy document failed its stored integrity check. | Restore a verified policy proposal; the stored policy must only change via apply. |
| `confirmation_required` | Applying a proposal requires explicit human confirmation. | Confirm review of the proposal digest before applying. |
| `audit_log_invalid` | An approval log stream, entry, or checkpoint failed verification. | Verify the log stream and checkpoint against the trusted log public key. |
| `audit_inconsistent` | An earlier checkpoint is not a prefix of this approval log. | Verify against an earlier checkpoint from the same log and network. |
| `cross_org_missing` | No valid cross-organization authorization covers this access. | Sign and provision an authorization covering this node, target, and port. |
| `cross_org_invalid` | A cross-organization authorization or revocation failed verification. | Verify the pinned public keys and canonical signature bytes. |
| `cross_org_expired` | The cross-organization authorization has expired. | Issue a newly signed authorization with a valid time window. |
| `cross_org_revoked` | A cross-organization authorization or subject was revoked. | Issue a newly signed authorization after resolving the revocation. |
| `netmap_invalid` | The network map failed validation. | Report the rejected map to the network administrator; the previous valid map stays active. |
| `netmap_too_large` | The network map exceeds the reassembly limit. | Tighten policy to reduce map size. |
| `invalid_argument` | A supplied argument was rejected. | Supply valid arguments matching the interface requirements. |
| `not_running` | The local node service is not running. | Start the node service before issuing requests to it. |
| `already_running` | A node service is already running for this state. | Use the running service or stop it before starting a new instance. |
| `io_error` | A local file or socket operation failed. | Verify path existence, free space, and permissions. |
| `unknown` | The peer reported an unrecognized error code. | Upgrade the receiver to recognize the new error code. |
