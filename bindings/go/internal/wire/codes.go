package wire

// The codes, default messages and hints of the protocol. Every implementation
// answers with the same text, so the shared test vectors compare this table.
const (
	CodeInvalidRequest            = "invalid_request"
	CodeInvalidParams             = "invalid_params"
	CodeUnknownMethod             = "unknown_method"
	CodeUnauthorized              = "unauthorized"
	CodeForbidden                 = "forbidden"
	CodeNotFound                  = "not_found"
	CodeAmbiguousRoute            = "ambiguous_route"
	CodeNameTaken                 = "name_taken"
	CodeNodeKeyInUse              = "node_key_in_use"
	CodeJoinSecretRequired        = "join_secret_required"
	CodeJoinSecretInvalid         = "join_secret_invalid"
	CodeJoinSecretExpired         = "join_secret_expired"
	CodeJoinSecretRevoked         = "join_secret_revoked"
	CodeJoinSecretExhausted       = "join_secret_exhausted"
	CodeNodeExpired               = "node_expired"
	CodeNodeRemoved               = "node_removed"
	CodeNodeLimit                 = "node_limit"
	CodeVersionUnsupported        = "version_unsupported"
	CodeFrameTooLarge             = "frame_too_large"
	CodeRateLimited               = "rate_limited"
	CodeInternal                  = "internal"
	CodePolicyDenied              = "policy_denied"
	CodePortNotPublished          = "port_not_published"
	CodeServiceUnavailable        = "service_unavailable"
	CodePeerPaused                = "peer_paused"
	CodePeerUnreachable           = "peer_unreachable"
	CodeUnsupported               = "unsupported"
	CodeRelayUnavailable          = "relay_unavailable"
	CodeRelayAuthFailed           = "relay_auth_failed"
	CodeTicketInvalid             = "ticket_invalid"
	CodeTicketExpired             = "ticket_expired"
	CodeControlUnavailable        = "control_unavailable"
	CodeTlsInvalid                = "tls_invalid"
	CodeTimeout                   = "timeout"
	CodeCancelled                 = "cancelled"
	CodeInvalidJoinToken          = "invalid_join_token"
	CodeServerKeyChanged          = "server_key_changed"
	CodeDiscoveryUnreachable      = "discovery_unreachable"
	CodeDiscoveryTooLarge         = "discovery_too_large"
	CodeDiscoveryInvalid          = "discovery_invalid"
	CodeDiscoveryKeyMismatch      = "discovery_key_mismatch"
	CodeDiscoverySignatureInvalid = "discovery_signature_invalid"
	CodeInvalidName               = "invalid_name"
	CodeInvalidPolicy             = "invalid_policy"
	CodePolicyTestFailed          = "policy_test_failed"
	CodeInvalidEndpoint           = "invalid_endpoint"
	CodeInvalidArgument           = "invalid_argument"
	CodeStateCorrupt              = "state_corrupt"
	CodeStateOld                  = "state_old"
	CodePermissionDenied          = "permission_denied"
	CodeIoError                   = "io_error"
	CodeNotRunning                = "not_running"
	CodeAlreadyRunning            = "already_running"
	CodeResourceLimit             = "resource_limit"
	CodeAddressInvalid            = "address_invalid"
	CodeServiceInvalid            = "service_invalid"
	CodeNetmapInvalid             = "netmap_invalid"
	CodeNetmapTooLarge            = "netmap_too_large"
	CodePolicyModified            = "policy_modified"
	CodeConfirmationRequired      = "confirmation_required"
	CodeEndpointConflict          = "endpoint_conflict"
	CodeUnknown                   = "unknown"
	CodeDelegationDenied          = "delegation_denied"
	CodeDelegationTagDenied       = "delegation_tag_denied"
	CodeDelegationTtlDenied       = "delegation_ttl_denied"
	CodeDelegationLimit           = "delegation_limit"
	CodeAuditLogInvalid           = "audit_log_invalid"
	CodeAuditInconsistent         = "audit_inconsistent"
)

var defaults = map[string]struct{ message, hint string }{
	CodeInvalidRequest: {
		"The request was not valid.",
		"Check that the client and server speak the same protocol version and retry.",
	},
	CodeInvalidParams: {
		"A request parameter is missing or invalid.",
		"Check the request fields against the protocol reference and retry.",
	},
	CodeUnknownMethod: {
		"The requested method does not exist.",
		"Update the client or the server so both support the same methods.",
	},
	CodeUnauthorized: {
		"This key is not allowed to perform that operation.",
		"Register this node with a valid join key, or run the command on the admin side.",
	},
	CodeForbidden: {
		"The network does not allow that operation for this node.",
		"Ask an administrator to extend the network policy for this node.",
	},
	CodeNotFound: {
		"The requested object was not found.",
		"Check the name or id and try again.",
	},
	CodeAmbiguousRoute: {
		"More than one route reaches this destination.",
		"Choose a router explicitly with dial_via or dial_udp_via, or ask an administrator to adjust the routes.",
	},
	CodeNameTaken: {
		"That name is already used by another node.",
		"Pick another name that is not in use.",
	},
	CodeNodeKeyInUse: {
		"This node key already belongs to another network.",
		"Remove this node from that network, or delete state.json and node.key from its state directory and join again with a new join key.",
	},
	CodeJoinSecretRequired: {
		"This node needs a join key to register.",
		"Run latchet login to sign in with your account, or ask an administrator for a join key and set LATCHET_JOIN.",
	},
	CodeJoinSecretInvalid: {
		"The join key is not valid.",
		"Copy the join key again; it may be mistyped or truncated.",
	},
	CodeJoinSecretExpired: {
		"The join key has expired.",
		"Ask an administrator for a new join key.",
	},
	CodeJoinSecretRevoked: {
		"The join key was revoked.",
		"Ask an administrator for a new join key.",
	},
	CodeJoinSecretExhausted: {
		"The join key has no uses left.",
		"Ask an administrator for a new join key.",
	},
	CodeNodeExpired: {
		"This node has expired.",
		"Join again with a fresh join key.",
	},
	CodeNodeRemoved: {
		"This node was removed from the network.",
		"Ask an administrator to add the node back, then join again with a fresh join key.",
	},
	CodeNodeLimit: {
		"This network has reached its node limit.",
		"Remove nodes you no longer use, or ask the network's operator to raise the limit.",
	},
	CodeVersionUnsupported: {
		"The two sides speak different protocol versions.",
		"Upgrade the side that runs the older release so both run the same release.",
	},
	CodeFrameTooLarge: {
		"A frame exceeded the maximum frame size.",
		"Reduce the size of the request; the limit is documented in the protocol reference.",
	},
	CodeRateLimited: {
		"Too many requests were sent.",
		"Wait a moment and retry; the client backs off automatically.",
	},
	CodeInternal: {
		"The server hit an internal error.",
		"Retry once; if it keeps failing, check the server log for the same code.",
	},
	CodePolicyDenied: {
		"The policy does not allow this access.",
		"Run `latchet request <node>:<port> --reason \"...\"` to ask an administrator for access, or allow this access in policy.",
	},
	CodePortNotPublished: {
		"The destination does not publish that port.",
		"Ask the destination node to publish that port, then retry.",
	},
	CodeServiceUnavailable: {
		"The destination publishes that port, but its local service is not reachable.",
		"Ask the operator of the destination node to start the local service behind that port, then retry.",
	},
	CodePeerPaused: {
		"The peer is paused.",
		"Wait for the peer to resume, or wake it before dialling again.",
	},
	CodePeerUnreachable: {
		"The peer could not be reached.",
		"Check that the peer is online and that a relay is configured, then retry.",
	},
	CodeUnsupported: {
		"That operation is not supported.",
		"Read the error message for which operation failed, or upgrade both sides.",
	},
	CodeRelayUnavailable: {
		"No relay is reachable.",
		"Check the relay address and the local UDP path, then retry.",
	},
	CodeRelayAuthFailed: {
		"The relay rejected the authentication.",
		"Refresh the network map so the relay ticket is current, then retry.",
	},
	CodeTicketInvalid: {
		"The relay ticket is not valid.",
		"Refresh the network map; if the error persists, check that the server keys match.",
	},
	CodeTicketExpired: {
		"The relay ticket has expired.",
		"Refresh the network map and reconnect to the relay.",
	},
	CodeControlUnavailable: {
		"The control plane is unreachable.",
		"Check the server address in the join key and that the local network allows outbound TCP.",
	},
	CodeTlsInvalid: {
		"The peer certificate does not match the expected key.",
		"Use the join key issued for this network; the server key does not match.",
	},
	CodeTimeout: {
		"The operation timed out.",
		"Check connectivity and retry; increase the deadline only if the network is slow.",
	},
	CodeCancelled: {
		"The operation was cancelled.",
		"Run the operation again.",
	},
	CodeInvalidJoinToken: {
		"The join key is not valid.",
		"Copy the whole join key, including its latchet1. or latchet1_ prefix, and try again.",
	},
	CodeServerKeyChanged: {
		"The server key does not match this node's pinned key.",
		"Try another network, as this one may inspect connections. If the server was set up again, use a new join key.",
	},
	CodeDiscoveryUnreachable: {
		"Could not download the discovery document for the short join key.",
		"Check that the domain in the join key serves /.well-known/latchet-join over HTTPS from this host, or use the full join key.",
	},
	CodeDiscoveryTooLarge: {
		"The discovery document or its headers exceed the size limit.",
		"Publish only the document the server printed at /.well-known/latchet-join, without extra content.",
	},
	CodeDiscoveryInvalid: {
		"The discovery document is invalid.",
		"Publish the document exactly as the server printed it, served as a plain file without chunked encoding.",
	},
	CodeDiscoveryKeyMismatch: {
		"The discovery document server key does not match the join key.",
		"Check the domain in the join key; if the server key was rotated, ask the administrator for a new join key.",
	},
	CodeDiscoverySignatureInvalid: {
		"The discovery document signature failed verification.",
		"Publish the document exactly as the server printed it; if it is unchanged, it was altered at the host or in transit.",
	},
	CodeInvalidName: {
		"The name does not follow the naming rules.",
		"Use lowercase letters, digits and hyphens, up to 63 characters, and do not start or end with a hyphen.",
	},
	CodeInvalidPolicy: {
		"The policy document is not valid.",
		"Fix the reported rule, selector or port and regenerate the proposal.",
	},
	CodePolicyTestFailed: {
		"A policy self test failed.",
		"Fix the rules so the failing test expectation holds, then regenerate the proposal.",
	},
	CodeInvalidEndpoint: {
		"The public endpoint declaration is not valid.",
		"Check the gateway, target, protocol, port and CIDR list, then regenerate the proposal.",
	},
	CodeInvalidArgument: {
		"An argument was rejected.",
		"Run the command with --help to see the accepted values.",
	},
	CodeStateCorrupt: {
		"A local state file is unreadable or inconsistent.",
		"Restore the state directory from a backup, or join again with a fresh join key.",
	},
	CodeStateOld: {
		"The node state was written by an older release of Latchet, which this one cannot read.",
		"Remove this node from the network, move the state directory away, then join again with an account login or a new join key.",
	},
	CodePermissionDenied: {
		"The operation is not permitted on this system.",
		"Run the command as a user that owns the state directory, or fix its permissions.",
	},
	CodeIoError: {
		"A local file or socket operation failed.",
		"Check that the path exists and is writable, then retry.",
	},
	CodeNotRunning: {
		"No daemon is running for this state directory.",
		"Start the daemon with latchet up, then retry.",
	},
	CodeAlreadyRunning: {
		"A daemon is already running for this state directory.",
		"Use the running daemon, or stop it first with latchet down.",
	},
	CodeResourceLimit: {
		"A configured resource limit was reached.",
		"Free the resource or raise the limit: send smaller batches, or ask an operator to extend the network.",
	},
	CodeAddressInvalid: {
		"A reported node address is not usable.",
		"Use a unicast dotted-decimal IPv4 address of a local interface and a port between 1 and 65535.",
	},
	CodeServiceInvalid: {
		"A published service is malformed or listed twice.",
		"Publish distinct tcp or udp ports between 1 and 65535, without duplicates.",
	},
	CodeNetmapInvalid: {
		"The network map failed validation.",
		"Report this to the network operator: the server produced a map this client cannot apply.",
	},
	CodeNetmapTooLarge: {
		"The network map exceeds the maximum size this node can receive.",
		"Ask the operator to tighten the policy so fewer peers appear in this node's map.",
	},
	CodePolicyModified: {
		"The policy file was changed outside the approval flow.",
		"Restore the policy file from a proposal and apply it again; only the server may write it.",
	},
	CodeConfirmationRequired: {
		"Applying a proposal needs a human confirmation.",
		"Review the diff in an interactive terminal, or pass --yes-i-reviewed with the proposal id.",
	},
	CodeEndpointConflict: {
		"A public ingress conflicts with another ingress or gateway port.",
		"Pick a different name, listen port or gateway, or remove the conflicting ingress.",
	},
	CodeUnknown: {
		"The peer reported an unknown error.",
		"Update the client to a version that knows this error code.",
	},
	CodeDelegationDenied: {
		"This node may not mint join keys.",
		"Ask an administrator to create this node's join key with a delegable scope, or create the child key on the admin side.",
	},
	CodeDelegationTagDenied: {
		"The requested tags are outside the delegation scope.",
		"Mint a non-empty subset of the tags the node's delegable key allows.",
	},
	CodeDelegationTtlDenied: {
		"The requested lifetime is longer than the delegation allows.",
		"Pass a shorter lifetime: no longer than the maximum set when the node's key was created.",
	},
	CodeDelegationLimit: {
		"This node already holds the maximum number of child nodes.",
		"Wait for a child node to expire, or ask an administrator to raise the limit of the node's delegable key.",
	},
	CodeAuditLogInvalid: {
		"The approval log export, a log entry or a checkpoint is not valid.",
		"Check that the export directory is the one the control plane wrote, and pass the log key that `admin audit key` printed.",
	},
	CodeAuditInconsistent: {
		"The previous checkpoint is not a prefix of this approval log.",
		"Use the previous checkpoint of the same log and network; an export from another log cannot be consistent with it.",
	},
}
