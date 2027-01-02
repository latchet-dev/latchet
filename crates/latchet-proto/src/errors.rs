//! The canonical error type shared by the control channel, the SDK and the CLI.
//!
//! Every failure a user can act on has a stable code string, a default message
//! and a hint that says what to do next. Codes are part of the wire protocol:
//! they are never renamed once published, and an unrecognised code arriving from
//! a peer is surfaced as [ErrorCode::Unknown] with the peer's own message and
//! hint preserved, so a code added in a later release cannot break a client.

use std::fmt;

use serde::de::{self, Deserializer, Visitor};
use serde::{Deserialize, Serialize, Serializer};

/// A stable error code.
///
/// The string form is what appears on the wire in the "code" field of an error
/// response and in the "code" field of every CLI JSON error.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
#[non_exhaustive]
pub enum ErrorCode {
    /// The control frame was not a well-formed request or response.
    InvalidRequest,
    /// A request was well formed but a parameter was missing or invalid.
    InvalidParams,
    /// The method name is not known to the server.
    UnknownMethod,
    /// The presenting public key is not registered, or may not call this method.
    Unauthorized,
    /// The node is registered but not allowed to perform this operation.
    Forbidden,
    /// The referenced object does not exist.
    NotFound,
    /// An implicit IP dial has more than one destination.
    AmbiguousRoute,
    /// Another node in this network already uses the requested name.
    NameTaken,
    /// The node key is registered in a different network.
    NodeKeyInUse,
    /// A join key is required for this public key but none was supplied.
    JoinSecretRequired,
    /// The join key is malformed.
    JoinSecretInvalid,
    /// The join key has passed its time to live.
    JoinSecretExpired,
    /// The join key was revoked.
    JoinSecretRevoked,
    /// The join key has reached its maximum number of uses.
    JoinSecretExhausted,
    /// The node has expired and must register again with a fresh join key.
    NodeExpired,
    /// The node was removed from the network by an administrator.
    NodeRemoved,
    /// The network has reached the number of nodes it may hold.
    NodeLimit,
    /// No shared protocol version exists between the two sides.
    VersionUnsupported,
    /// A frame exceeded the maximum control frame size.
    FrameTooLarge,
    /// The peer is sending requests faster than the configured limit.
    RateLimited,
    /// An unexpected failure inside the server.
    Internal,
    /// The policy does not allow this access.
    PolicyDenied,
    /// The destination node does not publish this port.
    PortNotPublished,
    /// The destination publishes the port but its local service is unreachable.
    ServiceUnavailable,
    /// The peer intentionally paused its connections in silent power mode.
    PeerPaused,
    /// The peer could not be reached over any path.
    PeerUnreachable,
    /// The operation is not implemented or not allowed on this endpoint.
    Unsupported,
    /// No relay is reachable for this network.
    RelayUnavailable,
    /// The relay rejected the node authentication.
    RelayAuthFailed,
    /// The relay ticket is malformed or not signed by the network server.
    TicketInvalid,
    /// The relay ticket has expired.
    TicketExpired,
    /// The control plane cannot be reached.
    ControlUnavailable,
    /// The TLS certificate presented by a peer does not match its node key.
    TlsInvalid,
    /// The operation did not finish within its deadline.
    Timeout,
    /// The operation was cancelled before it finished.
    Cancelled,
    /// A join key could not be parsed.
    InvalidJoinToken,
    /// The server presents a key this node does not trust: the network rotated
    /// its server key and this node has the old one.
    ServerKeyChanged,
    /// The discovery document of a short join key could not be downloaded.
    DiscoveryUnreachable,
    /// The discovery answer exceeded its header or body size limit.
    DiscoveryTooLarge,
    /// The discovery answer is not valid HTTP or not a valid discovery document.
    DiscoveryInvalid,
    /// The discovery document names a server key whose fingerprint differs from the short join key.
    DiscoveryKeyMismatch,
    /// The discovery document signature does not verify under its server key.
    DiscoverySignatureInvalid,
    /// A node name does not follow the naming rules.
    InvalidName,
    /// A policy document failed validation.
    InvalidPolicy,
    /// A policy document contains a self test that fails.
    PolicyTestFailed,
    /// A public ingress endpoint failed validation.
    InvalidEndpoint,
    /// A command line argument or API argument was rejected.
    InvalidArgument,
    /// A state file on disk is unreadable or inconsistent.
    StateCorrupt,
    /// A state file on disk was written by an older release of Latchet.
    StateOld,
    /// The process lacks permission to perform the operation.
    PermissionDenied,
    /// A local input or output operation failed.
    IoError,
    /// No daemon is running for this state directory.
    NotRunning,
    /// A daemon is already running for this state directory.
    AlreadyRunning,
    /// A configured resource limit was reached: a batch, a table, the address
    /// pool or the peer count.
    ResourceLimit,
    /// A reported node address is not a usable unicast IPv4 address.
    AddressInvalid,
    /// A published service is malformed or listed twice.
    ServiceInvalid,
    /// The network map failed validation.
    NetmapInvalid,
    /// The network map would exceed one control frame.
    NetmapTooLarge,
    /// The policy file was changed outside the approval flow.
    PolicyModified,
    /// Applying a proposal needs a confirmation that was not given.
    ConfirmationRequired,
    /// A public ingress conflicts with another ingress or a gateway port.
    EndpointConflict,
    /// The peer sent a code the receiver does not recognise.
    Unknown,
    /// This node holds no delegable join key, or the key may not be delegated
    /// any further.
    DelegationDenied,
    /// A requested tag is outside the scope the delegable key allows.
    DelegationTagDenied,
    /// The requested lifetime is longer than the delegable key allows.
    DelegationTtlDenied,
    /// The node already holds the maximum number of child nodes its key allows.
    DelegationLimit,
    /// An approval log export, a log entry or a checkpoint failed validation.
    AuditLogInvalid,
    /// A previous checkpoint is not a prefix of the log it was checked against.
    AuditInconsistent,
}

impl ErrorCode {
    /// Every defined code, in a stable order. Used to keep the table honest.
    pub const ALL: &'static [ErrorCode] = &[
        ErrorCode::InvalidRequest,
        ErrorCode::InvalidParams,
        ErrorCode::UnknownMethod,
        ErrorCode::Unauthorized,
        ErrorCode::Forbidden,
        ErrorCode::NotFound,
        ErrorCode::AmbiguousRoute,
        ErrorCode::NameTaken,
        ErrorCode::NodeKeyInUse,
        ErrorCode::JoinSecretRequired,
        ErrorCode::JoinSecretInvalid,
        ErrorCode::JoinSecretExpired,
        ErrorCode::JoinSecretRevoked,
        ErrorCode::JoinSecretExhausted,
        ErrorCode::NodeExpired,
        ErrorCode::NodeRemoved,
        ErrorCode::NodeLimit,
        ErrorCode::VersionUnsupported,
        ErrorCode::FrameTooLarge,
        ErrorCode::RateLimited,
        ErrorCode::Internal,
        ErrorCode::PolicyDenied,
        ErrorCode::PortNotPublished,
        ErrorCode::ServiceUnavailable,
        ErrorCode::PeerPaused,
        ErrorCode::PeerUnreachable,
        ErrorCode::Unsupported,
        ErrorCode::RelayUnavailable,
        ErrorCode::RelayAuthFailed,
        ErrorCode::TicketInvalid,
        ErrorCode::TicketExpired,
        ErrorCode::ControlUnavailable,
        ErrorCode::TlsInvalid,
        ErrorCode::Timeout,
        ErrorCode::Cancelled,
        ErrorCode::InvalidJoinToken,
        ErrorCode::ServerKeyChanged,
        ErrorCode::DiscoveryUnreachable,
        ErrorCode::DiscoveryTooLarge,
        ErrorCode::DiscoveryInvalid,
        ErrorCode::DiscoveryKeyMismatch,
        ErrorCode::DiscoverySignatureInvalid,
        ErrorCode::InvalidName,
        ErrorCode::InvalidPolicy,
        ErrorCode::PolicyTestFailed,
        ErrorCode::InvalidEndpoint,
        ErrorCode::InvalidArgument,
        ErrorCode::StateCorrupt,
        ErrorCode::StateOld,
        ErrorCode::PermissionDenied,
        ErrorCode::IoError,
        ErrorCode::NotRunning,
        ErrorCode::AlreadyRunning,
        ErrorCode::ResourceLimit,
        ErrorCode::AddressInvalid,
        ErrorCode::ServiceInvalid,
        ErrorCode::NetmapInvalid,
        ErrorCode::NetmapTooLarge,
        ErrorCode::PolicyModified,
        ErrorCode::ConfirmationRequired,
        ErrorCode::EndpointConflict,
        ErrorCode::Unknown,
        ErrorCode::DelegationDenied,
        ErrorCode::DelegationTagDenied,
        ErrorCode::DelegationTtlDenied,
        ErrorCode::DelegationLimit,
        ErrorCode::AuditLogInvalid,
        ErrorCode::AuditInconsistent,
    ];

    /// The stable wire string for this code.
    pub const fn as_str(self) -> &'static str {
        match self {
            ErrorCode::InvalidRequest => "invalid_request",
            ErrorCode::InvalidParams => "invalid_params",
            ErrorCode::UnknownMethod => "unknown_method",
            ErrorCode::Unauthorized => "unauthorized",
            ErrorCode::Forbidden => "forbidden",
            ErrorCode::NotFound => "not_found",
            ErrorCode::AmbiguousRoute => "ambiguous_route",
            ErrorCode::NameTaken => "name_taken",
            ErrorCode::NodeKeyInUse => "node_key_in_use",
            ErrorCode::JoinSecretRequired => "join_secret_required",
            ErrorCode::JoinSecretInvalid => "join_secret_invalid",
            ErrorCode::JoinSecretExpired => "join_secret_expired",
            ErrorCode::JoinSecretRevoked => "join_secret_revoked",
            ErrorCode::JoinSecretExhausted => "join_secret_exhausted",
            ErrorCode::NodeExpired => "node_expired",
            ErrorCode::NodeRemoved => "node_removed",
            ErrorCode::NodeLimit => "node_limit",
            ErrorCode::VersionUnsupported => "version_unsupported",
            ErrorCode::FrameTooLarge => "frame_too_large",
            ErrorCode::RateLimited => "rate_limited",
            ErrorCode::Internal => "internal",
            ErrorCode::PolicyDenied => "policy_denied",
            ErrorCode::PortNotPublished => "port_not_published",
            ErrorCode::ServiceUnavailable => "service_unavailable",
            ErrorCode::PeerPaused => "peer_paused",
            ErrorCode::PeerUnreachable => "peer_unreachable",
            ErrorCode::Unsupported => "unsupported",
            ErrorCode::RelayUnavailable => "relay_unavailable",
            ErrorCode::RelayAuthFailed => "relay_auth_failed",
            ErrorCode::TicketInvalid => "ticket_invalid",
            ErrorCode::TicketExpired => "ticket_expired",
            ErrorCode::ControlUnavailable => "control_unavailable",
            ErrorCode::TlsInvalid => "tls_invalid",
            ErrorCode::Timeout => "timeout",
            ErrorCode::Cancelled => "cancelled",
            ErrorCode::InvalidJoinToken => "invalid_join_token",
            ErrorCode::ServerKeyChanged => "server_key_changed",
            ErrorCode::DiscoveryUnreachable => "discovery_unreachable",
            ErrorCode::DiscoveryTooLarge => "discovery_too_large",
            ErrorCode::DiscoveryInvalid => "discovery_invalid",
            ErrorCode::DiscoveryKeyMismatch => "discovery_key_mismatch",
            ErrorCode::DiscoverySignatureInvalid => "discovery_signature_invalid",
            ErrorCode::InvalidName => "invalid_name",
            ErrorCode::InvalidPolicy => "invalid_policy",
            ErrorCode::PolicyTestFailed => "policy_test_failed",
            ErrorCode::InvalidEndpoint => "invalid_endpoint",
            ErrorCode::InvalidArgument => "invalid_argument",
            ErrorCode::StateCorrupt => "state_corrupt",
            ErrorCode::StateOld => "state_old",
            ErrorCode::PermissionDenied => "permission_denied",
            ErrorCode::IoError => "io_error",
            ErrorCode::NotRunning => "not_running",
            ErrorCode::AlreadyRunning => "already_running",
            ErrorCode::ResourceLimit => "resource_limit",
            ErrorCode::AddressInvalid => "address_invalid",
            ErrorCode::ServiceInvalid => "service_invalid",
            ErrorCode::NetmapInvalid => "netmap_invalid",
            ErrorCode::NetmapTooLarge => "netmap_too_large",
            ErrorCode::PolicyModified => "policy_modified",
            ErrorCode::ConfirmationRequired => "confirmation_required",
            ErrorCode::EndpointConflict => "endpoint_conflict",
            ErrorCode::Unknown => "unknown",
            ErrorCode::DelegationDenied => "delegation_denied",
            ErrorCode::DelegationTagDenied => "delegation_tag_denied",
            ErrorCode::DelegationTtlDenied => "delegation_ttl_denied",
            ErrorCode::DelegationLimit => "delegation_limit",
            ErrorCode::AuditLogInvalid => "audit_log_invalid",
            ErrorCode::AuditInconsistent => "audit_inconsistent",
        }
    }

    /// The default message: what happened, in one sentence.
    pub const fn default_message(self) -> &'static str {
        match self {
            ErrorCode::InvalidRequest => "The request was not valid.",
            ErrorCode::InvalidParams => "A request parameter is missing or invalid.",
            ErrorCode::UnknownMethod => "The requested method does not exist.",
            ErrorCode::Unauthorized => "This key is not allowed to perform that operation.",
            ErrorCode::Forbidden => "The network does not allow that operation for this node.",
            ErrorCode::NotFound => "The requested object was not found.",
            ErrorCode::AmbiguousRoute => "More than one route reaches this destination.",
            ErrorCode::NameTaken => "That name is already used by another node.",
            ErrorCode::NodeKeyInUse => "This node key already belongs to another network.",
            ErrorCode::JoinSecretRequired => "This node needs a join key to register.",
            ErrorCode::JoinSecretInvalid => "The join key is not valid.",
            ErrorCode::JoinSecretExpired => "The join key has expired.",
            ErrorCode::JoinSecretRevoked => "The join key was revoked.",
            ErrorCode::JoinSecretExhausted => "The join key has no uses left.",
            ErrorCode::NodeExpired => "This node has expired.",
            ErrorCode::NodeRemoved => "This node was removed from the network.",
            ErrorCode::NodeLimit => "This network has reached its node limit.",
            ErrorCode::VersionUnsupported => "The two sides speak different protocol versions.",
            ErrorCode::FrameTooLarge => "A frame exceeded the maximum frame size.",
            ErrorCode::RateLimited => "Too many requests were sent.",
            ErrorCode::Internal => "The server hit an internal error.",
            ErrorCode::PolicyDenied => "The policy does not allow this access.",
            ErrorCode::PortNotPublished => "The destination does not publish that port.",
            ErrorCode::ServiceUnavailable => {
                "The destination publishes that port, but its local service is not reachable."
            }
            ErrorCode::PeerPaused => "The peer is paused.",
            ErrorCode::PeerUnreachable => "The peer could not be reached.",
            ErrorCode::Unsupported => "That operation is not supported.",
            ErrorCode::RelayUnavailable => "No relay is reachable.",
            ErrorCode::RelayAuthFailed => "The relay rejected the authentication.",
            ErrorCode::TicketInvalid => "The relay ticket is not valid.",
            ErrorCode::TicketExpired => "The relay ticket has expired.",
            ErrorCode::ControlUnavailable => "The control plane is unreachable.",
            ErrorCode::TlsInvalid => "The peer certificate does not match the expected key.",
            ErrorCode::Timeout => "The operation timed out.",
            ErrorCode::Cancelled => "The operation was cancelled.",
            ErrorCode::InvalidJoinToken => "The join key is not valid.",
            ErrorCode::ServerKeyChanged => "The server key does not match this node's pinned key.",
            ErrorCode::DiscoveryUnreachable => {
                "Could not download the discovery document for the short join key."
            }
            ErrorCode::DiscoveryTooLarge => {
                "The discovery document or its headers exceed the size limit."
            }
            ErrorCode::DiscoveryInvalid => "The discovery document is invalid.",
            ErrorCode::DiscoveryKeyMismatch => {
                "The discovery document server key does not match the join key."
            }
            ErrorCode::DiscoverySignatureInvalid => {
                "The discovery document signature failed verification."
            }
            ErrorCode::InvalidName => "The name does not follow the naming rules.",
            ErrorCode::InvalidPolicy => "The policy document is not valid.",
            ErrorCode::PolicyTestFailed => "A policy self test failed.",
            ErrorCode::InvalidEndpoint => "The public endpoint declaration is not valid.",
            ErrorCode::InvalidArgument => "An argument was rejected.",
            ErrorCode::StateCorrupt => "A local state file is unreadable or inconsistent.",
            ErrorCode::StateOld => {
                "The node state was written by an older release of Latchet, which this one cannot read."
            }
            ErrorCode::PermissionDenied => "The operation is not permitted on this system.",
            ErrorCode::IoError => "A local file or socket operation failed.",
            ErrorCode::NotRunning => "No daemon is running for this state directory.",
            ErrorCode::AlreadyRunning => "A daemon is already running for this state directory.",
            ErrorCode::ResourceLimit => "A configured resource limit was reached.",
            ErrorCode::AddressInvalid => "A reported node address is not usable.",
            ErrorCode::ServiceInvalid => "A published service is malformed or listed twice.",
            ErrorCode::NetmapInvalid => "The network map failed validation.",
            ErrorCode::NetmapTooLarge => {
                "The network map exceeds the maximum size this node can receive."
            }
            ErrorCode::PolicyModified => "The policy file was changed outside the approval flow.",
            ErrorCode::ConfirmationRequired => "Applying a proposal needs a human confirmation.",
            ErrorCode::EndpointConflict => {
                "A public ingress conflicts with another ingress or gateway port."
            }
            ErrorCode::Unknown => "The peer reported an unknown error.",
            ErrorCode::DelegationDenied => "This node may not mint join keys.",
            ErrorCode::DelegationTagDenied => {
                "The requested tags are outside the delegation scope."
            }
            ErrorCode::DelegationTtlDenied => {
                "The requested lifetime is longer than the delegation allows."
            }
            ErrorCode::DelegationLimit => {
                "This node already holds the maximum number of child nodes."
            }
            ErrorCode::AuditLogInvalid => {
                "The approval log export, a log entry or a checkpoint is not valid."
            }
            ErrorCode::AuditInconsistent => {
                "The previous checkpoint is not a prefix of this approval log."
            }
        }
    }

    /// The hint: what the user can do about it.
    pub const fn hint(self) -> &'static str {
        match self {
            ErrorCode::InvalidRequest => "Check that the client and server speak the same protocol version and retry.",
            ErrorCode::InvalidParams => "Check the request fields against the protocol reference and retry.",
            ErrorCode::UnknownMethod => "Update the client or the server so both support the same methods.",
            ErrorCode::Unauthorized => "Register this node with a valid join key, or run the command on the admin side.",
            ErrorCode::Forbidden => "Ask an administrator to extend the network policy for this node.",
            ErrorCode::NotFound => "Check the name or id and try again.",
            ErrorCode::AmbiguousRoute => "Choose a router explicitly with dial_via or dial_udp_via, or ask an administrator to adjust the routes.",
            ErrorCode::NameTaken => "Pick another name that is not in use.",
            ErrorCode::NodeKeyInUse => {
                "Remove this node from that network, or delete state.json and node.key from its state directory and join again with a new join key."
            }
            ErrorCode::JoinSecretRequired => "Run latchet login to sign in with your account, or ask an administrator for a join key and set LATCHET_JOIN.",
            ErrorCode::JoinSecretInvalid => "Copy the join key again; it may be mistyped or truncated.",
            ErrorCode::JoinSecretExpired => "Ask an administrator for a new join key.",
            ErrorCode::JoinSecretRevoked => "Ask an administrator for a new join key.",
            ErrorCode::JoinSecretExhausted => "Ask an administrator for a new join key.",
            ErrorCode::NodeExpired => "Join again with a fresh join key.",
            ErrorCode::NodeRemoved => "Ask an administrator to add the node back, then join again with a fresh join key.",
            ErrorCode::NodeLimit => "Remove nodes you no longer use, or ask the network's operator to raise the limit.",
            ErrorCode::VersionUnsupported => "Upgrade the side that runs the older release so both run the same release.",
            ErrorCode::FrameTooLarge => "Reduce the size of the request; the limit is documented in the protocol reference.",
            ErrorCode::RateLimited => "Wait a moment and retry; the client backs off automatically.",
            ErrorCode::Internal => "Retry once; if it keeps failing, check the server log for the same code.",
            ErrorCode::PolicyDenied => "Run `latchet request <node>:<port> --reason \"...\"` to ask an administrator for access, or allow this access in policy.",
            ErrorCode::PortNotPublished => "Ask the destination node to publish that port, then retry.",
            ErrorCode::ServiceUnavailable => "Ask the operator of the destination node to start the local service behind that port, then retry.",
            ErrorCode::PeerPaused => "Wait for the peer to resume, or wake it before dialling again.",
            ErrorCode::PeerUnreachable => "Check that the peer is online and that a relay is configured, then retry.",
            ErrorCode::Unsupported => "Read the error message for which operation failed, or upgrade both sides.",
            ErrorCode::RelayUnavailable => "Check the relay address and the local UDP path, then retry.",
            ErrorCode::RelayAuthFailed => "Refresh the network map so the relay ticket is current, then retry.",
            ErrorCode::TicketInvalid => "Refresh the network map; if the error persists, check that the server keys match.",
            ErrorCode::TicketExpired => "Refresh the network map and reconnect to the relay.",
            ErrorCode::ControlUnavailable => "Check the server address in the join key and that the local network allows outbound TCP.",
            ErrorCode::TlsInvalid => "Use the join key issued for this network; the server key does not match.",
            ErrorCode::Timeout => "Check connectivity and retry; increase the deadline only if the network is slow.",
            ErrorCode::Cancelled => "Run the operation again.",
            ErrorCode::InvalidJoinToken => "Copy the whole join key, including its latchet1. or latchet1_ prefix, and try again.",
            ErrorCode::ServerKeyChanged => {
                "Try another network, as this one may inspect connections. If the server was set up again, use a new join key."
            }
            ErrorCode::DiscoveryUnreachable => {
                "Check that the domain in the join key serves /.well-known/latchet-join over HTTPS from this host, or use the full join key."
            }
            ErrorCode::DiscoveryTooLarge => {
                "Publish only the document the server printed at /.well-known/latchet-join, without extra content."
            }
            ErrorCode::DiscoveryInvalid => {
                "Publish the document exactly as the server printed it, served as a plain file without chunked encoding."
            }
            ErrorCode::DiscoveryKeyMismatch => {
                "Check the domain in the join key; if the server key was rotated, ask the administrator for a new join key."
            }
            ErrorCode::DiscoverySignatureInvalid => {
                "Publish the document exactly as the server printed it; if it is unchanged, it was altered at the host or in transit."
            }
            ErrorCode::InvalidName => "Use lowercase letters, digits and hyphens, up to 63 characters, and do not start or end with a hyphen.",
            ErrorCode::InvalidPolicy => "Fix the reported rule, selector or port and regenerate the proposal.",
            ErrorCode::PolicyTestFailed => "Fix the rules so the failing test expectation holds, then regenerate the proposal.",
            ErrorCode::InvalidEndpoint => "Check the gateway, target, protocol, port and CIDR list, then regenerate the proposal.",
            ErrorCode::InvalidArgument => "Run the command with --help to see the accepted values.",
            ErrorCode::StateCorrupt => "Restore the state directory from a backup, or join again with a fresh join key.",
            ErrorCode::StateOld => "Remove this node from the network, move the state directory away, then join again with an account login or a new join key.",
            ErrorCode::PermissionDenied => "Run the command as a user that owns the state directory, or fix its permissions.",
            ErrorCode::IoError => "Check that the path exists and is writable, then retry.",
            ErrorCode::NotRunning => "Start the daemon with latchet up, then retry.",
            ErrorCode::AlreadyRunning => "Use the running daemon, or stop it first with latchet down.",
            ErrorCode::ResourceLimit => "Free the resource or raise the limit: send smaller batches, or ask an operator to extend the network.",
            ErrorCode::AddressInvalid => "Use a unicast dotted-decimal IPv4 address of a local interface and a port between 1 and 65535.",
            ErrorCode::ServiceInvalid => "Publish distinct tcp or udp ports between 1 and 65535, without duplicates.",
            ErrorCode::NetmapInvalid => "Report this to the network operator: the server produced a map this client cannot apply.",
            ErrorCode::NetmapTooLarge => "Ask the operator to tighten the policy so fewer peers appear in this node's map.",
            ErrorCode::PolicyModified => "Stop the server and restore the last backup; only the server may write its state.",
            ErrorCode::ConfirmationRequired => "Review the diff in an interactive terminal, or pass --yes-i-reviewed with the proposal id.",
            ErrorCode::EndpointConflict => "Pick a different name, listen port or gateway, or remove the conflicting ingress.",
            ErrorCode::Unknown => "Update the client to a version that knows this error code.",
            ErrorCode::DelegationDenied => "Ask an administrator to create this node's join key with a delegable scope, or create the child key on the admin side.",
            ErrorCode::DelegationTagDenied => "Mint a non-empty subset of the tags the node's delegable key allows.",
            ErrorCode::DelegationTtlDenied => "Pass a shorter lifetime: no longer than the maximum set when the node's key was created.",
            ErrorCode::DelegationLimit => "Wait for a child node to expire, or ask an administrator to raise the limit of the node's delegable key.",
            ErrorCode::AuditLogInvalid => "Check that the export directory is the one the control plane wrote, and pass the log key that `admin audit key` printed.",
            ErrorCode::AuditInconsistent => "Use the previous checkpoint of the same log and network; an export from another log cannot be consistent with it.",
        }
    }

    /// Parses a wire string, returning None for an unknown code.
    pub fn parse(s: &str) -> Option<ErrorCode> {
        Some(match s {
            "invalid_request" => ErrorCode::InvalidRequest,
            "invalid_params" => ErrorCode::InvalidParams,
            "unknown_method" => ErrorCode::UnknownMethod,
            "unauthorized" => ErrorCode::Unauthorized,
            "forbidden" => ErrorCode::Forbidden,
            "not_found" => ErrorCode::NotFound,
            "ambiguous_route" => ErrorCode::AmbiguousRoute,
            "name_taken" => ErrorCode::NameTaken,
            "node_key_in_use" => ErrorCode::NodeKeyInUse,
            "join_secret_required" => ErrorCode::JoinSecretRequired,
            "join_secret_invalid" => ErrorCode::JoinSecretInvalid,
            "join_secret_expired" => ErrorCode::JoinSecretExpired,
            "join_secret_revoked" => ErrorCode::JoinSecretRevoked,
            "join_secret_exhausted" => ErrorCode::JoinSecretExhausted,
            "node_expired" => ErrorCode::NodeExpired,
            "node_removed" => ErrorCode::NodeRemoved,
            "node_limit" => ErrorCode::NodeLimit,
            "version_unsupported" => ErrorCode::VersionUnsupported,
            "frame_too_large" => ErrorCode::FrameTooLarge,
            "rate_limited" => ErrorCode::RateLimited,
            "internal" => ErrorCode::Internal,
            "policy_denied" => ErrorCode::PolicyDenied,
            "port_not_published" => ErrorCode::PortNotPublished,
            "service_unavailable" => ErrorCode::ServiceUnavailable,
            "peer_paused" => ErrorCode::PeerPaused,
            "peer_unreachable" => ErrorCode::PeerUnreachable,
            "unsupported" => ErrorCode::Unsupported,
            "relay_unavailable" => ErrorCode::RelayUnavailable,
            "relay_auth_failed" => ErrorCode::RelayAuthFailed,
            "ticket_invalid" => ErrorCode::TicketInvalid,
            "ticket_expired" => ErrorCode::TicketExpired,
            "control_unavailable" => ErrorCode::ControlUnavailable,
            "tls_invalid" => ErrorCode::TlsInvalid,
            "timeout" => ErrorCode::Timeout,
            "cancelled" => ErrorCode::Cancelled,
            "invalid_join_token" => ErrorCode::InvalidJoinToken,
            "server_key_changed" => ErrorCode::ServerKeyChanged,
            "discovery_unreachable" => ErrorCode::DiscoveryUnreachable,
            "discovery_too_large" => ErrorCode::DiscoveryTooLarge,
            "discovery_invalid" => ErrorCode::DiscoveryInvalid,
            "discovery_key_mismatch" => ErrorCode::DiscoveryKeyMismatch,
            "discovery_signature_invalid" => ErrorCode::DiscoverySignatureInvalid,
            "invalid_name" => ErrorCode::InvalidName,
            "invalid_policy" => ErrorCode::InvalidPolicy,
            "policy_test_failed" => ErrorCode::PolicyTestFailed,
            "invalid_endpoint" => ErrorCode::InvalidEndpoint,
            "invalid_argument" => ErrorCode::InvalidArgument,
            "state_corrupt" => ErrorCode::StateCorrupt,
            "state_old" => ErrorCode::StateOld,
            "permission_denied" => ErrorCode::PermissionDenied,
            "io_error" => ErrorCode::IoError,
            "not_running" => ErrorCode::NotRunning,
            "already_running" => ErrorCode::AlreadyRunning,
            "resource_limit" => ErrorCode::ResourceLimit,
            "address_invalid" => ErrorCode::AddressInvalid,
            "service_invalid" => ErrorCode::ServiceInvalid,
            "netmap_invalid" => ErrorCode::NetmapInvalid,
            "netmap_too_large" => ErrorCode::NetmapTooLarge,
            "policy_modified" => ErrorCode::PolicyModified,
            "confirmation_required" => ErrorCode::ConfirmationRequired,
            "endpoint_conflict" => ErrorCode::EndpointConflict,
            "unknown" => ErrorCode::Unknown,
            "delegation_denied" => ErrorCode::DelegationDenied,
            "delegation_tag_denied" => ErrorCode::DelegationTagDenied,
            "delegation_ttl_denied" => ErrorCode::DelegationTtlDenied,
            "delegation_limit" => ErrorCode::DelegationLimit,
            "audit_log_invalid" => ErrorCode::AuditLogInvalid,
            "audit_inconsistent" => ErrorCode::AuditInconsistent,
            _ => return None,
        })
    }
}

impl fmt::Display for ErrorCode {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(self.as_str())
    }
}

impl std::str::FromStr for ErrorCode {
    type Err = UnknownErrorCode;

    fn from_str(s: &str) -> Result<Self, Self::Err> {
        ErrorCode::parse(s).ok_or_else(|| UnknownErrorCode(s.to_owned()))
    }
}

/// Returned when a string does not name a known error code.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[error("unknown error code: {0}")]
pub struct UnknownErrorCode(pub String);

impl Serialize for ErrorCode {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        serializer.serialize_str(self.as_str())
    }
}

impl<'de> Deserialize<'de> for ErrorCode {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        struct CodeVisitor;

        impl Visitor<'_> for CodeVisitor {
            type Value = ErrorCode;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("an error code string")
            }

            fn visit_str<E: de::Error>(self, value: &str) -> Result<ErrorCode, E> {
                Ok(ErrorCode::parse(value).unwrap_or(ErrorCode::Unknown))
            }
        }

        deserializer.deserialize_str(CodeVisitor)
    }
}

/// The error object carried in a control error response and printed by the CLI.
///
/// The wire form is exactly {"code":"...","message":"...","hint":"..."}. A
/// decoded object always has a hint: when a peer omits one, the default hint of
/// the code is used instead.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ErrorObject {
    /// Stable machine readable code.
    pub code: ErrorCode,
    /// What happened, in one sentence.
    #[serde(deserialize_with = "short_text")]
    pub message: String,
    /// What the user can do about it.
    #[serde(default, deserialize_with = "short_text")]
    pub hint: String,
}

/// Longest text kept of a decoded error, in bytes. A server chooses it, and it
/// is repeated in every status until the server answers otherwise.
const MAX_TEXT: usize = 4096;

/// A control character, or one that reverses the order of what follows.
fn is_unprintable(character: char) -> bool {
    character.is_control()
        || matches!(character, '\u{200e}' | '\u{200f}' | '\u{202a}'..='\u{202e}' | '\u{2066}'..='\u{2069}')
}

fn short_text<'de, D: Deserializer<'de>>(deserializer: D) -> Result<String, D::Error> {
    let mut text = String::deserialize(deserializer)?;
    if text.len() > MAX_TEXT {
        let end = (0..=MAX_TEXT).rev().find(|end| text.is_char_boundary(*end));
        text.truncate(end.unwrap_or(0));
    }
    // It is printed to a terminal, which obeys control characters, also next
    // to what is said about other networks.
    Ok(text.replace(is_unprintable, " "))
}

impl ErrorObject {
    /// Builds an error object with the code's default hint.
    pub fn new(code: ErrorCode, message: impl Into<String>) -> Self {
        Self {
            code,
            message: message.into(),
            hint: code.hint().to_owned(),
        }
    }

    /// Builds an error object with the code's default message and hint.
    pub fn from_code(code: ErrorCode) -> Self {
        Self::new(code, code.default_message())
    }

    /// Replaces the hint.
    pub fn with_hint(mut self, hint: impl Into<String>) -> Self {
        self.hint = hint.into();
        self
    }

    /// Fills in the default hint when a decoded peer error omitted it.
    pub fn normalised(mut self) -> Self {
        if self.hint.is_empty() {
            self.hint = self.code.hint().to_owned();
        }
        self
    }
}

impl fmt::Display for ErrorObject {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{} ({}): {}", self.message, self.code, self.hint)
    }
}

impl std::error::Error for ErrorObject {}

impl From<ErrorCode> for ErrorObject {
    fn from(code: ErrorCode) -> Self {
        ErrorObject::from_code(code)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_decoded_error_keeps_a_bounded_text() {
        let text = "é".repeat(500_000);
        let error: ErrorObject =
            serde_json::from_value(serde_json::json!({ "code": "io_error", "message": text }))
                .expect("decode");
        assert_eq!(error.message, "é".repeat(MAX_TEXT / 2));

        let sent = "{\"code\":\"node_limit\",\"message\":\"a\\u001b[2Jb\\n\\u009bc\\u202ed\"}";
        let error: ErrorObject = serde_json::from_str(sent).unwrap();
        assert_eq!(error.message, "a [2Jb  c d");
    }

    #[test]
    fn every_code_has_a_distinct_wire_string_and_hint() {
        let mut seen = Vec::new();
        for &code in ErrorCode::ALL {
            let s = code.as_str();
            assert!(!s.is_empty(), "{code:?} has an empty wire string");
            assert!(
                s.chars().all(|c| c.is_ascii_lowercase() || c == '_'),
                "{s} is not snake_case"
            );
            assert!(!seen.contains(&s), "{s} is used by two codes");
            seen.push(s);
            assert!(!code.default_message().is_empty(), "{s} has no message");
            assert!(!code.hint().is_empty(), "{s} has no hint");
            assert!(
                code.default_message().len() <= 512,
                "{s} message is too long"
            );
            assert!(code.hint().len() <= 512, "{s} hint is too long");
            assert!(s.len() >= 3 && s.len() <= 40, "{s} length is out of range");
            assert_eq!(ErrorCode::parse(s), Some(code), "{s} does not round-trip");
            assert_eq!(code.to_string(), s);
        }
    }

    #[test]
    fn node_limit_round_trips_with_its_text() {
        assert_eq!(ErrorCode::parse("node_limit"), Some(ErrorCode::NodeLimit));
        assert_eq!(ErrorCode::NodeLimit.as_str(), "node_limit");
        assert_eq!(
            ErrorCode::NodeLimit.default_message(),
            "This network has reached its node limit."
        );
        let json = serde_json::to_value(ErrorObject::from_code(ErrorCode::NodeLimit)).unwrap();
        let back: ErrorObject = serde_json::from_value(json).unwrap();
        assert_eq!(back.code, ErrorCode::NodeLimit);
    }

    #[test]
    fn error_object_serialises_exactly() {
        let err = ErrorObject::new(
            ErrorCode::PolicyDenied,
            "the policy does not allow this access",
        );
        let json = serde_json::to_value(&err).unwrap();
        assert_eq!(
            json,
            serde_json::json!({
                "code": "policy_denied",
                "message": "the policy does not allow this access",
                "hint": ErrorCode::PolicyDenied.hint(),
            })
        );
        let back: ErrorObject = serde_json::from_value(json).unwrap();
        assert_eq!(back, err);
    }

    #[test]
    fn unknown_code_from_a_newer_peer_keeps_its_text() {
        let err: ErrorObject = serde_json::from_value(serde_json::json!({
            "code": "some_future_code",
            "message": "a newer server said no",
            "hint": "upgrade"
        }))
        .unwrap();
        assert_eq!(err.code, ErrorCode::Unknown);
        assert_eq!(err.message, "a newer server said no");
        assert_eq!(err.hint, "upgrade");
    }

    #[test]
    fn missing_hint_is_filled_from_the_code() {
        let err: ErrorObject = serde_json::from_value(serde_json::json!({
            "code": "timeout",
            "message": "slow"
        }))
        .unwrap();
        assert_eq!(err.hint, "");
        let err = err.normalised();
        assert_eq!(err.hint, ErrorCode::Timeout.hint());
    }

    #[test]
    fn error_object_rejects_unknown_fields() {
        let r: Result<ErrorObject, _> = serde_json::from_value(serde_json::json!({
            "code": "timeout",
            "message": "slow",
            "hint": "wait",
            "extra": 1
        }));
        assert!(r.is_err());
    }
}
