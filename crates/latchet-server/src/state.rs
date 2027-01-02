// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! Server state and its atomic single-file persistence.
//!
//! The whole control plane lives in one JSON document in the data directory,
//! next to the server key. Admissions and policy activations publish their
//! state and network maps after the atomic state-file replacement succeeds.

use std::collections::{BTreeSet, HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Condvar, Mutex, MutexGuard, OnceLock, Weak};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};
use std::{fs, io};

use latchet_core::sys::{replace_private, sync_parent, write_atomic_private};
use latchet_proto::control::{
    AccessRequestUpdate, EventDirection, EventResult, ListAccessRequestsResult, MintChildKeyParams,
    MintChildKeyResult, PeerRelayWakeParams, PushEvent, RegisterParams, RegisterResult,
    ReportEventsParams, ReportPathsParams, RequestAccessParams, RequestAccessResult,
    RevokeChildKeyParams, SetEndpointsParams, SetPeerRelayParams, SetServicesParams,
};
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::{ControlEndpoint, NetworkId, NodeId, NodeName, Tag};
use latchet_proto::limits::MAX_JOIN_TOKEN_ENDPOINTS;
use latchet_proto::names::{node_ip6, NameDef, NameSource, MAX_NAMES, MAX_NAME_TARGETS};
use latchet_proto::netmap::{
    Endpoint, Netmap, NetmapDelta, Network, Offers, Relay, RelayId, Service,
};
use latchet_proto::policy::PolicyDocument;
use serde::{Deserialize, Serialize};
use tokio::sync::{oneshot, watch};

use crate::control::{NetmapKind, NetmapPush, NetmapRequest};
use crate::keys::{
    self, ChildKeyRequest, DelegableScope, JoinKeyRecord, JoinKeyRequest, ServerKey,
};
use latchet_control::netmap::{
    self, ChangeLog, MapCredentials, MapInputs, NetmapContext, NodeSource, SharedPeers,
    SnapshotVersion,
};
use latchet_control::peer_relay::{
    assignment_changed, build_peer_relays_event, build_punch_event, build_wake_event,
    ticket_refresh_interval_secs, NodeAssignment, NodeSnapshot, RelayIndex, RuntimeNodeState,
};
use latchet_proto::limits::DEFAULT_PEER_RELAY_TICKET_TTL_SECS as PEER_TICKET_TTL;

mod access_requests;
mod events;

pub use access_requests::{
    AccessRequestAuditRecord, AccessRequestStored, AdminAccessRequestView,
    ApproveAccessRequestOutcome, ACCESS_REQUEST_AUDIT_FILE,
};
use latchet_policy as policy;
use latchet_policy::{
    CompiledPolicy, IngressSummary, NodeInfo, ObservedAccess, PolicyDiff, PolicyLimits,
    PolicyWarning,
};

/// Version of the persisted state schema this build reads and writes.
///
/// A file of any other version is refused at startup instead of being misread.
pub const STATE_SCHEMA_VERSION: u32 = 3;
/// File name of the control plane state inside the data directory.
pub const SERVER_STATE_FILE: &str = "server.json";

/// Scheduling target for registration commits and runtime state flushes.
pub const DIRTY_FLUSH_INTERVAL: Duration = Duration::from_secs(1);
const REGISTRATION_WAIT: Duration = Duration::from_secs(5);
/// How long a node may stay offline before an ephemeral node is deleted.
pub const EPHEMERAL_GRACE_SECS: u64 = 60;
/// Expired, revoked, or exhausted child join keys kept so that their holder is
/// told why the key failed rather than that it is wrong. The newest are kept,
/// for the whole network.
const MAX_EXPIRED_CHILD_KEYS: usize = 256;
/// A compile that costs at least this much is spaced out while nodes churn.
///
/// Compiling is proportional to the pairs the policy allows over the
/// registered nodes, which is quadratic in the node count for a permissive
/// policy: half a second at five hundred nodes. A network coming up registers
/// every node within a couple of seconds, and a compile per registration would
/// spend that whole time compiling. Deferring the next compile is safe because
/// a map looks every peer up in the live node list: a node the compile does not
/// know yet is invisible, and a node that was removed has no record to show.
/// The delay plus the coalescing window of a map push stays far inside the five
/// seconds within which a change has to reach the nodes.
///
/// A small network never waits: its compiles are cheaper than this and are
/// simply redone, so the map is always up to date to the millisecond.
const POLICY_COMPILE_THRESHOLD: Duration = Duration::from_millis(5);
/// How long the next compile waits after an expensive one.
const POLICY_COMPILE_SPACING: Duration = Duration::from_millis(900);
/// How often the push path may rebuild a map snapshot.
///
/// The snapshot is shared by every connection, so rebuilding it is cheap once;
/// rebuilding it on every one of a thousand join versions is not. Serving a
/// snapshot up to this old keeps a push responsive while the reaper's retry
/// makes the next version complete.
const SNAPSHOT_REBUILD_SPACING: Duration = Duration::from_millis(200);
/// How long connection events are kept.
pub const EVENT_RETENTION_SECS: u64 = 7 * 24 * 60 * 60;
/// Largest number of aggregated connection events kept.
pub const MAX_EVENT_SUMMARIES: usize = 100_000;
/// Most event summaries one reporting node may hold.
pub const MAX_EVENT_SUMMARIES_PER_NODE: usize = 5_000;
/// Largest number of remembered removals.
pub const MAX_TOMBSTONES: usize = 4096;
/// How long a removal is remembered, so a returning node gets a precise error.
pub const TOMBSTONE_RETENTION_SECS: u64 = EVENT_RETENTION_SECS;
/// Largest number of decided proposals kept for audit.
pub const MAX_DECIDED_PROPOSALS: usize = 256;
/// Largest number of pending proposals.
pub const MAX_PENDING_PROPOSALS: usize = 64;
/// How far ahead of the monotonic counter a restarted server starts, so that a
/// node never ignores a map because the counter was persisted behind what was
/// actually sent.
///
/// Every change that can affect a map persists the counter in the same step, so
/// the only unsaved increments are the offline transitions between two durable
/// changes; with at most MAX_NODES nodes that is bounded by the margin.
const RESTART_VERSION_MARGIN: u64 = MAX_NODES as u64 + 24;
/// Largest number of registered nodes one network holds.
///
/// The compiled policy stores permission groups rather than ordered node pairs,
/// so the control plane's memory grows with the rules and the node count, not
/// with their product. A network map still lists at most
/// [latchet_proto::limits::MAX_NETMAP_PEERS] peers, which is what bounds every
/// per-node check and every map within the frame limit.
pub const MAX_NODES: usize = 10000;

/// Token bucket limits of the embedded relay, per session.
///
/// The relay library defines the defaults; they are mirrored here so the
/// server configuration can carry overrides, and a test keeps the two in sync.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub struct RelayLimitConfig {
    /// Forwarded packets per session per second.
    pub packets_per_second: u32,
    /// Forwarded bytes per session per second.
    pub bytes_per_second: u64,
}

/// Default forwarded packets per session per second.
pub const DEFAULT_RELAY_PACKETS_PER_SECOND: u32 = 20_000;
/// Default forwarded bytes per session per second.
pub const DEFAULT_RELAY_BYTES_PER_SECOND: u64 = 25 * 1024 * 1024;

impl Default for RelayLimitConfig {
    fn default() -> Self {
        Self {
            packets_per_second: DEFAULT_RELAY_PACKETS_PER_SECOND,
            bytes_per_second: DEFAULT_RELAY_BYTES_PER_SECOND,
        }
    }
}

/// Server configuration stored next to the state.
///
/// This member is not part of the wire protocol: it is what the init command
/// records so that the run command can bind the control listener without
/// repeating the flags.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ServerConfig {
    /// Control channel listen address.
    pub listen: String,
    /// Host name or address written into join keys.
    pub advertise: String,
    /// Other hosts or addresses written into join keys, after `advertise`.
    ///
    /// Each becomes one additional control endpoint in the token's `m` member;
    /// empty for the ordinary single-address network.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub advertise_extra: Vec<String>,
    /// Smallest lead time a server key rotation may have, in seconds.
    ///
    /// The default is the protocol's one hour. A lab that must observe a switch
    /// inside a scenario sets it shorter explicitly.
    pub rotation_lead_secs: u64,
    /// How long a relay ticket stays valid, in seconds.
    ///
    /// The protocol default is one hour. A shorter lifetime exists so a lab run
    /// can observe session expiry; it changes no user-facing behaviour unless
    /// an operator sets it explicitly.
    pub ticket_lifetime_secs: u64,
    /// Listen address of the relay that runs inside this process, or None to
    /// run without one.
    #[serde(default)]
    pub relay: Option<String>,
    /// Optional client-facing address of the embedded relay.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay_advertise: Option<String>,
    /// Control address this data directory served at its last run.
    ///
    /// Cold standby moves a data directory between machines, so the previous
    /// run of this directory is not necessarily a run on this machine. A run
    /// whose address differs from the recorded one logs a warning at startup:
    /// the most likely cause is that the machine this directory served on last
    /// is still serving the same network. The field only feeds that warning;
    /// nothing refuses to start because of it, and an empty value means the
    /// directory has never served.
    pub last_run_address: String,
    /// Token bucket limits applied to the embedded relay.
    pub relay_limits: RelayLimitConfig,
    /// Smallest public ingress port a policy may listen on.
    pub ingress_port_min: u16,
    /// Largest public ingress port a policy may listen on.
    pub ingress_port_max: u16,
    /// Network-wide peer-relay kill switch (enabled by default).
    #[serde(default = "default_true")]
    pub peer_relay_enabled: bool,
}

fn default_true() -> bool {
    true
}

impl Default for ServerConfig {
    fn default() -> Self {
        Self {
            listen: format!("0.0.0.0:{}", latchet_proto::naming::DEFAULT_CONTROL_PORT),
            advertise: "localhost".to_owned(),
            advertise_extra: Vec::new(),
            rotation_lead_secs: crate::keys::MIN_ROTATION_LEAD_SECS,
            relay: None,
            relay_advertise: None,
            last_run_address: String::new(),
            relay_limits: RelayLimitConfig::default(),
            ingress_port_min: latchet_proto::policy::DEFAULT_INGRESS_PORT_MIN,
            ingress_port_max: latchet_proto::policy::DEFAULT_INGRESS_PORT_MAX,
            ticket_lifetime_secs: crate::keys::TICKET_LIFETIME_SECS,
            peer_relay_enabled: true,
        }
    }
}

/// One registered node.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodeRecord {
    /// Node identity.
    pub id: NodeId,
    /// Assigned name.
    pub name: NodeName,
    /// Tags granted by the join key that admitted it.
    pub tags: Vec<Tag>,
    /// Whether the node is deleted when its connection closes.
    pub ephemeral: bool,
    /// UNIX seconds of the first registration.
    pub registered_at: u64,
    /// UNIX seconds when the node expires, or null.
    pub expires_at: Option<u64>,
    /// Reachability candidates, in the order the node reported them.
    pub endpoints: Vec<Endpoint>,
    /// Chosen home relay.
    pub home_relay: Option<RelayId>,
    /// Ports the node published.
    pub services: Vec<Service>,
    /// UNIX seconds of the last frame received from the node.
    pub last_seen: u64,
    /// Whether the node currently holds a control connection.
    pub online: bool,
    /// Whether the node intentionally paused in silent power mode.
    pub paused: bool,
    /// UNIX seconds when the connection closed, or null.
    pub offline_since: Option<u64>,
    /// Operating system host name, informational.
    pub hostname: String,
    /// Operating system family, informational.
    pub os: String,
    /// CPU architecture, informational.
    pub arch: String,
    /// Client software version, informational.
    pub version: String,
    /// Identifier of the join key that admitted the node.
    pub join_key_id: Option<u64>,
    /// Delegation scope granted by the join key that admitted the node.
    ///
    /// Only a node whose key was created with a scope can mint child keys, and
    /// only inside this scope. The scope is copied at registration, but
    /// revoking the admitting key later stops the node from minting further
    /// keys and revokes its unused child keys; removing the node also removes
    /// its live children.
    pub delegation: Option<DelegableScope>,
    /// Node that minted the key this node joined with, for a child node.
    pub parent: Option<NodeId>,
    /// Roles the node last said it is willing to play.
    ///
    /// Kept across reconnects and restarts of the server: the node announces
    /// it again only when it changes.
    pub offers: Offers,
    /// True when an administrator explicitly excluded this node from hosting peer relays.
    #[serde(default)]
    pub peer_relay_excluded: bool,
}

impl NodeSource for NodeRecord {
    fn netmap_node(&self) -> netmap::NodeRecord<'_> {
        netmap::NodeRecord {
            id: self.id,
            name: &self.name,
            tags: &self.tags,
            expires_at: self.expires_at,
            endpoints: &self.endpoints,
            home_relay: self.home_relay.as_ref(),
            services: &self.services,
            online: self.online,
            paused: self.paused,
            offers: &self.offers,
        }
    }
}

/// What changing the tags of a node did.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NodeTagsChange {
    /// The tags the node carries now.
    pub tags: Vec<Tag>,
    /// False when the request left the tags as they were.
    pub changed: bool,
}

/// SHA-256 of a tag set as the approval log records it: sorted, one per line.
fn tags_digest(tags: &[Tag]) -> [u8; 32] {
    let mut sorted: Vec<&str> = tags.iter().map(Tag::as_str).collect();
    sorted.sort_unstable();
    crate::cross_org::sha256(sorted.join("\n").as_bytes())
}

/// Why a node is gone.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum TombstoneReason {
    /// An operator removed the node.
    Removed,
    /// A newer registration replaced an earlier node of the same name.
    Replaced,
    /// The node expired or an ephemeral node was cleaned up.
    Expired,
}

/// Ownership metadata for a recently expired or logged-out ephemeral node.
///
/// Allows the same non-delegating ephemeral workload (same join key, explicit
/// node name, and reported hostname) to reclaim its policy-referenced name
/// after a graceful logout or offline reap without letting any other key,
/// service, or admin-removed node claim a reserved policy name.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EphemeralOwner {
    /// Node name previously held by the ephemeral node.
    pub name: NodeName,
    /// Join key that admitted the ephemeral node.
    pub join_key_id: u64,
    /// Reported hostname (for example `k8s-svc:<cluster>/<ns>/<svc>`).
    pub hostname: String,
}

/// A node identity the server still remembers after removing it.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Tombstone {
    /// Identity that was removed.
    pub id: NodeId,
    /// Why it was removed.
    pub reason: TombstoneReason,
    /// UNIX seconds of the removal.
    pub at: u64,
    /// Present only for ephemeral non-delegating nodes that logged out or
    /// expired, never for permanent or admin-removed nodes.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub ephemeral_owner: Option<EphemeralOwner>,
}

impl Tombstone {
    fn error(&self) -> ErrorObject {
        match self.reason {
            TombstoneReason::Removed => ErrorObject::from_code(ErrorCode::NodeRemoved),
            TombstoneReason::Replaced => ErrorObject::new(
                ErrorCode::NodeRemoved,
                "This node was replaced by a newer registration.",
            )
            .with_hint("This machine rejoined with a new identity; the old process is exiting."),
            TombstoneReason::Expired => ErrorObject::from_code(ErrorCode::NodeExpired),
        }
    }
}

/// The state of one proposal.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum ProposalStatus {
    /// Waiting for approval.
    Pending,
    /// Applied and now the effective policy.
    Applied,
    /// Rejected by the operator.
    Rejected,
}

/// The error for acting on a proposal that was already decided.
pub fn settled_proposal(id: u64, status: ProposalStatus) -> ErrorObject {
    let state = match status {
        ProposalStatus::Applied => "was already applied",
        ProposalStatus::Rejected => "was already rejected",
        ProposalStatus::Pending => "is still pending",
    };
    ErrorObject::new(ErrorCode::NotFound, format!("Proposal {id} {state}.")).with_hint(
        "Nothing was changed. Run `admin policy proposals` to see the state of each proposal.",
    )
}

/// The position of a pending proposal, or why there is none with this id.
fn pending_proposal(state: &ServerState, id: u64) -> Result<usize, ErrorObject> {
    let index = state
        .proposals
        .iter()
        .position(|proposal| proposal.id == id)
        .ok_or_else(|| ErrorObject::from_code(ErrorCode::NotFound))?;
    match state.proposals[index].status {
        ProposalStatus::Pending => Ok(index),
        status => Err(settled_proposal(id, status)),
    }
}

/// One policy proposal, kept until it is applied or rejected.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ProposalRecord {
    /// Monotonic proposal id.
    pub id: u64,
    /// UNIX seconds when the proposal was created.
    pub created_at: u64,
    /// The complete proposed document.
    pub document: PolicyDocument,
    /// The exact bytes that will become the policy file.
    pub policy_json: String,
    /// SHA-256 of those bytes.
    pub policy_sha256: String,
    /// SHA-256 of the policy that was active when the document was made.
    #[serde(default)]
    pub base_policy_sha256: String,
    /// The one rule an approved access request asked for, so that the
    /// proposal can be made again from a newer policy.
    #[serde(default)]
    pub requested_rule: Option<latchet_proto::policy::Rule>,
    /// Reachability difference against the policy it replaces.
    pub diff: PolicyDiff,
    /// Whether the proposal widens access.
    pub widening: bool,
    /// Non fatal findings.
    pub warnings: Vec<PolicyWarning>,
    /// Current state of the proposal.
    pub status: ProposalStatus,
    /// UNIX seconds when it was applied or rejected.
    pub decided_at: Option<u64>,
}

/// A summary of one proposal for the operator.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ProposalSummary {
    /// Proposal id.
    pub id: u64,
    /// UNIX seconds when it was created.
    pub created_at: u64,
    /// Whether it widens access.
    pub widening: bool,
    /// Number of warnings.
    pub warnings: usize,
    /// Number of added reachability entries.
    pub added: usize,
    /// Number of removed reachability entries.
    pub removed: usize,
    /// Current state.
    pub status: ProposalStatus,
    /// SHA-256 of the proposed document.
    pub policy_sha256: String,
}

/// One aggregated connection event.
///
/// Events are advisory: they feed the suggestion tool and never affect access.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct EventSummary {
    /// Node that made the attempt.
    pub source: NodeId,
    /// Node that was contacted.
    pub destination: NodeId,
    /// Transport protocol.
    pub proto: latchet_proto::policy::Proto,
    /// Port that was contacted.
    pub port: u16,
    /// Outcome of the attempt.
    pub result: EventResult,
    /// Number of observed attempts with this shape.
    pub count: u64,
    /// UNIX seconds of the most recent attempt.
    pub last_ts: u64,
}

/// The complete control plane state.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct ServerState {
    /// Schema version of this document.
    pub schema_version: u32,
    /// Server configuration.
    pub config: ServerConfig,
    /// Network identity.
    pub network: Network,
    /// Registered nodes.
    pub nodes: Vec<NodeRecord>,
    /// Recently removed identities.
    pub tombstones: Vec<Tombstone>,
    /// Join keys; only digests of the secrets are stored.
    pub join_keys: Vec<JoinKeyRecord>,
    /// Relays that are part of the network map.
    pub relays: Vec<Relay>,
    /// SHA-256 of the exact effective policy bytes.
    pub policy_sha256: String,
    /// The parsed policy is rebuilt on startup.
    #[serde(skip, default = "empty_policy")]
    pub policy_document: PolicyDocument,
    /// The exact effective document, committed with its digest and version.
    pub policy_json: String,
    /// The last policy approval, retained so the audit log can finish after a crash.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    policy_approval: Option<Vec<u8>>,
    /// Entries about persistent children that the approval log may not hold
    /// yet, in log order. They are saved with the change they record, so a
    /// crash or a failed log write loses none of them.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    child_leaves: Vec<Vec<u8>>,
    /// Pending and recently decided proposals.
    pub proposals: Vec<ProposalRecord>,
    /// Id of the next proposal.
    pub next_proposal_id: u64,
    /// Id of the next join key.
    pub next_join_key_id: u64,
    /// Monotonic network map generation.
    pub netmap_version: u64,
    /// Version of the effective policy document.
    ///
    /// A fresh network starts at 1 and every successful apply adds one; in a
    /// locked network it is the same number the signed policy carries. The
    /// approval log records it, so an auditor can match an entry to the policy
    /// that was in force.
    pub policy_version: u64,
    /// Runtime-only counter, moved whenever `policy_document` is replaced.
    ///
    /// The compiled policy is derived from the document and the node selectors.
    /// The counter lets the server reuse one compile across the many map
    /// generations a busy network produces, while a replaced document still
    /// takes effect at once.
    #[serde(skip, default)]
    pub policy_generation: u64,
    /// Runtime-only counter, moved whenever the node set or its selectors
    /// (name, tags, expiry) changed.
    #[serde(skip, default)]
    pub selector_generation: u64,
    /// Aggregated connection events, sorted by their key.
    #[serde(with = "arc_vec")]
    pub events: Arc<Vec<EventSummary>>,
    /// The network lock state, present only for a network initialised with a
    /// network key.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lock: Option<crate::lock::LockState>,
    /// The custom names the administrator defined, sorted by name.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub names: Vec<NameDef>,
    /// Node-submitted access requests (pending and recent decided/expired).
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub access_requests: Vec<AccessRequestStored>,
    /// Monotonic sequence for access request IDs.
    #[serde(default = "access_requests::default_next_access_request_id")]
    pub next_access_request_id: u64,
}

mod arc_vec {
    use std::sync::Arc;

    use serde::{Deserialize, Deserializer, Serialize, Serializer};

    pub(super) fn serialize<T: Serialize, S: Serializer>(
        value: &Arc<Vec<T>>,
        serializer: S,
    ) -> Result<S::Ok, S::Error> {
        value.as_slice().serialize(serializer)
    }

    pub(super) fn deserialize<'de, T: Deserialize<'de>, D: Deserializer<'de>>(
        deserializer: D,
    ) -> Result<Arc<Vec<T>>, D::Error> {
        Vec::<T>::deserialize(deserializer).map(Arc::new)
    }
}

fn empty_policy() -> PolicyDocument {
    PolicyDocument {
        routes: Vec::new(),
        rules: Vec::new(),
        tests: Vec::new(),
        endpoints: Vec::new(),
    }
}

impl ServerState {
    /// Decodes a persisted state document of exactly [STATE_SCHEMA_VERSION].
    ///
    /// The version is read first, so a file of another schema is refused with
    /// the version it records instead of with whichever field it lacks.
    pub fn decode(bytes: &[u8]) -> Result<Self, StartupError> {
        #[derive(Deserialize)]
        struct SchemaOnly {
            schema_version: Option<u32>,
        }
        let schema = serde_json::from_slice::<SchemaOnly>(bytes)
            .map_err(|error| {
                StartupError::Corrupt(format!("The state file is not valid JSON: {error}."))
            })?
            .schema_version;
        if schema != Some(STATE_SCHEMA_VERSION) {
            return Err(StartupError::OtherSchema {
                found: schema,
                supported: STATE_SCHEMA_VERSION,
            });
        }
        let state: ServerState = serde_json::from_slice(bytes).map_err(|error| {
            StartupError::Corrupt(format!("The state file is not valid JSON: {error}."))
        })?;
        if state.policy_json.is_empty() {
            return Err(StartupError::Corrupt(
                "The effective policy is missing from the state file.".to_owned(),
            ));
        }
        Ok(state)
    }
}

/// Why the server could not start.
#[derive(Debug, thiserror::Error)]
pub enum StartupError {
    /// A data directory file could not be read or written.
    #[error("the data directory could not be read or written: {0}")]
    Io(#[from] io::Error),
    /// The state file is unreadable or inconsistent.
    #[error("the server state file is not readable: {0}")]
    Corrupt(String),
    /// The policy file no longer matches the recorded digest.
    #[error("the policy file was changed outside the approval flow")]
    PolicyModified {
        /// Digest recorded in the state.
        expected: String,
        /// Digest of the file on disk.
        actual: String,
    },
    /// The server key could not be loaded.
    #[error("the server key could not be loaded: {0}")]
    Key(#[from] keys::KeyError),
    /// The state file uses a schema this build does not read.
    #[error(
        "the server state file has schema version {}, this build reads only version {supported}",
        found.map_or_else(|| "none".to_owned(), |found| found.to_string())
    )]
    OtherSchema {
        /// Schema version found in the file, if it records one.
        found: Option<u32>,
        /// The one schema version this build reads.
        supported: u32,
    },
}

/// A start that failed for want of space or access must not read as damaged
/// data: restoring a backup over intact files would lose what came after it.
fn startup_error(error: ErrorObject) -> StartupError {
    if error.code == ErrorCode::IoError {
        StartupError::Io(io::Error::other(error.message))
    } else {
        StartupError::Corrupt(error.message)
    }
}

impl StartupError {
    /// The error object shown by the command that failed to start.
    pub fn to_error_object(&self) -> ErrorObject {
        match self {
            StartupError::Io(error) => ErrorObject::new(
                ErrorCode::IoError,
                format!("The data directory could not be read or written: {error}."),
            )
            .with_hint("Check free space and write access on the data directory, then start again."),
            StartupError::Corrupt(message) => {
                ErrorObject::new(ErrorCode::StateCorrupt, message.clone())
            }
            StartupError::PolicyModified { .. } => ErrorObject::new(
                ErrorCode::PolicyModified,
                "The policy file was changed by something other than the server.",
            )
            .with_hint(
                "The policy inside server.json was edited. Restore a backup: latchet-server --data <dir> restore --from <file> --force.",
            ),
            StartupError::Key(error) => ErrorObject::new(
                ErrorCode::IoError,
                format!("The server key could not be loaded: {error}."),
            ),
            StartupError::OtherSchema { found, supported } => {
                let found = found.map_or_else(|| "none".to_owned(), |found| found.to_string());
                ErrorObject::new(
                    ErrorCode::StateCorrupt,
                    format!(
                        "The data directory was written by another latchet-server release (state schema {found}; this build reads only schema {supported})."
                    ),
                )
                .with_hint(
                    "Start it with the latchet-server release that wrote it, or initialise a new data directory with this release.",
                )
            }
        }
    }
}

/// A compile result and, when it lags a node-set change, when a fresh one may run.
struct Compile {
    /// The compiled policy to build maps from.
    policy: Arc<CompiledPolicy>,
    policy_generation: u64,
    /// The generation of the nodes and their tags it was computed from.
    selector_generation: u64,
    /// When a lagging compile may be retried, in UNIX milliseconds.
    ///
    /// Only set when the cache answered with a compile that is older than the
    /// node set because an expensive compile is being spaced out. A map built
    /// from it can hide a node that joined after the compile, so a retry has to
    /// happen even if no other map change arrives.
    lagging_until_ms: Option<u64>,
}

/// What one compile was computed from.
///
/// A compile depends on the policy document, on the registered nodes and their
/// selectors, and, only when something can expire, on the clock.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CompiledKey {
    policy_generation: u64,
    selector_generation: u64,
    /// The clock second, or zero when no node or ingress entry can expire.
    second: u64,
}

impl CompiledKey {
    /// The part a later compile can be compared against.
    fn generations(self) -> (u64, u64) {
        (self.policy_generation, self.selector_generation)
    }

    /// True when this compile is older than `other`.
    fn is_older_than(self, other: Self) -> bool {
        self.generations() < other.generations()
    }
}

/// The compiled policy of one set of policy inputs.
///
/// Compiling the policy is proportional to the nodes and rules, and the
/// listener asks for one map per connected node on every generation. Caching
/// the compile result per set of policy inputs keeps a change visible within
/// the five seconds the protocol allows even when a thousand nodes pull a map.
struct CompiledCache {
    key: CompiledKey,
    /// When the compile finished, so a burst of registrations cannot make the
    /// server compile back to back.
    finished_at: Instant,
    /// What the compile cost, which decides whether the next one may wait.
    cost: Duration,
    compiled: Arc<CompiledPolicy>,
}

/// One immutable version of everything a network map is built from.
///
/// A map is a pure function of the state at one generation: the node records,
/// the relays, the network, the compiled policy, the lock material, the server
/// keys and the ticket lifetime. Building it used to copy all of that under the
/// state lock for every connection on every change, so a burst of joins
/// serialised the whole control plane on one mutex. A snapshot is built once
/// per generation, shared by every connection through an `Arc`, and never
/// mutated, so a map build takes no lock at all.
///
/// The node table is copy-on-write: a record whose value did not change is
/// shared with the previous snapshot, so a new version costs one reference
/// bump per unchanged node instead of a deep copy of the whole table.
struct NetmapSnapshot {
    version: u64,
    nodes: Vec<Arc<NodeRecord>>,
    /// Where each node sits in `nodes`, so a peer lookup is a hash probe
    /// instead of a scan over the whole table.
    index: HashMap<NodeId, usize>,
    relays: Vec<Relay>,
    network: Network,
    compiled: Arc<CompiledPolicy>,
    keys: Arc<keys::ServerKeys>,
    /// The lock state of a locked network; `None` in every other network.
    ///
    /// Lock material is only cloned when it actually changed. A locked network
    /// keeps one copy per generation, which is the same order of work as the
    /// deep copy the unlocked path avoids; the network lock is an experimental
    /// feature and its networks are small.
    lock: Option<crate::lock::LockState>,
    ticket_lifetime_secs: u64,
    /// The clock second the snapshot was taken, used for the relay ticket and
    /// the `server_time` member of every map built from it.
    now: u64,
    /// When this snapshot was built, for the push path's rebuild spacing.
    built_at: Instant,
    /// Peer entries encoded once and shared by receivers that see them alike.
    shared: SharedPeers,
    /// The only clock second this snapshot answers for, when the compiled
    /// policy depends on the clock.
    ///
    /// An expiry (a node's or a public ingress entry's) makes the compile a
    /// function of the second, so a snapshot from an earlier second can still
    /// advertise an ingress that has just expired. Such a snapshot is valid for
    /// its own second only; one without expiries is valid until the state
    /// changes and keeps `None`.
    valid_second: Option<u64>,
    /// The compiled policy document generation this snapshot was built from.
    policy_generation: u64,
    /// The recorded next server key and its switch time, as of this build.
    ///
    /// The announcement rides every map and a delta keeps the announcement of
    /// the map it is applied to, so a rotation starts with a whole map.
    key_switch: Option<(NodeId, u64)>,
    /// The custom names as of this build.
    names: Vec<NameDef>,
}

impl NetmapSnapshot {
    fn context(&self) -> NetmapContext<'_, Arc<NodeRecord>> {
        NetmapContext::new(
            &self.nodes,
            &self.index,
            MapInputs {
                relays: &self.relays,
                network: &self.network,
                compiled: &self.compiled,
                version: self.version,
                now: self.now,
                lock: self
                    .lock
                    .as_ref()
                    .map(crate::lock::LockState::netmap_material),
                names: &self.names,
            },
        )
    }

    fn revision(&self) -> SnapshotVersion {
        SnapshotVersion {
            valid_second: self.valid_second,
            policy_generation: self.policy_generation,
            key_switch: self.key_switch,
        }
    }

    fn is_valid_at(&self, now: u64) -> bool {
        self.valid_second.is_none_or(|second| second == now)
    }

    fn credentials(&self, receiver: NodeId) -> Result<MapCredentials, ErrorObject> {
        let position = self
            .index
            .get(&receiver)
            .ok_or_else(|| ErrorObject::from_code(ErrorCode::Unauthorized))?;
        map_credentials(
            &self.keys,
            self.nodes[*position].netmap_node(),
            self.network.id,
            self.now,
            self.ticket_lifetime_secs,
        )
    }

    fn build_checked(&self, node_id: NodeId) -> Result<Netmap, ErrorObject> {
        self.context()
            .build_checked(node_id, self.credentials(node_id)?)
    }

    fn push_full(&self, node_id: NodeId, route_standby: bool) -> Result<NetmapPush, ErrorObject> {
        let mut credentials = self.credentials(node_id)?;
        credentials.route_standby = route_standby;
        self.context()
            .push_full_shared(&self.shared, node_id, credentials)
    }
}

/// What one map build job waits for: the priority it is queued with.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum BuildPriority {
    /// The first map of a node that just started watching: registration is
    /// waiting for it, so it must not queue behind a burst of pushes.
    FirstMap,
    /// A map push to a connection that is already live.
    Push,
}

/// The queue and workers that build network maps.
///
/// Map builds are CPU work proportional to the peer count, and a burst of
/// pushes can start thousands of them at once. Running them on the async
/// workers would stall the control channel; running them through
/// `spawn_blocking` would spawn up to 512 threads and oversubscribe the CPU.
/// This pool bounds concurrent builds, prioritizes first maps, and starts on
/// first use.
struct MapBuildPool {
    queue: Mutex<BuildQueue<Job>>,
    ready: Condvar,
}

const FIRST_MAP_BURST: u8 = 8;

/// Two FIFO lanes with bounded priority for first maps.
struct BuildQueue<J> {
    first_map: VecDeque<J>,
    pushes: VecDeque<J>,
    first_map_streak: u8,
}

impl<J> Default for BuildQueue<J> {
    fn default() -> Self {
        Self {
            first_map: VecDeque::new(),
            pushes: VecDeque::new(),
            first_map_streak: 0,
        }
    }
}

type Job = Box<dyn FnOnce() + Send + 'static>;

impl<J> BuildQueue<J> {
    fn push(&mut self, priority: BuildPriority, job: J) {
        match priority {
            BuildPriority::FirstMap => self.first_map.push_back(job),
            BuildPriority::Push => self.pushes.push_back(job),
        }
    }

    fn pop(&mut self) -> Option<J> {
        if self.first_map_streak < FIRST_MAP_BURST || self.pushes.is_empty() {
            if let Some(job) = self.first_map.pop_front() {
                self.first_map_streak = (self.first_map_streak + 1).min(FIRST_MAP_BURST);
                return Some(job);
            }
        }
        let job = self.pushes.pop_front()?;
        self.first_map_streak = 0;
        Some(job)
    }
}

impl MapBuildPool {
    fn submit(&self, priority: BuildPriority, job: impl FnOnce() + Send + 'static) {
        let mut queue = self
            .queue
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        queue.push(priority, Box::new(job));
        self.ready.notify_one();
    }

    fn worker_loop(&self) {
        loop {
            let job = {
                let mut queue = self
                    .queue
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                loop {
                    if let Some(job) = queue.pop() {
                        break job;
                    }
                    queue = self
                        .ready
                        .wait(queue)
                        .unwrap_or_else(|poisoned| poisoned.into_inner());
                }
            };
            #[cfg(feature = "lab-counters")]
            let started = Instant::now();
            job();
            #[cfg(feature = "lab-counters")]
            MAP_BUILD_BUSY_NS.fetch_add(started.elapsed().as_nanos() as u64, Ordering::Relaxed);
        }
    }

    fn start(workers: usize) -> Arc<Self> {
        let pool = Arc::new(Self {
            queue: Mutex::new(BuildQueue::default()),
            ready: Condvar::new(),
        });
        // The workers live for the process: they only block on the queue, and a
        // pool that shut down between bursts would pay a thread spawn per push.
        // The global below keeps the pool alive, so the workers' handles never
        // outlive it.
        for index in 0..workers {
            let worker = Arc::clone(&pool);
            std::thread::Builder::new()
                .name(format!("latchet-map-{index}"))
                .spawn(move || worker.worker_loop())
                .expect("a map build worker could not be started");
        }
        pool
    }
}

/// Time the map build workers spent running jobs, summed over all of them.
#[cfg(feature = "lab-counters")]
static MAP_BUILD_BUSY_NS: AtomicU64 = AtomicU64::new(0);

fn map_build_workers(available: usize) -> usize {
    // Concurrent map builds compete for the allocator lock under cold-start load.
    const MAX_WORKERS: usize = 4;
    available.min(MAX_WORKERS)
}

/// How many map build workers this process runs.
fn map_build_pool_size() -> usize {
    map_build_workers(
        std::thread::available_parallelism()
            .map(|count| count.get())
            .unwrap_or(1),
    )
}

/// The process-wide map build pool, created on the first push.
fn map_build_pool() -> &'static Arc<MapBuildPool> {
    static POOL: OnceLock<Arc<MapBuildPool>> = OnceLock::new();
    POOL.get_or_init(|| MapBuildPool::start(map_build_pool_size()))
}

/// Counters for the network map push path.
///
/// `admin status` reports them so an operator can tell an incremental network
/// from a full-map one, and see when maps have started to be delivered in parts.
/// The histogram is seven counters, so the reporting costs no lock and no
/// allocation on the push path.
#[derive(Debug, Default)]
struct PushStats {
    full: AtomicU64,
    delta: AtomicU64,
    parts: AtomicU64,
    max_parts: AtomicU64,
    delta_bytes: [AtomicU64; DELTA_BYTE_BUCKETS],
}

/// How many map build times the statistics percentiles are taken over.
///
/// A short window answers what a push costs now: a lifetime figure would hide a
/// regression that started ten minutes ago.
const BUILD_TIME_SAMPLES: usize = 128;

/// The most recent map build times, in nanoseconds.
///
/// A fixed ring keeps the recording free of allocation on the build path and
/// bounds what a long run accumulates. The report copies the samples out and
/// sorts them: one small allocation in a read-only admin command.
struct BuildTimes<const N: usize = BUILD_TIME_SAMPLES> {
    nanos: [u64; N],
    next: usize,
    count: usize,
}

impl<const N: usize> BuildTimes<N> {
    const fn new() -> Self {
        Self {
            nanos: [0; N],
            next: 0,
            count: 0,
        }
    }

    fn record(&mut self, nanos: u64) {
        self.nanos[self.next] = nanos;
        self.next = (self.next + 1) % N;
        self.count = (self.count + 1).min(N);
    }

    /// The median and 99th percentile sample times in milliseconds.
    fn percentiles_ms(&self) -> (f64, f64) {
        if self.count == 0 {
            return (0.0, 0.0);
        }
        let mut samples = self.nanos[..self.count].to_vec();
        samples.sort_unstable();
        (
            millis(nearest_rank(&samples, 50)),
            millis(nearest_rank(&samples, 99)),
        )
    }
}

impl<const N: usize> Default for BuildTimes<N> {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(feature = "lab-counters")]
struct CompileGateOccupancy<'a>(&'a AtomicU64, Instant);

#[cfg(feature = "lab-counters")]
impl Drop for CompileGateOccupancy<'_> {
    fn drop(&mut self) {
        self.0
            .fetch_add(self.1.elapsed().as_nanos() as u64, Ordering::Relaxed);
    }
}

/// The sample at the given percentile of a sorted slice, nearest rank.
fn nearest_rank(sorted: &[u64], percent: usize) -> u64 {
    let rank = (sorted.len() * percent).div_ceil(100).max(1);
    sorted[rank.min(sorted.len()) - 1]
}

/// Nanoseconds as milliseconds with enough digits to see a sub-millisecond build.
fn millis(nanos: u64) -> f64 {
    (nanos as f64 / 1_000.0).round() / 1_000.0
}

/// What `admin stats` reports about an embedded relay.
///
/// The server neither binds nor owns the relay, so it cannot name its type; main
/// hands over a handle with this one method.
pub trait RelaySessionCount: Send + Sync {
    /// The number of sessions the relay holds right now.
    fn session_count(&self) -> usize;
}

/// Size buckets of the delta byte histogram; the last bucket is open ended.
const DELTA_BYTE_BUCKETS: usize = 7;
/// Upper bounds of the closed delta byte histogram buckets, in bytes.
const DELTA_BYTE_BOUNDS: [u64; DELTA_BYTE_BUCKETS - 1] = [256, 1024, 4096, 16_384, 65_536, 262_144];

impl PushStats {
    fn record(&self, push: &NetmapPush) {
        match push.kind {
            NetmapKind::Full => {
                self.full.fetch_add(1, Ordering::Relaxed);
            }
            NetmapKind::Delta => {
                self.delta.fetch_add(1, Ordering::Relaxed);
                let bytes = push.bytes as u64;
                let bucket = DELTA_BYTE_BOUNDS
                    .iter()
                    .position(|bound| bytes <= *bound)
                    .unwrap_or(DELTA_BYTE_BUCKETS - 1);
                self.delta_bytes[bucket].fetch_add(1, Ordering::Relaxed);
            }
        }
        if push.frames.len() > 1 {
            self.parts.fetch_add(1, Ordering::Relaxed);
        }
        self.max_parts
            .fetch_max(push.frames.len() as u64, Ordering::Relaxed);
    }
}

struct Registration {
    key: [u8; 32],
    params: RegisterParams,
}

type RegistrationReply = oneshot::Sender<Result<CommittedRegistration, ErrorObject>>;

struct CommittedRegistration {
    result: Option<RegisterResult>,
    server: Weak<Server>,
    key: [u8; 32],
}

impl CommittedRegistration {
    fn accept(mut self) -> RegisterResult {
        self.result.take().expect("registration result")
    }
}

impl Drop for CommittedRegistration {
    fn drop(&mut self) {
        // A timed-out or cancelled request never takes ownership of the
        // connection count, even if the commit and reply raced the timeout.
        if self.result.is_some() {
            if let Some(server) = self.server.upgrade() {
                server.connection_closed(self.key, true);
            }
        }
    }
}

#[derive(Default)]
struct RegistrationQueue {
    closed: bool,
    pending: Vec<(Registration, RegistrationReply)>,
}

/// The running control plane.
pub struct Server {
    data_dir: PathBuf,
    /// The current server key and the announced next one.
    keys: Arc<keys::ServerKeys>,
    state: Mutex<ServerState>,
    published_map_version: AtomicU64,
    map_watchers: Mutex<HashMap<NetworkId, watch::Sender<u64>>>,
    /// Per-node rate limiter for `request_access` control calls.
    access_request_rates: Mutex<access_requests::AccessRequestRateTable>,
    /// Serialises appends to the access request log, so that rolling back a
    /// failed one cannot cut off another.
    access_request_log: Mutex<()>,
    /// Per-node push channels for `access_request_update` control events.
    access_request_watchers:
        Mutex<HashMap<[u8; 32], Vec<tokio::sync::mpsc::Sender<AccessRequestUpdate>>>>,
    compiled: Mutex<Option<CompiledCache>>,
    /// Serialises compiles so a hundred connections that miss the cache at the
    /// same time produce one compile instead of a hundred.
    compile_gate: Mutex<()>,
    /// Number of compiles since the server started.
    ///
    /// Only the tests read it; the update is a relaxed increment on a path that
    /// runs at most a few times a second.
    #[allow(dead_code)]
    compile_count: std::sync::atomic::AtomicU64,
    #[cfg(test)]
    compile_threshold_nanos: AtomicU64,
    /// Where the clock of the ephemeral grace started, in UNIX milliseconds.
    /// It then runs on the monotonic clock, so that a wall clock set forward
    /// after a start does not use the grace up at once.
    clock_base_ms: AtomicU64,
    clock_started: Instant,
    registrations: Mutex<RegistrationQueue>,
    /// Wakes the writer as soon as a registration is queued; the one-second
    /// tick is a fallback, not the latency of every join.
    registration_wake: tokio::sync::Notify,
    /// Serialises every durable commit (check, write, publish and approval-log
    /// append) so `state` can be released during disk I/O without racing two
    /// durable writers or interleaving policy commits with approval-log entries.
    commit_gate: Mutex<()>,
    /// Serialises every state-file write, so a stale snapshot can never
    /// overwrite a newer one and two writers never share the temp file.
    write_gate: Mutex<()>,
    /// Who holds which event summary; only used with the state locked.
    event_index: Mutex<events::EventIndex>,
    /// Incremented on every state mutation; snapshots carry the value they
    /// were encoded from.
    write_generation: std::sync::atomic::AtomicU64,
    /// The newest generation that reached the disk.
    persisted_generation: std::sync::atomic::AtomicU64,
    /// Number of failed background writes since the last success.
    write_failures: std::sync::atomic::AtomicU64,
    /// When the reaper may try again to write approval log entries that a
    /// failed write left waiting.
    child_log_retry_ms: AtomicU64,
    /// When the next refusal of a persistent child may be logged.
    child_refusal_warn_ms: AtomicU64,
    /// Attempts to write waiting entries about child nodes.
    #[cfg(test)]
    child_log_attempts: AtomicU64,
    /// Copies of the state made for a persisted change.
    #[cfg(test)]
    candidate_clones: AtomicU64,
    /// Test-only switch that makes the next state write fail.
    #[cfg(test)]
    fail_next_write: std::sync::atomic::AtomicBool,
    /// Test-only switch that makes the next flush of the data directory fail.
    #[cfg(test)]
    fail_next_sync: std::sync::atomic::AtomicBool,
    /// Test-only callback invoked inside `write_state` before writing to disk.
    #[cfg(test)]
    #[allow(clippy::type_complexity)]
    on_write_state: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// Test-only callback invoked after a policy commit and before its approval-log append.
    #[cfg(test)]
    #[allow(clippy::type_complexity)]
    on_before_policy_approval: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// Test-only callback invoked after snapshotting pending child leaves and before child audit I/O.
    #[cfg(test)]
    #[allow(clippy::type_complexity)]
    on_before_child_audit_io: Mutex<Option<Arc<dyn Fn() + Send + Sync>>>,
    /// The verifiable approval log of this data directory.
    audit: Mutex<crate::audit::AuditLog>,
    /// Size of that log, for checks made while `state` is held.
    audit_fill: Arc<crate::audit::LogFill>,
    /// Reused buffer for encoding the state file.
    ///
    /// The state is written every couple of seconds on a busy control plane.
    /// Allocating a fresh buffer of the state size each time churns the heap
    /// without need and lets the allocator hold memory it cannot return, so the
    /// encoding goes into one buffer that is cleared and reused.
    persist_buffer: Mutex<Vec<u8>>,
    /// The newest immutable map snapshot, shared by every map build.
    ///
    /// Taking it is one `Arc` clone under this mutex; the state lock is only
    /// needed when the cache is older than the caller needs.
    netmap_snapshot: Mutex<Option<Arc<NetmapSnapshot>>>,
    /// Serialises snapshot builds, so a burst of pushes that all miss the cache
    /// builds one snapshot instead of one per connection.
    snapshot_gate: Mutex<()>,
    /// The changes between recent map versions, for incremental pushes.
    ///
    /// Written by the snapshot builder (which holds `snapshot_gate`) and read by
    /// every push, so the log itself is behind this mutex.
    change_log: Mutex<ChangeLog>,
    /// The last snapshot the builder produced.
    ///
    /// The snapshot cache is dropped on a retry, but the change record and the
    /// copy-on-write sharing need the snapshot that was actually built last.
    last_built: Mutex<Option<Arc<NetmapSnapshot>>>,
    /// The map version from which a snapshot must be a whole map.
    ///
    /// `refresh_maps` raises the generation and sets this before notifying
    /// sessions so a ticket refresh is always delivered as a whole map.
    force_full: AtomicU64,
    /// Push counters and the delta size histogram, for `admin status`.
    push_stats: PushStats,
    /// How long the most recent map build took, in nanoseconds.
    ///
    /// Measured on the build worker and used to bound the push coalescing
    /// window: a window shorter than a full build round would make pushes chase
    /// changes they can never catch.
    map_build_nanos: Arc<AtomicU64>,
    /// How many live control connections each node holds right now.
    ///
    /// A node may hold two while it hands over to a new connection, and the old
    /// one can finish after the new one registered. The node is only offline
    /// when this reaches zero: trusting each connection's disconnect callback
    /// would take a node offline on the old connection after its replacement
    /// had already come up, which left peers invisible in every later map.
    live_connections: Mutex<HashMap<NodeId, u32>>,
    connection_count: AtomicU64,
    node_counts: AtomicU64,
    /// When a stale map snapshot may be rebuilt, in UNIX milliseconds (0: none).
    ///
    /// During a join burst every version bump used to make every push rebuild
    /// the whole snapshot under one gate; the builds queued behind each other
    /// while registrations held the state lock, sessions stopped reading their
    /// next request and clients hit their 15 second request timeout. The push
    /// path therefore serves a snapshot at most [SNAPSHOT_REBUILD_SPACING] old
    /// and the reaper raises the generation at the deadline, which rebuilds it.
    snapshot_due_ms: AtomicU64,
    /// When a lagging compile may be retried, in UNIX milliseconds (0: none).
    ///
    /// A deferred compile keeps a node that joined after it invisible; if no
    /// further map change arrives, no push would ever carry the complete map.
    /// The reaper raises the generation once the deadline passes, which makes
    /// every watched connection pull a map again and the compile run.
    compile_due_ms: AtomicU64,
    /// The largest encoded map frame observed since the last generation change.
    ///
    /// The frame limit, not the node limit, is what bounds a fully meshed
    /// network; `admin status` reports this figure and how close it is to the
    /// limit, and the push path warns once a generation passes 80%.
    max_map_bytes: AtomicU64,
    /// The generation for which the 80% warning was already logged (0: none).
    max_map_warned_version: AtomicU64,
    /// Accepted connections that have not registered yet.
    ///
    /// A join burst queues here before it turns into registrations, so the figure
    /// tells an operator whether the control plane is slow or the network is
    /// idle. It is a relaxed counter: statistics never order against it.
    pending_registrations: AtomicU64,
    #[cfg(feature = "lab-counters")]
    lab_counters: LabCounters,
    /// The most recent map build times, for the push percentiles in admin stats.
    build_times: Mutex<BuildTimes>,
    /// How many relay sessions the embedded relay holds, when one runs.
    ///
    /// The server does not bind the relay and must not depend on its type: main
    /// hands over this handle so statistics can include the relay.
    relay_sessions: Mutex<Option<Arc<dyn RelaySessionCount>>>,
    /// Ephemeral peer-relay runtime state and per-connection push channels.
    peer_relay: Mutex<PeerRelayHub>,
    /// The server's own handle, for work that runs on a build thread.
    ///
    /// Taking a snapshot may compile the policy and scan the node table: both
    /// are O(N) with a std mutex in between and must never run on a tokio
    /// worker, or a burst of connections starves the accept loop and the
    /// handshakes. A push therefore hands the whole snapshot-and-encode job to
    /// the build pool, which needs an owning handle to the server.
    self_ref: Weak<Server>,
}

struct ApprovalSnapshot {
    policy_version: u64,
    policy_sha256: String,
    signed_digest: Option<String>,
    policy_approval: Option<latchet_audit::Leaf>,
    child_leaves: Vec<Vec<u8>>,
}

/// How long peer relaying waits for a node to come back: for a host whose
/// control connection ended, and after a start for the first path reports.
const PEER_RELAY_GRACE: Duration = Duration::from_secs(if cfg!(test) { 0 } else { 10 });

#[derive(Default)]
struct PeerRelayHub {
    /// [PEER_RELAY_GRACE]; the tests that are about it set their own.
    grace: Duration,
    /// Hosts without a control connection, and until when they stay hosts.
    departed: HashMap<NodeId, Instant>,
    /// Until when after a start nothing takes a relay or the right to host away.
    settle_until: Option<Instant>,
    index: RelayIndex,
    runtimes: HashMap<NodeId, RuntimeNodeState>,
    subscribers: HashMap<NodeId, Vec<tokio::sync::mpsc::Sender<PushEvent>>>,
    /// Until when an expensive rebuild keeps the next one waiting.
    rebuild_after: Option<Instant>,
    /// A rebuild was put off; the reaper runs it.
    rebuild_due: bool,
}

impl PeerRelayHub {
    /// Whether the last rebuild was too expensive to follow with another one
    /// yet. Every joining and leaving node asks for a rebuild, so without the
    /// wait a burst holds this lock, and the control workers with it, for
    /// longer than a start waits.
    fn put_off_rebuild(&mut self) -> bool {
        let wait = self.rebuild_after.is_some_and(|at| Instant::now() < at);
        self.rebuild_due |= wait;
        wait
    }
}

impl Server {
    /// Loads the state and the server key from a data directory.
    pub fn open(data_dir: &Path) -> Result<Arc<Self>, StartupError> {
        let keys = keys::ServerKeys::load(data_dir)?;
        let state_bytes = fs::read(data_dir.join(SERVER_STATE_FILE))?;
        let mut state = ServerState::decode(&state_bytes)?;
        let policy_bytes = state.policy_json.as_bytes().to_vec();
        let actual = sha256_hex(&policy_bytes);
        if actual != state.policy_sha256 {
            return Err(StartupError::PolicyModified {
                expected: state.policy_sha256.clone(),
                actual,
            });
        }
        state.policy_document = PolicyDocument::parse_json_with_ingress_port_range(
            &policy_bytes,
            state.config.ingress_port_min,
            state.config.ingress_port_max,
        )
        .map_err(|error| {
            StartupError::Corrupt(format!("The policy file is not a valid document: {error}."))
        })?;
        state.policy_json = String::from_utf8(policy_bytes)
            .map_err(|_| StartupError::Corrupt("The policy file is not UTF-8.".to_owned()))?;
        // A locked network refuses to run unless the policy file is exactly the
        // document the stored signed policy covers. An edited file is either a
        // mistake or an attack; neither may reach the nodes as a valid policy.
        if let Some(lock) = &state.lock {
            let policy = lock
                .verified_policy()
                .map_err(|error| StartupError::Corrupt(error.message))?;
            if policy.policy_bytes != state.policy_json.as_bytes() {
                return Err(StartupError::Corrupt(
                    "The signed policy does not match the policy file.".to_owned(),
                ));
            }
        }

        // A restart loses every control connection, so every node starts
        // offline. A paused one stays paused and kept; an ephemeral one gets
        // longer than usual, because after an outage its next attempt may be a
        // full backoff away.
        let clock_base_ms = unix_millis();
        let clock_started = Instant::now();
        let now = clock_base_ms / 1000;
        for node in &mut state.nodes {
            node.online = false;
            node.offline_since = (!node.paused).then(|| now + EPHEMERAL_GRACE_SECS);
        }
        // The map counter must move past anything a node may have applied
        // before: running nodes ignore a map that is not newer than theirs.
        // After a crash the state file only lags by the margin, but a restored
        // backup can be far behind, which only the clock in milliseconds is
        // sure to pass, as the counter moves once per change.
        state.netmap_version = state
            .netmap_version
            .saturating_add(RESTART_VERSION_MARGIN)
            .max(clock_base_ms);

        // A new network has no relays to lose.
        let settle_until = (!state.nodes.is_empty()).then(|| clock_started + PEER_RELAY_GRACE);
        let version = state.netmap_version;
        let mut audit = crate::audit::AuditLog::open(data_dir, &state.network.id.to_text())
            .map_err(startup_error)?;
        Self::reconcile_unless_full(&mut state, &mut audit).map_err(startup_error)?;
        let server = Arc::new_cyclic(|self_ref| Self {
            self_ref: self_ref.clone(),
            data_dir: data_dir.to_path_buf(),
            keys: Arc::new(keys),
            audit_fill: audit.fill(),
            audit: Mutex::new(audit),
            state: Mutex::new(state),
            published_map_version: AtomicU64::new(version),
            map_watchers: Mutex::new(HashMap::new()),
            access_request_rates: Mutex::new(access_requests::AccessRequestRateTable::default()),
            access_request_log: Mutex::new(()),
            access_request_watchers: Mutex::new(HashMap::new()),
            compiled: Mutex::new(None),
            compile_gate: Mutex::new(()),
            compile_count: std::sync::atomic::AtomicU64::new(0),
            #[cfg(test)]
            compile_threshold_nanos: AtomicU64::new(POLICY_COMPILE_THRESHOLD.as_nanos() as u64),
            clock_base_ms: AtomicU64::new(clock_base_ms),
            clock_started,
            registrations: Mutex::default(),
            registration_wake: tokio::sync::Notify::new(),
            commit_gate: Mutex::new(()),
            write_gate: Mutex::new(()),
            write_generation: std::sync::atomic::AtomicU64::new(0),
            persisted_generation: std::sync::atomic::AtomicU64::new(0),
            event_index: Mutex::default(),
            write_failures: std::sync::atomic::AtomicU64::new(0),
            child_log_retry_ms: AtomicU64::new(0),
            child_refusal_warn_ms: AtomicU64::new(0),
            #[cfg(test)]
            child_log_attempts: AtomicU64::new(0),
            #[cfg(test)]
            candidate_clones: AtomicU64::new(0),
            #[cfg(test)]
            fail_next_write: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            fail_next_sync: std::sync::atomic::AtomicBool::new(false),
            #[cfg(test)]
            on_write_state: Mutex::new(None),
            #[cfg(test)]
            on_before_policy_approval: Mutex::new(None),
            #[cfg(test)]
            on_before_child_audit_io: Mutex::new(None),
            persist_buffer: Mutex::new(Vec::new()),
            netmap_snapshot: Mutex::new(None),
            snapshot_gate: Mutex::new(()),
            change_log: Mutex::new(ChangeLog::new()),
            last_built: Mutex::new(None),
            force_full: AtomicU64::new(0),
            push_stats: PushStats::default(),
            map_build_nanos: Arc::new(AtomicU64::new(0)),
            live_connections: Mutex::new(HashMap::new()),
            connection_count: AtomicU64::new(0),
            node_counts: AtomicU64::new(0),
            snapshot_due_ms: AtomicU64::new(0),
            compile_due_ms: AtomicU64::new(0),
            max_map_bytes: AtomicU64::new(0),
            max_map_warned_version: AtomicU64::new(0),
            pending_registrations: AtomicU64::new(0),
            #[cfg(feature = "lab-counters")]
            lab_counters: LabCounters::default(),
            build_times: Mutex::new(BuildTimes::new()),
            relay_sessions: Mutex::new(None),
            peer_relay: Mutex::new(PeerRelayHub {
                grace: PEER_RELAY_GRACE,
                settle_until,
                ..PeerRelayHub::default()
            }),
        });
        {
            // Reap first, then persist once: the bumped counter has to reach the
            // file so a second restart starts from a stable value, and a node
            // that expired while the server was down must not come back.
            let mut guard = server.lock();
            server.reap_locked(&mut guard, now).map_err(startup_error)?;
            server.publish_node_counts(&guard);
            drop(guard);
            server.flush().map_err(startup_error)?;
            let _ = server.log_child_leaves();
        }
        Ok(server)
    }

    /// The data directory this server owns.
    pub fn data_dir(&self) -> &Path {
        &self.data_dir
    }

    /// The server keys used for TLS and relay tickets.
    pub fn keys(&self) -> &keys::ServerKeys {
        &self.keys
    }

    /// A shared handle to the server keys, for the control listener.
    pub fn keys_handle(&self) -> Arc<keys::ServerKeys> {
        Arc::clone(&self.keys)
    }

    /// Announces a next server key that takes over at `at`.
    ///
    /// The key is written to the data directory before it is installed, so a
    /// crash between the two leaves a recorded rotation that the next start
    /// picks up. The map generation moves once, so connected nodes receive the
    /// announcement with the next push instead of waiting for another change.
    pub fn rotate_server_key(&self, at: u64) -> Result<serde_json::Value, ErrorObject> {
        let now = unix_now();
        let config = self.config();
        let lead = config.rotation_lead_secs.max(1);
        if at < now.saturating_add(lead) {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("The switch time is less than {} seconds from now.", lead),
            )
            .with_hint(
                "Pass a later --at, so every node has time to receive and verify the announcement.",
            ));
        }
        if let Some((_, declared)) = self.keys.switch() {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                "This data directory already has an announced next server key.".to_owned(),
            )
            .with_hint(format!(
                "The recorded switch time is {declared}; a second rotation needs a fresh data directory."
            )));
        }
        let next = keys::write_rotation(&self.data_dir, at).map_err(|error| {
            ErrorObject::new(
                ErrorCode::IoError,
                format!("The next server key could not be written: {error}."),
            )
        })?;
        let next_id = next.node_id();
        self.keys.set_next(next, at);
        self.update(true, true, |_| Ok(()))?;
        Ok(serde_json::json!({
            "next_server_key": next_id.to_hex(),
            "switch_at": at,
            "current_server_key": self.keys.node_id(now).to_hex(),
        }))
    }

    fn subscribe_netmap(&self, network: &NetworkId) -> watch::Receiver<u64> {
        let state = self.lock();
        if *network != state.network.id {
            // Registration can race network removal. A closed receiver asks
            // the session to resolve the reason through netmap_for.
            return watch::channel(0).1;
        }
        self.map_watchers
            .lock()
            .unwrap()
            .entry(*network)
            .or_insert_with(|| watch::channel(self.current_netmap_version()).0)
            .subscribe()
    }

    fn publish_netmap_version(&self, state: &ServerState) {
        self.published_map_version
            .store(state.netmap_version, Ordering::Release);
        let watchers = self.map_watchers.lock().unwrap();
        if let Some(sender) = watchers.get(&state.network.id) {
            sender.send_replace(state.netmap_version);
        }
    }

    /// The current configuration, copied out of the state.
    pub fn config(&self) -> ServerConfig {
        self.lock().config.clone()
    }

    /// The current state, cloned for tests and the admin output.
    pub fn snapshot(&self) -> ServerState {
        self.lock().clone()
    }

    fn lock(&self) -> MutexGuard<'_, ServerState> {
        #[cfg(feature = "lab-counters")]
        let started = Instant::now();
        // A panic while holding the lock leaves the file on disk intact; the
        // state is only replaced after a successful write, so recovering from
        // the poison is the least surprising behaviour.
        let guard = self
            .state
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        #[cfg(feature = "lab-counters")]
        self.lab_counters.state_lock_wait(started.elapsed());
        guard
    }

    fn lock_commit_gate(&self) -> MutexGuard<'_, ()> {
        self.commit_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
    }

    /// Clones `Server::state` under the state lock so validation and disk I/O
    /// can run without holding `Server::state`.
    fn begin_durable_commit(&self) -> (ServerState, u64) {
        let guard = self.lock();
        #[cfg(test)]
        self.candidate_clones.fetch_add(1, Ordering::Relaxed);
        let base_generation = self.write_generation.load(Ordering::Acquire);
        let candidate = guard.clone();
        drop(guard);
        (candidate, base_generation)
    }

    /// Copies runtime fields that can change while `Server::state` is unlocked
    /// during disk I/O from the live state onto the committed candidate.
    fn merge_runtime_state(candidate: &mut ServerState, live: &mut ServerState) {
        candidate.events = std::mem::take(&mut live.events);
        candidate.config.peer_relay_enabled = live.config.peer_relay_enabled;
        candidate.config.last_run_address = std::mem::take(&mut live.config.last_run_address);
        let mut live_nodes: HashMap<NodeId, &mut NodeRecord> =
            live.nodes.iter_mut().map(|node| (node.id, node)).collect();
        for node in &mut candidate.nodes {
            let Some(live_node) = live_nodes.get_mut(&node.id) else {
                continue;
            };
            node.endpoints = std::mem::take(&mut live_node.endpoints);
            node.home_relay = live_node
                .home_relay
                .take()
                .filter(|id| candidate.relays.iter().any(|r| &r.id == id));
            node.services = std::mem::take(&mut live_node.services);
            node.offers = std::mem::take(&mut live_node.offers);
            node.last_seen = live_node.last_seen;
            node.online = live_node.online;
            node.paused = live_node.paused;
            node.offline_since = live_node.offline_since;
            node.peer_relay_excluded = live_node.peer_relay_excluded;
        }
    }

    /// Publishes a persisted candidate into `Server::state`, preserving runtime
    /// updates that landed while `Server::state` was unlocked during I/O.
    fn finish_durable_commit(&self, mut candidate: ServerState, bump_maps: bool, force_full: bool) {
        let mut state = self.lock();
        Self::merge_runtime_state(&mut candidate, &mut state);
        let min_version = if bump_maps {
            state.netmap_version.saturating_add(1)
        } else {
            state.netmap_version
        };
        if candidate.netmap_version < min_version {
            candidate.netmap_version = min_version;
        }
        if force_full {
            self.force_full
                .fetch_max(candidate.netmap_version, Ordering::Relaxed);
        }
        self.mark_changed();
        *state = candidate;
        if bump_maps {
            self.publish_node_counts(&state);
            self.publish_netmap_version(&state);
        }
    }

    /// Runs a durable mutation under the caller's `commit_gate`, releasing
    /// `Server::state` during validation, JSON encoding and disk writes.
    fn commit_durable_if<T>(
        &self,
        _commit: &MutexGuard<'_, ()>,
        bump_maps: bool,
        force_full: bool,
        change: impl FnOnce(&mut ServerState) -> Result<(T, bool), ErrorObject>,
    ) -> Result<T, ErrorObject> {
        let (result, synced) = self.commit_published(bump_maps, force_full, change)?;
        synced?;
        Ok(result)
    }

    /// Commits a durable mutation and reports separately whether it is flushed.
    ///
    /// The outer error means that nothing changed. The inner one means that the
    /// new state file is in place and in effect, but the directory could not be
    /// flushed. Memory has to follow the file then: keeping the old state would
    /// go on admitting a node whose removal is already on disk, and the next
    /// background write would put that node back.
    fn commit_published<T>(
        &self,
        bump_maps: bool,
        force_full: bool,
        change: impl FnOnce(&mut ServerState) -> Result<(T, bool), ErrorObject>,
    ) -> Result<(T, Result<(), ErrorObject>), ErrorObject> {
        let (mut candidate, base_generation) = self.begin_durable_commit();
        let (result, should_commit) = change(&mut candidate)?;
        if !should_commit {
            return Ok((result, Ok(())));
        }
        if bump_maps {
            candidate.netmap_version = candidate.netmap_version.saturating_add(1);
        }
        let bytes = self.encode_state(&candidate)?;
        let synced = match self.write_state(base_generation + 1, &bytes) {
            Ok(()) => Ok(()),
            Err(StateWriteError::NotReplaced(error)) => return Err(error),
            Err(StateWriteError::NotSynced(error)) => Err(error.with_hint(
                "The change is in effect. The server keeps trying to save it; check the disk that holds its data directory.",
            )),
        };
        self.finish_durable_commit(candidate, bump_maps, force_full);
        Ok((result, synced))
    }

    fn commit_durable<T>(
        &self,
        commit: &MutexGuard<'_, ()>,
        bump_maps: bool,
        force_full: bool,
        change: impl FnOnce(&mut ServerState) -> Result<T, ErrorObject>,
    ) -> Result<T, ErrorObject> {
        self.commit_durable_if(commit, bump_maps, force_full, |state| {
            Ok((change(state)?, true))
        })
    }

    /// [`Self::commit_published`] for a change whose later steps have to run
    /// once it is in effect: a repeated call would find the change made already
    /// and never reach them.
    fn update_published<T>(
        &self,
        bump_maps: bool,
        change: impl FnOnce(&mut ServerState) -> Result<T, ErrorObject>,
    ) -> Result<(T, Result<(), ErrorObject>), ErrorObject> {
        let _commit = self.lock_commit_gate();
        self.commit_published(bump_maps, false, |state| Ok((change(state)?, true)))
    }

    /// Applies one change, optionally persists it and bumps the map generation.
    fn update<T>(
        &self,
        persist: bool,
        bump_maps: bool,
        change: impl FnOnce(&mut ServerState) -> Result<T, ErrorObject>,
    ) -> Result<T, ErrorObject> {
        if persist {
            let commit = self.lock_commit_gate();
            return self.commit_durable(&commit, bump_maps, false, change);
        }
        let mut guard = self.lock();
        let result = change(&mut guard)?;
        self.mark_changed();
        if bump_maps {
            guard.netmap_version = guard.netmap_version.saturating_add(1);
            self.publish_netmap_version(&guard);
        }
        Ok(result)
    }

    /// Publishes a candidate once the state file holds it.
    fn commit_candidate(
        &self,
        state: &mut ServerState,
        mut candidate: ServerState,
        bump_maps: bool,
    ) -> Result<(), ErrorObject> {
        if bump_maps {
            candidate.netmap_version = candidate.netmap_version.saturating_add(1);
        }
        let generation = self.write_generation.load(Ordering::Acquire) + 1;
        let bytes = self.encode_state(&candidate)?;
        match self.write_state(generation, &bytes) {
            Ok(()) => {}
            Err(StateWriteError::NotReplaced(error)) => return Err(error),
            // Refused now, the change would still be there after a restart. The
            // background writer keeps trying to save it.
            Err(StateWriteError::NotSynced(error)) => {
                tracing::warn!(error = %error.message, "a change is in effect but not safely stored yet");
            }
        }
        self.mark_changed();
        *state = candidate;
        if bump_maps {
            self.publish_node_counts(state);
            self.publish_netmap_version(state);
        }
        Ok(())
    }

    fn update_batched<T>(
        &self,
        bump_maps: bool,
        change: impl FnOnce(&mut ServerState) -> Result<T, ErrorObject>,
    ) -> Result<T, ErrorObject> {
        self.update(false, bump_maps, change)
    }

    // Call with the state locked so each snapshot carries its own generation.
    fn mark_changed(&self) -> u64 {
        self.write_generation.fetch_add(1, Ordering::AcqRel) + 1
    }

    /// Writes runtime changes not already included in a committed generation.
    pub fn flush_dirty(&self) -> Result<(), ErrorObject> {
        let _commit = self.lock_commit_gate();
        let (generation, candidate) = {
            let guard = self.lock();
            let generation = self.write_generation.load(Ordering::Acquire);
            if generation <= self.persisted_generation.load(Ordering::Acquire) {
                return Ok(());
            }
            (generation, guard.clone())
        };
        let bytes = self.encode_state(&candidate)?;
        let result = self.write_state(generation, &bytes);
        if result.is_err() {
            self.write_failures.fetch_add(1, Ordering::Relaxed);
        } else {
            self.write_failures.store(0, Ordering::Relaxed);
        }
        Ok(result?)
    }

    /// Runs the flusher until the task is aborted.
    pub fn start_persistence(self: &Arc<Self>) -> tokio::task::JoinHandle<()> {
        let server = Arc::clone(self);
        tokio::spawn(async move {
            let mut ticks = tokio::time::interval_at(
                tokio::time::Instant::now() + DIRTY_FLUSH_INTERVAL,
                DIRTY_FLUSH_INTERVAL,
            );
            ticks.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
            loop {
                tokio::select! {
                    _ = ticks.tick() => {}
                    _ = server.registration_wake.notified() => {}
                }
                let server = Arc::clone(&server);
                if let Err(error) =
                    tokio::task::spawn_blocking(move || server.persistence_tick()).await
                {
                    tracing::error!(%error, "the state writer stopped");
                    break;
                }
            }
        })
    }

    /// Encodes the state under the caller's lock.
    fn encode_state(&self, state: &ServerState) -> Result<Vec<u8>, ErrorObject> {
        let mut bytes = self.persist_buffer.lock().expect("persist buffer");
        bytes.clear();
        serde_json::to_writer(&mut *bytes, state).map_err(|error| {
            ErrorObject::new(
                ErrorCode::Internal,
                format!("The server state could not be encoded: {error}."),
            )
        })?;
        Ok(bytes.clone())
    }

    /// Writes encoded state atomically, skipping an older snapshot.
    fn write_state(&self, generation: u64, bytes: &[u8]) -> Result<(), StateWriteError> {
        #[cfg(test)]
        {
            let hook = self
                .on_write_state
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone();
            if let Some(hook) = hook {
                hook();
            }
            if self
                .fail_next_write
                .swap(false, std::sync::atomic::Ordering::AcqRel)
            {
                return Err(StateWriteError::NotReplaced(ErrorObject::new(
                    ErrorCode::IoError,
                    "a test made this write fail".to_owned(),
                )));
            }
        }
        let _gate = self.write_gate.lock().expect("write gate");
        if generation
            <= self
                .persisted_generation
                .load(std::sync::atomic::Ordering::Acquire)
        {
            return Ok(());
        }
        let path = self.data_dir.join(SERVER_STATE_FILE);
        replace_private(&path, bytes).map_err(|error| {
            StateWriteError::NotReplaced(ErrorObject::new(
                ErrorCode::IoError,
                format!("The server state file could not be written: {error}."),
            ))
        })?;
        let synced = sync_parent(&path);
        #[cfg(test)]
        let synced = if self.fail_next_sync.swap(false, Ordering::AcqRel) {
            Err(std::io::Error::other("a test made this flush fail"))
        } else {
            synced
        };
        // The generation stays unpersisted on failure, so the next write runs.
        synced.map_err(|error| {
            StateWriteError::NotSynced(ErrorObject::new(
                ErrorCode::IoError,
                format!("The server state file was replaced but not flushed to disk: {error}."),
            ))
        })?;
        self.persisted_generation
            .store(generation, std::sync::atomic::Ordering::Release);
        Ok(())
    }

    fn flush_with_commit_gate(&self, _commit: &MutexGuard<'_, ()>) -> Result<(), ErrorObject> {
        let (generation, candidate) = {
            let guard = self.lock();
            let generation = self.mark_changed();
            (generation, guard.clone())
        };
        let bytes = self.encode_state(&candidate)?;
        Ok(self.write_state(generation, &bytes)?)
    }

    /// Flushes the state file on shutdown.
    pub fn flush(&self) -> Result<(), ErrorObject> {
        let commit = self.lock_commit_gate();
        self.flush_with_commit_gate(&commit)
    }

    /// Records this run's control address in the state.
    ///
    /// Called after the final save on shutdown, so the write lands in the same
    /// file the run leaves behind. A restart on the same address then stays
    /// quiet; a restart on a different address — a moved service, or a data
    /// directory that cold standby carried to another machine while the old
    /// one still serves — warns at startup instead.
    pub fn set_last_run_address(&self, address: &str) -> Result<(), ErrorObject> {
        let mut guard = self.lock();
        if guard.config.last_run_address == address {
            return Ok(());
        }
        guard.config.last_run_address = address.to_owned();
        self.mark_changed();
        Ok(())
    }

    /// The compiled policy of the current policy inputs.
    ///
    /// A compile is proportional to the pairs the policy allows: half a second
    /// for a permissive policy over five hundred nodes, and a connection asks
    /// for a map on every generation. The result is therefore cached per set of
    /// policy inputs and reused across the many map generations that only move
    /// endpoints, services or liveness.
    ///
    /// The compile runs without the state lock, so registrations and map pulls
    /// continue while one connection pays for it, and only one runs at a time.
    fn compiled(&self) -> Result<Compile, ErrorObject> {
        let now = unix_now();
        if let Some(hit) = self.cached_compiled(now) {
            return Ok(hit);
        }
        let _gate = self
            .compile_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        #[cfg(feature = "lab-counters")]
        let _occupancy =
            CompileGateOccupancy(&self.lab_counters.compile_gate_busy_ns, Instant::now());
        // A compile that landed while this caller waited for the gate is the
        // one to use: only the cache knows what the inputs currently are.
        if let Some(hit) = self.cached_compiled(now) {
            return Ok(hit);
        }
        let (document, nodes, key) = {
            let guard = self.lock();
            if let Some(hit) = self.compiled_hit(&guard, now) {
                return Ok(hit);
            }
            (
                guard.policy_document.clone(),
                node_infos(&guard),
                compiled_key(&guard, now),
            )
        };
        self.compile_count
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        let started = Instant::now();
        // Compile the already-applied policy without the per-pair port bound so
        // a server restarted with a previously accepted over-limit policy can
        // still serve maps to unaffected nodes while an operator replaces it.
        let compiled = policy::compile_applied(&document, &nodes, now);
        let cost = started.elapsed();
        #[cfg(feature = "lab-counters")]
        self.lab_counters
            .compile_times
            .lock()
            .unwrap()
            .record(cost.as_nanos() as u64);
        let compiled = Arc::new(compiled.map_err(|error| error.to_error_object())?);
        self.install_compiled(key, cost, Arc::clone(&compiled));
        Ok(Compile {
            policy: compiled,
            policy_generation: key.policy_generation,
            selector_generation: key.selector_generation,
            lagging_until_ms: None,
        })
    }

    /// The cached compile, while it is still the right one for the state.
    ///
    /// A compile that only lags a moved node set is served for
    /// [POLICY_COMPILE_SPACING]: the map looks its peers up in the live node
    /// list, so the lag can only hide a node, never allow one. A replaced
    /// policy document is never served stale, because a policy change is an
    /// operator decision that has to reach the maps immediately.
    fn cached_compiled(&self, now: u64) -> Option<Compile> {
        let guard = self.lock();
        let hit = self.compiled_hit(&guard, now);
        drop(guard);
        hit
    }

    /// [Server::cached_compiled] for a caller that already holds the state lock.
    fn compiled_hit(&self, state: &ServerState, now: u64) -> Option<Compile> {
        let key = compiled_key(state, now);
        let cache = self
            .compiled
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let entry = cache.as_ref()?;
        if entry.key.policy_generation != key.policy_generation {
            return None;
        }
        if entry.key == key {
            return Some(Compile {
                policy: Arc::clone(&entry.compiled),
                policy_generation: key.policy_generation,
                selector_generation: entry.key.selector_generation,
                lagging_until_ms: None,
            });
        }
        // Only the node set or the clock moved. Recompiling a cheap policy is
        // invisible and keeps the map exact, so it always happens; an expensive
        // one waits, or a registration burst would compile back to back and
        // starve everything else. The wait is remembered so the reaper can pull
        // the map again when the wait is over, even on an idle network.
        // A router that left is another matter: its routes would name a node the
        // map does not have, and every node using them would reject the map.
        let router_left = || {
            entry.compiled.routes().iter().any(|route| {
                route
                    .routers()
                    .any(|router| !state.nodes.iter().any(|node| node.id == router))
            })
        };
        if entry.cost >= self.expensive_build() && !router_left() {
            let spacing = POLICY_COMPILE_SPACING.max(entry.cost);
            let elapsed = entry.finished_at.elapsed();
            if elapsed < spacing {
                let remaining = spacing - elapsed;
                return Some(Compile {
                    policy: Arc::clone(&entry.compiled),
                    policy_generation: key.policy_generation,
                    selector_generation: entry.key.selector_generation,
                    lagging_until_ms: Some(retry_time(remaining)),
                });
            }
        }
        None
    }

    /// The cost from which a build over the whole network is spaced out.
    fn expensive_build(&self) -> Duration {
        #[cfg(not(test))]
        let threshold = POLICY_COMPILE_THRESHOLD;
        #[cfg(test)]
        let threshold = Duration::from_nanos(self.compile_threshold_nanos.load(Ordering::Relaxed));
        threshold
    }

    /// Stores a compile and raises the map generation when it is news.
    ///
    /// The generation bump is what makes a deferred compile reach the nodes: a
    /// registration that happened after the compile would otherwise keep the
    /// older view until something else moved the generation.
    fn install_compiled(&self, key: CompiledKey, cost: Duration, compiled: Arc<CompiledPolicy>) {
        let newer = {
            let mut cache = self
                .compiled
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let newer = match cache.as_ref() {
                // Another caller may have compiled a newer state while this one
                // was working; the newer result wins and no generation goes
                // backwards.
                Some(entry) if key.is_older_than(entry.key) => return,
                Some(entry) => entry.key.generations() != key.generations(),
                None => true,
            };
            *cache = Some(CompiledCache {
                key,
                finished_at: Instant::now(),
                cost,
                compiled: Arc::clone(&compiled),
            });
            newer
        };
        if !newer {
            return;
        }
        // A fresh compile supersedes any deferred retry.
        self.compile_due_ms.store(0, Ordering::Relaxed);
        let mut guard = self.lock();
        guard.netmap_version = guard.netmap_version.saturating_add(1);
        self.mark_changed();
        self.publish_netmap_version(&guard);
        // A tag edit can change relay scopes even when the policy document
        // stays the same. Use the compile that reached the map, including a deferred one.
        if guard.policy_generation == key.policy_generation {
            self.rebuild_peer_relays(guard, compiled, false, true);
        }
    }

    /// Creates a new network in an empty data directory.
    pub fn init(options: &InitOptions) -> Result<InitReport, ErrorObject> {
        let data_dir = &options.data_dir;
        if data_dir.join(SERVER_STATE_FILE).exists() {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                "The data directory already contains an initialized server.".to_owned(),
            )
            .with_hint("Use a different directory, or start the existing server with `run`."));
        }
        // Nodes read a signed policy with the default port range, so a locked
        // network could never sign one that uses a lower port.
        if options.lock
            && options.ingress_port_min < latchet_proto::policy::DEFAULT_INGRESS_PORT_MIN
        {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                "A locked network does not support public ports below 1024.",
            )
            .with_hint("Leave out --ingress-port-min, or initialise the network without --lock."));
        }
        fs::create_dir_all(data_dir)
            .map_err(|error| init_path_error("created", data_dir, error))?;
        fs::set_permissions(data_dir, fs::Permissions::from_mode(0o700))
            .map_err(|error| init_path_error("made owner-only", data_dir, error))?;
        if let Some(address) = options.relay.as_deref() {
            validate_relay_address(address)?;
        }
        validate_relay_limits(&options.relay_limits)?;
        let config = ServerConfig {
            listen: options.listen.clone(),
            advertise: options.advertise.clone(),
            advertise_extra: options.advertise_extra.clone(),
            rotation_lead_secs: options.rotation_lead_secs.max(1),
            relay: options.relay.clone(),
            relay_advertise: options.relay_advertise.clone(),
            last_run_address: options.last_run_address.clone(),
            relay_limits: options.relay_limits,
            ingress_port_min: options.ingress_port_min,
            ingress_port_max: options.ingress_port_max,
            ticket_lifetime_secs: options.ticket_lifetime_secs,
            peer_relay_enabled: true,
        };
        // The network id comes first because a locked network's key proof binds
        // the key file to it.
        let network = Network {
            id: generate_network_id().map_err(|error| {
                ErrorObject::new(
                    ErrorCode::Internal,
                    format!("The network id could not be generated: {error}."),
                )
            })?,
            suffix: latchet_proto::naming::DOMAIN_SUFFIX.to_owned(),
        };
        let key = ServerKey::generate().map_err(|error| {
            ErrorObject::new(
                ErrorCode::Internal,
                format!("The server key could not be generated: {error}."),
            )
        })?;
        key.save(data_dir).map_err(|error| {
            init_path_error("written to", data_dir, io::Error::other(error.to_string()))
        })?;
        let document = policy::first_run_policy();
        let limits = PolicyLimits::new(config.ingress_port_min, config.ingress_port_max)
            .map_err(|error| error.to_error_object())?;
        let now = unix_now();
        let policy_json = serde_json::to_vec_pretty(&document).map_err(|error| {
            ErrorObject::new(
                ErrorCode::Internal,
                format!("The starting policy could not be encoded: {error}."),
            )
        })?;
        policy::validate_apply(&document, &[] as &[NodeInfo], &limits, now)
            .map_err(|error| error.to_error_object())?;
        let policy_sha256 = sha256_hex(&policy_json);
        let policy_json = String::from_utf8(policy_json).map_err(|_| {
            ErrorObject::new(
                ErrorCode::Internal,
                "The starting policy is not UTF-8.".to_owned(),
            )
        })?;

        // A locked network signs its starting policy with the operator's key
        // and stores only the public half; the private half is written to the
        // file the operator named and never read back into this process.
        let lock_state = match (options.lock, options.network_key_out.as_deref()) {
            (true, Some(network_key_out)) => {
                let network_key = crate::lock::generate_network_key(network.id, network_key_out)?;
                let starting = latchet_proto::lock::SignedPolicy {
                    version: 1,
                    policy_bytes: policy_json.as_bytes().to_vec(),
                    revoked_grants: Vec::new(),
                    revoked_nodes: Vec::new(),
                    not_after: None,
                    revoked_before: 0,
                };
                let signature = crate::lock::sign_policy(network_key_out, &starting)?;
                let signed_policy = crate::lock::encode_signed_policy(&starting, &signature)?;
                crate::lock::init_policy_signer(network_key_out, &signed_policy)?;
                Some(crate::lock::LockState {
                    network_key,
                    signed_policy,
                    members: Vec::new(),
                    revoked_grants: Vec::new(),
                    revoked_nodes: Vec::new(),
                    checked: Default::default(),
                })
            }
            (true, None) => {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    "A locked network needs a file for its network key.",
                )
                .with_hint("Pass --network-key-out FILE; the private half is written there and never stored in the data directory."))
            }
            (false, Some(_)) => {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    "--network-key-out belongs to a locked network.",
                )
                .with_hint("Pass --lock as well, or drop --network-key-out."))
            }
            (false, None) => None,
        };
        let (mut join_key, secret) = keys::create_join_key(
            1,
            JoinKeyRequest {
                tags: Vec::new(),
                ephemeral: false,
                reusable: true,
                ttl_secs: None,
                max_uses: None,
                delegable: None,
            },
            now,
        )?;
        // The token names the primary control address and up to four more. The
        // list is validated here so a bad --advertise fails init instead of
        // failing the node that later reads the token.
        let endpoints = control_endpoints(&config).map_err(|message| {
            ErrorObject::new(ErrorCode::InvalidArgument, message).with_hint(
                "Pass --advertise as a hostname or IP address, optionally with :port (for example net.example.com or net.example.com:7300).",
            )
        })?;
        let (endpoint, additional_endpoints) = endpoints
            .split_first()
            .expect("a network names at least one control endpoint");
        let token = match (lock_state.as_ref(), options.network_key_out.as_deref()) {
            (Some(lock), Some(network_key_out)) => {
                // The starting policy is version 1, so the first grant is issued
                // at version 1 and every node that joins with it accepts no older
                // signed policy.
                let new_grant =
                    crate::lock::new_grant(network_key_out, Vec::new(), false, None, 1, 1, None)?;
                join_key.lock_grant = Some(latchet_proto::b64::encode(
                    &new_grant.grant.encode_signed(&new_grant.grant_signature),
                ));
                latchet_proto::identity::JoinToken::new_locked(
                    endpoint.clone(),
                    key.node_id(),
                    secret,
                    latchet_proto::identity::LockMaterial {
                        network_key: lock.network_key,
                        grant: new_grant.grant,
                        grant_signature: new_grant.grant_signature,
                        admission_key: new_grant.admission_key,
                    },
                )
                .with_additional_endpoints(additional_endpoints.to_vec())
            }
            _ => keys::join_token(&endpoints, key.node_id(), &secret),
        };
        let state = ServerState {
            schema_version: STATE_SCHEMA_VERSION,
            config,
            network,
            nodes: Vec::new(),
            tombstones: Vec::new(),
            join_keys: vec![join_key],
            relays: Vec::new(),
            policy_sha256,
            policy_document: document,
            policy_json,
            proposals: Vec::new(),
            next_proposal_id: 1,
            next_join_key_id: 2,
            netmap_version: 1,
            policy_version: 1,
            policy_approval: None,
            child_leaves: Vec::new(),
            policy_generation: 0,
            selector_generation: 0,
            events: Arc::new(Vec::new()),
            lock: lock_state,
            names: Vec::new(),
            access_requests: Vec::new(),
            next_access_request_id: 1,
        };
        let bytes = serde_json::to_vec(&state).map_err(|error| {
            ErrorObject::new(
                ErrorCode::Internal,
                format!("The server state could not be encoded: {error}."),
            )
        })?;
        let state_path = data_dir.join(SERVER_STATE_FILE);
        write_atomic_private(&state_path, &bytes)
            .map_err(|error| init_path_error("written", &state_path, error))?;
        // The approval log starts empty: init itself is not a policy apply, and
        // the initial policy is version 1 without an entry.
        crate::audit::AuditLog::create(data_dir, &state.network.id.to_text())?;
        Ok(InitReport {
            data_dir: data_dir.clone(),
            network_id: state.network.id,
            server_key: key.node_id(),
            join_key_id: "k1".to_owned(),
            token: token.encode(),
        })
    }
}

/// Input of the init command.
#[derive(Debug, Clone)]
pub struct InitOptions {
    /// Data directory to create.
    pub data_dir: PathBuf,
    /// Control channel listen address.
    pub listen: String,
    /// Host name or address written into join keys.
    pub advertise: String,
    /// Other hosts or addresses written into join keys, after `advertise`.
    pub advertise_extra: Vec<String>,
    /// Smallest lead time a server key rotation may have, in seconds.
    pub rotation_lead_secs: u64,
    /// Relay listen address for the embedded relay, or None to run without one.
    pub relay: Option<String>,
    /// Optional client-facing address of the embedded relay.
    pub relay_advertise: Option<String>,
    /// Recorded with the state at init and updated by the run command after
    /// every run, so a restarted directory knows where it served last.
    pub last_run_address: String,
    /// Token bucket limits applied to the embedded relay.
    pub relay_limits: RelayLimitConfig,
    /// Smallest public ingress port.
    pub ingress_port_min: u16,
    /// Largest public ingress port.
    pub ingress_port_max: u16,
    /// How long a relay ticket stays valid, in seconds.
    ///
    /// The protocol default is one hour. A shorter value exists for lab runs
    /// that need to observe session expiry; it is an explicit server setting,
    /// not a user-facing behaviour change.
    pub ticket_lifetime_secs: u64,
    /// Create the network with a network lock and an operator-held network key.
    pub lock: bool,
    /// Where to write the network key's private half when locking.
    pub network_key_out: Option<PathBuf>,
}

impl InitOptions {
    /// Options with the protocol defaults and no embedded relay.
    ///
    /// The command line enables the embedded relay; a caller that starts a
    /// server programmatically, or an operator who runs a standalone relay,
    /// leaves it off.
    pub fn new(data_dir: PathBuf, listen: String, advertise: String) -> Self {
        Self {
            data_dir,
            listen,
            advertise,
            advertise_extra: Vec::new(),
            rotation_lead_secs: crate::keys::MIN_ROTATION_LEAD_SECS,
            relay: None,
            relay_advertise: None,
            last_run_address: String::new(),
            relay_limits: RelayLimitConfig::default(),
            ingress_port_min: latchet_proto::policy::DEFAULT_INGRESS_PORT_MIN,
            ingress_port_max: latchet_proto::policy::DEFAULT_INGRESS_PORT_MAX,
            ticket_lifetime_secs: crate::keys::TICKET_LIFETIME_SECS,
            lock: false,
            network_key_out: None,
        }
    }
}

/// What init created and the one secret it shows.
pub struct InitReport {
    /// The data directory.
    pub data_dir: PathBuf,
    /// The new network id.
    pub network_id: NetworkId,
    /// The server public key.
    pub server_key: NodeId,
    /// Operator-visible id of the default join key.
    pub join_key_id: String,
    /// The complete join key, shown once.
    pub token: String,
}

impl std::fmt::Debug for InitReport {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("InitReport")
            .field("data_dir", &self.data_dir)
            .field("network_id", &self.network_id.to_text())
            .field("server_key", &self.server_key.short())
            .field("join_key_id", &self.join_key_id)
            .field("token", &"<redacted>")
            .finish()
    }
}

/// The current UNIX time in milliseconds, for deadlines that are shorter than
/// a second.
pub fn unix_millis() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_millis() as u64)
        .unwrap_or(0)
}

/// When a build that must wait for `wait` may run. Both terms are cut to whole
/// milliseconds; a retry that came early for that would only be deferred again.
fn retry_time(wait: Duration) -> u64 {
    unix_millis()
        .saturating_add(wait.as_millis() as u64)
        .saturating_add(2)
}

/// The current UNIX time in seconds.
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

/// SHA-256 of a byte slice, lowercase hexadecimal.
pub fn sha256_hex(bytes: &[u8]) -> String {
    let digest = ring::digest::digest(&ring::digest::SHA256, bytes);
    hex::encode(digest.as_ref())
}

fn io_error(error: io::Error) -> ErrorObject {
    ErrorObject::new(
        ErrorCode::IoError,
        format!("A local file operation failed: {error}."),
    )
}

/// A file system failure during init, naming the path: with the default data
/// directory or a mistyped one the system error alone does not say where.
fn init_path_error(action: &str, path: &Path, error: io::Error) -> ErrorObject {
    let path = std::path::absolute(path).unwrap_or_else(|_| path.to_path_buf());
    ErrorObject::new(
        ErrorCode::IoError,
        format!("{} could not be {action}: {error}.", path.display()),
    )
    .with_hint(
        "Pass --data DIR with a directory this user can write. The official container image keeps its data in /data, so pass --data /data there.",
    )
}

/// Reads one data directory file; an absent optional file is not an error.
fn read_data_file(
    directory: &Path,
    name: &str,
    required: bool,
) -> Result<Option<Vec<u8>>, ErrorObject> {
    match fs::read(directory.join(name)) {
        Ok(bytes) => Ok(Some(bytes)),
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            if required {
                Err(ErrorObject::new(
                    ErrorCode::StateCorrupt,
                    format!("The data directory is missing {name}."),
                )
                .with_hint(
                    "Restore the data directory from a backup, then take a new backup once the server has started.",
                ))
            } else {
                Ok(None)
            }
        }
        Err(error) => Err(io_error(error)),
    }
}

fn generate_network_id() -> Result<NetworkId, keys::KeyError> {
    let mut bytes = [0u8; 16];
    use ring::rand::SecureRandom;
    ring::rand::SystemRandom::new()
        .fill(&mut bytes)
        .map_err(|_| keys::KeyError::Random)?;
    Ok(NetworkId::from_bytes(bytes))
}

/// Checks that a relay entry can appear in a network map.
fn validate_relay_entry(relay: &Relay) -> Result<(), ErrorObject> {
    if relay.udp.is_empty() && relay.tcp.is_empty() {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "A relay needs at least one UDP or TCP address.".to_owned(),
        ));
    }
    if relay.region.is_empty()
        || relay.region.len() > 32
        || !relay
            .region
            .bytes()
            .all(|byte| byte.is_ascii_lowercase() || byte.is_ascii_digit() || byte == b'-')
    {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "A relay region must be 1 to 32 lowercase letters, digits or hyphens.".to_owned(),
        ));
    }
    Ok(())
}

/// Checks that the configured embedded relay limits are usable.
pub(crate) fn validate_relay_limits(limits: &RelayLimitConfig) -> Result<(), ErrorObject> {
    if limits.packets_per_second == 0 {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "The relay packet rate must be at least one packet per second.".to_owned(),
        ));
    }
    if limits.bytes_per_second == 0 {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "The relay byte rate must be at least one byte per second.".to_owned(),
        ));
    }
    Ok(())
}

/// Checks that a configured relay address is a usable listen address.
pub(crate) fn validate_relay_address(text: &str) -> Result<SocketAddr, ErrorObject> {
    let address: SocketAddr = text.parse().map_err(|_| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            "The relay address must be written as address:port.".to_owned(),
        )
        .with_hint("Use an address and a port, for example 0.0.0.0:7301.")
    })?;
    Ok(address)
}

/// The control endpoints advertised in join keys: the primary one first.
///
/// Each `--advertise` value may be a bare hostname/IP (which uses the `--listen`
/// port) or an explicit `host:port` (such as `net.example.com:7300` or
/// `[2001:db8::1]:7300`). The first becomes the token's `u` member and the rest
/// its `m` member. A token carries at most [MAX_JOIN_TOKEN_ENDPOINTS] additional
/// addresses and never the same address twice.
pub(crate) fn control_endpoints(config: &ServerConfig) -> Result<Vec<ControlEndpoint>, String> {
    let port = config
        .listen
        .rsplit_once(':')
        .map(|(_, port)| port)
        .ok_or_else(|| "The listen address must be written as address:port.".to_owned())?;
    let mut endpoints: Vec<ControlEndpoint> = Vec::new();
    for raw in std::iter::once(&config.advertise).chain(config.advertise_extra.iter()) {
        let host = if raw.is_empty() {
            "localhost"
        } else {
            raw.as_str()
        };
        let endpoint = if let Ok(endpoint) = ControlEndpoint::parse(host) {
            endpoint
        } else {
            let candidate = if host.parse::<std::net::Ipv6Addr>().is_ok() {
                format!("[{host}]:{port}")
            } else if host.starts_with('[')
                && host.ends_with(']')
                && host[1..host.len() - 1]
                    .parse::<std::net::Ipv6Addr>()
                    .is_ok()
            {
                format!("{host}:{port}")
            } else if host.contains(':') {
                return Err(format!(
                    "The --advertise value {host:?} is not a valid host or host:port."
                ));
            } else {
                format!("{host}:{port}")
            };
            ControlEndpoint::parse(&candidate).map_err(|_| {
                format!("The --advertise value {host:?} is not a valid host or host:port.")
            })?
        };
        if endpoints.contains(&endpoint) {
            return Err(format!(
                "The advertised control endpoint {endpoint} is listed more than once."
            ));
        }
        endpoints.push(endpoint);
        if endpoints.len() > MAX_JOIN_TOKEN_ENDPOINTS + 1 {
            return Err(format!(
                "A network advertises at most {MAX_JOIN_TOKEN_ENDPOINTS} additional control endpoints."
            ));
        }
    }
    Ok(endpoints)
}

/// How often a failed write of waiting log entries is retried, and how often a
/// refused persistent child is logged.
const CHILD_LOG_INTERVAL_MS: u64 = 60_000;

impl Server {
    // --- registration and node lifecycle ---------------------------------

    /// Registers or refreshes a node and returns its identity attributes.
    ///
    pub fn register(
        &self,
        key: [u8; 32],
        params: RegisterParams,
        _peer: SocketAddr,
    ) -> Result<RegisterResult, ErrorObject> {
        let (reply, mut result) = oneshot::channel();
        self.commit_registrations(vec![(Registration { key, params }, reply)])?;
        result
            .try_recv()
            .expect("registration completed")
            .map(CommittedRegistration::accept)
    }

    fn enqueue_registration(
        &self,
        request: Registration,
    ) -> Result<oneshot::Receiver<Result<CommittedRegistration, ErrorObject>>, ErrorObject> {
        let mut queue = self.registrations.lock().expect("registration queue");
        if queue.closed {
            return Err(registration_unavailable());
        }
        if queue.pending.len() >= MAX_NODES {
            return Err(ErrorObject::from_code(ErrorCode::ResourceLimit));
        }
        let (reply, result) = oneshot::channel();
        queue.pending.push((request, reply));
        drop(queue);
        self.registration_wake.notify_one();
        Ok(result)
    }

    /// Discards registrations that the writer has not yet taken.
    pub fn stop_registrations(&self) {
        let pending = {
            let mut queue = self.registrations.lock().expect("registration queue");
            queue.closed = true;
            std::mem::take(&mut queue.pending)
        };
        for (_, reply) in pending {
            let _ = reply.send(Err(registration_unavailable()));
        }
    }

    fn persistence_tick(&self) {
        let started = std::time::Instant::now();
        let pending = {
            let mut queue = self.registrations.lock().expect("registration queue");
            std::mem::take(&mut queue.pending)
        };
        let count = pending.len();
        let committed = self.commit_registrations(pending);
        let committed_at = started.elapsed();
        let flushed = if committed.is_ok() {
            self.flush_dirty()
        } else {
            Ok(())
        };
        if count > 0 {
            tracing::debug!(
                count,
                commit_ms = committed_at.as_secs_f64() * 1000.0,
                total_ms = started.elapsed().as_secs_f64() * 1000.0,
                "registration batch"
            );
        }
        match (committed, flushed) {
            (Err(error), _) => {
                self.write_failures.fetch_add(1, Ordering::Relaxed);
                tracing::warn!(%error, "the registration batch could not be committed");
            }
            (Ok(()), Err(error)) => {
                tracing::warn!(%error, "the state file could not be written");
            }
            (Ok(()), Ok(())) => {}
        }
    }

    fn commit_registrations(
        &self,
        mut pending: Vec<(Registration, RegistrationReply)>,
    ) -> Result<(), ErrorObject> {
        if pending.is_empty() {
            return Ok(());
        }
        let _commit = self.lock_commit_gate();
        // Match the disconnect path's lock order. The committed online state
        // and its connection count must move together.
        let mut live = self.live_connections.lock().expect("live connections");
        let mut state = self.lock();
        pending.retain(|(_, reply)| !reply.is_closed());
        if pending.is_empty() {
            return Ok(());
        }
        let mut candidate = state.clone();
        let waiting = state.child_leaves.len();
        let now = unix_now();
        let results: Vec<_> = pending
            .iter()
            .map(|(request, _)| self.stage_registration(&mut candidate, request, now))
            .collect();
        let mut log_children = false;
        if results.iter().any(Result::is_ok) {
            if let Err(error) = self.commit_candidate(&mut state, candidate, true) {
                for (_, reply) in pending {
                    let _ = reply.send(Err(error.clone()));
                }
                return Err(error);
            }
            self.write_failures.store(0, Ordering::Relaxed);
            // Entries that already waited are the reaper's to retry.
            log_children = state.child_leaves.len() > waiting;
        }
        for ((request, _), result) in pending.iter().zip(&results) {
            if result.is_ok() {
                *live.entry(NodeId::from_bytes(request.key)).or_insert(0) += 1;
                self.connection_count.fetch_add(1, Ordering::Relaxed);
                #[cfg(feature = "lab-counters")]
                {
                    let counter = if request.params.join_secret.is_some() {
                        &self.lab_counters.registrations
                    } else {
                        &self.lab_counters.reconnects
                    };
                    counter.fetch_add(1, Ordering::Relaxed);
                }
            }
        }
        drop(state);
        drop(live);
        drop(_commit);
        if log_children {
            let _ = self.log_child_leaves();
        }
        for ((request, reply), result) in pending.into_iter().zip(results) {
            let _ = reply.send(result.map(|result| CommittedRegistration {
                result: Some(result),
                server: self.self_ref.clone(),
                key: request.key,
            }));
        }
        Ok(())
    }

    fn stage_registration(
        &self,
        state: &mut ServerState,
        request: &Registration,
        now: u64,
    ) -> Result<RegisterResult, ErrorObject> {
        let id = NodeId::from_bytes(request.key);
        if state
            .nodes
            .iter()
            .any(|node| node.id == id && node.expires_at.is_some_and(|end| now >= end))
        {
            // Re-admission may fail. Keep the previous record in the candidate
            // in that case, so an unrelated successful join cannot remove it.
            let mut refreshed = state.clone();
            remove_node_and_children(
                &mut refreshed,
                id,
                TombstoneReason::Expired,
                now,
                latchet_audit::NODE_OPERATOR_UID,
            );
            let result = self.register_in(&mut refreshed, request, now)?;
            *state = refreshed;
            return Ok(result);
        }
        self.register_in(state, request, now)
    }

    fn register_in(
        &self,
        state: &mut ServerState,
        request: &Registration,
        now: u64,
    ) -> Result<RegisterResult, ErrorObject> {
        let Registration { key, params } = request;
        params.validate()?;
        let node_id = NodeId::from_bytes(*key);
        let lock_proof = params.lock.as_ref();
        if let Some(index) = state.nodes.iter().position(|node| node.id == node_id) {
            if params.join_secret.is_some() {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidParams,
                    "A registered node must not send a join key.",
                )
                .with_hint(
                    "If this state directory was copied from another machine or process, remove state.json and node.key so it generates a fresh identity, then join again.",
                ));
            }
            // A locked network re-verifies the member's chain on every
            // refresh: an expired or revoked grant takes effect even while
            // the node keeps its saved identity.
            let lock_data = match state.lock.as_ref() {
                Some(lock) => Some(match lock_proof {
                    Some(proof) => lock.verify_proof(proof, node_id, now)?,
                    None => lock.verify_member(node_id, now)?,
                }),
                None if lock_proof.is_some() => return Err(lock_not_enabled()),
                None => None,
            };
            if lock_data
                .as_ref()
                .is_some_and(|verified| verified.name != state.nodes[index].name)
            {
                return Err(name_taken_locked());
            }
            if let (Some(lock), Some(proof)) = (state.lock.as_mut(), lock_proof) {
                store_member_proof(lock, node_id, proof);
            }
            // The delegation scope is a property of the key that admitted
            // the node, so a refresh reads it from that key again.
            let delegation = node_delegation(state, index);
            let previous_tags = state.nodes[index].tags.clone();
            let selectors_changed = {
                let node = &mut state.nodes[index];
                node.delegation = delegation;
                node.hostname.clone_from(&params.hostname);
                node.os.clone_from(&params.os);
                node.arch.clone_from(&params.arch);
                node.version.clone_from(&params.version);
                node.last_seen = now;
                node.online = true;
                node.paused = false;
                node.offline_since = None;
                if let Some(verified) = lock_data {
                    // A locked node's name and tags are its declaration's, on
                    // every refresh; the control plane never renames it.
                    node.tags = verified.tags;
                }
                node.tags.sort();
                node.tags.dedup();
                node.tags != previous_tags
            };
            if selectors_changed {
                // A refresh that changes nothing a selector matches must not
                // throw away the compiled policy.
                state.selector_generation = state.selector_generation.saturating_add(1);
            }
            return register_result(state, index);
        }
        if let Some(tombstone) = state.tombstones.iter().find(|entry| entry.id == node_id) {
            if params.join_secret.is_none() {
                return Err(tombstone.error());
            }
        }
        let Some(secret) = params.join_secret.as_ref() else {
            // A saved identity reconnecting without a join key is not a new
            // node: the server no longer knows it (tombstone pruned or state
            // reset), so the identity is permanently void. Returning
            // Unauthorized here would be indistinguishable from a request that
            // arrived before registration.
            return Err(ErrorObject::from_code(ErrorCode::NodeRemoved));
        };
        let key_index = state
            .join_keys
            .iter()
            .position(|record| keys::digest_matches(&record.secret_sha256, secret))
            .ok_or_else(|| ErrorObject::from_code(ErrorCode::JoinSecretInvalid))?;
        state.join_keys[key_index].check(now)?;
        let join_key = state.join_keys[key_index].clone();
        // Optional same-name replacement (unlocked networks only):
        // validate before the MAX_NODES check so replacing an existing node at
        // capacity succeeds without requiring an extra slot.
        //
        // Two bounded cases:
        // 1. Single-use `replace_name` key (reinstall / re-login of an untagged
        //    non-policy-referenced node).
        // 2. Same-key, same-service-identity ephemeral replacement: when an
        //    ephemeral workload (such as a Kubernetes operator proxy pod) is
        //    force-killed without graceful logout and restarted with a fresh
        //    in-memory keypair, it replaces its own prior ephemeral record in
        //    place so it keeps its exact name and `node:<name>` policy rules
        //    without leaving an offline ghost. Security boundary: unlocked
        //    networks only, both key and target node are non-delegating and
        //    ephemeral, target was admitted by the exact same join key, and
        //    both explicit `name` and non-empty `hostname` match.
        let (replace_target, replace_policy_name) = if state.lock.is_none() {
            if let Some(target) = join_key.replace_name.as_ref() {
                let matches_request = match params.name.as_ref() {
                    Some(requested) => requested == target,
                    None => truncate_label(&sanitize_name(&params.hostname)) == target.as_str(),
                };
                let found = if !matches_request
                    || reserved_policy_names(state).contains(target.as_str())
                    || service_labels(&state.names, &state.network.suffix)
                        .iter()
                        .any(|label| label == target.as_str())
                {
                    None
                } else {
                    state
                        .nodes
                        .iter()
                        .find(|node| {
                            if node.id == node_id || node.name != *target {
                                return false;
                            }
                            let active = node.expires_at.is_none_or(|expires| now < expires);
                            if !active {
                                return true;
                            }
                            let has_live_children = state.nodes.iter().any(|child| {
                                child.parent == Some(node.id)
                                    && child.expires_at.is_none_or(|expires| now < expires)
                            });
                            node.tags.is_empty() && node.delegation.is_none() && !has_live_children
                        })
                        .map(|node| node.id)
                };
                (found, false)
            } else if join_key.ephemeral
                && join_key.parent.is_none()
                && join_key.delegable.is_none()
                && !params.hostname.is_empty()
            {
                let (found, reclaim_policy) = match params.name.as_ref() {
                    Some(requested)
                        if !service_labels(&state.names, &state.network.suffix)
                            .iter()
                            .any(|label| label == requested.as_str()) =>
                    {
                        let existing_same_name = state
                            .nodes
                            .iter()
                            .find(|node| node.id != node_id && node.name == *requested);
                        if let Some(node) = existing_same_name {
                            let has_live_children = state.nodes.iter().any(|child| {
                                child.parent == Some(node.id)
                                    && child.expires_at.is_none_or(|expires| now < expires)
                            });
                            let can_replace = node.ephemeral
                                && node.join_key_id == Some(join_key.id)
                                && node.hostname == params.hostname
                                && node.delegation.is_none()
                                && !has_live_children;
                            if can_replace {
                                (Some(node.id), true)
                            } else {
                                (None, false)
                            }
                        } else {
                            // No live/offline node currently holds `requested`.
                            // If this exact ephemeral workload (same join key,
                            // name, and hostname) just logged out or expired
                            // (not admin-removed), allow it to reclaim its own
                            // policy-referenced name.
                            let recently_owned = ephemeral_owned(
                                state,
                                requested,
                                join_key.id,
                                &params.hostname,
                                now,
                            );
                            (None, recently_owned)
                        }
                    }
                    _ => (None, false),
                };
                (found, reclaim_policy)
            } else {
                (None, false)
            }
        } else {
            (None, false)
        };
        let effective_count = state
            .nodes
            .len()
            .saturating_sub(usize::from(replace_target.is_some()));
        if effective_count >= MAX_NODES {
            return Err(ErrorObject::from_code(ErrorCode::NodeLimit));
        }
        // A child key is only usable while the parent that minted it is in
        // the network, its admitting key has not been revoked, and it is below
        // its child limit.
        if let Some(parent_id) = join_key.parent {
            let parent = state
                .nodes
                .iter()
                .find(|node| node.id == parent_id)
                .ok_or_else(|| {
                    ErrorObject::new(
                        ErrorCode::NodeRemoved,
                        "The parent node that minted this join key is no longer in the network.",
                    )
                })?;
            if parent
                .expires_at
                .is_some_and(|expires_at| now >= expires_at)
            {
                return Err(ErrorObject::from_code(ErrorCode::NodeExpired));
            }
            let parent_key_still_valid = parent
                .join_key_id
                .and_then(|id| state.join_keys.iter().find(|record| record.id == id))
                .is_some_and(|record| !record.revoked);
            if !parent_key_still_valid {
                return Err(ErrorObject::new(
                    ErrorCode::JoinSecretRevoked,
                    "The join key that admitted the parent node was revoked, so its child keys can no longer be used.",
                ));
            }
            let scope = parent.delegation.clone().ok_or_else(|| {
                ErrorObject::new(
                    ErrorCode::DelegationDenied,
                    "The parent node that minted this join key may not delegate.",
                )
            })?;
            let live = state
                .nodes
                .iter()
                .filter(|node| {
                    node.parent == Some(parent_id)
                        && node.expires_at.is_none_or(|expires_at| now < expires_at)
                })
                .count() as u32;
            if live >= scope.max_children {
                return Err(ErrorObject::new(
                    ErrorCode::DelegationLimit,
                    "The parent node that minted this join key already holds its maximum number of child nodes.",
                ));
            }
            // Room for the entry of its admission and for the one of its
            // removal, so that a full log never stands in the way of the latter.
            if join_key.persistent_child {
                self.audit_fill
                    .check_child_room(reserved_entries(state) + 2)
                    .inspect_err(|_| self.warn_children_refused())?;
            }
        }
        // In a locked network the proof chain is the admission decision:
        // the join key only opens the channel, and the chain must name
        // the grant this key was created with.
        let lock_data = match state.lock.as_ref() {
            Some(lock) => {
                let proof = lock_proof.ok_or_else(lock_proof_required)?;
                let verified = lock.verify_proof(proof, node_id, now)?;
                if verified.admit_until.is_some_and(|until| now >= until) {
                    return Err(ErrorObject::from_code(ErrorCode::JoinSecretInvalid));
                }
                let granted = join_key.lock_grant.as_deref().ok_or_else(|| {
                    ErrorObject::new(
                        ErrorCode::JoinSecretInvalid,
                        "The join key was not created under the network lock.",
                    )
                })?;
                if crate::lock::grant_id(granted)? != verified.grant_id {
                    return Err(ErrorObject::from_code(ErrorCode::JoinSecretInvalid));
                }
                if verified.ephemeral != join_key.ephemeral {
                    // The operator's tooling signed a different key record
                    // than the one stored; refusing is safer than guessing.
                    return Err(ErrorObject::from_code(ErrorCode::JoinSecretInvalid));
                }
                Some((verified, proof))
            }
            None => {
                if lock_proof.is_some() {
                    return Err(lock_not_enabled());
                }
                None
            }
        };
        let name = match &lock_data {
            Some((verified, _)) => {
                if latchet_proto::identity::is_reserved_label(verified.name.as_str()) {
                    return Err(reserved_name());
                }
                // The signed name is the whole identity: the request may
                // repeat it, but a different one would be a rename attempt.
                if params
                    .name
                    .as_ref()
                    .is_some_and(|requested| requested != &verified.name)
                {
                    return Err(name_taken_locked());
                }
                // A live node already using the signed name is a conflict;
                // a locked network never appends a suffix to make it fit.
                if state
                    .nodes
                    .iter()
                    .any(|node| node.id != node_id && node.name == verified.name)
                    || latchet_proto::names::signed_services(
                        &state.policy_document,
                        &state.network.suffix,
                    )
                    .iter()
                    .any(|s| s.name == verified.name.with_suffix(&state.network.suffix))
                {
                    return Err(name_taken_locked());
                }
                // A name the policy uses carries its access. Only a grant that
                // fixes it, or the node that had it, may take it.
                if !verified.fixed_name
                    && reserved_policy_names(state).contains(verified.name.as_str())
                    && !state
                        .nodes
                        .iter()
                        .any(|node| node.id == node_id && node.name == verified.name)
                    && !ephemeral_owned(state, &verified.name, join_key.id, &params.hostname, now)
                {
                    return Err(name_taken_locked());
                }
                verified.name.clone()
            }
            None => {
                let mut used_names: BTreeSet<String> = state
                    .nodes
                    .iter()
                    .filter(|node| Some(node.id) != replace_target)
                    .map(|node| node.name.as_str().to_owned())
                    .collect();
                // A name the effective policy still references belonged to a node
                // that was removed or expired. Handing it to a newcomer would give
                // the newcomer that node's access, so it stays reserved until a new
                // policy stops naming it — except when an ephemeral workload
                // replaces its own currently-present record under the same join key
                // and service hostname.
                let mut policy_names = reserved_policy_names(state);
                if replace_policy_name {
                    if let Some(requested) = params.name.as_ref() {
                        policy_names.remove(requested.as_str());
                    }
                }
                used_names.extend(policy_names);
                // A service name under the network suffix owns its first label,
                // so a node asking for the same name is numbered instead.
                used_names.extend(service_labels(&state.names, &state.network.suffix));
                assign_name(params.name.as_ref(), &params.hostname, &used_names)?
            }
        };
        // The IPv6 overlay address comes from the key, so two keys that derive
        // the same one cannot both join; the newcomer is refused rather than
        // given a different address.
        let derived_ip6 = node_ip6(&state.network.id, &node_id);
        if state
            .nodes
            .iter()
            .filter(|node| Some(node.id) != replace_target)
            .any(|node| node_ip6(&state.network.id, &node.id) == derived_ip6)
        {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                "The IPv6 overlay address derived from this node's key is already in use.",
            )
            .with_hint("Create a new identity for this node and join again."));
        }
        let (mut tags, ephemeral, mut expires_at) = match &lock_data {
            Some((verified, _)) => (
                verified.tags.clone(),
                verified.ephemeral,
                join_key.node_expiry(now),
            ),
            None => (
                join_key.tags.clone(),
                join_key.ephemeral,
                join_key.node_expiry(now),
            ),
        };
        if let Some((verified, _)) = &lock_data {
            // A signed member deadline also bounds the server's node record.
            if let Some(until) = verified.member_until {
                expires_at = Some(expires_at.map_or(until, |expires| expires.min(until)));
            }
        }
        tags.sort();
        tags.dedup();
        let node = NodeRecord {
            id: node_id,
            name,
            tags,
            ephemeral,
            registered_at: now,
            expires_at,
            endpoints: Vec::new(),
            home_relay: None,
            services: Vec::new(),
            last_seen: now,
            online: true,
            paused: false,
            offline_since: None,
            hostname: params.hostname.clone(),
            os: params.os.clone(),
            arch: params.arch.clone(),
            version: params.version.clone(),
            join_key_id: Some(join_key.id),
            delegation: join_key.delegable.clone(),
            parent: join_key.parent,
            offers: Offers::default(),
            peer_relay_excluded: false,
        };
        state.join_keys[key_index].consume();
        if let Some(old_id) = replace_target {
            remove_node_and_children(
                state,
                old_id,
                TombstoneReason::Replaced,
                now,
                latchet_audit::NODE_OPERATOR_UID,
            );
        }
        // A custom name follows the node that takes over another one's name.
        let previous: Vec<NodeId> = replace_target
            .into_iter()
            .chain(
                state
                    .tombstones
                    .iter()
                    .filter(|t| {
                        t.ephemeral_owner.as_ref().is_some_and(|owner| {
                            owner.name == node.name
                                && owner.join_key_id == join_key.id
                                && owner.hostname == node.hostname
                        })
                    })
                    .map(|t| t.id),
            )
            .collect();
        for entry in &mut state.names {
            for target in &mut entry.targets {
                if matches!(target, NameSource::Node { key } if previous.contains(key)) {
                    *target = NameSource::Node { key: node.id };
                }
            }
            entry.targets.sort();
            entry.targets.dedup();
        }
        // Consume or invalidate any prior ephemeral reclaim claim for this
        // name so a previous ephemeral owner cannot later hijack a name taken
        // over by another node.
        clear_ephemeral_owner_for_name(&mut state.tombstones, &node.name);
        // Logged at the admission and not at the mint, because the child limit
        // bounds the admissions while tokens can be minted without end.
        record_child(
            &mut state.child_leaves,
            &node,
            latchet_audit::ChildEvent::Admitted,
            latchet_audit::NODE_OPERATOR_UID,
            now,
        );
        state.nodes.push(node);
        state.tombstones.retain(|entry| entry.id != node_id);
        if let (Some(lock), Some((_, proof))) = (state.lock.as_mut(), lock_data) {
            store_member_proof(lock, node_id, proof);
        }
        let index = state.nodes.len() - 1;
        state.selector_generation = state.selector_generation.saturating_add(1);
        register_result(state, index)
    }

    /// Stores the reachability candidates and the chosen home relay.
    pub fn set_endpoints(
        &self,
        key: [u8; 32],
        params: &SetEndpointsParams,
    ) -> Result<(), ErrorObject> {
        let node_id = NodeId::from_bytes(key);
        let now = unix_now();
        tracing::debug!(
            node = %node_id,
            home_relay = ?params.home_relay,
            "endpoints received"
        );
        self.update_batched(true, |state| {
            if let Some(relay) = &params.home_relay {
                if !state.relays.iter().any(|entry| &entry.id == relay) {
                    return Err(ErrorObject::new(
                        ErrorCode::InvalidParams,
                        "The home relay is not a relay in this network.",
                    ));
                }
            }
            let node = node_mut(state, node_id)?;
            node.endpoints = params.candidates.clone();
            node.home_relay = params.home_relay.clone();
            node.last_seen = now;
            Ok(())
        })?;
        let (net, enabled) = self.relay_settings();
        {
            let mut hub = self
                .peer_relay
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let PeerRelayHub {
                index, runtimes, ..
            } = &mut *hub;
            if index.enabled() == enabled {
                if let Some(plans) = index.refresh_endpoints(
                    net,
                    node_id,
                    params.candidates.clone(),
                    params.home_relay.clone(),
                    runtimes,
                    Instant::now(),
                ) {
                    self.push_assignments(&mut hub, net, plans, false);
                    return Ok(());
                }
            }
        }
        self.reconcile_peer_relays_spaced();
        Ok(())
    }

    /// Stores the ports this node publishes.
    pub fn set_services(
        &self,
        key: [u8; 32],
        params: &SetServicesParams,
    ) -> Result<(), ErrorObject> {
        let node_id = NodeId::from_bytes(key);
        let now = unix_now();
        self.update_batched(true, |state| {
            let mut services = params.services.clone();
            services.sort_by_key(|service| (service.proto, service.port));
            let node = node_mut(state, node_id)?;
            node.services = services;
            node.offers = params.offers.clone();
            node.last_seen = now;
            Ok(())
        })
    }

    /// Records that a frame arrived from the node.
    ///
    /// Liveness is runtime information, so it is not persisted on every ping;
    /// the value is written out with the next state change and on shutdown.
    pub fn touch(&self, key: [u8; 32]) {
        let node_id = NodeId::from_bytes(key);
        let now = unix_now();
        let mut guard = self.lock();
        if let Some(node) = guard.nodes.iter_mut().find(|node| node.id == node_id) {
            let was_online = node.online;
            let was_paused = node.paused;
            node.last_seen = now;
            node.online = true;
            node.paused = false;
            node.offline_since = None;
            if !was_online || was_paused {
                self.publish_node_counts(&guard);
            }
            if was_paused {
                guard.netmap_version = guard.netmap_version.saturating_add(1);
                self.publish_netmap_version(&guard);
                self.mark_changed();
            }
        }
    }

    /// Handles the end of one control connection.
    ///
    /// The node is marked offline only when this was its last live connection.
    /// The counter is held while marking it offline, so a registration that is
    /// happening at the same moment either already counted itself (and the node
    /// stays online) or counts itself afterwards and marks the node online
    /// again. Trusting each connection's callback would take the node offline
    /// on a hand-over where the old connection finished after the new one
    /// registered.
    fn connection_closed(&self, key: [u8; 32], counted: bool) {
        if !counted {
            return;
        }
        let node_id = NodeId::from_bytes(key);
        let mut live = self
            .live_connections
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let last = match live.get_mut(&node_id) {
            Some(count) => {
                *count -= 1;
                self.connection_count.fetch_sub(1, Ordering::Relaxed);
                *count == 0
            }
            None => false,
        };
        if !last {
            return;
        }
        live.remove(&node_id);
        self.offline_node(node_id);
    }

    /// Marks the node as paused in silent power mode while keeping its
    /// registration, address and network membership.
    pub fn pause(&self, key: [u8; 32]) -> Result<(), ErrorObject> {
        let node_id = NodeId::from_bytes(key);
        let now = unix_now();
        let mut guard = self.lock();
        let mut changed = false;
        let mut found = false;
        if let Some(node) = guard.nodes.iter_mut().find(|node| node.id == node_id) {
            found = true;
            if node.online
                || !node.paused
                || !node.endpoints.is_empty()
                || node.home_relay.is_some()
                || node.offline_since.is_some()
            {
                node.paused = true;
                node.online = false;
                node.offline_since = None;
                node.endpoints.clear();
                node.home_relay = None;
                node.last_seen = now;
                changed = true;
            }
        }
        if !found {
            return Err(ErrorObject::from_code(ErrorCode::Unauthorized));
        }
        if changed {
            self.publish_node_counts(&guard);
            guard.netmap_version = guard.netmap_version.saturating_add(1);
            self.publish_netmap_version(&guard);
            self.mark_changed();
        }
        drop(guard);
        self.reconcile_peer_relays_spaced();
        Ok(())
    }

    /// Marks the node offline after its control connection ended.
    pub fn offline(&self, key: [u8; 32]) {
        self.offline_node(NodeId::from_bytes(key));
    }

    fn offline_node(&self, node_id: NodeId) {
        let now = unix_now();
        let mut guard = self.lock();
        let mut changed = false;
        if let Some(node) = guard.nodes.iter_mut().find(|node| node.id == node_id) {
            if node.online && !node.paused {
                node.online = false;
                node.offline_since = Some(self.grace_now(now));
                changed = true;
            }
        }
        if changed {
            self.publish_node_counts(&guard);
            guard.netmap_version = guard.netmap_version.saturating_add(1);
            self.publish_netmap_version(&guard);
            self.mark_changed();
        }
    }

    /// Handles a logout: an ephemeral node is deleted, a permanent one is
    /// marked offline.
    pub fn logout(&self, key: [u8; 32]) -> Result<(), ErrorObject> {
        let node_id = NodeId::from_bytes(key);
        let now = unix_now();
        let commit = self.lock_commit_gate();
        let permanent = self.commit_durable(&commit, true, false, |state| {
            let Some(index) = state.nodes.iter().position(|node| node.id == node_id) else {
                return Err(ErrorObject::from_code(ErrorCode::Unauthorized));
            };
            if state.nodes[index].ephemeral {
                let removed = state.nodes[index].id;
                remove_node_and_children(
                    state,
                    removed,
                    TombstoneReason::Expired,
                    now,
                    latchet_audit::NODE_OPERATOR_UID,
                );
                Ok(false)
            } else {
                let node = &mut state.nodes[index];
                node.online = false;
                node.paused = false;
                node.offline_since = Some(self.grace_now(now));
                node.last_seen = now;
                Ok(true)
            }
        })?;
        if permanent {
            // Logging out is not a lost connection: it stops hosting at once.
            if let Some(rt) = self
                .peer_relay
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .runtimes
                .get_mut(&node_id)
            {
                rt.offer_host = false;
            }
            let mut guard = self.lock();
            if let Some(node) = guard.nodes.iter_mut().find(|node| node.id == node_id) {
                node.online = false;
                node.paused = false;
                node.offline_since = Some(self.grace_now(now));
                node.last_seen = node.last_seen.max(now);
                self.publish_node_counts(&guard);
                guard.netmap_version = guard.netmap_version.saturating_add(1);
                self.publish_netmap_version(&guard);
            }
        }
        Ok(())
    }

    /// Removes a node by name.
    ///
    /// Returns the id of the join key that admitted the node when that key can
    /// still admit nodes, because whoever holds it can join again.
    ///
    /// Removing a persistent child, or a parent that holds some, is recorded in
    /// the approval log. An error of that log is reported after the removal
    /// took effect.
    pub fn remove_node(
        &self,
        name: &NodeName,
        operator_uid: u32,
    ) -> Result<Option<String>, ErrorObject> {
        let now = unix_now();
        let name = name.clone();
        let (open_key, synced) = self.update_published(true, |state| {
            let node = state
                .nodes
                .iter()
                .find(|node| node.name == name)
                .ok_or_else(|| ErrorObject::from_code(ErrorCode::NotFound))?;
            let removed = node.id;
            let join_key_id = node.join_key_id;
            remove_node_and_children(state, removed, TombstoneReason::Removed, now, operator_uid);
            // A locked network revokes the member's chain: the next signed
            // policy carries it, and until then the server refuses to admit it.
            if let Some(lock) = state.lock.as_mut() {
                lock.revoke_node(removed);
                lock.members.retain(|member| member.node != removed);
            }
            Ok(state
                .join_keys
                .iter()
                .find(|record| Some(record.id) == join_key_id && record.check(now).is_ok())
                .map(JoinKeyRecord::display_id))
        })?;
        let synced = synced.and(self.log_removed_children());
        if let (Err(error), Some(id)) = (&synced, &open_key) {
            let hint = format!(
                "{} The join key {id} is still valid, so whoever holds it can join again.",
                error.hint
            );
            return Err(error.clone().with_hint(hint));
        }
        synced?;
        Ok(open_key)
    }

    /// Adds and removes tags of a registered node while it stays registered.
    ///
    /// Tags decide which policy rules and routes apply to a node, so the change
    /// widens or narrows reachability like a policy change does: it is recorded
    /// in the approval log before it takes effect, and the maps built from the
    /// next generation on carry the result. Without this a tag could only be
    /// changed by joining again under another key, which also changes the
    /// node's identity.
    ///
    /// Removing a tag the node lacks or adding one it has is not an error; a
    /// call that changes nothing records and bumps nothing.
    pub fn set_node_tags(
        &self,
        name: &NodeName,
        add: &[Tag],
        remove: &[Tag],
        operator_uid: u32,
    ) -> Result<NodeTagsChange, ErrorObject> {
        if let Some(tag) = add.iter().find(|tag| remove.contains(tag)) {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("The tag {tag} is in both the add and the remove list."),
            ));
        }
        let commit = self.lock_commit_gate();
        let (node_id, before) = {
            let state = self.lock();
            if state.lock.is_some() {
                return Err(ErrorObject::new(
                    ErrorCode::Unsupported,
                    "The tags of a node in a locked network are part of its signed declaration and cannot be changed here.",
                )
                .with_hint("Create a join key whose grant carries the tags you need and let the node join with it."));
            }
            let node = state
                .nodes
                .iter()
                .find(|node| node.name == *name)
                .ok_or_else(|| ErrorObject::from_code(ErrorCode::NotFound))?;
            (node.id, node.tags.clone())
        };
        let mut after: Vec<Tag> = before
            .iter()
            .filter(|tag| !remove.contains(tag))
            .cloned()
            .collect();
        after.extend(add.iter().cloned());
        after.sort();
        after.dedup();
        if after.len() > latchet_proto::limits::MAX_TAGS_PER_NODE {
            return Err(ErrorObject::new(
                ErrorCode::ResourceLimit,
                format!(
                    "A node can carry at most {} tags.",
                    latchet_proto::limits::MAX_TAGS_PER_NODE
                ),
            ));
        }
        if after == before {
            return Ok(NodeTagsChange {
                tags: after,
                changed: false,
            });
        }
        let leaf = latchet_audit::NodeTagsLeaf {
            node: *node_id.as_bytes(),
            before_sha256: tags_digest(&before),
            after_sha256: tags_digest(&after),
            operator_uid,
            recorded_at: unix_now(),
        };
        {
            let mut state = self.lock();
            let mut audit = self.audit.lock().expect("audit log");
            Self::prepare_append(&mut state, &mut audit)?;
            audit.append_node_tags(&leaf)?;
        }
        // The node is looked up again: it may have been removed while the
        // entry was written, and then the entry only records a change that
        // found nothing to change.
        let applied = after.clone();
        self.commit_durable(&commit, true, false, move |state| {
            let node = state
                .nodes
                .iter_mut()
                .find(|node| node.id == node_id)
                .ok_or_else(|| ErrorObject::from_code(ErrorCode::NotFound))?;
            node.tags = applied;
            state.selector_generation = state.selector_generation.saturating_add(1);
            Ok(())
        })?;
        Ok(NodeTagsChange {
            tags: after,
            changed: true,
        })
    }

    /// Makes a node expire now.
    pub fn expire_node(&self, name: &NodeName, operator_uid: u32) -> Result<(), ErrorObject> {
        let now = unix_now();
        let name = name.clone();
        let ((), synced) = self.update_published(true, |state| {
            let node = state
                .nodes
                .iter()
                .find(|node| node.name == name)
                .ok_or_else(|| ErrorObject::from_code(ErrorCode::NotFound))?;
            let target = node.id;
            remove_node_and_children(state, target, TombstoneReason::Expired, now, operator_uid);
            Ok(())
        })?;
        synced.and(self.log_removed_children())
    }

    /// Writes the entries of a removal that is already in effect.
    fn log_removed_children(&self) -> Result<(), ErrorObject> {
        self.log_child_leaves().map_err(|error| {
            ErrorObject::new(
                error.code,
                format!(
                    "The node is out of the network, but the approval log does not record it yet: {}",
                    error.message
                ),
            )
            .with_hint(
                "The server keeps the entry and tries again. Check free space and permissions of its data directory, and whether the approval log is full.",
            )
        })
    }

    /// Writes the entries that saved changes left for the approval log.
    ///
    /// The changes are in effect, so a failure only delays the entries: they
    /// stay in the state and the reaper tries again. Snapshotting under
    /// `Server::state` and releasing it before acquiring `self.audit` keeps
    /// unrelated registrations and disconnects from blocking on audit disk I/O.
    fn log_child_leaves(&self) -> Result<(), ErrorObject> {
        let snapshot = {
            let state = self.lock();
            if state.child_leaves.is_empty() {
                return Ok(());
            }
            Self::snapshot_approval(&state)
        };
        #[cfg(test)]
        self.child_log_attempts.fetch_add(1, Ordering::Relaxed);
        #[cfg(test)]
        {
            let hook = self
                .on_before_child_audit_io
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone();
            if let Some(hook) = hook {
                hook();
            }
        }
        let written = snapshot.and_then(|snapshot| {
            {
                let mut audit = self.audit.lock().expect("audit log");
                audit.reconcile_policy_snapshot(
                    snapshot.policy_version,
                    &snapshot.policy_sha256,
                    snapshot.signed_digest.as_deref(),
                    snapshot.policy_approval.as_ref(),
                )?;
                audit.append_missing(&snapshot.child_leaves)?;
            }
            let flushed: HashSet<[u8; 32]> = snapshot
                .child_leaves
                .iter()
                .map(|leaf| latchet_audit::leaf_hash(leaf))
                .collect();
            let mut state = self.lock();
            state
                .child_leaves
                .retain(|leaf| !flushed.contains(&latchet_audit::leaf_hash(leaf)));
            Ok(())
        });
        let written = written.inspect_err(
            |error| tracing::error!(%error, "the approval log misses entries about child nodes"),
        );
        let retry = written
            .as_ref()
            .map_or_else(|_| unix_millis() + CHILD_LOG_INTERVAL_MS, |()| 0);
        self.child_log_retry_ms.store(retry, Ordering::Relaxed);
        written
    }

    fn snapshot_approval(state: &ServerState) -> Result<ApprovalSnapshot, ErrorObject> {
        let policy_approval = state
            .policy_approval
            .as_deref()
            .map(|bytes| {
                latchet_audit::Leaf::decode(bytes).map_err(|error| {
                    ErrorObject::new(
                        ErrorCode::StateCorrupt,
                        format!("The stored policy approval is invalid: {error}."),
                    )
                })
            })
            .transpose()?;
        let signed_digest = state
            .lock
            .as_ref()
            .map(|lock| {
                lock.verified_policy()
                    .map(|policy| sha256_hex(&policy.sign_bytes()))
            })
            .transpose()?;
        Ok(ApprovalSnapshot {
            policy_version: state.policy_version,
            policy_sha256: state.policy_sha256.clone(),
            signed_digest,
            policy_approval,
            child_leaves: state.child_leaves.clone(),
        })
    }

    /// Tells the operator, now and then, why persistent children are refused.
    fn warn_children_refused(&self) {
        let now = unix_millis();
        if now < self.child_refusal_warn_ms.load(Ordering::Relaxed) {
            return;
        }
        self.child_refusal_warn_ms
            .store(now + CHILD_LOG_INTERVAL_MS, Ordering::Relaxed);
        tracing::warn!(
            "persistent children are refused because the approval log is half full; start a new approval log as the server documentation describes"
        );
    }

    /// Removes expired nodes and ephemeral nodes that stayed offline too long.
    ///
    /// Returns the number of changes, so the caller can log one line per pass
    /// instead of one per node.
    pub fn reap(&self) -> Result<usize, ErrorObject> {
        let now = unix_now();
        let has_work = {
            let guard = self.lock();
            has_reapable_work(&guard, now, self.grace_now(now))
        };
        let mut added = false;
        let changes = if has_work {
            let commit = self.lock_commit_gate();
            let changes = self.commit_durable_if(&commit, true, false, |state| {
                let waiting = state.child_leaves.len();
                let changes = self.reap_locked(state, now)?;
                added = state.child_leaves.len() > waiting;
                Ok((changes, changes > 0))
            });
            drop(commit);
            changes
        } else {
            Ok(0)
        };
        // Not only after a commit: with a disk that cannot be written the same
        // node is due in every pass, and the others wait for these.
        if added || unix_millis() >= self.child_log_retry_ms.load(Ordering::Relaxed) {
            let _ = self.log_child_leaves();
        }
        self.retry_lagging_builds();
        self.retry_peer_relays();
        changes
    }

    /// `now` without what the wall clock jumped since the server started.
    fn grace_now(&self, now: u64) -> u64 {
        let steady = self
            .clock_base_ms
            .load(Ordering::Relaxed)
            .saturating_add(self.clock_started.elapsed().as_millis() as u64);
        let jumped = (unix_millis() as i64 - steady as i64) / 1000;
        now.saturating_add_signed(-jumped)
    }

    /// Raises the map generation once a deferred build may run again.
    ///
    /// Two deferrals exist: a lagging compile hides the nodes that joined after
    /// it, and a push served from a snapshot that is a little old hides them
    /// too. The nodes that received such a map watch only for a new generation,
    /// so without this bump a network that stops changing would keep the newest
    /// node invisible to everyone it joined after.
    fn retry_lagging_builds(&self) {
        let now = unix_millis();
        let compile_due = self.compile_due_ms.load(Ordering::Relaxed);
        let snapshot_due = self.snapshot_due_ms.load(Ordering::Relaxed);
        let compile_ready = compile_due != 0 && now >= compile_due;
        let snapshot_ready = snapshot_due != 0 && now >= snapshot_due;
        if !compile_ready && !snapshot_ready {
            return;
        }
        if compile_ready {
            self.compile_due_ms.store(0, Ordering::Relaxed);
        }
        if snapshot_ready {
            self.snapshot_due_ms.store(0, Ordering::Relaxed);
        }
        // Drop the snapshot so the next push rebuilds instead of skipping:
        // every session compares its last sent version with the cached
        // snapshot's version, and without this the bumped generation would be
        // skipped by all of them and the retry would never run.
        {
            let mut cache = self
                .netmap_snapshot
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *cache = None;
        }
        // The step to the rebuilt snapshot is recorded like any other: it
        // lists the peers the deferred build had hidden, including the
        // receivers whose compiled routes moved. Marking it whole would send
        // every live node a full map on every retry of a join burst.
        let mut guard = self.lock();
        guard.netmap_version = guard.netmap_version.saturating_add(1);
        self.mark_changed();
        self.publish_netmap_version(&guard);
    }

    fn reap_locked(&self, state: &mut ServerState, now: u64) -> Result<usize, ErrorObject> {
        let mut changes = 0;
        // Collect first: removing a node also removes its children, so an
        // index walk would skip the node that moved into the freed slot.
        let mut gone = Vec::new();
        let grace_now = self.grace_now(now);
        for node in &state.nodes {
            if node_is_reapable(node, now, grace_now) {
                gone.push(node.id);
            }
        }
        for id in gone {
            changes += remove_node_and_children(
                state,
                id,
                TombstoneReason::Expired,
                now,
                latchet_audit::NODE_OPERATOR_UID,
            );
        }
        // A delegated key can only admit a node before it expires, is revoked,
        // or exhausts its uses, and a node may mint and revoke any number of
        // them, so only a bounded number of inactive child keys is kept.
        // Operator keys are kept until the operator revokes them.
        changes += prune_child_join_keys(state, now);
        let before = state.tombstones.len();
        state
            .tombstones
            .retain(|tombstone| now.saturating_sub(tombstone.at) < TOMBSTONE_RETENTION_SECS);
        if state.tombstones.len() != before {
            changes += 1;
        }
        // An expired public ingress takes effect when the policy is compiled:
        // compile_ingress drops it, and the gateway closes the listener from the
        // map entry's expiry. The authored document is never rewritten here,
        // because in a locked network it is exactly the bytes the operator
        // signed; rewriting it would make the next start refuse its own policy.
        Ok(changes)
    }
}

impl Server {
    // --- join keys --------------------------------------------------------

    /// Creates a join key and returns its record and the one-time secret.
    pub fn create_join_key(
        &self,
        request: JoinKeyRequest,
    ) -> Result<(JoinKeyRecord, latchet_proto::identity::JoinSecret), ErrorObject> {
        self.create_join_key_replacing(request, None)
    }

    /// Creates a join key that may optionally replace an existing node holding
    /// `replace_name` (single-use, non-delegable, unlocked networks only).
    pub fn create_join_key_replacing(
        &self,
        request: JoinKeyRequest,
        replace_name: Option<NodeName>,
    ) -> Result<(JoinKeyRecord, latchet_proto::identity::JoinSecret), ErrorObject> {
        let now = unix_now();
        self.update(true, false, move |state| {
            if replace_name.is_some() {
                if state.lock.is_some() {
                    return Err(ErrorObject::new(
                        ErrorCode::Unsupported,
                        "A locked network does not support --replace-name join keys.",
                    ));
                }
                if request.reusable || request.max_uses.is_some_and(|uses| uses > 1) {
                    return Err(ErrorObject::new(
                        ErrorCode::InvalidArgument,
                        "A --replace-name join key must be single-use.",
                    ));
                }
                if request.delegable.is_some() {
                    return Err(ErrorObject::new(
                        ErrorCode::InvalidArgument,
                        "A --replace-name join key cannot be delegable.",
                    ));
                }
            }
            let id = state.next_join_key_id;
            let (mut record, secret) = keys::create_join_key(id, request, now)?;
            record.replace_name = replace_name;
            state.next_join_key_id = id.saturating_add(1);
            state.join_keys.push(record.clone());
            Ok((record, secret))
        })
    }

    /// Creates a join key whose secret is the given one.
    ///
    /// A short join key uses this with its 16 byte secret; the record is the
    /// same as for any other key.
    pub fn create_join_key_with_secret(
        &self,
        request: JoinKeyRequest,
        secret: latchet_proto::identity::JoinSecret,
    ) -> Result<(JoinKeyRecord, latchet_proto::identity::JoinSecret), ErrorObject> {
        let now = unix_now();
        self.update(true, false, move |state| {
            let id = state.next_join_key_id;
            let (record, secret) = keys::create_join_key_with_secret(id, request, now, secret)?;
            state.next_join_key_id = id.saturating_add(1);
            state.join_keys.push(record.clone());
            Ok((record, secret))
        })
    }

    /// The lock state, absent in an unlocked network.
    pub fn lock_state(&self) -> Option<crate::lock::LockState> {
        self.lock().lock.clone()
    }

    /// Creates a join key whose admission grant the network key signed.
    ///
    /// The grant is the authority for what the key admits: the server stores
    /// its signed form and re-checks the signature, then copies the grant's
    /// tags, ephemerality and expiry onto the key record. The operator's
    /// tooling never sends the admission private key here; it goes into the
    /// join key on the operator's machine.
    pub fn create_locked_join_key(
        &self,
        mut request: JoinKeyRequest,
        signed_grant: String,
    ) -> Result<(JoinKeyRecord, latchet_proto::identity::JoinSecret), ErrorObject> {
        let lock = self.lock_state().ok_or_else(locked_required)?;
        let bytes =
            latchet_proto::b64::decode(&signed_grant, latchet_proto::limits::MAX_LOCK_GRANT_BYTES)
                .map_err(|_| {
                    ErrorObject::new(
                        ErrorCode::InvalidArgument,
                        "The signed grant is not decodable.",
                    )
                })?;
        let (grant, signature) =
            latchet_proto::lock::Grant::decode_signed(&bytes).map_err(|_| {
                ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    "The signed grant is not a grant object.",
                )
            })?;
        if !latchet_proto::lock::verify_grant(
            &grant,
            &signature,
            &lock.network_key,
            crate::lock::verify,
        ) {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                "The grant is not signed by this network's key.",
            )
            .with_hint("Create keys with the network key file the network was initialised with."));
        }
        // The policy version in the grant is the floor a node joining with it
        // accepts. A grant signed for a future policy would leave the node
        // stuck, so it is refused here instead of on the node.
        let current_policy_version = lock.policy_version()?;
        if grant.policy_version > current_policy_version {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                "The grant was signed at a policy version this network has not reached.",
            )
            .with_hint(
                "Sign the grant at the control plane's current policy version, then create the key again.",
            ));
        }
        // The grant is the authority for tags, ephemerality and expiry; the
        // request only supplies the key's reusability, which has no counterpart
        // in the grant.
        request.tags = grant.tags.clone();
        request.ephemeral = grant.ephemeral;
        request.delegable = None;
        request.ttl_secs = None;
        let now = unix_now();
        request.reusable = grant.max_members > 1;
        request.max_uses = Some(u32::from(grant.max_members));
        let admit_until = grant.admit_until;
        self.update(true, false, move |state| {
            let id = state.next_join_key_id;
            let (mut record, secret) = keys::create_join_key(id, request, now)?;
            // The key stops admitting when its grant does: the grant carries an
            // absolute expiry, not a lifetime from creation.
            record.expires_at = admit_until;
            record.lock_grant = Some(signed_grant);
            state.next_join_key_id = id.saturating_add(1);
            state.join_keys.push(record.clone());
            Ok((record, secret))
        })
    }

    /// Lists join keys, without their secrets.
    pub fn list_join_keys(&self) -> Vec<JoinKeyRecord> {
        let guard = self.lock();
        let mut keys = guard.join_keys.clone();
        keys.sort_by_key(|record| record.id);
        keys
    }

    /// Mints a child join key for a node that joined with a delegable scope.
    ///
    /// Every limit is checked against the scope the human set when the parent's
    /// key was created: the tags must be a non-empty subset, the lifetime must
    /// not exceed the maximum, and the node must stay below its child limit. The
    /// limit counts live children and child tokens that are minted but not used
    /// yet, so a caller cannot queue up more tokens than it may ever admit.
    pub fn mint_child_key(
        &self,
        key: [u8; 32],
        params: MintChildKeyParams,
    ) -> Result<MintChildKeyResult, ErrorObject> {
        params.validate()?;
        // A locked network has no delegated admission: every member must carry a
        // grant the network key signed, and a minted child key has none.
        if self.lock().lock.is_some() {
            return Err(locked_unsupported("mint_child_key"));
        }
        let parent_id = NodeId::from_bytes(key);
        let now = unix_now();
        // Asked first: a persisted change copies the whole state, which a node
        // that may not mint must not be able to cause.
        check_delegation(&self.lock(), parent_id, &params, now)?;
        let ((record, secret), synced) = self.update_published(false, |state| {
            let parent_expires_at = check_delegation(state, parent_id, &params, now)?;
            let id = state.next_join_key_id;
            let (record, secret) = keys::create_child_key(
                id,
                parent_id,
                ChildKeyRequest {
                    tags: params.tags.clone(),
                    ttl_secs: params.ttl,
                    max_uses: params.max_uses,
                    persistent: params.persistent,
                },
                now,
                parent_expires_at,
            )?;
            state.next_join_key_id = id.saturating_add(1);
            state.join_keys.push(record.clone());
            prune_child_join_keys(state, now);
            Ok((record, secret))
        })?;
        // The key works and holds one of the parent's child slots. Without its
        // token the parent could neither use it nor free the slot.
        if let Err(error) = synced {
            tracing::warn!(%error, "a child key is in effect but not flushed to disk");
        }
        let config = self.config();
        let endpoints = control_endpoints(&config)
            .map_err(|message| ErrorObject::new(ErrorCode::Internal, message))?;
        let token = keys::join_token(&endpoints, self.keys().node_id(unix_now()), &secret);
        Ok(MintChildKeyResult {
            token: token.encode(),
            expires_at: record.node_expiry_at,
            key_id: Some(format!("k{}", record.id)),
        })
    }

    /// Revokes a child join key previously minted by the calling parent node.
    ///
    /// Strictly parent-scoped: a node may only revoke child keys whose `parent`
    /// matches its own `NodeId`. Already-joined live nodes are unaffected; only
    /// further uses of the key are blocked and its unused child slot is freed.
    pub fn revoke_child_key(
        &self,
        key: [u8; 32],
        params: RevokeChildKeyParams,
    ) -> Result<(), ErrorObject> {
        let id = params.parse_id()?;
        if self.lock().lock.is_some() {
            return Err(locked_unsupported("revoke_child_key"));
        }
        let parent_id = NodeId::from_bytes(key);
        let now = unix_now();
        // Pre-check under read lock so unauthorized or idempotent calls do not
        // persist a full state snapshot.
        {
            let guard = self.lock();
            let parent = guard
                .nodes
                .iter()
                .find(|node| node.id == parent_id)
                .ok_or_else(|| ErrorObject::from_code(ErrorCode::Unauthorized))?;
            if parent
                .expires_at
                .is_some_and(|expires_at| now >= expires_at)
            {
                return Err(ErrorObject::from_code(ErrorCode::NodeExpired));
            }
            let record = guard
                .join_keys
                .iter()
                .find(|record| record.id == id && record.parent == Some(parent_id))
                .ok_or_else(|| ErrorObject::from_code(ErrorCode::NotFound))?;
            if record.revoked {
                return Ok(());
            }
        }
        self.update(true, false, |state| {
            let parent = state
                .nodes
                .iter()
                .find(|node| node.id == parent_id)
                .ok_or_else(|| ErrorObject::from_code(ErrorCode::Unauthorized))?;
            if parent
                .expires_at
                .is_some_and(|expires_at| now >= expires_at)
            {
                return Err(ErrorObject::from_code(ErrorCode::NodeExpired));
            }
            let record = state
                .join_keys
                .iter_mut()
                .find(|record| record.id == id && record.parent == Some(parent_id))
                .ok_or_else(|| ErrorObject::from_code(ErrorCode::NotFound))?;
            record.revoked = true;
            prune_child_join_keys(state, now);
            Ok(())
        })
    }

    /// Revokes a join key. Nodes that already joined keep their access.
    pub fn revoke_join_key(&self, id: u64) -> Result<JoinKeyRecord, ErrorObject> {
        self.update(true, false, |state| {
            let record = state
                .join_keys
                .iter_mut()
                .find(|record| record.id == id)
                .ok_or_else(|| ErrorObject::from_code(ErrorCode::NotFound))?;
            record.revoked = true;
            let record = record.clone();
            // Revoking a parent's admitting key also revokes its delegation
            // right, so cascade revocation to any child keys minted by nodes
            // admitted under this key. Already admitted nodes keep access.
            let affected_parents: Vec<NodeId> = state
                .nodes
                .iter()
                .filter(|node| node.join_key_id == Some(id))
                .map(|node| node.id)
                .collect();
            if !affected_parents.is_empty() {
                for child_key in &mut state.join_keys {
                    if !child_key.revoked
                        && child_key
                            .parent
                            .is_some_and(|parent_id| affected_parents.contains(&parent_id))
                    {
                        child_key.revoked = true;
                    }
                }
            }
            // A locked network also revokes the grant, so the chain cannot be
            // used again even while the replayable signed policy does not list
            // it yet. The next signed policy carries the entry.
            if let Some(grant) = &record.lock_grant {
                if let (Ok(grant_id), Some(lock)) =
                    (crate::lock::grant_id(grant), state.lock.as_mut())
                {
                    lock.revoke_grant(grant_id);
                }
            }
            Ok(record)
        })
    }

    // --- names ------------------------------------------------------------

    /// Adds a custom name that points at nodes or at a tag.
    ///
    /// Returns warnings the operator should read: a name with two labels hands
    /// its whole domain to the resolver of every node that sees the name.
    pub fn name_add(
        &self,
        name: &str,
        nodes: &[NodeName],
        tags: &[Tag],
    ) -> Result<Vec<String>, ErrorObject> {
        let name = latchet_proto::names::parse_name(name).map_err(|error| {
            ErrorObject::new(ErrorCode::InvalidArgument, format!("{error}."))
                .with_hint("Use a name like api.example.com or *.dev.example.com.")
        })?;
        if nodes.len() + tags.len() > MAX_NAME_TARGETS {
            return Err(ErrorObject::new(
                ErrorCode::ResourceLimit,
                format!("A name has at most {MAX_NAME_TARGETS} targets."),
            ));
        }
        if nodes.is_empty() && tags.is_empty() {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                "A name needs at least one --node or --tag target.",
            ));
        }
        let mut warnings = Vec::new();
        self.update(true, true, |state| {
            let suffix = state.network.suffix.clone();
            if state.lock.is_some() && !latchet_proto::names::outside_suffix(&name,&suffix) {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    "Locked networks derive service names from signed destination tags.",
                ).with_hint("Sign a policy with a tag:svc-<name> destination."));
            }
            if name == suffix || name == format!("*.{suffix}") {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    "A custom name cannot cover the whole network suffix.",
                )
                .with_hint("Name one service, for example postgres under the suffix."));
            }
            if state.names.iter().any(|entry| entry.name == name) {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    "This name already exists.",
                )
                .with_hint("Remove it first to point it somewhere else."));
            }
            if state.names.len() >= MAX_NAMES || (state.lock.is_some() &&
                state.names.iter().filter(|entry| latchet_proto::names::outside_suffix(&entry.name,&suffix)).count()
                + latchet_proto::names::signed_service_tags(&state.policy_document,&suffix).len() >= MAX_NAMES) {
                return Err(ErrorObject::new(
                    ErrorCode::ResourceLimit,
                    format!("A network has at most {MAX_NAMES} custom names."),
                ));
            }
            if let Some(label) = name.strip_suffix(&format!(".{suffix}")) {
                if latchet_proto::identity::is_reserved_label(label) {
                    return Err(reserved_name());
                }
                if !label.contains('.')
                    && state.nodes.iter().any(|node| node.name.as_str() == label)
                {
                    return Err(ErrorObject::new(
                        ErrorCode::NameTaken,
                        "A node already has this name.",
                    )
                    .with_hint("Choose another service name, or rename the node."));
                }
            }
            let mut targets: Vec<NameSource> = Vec::new();
            for node in nodes {
                let record = state
                    .nodes
                    .iter()
                    .find(|record| &record.name == node)
                    .ok_or_else(|| {
                        ErrorObject::new(
                            ErrorCode::NotFound,
                            format!("No node is named {node}."),
                        )
                        .with_hint("Run `admin node list` to see the node names.")
                    })?;
                targets.push(NameSource::Node { key: record.id });
            }
            targets.extend(tags.iter().map(|tag| NameSource::Tag { tag: tag.clone() }));
            targets.sort();
            targets.dedup();
            if name.strip_prefix("*.").unwrap_or(&name).split('.').count() == 2 {
                warnings.push(format!(
                    "Every node that sees {name} sends all of {} to the private resolver, so other names under it stop resolving through the public DNS.",
                    name.strip_prefix("*.").unwrap_or(&name)
                ));
            }
            state.names.push(NameDef {
                name: name.clone(),
                targets,
            });
            state.names.sort_by(|left, right| left.name.cmp(&right.name));
            Ok(())
        })?;
        Ok(warnings)
    }

    /// Removes a custom name.
    pub fn name_remove(&self, name: &str) -> Result<(), ErrorObject> {
        let name = latchet_proto::names::parse_name(name)
            .map_err(|error| ErrorObject::new(ErrorCode::InvalidArgument, format!("{error}.")))?;
        self.update(true, true, |state| {
            let before = state.names.len();
            state.names.retain(|entry| entry.name != name);
            if state.names.len() == before {
                return Err(
                    ErrorObject::new(ErrorCode::NotFound, "No custom name has this text.")
                        .with_hint("Run `admin name list` to see the names."),
                );
            }
            Ok(())
        })
    }

    /// The custom names with the node names behind them.
    pub fn name_list(&self) -> Vec<serde_json::Value> {
        let guard = self.lock();
        guard
            .names
            .iter()
            .map(|entry| {
                let targets: Vec<serde_json::Value> = entry
                    .targets
                    .iter()
                    .map(|target| match target {
                        NameSource::Node { key } => serde_json::json!({
                            "kind": "node",
                            "node": guard
                                .nodes
                                .iter()
                                .find(|node| node.id == *key)
                                .map(|node| node.name.as_str()),
                            "key": key.to_hex(),
                        }),
                        NameSource::Tag { tag } => {
                            serde_json::json!({ "kind": "tag", "tag": tag.as_str() })
                        }
                    })
                    .collect();
                serde_json::json!({ "name": entry.name, "targets": targets })
            })
            .collect()
    }

    /// The network suffix.
    pub fn suffix(&self) -> String {
        self.lock().network.suffix.clone()
    }

    /// Changes the network suffix.
    ///
    /// A service name that sat under the old suffix keeps its text; it is an
    /// ordinary custom name from then on.
    pub fn set_suffix(&self, suffix: &str) -> Result<(), ErrorObject> {
        let suffix = latchet_proto::names::parse_suffix(suffix).map_err(|error| {
            ErrorObject::new(ErrorCode::InvalidArgument, format!("{error}."))
                .with_hint("Use a name you control, for example int.example.com.")
        })?;
        self.update(true, true, |state| {
            if state.names.iter().any(|entry| {
                entry.name == suffix
                    || entry.name == format!("*.{suffix}")
                    || state
                        .nodes
                        .iter()
                        .any(|n| n.name.with_suffix(&suffix) == entry.name)
            }) {
                return Err(ErrorObject::new(
                    ErrorCode::NameTaken,
                    "A custom name conflicts with the new suffix.",
                )
                .with_hint("Remove the conflicting name or choose a different suffix."));
            }
            if state.lock.is_some() {
                let signed =
                    latchet_proto::names::signed_service_tags(&state.policy_document, &suffix);
                if signed.len()
                    + state
                        .names
                        .iter()
                        .filter(|n| latchet_proto::names::outside_suffix(&n.name, &suffix))
                        .count()
                    > MAX_NAMES
                {
                    return Err(ErrorObject::from_code(ErrorCode::ResourceLimit));
                }
                if signed
                    .iter()
                    .any(|(name, _)| latchet_proto::names::parse_name(name).is_err())
                {
                    return Err(ErrorObject::new(
                        ErrorCode::InvalidName,
                        "A service name would exceed the DNS length limit.",
                    )
                    .with_hint("Choose a shorter network suffix."));
                }
            }
            state.network.suffix = suffix.clone();
            Ok(())
        })
    }

    // --- relays -----------------------------------------------------------

    /// Adds a relay to the network map.
    pub fn add_relay(&self, relay: Relay) -> Result<(), ErrorObject> {
        validate_relay_entry(&relay)?;
        self.update(true, true, |state| {
            if state.relays.iter().any(|entry| entry.id == relay.id) {
                return Err(ErrorObject::new(
                    ErrorCode::InvalidArgument,
                    "A relay with this identifier already exists.".to_owned(),
                ));
            }
            if state.relays.len() >= latchet_proto::limits::MAX_NETMAP_RELAYS {
                return Err(ErrorObject::new(
                    ErrorCode::ResourceLimit,
                    "The network already has the maximum number of relays.".to_owned(),
                ));
            }
            state.relays.push(relay.clone());
            state.relays.sort_by(|left, right| left.id.cmp(&right.id));
            Ok(())
        })
    }

    /// Updates the map entry for an existing relay.
    pub fn replace_relay(&self, relay: Relay) -> Result<(), ErrorObject> {
        validate_relay_entry(&relay)?;
        self.update(true, true, |state| {
            let entry = state
                .relays
                .iter_mut()
                .find(|entry| entry.id == relay.id)
                .ok_or_else(|| {
                    ErrorObject::new(ErrorCode::NotFound, "No relay has this identifier.")
                        .with_hint(
                            "Run `admin relay list`, or omit --replace to register a new relay.",
                        )
                })?;
            *entry = relay;
            Ok(())
        })
    }

    /// Removes a relay from the network map and clears any pinned home relay
    /// pointing to it.
    pub fn remove_relay(&self, id: &RelayId) -> Result<(), ErrorObject> {
        self.update(true, true, |state| {
            let before = state.relays.len();
            state.relays.retain(|entry| &entry.id != id);
            if state.relays.len() == before {
                return Err(
                    ErrorObject::new(ErrorCode::NotFound, "No relay has this identifier.")
                        .with_hint("Run `admin relay list` to see the registered relays."),
                );
            }
            for node in &mut state.nodes {
                if node.home_relay.as_ref() == Some(id) {
                    node.home_relay = None;
                }
            }
            Ok(())
        })
    }

    /// Registers or replaces the relay that runs inside this server process.
    ///
    /// The entry is keyed by its id, so a restart with a fresh relay key and
    /// new ephemeral ports replaces the previous entry instead of adding a
    /// second relay nobody can reach.
    pub fn register_embedded_relay(&self, relay: Relay) -> Result<(), ErrorObject> {
        validate_relay_entry(&relay)?;
        self.update(true, true, |state| {
            match state.relays.iter_mut().find(|entry| entry.id == relay.id) {
                Some(entry) => *entry = relay.clone(),
                None => {
                    if state.relays.len() >= latchet_proto::limits::MAX_NETMAP_RELAYS {
                        return Err(ErrorObject::new(
                            ErrorCode::ResourceLimit,
                            "The network already has the maximum number of relays.".to_owned(),
                        ));
                    }
                    state.relays.push(relay.clone());
                }
            }
            state.relays.sort_by(|left, right| left.id.cmp(&right.id));
            Ok(())
        })
    }

    /// Lists the relays in the network map.
    pub fn list_relays(&self) -> Vec<Relay> {
        let guard = self.lock();
        let mut relays = guard.relays.clone();
        relays.sort_by(|left, right| left.id.cmp(&right.id));
        relays
    }

    // --- connection events ------------------------------------------------

    /// Stores a batch of reported connection events.
    ///
    /// Events are advisory and never affect access, so the state file is not
    /// flushed on every batch; they are written out with the next state change
    /// and on shutdown. An outbound event may name any peer: the aggregate only
    /// feeds the suggestion tool, which drops nodes that no longer exist and
    /// still needs a human approval. An inbound event makes the peer the
    /// source of the summary, so it is kept only when that peer is a node of
    /// this network other than the reporter; otherwise a node could write
    /// records that look as if another node had connected to it.
    /// Each report adds one to the count, so a connection that both ends
    /// report counts twice.
    pub fn report_events(
        &self,
        key: [u8; 32],
        params: ReportEventsParams,
    ) -> Result<(), ErrorObject> {
        let source = NodeId::from_bytes(key);
        let now = unix_now();
        let mut unknown_peers: HashSet<NodeId> = params
            .events
            .iter()
            .filter(|event| {
                event.dir == EventDirection::Inbound
                    && event.peer != source
                    && event.ts.saturating_add(EVENT_RETENTION_SECS) >= now
                    && event.ts <= now.saturating_add(60)
            })
            .map(|event| event.peer)
            .collect();
        self.update(false, false, |state| {
            let mut source_known = false;
            for node in &state.nodes {
                if node.id == source {
                    source_known = true;
                } else if !unknown_peers.is_empty() {
                    unknown_peers.remove(&node.id);
                }
                if source_known && unknown_peers.is_empty() {
                    break;
                }
            }
            if !source_known {
                return Err(ErrorObject::from_code(ErrorCode::Unauthorized));
            }
            if params.events.is_empty() {
                return Ok(());
            }
            let mut event_index = self
                .event_index
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            for event in &params.events {
                if event.ts.saturating_add(EVENT_RETENTION_SECS) < now
                    || event.ts > now.saturating_add(60)
                {
                    // Out of the retention window: dropped silently, as the
                    // specification requires.
                    continue;
                }
                if event.dir == EventDirection::Inbound
                    && (event.peer == source || unknown_peers.contains(&event.peer))
                {
                    continue;
                }
                event_index.note(Arc::make_mut(&mut state.events), source, event, now);
            }
            Ok(())
        })
    }

    /// The aggregated events, newest last seen time first.
    pub fn event_summaries(&self) -> Vec<EventSummary> {
        let guard = self.lock();
        let mut events = guard.events.to_vec();
        events.sort_by(|left, right| right.last_ts.cmp(&left.last_ts));
        events
    }

    /// The aggregated events whose most recent attempt is at or after `since`.
    pub fn event_summaries_since(&self, since: u64) -> Vec<EventSummary> {
        self.event_summaries()
            .into_iter()
            .filter(|event| event.last_ts >= since)
            .collect()
    }

    // --- policy -----------------------------------------------------------

    /// The effective policy document and the digest of its file bytes.
    pub fn policy_show(&self) -> (PolicyDocument, String) {
        let guard = self.lock();
        (guard.policy_document.clone(), guard.policy_sha256.clone())
    }

    /// Checks a draft policy without changing anything.
    pub fn policy_check(&self, bytes: &[u8]) -> Result<PolicyCheck, ErrorObject> {
        let guard = self.lock();
        let now = unix_now();
        let prepared = self.prepare_policy(&guard, bytes, now)?;
        let added = prepared.diff.added.len();
        let removed = prepared.diff.removed.len();
        // prepare_policy already refused a failing test; this pass only says
        // what each test checked, so a test that matched no node is visible.
        let outcomes = policy::test_outcomes(&prepared.document, &node_infos(&guard))
            .map_err(|error| error.to_error_object())?;
        let tests = prepared
            .document
            .tests
            .iter()
            .zip(outcomes)
            .map(|(test, outcome)| PolicyTestReport {
                src: test.src.to_string(),
                dst: test.dst.to_string(),
                port: test.port.to_string(),
                expect: test.expect,
                pairs: outcome.pairs,
            })
            .collect();
        Ok(PolicyCheck {
            diff: prepared.diff,
            warnings: prepared.warnings,
            added,
            removed,
            tests,
        })
    }

    /// Creates a pending proposal from a draft policy.
    pub fn propose(&self, bytes: &[u8]) -> Result<ProposalSummary, ErrorObject> {
        let now = unix_now();
        self.update(true, false, |state| {
            let prepared = self.prepare_policy(state, bytes, now)?;
            let pending = state
                .proposals
                .iter()
                .filter(|proposal| proposal.status == ProposalStatus::Pending)
                .count();
            if pending >= MAX_PENDING_PROPOSALS {
                return Err(ErrorObject::new(
                    ErrorCode::ResourceLimit,
                    "There are too many pending proposals; apply or reject one first.".to_owned(),
                ));
            }
            let id = state.next_proposal_id;
            state.next_proposal_id = id.saturating_add(1);
            let summary = ProposalSummary {
                id,
                created_at: now,
                widening: prepared.diff.widening,
                warnings: prepared.warnings.len(),
                added: prepared.diff.added.len(),
                removed: prepared.diff.removed.len(),
                status: ProposalStatus::Pending,
                policy_sha256: prepared.policy_sha256.clone(),
            };
            state.proposals.push(ProposalRecord {
                id,
                created_at: now,
                document: prepared.document,
                policy_json: prepared.policy_json,
                policy_sha256: prepared.policy_sha256,
                base_policy_sha256: state.policy_sha256.clone(),
                requested_rule: None,
                diff: prepared.diff,
                widening: summary.widening,
                warnings: prepared.warnings,
                status: ProposalStatus::Pending,
                decided_at: None,
            });
            trim_proposals(state);
            Ok(summary)
        })
    }

    /// Lists proposals, newest first.
    pub fn proposals(&self) -> Vec<ProposalSummary> {
        let guard = self.lock();
        let mut summaries: Vec<ProposalSummary> = guard
            .proposals
            .iter()
            .map(|proposal| ProposalSummary {
                id: proposal.id,
                created_at: proposal.created_at,
                widening: proposal.widening,
                warnings: proposal.warnings.len(),
                added: proposal.diff.added.len(),
                removed: proposal.diff.removed.len(),
                status: proposal.status,
                policy_sha256: proposal.policy_sha256.clone(),
            })
            .collect();
        summaries.sort_by(|left, right| right.id.cmp(&left.id));
        summaries
    }

    /// The full difference of one proposal.
    ///
    /// A pending one is computed again, because nodes and their tags decide
    /// what a document allows and may have changed since it was proposed.
    pub fn proposal_diff(&self, id: u64) -> Result<ProposalDiffReport, ErrorObject> {
        self.refresh_request_proposal(id)?;
        let guard = self.lock();
        let proposal = guard
            .proposals
            .iter()
            .find(|proposal| proposal.id == id)
            .ok_or_else(|| ErrorObject::from_code(ErrorCode::NotFound))?;
        let (diff, warnings) = if proposal.status == ProposalStatus::Pending {
            if proposal.base_policy_sha256 != guard.policy_sha256 {
                return Err(stale_proposal(id));
            }
            let prepared =
                self.prepare_policy(&guard, proposal.policy_json.as_bytes(), unix_now())?;
            (prepared.diff, prepared.warnings)
        } else {
            (proposal.diff.clone(), proposal.warnings.clone())
        };
        Ok(ProposalDiffReport {
            id: proposal.id,
            widening: diff.widening,
            reason: diff.widening_reason(),
            diff,
            warnings,
            policy_sha256: proposal.policy_sha256.clone(),
            status: proposal.status,
        })
    }

    /// Makes the proposal of an approved access request again when the policy
    /// changed under it: a request cannot be approved a second time.
    fn refresh_request_proposal(&self, id: u64) -> Result<(), ErrorObject> {
        let stale = |state: &ServerState| {
            state.proposals.iter().position(|proposal| {
                proposal.id == id
                    && proposal.status == ProposalStatus::Pending
                    && proposal.requested_rule.is_some()
                    && proposal.base_policy_sha256 != state.policy_sha256
            })
        };
        if stale(&self.lock()).is_none() {
            return Ok(());
        }
        self.update(true, false, |state| {
            let Some(index) = stale(state) else {
                return Ok(());
            };
            let Some(rule) = state.proposals[index].requested_rule.clone() else {
                return Ok(());
            };
            let now = unix_now();
            let bytes = access_requests::with_rule(&state.policy_document, rule, now)?;
            let prepared = self.prepare_policy(state, &bytes, now)?;
            let base = state.policy_sha256.clone();
            let proposal = &mut state.proposals[index];
            proposal.document = prepared.document;
            proposal.policy_json = prepared.policy_json;
            proposal.policy_sha256 = prepared.policy_sha256;
            proposal.base_policy_sha256 = base;
            proposal.widening = prepared.diff.widening;
            proposal.diff = prepared.diff;
            proposal.warnings = prepared.warnings;
            Ok(())
        })
    }

    /// Applies a pending proposal, replacing the effective policy.
    ///
    /// The caller must have confirmed the proposal by its exact id; the digest
    /// check makes sure the confirmation referred to the stored document.
    pub fn apply_proposal(
        &self,
        id: u64,
        policy_sha256: &str,
        now: u64,
        operator_uid: u32,
    ) -> Result<ProposalSummary, ErrorObject> {
        self.apply_proposal_inner(id, Some(policy_sha256), now, None, operator_uid)
    }

    /// Applies a proposal in a locked network from an operator-signed policy.
    ///
    /// The signature is checked against the pinned network key, the embedded
    /// document must be exactly the proposal's bytes, the version must be newer
    /// than the active version, and the revocation lists must match those in force.
    pub fn apply_signed_proposal(
        &self,
        id: u64,
        signed_policy: String,
        now: u64,
        operator_uid: u32,
    ) -> Result<ProposalSummary, ErrorObject> {
        self.apply_signed_proposal_checked(id, signed_policy, None, now, operator_uid)
    }

    pub(crate) fn apply_signed_proposal_checked(
        &self,
        id: u64,
        signed_policy: String,
        expected_sha256: Option<&str>,
        now: u64,
        operator_uid: u32,
    ) -> Result<ProposalSummary, ErrorObject> {
        let lock = self.lock_state().ok_or_else(locked_required)?;
        let policy = lock.verified_policy_bytes(&signed_policy)?;
        self.apply_proposal_inner(
            id,
            expected_sha256,
            now,
            Some((signed_policy, policy)),
            operator_uid,
        )
    }

    /// Writes the entries the state still holds, unless the log is full.
    ///
    /// They stay in the state file then. A server that did not start could not
    /// remove a node either, and a backup carries the state file with them.
    fn reconcile_unless_full(
        state: &mut ServerState,
        audit: &mut crate::audit::AuditLog,
    ) -> Result<(), ErrorObject> {
        match Self::reconcile_approval(state, audit) {
            Err(error) if error.code == ErrorCode::ResourceLimit => {
                tracing::error!(%error, "the approval log misses an entry");
                Ok(())
            }
            result => result,
        }
    }

    /// Writes the entries the state still holds, then checks that the log keeps
    /// room for those of future removals after one more entry.
    fn prepare_append(
        state: &mut ServerState,
        audit: &mut crate::audit::AuditLog,
    ) -> Result<(), ErrorObject> {
        Self::reconcile_approval(state, audit)?;
        audit.check_room(reserved_entries(state) + 1)
    }

    fn reconcile_approval(
        state: &mut ServerState,
        audit: &mut crate::audit::AuditLog,
    ) -> Result<(), ErrorObject> {
        let leaf = state
            .policy_approval
            .as_deref()
            .map(|bytes| {
                latchet_audit::Leaf::decode(bytes).map_err(|error| {
                    ErrorObject::new(
                        ErrorCode::StateCorrupt,
                        format!("The stored policy approval is invalid: {error}."),
                    )
                })
            })
            .transpose()?;
        let signed_digest = state
            .lock
            .as_ref()
            .map(|lock| {
                lock.verified_policy()
                    .map(|policy| sha256_hex(&policy.sign_bytes()))
            })
            .transpose()?;
        audit.reconcile_policy(
            state.policy_version,
            &state.policy_sha256,
            signed_digest.as_deref(),
            leaf.as_ref(),
        )?;
        audit.append_missing(&state.child_leaves)?;
        state.child_leaves.clear();
        Ok(())
    }

    /// What `admin audit key` reports: the log key's public half and the head.
    pub fn audit_summary(&self) -> crate::audit::AuditSummary {
        self.audit
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .summary()
    }

    /// Writes the whole log and its latest checkpoint to `out`.
    pub fn audit_export(&self, out: &Path) -> Result<crate::audit::ExportReport, ErrorObject> {
        let mut state = self.lock();
        let mut audit = self.audit.lock().expect("audit log");
        Self::reconcile_approval(&mut state, &mut audit)?;
        audit.export(out)
    }

    /// Records one cross-organization approval in the approval log.
    ///
    /// The object must verify under both pinned keys before anything is
    /// appended; a failed record writes nothing.
    pub fn cross_org_record_approval(
        &self,
        object: &[u8],
        recorded_by: latchet_proto::cross_org::Role,
        operator_uid: u32,
    ) -> Result<crate::cross_org::ApprovalRecord, ErrorObject> {
        let keys = crate::cross_org::PinnedKeys::load(self.data_dir())?;
        let (_, leaf) = crate::cross_org::verify_authorization(
            object,
            &keys,
            recorded_by,
            operator_uid,
            unix_now(),
        )?;
        let record = crate::cross_org::ApprovalRecord {
            authorization_id: leaf.authorization_id,
            body_sha256: leaf.body_sha256,
            version: leaf.authorization_version,
            recorded_at: leaf.recorded_at,
        };
        let _commit = self.lock_commit_gate();
        let mut state = self.lock();
        let mut audit = self.audit.lock().expect("audit log");
        Self::prepare_append(&mut state, &mut audit)?;
        audit.append_cross_org_approval(&leaf)?;
        Ok(record)
    }

    /// Records one cross-organization revocation in the approval log.
    pub fn cross_org_record_revocation(
        &self,
        object: &[u8],
        published_by: latchet_proto::cross_org::Role,
        operator_uid: u32,
    ) -> Result<crate::cross_org::RevocationRecord, ErrorObject> {
        let keys = crate::cross_org::PinnedKeys::load(self.data_dir())?;
        let (_, leaf) = crate::cross_org::verify_revocation(
            object,
            published_by,
            &keys,
            operator_uid,
            unix_now(),
        )?;
        let record = crate::cross_org::RevocationRecord {
            network_id: leaf.network_id,
            list_version: leaf.list_version,
            body_sha256: leaf.body_sha256,
            recorded_at: leaf.recorded_at,
        };
        let _commit = self.lock_commit_gate();
        let mut state = self.lock();
        let mut audit = self.audit.lock().expect("audit log");
        Self::prepare_append(&mut state, &mut audit)?;
        audit.append_cross_org_revocation(&leaf)?;
        Ok(record)
    }

    /// The recorded entries of the approval log, in log order.
    pub fn cross_org_list(&self) -> Vec<crate::cross_org::RecordedEntry> {
        let audit = self
            .audit
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        crate::cross_org::recorded_entries(audit.encoded_leaves())
    }

    /// The proposal and active policy an operator needs for a locked apply.
    ///
    /// A locked network cannot compile a policy change itself: the operator's
    /// tooling signs the same bytes the server will store, so a compromised
    /// server cannot substitute a wider document.
    pub fn locked_policy_material(&self, id: u64) -> Result<LockedPolicyMaterial, ErrorObject> {
        self.refresh_request_proposal(id)?;
        let guard = self.lock();
        let lock = guard.lock.as_ref().ok_or_else(locked_required)?;
        let proposal = &guard.proposals[pending_proposal(&guard, id)?];
        if proposal.base_policy_sha256 != guard.policy_sha256 {
            return Err(stale_proposal(id));
        }
        let (revoked_grants, revoked_nodes) = lock.pending_revocations()?;
        Ok(LockedPolicyMaterial {
            policy_json: proposal.policy_json.clone(),
            next_version: lock.policy_version()?.saturating_add(1),
            revoked_grants,
            revoked_nodes,
            active_digest: sha256_hex(&lock.verified_policy()?.sign_bytes()),
            active_policy: lock.signed_policy.clone(),
            revoked_before: lock.verified_policy()?.revoked_before,
            policy_sha256: proposal.policy_sha256.clone(),
        })
    }

    fn apply_proposal_inner(
        &self,
        id: u64,
        expected_sha256: Option<&str>,
        now: u64,
        signed: Option<(String, latchet_proto::lock::SignedPolicy)>,
        operator_uid: u32,
    ) -> Result<ProposalSummary, ErrorObject> {
        let commit = self.lock_commit_gate();
        {
            let mut guard = self.lock();
            let mut audit = self.audit.lock().expect("audit log");
            Self::prepare_append(&mut guard, &mut audit)?;
        }
        let ((summary, compiled), synced) = self.commit_published(true, false, |state| {
            let index = pending_proposal(state, id)?;
            let proposal = state.proposals[index].clone();
            if let Some(expected) = expected_sha256 {
                if proposal.policy_sha256 != expected {
                    return Err(ErrorObject::new(
                        ErrorCode::InvalidRequest,
                        "The proposal digest does not match the stored proposal.",
                    ));
                }
            }
            // The document and its review were made from one policy; on any
            // other it would silently undo what was applied since.
            if proposal.base_policy_sha256 != state.policy_sha256 {
                return Err(stale_proposal(id));
            }
            // The signer may have reserved versions that never reached the server.
            if let Some((_, signed_policy)) = &signed {
                let lock = state.lock.as_ref().ok_or_else(locked_required)?;
                let active = lock.verified_policy()?;
                let current = active.version;
                if signed_policy.version == current && signed_policy != &active {
                    tracing::warn!(
                        policy_version = current,
                        "Rejected a different signed policy at the active version"
                    );
                }
                if signed_policy.version <= current {
                    return Err(ErrorObject::new(
                        ErrorCode::InvalidArgument,
                        format!(
                            "The signed policy version {} must be greater than {current}.",
                            signed_policy.version
                        ),
                    )
                    .with_hint(
                        "Sign the proposal again using a version above the active policy version.",
                    ));
                }
                if signed_policy.not_after.is_some_and(|until| now >= until) {
                    return Err(ErrorObject::new(
                        ErrorCode::InvalidArgument,
                        "The signed policy expired.",
                    )
                    .with_hint("Sign the proposal again with a future expiry or no expiry."));
                }
                let (grants, nodes) = lock.pending_revocations()?;
                let resets_nodes = signed_policy.revoked_before > active.revoked_before
                    && signed_policy.revoked_nodes.is_empty();
                // More than the server knows of is fine: after a restore the
                // operator's signing state remembers later revocations.
                if grants
                    .iter()
                    .any(|id| !signed_policy.revoked_grants.contains(id))
                    || signed_policy.revoked_before < active.revoked_before
                    || (!resets_nodes
                        && nodes
                            .iter()
                            .any(|id| !signed_policy.revoked_nodes.contains(id)))
                {
                    return Err(ErrorObject::new(
                        ErrorCode::InvalidArgument,
                        "The signed policy's revocation lists are not the ones in force.",
                    )
                    .with_hint("Sign the revocation lists the admin output showed, so a removed node cannot be left out."));
                }
                if signed_policy.policy_bytes != proposal.policy_json.as_bytes() {
                    return Err(ErrorObject::new(
                        ErrorCode::InvalidRequest,
                        "The signed policy covers a different document than the proposal.",
                    ));
                }
            } else if state.lock.is_some() {
                return Err(locked_signed_required());
            }
            if state.lock.is_some() {
                let services = latchet_proto::names::signed_service_tags(
                    &proposal.document,
                    &state.network.suffix,
                );
                if services.len()
                    + state
                        .names
                        .iter()
                        .filter(|entry| {
                            latchet_proto::names::outside_suffix(&entry.name, &state.network.suffix)
                        })
                        .count()
                    > MAX_NAMES
                    || services
                        .iter()
                        .any(|(name, _)| latchet_proto::names::parse_name(name).is_err())
                {
                    return Err(ErrorObject::new(
                        ErrorCode::InvalidName,
                        "The signed service names do not fit the network map.",
                    )
                    .with_hint("Use fewer service tags or a shorter suffix."));
                }
                if services.iter().any(|(name, _)| {
                    state
                        .nodes
                        .iter()
                        .any(|n| n.name.with_suffix(&state.network.suffix) == *name)
                }) {
                    return Err(name_taken_locked());
                }
            }
            let nodes = node_infos(state);
            let mut limits = policy_limits(&state.config)?;
            limits.keep_removed(&state.policy_document, &nodes);
            policy::validate_apply(&proposal.document, &nodes, &limits, now)
                .map_err(|error| error.to_error_object())?;
            policy::run_tests(&proposal.document, &nodes)
                .map_err(|error| error.to_error_object())?;
            // The node set may have grown since the proposal was created, so the
            // frame size limit is checked again for the document that is about to
            // become effective.
            let compiled = policy::compile(&proposal.document, &nodes, now)
                .map_err(|error| error.to_error_object())?;
            check_map_sizes(
                state,
                &proposal.document,
                signed.as_ref().map(|(encoded, _)| encoded.as_str()),
                &compiled,
                self.keys(),
                now,
            )?;
            state.policy_sha256 = proposal.policy_sha256.clone();
            state.policy_document = proposal.document.clone();
            // A replaced document is never served from the cache: the compile
            // has to take effect with the map generation that carries it.
            state.policy_generation = state.policy_generation.saturating_add(1);
            state.policy_version = match &signed {
                Some((_, policy)) => policy.version,
                None => state.policy_version.saturating_add(1),
            };
            state.policy_json = proposal.policy_json.clone();
            if let Some((encoded, _)) = &signed {
                if let Some(lock) = state.lock.as_mut() {
                    lock.signed_policy = encoded.clone();
                    // The revocations are now inside the signed policy, so the
                    // pending lists start empty for the next version.
                    lock.revoked_grants.clear();
                    lock.revoked_nodes.clear();
                }
            }
            state.policy_approval = Some(
                latchet_audit::Leaf {
                    policy_version: state.policy_version,
                    policy_sha256: match &signed {
                        Some((_, policy)) => {
                            ring::digest::digest(&ring::digest::SHA256, &policy.sign_bytes())
                        }
                        None => ring::digest::digest(
                            &ring::digest::SHA256,
                            state.policy_json.as_bytes(),
                        ),
                    }
                    .as_ref()
                    .try_into()
                    .expect("SHA-256 digest"),
                    proposal_id: id,
                    applied_at: now,
                    operator_uid,
                }
                .encode(),
            );
            let entry = &mut state.proposals[index];
            entry.status = ProposalStatus::Applied;
            entry.decided_at = Some(now);
            let summary = ProposalSummary {
                id,
                created_at: proposal.created_at,
                widening: proposal.widening,
                warnings: proposal.warnings.len(),
                added: proposal.diff.added.len(),
                removed: proposal.diff.removed.len(),
                status: ProposalStatus::Applied,
                policy_sha256: proposal.policy_sha256,
            };
            Ok(((summary, compiled), true))
        })?;
        #[cfg(test)]
        {
            let hook = self
                .on_before_policy_approval
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner())
                .clone();
            if let Some(hook) = hook {
                hook();
            }
        }
        // The approval log must not get ahead of the state a crash would leave.
        // An entry that waits is added by the next apply or the next start.
        let approval = if synced.is_ok() {
            let mut guard = self.lock();
            let mut audit = self.audit.lock().expect("audit log");
            Self::reconcile_approval(&mut guard, &mut audit)
        } else {
            Ok(())
        };
        // The policy is already active even if publishing its approval failed.
        self.rebuild_peer_relays(self.lock(), Arc::new(compiled), false, false);
        drop(commit);
        synced?;
        approval.map_err(|error| {
            ErrorObject::new(
                ErrorCode::IoError,
                format!(
                    "The policy is active, but the approval log could not be published: {}",
                    error.message
                ),
            )
            .with_hint("Check free space and permissions, then retry the audit export.")
        })?;
        Ok(summary)
    }

    /// Rejects a pending proposal without touching the effective policy.
    pub fn reject_proposal(&self, id: u64, now: u64) -> Result<(), ErrorObject> {
        self.update(true, false, |state| {
            let proposal = state
                .proposals
                .iter_mut()
                .find(|proposal| proposal.id == id && proposal.status == ProposalStatus::Pending)
                .ok_or_else(|| ErrorObject::from_code(ErrorCode::NotFound))?;
            proposal.status = ProposalStatus::Rejected;
            proposal.decided_at = Some(now);
            Ok(())
        })
    }

    /// Drafts a policy from the reported connection events.
    pub fn suggest_policy(&self) -> Result<PolicyDocument, ErrorObject> {
        let guard = self.lock();
        let nodes = node_infos(&guard);
        let existing: BTreeSet<NodeId> = nodes.iter().map(|node| node.id).collect();
        let events: Vec<ObservedAccess> = guard
            .events
            .iter()
            .filter(|event| {
                existing.contains(&event.source) && existing.contains(&event.destination)
            })
            .map(|event| {
                ObservedAccess::new(
                    event.source,
                    event.destination,
                    event.proto,
                    event.port,
                    event.result,
                )
            })
            .collect();
        Ok(policy::suggest(&guard.policy_document, &nodes, &events))
    }

    /// Explains why one triple is allowed or denied under the effective policy.
    pub fn explain(&self, src: &str, dst: &str, port: &str) -> Result<ExplainReport, ErrorObject> {
        let guard = self.lock();
        let nodes = node_infos(&guard);
        let services: Vec<(NodeId, Vec<Service>)> = guard
            .nodes
            .iter()
            .map(|node| (node.id, node.services.clone()))
            .collect();
        let explanation = policy::explain_with_publication(
            &guard.policy_document,
            &nodes,
            src,
            dst,
            port,
            |node: &NodeInfo, proto, port| {
                services
                    .iter()
                    .find(|(id, _)| *id == node.id)
                    .is_some_and(|(_, list)| {
                        list.iter()
                            .any(|service| service.proto == proto && service.port == port)
                    })
            },
        )
        .map_err(|error| error.to_error_object())?;
        Ok(ExplainReport {
            allowed: explanation.allowed,
            reason: explanation.reason().to_owned(),
            rule: explanation.rule,
            published: explanation.published,
            routes: explanation.routes,
            hint: explanation.hint,
        })
    }

    /// The public ingress entries currently assigned to gateway nodes.
    pub fn endpoint_list(&self) -> Result<Vec<IngressSummary>, ErrorObject> {
        let compile = self.compiled()?;
        let compiled = compile.policy;
        let guard = self.lock();
        let names: Vec<(NodeId, NodeName)> = guard
            .nodes
            .iter()
            .map(|node| (node.id, node.name.clone()))
            .collect();
        let name_of = |id: &NodeId| -> NodeName {
            names
                .iter()
                .find(|(known, _)| known == id)
                .map(|(_, name)| name.clone())
                .unwrap_or_else(|| NodeName::parse("unknown").expect("literal name"))
        };
        let mut entries = Vec::new();
        for (gateway, ingress) in compiled.ingress_map() {
            for entry in ingress {
                entries.push(IngressSummary {
                    name: entry.name.clone(),
                    gateway: name_of(gateway),
                    listen: entry.listen,
                    target: name_of(&entry.target),
                    port: entry.port,
                    allow_cidrs: entry.allow_cidrs.clone(),
                    expires_at: entry.expires_at,
                });
            }
        }
        entries.sort_by(|left, right| left.name.cmp(&right.name));
        Ok(entries)
    }

    fn prepare_policy(
        &self,
        state: &ServerState,
        bytes: &[u8],
        now: u64,
    ) -> Result<PreparedPolicy, ErrorObject> {
        let document = PolicyDocument::parse_json_with_ingress_port_range(
            bytes,
            state.config.ingress_port_min,
            state.config.ingress_port_max,
        )
        .map_err(|error| {
            crate::policy_file::explain_parse_error(bytes)
                .unwrap_or_else(|| policy::PolicyError::from(error).to_error_object())
        })?;
        // In a locked network every node reads the signed policy itself, and a
        // release without standby routers cannot read a route that names more
        // than one router: it would refuse every new session.
        if state.lock.is_some()
            && document
                .routes
                .iter()
                .any(|route| route.via.as_slice().len() > 1)
        {
            return Err(ErrorObject::new(
                ErrorCode::InvalidPolicy,
                "A locked network does not support routes with more than one router.",
            )
            .with_hint("Name one router in via for each route."));
        }
        let nodes = node_infos(state);
        let mut limits = policy_limits(&state.config)?;
        limits.keep_removed(&state.policy_document, &nodes);
        let validation = policy::validate_apply(&document, &nodes, &limits, now)
            .map_err(|error| error.to_error_object())?;
        policy::run_tests(&document, &nodes).map_err(|error| error.to_error_object())?;
        let compiled =
            policy::compile(&document, &nodes, now).map_err(|error| error.to_error_object())?;
        check_map_sizes(state, &document, None, &compiled, self.keys(), now)?;
        let diff = policy::diff(&state.policy_document, &document, &nodes, now)
            .map_err(|error| error.to_error_object())?;
        let policy_json = String::from_utf8(bytes.to_vec()).map_err(|_| {
            ErrorObject::new(
                ErrorCode::InvalidPolicy,
                "The policy document is not UTF-8.".to_owned(),
            )
        })?;
        Ok(PreparedPolicy {
            policy_sha256: sha256_hex(bytes),
            document,
            policy_json,
            diff,
            warnings: validation.warnings,
        })
    }

    // --- network maps -----------------------------------------------------

    /// The version of the newest map generation.
    fn current_netmap_version(&self) -> u64 {
        self.published_map_version.load(Ordering::Acquire)
    }

    /// The newest map snapshot that is at least `min_version`.
    ///
    /// The cache hit path takes no state lock and only clones one `Arc`; the
    /// state lock is taken only when a snapshot has to be built. Building is
    /// serialised so a burst of pushes that all miss the cache builds once.
    fn netmap_snapshot_at(
        &self,
        min_version: u64,
        force: bool,
    ) -> Result<Arc<NetmapSnapshot>, ErrorObject> {
        if !force {
            if let Some(snapshot) = self.cached_netmap_snapshot(min_version) {
                return Ok(snapshot);
            }
        }
        let _gate = self
            .snapshot_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        // A snapshot that landed while this caller waited for the gate is the
        // one to use.
        if !force {
            if let Some(snapshot) = self.cached_netmap_snapshot(min_version) {
                return Ok(snapshot);
            }
        }
        self.build_snapshot_locked()
    }

    /// The snapshot a map push uses.
    ///
    /// A push may serve a snapshot up to [SNAPSHOT_REBUILD_SPACING] older than
    /// the newest map generation: rebuilding on every one of a thousand join
    /// versions serialises every push behind the snapshot gate, keeps sessions
    /// from reading their next request and makes the clients time out. The
    /// caller sees an older map, schedules a retry, and the reaper raises the
    /// generation at the deadline so the next push carries the complete map.
    /// A snapshot that is only valid for its own clock second (an expiry
    /// anywhere in the network) is never served stale.
    fn netmap_snapshot_for_push(
        &self,
        min_version: u64,
    ) -> Result<Arc<NetmapSnapshot>, ErrorObject> {
        if let Some(snapshot) = self.cached_netmap_snapshot_any() {
            // A snapshot valid only for its own clock second is never served
            // after that second, even when its version is new enough: a map
            // that carries an expiry would otherwise hide it until the next
            // generation. Fall through and rebuild instead.
            if snapshot.version >= min_version && snapshot.is_valid_at(unix_now()) {
                return Ok(snapshot);
            }
            if snapshot.version >= min_version {
                // Rebuild below instead of serving the expired snapshot.
            } else if snapshot.is_valid_at(unix_now()) {
                let elapsed = snapshot.built_at.elapsed();
                if elapsed < SNAPSHOT_REBUILD_SPACING {
                    self.schedule_snapshot_retry(retry_time(SNAPSHOT_REBUILD_SPACING - elapsed));
                    return Ok(snapshot);
                }
            }
        }
        let _gate = self
            .snapshot_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(snapshot) = self.cached_netmap_snapshot(min_version) {
            return Ok(snapshot);
        }
        self.build_snapshot_locked()
    }

    /// Builds one snapshot while the caller holds the snapshot gate.
    fn build_snapshot_locked(&self) -> Result<Arc<NetmapSnapshot>, ErrorObject> {
        let started = Instant::now();
        let snapshot = loop {
            let compile = self.compiled()?;
            if let Some(snapshot) = self.build_netmap_snapshot(compile) {
                break snapshot;
            }
        };
        self.snapshot_due_ms.store(0, Ordering::Relaxed);
        self.record_build_time(started.elapsed());
        Ok(snapshot)
    }

    /// Remembers one map build for the percentiles in admin stats.
    ///
    /// The measurement covers the compile too, because that is what a push waits
    /// for; a build that served a cached snapshot records nothing.
    fn record_build_time(&self, elapsed: Duration) {
        let nanos = u64::try_from(elapsed.as_nanos()).unwrap_or(u64::MAX);
        self.build_times
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .record(nanos);
    }

    /// Records a change in the number of connections waiting to register.
    fn change_pending_registrations(&self, delta: i32) {
        // Saturating: a counter that wrapped would report a huge backlog for the
        // rest of the process's life.
        let _ = self.pending_registrations.fetch_update(
            Ordering::Relaxed,
            Ordering::Relaxed,
            |value| {
                Some(if delta >= 0 {
                    value.saturating_add(delta as u64)
                } else {
                    value.saturating_sub(delta.unsigned_abs() as u64)
                })
            },
        );
    }

    /// Attaches the embedded relay to the statistics, or detaches it.
    pub fn set_relay_session_count(&self, sessions: Option<Arc<dyn RelaySessionCount>>) {
        *self
            .relay_sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = sessions;
    }

    /// Asks the reaper to raise the map generation when a snapshot is due.
    fn schedule_snapshot_retry(&self, due_ms: u64) {
        let current = self.snapshot_due_ms.load(Ordering::Relaxed);
        if current == 0 || due_ms < current {
            self.snapshot_due_ms.store(due_ms, Ordering::Relaxed);
        }
    }

    fn cached_netmap_snapshot_any(&self) -> Option<Arc<NetmapSnapshot>> {
        let cache = self
            .netmap_snapshot
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        cache.as_ref().map(Arc::clone)
    }

    fn cached_netmap_snapshot(&self, min_version: u64) -> Option<Arc<NetmapSnapshot>> {
        let now = unix_now();
        let cache = self
            .netmap_snapshot
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        cache
            .as_ref()
            .filter(|snapshot| snapshot.version >= min_version && snapshot.is_valid_at(now))
            .map(Arc::clone)
    }

    /// Copies the current state into a new snapshot and installs it.
    ///
    /// The previous snapshot is read before the state lock and the new one is
    /// installed after it is dropped, so the two mutexes are never held
    /// together. Only the caller holding `snapshot_gate` installs snapshots,
    /// so two builds cannot race.
    fn build_netmap_snapshot(&self, compile: Compile) -> Option<Arc<NetmapSnapshot>> {
        // The snapshot the builder produced last, not the cached one: a retry
        // drops the cache, while the change record and the record sharing have
        // to stay contiguous across that drop.
        let previous = self
            .last_built
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .map(Arc::clone);
        let key_switch = self.keys.switch();
        let now = unix_now();
        let (
            version,
            valid_second,
            policy_generation,
            nodes,
            index,
            relays,
            network,
            lock,
            ticket_lifetime_secs,
            names,
            compile_due_ms,
        ) = {
            let guard = self.lock();
            // Applying a new document while compilation runs must not label
            // its predecessor's compiled permissions with the new generation.
            if guard.policy_generation != compile.policy_generation {
                return None;
            }
            let valid_second = compile_is_time_dependent(&guard).then_some(now);
            let nodes: Vec<Arc<NodeRecord>> = guard
                .nodes
                .iter()
                .map(|node| {
                    // Reuse the record of the previous version when nothing
                    // about it changed: a joining or leaving node then costs
                    // one new record instead of a copy of the whole table.
                    if let Some(previous) = previous.as_ref() {
                        if let Some(position) = previous.index.get(&node.id) {
                            let existing = &previous.nodes[*position];
                            if existing.as_ref() == node {
                                return Arc::clone(existing);
                            }
                        }
                    }
                    Arc::new(node.clone())
                })
                .collect();
            let index = nodes
                .iter()
                .enumerate()
                .map(|(position, node)| (node.id, position))
                .collect();
            (
                guard.netmap_version,
                valid_second,
                guard.policy_generation,
                nodes,
                index,
                guard.relays.clone(),
                guard.network.clone(),
                guard.lock.clone(),
                guard.config.ticket_lifetime_secs,
                map_names(&guard, &guard.policy_document),
                // A node that joined after the compile was taken is hidden as
                // by a deferred one, and this version is not built again.
                compile.lagging_until_ms.or_else(|| {
                    (guard.selector_generation != compile.selector_generation).then(unix_millis)
                }),
            )
        };
        let snapshot = Arc::new(NetmapSnapshot {
            version,
            nodes,
            index,
            relays,
            network,
            compiled: compile.policy,
            keys: Arc::clone(&self.keys),
            lock,
            ticket_lifetime_secs,
            now,
            built_at: Instant::now(),
            shared: SharedPeers::new(),
            valid_second,
            policy_generation,
            key_switch,
            names,
        });
        if let Some(previous) = previous.as_deref() {
            snapshot.shared.continue_from(
                &previous.shared,
                &previous.context(),
                &snapshot.context(),
                Arc::ptr_eq,
            );
        }
        // Record the step before the snapshot becomes visible to a push: a push
        // that sees this version must already be able to decide its delivery.
        self.record_netmap_change(&snapshot, previous.as_deref());
        {
            let mut last = self
                .last_built
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            *last = Some(Arc::clone(&snapshot));
        }
        let mut cache = self
            .netmap_snapshot
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        *cache = Some(Arc::clone(&snapshot));
        // The reaper retries a lagging compile even on an idle network.
        self.compile_due_ms
            .store(compile_due_ms.unwrap_or(0), Ordering::Relaxed);
        Some(snapshot)
    }

    fn record_netmap_change(&self, snapshot: &NetmapSnapshot, previous: Option<&NetmapSnapshot>) {
        let previous_context = previous.map(|snapshot| (snapshot.context(), snapshot.revision()));
        let change = netmap::change_between(
            previous_context
                .as_ref()
                .map(|(context, revision)| (context, *revision)),
            &snapshot.context(),
            snapshot.revision(),
            self.force_full.load(Ordering::Relaxed),
        );
        tracing::debug!(
            version = snapshot.version,
            base = change.base,
            force_full_upto = self.force_full.load(Ordering::Relaxed),
            full = change.full,
            changed = change.changed.len(),
            removed = change.removed.len(),
            "netmap change"
        );
        self.change_log
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .record(change);
    }

    /// How long one full map build took the last time one ran.
    fn map_build_estimate(&self) -> Duration {
        let nanos = self.map_build_nanos.load(Ordering::Relaxed);
        if nanos == 0 {
            Duration::from_millis(20)
        } else {
            Duration::from_nanos(nanos)
        }
    }

    /// The current network map of one node.
    ///
    /// The snapshot is taken under the lock; the build and the encoding that
    /// follow it run on the caller without any lock. This is the synchronous
    /// form the admin side and the tests use; a control connection uses
    /// [Server::netmap_push], which moves the build off the async worker.
    pub fn netmap_for(&self, key: [u8; 32]) -> Result<Netmap, ErrorObject> {
        let snapshot = self.netmap_snapshot_at(self.current_netmap_version(), false)?;
        snapshot.build_checked(NodeId::from_bytes(key))
    }

    /// Builds one push on the build pool and returns the framed bytes.
    ///
    /// The snapshot is taken on the build thread as well: taking it may compile
    /// the policy and scan the node table, and doing that on a tokio worker
    /// would stall the accept loop and the handshakes during a join burst.
    #[cfg(test)]
    async fn netmap_push(
        &self,
        key: [u8; 32],
        request: NetmapRequest,
    ) -> Result<Option<NetmapPush>, ErrorObject> {
        let network = self.lock().network.id;
        self.netmap_push_for(network, key, request).await
    }

    async fn netmap_push_for(
        &self,
        network: NetworkId,
        key: [u8; 32],
        request: NetmapRequest,
    ) -> Result<Option<NetmapPush>, ErrorObject> {
        let Some(server) = self.self_ref.upgrade() else {
            return Err(ErrorObject::new(
                ErrorCode::Internal,
                "The server is shutting down.".to_owned(),
            ));
        };
        let (sender, receiver) = tokio::sync::oneshot::channel();
        let queued = Instant::now();
        let priority = if request.first_map {
            BuildPriority::FirstMap
        } else {
            BuildPriority::Push
        };
        map_build_pool().submit(priority, move || {
            if !sender.is_closed() {
                let started = std::time::Instant::now();
                let first_map = request.first_map;
                let result = server.netmap_push_in_network(&network, key, &request);
                tracing::debug!(
                    first_map,
                    queued_ms = started.duration_since(queued).as_secs_f64() * 1000.0,
                    ms = started.elapsed().as_secs_f64() * 1000.0,
                    "network map build"
                );
                let _ = sender.send(result);
            }
        });
        receiver.await.map_err(|_| {
            ErrorObject::new(
                ErrorCode::Internal,
                "The network map build was cancelled.".to_owned(),
            )
        })?
    }

    /// The blocking half of [Server::netmap_push_for], on a build thread.
    fn netmap_push_in_network(
        &self,
        network: &NetworkId,
        key: [u8; 32],
        request: &NetmapRequest,
    ) -> Result<Option<NetmapPush>, ErrorObject> {
        let node_id = NodeId::from_bytes(key);
        let wanted = self.current_netmap_version();
        let entered = Instant::now();
        // Always take the snapshot first: this is what arms the retry for a
        // snapshot that is currently rate-limited. Skipping this call on a
        // stale version would leave the connection on an old map forever.
        let snapshot = self.netmap_snapshot_for_push(wanted)?;
        let snapshot_ms = entered.elapsed().as_secs_f64() * 1000.0;
        let node = snapshot.index.get(&node_id).map(|&i| &snapshot.nodes[i]);
        let checked = Instant::now();
        if snapshot.version < wanted || node.is_none() || snapshot.network.id != *network {
            let state = self.lock();
            if state.network.id != *network {
                return Err(ErrorObject::new(
                    ErrorCode::NodeRemoved,
                    "The network was deleted.",
                ));
            }
            if let Some(tombstone) = state.tombstones.iter().find(|entry| entry.id == node_id) {
                return Err(tombstone.error());
            }
        }
        if node.is_some_and(|node| node.expires_at.is_some_and(|end| unix_now() >= end)) {
            return Err(ErrorObject::from_code(ErrorCode::NodeExpired));
        }
        if node.is_none() {
            // The node registered after this snapshot was built. Do not force
            // a rebuild here: during a join burst that would serialise one
            // O(N) rebuild per new node behind the snapshot gate, which is what
            // made pushes take seconds and clients hit their request timeout.
            // The snapshot retry scheduled above rebuilds once, its map
            // contains this node, and the next wake-up sends it.
            return Err(ErrorObject::from_code(ErrorCode::Unauthorized));
        }
        if snapshot.compiled.selector_input(node_id).is_none() {
            // The compile is older than this node, so its map would show no
            // peer at all, and a start that waits for the first map would
            // return a node that cannot find anyone. The deferred compile
            // wakes the connection when it is done.
            return Err(ErrorObject::from_code(ErrorCode::Unauthorized));
        }
        let Some(delivery) = netmap::delivery(snapshot.version, 0, request) else {
            return Ok(None);
        };
        let lock_ms = checked.elapsed().as_secs_f64() * 1000.0;
        let started = Instant::now();
        let delta = delivery
            .delta_base
            .and_then(|base| self.netmap_delta(&snapshot, node_id, base));
        let delta_push = match delta {
            Some(delta) => netmap::try_push_delta(&delta)?,
            None => None,
        };
        let (push, delta_used) = match delta_push {
            Some(push) => (push, true),
            None => (snapshot.push_full(node_id, request.route_standby)?, false),
        };
        tracing::debug!(
            node = %node_id,
            version = snapshot.version,
            delta = delta_used,
            first_map = request.first_map,
            last_version = request.last_version,
            force_full = request.force_full,
            delta_base = ?delivery.delta_base,
            snapshot_ms,
            lock_ms,
            build_ms = started.elapsed().as_secs_f64() * 1000.0,
            "network map push shape"
        );
        self.map_build_nanos
            .store(started.elapsed().as_nanos() as u64, Ordering::Relaxed);
        // The frame ratio in `admin status` measures a whole map delivered as one
        // frame; a sharded map is bounded per frame by construction.
        if push.kind == NetmapKind::Full && push.frames.len() == 1 {
            self.record_map_size(push.frames[0].len() as u64, push.version);
        }
        self.push_stats.record(&push);
        Ok(Some(push))
    }

    /// The delta that carries a connection from `last_version` to this snapshot,
    /// when one exists and is safe to send.
    ///
    /// The change log must still hold a chain with no full step in it, the
    /// receiver's own entry must not have changed (a delta cannot carry `self`),
    /// and the relay ticket of the map the receiver applied must still have
    /// enough life left. Anything else makes the whole map the right delivery.
    fn netmap_delta(
        &self,
        snapshot: &NetmapSnapshot,
        node_id: NodeId,
        last_version: u64,
    ) -> Option<NetmapDelta> {
        // Only the chain is read under the change log lock; the entries are
        // built after it is released, so pushes on the other build workers and
        // the snapshot builder do not queue behind this one.
        let steps = {
            let change_log = self
                .change_log
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            netmap::ChainSteps::of(node_id, last_version, snapshot.version, &change_log)?
        };
        snapshot
            .context()
            .delta_from(node_id, &steps, snapshot.ticket_lifetime_secs)
    }

    /// Remembers the largest map frame and warns once a network passes 80%.
    fn record_map_size(&self, bytes: u64, version: u64) {
        self.max_map_bytes.fetch_max(bytes, Ordering::Relaxed);
        let limit = latchet_proto::limits::MAX_CONTROL_FRAME as u64;
        let threshold = limit.saturating_mul(80) / 100;
        if bytes < threshold {
            return;
        }
        // One warning per generation: a push burst must not flood the log.
        let warned = self.max_map_warned_version.load(Ordering::Relaxed);
        if version > warned
            && self
                .max_map_warned_version
                .compare_exchange(warned, version, Ordering::Relaxed, Ordering::Relaxed)
                .is_ok()
        {
            tracing::warn!(
                map_bytes = bytes,
                limit_bytes = limit,
                version,
                "the largest network map is close to the control frame limit; a node that cannot reassemble parts will fail with netmap_too_large"
            );
        }
    }

    /// Publish both node counts together so admin can read them without
    /// waiting behind a state write or a queue of registrations.
    fn publish_node_counts(&self, state: &ServerState) {
        let registered = state.nodes.len() as u64;
        let online = state.nodes.iter().filter(|node| node.online).count() as u64;
        self.node_counts
            .store((registered << 32) | online, Ordering::Relaxed);
    }

    /// What `admin status` reports about the control plane.
    pub fn status_summary(&self) -> serde_json::Value {
        let limit = latchet_proto::limits::MAX_CONTROL_FRAME as u64;
        let max_map = self.max_map_bytes.load(Ordering::Relaxed);
        let counts = self.node_counts.load(Ordering::Relaxed);
        let registered = counts >> 32;
        let online = counts as u32;
        let connections = self.connection_count.load(Ordering::Relaxed);
        serde_json::json!({
            "version": self.current_netmap_version(),
            "registered_nodes": registered,
            "online_nodes": online,
            "control_connections": connections,
            "max_map_bytes": max_map,
            "frame_limit_bytes": limit,
            "frame_ratio_percent": if limit == 0 { 0.0 } else { (max_map as f64) * 100.0 / (limit as f64) },
            "frame_warning_percent": 80.0,
            "frame_warning": max_map >= limit.saturating_mul(80) / 100,
            "pushes": self.push_stats_summary(),
        })
    }

    /// What `admin stats` reports: the status figures plus the control plane
    /// queue sizes, the map build percentiles, the embedded relay, the state
    /// file and the process itself.
    pub fn stats_summary(&self) -> serde_json::Value {
        let mut object = match self.status_summary() {
            serde_json::Value::Object(object) => object,
            other => return other,
        };
        // The push histogram belongs to the detailed status; statistics reports
        // the percentiles an operator reads instead.
        object.remove("pushes");
        let (build_ms_p50, build_ms_p99) = self
            .build_times
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .percentiles_ms();
        // The relay handle is cloned out of the lock before the relay's own
        // state lock is taken, so the two are never held together.
        let relay = self
            .relay_sessions
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .map(Arc::clone);
        let embedded_relay_sessions = relay.map(|relay| relay.session_count());
        // The file always exists while the server runs; a failed metadata read
        // reports zero rather than failing a read-only command.
        let state_file_bytes = fs::metadata(self.data_dir.join(SERVER_STATE_FILE))
            .map(|metadata| metadata.len())
            .unwrap_or(0);
        object.insert(
            "pending_registrations".to_owned(),
            serde_json::json!(self.pending_registrations.load(Ordering::Relaxed)),
        );
        object.insert(
            "push_build_ms_p50".to_owned(),
            serde_json::json!(build_ms_p50),
        );
        object.insert(
            "push_build_ms_p99".to_owned(),
            serde_json::json!(build_ms_p99),
        );
        object.insert(
            "embedded_relay_sessions".to_owned(),
            serde_json::json!(embedded_relay_sessions),
        );
        object.insert(
            "state_file_bytes".to_owned(),
            serde_json::json!(state_file_bytes),
        );
        object.insert(
            "process_rss_bytes".to_owned(),
            serde_json::json!(latchet_core::sys::process_rss_bytes()),
        );
        #[cfg(feature = "lab-counters")]
        {
            let counters = &self.lab_counters;
            let (compile_ms_p50, compile_ms_p99) =
                counters.compile_times.lock().unwrap().percentiles_ms();
            object.insert(
                "lab_counters".to_owned(),
                serde_json::json!({
                    "tls_handshakes": counters.tls_handshakes.load(Ordering::Relaxed),
                    "registrations": counters.registrations.load(Ordering::Relaxed),
                    "reconnects": counters.reconnects.load(Ordering::Relaxed),
                    "pushes_written": counters.pushes_written.load(Ordering::Relaxed),
                    "push_bytes_written": counters.push_bytes_written.load(Ordering::Relaxed),
                    "pushes_full": self.push_stats.full.load(Ordering::Relaxed),
                    "pushes_delta": self.push_stats.delta.load(Ordering::Relaxed),
                    "compile_count": self.compile_count.load(Ordering::Relaxed),
                    "compile_ms_p50": compile_ms_p50,
                    "compile_ms_p99": compile_ms_p99,
                    "compile_gate_busy_ns": counters.compile_gate_busy_ns.load(Ordering::Relaxed),
                    "map_build_busy_ns": MAP_BUILD_BUSY_NS.load(Ordering::Relaxed),
                    "state_lock_waits": counters
                        .state_lock_waits
                        .iter()
                        .map(|count| count.load(Ordering::Relaxed))
                        .collect::<Vec<_>>(),
                    "state_lock_wait_ns": counters.state_lock_wait_ns.load(Ordering::Relaxed),
                    "state_lock_wait_max_ns": counters.state_lock_wait_max_ns.load(Ordering::Relaxed),
                    "map_build_workers": map_build_pool_size(),
                }),
            );
        }
        serde_json::Value::Object(object)
    }

    /// The push counters and the delta size histogram, for `admin status`.
    fn push_stats_summary(&self) -> serde_json::Value {
        let bucket = |index: usize| self.push_stats.delta_bytes[index].load(Ordering::Relaxed);
        serde_json::json!({
            "full": self.push_stats.full.load(Ordering::Relaxed),
            "delta": self.push_stats.delta.load(Ordering::Relaxed),
            "parts": self.push_stats.parts.load(Ordering::Relaxed),
            "max_map_parts": self.push_stats.max_parts.load(Ordering::Relaxed),
            "delta_bytes": {
                "up_to_256": bucket(0),
                "up_to_1024": bucket(1),
                "up_to_4096": bucket(2),
                "up_to_16384": bucket(3),
                "up_to_65536": bucket(4),
                "up_to_262144": bucket(5),
                "above_262144": bucket(6),
            },
        })
    }

    /// The current map of every registered node, in name order.
    pub fn netmaps(&self) -> Result<Vec<(NodeId, Netmap)>, ErrorObject> {
        let snapshot = self.netmap_snapshot_at(self.current_netmap_version(), false)?;
        let mut records: Vec<&NodeRecord> =
            snapshot.nodes.iter().map(|node| node.as_ref()).collect();
        records.sort_by(|left, right| left.name.cmp(&right.name));
        let mut maps = Vec::with_capacity(records.len());
        for node in records {
            maps.push((node.id, snapshot.build_checked(node.id)?));
        }
        Ok(maps)
    }

    /// Bumps the map generation so nodes receive a fresh relay ticket.
    ///
    /// The generation and the whole-map mark move before the notification, so a
    /// push that sees the new generation already knows the step across it can
    /// only be sent as a whole map: a refresh that arrived as a delta would
    /// leave every node with the ticket it was refreshing.
    pub fn refresh_maps(&self) -> Result<(), ErrorObject> {
        let commit = self.lock_commit_gate();
        self.commit_durable(&commit, true, true, |_| Ok(()))
    }

    /// Saves the current state to disk, for a graceful shutdown.
    pub fn save(&self) -> Result<(), ErrorObject> {
        self.flush()
    }

    /// Writes a backup bundle of this data directory.
    pub fn backup(&self, out: &Path) -> Result<crate::backup::BackupReport, ErrorObject> {
        let snapshot = self.backup_snapshot()?;
        crate::backup::write_bundle(out, &snapshot)
    }

    /// Takes a snapshot of every file a restore needs, at one instant.
    ///
    /// The commit lock serialises every persistence write and approval-log
    /// append, and the first step writes the current state through it without
    /// holding `state` during the disk write, so the file the bundle carries is
    /// exactly what a restart would read. The audit lock is held while the
    /// leaves and the checkpoint are read, so the two cannot come from either
    /// side of an append.
    fn backup_snapshot(&self) -> Result<crate::backup::Snapshot, ErrorObject> {
        let commit = self.lock_commit_gate();
        self.flush_with_commit_gate(&commit)?;
        let (policy_json, network_id, schema_version) = {
            let guard = self.lock();
            (
                guard.policy_json.as_bytes().to_vec(),
                guard.network.id.to_text(),
                guard.schema_version,
            )
        };
        let mut files = vec![(latchet_proto::naming::POLICY_FILE.to_owned(), policy_json)];
        for name in [SERVER_STATE_FILE, keys::SERVER_KEY_FILE] {
            let bytes = read_data_file(&self.data_dir, name, true)?.expect("required file");
            files.push((name.to_owned(), bytes));
        }
        {
            let mut guard = self.lock();
            let mut audit = self.audit.lock().expect("audit log");
            Self::reconcile_unless_full(&mut guard, &mut audit)?;
            drop(guard);
            for name in [
                latchet_proto::naming::AUDIT_KEY_FILE,
                latchet_proto::naming::AUDIT_LEAVES_FILE,
                latchet_proto::naming::AUDIT_CHECKPOINT_FILE,
            ] {
                let bytes = read_data_file(&self.data_dir, name, true)?.expect("required file");
                files.push((name.to_owned(), bytes));
            }
        }
        for name in crate::backup::OPTIONAL_FILES {
            if let Some(bytes) = read_data_file(&self.data_dir, name, false)? {
                files.push((name.to_owned(), bytes));
            }
        }
        Ok(crate::backup::Snapshot {
            network_id,
            schema_version,
            files,
        })
    }
}

#[cfg(feature = "lab-counters")]
#[derive(Default)]
struct LabCounters {
    compile_times: Mutex<BuildTimes<4096>>,
    compile_gate_busy_ns: AtomicU64,
    tls_handshakes: AtomicU64,
    registrations: AtomicU64,
    reconnects: AtomicU64,
    pushes_written: AtomicU64,
    push_bytes_written: AtomicU64,
    /// State lock acquisitions by wait: under 0.1 ms, 1 ms, 10 ms, 100 ms,
    /// 1 s, and longer.
    state_lock_waits: [AtomicU64; 6],
    state_lock_wait_ns: AtomicU64,
    state_lock_wait_max_ns: AtomicU64,
}

#[cfg(feature = "lab-counters")]
impl LabCounters {
    fn state_lock_wait(&self, waited: Duration) {
        let nanos = waited.as_nanos() as u64;
        let bucket = [
            100_000u64,
            1_000_000,
            10_000_000,
            100_000_000,
            1_000_000_000,
        ]
        .iter()
        .position(|bound| nanos < *bound)
        .unwrap_or(5);
        self.state_lock_waits[bucket].fetch_add(1, Ordering::Relaxed);
        self.state_lock_wait_ns.fetch_add(nanos, Ordering::Relaxed);
        self.state_lock_wait_max_ns
            .fetch_max(nanos, Ordering::Relaxed);
    }
}

impl Server {
    /// Registers a per-connection peer-relay push receiver for `key`.
    pub fn subscribe_peer_relay(
        &self,
        _network: &NetworkId,
        key: [u8; 32],
    ) -> Option<tokio::sync::mpsc::Receiver<PushEvent>> {
        let node_id = NodeId::from_bytes(key);
        let (tx, rx) = tokio::sync::mpsc::channel(32);
        let mut hub = self
            .peer_relay
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let list = hub.subscribers.entry(node_id).or_default();
        list.retain(|sender| !sender.is_closed());
        list.push(tx);
        Some(rx)
    }

    /// Advertises peer-relay capability and local hosting consent for `key`.
    pub fn set_peer_relay(
        &self,
        key: [u8; 32],
        params: SetPeerRelayParams,
        peer: SocketAddr,
    ) -> Result<(), ErrorObject> {
        let node_id = NodeId::from_bytes(key);
        let compile = self.compiled()?;
        if compile.policy.selector_input(node_id).is_none()
            && !(compile.lagging_until_ms.is_some()
                && self.lock().nodes.iter().any(|n| n.id == node_id))
        {
            return Err(ErrorObject::from_code(ErrorCode::Unauthorized));
        }
        let control_ip = match peer.ip() {
            std::net::IpAddr::V6(v6) => v6
                .to_ipv4_mapped()
                .map(std::net::IpAddr::V4)
                .unwrap_or(std::net::IpAddr::V6(v6)),
            v4 => v4,
        };
        let (net, enabled) = self.relay_settings();
        {
            let mut hub = self
                .peer_relay
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            hub.departed.remove(&node_id);
            let rt = hub.runtimes.entry(node_id).or_default();
            let was_capable = rt.capable;
            rt.capable = params.capable;
            rt.offer_host = params.offer_host;
            rt.control_ip = Some(control_ip);
            // Force an initial peer_relays snapshot on every set_peer_relay (including
            // concurrent reconnects before the prior connection closes), keeping
            // last_version monotonic so events remain strictly ordered.
            rt.last_host_allowed = None;
            if was_capable
                && params.capable
                && hub.index.enabled() == enabled
                && hub.index.node(node_id).is_some()
            {
                let PeerRelayHub {
                    index, runtimes, ..
                } = &mut *hub;
                let plans = index.update(net, node_id, &[], runtimes, Instant::now());
                self.push_assignments(&mut hub, net, plans, false);
                return Ok(());
            }
        }
        self.reconcile_peer_relays_spaced();
        Ok(())
    }

    /// Records verified direct peer paths and platform UDP relay reachability for `key`.
    pub fn report_paths(
        &self,
        key: [u8; 32],
        params: ReportPathsParams,
    ) -> Result<(), ErrorObject> {
        let node_id = NodeId::from_bytes(key);
        let compile = self.compiled()?;
        if compile.policy.selector_input(node_id).is_none()
            && !(compile.lagging_until_ms.is_some()
                && self.lock().nodes.iter().any(|n| n.id == node_id))
        {
            return Err(ErrorObject::from_code(ErrorCode::Unauthorized));
        }
        let filtered: Vec<_> = params
            .direct_peers
            .into_iter()
            .filter(|entry| {
                entry.peer != node_id && compile.policy.selector_input(entry.peer).is_some()
            })
            .collect();
        let (net, enabled) = self.relay_settings();
        {
            let mut hub = self
                .peer_relay
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            let rt = hub.runtimes.entry(node_id).or_default();
            if rt.direct_peers == filtered && rt.udp_relay_ok == params.udp_relay_ok {
                return Ok(());
            }
            let old = std::mem::replace(&mut rt.direct_peers, filtered);
            rt.udp_relay_ok = params.udp_relay_ok;
            let PeerRelayHub {
                index, runtimes, ..
            } = &mut *hub;
            if index.enabled() == enabled && index.node(node_id).is_some() {
                let plans = index.update(net, node_id, &old, runtimes, Instant::now());
                self.push_assignments(&mut hub, net, plans, false);
                return Ok(());
            }
        }
        self.reconcile_peer_relays_spaced();
        Ok(())
    }

    /// Coordinates NAT hole punching on a peer relay and/or wakes a visible peer.
    pub fn peer_relay_wake(
        &self,
        key: [u8; 32],
        params: PeerRelayWakeParams,
    ) -> Result<(), ErrorObject> {
        let caller = NodeId::from_bytes(key);
        let compile = self.compiled()?;
        if !compile.policy.is_visible(caller, params.peer) {
            return Err(ErrorObject::from_code(ErrorCode::Forbidden));
        }

        let (network_id, network_enabled) = self.relay_settings();
        if !network_enabled {
            return Err(ErrorObject::from_code(ErrorCode::Forbidden));
        }
        let now_inst = Instant::now();
        let now_unix = unix_now();
        let mut hub = self
            .peer_relay
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());

        let caller_eps = hub
            .index
            .node(caller)
            .ok_or_else(|| ErrorObject::from_code(ErrorCode::Unauthorized))?
            .endpoints
            .clone();
        let host = hub.index.node(params.relay);
        let host_online = host.is_some_and(|n| n.online && !n.paused);
        let host_eps = host.map(|n| n.endpoints.clone()).unwrap_or_default();
        let peer_online = hub
            .index
            .node(params.peer)
            .is_some_and(|n| n.online && !n.paused);
        let caller_assigned = hub
            .runtimes
            .get(&caller)
            .is_some_and(|rt| rt.assigned_relays.contains(&params.relay));
        if !caller_assigned {
            return Err(ErrorObject::from_code(ErrorCode::Forbidden));
        }
        let peer_capable = hub.runtimes.get(&params.peer).is_some_and(|rt| rt.capable);
        if !peer_capable {
            return Err(ErrorObject::from_code(ErrorCode::Unsupported));
        }

        // Only the caller's own report counts: the other end may not have
        // noticed yet that the direct path is gone.
        let direct = hub
            .runtimes
            .get(&caller)
            .is_some_and(|rt| rt.direct_peers.iter().any(|path| path.peer == params.peer));
        // Asking again keeps the place, and while the relay is in use also the
        // one that the caller got from `peer`.
        for end in [caller, params.peer] {
            if end == caller && direct && !params.in_use {
                continue;
            }
            let Some(rt) = hub.runtimes.get_mut(&end) else {
                continue;
            };
            if rt.wake_relays.contains_key(&params.relay) {
                rt.wake(params.relay, direct, params.in_use, now_inst);
            } else if params.in_use && rt.assigned_relays.contains(&params.relay) {
                rt.keep(params.relay, direct, now_inst);
            }
        }

        // If target peer doesn't hold `relay` yet, add it as an on-demand wake
        // entry and push an updated peer_relays event BEFORE sending "wake".
        if peer_online
            && !hub
                .runtimes
                .get(&params.peer)
                .is_some_and(|rt| rt.assigned_relays.contains(&params.relay))
        {
            if let Some(peer_rt) = hub.runtimes.get_mut(&params.peer) {
                if !peer_rt.wake(params.relay, direct, params.in_use, now_inst) {
                    return Err(ErrorObject::from_code(ErrorCode::RateLimited));
                }
            }
            let PeerRelayHub {
                index, runtimes, ..
            } = &mut *hub;
            let assignments = index.plan(network_id, [params.peer], runtimes, now_inst);
            if let Some(assignment) = assignments.get(&params.peer) {
                let next_ver = hub
                    .runtimes
                    .get(&params.peer)
                    .map(|rt| rt.last_version.saturating_add(1))
                    .unwrap_or(1);
                if let Some(event) = build_peer_relays_event(next_ver, assignment, |relay| {
                    self.keys
                        .peer_relay_ticket(
                            params.peer,
                            network_id,
                            relay,
                            now_unix,
                            PEER_TICKET_TTL,
                        )
                        .ok()
                }) {
                    if let Some(peer_rt) = hub.runtimes.get_mut(&params.peer) {
                        peer_rt.last_version = next_ver;
                        peer_rt.last_host_allowed = Some(assignment.host_allowed);
                        peer_rt.assigned_relays =
                            assignment.candidates.iter().map(|c| c.key).collect();
                        peer_rt.last_candidates = assignment.candidates.clone();
                        peer_rt.tickets_issued_at = Some(now_inst);
                    }
                    let sent = send_peer_relay_event(
                        &mut hub.subscribers,
                        params.peer,
                        PushEvent::PeerRelays(Box::new(event)),
                    );
                    if !sent {
                        resend_peer_relays(&mut hub, params.peer);
                    }
                }
            }
            let held = hub
                .runtimes
                .get(&params.peer)
                .is_some_and(|rt| rt.assigned_relays.contains(&params.relay));
            if !held {
                return Err(ErrorObject::from_code(ErrorCode::RateLimited));
            }
        }

        // Send "punch" to relay R if R is online and hosting.
        let host_allowed = hub
            .runtimes
            .get(&params.relay)
            .and_then(|rt| rt.last_host_allowed)
            .unwrap_or(false);
        let caller_ip = hub.runtimes.get(&caller).and_then(|rt| rt.control_ip);
        let host_ip = hub.runtimes.get(&params.relay).and_then(|rt| rt.control_ip);
        if host_online && host_allowed {
            if let Some(caller_ip) = caller_ip {
                if let Some(punch) = build_punch_event(
                    caller,
                    params.relay,
                    params.nonce,
                    &caller_eps,
                    caller_ip,
                    &host_eps,
                    host_ip,
                ) {
                    send_peer_relay_event(
                        &mut hub.subscribers,
                        params.relay,
                        PushEvent::PeerRelayPunch(Box::new(punch)),
                    );
                }
            }
        }

        // Send "wake" to peer B if online.
        if peer_online {
            if let Some(wake) = build_wake_event(caller, params.relay) {
                send_peer_relay_event(
                    &mut hub.subscribers,
                    params.peer,
                    PushEvent::PeerRelayPunch(Box::new(wake)),
                );
            }
        }
        Ok(())
    }

    /// Cleans up closed peer-relay subscribers and resets runtime state when a node goes offline.
    fn cleanup_peer_relay_connection(
        &self,
        key: [u8; 32],
        #[cfg(test)] before_cleanup: impl FnOnce(),
    ) {
        let node_id = NodeId::from_bytes(key);
        #[cfg(test)]
        before_cleanup();
        // Registration must not publish a new offer between the count check and removal.
        let live = self
            .live_connections
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let offline = !live.contains_key(&node_id);
        let snapshot = offline.then(|| Self::relay_snapshot(self.lock()));
        let mut hub = self
            .peer_relay
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(list) = hub.subscribers.get_mut(&node_id) {
            list.retain(|sender| !sender.is_closed());
            if list.is_empty() {
                hub.subscribers.remove(&node_id);
            }
        }
        if let Some(snapshot) = snapshot {
            // A host that only lost its control connection still forwards.
            // Taking it out of the lists at once would cut every pair on it.
            let hosting = hub
                .runtimes
                .get(&node_id)
                .is_some_and(|rt| rt.capable && rt.offer_host);
            let stays = snapshot
                .2
                .iter()
                .any(|node| node.id == node_id && !node.paused && !node.admin_excluded);
            if hosting && stays && !hub.grace.is_zero() {
                let until = Instant::now() + hub.grace;
                hub.departed.insert(node_id, until);
                return;
            }
            hub.departed.remove(&node_id);
            hub.runtimes.remove(&node_id);
            drop(live);
            // No planner may see a host without its runtime. Keep the current
            // policy and rebuild membership before releasing the relay lock.
            // While that has to wait, planners skip the missing runtime.
            if !hub.put_off_rebuild() {
                self.replan_peer_relays(&mut hub, snapshot, false);
            }
        }
    }

    /// Recomputes peer-relay eligibility and assignments and pushes `peer_relays`
    /// events to any capable online node whose view changed or needs ticket refresh.
    pub fn reconcile_peer_relays(&self, force_ticket_refresh: bool) {
        let Ok(compile) = self.compiled() else {
            return;
        };
        self.rebuild_peer_relays(self.lock(), compile.policy, force_ticket_refresh, false);
    }

    /// [Server::reconcile_peer_relays] for a node that joined, paused or left:
    /// a rebuild may be put off, and one then covers a whole burst of them.
    fn reconcile_peer_relays_spaced(&self) {
        let Ok(compile) = self.compiled() else {
            return;
        };
        self.rebuild_peer_relays(self.lock(), compile.policy, false, true);
    }

    /// Runs a rebuild that was put off, once the wait is over.
    fn retry_peer_relays(&self) {
        self.drop_departed_hosts(Instant::now());
        {
            let mut hub = self
                .peer_relay
                .lock()
                .unwrap_or_else(|poisoned| poisoned.into_inner());
            if !hub.rebuild_due || hub.put_off_rebuild() {
                return;
            }
            // Before the snapshot is taken: a node that changes after it asks
            // for another rebuild.
            hub.rebuild_due = false;
        }
        self.reconcile_peer_relays_spaced();
    }

    /// Forgets the hosts that did not come back in time.
    fn drop_departed_hosts(&self, now: Instant) {
        let live = self
            .live_connections
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let mut hub = self
            .peer_relay
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let hub = &mut *hub;
        hub.departed.retain(|node_id, until| {
            if *until > now {
                return true;
            }
            if !live.contains_key(node_id) {
                hub.runtimes.remove(node_id);
                hub.rebuild_due = true;
            }
            false
        });
    }

    fn rebuild_peer_relays(
        &self,
        guard: MutexGuard<'_, ServerState>,
        policy: Arc<CompiledPolicy>,
        force_ticket_refresh: bool,
        spaced: bool,
    ) {
        let snapshot = Self::relay_snapshot(guard);
        let mut hub = self
            .peer_relay
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if spaced && hub.put_off_rebuild() {
            return;
        }
        hub.index.set_policy(policy);
        self.replan_peer_relays(&mut hub, snapshot, force_ticket_refresh);
    }

    fn relay_snapshot(guard: MutexGuard<'_, ServerState>) -> (NetworkId, bool, Vec<NodeSnapshot>) {
        let snapshots: Vec<NodeSnapshot> = guard
            .nodes
            .iter()
            .map(|n| NodeSnapshot {
                id: n.id,
                online: n.online,
                paused: n.paused,
                admin_excluded: n.peer_relay_excluded,
                endpoints: n.endpoints.clone(),
                home_relay: n.home_relay.clone(),
                visible_peers: Vec::new(),
            })
            .collect();
        (guard.network.id, guard.config.peer_relay_enabled, snapshots)
    }

    fn replan_peer_relays(
        &self,
        hub: &mut PeerRelayHub,
        (net, enabled, mut nodes): (NetworkId, bool, Vec<NodeSnapshot>),
        force_ticket_refresh: bool,
    ) {
        let started = Instant::now();
        for node in &mut nodes {
            if !node.paused && hub.departed.contains_key(&node.id) {
                node.online = true;
            }
        }
        let assignments = hub
            .index
            .rebuild(net, enabled, nodes, &hub.runtimes, started);
        self.push_assignments(hub, net, assignments, force_ticket_refresh);
        let cost = started.elapsed();
        hub.rebuild_after = (cost >= self.expensive_build())
            .then(|| Instant::now() + POLICY_COMPILE_SPACING.max(cost));
    }

    fn relay_settings(&self) -> (NetworkId, bool) {
        let guard = self.lock();
        (guard.network.id, guard.config.peer_relay_enabled)
    }

    fn push_assignments(
        &self,
        hub: &mut PeerRelayHub,
        network_id: NetworkId,
        assignments: HashMap<NodeId, NodeAssignment>,
        force_ticket_refresh: bool,
    ) {
        let now_inst = Instant::now();
        let now_unix = unix_now();
        let refresh_after = Duration::from_secs(ticket_refresh_interval_secs(PEER_TICKET_TTL));
        for (node_id, assignment) in assignments {
            let Some(rt) = hub.runtimes.get(&node_id) else {
                continue;
            };
            let needs_initial = rt.last_version == 0;
            let changed =
                assignment_changed(rt.last_host_allowed, &rt.last_candidates, &assignment);
            let refresh_due = !assignment.candidates.is_empty()
                && (force_ticket_refresh
                    || rt
                        .tickets_issued_at
                        .is_none_or(|at| now_inst.saturating_duration_since(at) >= refresh_after));
            if !needs_initial && !changed && !refresh_due {
                continue;
            }
            // Right after a start a node looks unable to host, and a list lacks
            // relays, only because the others have not reported yet. An
            // exclusion and the network switch still apply at once.
            let unsettled = needs_initial
                && hub.settle_until.is_some_and(|until| now_inst < until)
                && (assignment.candidates.is_empty()
                    || (rt.offer_host && !assignment.host_allowed))
                && hub.index.enabled()
                && hub
                    .index
                    .node(node_id)
                    .is_some_and(|node| !node.admin_excluded);
            if unsettled {
                hub.rebuild_due = true;
                continue;
            }
            let next_ver = rt.last_version.saturating_add(1);
            let Some(event) = build_peer_relays_event(next_ver, &assignment, |relay| {
                self.keys
                    .peer_relay_ticket(node_id, network_id, relay, now_unix, PEER_TICKET_TTL)
                    .ok()
            }) else {
                continue;
            };
            if let Some(rt) = hub.runtimes.get_mut(&node_id) {
                rt.last_version = next_ver;
                rt.last_host_allowed = Some(assignment.host_allowed);
                rt.assigned_relays = assignment.candidates.iter().map(|c| c.key).collect();
                rt.last_candidates = assignment.candidates.clone();
                rt.tickets_issued_at = Some(now_inst);
            }
            let sent = send_peer_relay_event(
                &mut hub.subscribers,
                node_id,
                PushEvent::PeerRelays(Box::new(event)),
            );
            if !sent {
                resend_peer_relays(hub, node_id);
            }
        }
    }

    /// Sets per-node administrator peer-relay exclusion and reconciles immediately.
    pub fn set_node_peer_relay(
        &self,
        name: &NodeName,
        allowed: bool,
    ) -> Result<(NodeId, bool), ErrorObject> {
        let mut node_id = None;
        let mut changed = false;
        self.update(false, true, |state| {
            let Some(node) = state.nodes.iter_mut().find(|n| &n.name == name) else {
                return Err(ErrorObject::new(
                    ErrorCode::NotFound,
                    format!("There is no node named {name}."),
                ));
            };
            let excluded = !allowed;
            if node.peer_relay_excluded != excluded {
                node.peer_relay_excluded = excluded;
                changed = true;
            }
            node_id = Some(node.id);
            Ok(())
        })?;
        self.reconcile_peer_relays(false);
        Ok((node_id.expect("found node"), changed))
    }

    /// Sets the network-wide administrator peer-relay kill switch and reconciles immediately.
    pub fn set_network_peer_relay(&self, enabled: bool) -> Result<bool, ErrorObject> {
        let mut changed = false;
        self.update(false, true, |state| {
            if state.config.peer_relay_enabled != enabled {
                state.config.peer_relay_enabled = enabled;
                changed = true;
            }
            Ok(())
        })?;
        self.reconcile_peer_relays(false);
        Ok(changed)
    }

    /// Returns whether `node_id` is currently online and permitted to host peer relaying.
    pub fn is_peer_relay_hosting(&self, node_id: NodeId) -> bool {
        let hub = self
            .peer_relay
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        hub.runtimes
            .get(&node_id)
            .is_some_and(|rt| rt.last_host_allowed == Some(true))
    }
}

fn send_peer_relay_event(
    subscribers: &mut HashMap<NodeId, Vec<tokio::sync::mpsc::Sender<PushEvent>>>,
    target: NodeId,
    event: PushEvent,
) -> bool {
    let Some(list) = subscribers.get_mut(&target) else {
        return true;
    };
    list.retain(|sender| !sender.is_closed());
    let mut sent = true;
    for sender in list.iter() {
        sent &= sender.try_send(event.clone()).is_ok();
    }
    sent
}

/// Marks a list that did not fit a node's queue as not delivered, so that a
/// later rebuild sends it again.
fn resend_peer_relays(hub: &mut PeerRelayHub, node_id: NodeId) {
    if let Some(rt) = hub.runtimes.get_mut(&node_id) {
        rt.last_host_allowed = None;
    }
    hub.rebuild_due = true;
}

impl crate::control::Handler for Server {
    async fn is_current_node(&self, key: [u8; 32]) -> bool {
        let id = NodeId::from_bytes(key);
        let now = unix_now();
        self.lock()
            .nodes
            .iter()
            .any(|node| node.id == id && node.expires_at.is_none_or(|expires_at| now < expires_at))
    }

    async fn register(
        &self,
        key: [u8; 32],
        params: RegisterParams,
        peer: SocketAddr,
    ) -> Result<RegisterResult, ErrorObject> {
        let _ = peer;
        let result = self.enqueue_registration(Registration { key, params })?;
        tokio::time::timeout(REGISTRATION_WAIT, result)
            .await
            .map_err(|_| registration_unavailable())?
            .map_err(|_| registration_unavailable())?
            .map(CommittedRegistration::accept)
    }

    async fn set_endpoints(
        &self,
        key: [u8; 32],
        params: SetEndpointsParams,
    ) -> Result<(), ErrorObject> {
        Server::set_endpoints(self, key, &params)
    }

    async fn set_services(
        &self,
        key: [u8; 32],
        params: SetServicesParams,
    ) -> Result<(), ErrorObject> {
        Server::set_services(self, key, &params)
    }

    async fn report_events(
        &self,
        key: [u8; 32],
        params: ReportEventsParams,
    ) -> Result<(), ErrorObject> {
        Server::report_events(self, key, params)
    }

    async fn pause(&self, key: [u8; 32]) -> Result<(), ErrorObject> {
        Server::pause(self, key)
    }

    async fn set_peer_relay(
        &self,
        key: [u8; 32],
        params: SetPeerRelayParams,
        peer: SocketAddr,
    ) -> Result<(), ErrorObject> {
        Server::set_peer_relay(self, key, params, peer)
    }

    async fn report_paths(
        &self,
        key: [u8; 32],
        params: ReportPathsParams,
    ) -> Result<(), ErrorObject> {
        Server::report_paths(self, key, params)
    }

    async fn peer_relay_wake(
        &self,
        key: [u8; 32],
        params: PeerRelayWakeParams,
    ) -> Result<(), ErrorObject> {
        Server::peer_relay_wake(self, key, params)
    }

    fn subscribe_peer_relay(
        &self,
        network: &NetworkId,
        key: [u8; 32],
    ) -> Option<tokio::sync::mpsc::Receiver<PushEvent>> {
        Server::subscribe_peer_relay(self, network, key)
    }

    async fn logout(&self, key: [u8; 32]) -> Result<(), ErrorObject> {
        if let Some(server) = self.self_ref.upgrade() {
            tokio::task::spawn_blocking(move || Server::logout(&server, key))
                .await
                .map_err(|_| ErrorObject::from_code(ErrorCode::Internal))?
        } else {
            Server::logout(self, key)
        }
    }

    async fn mint_child_key(
        &self,
        key: [u8; 32],
        params: MintChildKeyParams,
    ) -> Result<MintChildKeyResult, ErrorObject> {
        if let Some(server) = self.self_ref.upgrade() {
            tokio::task::spawn_blocking(move || Server::mint_child_key(&server, key, params))
                .await
                .map_err(|_| ErrorObject::from_code(ErrorCode::Internal))?
        } else {
            Server::mint_child_key(self, key, params)
        }
    }

    async fn revoke_child_key(
        &self,
        key: [u8; 32],
        params: RevokeChildKeyParams,
    ) -> Result<(), ErrorObject> {
        if let Some(server) = self.self_ref.upgrade() {
            tokio::task::spawn_blocking(move || Server::revoke_child_key(&server, key, params))
                .await
                .map_err(|_| ErrorObject::from_code(ErrorCode::Internal))?
        } else {
            Server::revoke_child_key(self, key, params)
        }
    }

    async fn request_access(
        &self,
        key: [u8; 32],
        params: RequestAccessParams,
    ) -> Result<RequestAccessResult, ErrorObject> {
        if let Some(server) = self.self_ref.upgrade() {
            tokio::task::spawn_blocking(move || Server::request_access(&server, key, params))
                .await
                .map_err(|_| ErrorObject::from_code(ErrorCode::Internal))?
        } else {
            Server::request_access(self, key, params)
        }
    }

    async fn list_access_requests(
        &self,
        key: [u8; 32],
    ) -> Result<ListAccessRequestsResult, ErrorObject> {
        Server::list_access_requests(self, key)
    }

    fn subscribe_access_requests(
        &self,
        _network: &NetworkId,
        key: [u8; 32],
    ) -> Option<tokio::sync::mpsc::Receiver<AccessRequestUpdate>> {
        Some(self.subscribe_access_request_updates(key))
    }

    fn subscribe(&self, network: &NetworkId) -> watch::Receiver<u64> {
        self.subscribe_netmap(network)
    }

    async fn netmap_for(
        &self,
        network: &NetworkId,
        key: [u8; 32],
        request: NetmapRequest,
    ) -> Result<Option<NetmapPush>, ErrorObject> {
        self.netmap_push_for(*network, key, request).await
    }

    fn netmap_build_estimate(&self) -> Duration {
        Server::map_build_estimate(self)
    }

    fn netmap_build_workers(&self) -> usize {
        map_build_pool_size()
    }

    fn pending_registration(&self, delta: i32) {
        self.change_pending_registrations(delta);
    }

    #[cfg(feature = "lab-counters")]
    fn control_handshake_completed(&self) {
        self.lab_counters
            .tls_handshakes
            .fetch_add(1, Ordering::Relaxed);
    }

    #[cfg(feature = "lab-counters")]
    fn netmap_push_written(&self, bytes: u64) {
        self.lab_counters
            .pushes_written
            .fetch_add(1, Ordering::Relaxed);
        self.lab_counters
            .push_bytes_written
            .fetch_add(bytes, Ordering::Relaxed);
    }

    async fn disconnected(&self, key: [u8; 32], counted: bool) {
        if counted {
            // The session drops its receiver before notifying the handler.
            self.map_watchers
                .lock()
                .unwrap()
                .retain(|_, sender| sender.receiver_count() != 0);
            let mut watchers = self
                .access_request_watchers
                .lock()
                .expect("access request watchers");
            if let Some(list) = watchers.get_mut(&key) {
                list.retain(|sender| !sender.is_closed());
                if list.is_empty() {
                    watchers.remove(&key);
                }
            }
        }
        Server::connection_closed(self, key, counted);
        Server::cleanup_peer_relay_connection(
            self,
            key,
            #[cfg(test)]
            || {},
        );
    }
}

/// Why one source, destination and port is allowed or denied.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct ExplainReport {
    /// True when a rule allows the triple.
    pub allowed: bool,
    /// Stable reason token: rule or default_deny.
    pub reason: String,
    /// Zero-based index of the first matching rule.
    pub rule: Option<usize>,
    /// Whether the destination currently publishes the port.
    pub published: Option<bool>,
    /// Routes the queried source may use, whether or not they allow the port.
    pub routes: Vec<policy::RouteExplain>,
    /// What the operator can do next.
    pub hint: String,
}

/// Result of the read-only policy check.
#[derive(Debug, Clone)]
pub struct PolicyCheck {
    /// Reachability difference against the effective policy.
    pub diff: PolicyDiff,
    /// Non fatal findings.
    pub warnings: Vec<PolicyWarning>,
    /// Number of added reachability entries.
    pub added: usize,
    /// Number of removed reachability entries.
    pub removed: usize,
    /// Every self test of the draft, all of which passed.
    pub tests: Vec<PolicyTestReport>,
}

/// One passing self test of a checked draft.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct PolicyTestReport {
    /// Source selector as written.
    pub src: String,
    /// Destination selector as written.
    pub dst: String,
    /// Port as written.
    pub port: String,
    /// The expectation the test asserted.
    pub expect: latchet_proto::policy::Expect,
    /// Registered pairs the test matched; zero means it checked nothing yet.
    pub pairs: usize,
}

/// Everything known about one proposal's difference.
#[derive(Debug, Clone)]
pub struct ProposalDiffReport {
    /// Proposal id.
    pub id: u64,
    /// Whether the proposal widens access.
    pub widening: bool,
    /// Why it is flagged as widening.
    pub reason: Option<String>,
    /// The difference itself.
    pub diff: PolicyDiff,
    /// Non fatal findings.
    pub warnings: Vec<PolicyWarning>,
    /// Digest of the proposed document.
    pub policy_sha256: String,
    /// Current state of the proposal.
    pub status: ProposalStatus,
}

struct PreparedPolicy {
    document: PolicyDocument,
    policy_json: String,
    policy_sha256: String,
    diff: PolicyDiff,
    warnings: Vec<PolicyWarning>,
}

fn registration_unavailable() -> ErrorObject {
    ErrorObject::new(
        ErrorCode::IoError,
        "The server could not confirm registration in time.",
    )
    .with_hint("Reconnect to check whether the node joined.")
}

/// The error a locked network reports for a method it does not offer.
fn locked_unsupported(method: &str) -> ErrorObject {
    ErrorObject::new(
        ErrorCode::Unsupported,
        format!("A locked network does not support {method}."),
    )
    .with_hint(
        "The network lock removes every admission path the network key did not sign. Create keys and apply policies with the network key file on the admin machine.",
    )
}

/// The material an operator signs to change a locked network's policy.
#[derive(Debug, Clone)]
pub struct LockedPolicyMaterial {
    /// The active signed membership cutoff.
    pub revoked_before: u64,
    /// The exact policy document bytes that must be signed.
    pub policy_json: String,
    /// First version above the active signed policy version.
    pub next_version: u64,
    /// Grants the signed policy must revoke.
    pub revoked_grants: Vec<[u8; latchet_proto::lock::GRANT_ID_LEN]>,
    /// Nodes the signed policy must revoke.
    pub revoked_nodes: Vec<NodeId>,
    /// SHA-256 of the canonical active signing input.
    pub active_digest: String,
    /// The active signed policy object itself.
    pub active_policy: String,
    /// SHA-256 of the proposal document, in hex.
    pub policy_sha256: String,
}

/// The error an operation reports when a locked network is required.
fn locked_required() -> ErrorObject {
    ErrorObject::new(ErrorCode::InvalidArgument, "This network is not locked.").with_hint(
        "Initialise the network with --lock and a network key file to use the network lock.",
    )
}

/// The error a locked network reports when a policy is applied unsigned.
fn locked_signed_required() -> ErrorObject {
    ErrorObject::new(
        ErrorCode::InvalidArgument,
        "A locked network only applies signed policies.",
    )
    .with_hint(
        "Pass --network-key FILE to policy apply; the admin tooling signs the proposal locally.",
    )
}

/// A locked network will not admit a node that sends no proof chain.
fn lock_proof_required() -> ErrorObject {
    ErrorObject::new(
        ErrorCode::JoinSecretInvalid,
        "This network requires a locked join key.",
    )
    .with_hint(
        "The join key must carry the network key, the signed grant and the admission key. Ask the operator for a join key created with the network key.",
    )
}

/// An unlocked network refuses a registration that carries lock material.
fn lock_not_enabled() -> ErrorObject {
    ErrorObject::new(
        ErrorCode::InvalidParams,
        "This network is not locked, but the registration carried a lock proof.",
    )
    .with_hint("Join the network with an ordinary join key, or initialise it with a network key.")
}

/// Replaces the stored proof chain of one member.
fn store_member_proof(
    lock: &mut crate::lock::LockState,
    node: NodeId,
    proof: &latchet_proto::control::RegisterLock,
) {
    lock.members.retain(|member| member.node != node);
    lock.members.push(crate::lock::MemberProof {
        node,
        grant: proof.grant.clone(),
        member: proof.member.clone(),
    });
}

fn register_result(state: &ServerState, index: usize) -> Result<RegisterResult, ErrorObject> {
    let node = &state.nodes[index];
    let advertised = if state.config.advertise.is_empty() {
        None
    } else {
        control_endpoints(&state.config)
            .ok()
            .filter(|list| !list.is_empty())
            .map(|list| list.into_iter().map(|e| e.to_string()).collect())
    };
    Ok(RegisterResult {
        name: node.name.clone(),
        tags: node.tags.clone(),
        network: latchet_proto::netmap::Network {
            id: state.network.id,
            suffix: state.network.suffix.clone(),
        },
        expires_at: node.expires_at,
        notice: None,
        control_endpoints: advertised,
        network_name: None,
        latest_version: Some(latchet_proto::naming::PRODUCT_VERSION.to_owned()),
    })
}

fn node_mut(state: &mut ServerState, node_id: NodeId) -> Result<&mut NodeRecord, ErrorObject> {
    state
        .nodes
        .iter_mut()
        .find(|node| node.id == node_id)
        .ok_or_else(|| ErrorObject::from_code(ErrorCode::Unauthorized))
}

/// The delegation scope of a registered node, read from the key that admitted it.
fn node_delegation(state: &ServerState, index: usize) -> Option<DelegableScope> {
    let key_id = state.nodes.get(index)?.join_key_id?;
    state
        .join_keys
        .iter()
        .find(|record| record.id == key_id)
        .and_then(|record| record.delegable.clone())
}

fn clear_ephemeral_owner_for_name(tombstones: &mut [Tombstone], name: &NodeName) {
    for tombstone in tombstones {
        if tombstone
            .ephemeral_owner
            .as_ref()
            .is_some_and(|owner| owner.name == *name)
        {
            tombstone.ephemeral_owner = None;
        }
    }
}

/// How far a write of the state file got before it failed.
#[derive(Debug)]
enum StateWriteError {
    /// The file still holds the old state.
    NotReplaced(ErrorObject),
    /// The file holds the new state, but a crash may still bring the old one back.
    NotSynced(ErrorObject),
}

impl From<StateWriteError> for ErrorObject {
    fn from(error: StateWriteError) -> Self {
        match error {
            StateWriteError::NotReplaced(error) | StateWriteError::NotSynced(error) => error,
        }
    }
}

/// Whether the node is a persistent child: only a persistent child key admits a
/// child that is not ephemeral.
fn is_persistent_child(node: &NodeRecord) -> bool {
    node.parent.is_some() && !node.ephemeral
}

/// The approval log entries that keep their room: those not written yet and the
/// removal of every persistent child.
fn reserved_entries(state: &ServerState) -> usize {
    let children = state.nodes.iter().filter(|node| is_persistent_child(node));
    state.child_leaves.len() + children.count()
}

/// Records what happened to `node` when it is a persistent child.
fn record_child(
    leaves: &mut Vec<Vec<u8>>,
    node: &NodeRecord,
    event: latchet_audit::ChildEvent,
    operator_uid: u32,
    now: u64,
) {
    let Some(parent) = node.parent.filter(|_| is_persistent_child(node)) else {
        return;
    };
    leaves.push(
        latchet_audit::PersistentChildLeaf {
            event,
            parent: *parent.as_bytes(),
            child: *node.id.as_bytes(),
            key_id: node.join_key_id.unwrap_or(0),
            tags_sha256: tags_digest(&node.tags),
            operator_uid,
            recorded_at: now,
        }
        .encode(),
    );
}

/// Removes a node and every node it minted a key for.
///
/// Delegation is one level deep, so this is normally the node plus its direct
/// children, but the loop walks the parent links until none are left: a removed
/// parent must never leave a child behind that still looks live, and the caller
/// raises the map generation so peers drop them within the five second rule.
/// Outstanding child keys are revoked, so a token minted before the removal
/// cannot bring a child back.
///
/// Every persistent child among them leaves an entry for the approval log, with
/// `operator_uid` as the one who caused it.
///
/// Returns the number of node records removed.
fn remove_node_and_children(
    state: &mut ServerState,
    target: NodeId,
    reason: TombstoneReason,
    now: u64,
    operator_uid: u32,
) -> usize {
    let mut removed = 0;
    let mut pending = vec![target];
    while let Some(parent) = pending.pop() {
        let Some(index) = state.nodes.iter().position(|node| node.id == parent) else {
            continue;
        };
        let node = state.nodes.remove(index);
        record_child(
            &mut state.child_leaves,
            &node,
            latchet_audit::ChildEvent::Removed,
            operator_uid,
            now,
        );
        // Clear any prior ephemeral reclaim claim for this name regardless of
        // removal reason so at most the most recently removed node's own state
        // governs future reclaims (admin removal, replacement, or permanent
        // node expiry always leaves zero reclaim claim).
        clear_ephemeral_owner_for_name(&mut state.tombstones, &node.name);
        let ephemeral_owner = if reason == TombstoneReason::Expired
            && node.ephemeral
            && node.parent.is_none()
            && node.delegation.is_none()
            && !node.hostname.is_empty()
        {
            node.join_key_id.map(|join_key_id| EphemeralOwner {
                name: node.name.clone(),
                join_key_id,
                hostname: node.hostname.clone(),
            })
        } else {
            None
        };
        state.tombstones.push(Tombstone {
            id: node.id,
            reason,
            at: now,
            ephemeral_owner,
        });
        for child in &state.nodes {
            if child.parent == Some(parent) {
                pending.push(child.id);
            }
        }
        for record in &mut state.join_keys {
            if record.parent == Some(parent) {
                record.revoked = true;
            }
        }
        removed += 1;
    }
    while state.tombstones.len() > MAX_TOMBSTONES {
        state.tombstones.remove(0);
    }
    state
        .tombstones
        .retain(|tombstone| now.saturating_sub(tombstone.at) < TOMBSTONE_RETENTION_SECS);
    if removed > 0 {
        // A node the fields of the compile no longer have must leave the maps,
        // and the map generation is raised by the caller for that.
        state.selector_generation = state.selector_generation.saturating_add(1);
    }
    removed
}

/// True when the compiled policy depends on the clock.
///
/// Only an expiry does: a node past its expiry and an ingress entry past its
/// expiry are left out of the compile. Without one, reusing the compile across
/// map generations is exact.
fn compile_is_time_dependent(state: &ServerState) -> bool {
    state.nodes.iter().any(|node| node.expires_at.is_some())
        || state
            .policy_document
            .endpoints
            .iter()
            .any(|endpoint| endpoint.expires_at.is_some())
}

/// What the next compile would be computed from.
fn compiled_key(state: &ServerState, now: u64) -> CompiledKey {
    CompiledKey {
        policy_generation: state.policy_generation,
        selector_generation: state.selector_generation,
        second: if compile_is_time_dependent(state) {
            now
        } else {
            0
        },
    }
}

/// The nodes a policy or a map is computed over.
fn node_infos(state: &ServerState) -> Vec<NodeInfo> {
    let now = unix_now();
    let mut nodes: Vec<&NodeRecord> = state
        .nodes
        .iter()
        .filter(|node| node.expires_at.is_none_or(|expires_at| now < expires_at))
        .collect();
    nodes.sort_by(|left, right| left.name.cmp(&right.name));
    nodes
        .into_iter()
        .map(|node| NodeInfo::new(node.id, node.name.clone(), node.tags.clone()))
        .collect()
}

fn policy_limits(config: &ServerConfig) -> Result<PolicyLimits, ErrorObject> {
    PolicyLimits::new(config.ingress_port_min, config.ingress_port_max)
        .map_err(|error| error.to_error_object())
}

/// The error for a proposal made from a policy that is no longer active.
fn stale_proposal(id: u64) -> ErrorObject {
    ErrorObject::new(
        ErrorCode::InvalidRequest,
        format!(
            "The active policy changed after proposal {id} was made, so applying it would undo that change."
        ),
    )
    .with_hint("Reject this proposal, then propose your change again from the current policy.")
}

/// The names no newcomer may take: those of the policy in force and of every
/// proposal still waiting, so that approved access cannot move to another key.
fn reserved_policy_names(state: &ServerState) -> BTreeSet<String> {
    let mut names = policy_node_names(&state.policy_document);
    for proposal in &state.proposals {
        if proposal.status == ProposalStatus::Pending {
            names.extend(policy_node_names(&proposal.document));
        }
    }
    names
}

/// Whether this same ephemeral workload held `name` until it logged out or
/// expired, which lets it come back to a name the policy still uses.
fn ephemeral_owned(
    state: &ServerState,
    name: &NodeName,
    join_key_id: u64,
    hostname: &str,
    now: u64,
) -> bool {
    state.tombstones.iter().any(|t| {
        t.reason == TombstoneReason::Expired
            && now.saturating_sub(t.at) < TOMBSTONE_RETENTION_SECS
            && t.ephemeral_owner.as_ref().is_some_and(|owner| {
                owner.name == *name
                    && owner.join_key_id == join_key_id
                    && owner.hostname == hostname
            })
    })
}

/// Every name a policy document references through a node: selector.
fn policy_node_names(document: &PolicyDocument) -> BTreeSet<String> {
    let names = policy::node_names(document);
    names
        .into_iter()
        .map(|name| name.as_str().to_owned())
        .collect()
}

/// The error a locked network returns when a name is taken or not the signed one.
fn name_taken_locked() -> ErrorObject {
    ErrorObject::new(
        ErrorCode::NameTaken,
        "That name is not available in this locked network.",
    )
    .with_hint(
        "A locked network uses the name signed into the join material. Ask the operator for a join key whose grant carries another name.",
    )
}

/// The first labels of the service names that sit directly under the suffix.
fn service_labels(names: &[NameDef], suffix: &str) -> Vec<String> {
    let tail = format!(".{suffix}");
    names
        .iter()
        .filter_map(|entry| entry.name.strip_suffix(&tail))
        .filter(|label| !label.contains('.') && !label.starts_with('*'))
        .map(str::to_owned)
        .collect()
}

/// The error for a name that clients ask the network about on their own.
fn reserved_name() -> ErrorObject {
    ErrorObject::new(
        ErrorCode::InvalidName,
        "This name is reserved: Windows looks it up by itself to find a proxy or a tunnel.",
    )
    .with_hint("Choose another name; wpad and isatap cannot be used.")
}

/// Chooses the node name, appending a numeric suffix on a conflict.
fn assign_name(
    requested: Option<&NodeName>,
    hostname: &str,
    used: &BTreeSet<String>,
) -> Result<NodeName, ErrorObject> {
    if requested.is_some_and(|name| latchet_proto::identity::is_reserved_label(name.as_str())) {
        return Err(reserved_name());
    }
    let base = match requested {
        Some(name) => name.as_str().to_owned(),
        None => sanitize_name(hostname),
    };
    let base = truncate_label(&base);
    // A host called like a reserved label is numbered, as for any taken name.
    if !used.contains(&base) && !latchet_proto::identity::is_reserved_label(&base) {
        return NodeName::parse(&base).map_err(|_| ErrorObject::from_code(ErrorCode::NameTaken));
    }
    for suffix in 2..=99u32 {
        let suffix_text = format!("-{suffix}");
        let keep = latchet_proto::limits::MAX_NODE_NAME_LEN.saturating_sub(suffix_text.len());
        let mut candidate = base
            .char_indices()
            .take_while(|(index, _)| *index < keep)
            .map(|(_, ch)| ch)
            .collect::<String>();
        while candidate.ends_with('-') {
            candidate.pop();
        }
        if candidate.is_empty() {
            break;
        }
        candidate.push_str(&suffix_text);
        if !used.contains(&candidate) {
            return NodeName::parse(&candidate)
                .map_err(|_| ErrorObject::from_code(ErrorCode::NameTaken));
        }
    }
    Err(ErrorObject::from_code(ErrorCode::NameTaken))
}

/// Truncates a label to the DNS label limit, without a trailing hyphen.
fn truncate_label(text: &str) -> String {
    let mut label: String = text
        .chars()
        .take(latchet_proto::limits::MAX_NODE_NAME_LEN)
        .collect();
    while label.ends_with('-') {
        label.pop();
    }
    if label.is_empty() {
        "node".to_owned()
    } else {
        label
    }
}

/// Derives a node name from a host name: first label, lowercase, valid bytes.
fn sanitize_name(hostname: &str) -> String {
    let first_label = hostname.split('.').next().unwrap_or("");
    let mut name = String::new();
    for byte in first_label.bytes() {
        let byte = byte.to_ascii_lowercase();
        if byte.is_ascii_lowercase() || byte.is_ascii_digit() {
            name.push(byte as char);
        } else if byte == b'-' || byte == b'_' {
            name.push('-');
        }
        if name.len() >= latchet_proto::limits::MAX_NODE_NAME_LEN {
            break;
        }
    }
    let trimmed = name.trim_matches('-').to_owned();
    if trimmed.is_empty() {
        "node".to_owned()
    } else {
        trimmed
    }
}

/// Whether `parent_id` may mint the requested child key now, and when the
/// parent itself expires, which bounds the child.
fn check_delegation(
    state: &ServerState,
    parent_id: NodeId,
    params: &MintChildKeyParams,
    now: u64,
) -> Result<Option<u64>, ErrorObject> {
    let parent = state
        .nodes
        .iter()
        .find(|node| node.id == parent_id)
        .ok_or_else(|| ErrorObject::from_code(ErrorCode::Unauthorized))?;
    if parent
        .expires_at
        .is_some_and(|expires_at| now >= expires_at)
    {
        return Err(ErrorObject::from_code(ErrorCode::NodeExpired));
    }
    // The delegation right lives on the key that admitted the node: an
    // operator who revokes that key also takes the right away, and the
    // children cannot be minted any more.
    let key_still_valid = parent
        .join_key_id
        .and_then(|id| state.join_keys.iter().find(|record| record.id == id))
        .is_some_and(|record| !record.revoked);
    if !key_still_valid {
        return Err(ErrorObject::new(
            ErrorCode::DelegationDenied,
            "The join key that admitted this node was revoked, so it may no longer delegate.",
        ));
    }
    let scope = parent.delegation.clone().ok_or_else(|| {
        ErrorObject::new(
            ErrorCode::DelegationDenied,
            "This node did not join with a key that may delegate.",
        )
    })?;
    if params.persistent && !scope.persistent {
        return Err(ErrorObject::new(
            ErrorCode::DelegationDenied,
            "This node's delegation allows only ephemeral children.",
        )
        .with_hint(
            "Ask the administrator for a join key whose delegation allows persistent children.",
        ));
    }
    if !scope.allows(&params.tags) {
        return Err(ErrorObject::new(
            ErrorCode::DelegationTagDenied,
            "The requested tags are not inside this node's delegation scope.",
        ));
    }
    if params.ttl > scope.max_ttl {
        return Err(ErrorObject::new(
            ErrorCode::DelegationTtlDenied,
            format!(
                "The requested lifetime of {} seconds is longer than the {} seconds this node may grant.",
                params.ttl, scope.max_ttl
            ),
        ));
    }
    if params.max_uses > scope.max_children {
        return Err(ErrorObject::new(
            ErrorCode::DelegationLimit,
            "One join key may not admit more nodes than this node's child limit.",
        ));
    }
    let live = state
        .nodes
        .iter()
        .filter(|node| {
            node.parent == Some(parent_id)
                && node.expires_at.is_none_or(|expires_at| now < expires_at)
        })
        .count() as u32;
    let outstanding = state
        .join_keys
        .iter()
        .filter(|record| {
            record.parent == Some(parent_id)
                && !record.revoked
                && record.expires_at.is_none_or(|expires_at| now < expires_at)
                && record
                    .effective_max_uses()
                    .is_none_or(|max_uses| record.uses < max_uses)
        })
        .count() as u32;
    if live.saturating_add(outstanding) >= scope.max_children {
        return Err(ErrorObject::new(
            ErrorCode::DelegationLimit,
            format!(
                "This node already holds {} live children or unused child join keys, the maximum its delegation allows.",
                scope.max_children
            ),
        ));
    }
    Ok(parent.expires_at)
}

fn node_is_reapable(node: &NodeRecord, now: u64, grace_now: u64) -> bool {
    let expired = node.expires_at.is_some_and(|expires_at| now >= expires_at);
    let ephemeral_gone = node.ephemeral
        && !node.paused
        && node
            .offline_since
            .is_some_and(|since| grace_now >= since.saturating_add(EPHEMERAL_GRACE_SECS));
    expired || ephemeral_gone
}

/// Checks whether a reaper pass has any expired nodes, excess inactive child
/// join keys, or expired tombstones to remove, without cloning state.
fn has_reapable_work(state: &ServerState, now: u64, grace_now: u64) -> bool {
    if state
        .nodes
        .iter()
        .any(|node| node_is_reapable(node, now, grace_now))
    {
        return true;
    }
    let mut inactive_child_keys = 0;
    for record in &state.join_keys {
        if record.parent.is_some() && record.check(now).is_err() {
            inactive_child_keys += 1;
            if inactive_child_keys > MAX_EXPIRED_CHILD_KEYS {
                return true;
            }
        }
    }
    state
        .tombstones
        .iter()
        .any(|tombstone| now.saturating_sub(tombstone.at) >= TOMBSTONE_RETENTION_SECS)
}

/// Removes expired, revoked, or exhausted child join keys past
/// [`MAX_EXPIRED_CHILD_KEYS`], keeping the newest by monotonic id.
///
/// Operator-created keys (`parent.is_none()`) are kept on purpose and never
/// pruned here.
fn prune_child_join_keys(state: &mut ServerState, now: u64) -> usize {
    let mut inactive: Vec<u64> = state
        .join_keys
        .iter()
        .filter(|record| record.parent.is_some() && record.check(now).is_err())
        .map(|record| record.id)
        .collect();
    if inactive.len() <= MAX_EXPIRED_CHILD_KEYS {
        return 0;
    }
    // Key ids only grow, so the smallest are the oldest.
    inactive.sort_unstable();
    inactive.truncate(inactive.len() - MAX_EXPIRED_CHILD_KEYS);
    state
        .join_keys
        .retain(|record| inactive.binary_search(&record.id).is_err());
    inactive.len()
}

fn trim_proposals(state: &mut ServerState) {
    let decided: Vec<usize> = state
        .proposals
        .iter()
        .enumerate()
        .filter(|(_, proposal)| proposal.status != ProposalStatus::Pending)
        .map(|(index, _)| index)
        .collect();
    if decided.len() <= MAX_DECIDED_PROPOSALS {
        return;
    }
    let excess = decided.len() - MAX_DECIDED_PROPOSALS;
    let mut ids: Vec<u64> = decided
        .iter()
        .map(|index| state.proposals[*index].id)
        .collect();
    ids.sort_unstable();
    let remove: BTreeSet<u64> = ids.into_iter().take(excess).collect();
    state
        .proposals
        .retain(|proposal| !remove.contains(&proposal.id));
}

/// Everything one network map is built from, except the node it belongs to.
///
/// The node table and its id index come from a [NetmapSnapshot] and are shared
/// by every map of that version, so a context costs no copy and no linear scan.
fn map_credentials(
    keys: &keys::ServerKeys,
    receiver: netmap::NodeRecord<'_>,
    network: NetworkId,
    now: u64,
    ticket_lifetime_secs: u64,
) -> Result<MapCredentials, ErrorObject> {
    // Round the ticket issue time to the refresh cadence. The expiry otherwise
    // moves every second, making every node look changed in every map version
    // and defeating incremental delivery during a registration storm.
    let refresh = latchet_control::netmap::ticket_refresh_seconds(ticket_lifetime_secs).max(1);
    let ticket_now = now - now % refresh;
    let relay_ticket = keys
        .relay_ticket(receiver.id, network, ticket_now, ticket_lifetime_secs)
        .map_err(|error| {
            ErrorObject::new(
                ErrorCode::Internal,
                format!("The relay ticket could not be signed: {error}."),
            )
        })?;
    let server_key_next = keys.announcement(now);
    // The largest form: the size checks and the admin view see every standby
    // router, and a connection that did not ask for them clears the flag.
    Ok(MapCredentials {
        relay_ticket,
        server_key_next,
        route_standby: true,
    })
}

fn map_names(state: &ServerState, document: &PolicyDocument) -> Vec<NameDef> {
    if state.lock.is_some() {
        let mut names = latchet_proto::names::signed_services(document, &state.network.suffix);
        names.extend(
            state
                .names
                .iter()
                .filter(|entry| {
                    latchet_proto::names::outside_suffix(&entry.name, &state.network.suffix)
                })
                .cloned(),
        );
        names.sort_by(|a, b| a.name.cmp(&b.name));
        names
    } else {
        state.names.clone()
    }
}

fn check_map_sizes(
    state: &ServerState,
    document: &PolicyDocument,
    signed: Option<&str>,
    compiled: &CompiledPolicy,
    keys: &keys::ServerKeys,
    now: u64,
) -> Result<(), ErrorObject> {
    let mut lock = state
        .lock
        .as_ref()
        .map(crate::lock::LockState::netmap_material);
    if let (Some(material), Some(encoded)) = (&mut lock, signed) {
        material.signed_policy = encoded;
        material.revoked_grants = &[];
        material.revoked_nodes = &[];
    }
    netmap::check_map_sizes(
        &state.nodes,
        MapInputs {
            relays: &state.relays,
            network: &state.network,
            compiled,
            version: state.netmap_version,
            now,
            lock,
            names: &map_names(state, document),
        },
        |receiver| {
            map_credentials(
                keys,
                receiver,
                state.network.id,
                now,
                state.config.ticket_lifetime_secs,
            )
        },
    )
}

#[cfg(test)]
mod tests {
    mod relay_load;
    use super::*;
    use latchet_control::netmap::{encode_map_event, push_map, NetmapChange};
    use latchet_proto::control::{ConnectionEvent, PushEvent};
    use latchet_proto::ip::EndpointAddr;
    use latchet_proto::netmap::NetmapPart;

    #[path = "names.rs"]
    mod names;
    #[path = "netmap_golden.rs"]
    mod netmap_golden;

    fn test_directory(name: &str) -> PathBuf {
        let directory = std::env::temp_dir().join(format!(
            "latchet-state-{name}-{}-{}",
            std::process::id(),
            unix_now()
        ));
        let _ = fs::remove_dir_all(&directory);
        directory
    }

    fn initialized(name: &str) -> (PathBuf, InitReport) {
        let directory = test_directory(name);
        let options = InitOptions::new(
            directory.clone(),
            "127.0.0.1:7300".to_owned(),
            "127.0.0.1".to_owned(),
        );
        let report = Server::init(&options).expect("init");
        (directory, report)
    }

    /// Applies a document through the proposal path, as an operator would.
    fn apply_test_policy(server: &Server, document_json: &str) {
        let proposal = server.propose(document_json.as_bytes()).expect("propose");
        server
            .apply_proposal(proposal.id, &proposal.policy_sha256, unix_now(), 0)
            .expect("apply");
    }

    fn secret_from_token(token: &str) -> latchet_proto::identity::JoinSecret {
        latchet_proto::identity::JoinToken::parse(token)
            .expect("token")
            .secret()
            .clone()
    }

    fn registration(name: Option<&str>, secret: Option<&str>, hostname: &str) -> RegisterParams {
        RegisterParams {
            join_secret: secret
                .map(|text| latchet_proto::identity::JoinSecret::parse(text).expect("secret")),
            name: name.map(|text| NodeName::parse(text).expect("name")),
            hostname: hostname.to_owned(),
            os: "linux".to_owned(),
            arch: "x86_64".to_owned(),
            version: "0.1.0".to_owned(),
            ephemeral: None,
            protocol: latchet_proto::naming::PROTOCOL_VERSION,
            lock: None,
        }
    }

    fn key(pair: u8) -> [u8; 32] {
        [pair; 32]
    }

    #[test]
    fn init_writes_state_with_a_policy_and_a_key() {
        let (directory, report) = initialized("init");
        assert!(directory.join(SERVER_STATE_FILE).exists());
        assert!(
            !ServerState::decode(&fs::read(directory.join(SERVER_STATE_FILE)).unwrap())
                .unwrap()
                .policy_json
                .is_empty()
        );
        assert!(directory.join(keys::SERVER_KEY_FILE).exists());
        assert!(report.token.starts_with("latchet1."));
        let metadata = fs::metadata(&directory).expect("metadata");
        assert_eq!(metadata.permissions().mode() & 0o777, 0o700);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn the_state_round_trips_through_the_file() {
        let (directory, report) = initialized("round-trip");
        let secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open");
        server
            .register(
                key(1),
                registration(Some("api"), Some(secret.as_str()), "host-a"),
                "127.0.0.1:1000".parse().expect("address"),
            )
            .expect("register");
        let before = server.snapshot();
        server.save().expect("save");
        drop(server);
        let reopened = Server::open(&directory).expect("reopen");
        let after = reopened.snapshot();
        // Connection state is runtime information and a restart clears it; every
        // persistent attribute must survive unchanged.
        assert_eq!(before.nodes.len(), after.nodes.len());
        let (left, right) = (&before.nodes[0], &after.nodes[0]);
        assert_eq!(left.id, right.id);
        assert_eq!(left.name, right.name);
        assert_eq!(left.tags, right.tags);
        assert_eq!(left.ephemeral, right.ephemeral);
        assert_eq!(left.registered_at, right.registered_at);
        assert_eq!(left.expires_at, right.expires_at);
        assert_eq!(left.join_key_id, right.join_key_id);
        assert_eq!(before.join_keys, after.join_keys);
        assert_eq!(before.network, after.network);
        assert_eq!(before.policy_sha256, after.policy_sha256);
        // A restart marks every node offline and moves the map generation on.
        assert!(!right.online);
        assert!(right.offline_since.is_some());
        assert!(after.netmap_version > before.netmap_version);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_truncated_temporary_file_does_not_corrupt_the_state() {
        let (directory, report) = initialized("truncated-temporary");
        let secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open");
        server
            .register(
                key(2),
                registration(Some("api"), Some(secret.as_str()), "host-a"),
                "127.0.0.1:1000".parse().expect("address"),
            )
            .expect("register");
        server.save().expect("save");
        drop(server);
        // Simulate a crash between writing the temporary file and renaming it.
        fs::write(directory.join("server.json.tmp"), b"{\"version\":1").expect("write temp");
        let reopened = Server::open(&directory).expect("reopen");
        assert_eq!(reopened.snapshot().nodes.len(), 1);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_modified_policy_prevents_startup() {
        let (directory, _report) = initialized("modified-policy");
        let state_path = directory.join(SERVER_STATE_FILE);
        let mut state: serde_json::Value =
            serde_json::from_slice(&fs::read(&state_path).unwrap()).unwrap();
        let edited = format!("{}\n", state["policy_json"].as_str().unwrap());
        state["policy_json"] = edited.into();
        fs::write(&state_path, serde_json::to_vec(&state).unwrap()).unwrap();
        match Server::open(&directory) {
            Err(StartupError::PolicyModified { .. }) => {}
            Err(other) => panic!("unexpected error: {other}"),
            Ok(_) => panic!("the server started with a modified policy file"),
        }
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn removing_a_node_the_policy_names_keeps_maps_flowing_and_reserves_the_name() {
        let (directory, report) = initialized("removed-named-node");
        let secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open");
        for (pair, name) in [(1u8, "a"), (2, "b"), (3, "c")] {
            register_node(&server, pair, name, secret.as_str());
        }
        let draft = serde_json::json!({
            "rules": [
                { "src": ["node:a"], "dst": ["node:b"], "ports": ["tcp:80"] },
                { "src": ["node:a"], "dst": ["node:c"], "ports": ["tcp:81"] },
            ],
            "tests": [],
            "endpoints": [],
        })
        .to_string();
        let proposal = server.propose(draft.as_bytes()).expect("propose");
        server
            .apply_proposal(proposal.id, &proposal.policy_sha256, unix_now(), 0)
            .expect("apply");

        server
            .remove_node(&NodeName::parse("b").expect("name"), 0)
            .expect("remove");
        // The other nodes still get maps, and the removed node is gone from them.
        let map = server.netmap_for(key(1)).expect("map after the removal");
        let names: Vec<&str> = map.peers.iter().map(|peer| peer.name.as_str()).collect();
        assert_eq!(names, vec!["c"]);
        // A newcomer asking for the removed name must not inherit its access.
        let newcomer = register_node(&server, 4, "b", secret.as_str());
        assert_eq!(newcomer.name.as_str(), "b-2");
        let map = server.netmap_for(key(1)).expect("map after the newcomer");
        assert!(map.peers.iter().all(|peer| peer.name.as_str() != "b-2"));
        // Another rule can be added while the removed name is still there.
        let draft = draft.replace("tcp:81", "tcp:82");
        let kept = server.propose(draft.as_bytes()).expect("propose");
        server
            .apply_proposal(kept.id, &kept.policy_sha256, unix_now(), 0)
            .expect("apply with the removed name");
        // A name the policy never had is still a typo.
        let error = server
            .propose(draft.replace("node:c", "node:d").as_bytes())
            .expect_err("a node that never was");
        assert_eq!(error.code, ErrorCode::InvalidPolicy);
        // A corrected policy can still be proposed.
        let corrected = serde_json::json!({
            "rules": [{ "src": ["node:a"], "dst": ["node:c"], "ports": ["tcp:81"] }],
            "tests": [],
            "endpoints": [],
        })
        .to_string();
        server
            .propose(corrected.as_bytes())
            .expect("propose the corrected policy");
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_0_1_1_data_directory_opens_and_forgets_addresses() {
        let (directory, report) = initialized("from-0-1-1");
        let secret = secret_from_token(&report.token);
        {
            let server = Server::open(&directory).expect("open");
            register_node(&server, 1, "api", secret.as_str());
            server.update(true, false, |_| Ok(())).expect("persist");
        }
        // The layout release 0.1.1 wrote: an address on every node and the
        // address range in the configuration.
        let path = directory.join(SERVER_STATE_FILE);
        let mut document: serde_json::Value =
            serde_json::from_slice(&fs::read(&path).expect("read")).expect("json");
        document["config"]["overlay_cidr"] = "100.64.0.0/10".into();
        for node in document["nodes"].as_array_mut().expect("nodes") {
            node["ip"] = "100.64.0.1".into();
        }
        fs::write(&path, serde_json::to_vec(&document).expect("encode")).expect("write");

        let server = Server::open(&directory).expect("a 0.1.1 directory opens");
        assert_eq!(server.snapshot().nodes.len(), 1);
        register_node(&server, 2, "web", secret.as_str());
        server.update(true, false, |_| Ok(())).expect("persist");
        let text = fs::read_to_string(&path).expect("read");
        assert!(!text.contains("overlay_cidr"), "{text}");
        assert!(!text.contains("\"ip\""), "{text}");
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_service_and_a_node_cannot_claim_each_others_names() {
        let (directory, report) = initialized("service-admission");
        let server = Server::open(&directory).unwrap();
        let secret = secret_from_token(&report.token);
        let first = register_node(&server, 3, "api-0", secret.as_str());
        let suffix = server.snapshot().network.suffix.clone();
        let members = std::slice::from_ref(&first.name);
        assert_eq!(
            server
                .name_add(&format!("api-0.{suffix}"), members, &[])
                .unwrap_err()
                .code,
            ErrorCode::NameTaken
        );
        server
            .name_add(&format!("api.{suffix}"), members, &[])
            .unwrap();
        server.name_add("api-0.example.com", members, &[]).unwrap();
        assert_eq!(
            server.set_suffix("example.com").unwrap_err().code,
            ErrorCode::NameTaken
        );
        let other = register_node(&server, 4, "api", secret.as_str());
        assert_eq!(other.name.as_str(), "api-2");
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn names_get_a_numeric_suffix() {
        let (directory, report) = initialized("names");
        let secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open");
        let first = server
            .register(
                key(3),
                registration(Some("api"), Some(secret.as_str()), "host-a"),
                "127.0.0.1:1000".parse().expect("address"),
            )
            .expect("register");
        let second = server
            .register(
                key(4),
                registration(Some("api"), Some(secret.as_str()), "host-b"),
                "127.0.0.1:1001".parse().expect("address"),
            )
            .expect("register");
        let third = server
            .register(
                key(5),
                registration(Some("api"), Some(secret.as_str()), "host-c"),
                "127.0.0.1:1002".parse().expect("address"),
            )
            .expect("register");
        assert_eq!(first.name.as_str(), "api");
        assert_eq!(second.name.as_str(), "api-2");
        assert_eq!(third.name.as_str(), "api-3");
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_join_key_admits_only_its_number_of_nodes() {
        let (directory, report) = initialized("uses");
        let _secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open");
        let (record, limited) = server
            .create_join_key(JoinKeyRequest {
                tags: vec![Tag::parse("svc").expect("tag")],
                ephemeral: false,
                reusable: true,
                ttl_secs: None,
                max_uses: Some(1),
                delegable: None,
            })
            .expect("key");
        assert_eq!(record.display_id(), "k2");
        let first = server.register(
            key(6),
            registration(None, Some(limited.as_str()), "host"),
            "127.0.0.1:1000".parse().expect("address"),
        );
        assert_eq!(first.expect("first").tags.len(), 1);
        let second = server.register(
            key(7),
            registration(None, Some(limited.as_str()), "host"),
            "127.0.0.1:1001".parse().expect("address"),
        );
        assert_eq!(
            second.expect_err("exhausted").code,
            ErrorCode::JoinSecretExhausted
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn revoked_and_expired_keys_report_distinct_errors() {
        let (directory, report) = initialized("key-errors");
        let secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open");
        server.revoke_join_key(1).expect("revoke");
        assert_eq!(
            server
                .register(
                    key(8),
                    registration(None, Some(secret.as_str()), "host"),
                    "127.0.0.1:1000".parse().expect("address"),
                )
                .expect_err("revoked")
                .code,
            ErrorCode::JoinSecretRevoked
        );
        // A node that joined before the revocation keeps working.
        let (directory2, report2) = initialized("key-errors-2");
        let secret2 = secret_from_token(&report2.token);
        let server2 = Server::open(&directory2).expect("open");
        server2
            .register(
                key(9),
                registration(None, Some(secret2.as_str()), "host"),
                "127.0.0.1:1000".parse().expect("address"),
            )
            .expect("join");
        server2.revoke_join_key(1).expect("revoke");
        server2
            .register(
                key(9),
                registration(None, None, "host"),
                "127.0.0.1:1000".parse().expect("address"),
            )
            .expect("already joined node reconnects");
        // Expiry is tested on a key that was not revoked, so the distinct error
        // is not masked by the revocation check.
        let (expiring, expiring_secret) = server2
            .create_join_key(JoinKeyRequest {
                tags: Vec::new(),
                ephemeral: false,
                reusable: true,
                ttl_secs: Some(3600),
                max_uses: None,
                delegable: None,
            })
            .expect("key");
        {
            let mut guard = server2.lock();
            let record = guard
                .join_keys
                .iter_mut()
                .find(|record| record.id == expiring.id)
                .expect("the new key");
            record.expires_at = Some(1);
        }
        assert_eq!(
            server2
                .register(
                    key(10),
                    registration(None, Some(expiring_secret.as_str()), "host"),
                    "127.0.0.1:1001".parse().expect("address"),
                )
                .expect_err("expired")
                .code,
            ErrorCode::JoinSecretExpired
        );
        let _ = fs::remove_dir_all(&directory);
        let _ = fs::remove_dir_all(&directory2);
    }

    #[tokio::test]
    async fn only_a_registered_unexpired_node_is_current() {
        use crate::control::Handler as _;
        let (directory, report) = initialized("current");
        let secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open");
        // A key the server has never admitted is new, whatever it claims.
        assert!(!server.is_current_node(key(21)).await);
        register_node(&server, 21, "kept", secret.as_str());
        register_node(&server, 22, "removed", secret.as_str());
        register_node(&server, 23, "expired", secret.as_str());
        assert!(server.is_current_node(key(21)).await);
        server
            .remove_node(&NodeName::parse("removed").expect("name"), 0)
            .expect("remove");
        server
            .lock()
            .nodes
            .iter_mut()
            .find(|node| node.id == NodeId::from_bytes(key(23)))
            .expect("the expiring node")
            .expires_at = Some(1);
        assert!(server.is_current_node(key(21)).await);
        assert!(!server.is_current_node(key(22)).await);
        assert!(!server.is_current_node(key(23)).await);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn removing_a_node_names_the_join_key_that_still_admits() {
        let (directory, report) = initialized("open-key");
        let secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open");
        register_node(&server, 31, "first", secret.as_str());
        register_node(&server, 32, "second", secret.as_str());
        let remove = |name: &str| server.remove_node(&NodeName::parse(name).expect("name"), 0);
        assert_eq!(remove("first").expect("remove").as_deref(), Some("k1"));
        server.revoke_join_key(1).expect("revoke");
        assert_eq!(remove("second").expect("remove"), None);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn an_unknown_key_without_a_secret_is_reported_removed() {
        let (directory, report) = initialized("removed");
        let secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open");
        assert_eq!(
            server
                .register(
                    key(11),
                    registration(None, None, "host"),
                    "127.0.0.1:1000".parse().expect("address"),
                )
                .expect_err("no secret")
                .code,
            ErrorCode::NodeRemoved
        );
        let joined = server
            .register(
                key(11),
                registration(Some("gone"), Some(secret.as_str()), "host"),
                "127.0.0.1:1000".parse().expect("address"),
            )
            .expect("join");
        server.remove_node(&joined.name, 0).expect("remove");
        assert_eq!(
            server
                .register(
                    key(11),
                    registration(None, None, "host"),
                    "127.0.0.1:1000".parse().expect("address"),
                )
                .expect_err("removed")
                .code,
            ErrorCode::NodeRemoved
        );
        // Rejoining with a valid secret is allowed and consumes a use.
        server
            .register(
                key(11),
                registration(Some("back"), Some(secret.as_str()), "host"),
                "127.0.0.1:1000".parse().expect("address"),
            )
            .expect("rejoin");
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn an_ephemeral_node_is_reaped_after_the_grace_period() {
        let (directory, report) = initialized("ephemeral");
        let secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open");
        let (_, ephemeral_secret) = server
            .create_join_key(JoinKeyRequest {
                tags: Vec::new(),
                ephemeral: true,
                reusable: true,
                ttl_secs: None,
                max_uses: None,
                delegable: None,
            })
            .expect("key");
        let _joined = server
            .register(
                key(12),
                registration(None, Some(ephemeral_secret.as_str()), "host"),
                "127.0.0.1:1000".parse().expect("address"),
            )
            .expect("join");
        server.offline(key(12));
        {
            let mut guard = server.lock();
            guard.nodes[0].offline_since =
                Some(unix_now().saturating_sub(EPHEMERAL_GRACE_SECS + 1));
        }
        assert!(server.reap().expect("reap") > 0);
        assert!(server.snapshot().nodes.is_empty());
        let again = server
            .register(
                key(13),
                registration(None, Some(secret.as_str()), "host"),
                "127.0.0.1:1001".parse().expect("address"),
            )
            .expect("join");
        assert!(!again.name.as_str().is_empty());
        let _ = fs::remove_dir_all(&directory);
    }

    /// A server with two joined nodes, the one whose events sort first first.
    fn two_reporters(name: &str) -> (PathBuf, Arc<Server>, [u8; 32], [u8; 32]) {
        let (directory, report) = initialized(name);
        let secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open");
        let mut keys = [key(22), key(23)];
        keys.sort_by_key(|key| *NodeId::from_bytes(*key).as_bytes());
        for (key, node) in keys.iter().zip(["a", "b"]) {
            server
                .register(
                    *key,
                    registration(Some(node), Some(secret.as_str()), "host"),
                    "127.0.0.1:1000".parse().expect("address"),
                )
                .expect("join");
        }
        (directory, server, keys[0], keys[1])
    }

    /// Reports `count` events with distinct shapes, all seen at `ts`.
    fn report_distinct(server: &Server, from: [u8; 32], to: [u8; 32], count: u32, ts: u64) {
        let events: Vec<ConnectionEvent> = (0..count)
            .map(|n| ConnectionEvent {
                peer: NodeId::from_bytes(to),
                dir: Default::default(),
                proto: if n < 60_000 {
                    latchet_proto::policy::Proto::Tcp
                } else {
                    latchet_proto::policy::Proto::Udp
                },
                port: (n % 60_000 + 1) as u16,
                result: EventResult::Denied,
                ts,
            })
            .collect();
        for batch in events.chunks(500) {
            server
                .report_events(
                    from,
                    ReportEventsParams {
                        events: batch.to_vec(),
                    },
                )
                .expect("report");
        }
    }

    #[test]
    fn one_node_cannot_push_out_the_events_of_others() {
        let (directory, server, a, b) = two_reporters("event-share");
        report_distinct(&server, a, b, 1, unix_now() - 100);
        report_distinct(&server, b, a, MAX_EVENT_SUMMARIES as u32 + 1, unix_now());
        let events = server.event_summaries();
        let from = |key| {
            let source = NodeId::from_bytes(key);
            events.iter().filter(|event| event.source == source).count()
        };
        assert_eq!(from(a), 1, "the other node's event is gone");
        assert_eq!(from(b), MAX_EVENT_SUMMARIES_PER_NODE);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_node_at_its_share_loses_its_own_oldest_event() {
        let (directory, server, a, b) = two_reporters("event-oldest");
        let now = unix_now();
        let share = MAX_EVENT_SUMMARIES_PER_NODE as u32;
        report_distinct(&server, a, b, share, now - 100);
        // Seen again, so no longer the oldest.
        report_distinct(&server, a, b, 1, now - 10);
        // One new shape beyond the share.
        report_distinct(&server, a, b, share + 1, now - 50);
        let events = server.event_summaries();
        assert_eq!(events.len(), MAX_EVENT_SUMMARIES_PER_NODE);
        assert!(events.iter().any(|e| e.port == 1), "the recent one is kept");
        assert!(!events.iter().any(|e| e.port == 2), "the oldest goes first");
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_reported_time_in_the_future_is_recorded_as_now() {
        let (directory, server, a, b) = two_reporters("event-clock");
        report_distinct(&server, a, b, 1, unix_now() + 50);
        assert!(server.event_summaries()[0].last_ts <= unix_now());
        report_distinct(&server, a, b, 1, unix_now() + 50);
        assert!(server.event_summaries()[0].last_ts <= unix_now());
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn events_are_deduplicated_and_counted() {
        let (directory, report) = initialized("events");
        let secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open");
        server
            .register(
                key(20),
                registration(Some("a"), Some(secret.as_str()), "host"),
                "127.0.0.1:1000".parse().expect("address"),
            )
            .expect("join");
        server
            .register(
                key(21),
                registration(Some("b"), Some(secret.as_str()), "host"),
                "127.0.0.1:1000".parse().expect("address"),
            )
            .expect("join");
        let event = ConnectionEvent {
            peer: NodeId::from_bytes(key(21)),
            dir: Default::default(),
            proto: latchet_proto::policy::Proto::Tcp,
            port: 5432,
            result: EventResult::Allowed,
            ts: unix_now(),
        };
        server
            .report_events(
                key(20),
                ReportEventsParams {
                    events: vec![event.clone(), event.clone()],
                },
            )
            .expect("report");
        let events = server.event_summaries();
        assert_eq!(events.len(), 1);
        assert_eq!(events[0].count, 2);
        // The other end reports the same connection as inbound: one summary.
        let mirrored = ConnectionEvent {
            peer: NodeId::from_bytes(key(20)),
            dir: EventDirection::Inbound,
            ..event.clone()
        };
        server
            .report_events(
                key(21),
                ReportEventsParams {
                    events: vec![mirrored],
                },
            )
            .expect("report");
        assert_eq!(server.event_summaries().len(), 1);
        assert_eq!(server.event_summaries()[0].count, 3);
        // An inbound report naming a node that is not in the network, or the
        // reporter itself, is dropped instead of becoming a record about it.
        for peer in [NodeId::from_bytes(key(99)), NodeId::from_bytes(key(21))] {
            let forged = ConnectionEvent {
                peer,
                dir: EventDirection::Inbound,
                port: 6000,
                ..event.clone()
            };
            server
                .report_events(
                    key(21),
                    ReportEventsParams {
                        events: vec![forged],
                    },
                )
                .expect("report");
        }
        assert_eq!(server.event_summaries().len(), 1);
        // Events outside the retention window are dropped silently.
        let stale = ConnectionEvent { ts: 1, ..event };
        server
            .report_events(
                key(20),
                ReportEventsParams {
                    events: vec![stale],
                },
            )
            .expect("report");
        assert_eq!(server.event_summaries().len(), 1);
        // The export filter uses the latest attempt time, and the fixed field
        // names are the ones the JSON Lines format promises.
        assert_eq!(server.event_summaries_since(u64::MAX).len(), 0);
        let filtered = server.event_summaries_since(0);
        assert_eq!(filtered.len(), 1);
        let value = serde_json::to_value(&filtered[0]).expect("serialize");
        for field in [
            "source",
            "destination",
            "proto",
            "port",
            "result",
            "count",
            "last_ts",
        ] {
            assert!(value.get(field).is_some(), "missing field {field}");
        }
        assert_eq!(value["count"].as_u64(), Some(3));
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn report_events_validates_membership_and_batch_filtering() {
        let (directory, report) = initialized("events-membership");
        let secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open");
        let make_inbound = |peer: [u8; 32], port: u16, ts: u64| ConnectionEvent {
            peer: NodeId::from_bytes(peer),
            dir: EventDirection::Inbound,
            proto: latchet_proto::policy::Proto::Tcp,
            port,
            result: EventResult::Allowed,
            ts,
        };

        // Unknown reporter is rejected with Unauthorized.
        let err = server
            .report_events(key(30), ReportEventsParams { events: Vec::new() })
            .expect_err("unknown reporter");
        assert_eq!(err.code, ErrorCode::Unauthorized);

        // Register nodes a and b.
        server
            .register(
                key(30),
                registration(Some("a"), Some(secret.as_str()), "host-a"),
                "127.0.0.1:1000".parse().expect("address"),
            )
            .expect("join a");
        server
            .register(
                key(31),
                registration(Some("b"), Some(secret.as_str()), "host-b"),
                "127.0.0.1:1000".parse().expect("address"),
            )
            .expect("join b");

        // Empty batch from an authorized node succeeds.
        server
            .report_events(key(30), ReportEventsParams { events: Vec::new() })
            .expect("empty batch");
        assert!(server.event_summaries().is_empty());

        // Valid inbound event is recorded; self, unknown peer, stale, and
        // far-future events are silently dropped.
        let now = unix_now();
        server
            .report_events(
                key(31),
                ReportEventsParams {
                    events: vec![
                        make_inbound(key(30), 8080, now),
                        make_inbound(key(31), 8081, now),
                        make_inbound(key(99), 8082, now),
                        make_inbound(key(30), 8083, now.saturating_sub(EVENT_RETENTION_SECS + 60)),
                        make_inbound(key(30), 8084, now.saturating_add(120)),
                    ],
                },
            )
            .expect("mixed batch");
        let summaries = server.event_summaries();
        assert_eq!(summaries.len(), 1);
        assert_eq!(summaries[0].source, NodeId::from_bytes(key(30)));
        assert_eq!(summaries[0].destination, NodeId::from_bytes(key(31)));
        assert_eq!(summaries[0].port, 8080);

        // Newly registered node is immediately recognized as reporter and peer.
        let (_, ephemeral_secret) = server
            .create_join_key(JoinKeyRequest {
                tags: Vec::new(),
                ephemeral: true,
                reusable: true,
                max_uses: None,
                ttl_secs: Some(3600),
                delegable: None,
            })
            .expect("ephemeral join key");
        server
            .register(
                key(32),
                registration(Some("c"), Some(ephemeral_secret.as_str()), "host-c"),
                "127.0.0.1:1000".parse().expect("address"),
            )
            .expect("join c");
        server
            .report_events(
                key(31),
                ReportEventsParams {
                    events: vec![make_inbound(key(32), 8085, now)],
                },
            )
            .expect("inbound from c");
        assert_eq!(server.event_summaries().len(), 2);

        // Replacing node c with a new key immediately rejects the replaced key
        // and accepts the new key.
        server
            .register(
                key(33),
                registration(Some("c"), Some(ephemeral_secret.as_str()), "host-c"),
                "127.0.0.1:1000".parse().expect("address"),
            )
            .expect("replace c");
        let err = server
            .report_events(
                key(32),
                ReportEventsParams {
                    events: vec![make_inbound(key(31), 8086, now)],
                },
            )
            .expect_err("replaced reporter");
        assert_eq!(err.code, ErrorCode::Unauthorized);
        server
            .report_events(
                key(31),
                ReportEventsParams {
                    events: vec![
                        make_inbound(key(32), 8087, now),
                        make_inbound(key(33), 8088, now),
                    ],
                },
            )
            .expect("post-replace inbound");
        let summaries = server.event_summaries();
        assert_eq!(summaries.len(), 3);
        assert!(summaries.iter().all(|s| s.port != 8087));
        assert!(summaries.iter().any(|s| s.port == 8088));

        // Removing node a immediately rejects a as both reporter and inbound peer.
        let name_a = NodeName::parse("a").expect("name a");
        server.remove_node(&name_a, 0).expect("remove a");
        let err = server
            .report_events(
                key(30),
                ReportEventsParams {
                    events: vec![make_inbound(key(31), 8089, now)],
                },
            )
            .expect_err("removed reporter");
        assert_eq!(err.code, ErrorCode::Unauthorized);
        server
            .report_events(
                key(31),
                ReportEventsParams {
                    events: vec![make_inbound(key(30), 8090, now)],
                },
            )
            .expect("inbound from removed a");
        assert_eq!(server.event_summaries().len(), 3);

        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_map_above_one_frame_is_delivered_in_parts() {
        let (directory, _report) = initialized("map-parts");
        let server = Server::open(&directory).expect("open");
        {
            let mut guard = server.lock();
            for index in 1..=200u8 {
                guard.nodes.push(NodeRecord {
                    id: NodeId::from_slice(&[index; 32]).expect("node id"),
                    name: NodeName::parse(&format!("node-{index:03}")).expect("name"),
                    tags: Vec::new(),
                    ephemeral: false,
                    registered_at: 1,
                    expires_at: None,
                    endpoints: Vec::new(),
                    home_relay: None,
                    // 200 nodes each publishing all 256 ports make one map
                    // larger than a single control frame.
                    services: (1..=256u16)
                        .map(|port| Service::new(latchet_proto::policy::Proto::Tcp, port))
                        .collect(),
                    last_seen: 0,
                    online: true,
                    paused: false,
                    offline_since: None,
                    hostname: "host".to_owned(),
                    os: "linux".to_owned(),
                    arch: "x86_64".to_owned(),
                    version: "0.1.0".to_owned(),
                    join_key_id: None,
                    delegation: None,
                    parent: None,
                    offers: Offers::default(),
                    peer_relay_excluded: false,
                });
            }
            guard.selector_generation = guard.selector_generation.saturating_add(1);
        }
        // A map above one frame is no longer a reason to refuse the policy: the
        // reassembly bound is the limit now, and only the delivery changes.
        let draft = serde_json::json!({
            "rules": [{ "src": ["*"], "dst": ["*"], "ports": ["*"] }],
            "tests": [],
            "endpoints": [],
        })
        .to_string();
        let proposal = server.propose(draft.as_bytes()).expect("propose");
        server
            .apply_proposal(proposal.id, &proposal.policy_sha256, unix_now(), 0)
            .expect("apply");
        let map = server
            .netmap_for([7u8; 32])
            .expect("the map is above one frame but a node can reassemble it");
        let payload = encode_map_event(&map).expect("the event encodes");
        assert!(
            payload.len() > latchet_proto::limits::MAX_CONTROL_FRAME,
            "the fixture map must be larger than one frame: {}",
            payload.len()
        );
        let sharded = push_map(&map).expect("the receiver gets the map in parts");
        assert!(sharded.frames.len() > 1);
        assert!(sharded
            .frames
            .iter()
            .all(|frame| frame.len() <= latchet_proto::limits::MAX_CONTROL_FRAME + 4));
        let mut reassembled = Vec::new();
        for (index, frame) in sharded.frames.iter().enumerate() {
            let mut decoder = latchet_proto::control::FrameDecoder::new();
            decoder.push(frame).expect("frame");
            let bytes = decoder.next_frame().expect("decode").expect("a frame");
            match PushEvent::decode(&bytes).expect("push event") {
                PushEvent::Part(part) => {
                    assert_eq!(usize::from(part.index), index);
                    reassembled.extend_from_slice(&part.bytes().expect("part payload"));
                }
                other => panic!("expected a part, got {other:?}"),
            }
        }
        assert_eq!(reassembled, payload, "parts must concatenate to one event");
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_gateway_map_carries_its_ingress_and_expiry_removes_it() {
        let (directory, _report) = initialized("gateway-map");
        let server = Server::open(&directory).expect("open");
        let gateway = NodeId::from_slice(&[1u8; 32]).expect("gateway id");
        let web = NodeId::from_slice(&[2u8; 32]).expect("web id");
        let record = |id: NodeId, name: &str, tags: &[&str]| NodeRecord {
            id,
            name: NodeName::parse(name).expect("name"),
            tags: tags
                .iter()
                .map(|tag| latchet_proto::identity::Tag::parse(tag).expect("tag"))
                .collect(),
            ephemeral: false,
            registered_at: 1,
            expires_at: None,
            endpoints: Vec::new(),
            home_relay: None,
            services: Vec::new(),
            last_seen: 1,
            online: true,
            paused: false,
            offline_since: None,
            hostname: "host".to_owned(),
            os: "linux".to_owned(),
            arch: "x86_64".to_owned(),
            version: "0.1.0".to_owned(),
            join_key_id: None,
            delegation: None,
            parent: None,
            offers: Offers::default(),
            peer_relay_excluded: false,
        };
        {
            let mut guard = server.lock();
            guard.nodes.push(record(gateway, "gw", &["gateway"]));
            guard.nodes.push(record(web, "web", &[]));
        }

        let expires_at = unix_now() + 2;
        let draft = serde_json::json!({
            "rules": [],
            "tests": [],
            "endpoints": [{
                "name": "web",
                "gateway": "node:gw",
                "listen": "tcp:8443",
                "target": "node:web",
                "port": "tcp:8000",
                "allow_cidrs": ["203.0.113.0/24"],
                "expires_at": latchet_proto::policy::UtcTimestamp::from_unix(expires_at).to_string(),
            }],
        })
        .to_string();
        let proposal = server.propose(draft.as_bytes()).expect("propose");
        server
            .apply_proposal(proposal.id, &proposal.policy_sha256, unix_now(), 0)
            .expect("apply");

        // The gateway receives its compiled ingress; another node receives none.
        let map = server.netmap_for(*gateway.as_bytes()).expect("gateway map");
        assert_eq!(map.endpoints.len(), 1);
        let entry = &map.endpoints[0];
        assert_eq!(entry.name, "web");
        assert_eq!(entry.listen, latchet_proto::policy::PortSpec::tcp(8443));
        assert_eq!(entry.target, web);
        assert_eq!(entry.port, latchet_proto::policy::PortSpec::tcp(8000));
        assert_eq!(entry.expires_at, Some(expires_at));
        let plain = server.netmap_for(*web.as_bytes()).expect("web map");
        assert!(plain.endpoints.is_empty());
        // The only relation the ingress adds is gateway to target port.
        let peer = plain
            .peers
            .iter()
            .find(|peer| peer.key == gateway)
            .expect("the gateway is visible to the target");
        assert_eq!(
            peer.allow_in.as_slice(),
            &[latchet_proto::policy::PortSpec::tcp(8000)]
        );

        // Once the entry expires and the server reaps, the gateway's map no
        // longer asks for the listener.
        std::thread::sleep(std::time::Duration::from_millis(2_200));
        server.reap().expect("reap");
        let map = server.netmap_for(*gateway.as_bytes()).expect("gateway map");
        assert!(map.endpoints.is_empty());
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn the_embedded_relay_is_configured_and_replaced_by_id() {
        let directory = test_directory("relay-config");
        let mut options = InitOptions::new(
            directory.clone(),
            "127.0.0.1:7300".to_owned(),
            "127.0.0.1".to_owned(),
        );
        options.relay = Some("127.0.0.1:7301".to_owned());
        Server::init(&options).expect("init");
        let server = Server::open(&directory).expect("open");
        assert_eq!(server.config().relay.as_deref(), Some("127.0.0.1:7301"));

        let entry = |port: u16, byte: u8| Relay {
            id: RelayId::parse("r1").expect("relay id"),
            key: NodeId::from_slice(&[byte; 32]).expect("relay key"),
            udp: vec![EndpointAddr::parse(&format!("127.0.0.1:{port}")).expect("udp")],
            tcp: vec![EndpointAddr::parse(&format!("127.0.0.1:{port}")).expect("tcp")],
            region: "default".to_owned(),
            shared: false,
        };
        server
            .register_embedded_relay(entry(7301, 1))
            .expect("register");
        // A restart binds fresh ephemeral ports and a fresh key; the entry must
        // be replaced, not duplicated.
        server
            .register_embedded_relay(entry(7302, 2))
            .expect("replace");
        let relays = server.list_relays();
        assert_eq!(relays.len(), 1);
        assert_eq!(relays[0].udp[0].port(), 7302);
        assert_eq!(relays[0].key, NodeId::from_slice(&[2u8; 32]).expect("key"));
        server.save().expect("save");
        drop(server);
        let reopened = Server::open(&directory).expect("reopen");
        assert_eq!(reopened.config().relay.as_deref(), Some("127.0.0.1:7301"));
        assert_eq!(reopened.list_relays().len(), 1);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn an_invalid_relay_address_is_refused_at_init() {
        for address in ["not-an-address", "127.0.0.1", "[::1]", "127.0.0.1:99999"] {
            let directory = test_directory("relay-invalid");
            let mut options = InitOptions::new(
                directory.clone(),
                "127.0.0.1:7300".to_owned(),
                "127.0.0.1".to_owned(),
            );
            options.relay = Some(address.to_owned());
            let error = Server::init(&options).expect_err("invalid relay address");
            assert_eq!(
                error.code,
                ErrorCode::InvalidArgument,
                "{address} must be refused"
            );
            let _ = fs::remove_dir_all(&directory);
        }
    }

    #[test]
    fn an_ipv6_relay_address_is_accepted_at_init() {
        let directory = test_directory("relay-ipv6");
        let mut options = InitOptions::new(
            directory.clone(),
            "[::]:7300".to_owned(),
            "2001:db8::1".to_owned(),
        );
        options.relay = Some("[::]:7301".to_owned());
        // A relay may listen on both families and the control endpoint may be
        // named by an IPv6 literal.
        let report = Server::init(&options).expect("ipv6 init");
        assert!(report.token.contains("latchet1."));
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn the_default_relay_limits_match_the_relay_library() {
        let limits = latchet_relay::RelayLimits::default();
        assert_eq!(
            DEFAULT_RELAY_PACKETS_PER_SECOND,
            limits.session_packets_per_sec
        );
        assert_eq!(DEFAULT_RELAY_BYTES_PER_SECOND, limits.session_bytes_per_sec);
        assert_eq!(
            RelayLimitConfig::default().packets_per_second,
            limits.session_packets_per_sec
        );
        assert_eq!(
            RelayLimitConfig::default().bytes_per_second,
            limits.session_bytes_per_sec
        );
    }

    #[test]
    fn relay_limits_are_stored_and_refused_when_unusable() {
        let directory = test_directory("relay-limits");
        let mut options = InitOptions::new(
            directory.clone(),
            "127.0.0.1:7300".to_owned(),
            "127.0.0.1".to_owned(),
        );
        options.relay = Some("127.0.0.1:7301".to_owned());
        options.relay_limits = RelayLimitConfig {
            packets_per_second: 20_000,
            bytes_per_second: 67_108_864,
        };
        Server::init(&options).expect("init");
        let server = Server::open(&directory).expect("open");
        assert_eq!(
            server.config().relay_limits,
            RelayLimitConfig {
                packets_per_second: 20_000,
                bytes_per_second: 67_108_864
            }
        );
        assert_eq!(
            server.config().relay_limits,
            options.relay_limits,
            "the limits must survive the restart"
        );
        let _ = fs::remove_dir_all(&directory);

        for limits in [
            RelayLimitConfig {
                packets_per_second: 0,
                ..RelayLimitConfig::default()
            },
            RelayLimitConfig {
                bytes_per_second: 0,
                ..RelayLimitConfig::default()
            },
        ] {
            let directory = test_directory("relay-limits-invalid");
            let mut options = InitOptions::new(
                directory.clone(),
                "127.0.0.1:7300".to_owned(),
                "127.0.0.1".to_owned(),
            );
            options.relay = Some("127.0.0.1:7301".to_owned());
            options.relay_limits = limits;
            let error = Server::init(&options).expect_err("unusable limits");
            assert_eq!(error.code, ErrorCode::InvalidArgument);
            let _ = fs::remove_dir_all(&directory);
        }
    }

    // --- restricted delegation -------------------------------------------

    fn tag(text: &str) -> Tag {
        Tag::parse(text).expect("tag")
    }

    fn agent_scope(max_ttl: u64, max_children: u32) -> DelegableScope {
        DelegableScope {
            tags: vec![tag("agent"), tag("sandbox")],
            max_ttl,
            max_children,
            persistent: false,
        }
    }

    fn mint_params(tags: &[&str], ttl: u64, max_uses: u32) -> MintChildKeyParams {
        MintChildKeyParams {
            tags: tags.iter().map(|text| tag(text)).collect(),
            ttl,
            max_uses,
            persistent: false,
        }
    }

    fn delegable_key(
        server: &Server,
        scope: DelegableScope,
        ttl_secs: Option<u64>,
    ) -> latchet_proto::identity::JoinSecret {
        let (_, secret) = server
            .create_join_key(JoinKeyRequest {
                tags: vec![tag("orchestrator")],
                ephemeral: false,
                reusable: true,
                ttl_secs,
                max_uses: None,
                delegable: Some(scope),
            })
            .expect("delegable key");
        secret
    }

    fn register_node(server: &Server, pair: u8, name: &str, secret: &str) -> RegisterResult {
        server
            .register(
                key(pair),
                registration(Some(name), Some(secret), "host"),
                "127.0.0.1:1000".parse().expect("address"),
            )
            .expect("register")
    }

    #[test]
    fn a_delegating_node_mints_a_child_that_cannot_delegate_further() {
        let (directory, report) = initialized("mint");
        let _root_secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open");
        let secret = delegable_key(&server, agent_scope(900, 4), None);
        register_node(&server, 1, "orchestrator", secret.as_str());

        let minted = server
            .mint_child_key(key(1), mint_params(&["agent"], 600, 1))
            .expect("mint");
        assert!(minted.token.starts_with("latchet1."));
        assert!(minted.expires_at.is_some());
        let child_secret = secret_from_token(&minted.token);
        let child = register_node(&server, 2, "child", child_secret.as_str());
        assert_eq!(child.tags, vec![tag("agent")]);
        // The child is ephemeral and its node carries a parent link.
        let state = server.snapshot();
        let child_record = state
            .nodes
            .iter()
            .find(|node| node.name.as_str() == "child")
            .expect("child record");
        assert!(child_record.ephemeral);
        assert_eq!(child_record.parent, Some(NodeId::from_bytes(key(1))));
        assert!(child_record.delegation.is_none());
        let parent_record = state
            .nodes
            .iter()
            .find(|node| node.name.as_str() == "orchestrator")
            .expect("parent record");
        assert!(parent_record.delegation.is_some());

        // A child key cannot be delegated any further.
        let error = server
            .mint_child_key(key(2), mint_params(&["agent"], 60, 1))
            .expect_err("a child may not delegate");
        assert_eq!(error.code, ErrorCode::DelegationDenied);
        let _ = fs::remove_dir_all(&directory);
    }

    fn persistent_child_leaves(server: &Server) -> Vec<latchet_audit::PersistentChildLeaf> {
        server
            .audit
            .lock()
            .unwrap()
            .encoded_leaves()
            .iter()
            .filter_map(|bytes| match latchet_audit::Leaf::decode_kind(bytes) {
                Ok(latchet_audit::LeafKind::PersistentChild(leaf)) => Some(leaf),
                _ => None,
            })
            .collect()
    }

    fn persistent_scope() -> DelegableScope {
        DelegableScope {
            tags: vec![tag("device")],
            max_ttl: 600,
            max_children: 4,
            persistent: true,
        }
    }

    fn persistent_params() -> MintChildKeyParams {
        MintChildKeyParams {
            tags: vec![tag("device")],
            ttl: 600,
            max_uses: 1,
            persistent: true,
        }
    }

    #[test]
    fn a_persistent_child_outlives_its_key_and_reconnects_after_being_offline() {
        let (directory, _report) = initialized("persistent-child");
        let server = Server::open(&directory).expect("open");
        let secret = delegable_key(&server, persistent_scope(), None);
        register_node(&server, 1, "edge", secret.as_str());

        let minted = server
            .mint_child_key(key(1), persistent_params())
            .expect("mint");
        // Neither the child nor its parent has a lifetime of its own.
        assert_eq!(minted.expires_at, None);
        let child_secret = secret_from_token(&minted.token);
        let child = register_node(&server, 2, "sensor", child_secret.as_str());
        assert_eq!(child.tags, vec![tag("device")]);
        assert_eq!(child.expires_at, None);
        let record = server
            .snapshot()
            .nodes
            .into_iter()
            .find(|node| node.name.as_str() == "sensor")
            .expect("child record");
        assert!(!record.ephemeral);
        assert_eq!(record.parent, Some(NodeId::from_bytes(key(1))));
        assert!(record.delegation.is_none());

        // The admission was logged and names the child.
        let leaves = persistent_child_leaves(&server);
        assert_eq!(leaves.len(), 1);
        assert_eq!(leaves[0].event, latchet_audit::ChildEvent::Admitted);
        assert_eq!(leaves[0].parent, key(1));
        assert_eq!(leaves[0].child, key(2));
        assert_eq!(leaves[0].tags_sha256, tags_digest(&[tag("device")]));
        assert_eq!(leaves[0].operator_uid, latchet_audit::NODE_OPERATOR_UID);

        // Offline far past the ephemeral grace and the key's admission window,
        // the child stays, and its key alone brings it back under its name.
        server.offline(key(2));
        let future = unix_now() + latchet_proto::limits::MAX_MINT_TTL_SECS + EPHEMERAL_GRACE_SECS;
        server
            .reap_locked(&mut server.lock(), future)
            .expect("reap");
        let back = server
            .register(
                key(2),
                registration(None, None, "host"),
                "127.0.0.1:1000".parse().expect("address"),
            )
            .expect("reconnect");
        assert_eq!(back.name.as_str(), "sensor");
        assert_eq!(persistent_child_leaves(&server).len(), 1);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn persistent_children_need_a_persistent_scope_and_one_use_per_key() {
        let (directory, _report) = initialized("persistent-scope");
        let server = Server::open(&directory).expect("open");
        let secret = delegable_key(&server, agent_scope(900, 4), None);
        register_node(&server, 1, "orchestrator", secret.as_str());
        let error = server
            .mint_child_key(
                key(1),
                MintChildKeyParams {
                    tags: vec![tag("agent")],
                    ..persistent_params()
                },
            )
            .expect_err("an ephemeral scope");
        assert_eq!(error.code, ErrorCode::DelegationDenied);
        let error = server
            .mint_child_key(
                key(1),
                MintChildKeyParams {
                    tags: vec![tag("agent")],
                    max_uses: 2,
                    ..persistent_params()
                },
            )
            .expect_err("a shared persistent key");
        assert_eq!(error.code, ErrorCode::InvalidParams);
        assert!(persistent_child_leaves(&server).is_empty());

        // The child limit counts persistent children like any other.
        let secret = delegable_key(&server, persistent_scope(), None);
        register_node(&server, 3, "edge", secret.as_str());
        for pair in 10..14u8 {
            let minted = server
                .mint_child_key(key(3), persistent_params())
                .expect("mint");
            let child_secret = secret_from_token(&minted.token);
            register_node(
                &server,
                pair,
                &format!("sensor{pair}"),
                child_secret.as_str(),
            );
        }
        let error = server
            .mint_child_key(key(3), persistent_params())
            .expect_err("above the child limit");
        assert_eq!(error.code, ErrorCode::DelegationLimit);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn removing_a_persistent_child_is_logged_and_keeps_it_out() {
        let (directory, _report) = initialized("persistent-remove");
        let server = Server::open(&directory).expect("open");
        let secret = delegable_key(&server, persistent_scope(), None);
        register_node(&server, 1, "edge", secret.as_str());
        for (pair, name) in [(2u8, "sensor-a"), (3, "sensor-b"), (4, "sensor-c")] {
            let minted = server
                .mint_child_key(key(1), persistent_params())
                .expect("mint");
            let child_secret = secret_from_token(&minted.token);
            register_node(&server, pair, name, child_secret.as_str());
        }

        // One child goes; the parent and its siblings stay.
        server
            .remove_node(&NodeName::parse("sensor-a").expect("name"), 1000)
            .expect("remove");
        let removed: Vec<_> = persistent_child_leaves(&server)
            .into_iter()
            .filter(|leaf| leaf.event == latchet_audit::ChildEvent::Removed)
            .collect();
        assert_eq!(removed.len(), 1);
        assert_eq!(removed[0].child, key(2));
        assert_eq!(removed[0].parent, key(1));
        assert_eq!(removed[0].operator_uid, 1000);
        assert_eq!(server.snapshot().nodes.len(), 3);
        let error = server
            .register(
                key(2),
                registration(None, None, "host"),
                "127.0.0.1:1000".parse().expect("address"),
            )
            .expect_err("a removed child stays out");
        assert_eq!(error.code, ErrorCode::NodeRemoved);

        // Removing the parent takes the remaining children, each logged.
        server
            .remove_node(&NodeName::parse("edge").expect("name"), 1000)
            .expect("remove parent");
        assert!(server.snapshot().nodes.is_empty());
        let removed = persistent_child_leaves(&server)
            .into_iter()
            .filter(|leaf| leaf.event == latchet_audit::ChildEvent::Removed)
            .count();
        assert_eq!(removed, 3);
        let _ = fs::remove_dir_all(&directory);
    }

    /// A gateway, `edge`, with the given persistent children.
    fn gateway_with(name: &str, children: &[(u8, &str)]) -> (PathBuf, Arc<Server>) {
        let (directory, _report) = initialized(name);
        let server = Server::open(&directory).expect("open");
        let secret = delegable_key(&server, persistent_scope(), None);
        register_node(&server, 1, "edge", secret.as_str());
        for (pair, child) in children {
            let secret = child_secret(&server);
            register_node(&server, *pair, child, secret.as_str());
        }
        (directory, server)
    }

    fn child_secret(server: &Server) -> latchet_proto::identity::JoinSecret {
        let minted = server
            .mint_child_key(key(1), persistent_params())
            .expect("mint");
        secret_from_token(&minted.token)
    }

    fn try_register(
        server: &Server,
        pair: u8,
        secret: &str,
    ) -> Result<RegisterResult, ErrorObject> {
        server.register(
            key(pair),
            registration(None, Some(secret), "host"),
            "127.0.0.1:1000".parse().expect("address"),
        )
    }

    fn node_name(text: &str) -> NodeName {
        NodeName::parse(text).expect("name")
    }

    /// Exports the log, verifies it and returns its persistent child events.
    fn verified_child_events(
        server: &Server,
        directory: &Path,
    ) -> Vec<(latchet_audit::ChildEvent, [u8; 32], u32)> {
        let out = directory.join("export");
        server.audit_export(&out).expect("export");
        let read = |name| fs::read(out.join(name)).expect("export file");
        latchet_audit::verify_export(
            &read(latchet_proto::naming::AUDIT_EXPORT_LEAVES_FILE),
            &read(latchet_proto::naming::AUDIT_EXPORT_CHECKPOINT_FILE),
            &server.audit_summary().key,
            None,
        )
        .expect("the export verifies");
        persistent_child_leaves(server)
            .into_iter()
            .map(|leaf| (leaf.event, leaf.child, leaf.operator_uid))
            .collect()
    }

    /// Makes every write of the leaves file fail and returns its content.
    fn break_log(directory: &Path) -> Vec<u8> {
        let leaves = directory.join(latchet_proto::naming::AUDIT_LEAVES_FILE);
        let bytes = fs::read(&leaves).expect("leaves");
        fs::remove_file(&leaves).expect("remove");
        fs::create_dir(&leaves).expect("directory in its place");
        bytes
    }

    fn repair_log(directory: &Path, bytes: &[u8]) {
        let leaves = directory.join(latchet_proto::naming::AUDIT_LEAVES_FILE);
        fs::remove_dir(&leaves).expect("remove directory");
        fs::write(&leaves, bytes).expect("restore leaves");
    }

    #[test]
    fn minting_and_revoking_persistent_child_keys_does_not_grow_the_log() {
        let (directory, server) = gateway_with("persistent-mint-churn", &[]);
        for _ in 0..20 {
            let minted = server
                .mint_child_key(key(1), persistent_params())
                .expect("mint");
            server
                .revoke_child_key(
                    key(1),
                    RevokeChildKeyParams {
                        key_id: minted.key_id.expect("key id"),
                    },
                )
                .expect("revoke");
        }
        assert_eq!(server.audit_summary().leaves, 0);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn an_ephemeral_key_cannot_carry_a_persistent_scope() {
        let (directory, _report) = initialized("ephemeral-persistent");
        let server = Server::open(&directory).expect("open");
        let error = server
            .create_join_key(JoinKeyRequest {
                tags: vec![tag("gateway")],
                ephemeral: true,
                reusable: false,
                ttl_secs: None,
                max_uses: None,
                delegable: Some(persistent_scope()),
            })
            .expect_err("the children would go with the parent");
        assert_eq!(error.code, ErrorCode::InvalidArgument);
        assert!(error.message.contains("ephemeral"), "{}", error.message);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_persistent_child_and_its_entry_are_saved_together() {
        use latchet_audit::{ChildEvent::Admitted, NODE_OPERATOR_UID};
        let (directory, server) = gateway_with("persistent-admission-atomic", &[]);
        let secret = child_secret(&server);

        // Nothing was saved: neither the node nor its entry exists.
        server.fail_next_write.store(true, Ordering::Release);
        try_register(&server, 2, secret.as_str()).expect_err("the state was not saved");
        assert_eq!(server.snapshot().nodes.len(), 1);
        assert_eq!(server.audit_summary().leaves, 0);

        // The state is saved and the log cannot be written: the entry waits in
        // the state file and a restart finishes it, once.
        let leaves = break_log(&directory);
        try_register(&server, 2, secret.as_str()).expect("admitted");
        assert_eq!(server.audit_summary().leaves, 0);
        server
            .audit_export(&directory.join("export"))
            .expect_err("an export must not leave the entry out silently");
        drop(server);
        repair_log(&directory, &leaves);
        for _ in 0..2 {
            // The second start reads a state file that still names the entry
            // although the log holds it, as after a crash between the two.
            let state = fs::read(directory.join(SERVER_STATE_FILE)).expect("state");
            let server = Server::open(&directory).expect("open");
            assert_eq!(
                verified_child_events(&server, &directory),
                [(Admitted, key(2), NODE_OPERATOR_UID)]
            );
            drop(server);
            fs::write(directory.join(SERVER_STATE_FILE), state).expect("old state");
        }
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn removing_a_gateway_works_without_the_log_and_is_logged_as_one_batch() {
        use latchet_audit::ChildEvent::{Admitted, Removed};
        let children = [(2, "sensor-a"), (3, "sensor-b"), (4, "sensor-c")];
        let (directory, server) = gateway_with("persistent-remove-batch", &children);
        let leaves = break_log(&directory);
        let error = server
            .remove_node(&node_name("edge"), 1000)
            .expect_err("the log problem is reported");
        assert_eq!(error.code, ErrorCode::IoError);
        assert!(
            error.message.contains("out of the network"),
            "{}",
            error.message
        );
        assert!(server.snapshot().nodes.is_empty());
        assert_eq!(server.audit_summary().leaves, 3, "no part of the batch");

        // The reaper finishes it once the log can be written again.
        repair_log(&directory, &leaves);
        server.child_log_retry_ms.store(0, Ordering::Relaxed);
        server.reap().expect("reap");
        let events = verified_child_events(&server, &directory);
        assert_eq!(events.len(), 6);
        assert!(events[..3].iter().all(|event| event.0 == Admitted));
        let mut removed: Vec<_> = events[3..].to_vec();
        removed.sort_by_key(|event| event.1);
        let mut expected: Vec<_> = children
            .iter()
            .map(|(pair, _)| (Removed, key(*pair), 1000))
            .collect();
        expected.sort_by_key(|event| event.1);
        assert_eq!(removed, expected);

        // Nothing is written twice, also not by a restart from the state file
        // that was saved before the log was.
        drop(server);
        let server = Server::open(&directory).expect("reopen");
        assert_eq!(verified_child_events(&server, &directory), events);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn children_that_expire_with_their_gateway_are_logged() {
        use latchet_audit::{ChildEvent::Removed, NODE_OPERATOR_UID};
        let (directory, server) =
            gateway_with("persistent-expire", &[(2, "sensor-a"), (3, "sensor-b")]);
        server
            .expire_node(&node_name("sensor-a"), 1000)
            .expect("expire");
        for node in &mut server.lock().nodes {
            node.expires_at = Some(1);
        }
        assert_eq!(server.reap().expect("reap"), 2);
        assert_eq!(
            verified_child_events(&server, &directory)[2..],
            [
                (Removed, key(2), 1000),
                (Removed, key(3), NODE_OPERATOR_UID)
            ]
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_log_that_fills_up_keeps_room_for_removals() {
        let (directory, server) = gateway_with("persistent-room", &[]);
        register_node(&server, 2, "sensor-a", child_secret(&server).as_str());
        // Room for the child's removal and one entry more.
        let entry = 4 + latchet_audit::MAX_LEAF_BYTES;
        server.audit.lock().unwrap().leave_room(2 * entry);

        // Administrator changes stop before the reserved room.
        let tags = |add: &str| server.set_node_tags(&node_name("edge"), &[tag(add)], &[], 1000);
        tags("one").expect("room for one more");
        assert_eq!(tags("two").unwrap_err().code, ErrorCode::ResourceLimit);
        let body = br#"{"rules":[{"src":["*"],"dst":["*"],"ports":["tcp:80"]}],"tests":[],"endpoints":[]}"#;
        let proposal = server.propose(body).expect("propose");
        let before = server.policy_show().1;
        let error = server
            .apply_proposal(proposal.id, &proposal.policy_sha256, unix_now(), 1000)
            .expect_err("no room for the approval");
        assert_eq!(error.code, ErrorCode::ResourceLimit);
        assert_eq!(server.policy_show().1, before);

        server
            .remove_node(&node_name("edge"), 1000)
            .expect("the removal has its room");
        assert_eq!(verified_child_events(&server, &directory).len(), 2);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn persistent_children_leave_half_of_the_log_to_administrators() {
        use latchet_audit::MAX_EXPORT_BYTES;
        let (directory, server) = gateway_with("persistent-half", &[]);
        // Exactly one admission and its removal fit below half.
        let entry = 4 + latchet_audit::MAX_LEAF_BYTES;
        let room = MAX_EXPORT_BYTES - MAX_EXPORT_BYTES / 2 + 2 * entry;
        server.audit.lock().unwrap().leave_room(room);
        register_node(&server, 2, "sensor-a", child_secret(&server).as_str());
        let secret = child_secret(&server);
        let error = try_register(&server, 3, secret.as_str()).expect_err("half is used");
        assert_eq!(error.code, ErrorCode::ResourceLimit);
        assert!(
            error.message.contains("persistent child"),
            "{}",
            error.message
        );
        assert_eq!(server.snapshot().nodes.len(), 2);

        server
            .set_node_tags(&node_name("edge"), &[tag("one")], &[], 1000)
            .expect("tag change");
        let body = br#"{"rules":[{"src":["*"],"dst":["*"],"ports":["tcp:80"]}],"tests":[],"endpoints":[]}"#;
        let proposal = server.propose(body).expect("propose");
        server
            .apply_proposal(proposal.id, &proposal.policy_sha256, unix_now(), 1000)
            .expect("policy apply");
        server
            .remove_node(&node_name("edge"), 1000)
            .expect("removal");
        assert_eq!(verified_child_events(&server, &directory).len(), 2);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn waiting_entries_do_not_rewrite_the_log_on_every_batch_and_pass() {
        let (directory, server) = gateway_with("persistent-retry", &[]);
        let attempts = || server.child_log_attempts.load(Ordering::Relaxed);
        let leaves = break_log(&directory);
        register_node(&server, 2, "sensor-a", child_secret(&server).as_str());
        assert_eq!(attempts(), 1);

        // A batch that adds no entry, and passes within the minute.
        server
            .register(
                key(1),
                registration(None, None, "host"),
                "127.0.0.1:1000".parse().expect("address"),
            )
            .expect("reconnect");
        server.reap().expect("reap");
        server.reap().expect("reap");
        assert_eq!(attempts(), 1);

        register_node(&server, 3, "sensor-b", child_secret(&server).as_str());
        assert_eq!(attempts(), 2);

        // The minute is over: one try, which fails and waits again.
        server.child_log_retry_ms.store(1, Ordering::Relaxed);
        server.reap().expect("reap");
        server.reap().expect("reap");
        assert_eq!(attempts(), 3);

        repair_log(&directory, &leaves);
        server.child_log_retry_ms.store(1, Ordering::Relaxed);
        server.reap().expect("reap");
        server.reap().expect("reap");
        assert_eq!(attempts(), 4);
        assert_eq!(verified_child_events(&server, &directory).len(), 2);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_server_with_a_full_log_starts_and_still_removes_nodes() {
        use latchet_audit::{encode_leaves_file, parse_leaves_file, MAX_EXPORT_BYTES, MAX_LEAVES};
        use latchet_proto::naming::{AUDIT_CHECKPOINT_FILE, AUDIT_KEY_FILE, AUDIT_LEAVES_FILE};
        let (directory, server) =
            gateway_with("persistent-full", &[(2, "sensor-a"), (3, "sensor-b")]);
        let unused = child_secret(&server);
        server.flush().expect("flush");
        drop(server);
        // Fill the file itself up to the limit, reserved room included.
        let path = directory.join(AUDIT_LEAVES_FILE);
        let bytes = fs::read(&path).expect("leaves");
        let mut entries = parse_leaves_file(&bytes, MAX_LEAVES).expect("entries");
        let filler = latchet_audit::NodeTagsLeaf {
            node: key(1),
            before_sha256: [0; 32],
            after_sha256: [0; 32],
            operator_uid: 1000,
            recorded_at: 1,
        }
        .encode();
        let more = (MAX_EXPORT_BYTES - bytes.len()) / (4 + filler.len());
        entries.extend(std::iter::repeat_n(filler, more));
        fs::write(&path, encode_leaves_file(&entries).expect("encode")).expect("full log");

        let server = Server::open(&directory).expect("a full log does not stop the server");
        assert_eq!(server.audit_summary().leaves, entries.len() as u64);
        assert_eq!(verified_child_events(&server, &directory).len(), 2);
        let error = try_register(&server, 4, unused.as_str()).expect_err("no room");
        assert_eq!(error.code, ErrorCode::ResourceLimit);
        let error = server
            .remove_node(&node_name("sensor-a"), 1000)
            .expect_err("the missing entry is reported");
        assert_eq!(error.code, ErrorCode::ResourceLimit);
        assert!(
            error.message.contains("out of the network"),
            "{}",
            error.message
        );
        assert_eq!(server.snapshot().nodes.len(), 2);
        server
            .backup(&directory.join("backup.json"))
            .expect("a full log can be backed up");
        drop(server);

        // It starts again although the entry still waits.
        let server = Server::open(&directory).expect("reopen");
        assert_eq!(server.snapshot().nodes.len(), 2);
        assert_eq!(server.audit_summary().leaves, entries.len() as u64);
        drop(server);

        // The documented way out: a new log takes the waiting entry.
        for name in [AUDIT_KEY_FILE, AUDIT_LEAVES_FILE, AUDIT_CHECKPOINT_FILE] {
            fs::rename(directory.join(name), directory.join(format!("old-{name}"))).expect("move");
        }
        let server = Server::open(&directory).expect("open with a new log");
        let events = verified_child_events(&server, &directory);
        assert_eq!(events, [(latchet_audit::ChildEvent::Removed, key(2), 1000)]);
        register_node(&server, 4, "sensor-c", unused.as_str());
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_minted_key_that_is_not_flushed_is_still_returned() {
        let (directory, _) = initialized("mint-not-flushed");
        let server = Server::open(&directory).expect("open");
        let secret = delegable_key(&server, agent_scope(900, 1), None);
        register_node(&server, 1, "orchestrator", secret.as_str());
        server.fail_next_sync.store(true, Ordering::Release);
        let minted = server
            .mint_child_key(key(1), mint_params(&["agent"], 600, 1))
            .expect("the only child slot must not go to a key nobody has");
        let child_secret = secret_from_token(&minted.token);
        register_node(&server, 2, "child", child_secret.as_str());
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_refused_mint_does_not_copy_the_state() {
        let (directory, report) = initialized("mint-refused");
        let secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open");
        server
            .register(
                key(1),
                registration(None, Some(secret.as_str()), "host"),
                "127.0.0.1:1000".parse().expect("address"),
            )
            .expect("join");
        let copies = server.candidate_clones.load(Ordering::Relaxed);
        let error = server
            .mint_child_key(key(1), mint_params(&["agent"], 60, 1))
            .expect_err("no delegation");
        assert_eq!(error.code, ErrorCode::DelegationDenied);
        assert_eq!(server.candidate_clones.load(Ordering::Relaxed), copies);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_node_without_a_delegable_key_cannot_mint() {
        let (directory, report) = initialized("not-delegable");
        let secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open");
        register_node(&server, 1, "plain", secret.as_str());
        let error = server
            .mint_child_key(key(1), mint_params(&["agent"], 60, 1))
            .expect_err("a plain key may not mint");
        assert_eq!(error.code, ErrorCode::DelegationDenied);
        assert!(error.message.contains("delegate"), "{}", error.message);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn parent_can_revoke_its_own_child_key_and_free_the_slot() {
        let (directory, report) = initialized("revoke-child-key");
        let root_secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open");
        let parent_secret = delegable_key(&server, agent_scope(900, 1), None);
        register_node(&server, 1, "operator", parent_secret.as_str());
        register_node(&server, 2, "other-node", root_secret.as_str());

        let minted = server
            .mint_child_key(key(1), mint_params(&["agent"], 300, 1))
            .expect("mint");
        let key_id = minted.key_id.clone().expect("key_id");
        assert!(key_id.starts_with('k'), "{key_id}");

        // Slot is full (max_children == 1).
        assert_eq!(
            server
                .mint_child_key(key(1), mint_params(&["agent"], 300, 1))
                .expect_err("slot full")
                .code,
            ErrorCode::DelegationLimit
        );

        // Another node cannot revoke a sibling's child key or an admin key.
        for target in [key_id.clone(), "k1".to_owned()] {
            assert_eq!(
                server
                    .revoke_child_key(key(2), RevokeChildKeyParams { key_id: target })
                    .expect_err("non-parent must not revoke")
                    .code,
                ErrorCode::NotFound
            );
        }
        // Parent cannot revoke an admin key (k1) either.
        assert_eq!(
            server
                .revoke_child_key(
                    key(1),
                    RevokeChildKeyParams {
                        key_id: "k1".to_owned(),
                    }
                )
                .expect_err("parent must not revoke admin key")
                .code,
            ErrorCode::NotFound
        );

        // Unknown/unregistered caller is rejected with Unauthorized.
        assert_eq!(
            server
                .revoke_child_key(
                    key(99),
                    RevokeChildKeyParams {
                        key_id: key_id.clone(),
                    }
                )
                .expect_err("unknown caller must be unauthorized")
                .code,
            ErrorCode::Unauthorized
        );

        // Parent revokes its own unused child key.
        server
            .revoke_child_key(
                key(1),
                RevokeChildKeyParams {
                    key_id: key_id.clone(),
                },
            )
            .expect("revoke");
        // Idempotent second revoke succeeds without error.
        server
            .revoke_child_key(key(1), RevokeChildKeyParams { key_id })
            .expect("idempotent revoke");

        // Reopen the server from disk to verify the revocation is persisted.
        drop(server);
        let server = Server::open(&directory).expect("reopen");

        // Revoked child key can no longer admit a node after reopen.
        let child_secret = secret_from_token(&minted.token);
        assert_eq!(
            server
                .register(
                    key(3),
                    registration(Some("svc-a"), Some(child_secret.as_str()), "k8s-svc:a"),
                    "127.0.0.1:1003".parse().unwrap(),
                )
                .expect_err("revoked child key")
                .code,
            ErrorCode::JoinSecretRevoked
        );

        // Slot is now free again for a fresh child key.
        let replacement = server
            .mint_child_key(key(1), mint_params(&["agent"], 300, 1))
            .expect("mint after revoke");
        assert_ne!(replacement.key_id, minted.key_id);

        // Revoking a child key after a child has already joined keeps the live
        // child node intact.
        let repl_secret = secret_from_token(&replacement.token);
        server
            .register(
                key(4),
                registration(Some("svc-b"), Some(repl_secret.as_str()), "k8s-svc:b"),
                "127.0.0.1:1004".parse().unwrap(),
            )
            .expect("register svc-b");
        server
            .revoke_child_key(
                key(1),
                RevokeChildKeyParams {
                    key_id: replacement.key_id.expect("replacement key_id"),
                },
            )
            .expect("revoke used child key");
        assert!(
            server
                .snapshot()
                .nodes
                .iter()
                .any(|node| node.id == NodeId::from_bytes(key(4))),
            "revoking a child key must not remove already-joined live nodes"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[tokio::test]
    async fn handler_revoke_child_key_offloads_blocking_commit() {
        use crate::control::Handler;
        use std::sync::mpsc;

        let (directory, _report) = initialized("revoke-child-key-offload");
        let server = Server::open(&directory).expect("open");
        let parent_secret = delegable_key(&server, agent_scope(900, 1), None);
        register_node(&server, 1, "operator", parent_secret.as_str());

        let minted = server
            .mint_child_key(key(1), mint_params(&["agent"], 300, 1))
            .expect("mint");
        let key_id = minted.key_id.expect("key_id");

        let (acquired_tx, acquired_rx) = mpsc::channel();
        let (release_tx, release_rx) = mpsc::channel();
        let holder_server = Arc::clone(&server);
        let holder = std::thread::spawn(move || {
            let _commit = holder_server.lock_commit_gate();
            acquired_tx.send(()).expect("signal commit_gate held");
            release_rx.recv_timeout(Duration::from_secs(2)).is_ok()
        });
        acquired_rx.recv().expect("commit_gate acquired");

        // On the single-threaded runtime, this task can only run while
        // Handler::revoke_child_key is suspended on spawn_blocking.
        let releaser = tokio::spawn(async move {
            tokio::task::yield_now().await;
            let _ = release_tx.send(());
        });

        let result = Handler::revoke_child_key(
            server.as_ref(),
            key(1),
            RevokeChildKeyParams {
                key_id: key_id.clone(),
            },
        )
        .await;
        releaser.await.expect("releaser task");
        let released_by_sibling = holder.join().expect("holder thread");

        assert!(
            released_by_sibling,
            "Handler::revoke_child_key blocked the Tokio worker thread while waiting on commit_gate"
        );
        assert!(result.is_ok(), "revoke_child_key failed: {result:?}");
        let parsed_id = RevokeChildKeyParams { key_id }.parse_id().expect("id");
        assert!(
            server
                .lock()
                .join_keys
                .iter()
                .any(|record| record.id == parsed_id && record.revoked),
            "child key must be marked revoked"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn revoked_child_keys_count_toward_the_expired_child_key_bound() {
        let (directory, _report) = initialized("child-revoked-bound");
        let server = Server::open(&directory).expect("open");
        let secret = delegable_key(&server, agent_scope(900, 4), None);
        register_node(&server, 1, "orchestrator", secret.as_str());

        let first = server
            .mint_child_key(key(1), mint_params(&["agent"], 600, 1))
            .expect("mint first");
        let first_secret = secret_from_token(&first.token);
        let first_key_id = first.key_id.expect("first key_id");
        server
            .revoke_child_key(
                key(1),
                RevokeChildKeyParams {
                    key_id: first_key_id,
                },
            )
            .expect("revoke first");

        // Keep one live (unrevoked, unexpired) child key to ensure reaping
        // leaves active child keys untouched.
        let live = server
            .mint_child_key(key(1), mint_params(&["agent"], 600, 1))
            .expect("mint live");
        let live_id = RevokeChildKeyParams {
            key_id: live.key_id.expect("live key_id"),
        }
        .parse_id()
        .expect("live id");

        {
            let mut guard = server.lock();
            let template = guard
                .join_keys
                .iter()
                .find(|record| record.parent.is_some() && record.revoked)
                .expect("the revoked child key")
                .clone();
            let base_id = guard
                .join_keys
                .iter()
                .map(|record| record.id)
                .max()
                .unwrap_or(0);
            // Fill the bound with a mix of unexpired revoked child keys and
            // expired child keys so both are counted together.
            let half = MAX_EXPIRED_CHILD_KEYS as u64 / 2;
            for extra in 1..=MAX_EXPIRED_CHILD_KEYS as u64 {
                let mut newer = template.clone();
                newer.id = base_id + extra;
                newer.secret_sha256 = format!("{extra:064x}");
                if extra <= half {
                    newer.revoked = true;
                } else {
                    newer.revoked = false;
                    newer.expires_at = Some(1);
                }
                guard.join_keys.push(newer);
            }
        }

        let register_first = |server: &Server| {
            server
                .register(
                    key(2),
                    registration(None, Some(first_secret.as_str()), "host"),
                    "127.0.0.1:1001".parse().expect("address"),
                )
                .expect_err("revoked")
                .code
        };
        assert_eq!(register_first(&server), ErrorCode::JoinSecretRevoked);

        // One more inactive (revoked or expired) child key than the 256 bound:
        // the oldest revoked key is pruned while the live child key remains.
        server.reap().expect("reap");
        let keys = server.list_join_keys();
        let child_keys: Vec<_> = keys
            .iter()
            .filter(|record| record.parent.is_some())
            .collect();
        assert_eq!(child_keys.len(), MAX_EXPIRED_CHILD_KEYS + 1);
        assert!(
            child_keys.iter().any(|record| record.id == live_id),
            "live child key must not be pruned"
        );
        assert_eq!(register_first(&server), ErrorCode::JoinSecretInvalid);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn delegation_scope_limits_are_enforced() {
        let (directory, report) = initialized("mint-limits");
        let _root_secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open");
        let secret = delegable_key(&server, agent_scope(900, 2), None);
        register_node(&server, 1, "orchestrator", secret.as_str());

        // A tag outside the scope.
        let error = server
            .mint_child_key(key(1), mint_params(&["db"], 60, 1))
            .expect_err("tag outside the scope");
        assert_eq!(error.code, ErrorCode::DelegationTagDenied);
        // An empty and a duplicated tag list fail the parameter validation.
        assert_eq!(
            server
                .mint_child_key(key(1), mint_params(&[], 60, 1))
                .unwrap_err()
                .code,
            ErrorCode::InvalidParams
        );
        // A lifetime above the scope maximum.
        let error = server
            .mint_child_key(key(1), mint_params(&["agent"], 901, 1))
            .expect_err("lifetime above the limit");
        assert_eq!(error.code, ErrorCode::DelegationTtlDenied);
        assert!(error.message.contains("900"), "{}", error.message);
        // One token may not admit more nodes than the child limit.
        let error = server
            .mint_child_key(key(1), mint_params(&["agent"], 60, 3))
            .expect_err("more uses than children");
        assert_eq!(error.code, ErrorCode::DelegationLimit);
        // The child limit counts unused tokens, so two are enough for a scope
        // of two even before either child registered.
        server
            .mint_child_key(key(1), mint_params(&["agent"], 60, 1))
            .expect("first");
        server
            .mint_child_key(key(1), mint_params(&["sandbox"], 60, 1))
            .expect("second");
        let error = server
            .mint_child_key(key(1), mint_params(&["agent"], 60, 1))
            .expect_err("above the child limit");
        assert_eq!(error.code, ErrorCode::DelegationLimit);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn revoking_parent_join_key_cascades_to_child_keys_and_blocks_join() {
        let (directory, _report) = initialized("revoke-parent-key-cascade");
        let server = Server::open(&directory).expect("open");
        let (parent_key_record, parent_secret) = server
            .create_join_key(JoinKeyRequest {
                tags: vec![tag("orchestrator")],
                ephemeral: false,
                reusable: true,
                ttl_secs: None,
                max_uses: None,
                delegable: Some(agent_scope(900, 4)),
            })
            .expect("delegable key");
        let parent_id = NodeId::from_bytes(key(1));
        register_node(&server, 1, "orchestrator", parent_secret.as_str());

        // Mint two child keys and admit one child before revoking the parent's key.
        let used_minted = server
            .mint_child_key(key(1), mint_params(&["agent"], 600, 1))
            .expect("mint used key");
        let used_secret = secret_from_token(&used_minted.token);
        register_node(&server, 2, "existing-child", used_secret.as_str());

        let pre_minted = server
            .mint_child_key(key(1), mint_params(&["agent"], 600, 2))
            .expect("mint unused key");
        let pre_minted_secret = secret_from_token(&pre_minted.token);
        let pre_minted_id =
            JoinKeyRecord::parse_id(pre_minted.key_id.as_deref().expect("child key id"))
                .expect("parse child key id");

        // Revoking the parent's admitting key cascades to its child keys,
        // without disconnecting already admitted parent or child nodes.
        server
            .revoke_join_key(parent_key_record.id)
            .expect("revoke parent key");

        let nodes = server.snapshot().nodes;
        assert!(
            nodes
                .iter()
                .any(|node| node.name.as_str() == "orchestrator"),
            "already admitted parent must remain in the network"
        );
        assert!(
            nodes
                .iter()
                .any(|node| node.name.as_str() == "existing-child"),
            "already admitted child must remain in the network"
        );

        let keys = server.list_join_keys();
        let child_keys: Vec<_> = keys
            .iter()
            .filter(|record| record.parent == Some(parent_id))
            .collect();
        assert!(!child_keys.is_empty());
        assert!(
            child_keys.iter().all(|record| record.revoked),
            "all child keys of the affected parent must be reported as revoked"
        );

        // Attempting to join with the pre-minted child key must fail as revoked.
        let error = server
            .register(
                key(3),
                registration(Some("late-child"), Some(pre_minted_secret.as_str()), "host"),
                "127.0.0.1:1001".parse().expect("address"),
            )
            .expect_err("pre-minted child key must be rejected");
        assert_eq!(error.code, ErrorCode::JoinSecretRevoked);

        // Defense-in-depth: even if the child key record is unrevoked (e.g. from
        // persisted state written before cascading existed), Server::join still
        // rejects it because parent.join_key_id is revoked.
        {
            let mut guard = server.lock();
            let child_record = guard
                .join_keys
                .iter_mut()
                .find(|record| record.id == pre_minted_id)
                .expect("child key record");
            child_record.revoked = false;
        }
        let error = server
            .register(
                key(4),
                registration(
                    Some("bypass-child"),
                    Some(pre_minted_secret.as_str()),
                    "host",
                ),
                "127.0.0.1:1002".parse().expect("address"),
            )
            .expect_err("Server::join must check parent.join_key_id revocation");
        assert_eq!(error.code, ErrorCode::JoinSecretRevoked);

        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn an_expired_child_key_says_it_expired_and_only_so_many_are_kept() {
        let (directory, _report) = initialized("child-expired");
        let server = Server::open(&directory).expect("open");
        let secret = delegable_key(&server, agent_scope(900, 4), None);
        register_node(&server, 1, "orchestrator", secret.as_str());
        let minted = server
            .mint_child_key(key(1), mint_params(&["agent"], 600, 1))
            .expect("mint");
        let child_secret = secret_from_token(&minted.token);
        {
            let mut guard = server.lock();
            let record = guard
                .join_keys
                .iter_mut()
                .find(|record| record.parent.is_some())
                .expect("the child key");
            record.expires_at = Some(1);
            let template = record.clone();
            for extra in 1..=MAX_EXPIRED_CHILD_KEYS as u64 {
                let mut newer = template.clone();
                newer.id = template.id + extra;
                newer.secret_sha256 = format!("{extra:064x}");
                guard.join_keys.push(newer);
            }
        }
        let register = |server: &Server| {
            server
                .register(
                    key(2),
                    registration(None, Some(child_secret.as_str()), "host"),
                    "127.0.0.1:1001".parse().expect("address"),
                )
                .expect_err("expired")
                .code
        };
        assert_eq!(register(&server), ErrorCode::JoinSecretExpired);
        // One more expired key than the bound: the oldest goes.
        server.reap().expect("reap");
        let kept = server
            .list_join_keys()
            .iter()
            .filter(|record| record.parent.is_some())
            .count();
        assert_eq!(kept, MAX_EXPIRED_CHILD_KEYS);
        assert_eq!(register(&server), ErrorCode::JoinSecretInvalid);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn repeated_mint_and_revoke_cycles_bound_child_join_keys_without_touching_operator_keys() {
        let (directory, _report) = initialized("child-churn-bound");
        let server = Server::open(&directory).expect("open");

        // Operator-created keys (even expired or revoked) must be left alone
        // and must not share the MAX_EXPIRED_CHILD_KEYS bound with child keys.
        let (revoked_admin, _) = server
            .create_join_key(JoinKeyRequest {
                tags: vec![tag("web")],
                ephemeral: false,
                reusable: false,
                ttl_secs: None,
                max_uses: None,
                delegable: None,
            })
            .expect("revoked admin key");
        server
            .revoke_join_key(revoked_admin.id)
            .expect("revoke admin key");
        let (expired_admin, _) = server
            .create_join_key(JoinKeyRequest {
                tags: vec![tag("web")],
                ephemeral: false,
                reusable: false,
                ttl_secs: Some(60),
                max_uses: None,
                delegable: None,
            })
            .expect("expired admin key");
        {
            let mut guard = server.lock();
            guard
                .join_keys
                .iter_mut()
                .find(|record| record.id == expired_admin.id)
                .expect("expired admin record")
                .expires_at = Some(1);
        }

        let secret = delegable_key(&server, agent_scope(900, 4), None);
        register_node(&server, 1, "orchestrator", secret.as_str());

        let cycles = MAX_EXPIRED_CHILD_KEYS + 40;
        let mut last_id = 0u64;
        for _ in 0..cycles {
            let minted = server
                .mint_child_key(key(1), mint_params(&["agent"], 600, 1))
                .expect("mint");
            let key_id = minted.key_id.expect("key_id");
            let parsed = RevokeChildKeyParams {
                key_id: key_id.clone(),
            }
            .parse_id()
            .expect("parse id");
            assert!(
                parsed > last_id,
                "join key ids must stay strictly monotonic"
            );
            last_id = parsed;
            server
                .revoke_child_key(key(1), RevokeChildKeyParams { key_id })
                .expect("revoke");
        }

        // Without calling reap(), mint/revoke pruning keeps child keys bounded
        // while preserving all operator-created keys.
        let keys = server.list_join_keys();
        let child_keys = keys.iter().filter(|record| record.parent.is_some()).count();
        assert_eq!(child_keys, MAX_EXPIRED_CHILD_KEYS);
        assert!(
            keys.iter().any(|record| record.id == revoked_admin.id),
            "revoked operator key must not be pruned"
        );
        assert!(
            keys.iter().any(|record| record.id == expired_admin.id),
            "expired operator key must not be pruned"
        );
        assert!(server.lock().next_join_key_id > last_id);

        // reap() also leaves operator keys untouched.
        assert_eq!(server.reap().expect("reap"), 0);
        let keys_after_reap = server.list_join_keys();
        assert!(keys_after_reap.iter().any(|r| r.id == revoked_admin.id));
        assert!(keys_after_reap.iter().any(|r| r.id == expired_admin.id));
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_child_node_expires_no_later_than_its_parent() {
        let (directory, report) = initialized("child-expiry");
        let _root_secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open");
        // The parent's own key lives 60 seconds; the scope would allow 900.
        let secret = delegable_key(&server, agent_scope(900, 4), Some(60));
        let parent = register_node(&server, 1, "orchestrator", secret.as_str());
        let parent_expiry = parent.expires_at.expect("the parent expires");
        let minted = server
            .mint_child_key(key(1), mint_params(&["agent"], 900, 1))
            .expect("mint");
        assert_eq!(minted.expires_at, Some(parent_expiry));
        let child_secret = secret_from_token(&minted.token);
        let child = register_node(&server, 2, "child", child_secret.as_str());
        assert_eq!(child.expires_at, Some(parent_expiry));
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn removing_a_parent_removes_children_and_their_unused_tokens() {
        let (directory, report) = initialized("remove-parent");
        let _root_secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open");
        let secret = delegable_key(&server, agent_scope(900, 4), None);
        register_node(&server, 1, "orchestrator", secret.as_str());
        let mut tokens = Vec::new();
        for pair in 2..=3u8 {
            let minted = server
                .mint_child_key(key(1), mint_params(&["agent"], 600, 1))
                .expect("mint");
            let child_secret = secret_from_token(&minted.token);
            register_node(
                &server,
                pair,
                &format!("child-{pair}"),
                child_secret.as_str(),
            );
            tokens.push(child_secret);
        }
        assert_eq!(server.snapshot().nodes.len(), 3);
        server
            .remove_node(&NodeName::parse("orchestrator").expect("name"), 0)
            .expect("remove");
        let state = server.snapshot();
        assert!(
            state.nodes.is_empty(),
            "the children must be removed with the parent"
        );
        // An unused child token no longer admits a node: the removal revoked it.
        let error = server
            .register(
                key(9),
                registration(Some("late-child"), Some(tokens[0].as_str()), "host"),
                "127.0.0.1:1000".parse().expect("address"),
            )
            .expect_err("the token was revoked with the parent");
        assert_eq!(error.code, ErrorCode::JoinSecretRevoked);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_network_with_several_advertised_hosts_names_them_in_the_token() {
        let directory = test_directory("multi-address");
        let mut options = InitOptions::new(
            directory.clone(),
            "127.0.0.1:7300".to_owned(),
            "control.example.net".to_owned(),
        );
        options.advertise_extra = vec!["backup.example.net".to_owned(), "203.0.113.9".to_owned()];
        let report = Server::init(&options).expect("init");
        let token = latchet_proto::identity::JoinToken::parse(&report.token).expect("token");
        assert_eq!(token.endpoint().to_string(), "control.example.net:7300");
        assert_eq!(
            token
                .additional_endpoints()
                .iter()
                .map(|endpoint| endpoint.to_string())
                .collect::<Vec<_>>(),
            vec!["backup.example.net:7300", "203.0.113.9:7300"],
            "the token names the other advertised hosts, in order"
        );
        // The configuration keeps them, so a restart and every later token see
        // the same addresses.
        let server = Server::open(&directory).expect("open");
        assert_eq!(
            server.config().advertise_extra,
            vec!["backup.example.net".to_owned(), "203.0.113.9".to_owned()]
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_network_names_at_most_five_control_endpoints_and_each_once() {
        let directory = test_directory("multi-address-duplicate");
        let mut options = InitOptions::new(
            directory.clone(),
            "127.0.0.1:7300".to_owned(),
            "control.example.net".to_owned(),
        );
        options.advertise_extra = vec!["control.example.net".to_owned()];
        let error = Server::init(&options).expect_err("a repeated address is refused");
        assert_eq!(error.code, ErrorCode::InvalidArgument);
        let _ = fs::remove_dir_all(&directory);

        let directory = test_directory("multi-address-too-many");
        let mut options = InitOptions::new(
            directory.clone(),
            "127.0.0.1:7300".to_owned(),
            "control.example.net".to_owned(),
        );
        options.advertise_extra = (0..=MAX_JOIN_TOKEN_ENDPOINTS)
            .map(|index| format!("host{index}.example.net"))
            .collect();
        let error = Server::init(&options).expect_err("too many addresses are refused");
        assert_eq!(error.code, ErrorCode::InvalidArgument);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_minted_child_token_names_the_other_control_addresses() {
        let directory = test_directory("multi-address-mint");
        let mut options = InitOptions::new(
            directory.clone(),
            "127.0.0.1:7300".to_owned(),
            "control.example.net".to_owned(),
        );
        options.advertise_extra = vec!["backup.example.net".to_owned()];
        let report = Server::init(&options).expect("init");
        let _root_secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open");
        let secret = delegable_key(&server, agent_scope(900, 4), None);
        register_node(&server, 1, "orchestrator", secret.as_str());
        let minted = server
            .mint_child_key(key(1), mint_params(&["agent"], 600, 1))
            .expect("mint");
        let token = latchet_proto::identity::JoinToken::parse(&minted.token).expect("child token");
        assert_eq!(
            token
                .additional_endpoints()
                .iter()
                .map(|endpoint| endpoint.to_string())
                .collect::<Vec<_>>(),
            vec!["backup.example.net:7300"],
            "a child token reaches the network through the same addresses"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_server_can_be_initialized_without_an_embedded_relay() {
        let directory = test_directory("relay-disabled");
        let options = InitOptions::new(
            directory.clone(),
            "127.0.0.1:7300".to_owned(),
            "127.0.0.1".to_owned(),
        );
        assert_eq!(options.relay, None);
        Server::init(&options).expect("init");
        let server = Server::open(&directory).expect("open");
        assert_eq!(server.config().relay, None);
        assert_eq!(
            server.config().relay_limits,
            RelayLimitConfig::default(),
            "the limits keep their defaults even without a relay"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    // --- server key rotation ---------------------------------------------

    #[test]
    fn a_rotation_needs_the_configured_lead_and_is_announced_only_to_capable_nodes() {
        let directory = test_directory("rotation-announce");
        let mut options = InitOptions::new(
            directory.clone(),
            "127.0.0.1:7300".to_owned(),
            "127.0.0.1".to_owned(),
        );
        // The lab sets a short lead; the validation is the same one production
        // uses, measured against the configured value.
        options.rotation_lead_secs = 60;
        let report = Server::init(&options).expect("init");
        let secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open");
        let address = "127.0.0.1:1000".parse().expect("address");
        server
            .register(
                key(1),
                registration(Some("first"), Some(secret.as_str()), "host"),
                address,
            )
            .expect("register first");
        server
            .register(
                key(2),
                registration(Some("second"), Some(secret.as_str()), "host"),
                address,
            )
            .expect("register second");

        // A switch time closer than the configured lead is refused.
        let now = unix_now();
        let error = server
            .rotate_server_key(now + 10)
            .expect_err("a switch time inside the lead is refused");
        assert_eq!(error.code, ErrorCode::InvalidArgument);
        // The configured lead is enough.
        let result = server.rotate_server_key(now + 61).expect("rotation");
        let next = NodeId::from_hex(result["next_server_key"].as_str().expect("next key"))
            .expect("hex key");
        assert_eq!(result["switch_at"], now + 61);
        // A second rotation needs a fresh data directory.
        let error = server
            .rotate_server_key(now + 7200)
            .expect_err("a second rotation is refused");
        assert_eq!(error.code, ErrorCode::InvalidArgument);

        // Every node receives the announcement.
        let first_map = server.netmap_for(key(1)).expect("first map");
        let announcement = first_map
            .server_key_next
            .expect("the node must receive the announcement");
        assert_eq!(announcement.key, next);
        assert_eq!(announcement.at, now + 61);
        // It is signed by the current key the nodes pin.
        let current = NodeId::from_hex(result["current_server_key"].as_str().expect("current key"))
            .expect("hex key");
        let signature = announcement.signature_bytes().expect("signature");
        let input = latchet_proto::netmap::ServerKeyNext::signing_input(next, now + 61);
        ring::signature::UnparsedPublicKey::new(&ring::signature::ED25519, current.as_bytes())
            .verify(&input, &signature)
            .expect("the current server key signs the announcement");
        assert_eq!(
            server
                .netmap_for(key(2))
                .expect("second map")
                .server_key_next,
            Some(announcement)
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn the_relay_trust_list_follows_the_switch() {
        let (directory, _report) = initialized("rotation-relay");
        let server = Server::open(&directory).expect("open");
        let now = unix_now();
        let before = server.keys().relay_keys(now);
        assert_eq!(before.len(), 1);
        let result = server.rotate_server_key(now + 3601).expect("rotation");
        let next =
            NodeId::from_hex(result["next_server_key"].as_str().expect("next")).expect("hex");
        let current = server.keys().node_id(now);
        assert_eq!(server.keys().relay_keys(now), vec![current, next]);
        // At and shortly after the switch the previous key stays trusted.
        assert_eq!(server.keys().relay_keys(now + 3601), vec![next, current]);
        // Seven days later it is dropped.
        let after = now + 3601 + crate::keys::OLD_KEY_TRUST_SECS;
        assert_eq!(server.keys().relay_keys(after), vec![next]);
        let _ = fs::remove_dir_all(&directory);
    }

    // --- network lock -----------------------------------------------------

    fn locked_initialized(name: &str) -> (PathBuf, InitReport, PathBuf) {
        let directory = test_directory(name);
        // The operator's key file lives outside the data directory, as the real
        // deployment requires.
        let key_file = directory.with_file_name(format!(
            "{}.network.key",
            directory
                .file_name()
                .map(|name| name.to_string_lossy().into_owned())
                .unwrap_or_default()
        ));
        let mut options = InitOptions::new(
            directory.clone(),
            "127.0.0.1:7300".to_owned(),
            "127.0.0.1".to_owned(),
        );
        options.lock = true;
        options.network_key_out = Some(key_file.clone());
        let report = Server::init(&options).expect("locked init");
        (directory, report, key_file)
    }

    fn cleanup_locked(directory: &Path, key_file: &Path) {
        let _ = fs::remove_dir_all(directory);
        let _ = fs::remove_file(key_file);
        let _ = fs::remove_file(crate::lock::proof_path(key_file));
    }

    fn signed_member_named(
        admission_key: &[u8],
        node: NodeId,
        grant: &latchet_proto::lock::Grant,
        name: &str,
    ) -> Vec<u8> {
        use ring::signature::Ed25519KeyPair;
        let pair = Ed25519KeyPair::from_pkcs8(admission_key).expect("admission");
        let declaration = latchet_proto::lock::MemberDeclaration {
            node_key: node,
            grant_id: grant.id,
            name: NodeName::parse(name).expect("name"),
            issued_at: unix_now(),
            member_until: None,
        };
        let signature = pair.sign(&declaration.sign_bytes());
        let mut bytes = [0u8; latchet_proto::lock::SIGNATURE_LEN];
        bytes.copy_from_slice(signature.as_ref());
        declaration.encode_signed(&bytes)
    }

    fn proof_for(
        material: &latchet_proto::identity::LockMaterial,
        node: NodeId,
    ) -> latchet_proto::control::RegisterLock {
        proof_for_named(material, node, "api")
    }

    fn proof_for_named(
        material: &latchet_proto::identity::LockMaterial,
        node: NodeId,
        name: &str,
    ) -> latchet_proto::control::RegisterLock {
        latchet_proto::control::RegisterLock::new(
            &material.grant.encode_signed(&material.grant_signature),
            &signed_member_named(&material.admission_key, node, &material.grant, name),
        )
    }

    fn locked_registration_named(
        name: &str,
        secret: Option<&str>,
        proof: Option<latchet_proto::control::RegisterLock>,
    ) -> RegisterParams {
        RegisterParams {
            lock: proof,
            ..registration(Some(name), secret, "host-a")
        }
    }

    fn locked_registration(
        secret: Option<&str>,
        proof: Option<latchet_proto::control::RegisterLock>,
    ) -> RegisterParams {
        RegisterParams {
            ephemeral: None,
            protocol: latchet_proto::naming::PROTOCOL_VERSION,
            lock: proof,
            ..registration(Some("api"), secret, "host-a")
        }
    }

    #[test]
    fn init_lock_writes_the_key_outside_and_keeps_only_the_public_half() {
        let (directory, report, key_file) = locked_initialized("lock-init");
        // The private half exists in the operator's file only.
        let key_bytes = fs::read(&key_file).expect("key file");
        assert!(key_bytes.len() >= 48);
        for entry in fs::read_dir(&directory).expect("read dir") {
            let entry = entry.expect("entry");
            if entry.path() == key_file {
                continue;
            }
            if let Ok(bytes) = fs::read(entry.path()) {
                // The PKCS#8 document's first 48 bytes must not appear in the
                // data directory.
                assert!(
                    !bytes.windows(48).any(|window| window == &key_bytes[..48]),
                    "the network key leaked into {}",
                    entry.path().display()
                );
            }
        }
        // The printed token carries the lock material and the signed grant.
        let token = latchet_proto::identity::JoinToken::parse(&report.token).expect("token");
        let material = token.lock().expect("locked token");
        assert!(latchet_proto::lock::verify_grant(
            &material.grant,
            &material.grant_signature,
            &material.network_key,
            crate::lock::verify
        ));
        use ring::signature::KeyPair;
        let pair = ring::signature::Ed25519KeyPair::from_pkcs8(&material.admission_key)
            .expect("admission key");
        let mut public = [0u8; 32];
        public.copy_from_slice(pair.public_key().as_ref());
        assert_eq!(NodeId::from_bytes(public), material.grant.grant_pub);
        // The starting policy is version 1, so the first grant is issued at it
        // and a node joining with it accepts no older signed policy.
        assert_eq!(material.grant.policy_version, 1);

        let server = Server::open(&directory).expect("open");
        let state = server.snapshot();
        let lock = state.lock.expect("locked state");
        assert_eq!(lock.policy_version().expect("version"), 1);
        assert!(lock.verified_policy().is_ok());
        cleanup_locked(&directory, &key_file);
    }

    #[test]
    fn a_locked_network_admits_only_verified_chains() {
        let (directory, _report, key_file) = locked_initialized("lock-admit");
        let server = Server::open(&directory).expect("open");
        let new_grant = crate::lock::new_grant(
            &key_file,
            vec![Tag::parse("svc").expect("tag")],
            false,
            None,
            1,
            1,
            None,
        )
        .expect("grant");
        let signed_grant =
            latchet_proto::b64::encode(&new_grant.grant.encode_signed(&new_grant.grant_signature));
        let (record, secret) = server
            .create_locked_join_key(
                JoinKeyRequest {
                    tags: Vec::new(),
                    ephemeral: false,
                    reusable: false,
                    ttl_secs: None,
                    max_uses: None,
                    delegable: None,
                },
                signed_grant.clone(),
            )
            .expect("locked key");
        assert_eq!(record.lock_grant.as_deref(), Some(signed_grant.as_str()));

        let material = latchet_proto::identity::LockMaterial {
            network_key: server.snapshot().lock.expect("lock").network_key,
            grant: new_grant.grant,
            grant_signature: new_grant.grant_signature,
            admission_key: new_grant.admission_key,
        };
        let node = NodeId::from_bytes(key(1));
        let proof = proof_for(&material, node);
        // A node without a proof chain is refused.
        let missing = server.register(
            key(1),
            locked_registration(Some(secret.as_str()), None),
            "127.0.0.1:1000".parse().expect("address"),
        );
        assert_eq!(
            missing.expect_err("no proof").code,
            ErrorCode::JoinSecretInvalid
        );
        // A proof that names another node key is refused.
        let wrong = server.register(
            key(2),
            locked_registration(Some(secret.as_str()), Some(proof.clone())),
            "127.0.0.1:1001".parse().expect("address"),
        );
        assert_eq!(
            wrong.expect_err("other node").code,
            ErrorCode::JoinSecretInvalid
        );
        // The matching proof is admitted, with the grant's tags.
        let result = server
            .register(
                key(1),
                locked_registration(Some(secret.as_str()), Some(proof)),
                "127.0.0.1:1000".parse().expect("address"),
            )
            .expect("register");
        assert_eq!(result.tags, vec![Tag::parse("svc").expect("tag")]);
        let snapshot = server.snapshot();
        assert_eq!(snapshot.lock.expect("lock").members.len(), 1);
        // The map carries the signed policy.
        let map = server.netmap_for(key(1)).expect("map");
        assert!(map.lock_policy.is_some());
        // A refresh without a token re-verifies the stored chain.
        server
            .register(
                key(1),
                locked_registration(None, None),
                "127.0.0.1:1000".parse().expect("address"),
            )
            .expect("refresh");
        // Removing the node revokes its chain for the next admission, even with
        // a fresh join key for the same grant.
        server
            .remove_node(&NodeName::parse("api").expect("name"), 0)
            .expect("remove");
        let (_, second_secret) = server
            .create_locked_join_key(
                JoinKeyRequest {
                    tags: Vec::new(),
                    ephemeral: false,
                    reusable: false,
                    ttl_secs: None,
                    max_uses: None,
                    delegable: None,
                },
                latchet_proto::b64::encode(
                    &material.grant.encode_signed(&material.grant_signature),
                ),
            )
            .expect("second key");
        let rejoin = server.register(
            key(1),
            locked_registration(
                Some(second_secret.as_str()),
                Some(proof_for(&material, node)),
            ),
            "127.0.0.1:1000".parse().expect("address"),
        );
        assert_eq!(
            rejoin.expect_err("revoked node").code,
            ErrorCode::JoinSecretInvalid
        );
        cleanup_locked(&directory, &key_file);
    }

    #[test]
    fn a_locked_network_only_applies_signed_policies() {
        let (directory, _report, key_file) = locked_initialized("lock-policy");
        let server = Server::open(&directory).expect("open");
        let proposal = server
            .propose(server.snapshot().policy_json.as_bytes())
            .expect("proposal");
        // Unsigned apply is refused.
        let unsigned = server.apply_proposal(proposal.id, &proposal.policy_sha256, unix_now(), 0);
        assert!(unsigned.is_err());
        // The material names the exact bytes and the next version.
        let material = server
            .locked_policy_material(proposal.id)
            .expect("material");
        assert_eq!(material.next_version, 2);
        let mut signed = latchet_proto::lock::SignedPolicy {
            version: 1,
            policy_bytes: material.policy_json.into_bytes(),
            revoked_grants: material.revoked_grants,
            revoked_nodes: material.revoked_nodes,
            not_after: None,
            revoked_before: 0,
        };
        let signature = crate::lock::sign_policy(&key_file, &signed).expect("sign");
        let encoded = crate::lock::encode_signed_policy(&signed, &signature).expect("encode");
        let unchanged = server
            .apply_signed_proposal(proposal.id, encoded, unix_now(), 0)
            .expect_err("the active version cannot apply again");
        assert_eq!(unchanged.code, ErrorCode::InvalidArgument);

        let now = unix_now();
        signed.version = 3;
        signed.not_after = Some(now);
        let signature = crate::lock::sign_policy(&key_file, &signed).expect("sign expired");
        let encoded = crate::lock::encode_signed_policy(&signed, &signature).expect("encode");
        let expired = server
            .apply_signed_proposal(proposal.id, encoded, now, 0)
            .expect_err("expired policy");
        assert_eq!(expired.code, ErrorCode::InvalidArgument);
        signed.not_after = None;
        signed.revoked_before = now;
        let signature = crate::lock::sign_policy(&key_file, &signed).expect("sign");
        let encoded = crate::lock::encode_signed_policy(&signed, &signature).expect("encode");
        server
            .apply_signed_proposal(proposal.id, encoded, unix_now(), 0)
            .expect("apply with a version gap");
        assert_eq!(
            server
                .lock_state()
                .expect("lock")
                .policy_version()
                .expect("version"),
            3
        );
        // Minting and child-key revocation are not offered by a locked network.
        let minted = server.mint_child_key(
            key(1),
            latchet_proto::control::MintChildKeyParams {
                tags: vec![Tag::parse("svc").expect("tag")],
                ttl: 60,
                max_uses: 1,
                persistent: false,
            },
        );
        assert_eq!(minted.expect_err("mint").code, ErrorCode::Unsupported);
        let minted = server.mint_child_key(
            key(1),
            latchet_proto::control::MintChildKeyParams {
                tags: vec![Tag::parse("svc").expect("tag")],
                ttl: 60,
                max_uses: 1,
                persistent: true,
            },
        );
        assert_eq!(minted.expect_err("mint").code, ErrorCode::Unsupported);
        let revoked = server.revoke_child_key(
            key(1),
            RevokeChildKeyParams {
                key_id: "k1".to_owned(),
            },
        );
        assert_eq!(revoked.expect_err("revoke").code, ErrorCode::Unsupported);
        cleanup_locked(&directory, &key_file);
    }

    /// Compiles the server has performed, for the tests that bound the work a
    /// map pull or a registration burst may cause.
    fn compiles(server: &Server) -> u64 {
        server
            .compile_count
            .load(std::sync::atomic::Ordering::Relaxed)
    }

    #[test]
    fn map_pulls_reuse_the_compiled_policy() {
        let (directory, report) = initialized("compile-reuse");
        let secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open");
        for index in 1..=8u8 {
            let name = format!("node-{index}");
            server
                .register(
                    key(index),
                    registration(Some(name.as_str()), Some(secret.as_str()), "host"),
                    "127.0.0.1:1000".parse().expect("address"),
                )
                .expect("register");
        }
        let before = compiles(&server);
        for _ in 0..20 {
            for index in 1..=8u8 {
                server.netmap_for(key(index)).expect("map");
            }
        }
        // The first pull compiles the policy; the other hundred and fifty-nine
        // reuse it, because nothing the compile depends on moved.
        assert_eq!(compiles(&server) - before, 1);
    }

    #[test]
    fn one_node_map_generation_at_scale_stays_quick() {
        // With a scoped policy, each map fits in a control frame at five
        // thousand nodes. The default policy yields a full mesh, so use two
        // thousand nodes to stay within the same frame size limit.
        let shapes = [(5000usize, false), (2000, true)];
        for &(total, permissive) in &shapes {
            let (directory, report) = initialized("map-scale");
            let secret = secret_from_token(&report.token);
            let server = Server::open(&directory).expect("open");
            if !permissive {
                // A scoped policy over tags only, applied while the network is
                // still empty so the proposal's diff against the starter
                // document removes nothing: a network of this size is segmented
                // this way, and no map grows past the frame.
                let document = serde_json::json!({
                    "rules": [
                        {"src": ["tag:probe"], "dst": ["tag:mesh"], "ports": ["tcp:8000"]},
                        {"src": ["tag:mesh"], "dst": ["tag:probe"], "ports": ["tcp:8000"]}
                    ],
                    "tests": [],
                    "endpoints": []
                })
                .to_string();
                apply_test_policy(&server, &document);
            }
            register_fixture_batch(
                &server,
                (1..=total as u32).map(|index| {
                    let name = if index == 1 {
                        "probe".to_owned()
                    } else {
                        format!("node-{index:04}")
                    };
                    let mut key = [0u8; 32];
                    key[..4].copy_from_slice(&index.to_le_bytes());
                    Registration {
                        key,
                        params: registration(Some(&name), Some(secret.as_str()), "host"),
                    }
                }),
            );
            let mut probe = [0u8; 32];
            probe[..4].copy_from_slice(&1u32.to_le_bytes());
            let mut durations = Vec::with_capacity(100);
            for _ in 0..100 {
                let started = Instant::now();
                let map = server.netmap_for(probe).expect("map");
                durations.push(started.elapsed());
                let _ = map;
            }
            durations.sort();
            let p99 = durations[durations.len() - 1];
            eprintln!(
                "perf: {total}-node map generation p99 {:.3} ms (median {:.3} ms)",
                p99.as_secs_f64() * 1000.0,
                durations[durations.len() / 2].as_secs_f64() * 1000.0,
            );
            assert!(
                p99 < Duration::from_millis(500),
                "one node's map at {total} nodes took {p99:?}"
            );
            let _ = fs::remove_dir_all(&directory);
        }
    }
    #[test]
    fn runtime_changes_reuse_the_compiled_policy() {
        let (directory, report) = initialized("compile-runtime");
        let secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open");
        for index in 1..=3u8 {
            let name = format!("node-{index}");
            server
                .register(
                    key(index),
                    registration(Some(name.as_str()), Some(secret.as_str()), "host"),
                    "127.0.0.1:1000".parse().expect("address"),
                )
                .expect("register");
        }
        server.netmap_for(key(1)).expect("map");
        let before = compiles(&server);
        server
            .set_services(
                key(1),
                &SetServicesParams {
                    services: vec![Service {
                        proto: latchet_proto::policy::Proto::Tcp,
                        port: 8080,
                        available: None,
                    }],
                    offers: Default::default(),
                },
            )
            .expect("services");
        server
            .set_endpoints(
                key(1),
                &SetEndpointsParams {
                    candidates: Vec::new(),
                    home_relay: None,
                },
            )
            .expect("endpoints");
        for index in 1..=3u8 {
            server.netmap_for(key(index)).expect("map");
        }
        // Endpoints, services and liveness are not inputs of the compile.
        assert_eq!(compiles(&server), before);
        // A refresh that changes no selector is not one either.
        server
            .register(
                key(1),
                registration(Some("node-1"), None, "host"),
                "127.0.0.1:1000".parse().expect("address"),
            )
            .expect("refresh");
        server.netmap_for(key(1)).expect("map");
        assert_eq!(compiles(&server), before);
    }

    #[test]
    fn an_applied_policy_is_compiled_at_once() {
        let (directory, report) = initialized("compile-policy");
        let secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open");
        for index in 1..=3u8 {
            let name = format!("node-{index}");
            server
                .register(
                    key(index),
                    registration(Some(name.as_str()), Some(secret.as_str()), "host"),
                    "127.0.0.1:1000".parse().expect("address"),
                )
                .expect("register");
        }
        server.netmap_for(key(1)).expect("map");
        let old_compile = server.compiled().expect("old compile");
        let draft = serde_json::json!({
            "rules": [{ "src": ["*"], "dst": ["*"], "ports": ["tcp:443"] }],
            "tests": [],
            "endpoints": [],
        })
        .to_string();
        let proposal = server.propose(draft.as_bytes()).expect("propose");
        server
            .apply_proposal(proposal.id, &proposal.policy_sha256, unix_now(), 0)
            .expect("apply");
        assert!(server.build_netmap_snapshot(old_compile).is_none());
        let before = compiles(&server);
        let map = server.netmap_for(key(2)).expect("map");
        // The replaced document must not be served from the cache, not even
        // inside the spacing that defers a compile caused by a node joining.
        assert_eq!(compiles(&server), before + 1);
        // And the map carries the new policy, not the permissive one it had.
        let peer = map
            .peers
            .iter()
            .find(|peer| peer.name.as_str() == "node-1")
            .expect("peer");
        let expected = latchet_proto::policy::AllowList::canonicalise(vec![
            latchet_proto::policy::PortSpec::tcp(443),
        ]);
        assert_eq!(peer.allow_in, expected);
    }

    #[test]
    fn a_locked_network_uses_the_signed_name_and_never_suffixes_it() {
        let (directory, _report, key_file) = locked_initialized("lock-signed-name");
        let server = Server::open(&directory).expect("open");
        let new_grant = crate::lock::new_grant(
            &key_file,
            vec![Tag::parse("svc").expect("tag")],
            false,
            None,
            1,
            1,
            None,
        )
        .expect("grant");
        let signed_grant =
            latchet_proto::b64::encode(&new_grant.grant.encode_signed(&new_grant.grant_signature));
        let (_record, secret) = server
            .create_locked_join_key(
                JoinKeyRequest {
                    tags: Vec::new(),
                    ephemeral: false,
                    reusable: true,
                    ttl_secs: None,
                    max_uses: None,
                    delegable: None,
                },
                signed_grant,
            )
            .expect("key");
        let material = latchet_proto::identity::LockMaterial {
            network_key: server.snapshot().lock.expect("lock").network_key,
            grant: new_grant.grant,
            grant_signature: new_grant.grant_signature,
            admission_key: new_grant.admission_key,
        };
        // The declaration signs "db"; the request asks for "api". A locked
        // network never substitutes a name, so this is name_taken.
        let mismatch = server.register(
            key(1),
            locked_registration_named(
                "api",
                Some(secret.as_str()),
                Some(proof_for_named(&material, NodeId::from_bytes(key(1)), "db")),
            ),
            "127.0.0.1:1000".parse().expect("address"),
        );
        assert_eq!(
            mismatch.expect_err("a rename must be refused").code,
            ErrorCode::NameTaken
        );
        // With the signed name in the request the node is admitted under it.
        let result = server
            .register(
                key(1),
                locked_registration_named(
                    "db",
                    Some(secret.as_str()),
                    Some(proof_for_named(&material, NodeId::from_bytes(key(1)), "db")),
                ),
                "127.0.0.1:1000".parse().expect("address"),
            )
            .expect("register");
        assert_eq!(result.name.as_str(), "db");
        let snapshot = server.snapshot();
        assert_eq!(snapshot.nodes.len(), 1);
        assert_eq!(snapshot.nodes[0].name.as_str(), "db");
        cleanup_locked(&directory, &key_file);
    }

    #[test]
    fn proxy_discovery_names_cannot_be_registered() {
        let used = BTreeSet::new();
        for name in ["wpad", "isatap"] {
            let requested = NodeName::parse(name).expect("name");
            let error = assign_name(Some(&requested), "host", &used)
                .expect_err("a reserved name is refused");
            assert_eq!(error.code, ErrorCode::InvalidName);
            assert!(!error.hint.is_empty());
        }
        // A machine that happens to be called wpad gets another name.
        let assigned = assign_name(None, "WPAD.corp.example", &used).expect("numbered");
        assert_eq!(assigned.as_str(), "wpad-2");
    }

    #[test]
    fn a_service_named_wpad_is_refused_and_a_host_named_wpad_is_numbered() {
        let (directory, report) = initialized("reserved-wpad");
        let server = Server::open(&directory).expect("open");
        let secret = secret_from_token(&report.token);
        let addr = || "127.0.0.1:1000".parse().expect("address");
        let refused = server
            .register(
                key(2),
                registration(Some("isatap"), Some(secret.as_str()), "host"),
                addr(),
            )
            .expect_err("an explicit reserved name is refused");
        assert_eq!(refused.code, ErrorCode::InvalidName);
        assert!(!refused.hint.is_empty());
        let node = server
            .register(
                key(1),
                registration(None, Some(secret.as_str()), "WPAD.corp"),
                addr(),
            )
            .expect("a host called wpad still joins");
        assert_eq!(node.name.as_str(), "wpad-2");
        let suffix = server.snapshot().network.suffix.clone();
        let service = format!("wpad.{suffix}");
        let error = server
            .name_add(&service, std::slice::from_ref(&node.name), &[])
            .expect_err("a reserved service name is refused");
        assert_eq!(error.code, ErrorCode::InvalidName);
        assert!(!error.hint.is_empty());
    }

    #[test]
    fn a_locked_network_refuses_a_second_node_with_the_same_signed_name() {
        let (directory, _report, key_file) = locked_initialized("lock-name-conflict");
        let server = Server::open(&directory).expect("open");
        let mut keys = Vec::new();
        for _ in 0..2 {
            let new_grant = crate::lock::new_grant(
                &key_file,
                vec![Tag::parse("svc").expect("tag")],
                false,
                None,
                1,
                1,
                None,
            )
            .expect("grant");
            let signed_grant = latchet_proto::b64::encode(
                &new_grant.grant.encode_signed(&new_grant.grant_signature),
            );
            let (_record, secret) = server
                .create_locked_join_key(
                    JoinKeyRequest {
                        tags: Vec::new(),
                        ephemeral: false,
                        reusable: false,
                        ttl_secs: None,
                        max_uses: None,
                        delegable: None,
                    },
                    signed_grant,
                )
                .expect("key");
            let material = latchet_proto::identity::LockMaterial {
                network_key: server.snapshot().lock.expect("lock").network_key,
                grant: new_grant.grant,
                grant_signature: new_grant.grant_signature,
                admission_key: new_grant.admission_key,
            };
            keys.push((secret, material));
        }
        let first = &keys[0];
        server
            .register(
                key(1),
                locked_registration_named(
                    "api",
                    Some(first.0.as_str()),
                    Some(proof_for_named(&first.1, NodeId::from_bytes(key(1)), "api")),
                ),
                "127.0.0.1:1000".parse().expect("address"),
            )
            .expect("first node");
        // A different node key, a valid grant, the same signed name: the locked
        // network refuses instead of appending a suffix.
        let second = &keys[1];
        let error = server
            .register(
                key(2),
                locked_registration_named(
                    "api",
                    Some(second.0.as_str()),
                    Some(proof_for_named(
                        &second.1,
                        NodeId::from_bytes(key(2)),
                        "api",
                    )),
                ),
                "127.0.0.1:1001".parse().expect("address"),
            )
            .expect_err("a duplicate signed name must be refused");
        assert_eq!(error.code, ErrorCode::NameTaken);
        let snapshot = server.snapshot();
        assert_eq!(snapshot.nodes.len(), 1);
        assert_eq!(snapshot.nodes[0].name.as_str(), "api");
        cleanup_locked(&directory, &key_file);
    }

    #[test]
    fn a_locked_refresh_cannot_change_the_signed_name() {
        let (directory, _report, key_file) = locked_initialized("lock-refresh-name");
        let server = Server::open(&directory).expect("open");
        let new_grant = crate::lock::new_grant(
            &key_file,
            vec![Tag::parse("svc").expect("tag")],
            false,
            None,
            1,
            1,
            None,
        )
        .expect("grant");
        let signed_grant =
            latchet_proto::b64::encode(&new_grant.grant.encode_signed(&new_grant.grant_signature));
        let (_record, secret) = server
            .create_locked_join_key(
                JoinKeyRequest {
                    tags: Vec::new(),
                    ephemeral: false,
                    reusable: false,
                    ttl_secs: None,
                    max_uses: None,
                    delegable: None,
                },
                signed_grant,
            )
            .expect("key");
        let material = latchet_proto::identity::LockMaterial {
            network_key: server.snapshot().lock.expect("lock").network_key,
            grant: new_grant.grant,
            grant_signature: new_grant.grant_signature,
            admission_key: new_grant.admission_key,
        };
        server
            .register(
                key(1),
                locked_registration_named(
                    "api",
                    Some(secret.as_str()),
                    Some(proof_for_named(
                        &material,
                        NodeId::from_bytes(key(1)),
                        "api",
                    )),
                ),
                "127.0.0.1:1000".parse().expect("address"),
            )
            .expect("first registration");
        // The same key and grant, a declaration that names another node: the
        // control plane cannot move the node to a new name on a refresh.
        let error = server
            .register(
                key(1),
                locked_registration_named(
                    "other",
                    None,
                    Some(proof_for_named(
                        &material,
                        NodeId::from_bytes(key(1)),
                        "other",
                    )),
                ),
                "127.0.0.1:1000".parse().expect("address"),
            )
            .expect_err("a renamed refresh must be refused");
        assert_eq!(error.code, ErrorCode::NameTaken);
        let snapshot = server.snapshot();
        assert_eq!(snapshot.nodes[0].name.as_str(), "api");
        cleanup_locked(&directory, &key_file);
    }

    #[test]
    fn a_grant_signed_for_a_later_policy_is_refused() {
        let (directory, _report, key_file) = locked_initialized("lock-grant-version");
        let server = Server::open(&directory).expect("open");
        // The network is at policy version 1; a grant signed at version 2 would
        // leave every node that joins with it stuck.
        let new_grant = crate::lock::new_grant(
            &key_file,
            vec![Tag::parse("svc").expect("tag")],
            false,
            None,
            1,
            2,
            None,
        )
        .expect("grant");
        let signed_grant =
            latchet_proto::b64::encode(&new_grant.grant.encode_signed(&new_grant.grant_signature));
        let error = server
            .create_locked_join_key(
                JoinKeyRequest {
                    tags: Vec::new(),
                    ephemeral: false,
                    reusable: false,
                    ttl_secs: None,
                    max_uses: None,
                    delegable: None,
                },
                signed_grant,
            )
            .expect_err("a future policy version must be refused");
        assert_eq!(error.code, ErrorCode::InvalidArgument);
        cleanup_locked(&directory, &key_file);
    }

    // --- policy and administration regressions ---------------------------

    /// Joins one node to a locked network through an operator-signed grant.
    fn locked_join(
        server: &Arc<Server>,
        key_file: &Path,
        pair: u8,
        name: &str,
        tags: &[&str],
    ) -> NodeId {
        let grant = crate::lock::new_grant(
            key_file,
            tags.iter()
                .map(|text| Tag::parse(text).expect("tag"))
                .collect(),
            false,
            None,
            1,
            1,
            None,
        )
        .expect("grant");
        let signed_grant =
            latchet_proto::b64::encode(&grant.grant.encode_signed(&grant.grant_signature));
        let (_, secret) = server
            .create_locked_join_key(
                JoinKeyRequest {
                    tags: Vec::new(),
                    ephemeral: false,
                    reusable: false,
                    ttl_secs: None,
                    max_uses: None,
                    delegable: None,
                },
                signed_grant,
            )
            .expect("locked key");
        let material = latchet_proto::identity::LockMaterial {
            network_key: server.snapshot().lock.expect("lock").network_key,
            grant: grant.grant,
            grant_signature: grant.grant_signature,
            admission_key: grant.admission_key,
        };
        let node = NodeId::from_bytes(key(pair));
        let proof = proof_for_named(&material, node, name);
        server
            .register(
                key(pair),
                locked_registration_named(name, Some(secret.as_str()), Some(proof)),
                "127.0.0.1:1000".parse().expect("address"),
            )
            .expect("register");
        node
    }

    #[test]
    fn an_expiring_ingress_never_rewrites_a_locked_signed_policy() {
        let (directory, _report, key_file) = locked_initialized("lock-ingress-expiry");
        let server = Server::open(&directory).expect("open");
        let _gateway = locked_join(&server, &key_file, 1, "gw", &["gateway"]);
        let _target = locked_join(&server, &key_file, 2, "web", &[]);
        let expires = unix_now() + 2;
        let document = serde_json::json!({
            "rules": [{"src": ["*"], "dst": ["*"], "ports": ["*"]}],
            "tests": [],
            "endpoints": [{
                "name": "demo",
                "gateway": "node:gw",
                "listen": "tcp:8443",
                "target": "node:web",
                "port": "tcp:8000",
                "allow_cidrs": ["0.0.0.0/0"],
                "expires_at":
                    latchet_proto::policy::UtcTimestamp::from_unix(expires).to_string(),
            }],
        });
        let bytes = serde_json::to_vec_pretty(&document).expect("encode");
        let proposal = server.propose(&bytes).expect("proposal");
        let material = server
            .locked_policy_material(proposal.id)
            .expect("material");
        let signed = latchet_proto::lock::SignedPolicy {
            version: material.next_version,
            policy_bytes: material.policy_json.as_bytes().to_vec(),
            revoked_grants: material.revoked_grants.clone(),
            revoked_nodes: material.revoked_nodes.clone(),
            not_after: None,
            revoked_before: 0,
        };
        let signature = crate::lock::sign_policy(&key_file, &signed).expect("sign");
        let encoded = crate::lock::encode_signed_policy(&signed, &signature).expect("encode");
        server
            .apply_signed_proposal(proposal.id, encoded, unix_now(), 0)
            .expect("apply");
        let read_policy = || {
            ServerState::decode(&fs::read(directory.join(SERVER_STATE_FILE)).unwrap())
                .unwrap()
                .policy_json
                .into_bytes()
        };
        let applied = read_policy();
        assert_eq!(
            applied, signed.policy_bytes,
            "the file on disk is exactly the bytes the operator signed"
        );
        // Let the ingress expire, then reap: expiry takes effect when the policy
        // is compiled, and must never touch the signed document.
        while unix_now() <= expires {
            std::thread::sleep(std::time::Duration::from_millis(50));
        }
        server.reap().expect("reap");
        let after_reap = read_policy();
        assert!(
            after_reap == applied,
            "an expired public ingress must not rewrite the signed policy file"
        );
        drop(server);
        let reopened =
            Server::open(&directory).expect("a locked server restarts after an ingress expires");
        assert!(reopened.snapshot().lock.is_some());
        cleanup_locked(&directory, &key_file);
    }

    /// A node id derived from a counter, for tests that build a network in a
    /// loop.
    fn node_key(index: u32) -> [u8; 32] {
        let mut id = [0u8; 32];
        id[..4].copy_from_slice(&index.to_le_bytes());
        id
    }

    /// The request a test connection makes for its next map.
    fn push_request(first_map: bool, last_version: u64) -> crate::control::NetmapRequest {
        delta_request(first_map, false, last_version)
    }

    /// The request a test connection makes for its next map, with the resync flag.
    fn delta_request(first_map: bool, force_full: bool, last_version: u64) -> NetmapRequest {
        NetmapRequest {
            first_map,
            force_full,
            last_version,
            route_standby: true,
            shared_peers: false,
        }
    }

    /// Rebuilds the snapshot for the current generation.
    ///
    /// The push path serves a snapshot up to its rebuild spacing old, so a test
    /// that changed the state right before a push must build the snapshot itself
    /// or it would be handed the previous version.
    fn rebuild_snapshot(server: &Server) {
        server
            .netmap_snapshot_at(server.current_netmap_version(), true)
            .expect("snapshot");
    }

    /// The event one push carries, reassembling a sharded push first.
    fn push_event(push: &NetmapPush) -> PushEvent {
        let mut payload = Vec::new();
        for (position, frame) in push.frames.iter().enumerate() {
            let event = decode_event_frame(frame);
            match event {
                PushEvent::Part(part) => {
                    assert_eq!(usize::from(part.index), position);
                    payload.extend_from_slice(&part.bytes().expect("part payload"));
                }
                event if push.frames.len() == 1 => return event,
                other => panic!("unexpected event {other:?}"),
            }
        }
        PushEvent::decode(&payload).expect("the reassembled event decodes")
    }

    fn decode_event_frame(frame: &[u8]) -> PushEvent {
        let mut decoder = latchet_proto::control::FrameDecoder::new();
        decoder.push(frame).expect("frame");
        let payload = decoder.next_frame().expect("decode").expect("a frame");
        PushEvent::decode(&payload).expect("push event")
    }

    /// A snapshot with exactly the same content, so one condition can be
    /// changed at a time in the full-map decision tests.
    fn snapshot_copy(base: &NetmapSnapshot) -> NetmapSnapshot {
        NetmapSnapshot {
            version: base.version,
            nodes: base.nodes.clone(),
            index: base.index.clone(),
            relays: base.relays.clone(),
            network: base.network.clone(),
            compiled: Arc::clone(&base.compiled),
            keys: Arc::clone(&base.keys),
            lock: base.lock.clone(),
            ticket_lifetime_secs: base.ticket_lifetime_secs,
            now: base.now,
            built_at: base.built_at,
            shared: SharedPeers::new(),
            valid_second: base.valid_second,
            policy_generation: base.policy_generation,
            key_switch: base.key_switch,
            names: base.names.clone(),
        }
    }

    #[test]
    fn a_clock_dependent_snapshot_is_rebuilt_instead_of_served_stale() {
        let (directory, server) = loaded_server("stale-clock-snapshot", 2);
        server.netmap_for(node_key(1)).expect("warm map");
        let version = server.current_netmap_version();
        let current = server.netmap_snapshot_at(version, true).expect("snapshot");
        // Simulate the state a push sees one second after a time-dependent
        // snapshot was built: the version is new enough, the clock second is
        // not. The push must rebuild rather than hand out an expired map.
        let mut expired = snapshot_copy(&current);
        expired.version = version;
        expired.valid_second = Some(unix_now().saturating_sub(1));
        *server
            .netmap_snapshot
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner()) = Some(Arc::new(expired));
        let served = server.netmap_snapshot_for_push(version).expect("a rebuild");
        assert!(
            served.is_valid_at(unix_now()),
            "an expired snapshot must not be served"
        );
        let _ = fs::remove_dir_all(&directory);
    }
    /// A route through a node needs no tag on that node: the node's own offer
    /// and the approved route are the two gates. The offer reaches the peers
    /// through the map, and a tag changed at runtime selects the sources of a
    /// tag-targeted route from the next map on, with an entry in the log.
    #[test]
    fn a_router_offer_and_a_runtime_tag_change_reach_the_next_map() {
        let (directory, server) = loaded_server("router-offer-and-tags", 3);
        apply_test_policy(
            &server,
            r#"{"rules":[],"tests":[],"endpoints":[],"routes":[{"name":"db","via":"node:node-00001","targets":["10.20.0.5"],"ports":["tcp:5432"],"src":["tag:web"]}]}"#,
        );
        let source = NodeName::parse("node-00002").unwrap();
        let web = Tag::parse("web").unwrap();

        // The router carries no tag, and nobody is a source yet.
        assert!(server
            .netmap_for(node_key(2))
            .unwrap()
            .self_node
            .routes_out
            .is_none());

        let logged_before = server.audit.lock().unwrap().encoded_leaves().len();
        let change = server
            .set_node_tags(&source, std::slice::from_ref(&web), &[], 1000)
            .expect("tags");
        assert!(change.changed);
        assert_eq!(change.tags, vec![web.clone()]);
        let map = server.netmap_for(node_key(2)).unwrap();
        let routes = map
            .self_node
            .routes_out
            .as_ref()
            .expect("the route applies");
        assert_eq!(routes[0].name, "db");
        let router = map
            .peers
            .iter()
            .find(|peer| peer.name.as_str() == "node-00001")
            .expect("the router is visible");
        assert!(!router.offers.router(), "no offer was made yet");

        // The log records the change before it takes effect.
        let audit = server.audit.lock().unwrap();
        assert_eq!(audit.encoded_leaves().len(), logged_before + 1);
        match latchet_audit::Leaf::decode_kind(audit.encoded_leaves().last().unwrap()) {
            Ok(latchet_audit::LeafKind::NodeTags(leaf)) => {
                assert_eq!(leaf.node, node_key(2));
                assert_eq!(leaf.operator_uid, 1000);
                assert_ne!(leaf.before_sha256, leaf.after_sha256);
            }
            other => panic!("expected a node tags entry, found {other:?}"),
        }
        drop(audit);

        // The router's own statement arrives with set_services and is carried
        // to the peers that see it.
        server
            .set_services(
                node_key(1),
                &SetServicesParams {
                    services: Vec::new(),
                    offers: Offers::with_router(true),
                },
            )
            .expect("offers");
        let map = server.netmap_for(node_key(2)).unwrap();
        let router = map
            .peers
            .iter()
            .find(|peer| peer.name.as_str() == "node-00001")
            .unwrap();
        assert!(router.offers.router());
        // Withdrawing the offer is carried the same way.
        server
            .set_services(
                node_key(1),
                &SetServicesParams {
                    services: Vec::new(),
                    offers: Offers::default(),
                },
            )
            .expect("withdraw");
        let map = server.netmap_for(node_key(2)).unwrap();
        assert!(map.peers.iter().all(|peer| !peer.offers.router()));

        // A change that changes nothing writes nothing.
        let logged = server.audit.lock().unwrap().encoded_leaves().len();
        let same = server
            .set_node_tags(&source, std::slice::from_ref(&web), &[], 1000)
            .expect("unchanged");
        assert!(!same.changed);
        assert_eq!(server.audit.lock().unwrap().encoded_leaves().len(), logged);

        // Removing the tag narrows the next map again.
        server
            .set_node_tags(&source, &[], std::slice::from_ref(&web), 1000)
            .expect("remove");
        assert!(server
            .netmap_for(node_key(2))
            .unwrap()
            .self_node
            .routes_out
            .is_none());

        // The same tag in both lists, an unknown node and too many tags are refused.
        assert!(server
            .set_node_tags(
                &source,
                std::slice::from_ref(&web),
                std::slice::from_ref(&web),
                0
            )
            .is_err());
        let missing = NodeName::parse("nobody").unwrap();
        assert_eq!(
            server
                .set_node_tags(&missing, std::slice::from_ref(&web), &[], 0)
                .unwrap_err()
                .code,
            ErrorCode::NotFound
        );
        let many: Vec<Tag> = (0..=latchet_proto::limits::MAX_TAGS_PER_NODE)
            .map(|index| Tag::parse(&format!("t{index}")).unwrap())
            .collect();
        assert_eq!(
            server
                .set_node_tags(&source, &many, &[], 0)
                .unwrap_err()
                .code,
            ErrorCode::ResourceLimit
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn lagging_policy_deltas_match_the_full_map_across_2000_changes() {
        delta_sequence_matches_the_full_map("lagging-delta-sequence", false);
    }

    /// The same churn with custom names on a tag and on a node: a node that
    /// appears, goes away or changes its tag changes the names every receiver
    /// sees, so the delivery must fall back to a whole map exactly then.
    #[test]
    fn deltas_match_the_full_map_across_500_changes_with_names_and_ipv6() {
        delta_sequence_matches_the_full_map("lagging-delta-names", true);
    }

    fn delta_sequence_matches_the_full_map(label: &str, with_names: bool) {
        use latchet_core::netmap_view::{MapView, ViewOutcome};

        let (directory, server) = loaded_server(label, 3);
        server.compile_threshold_nanos.store(1, Ordering::Relaxed);
        server.lock().nodes[0]
            .tags
            .push(Tag::parse("router").unwrap());
        apply_test_policy(
            &server,
            r#"{"rules":[{"src":["*"],"dst":["tag:web"],"ports":["tcp:443"]},{"src":["*"],"dst":["*"],"ports":["tcp:80"]}],"tests":[],"endpoints":[],"routes":[{"name":"db","via":"node:node-00001","targets":["10.20.0.5"],"ports":["tcp:5432"],"src":["tag:web"]}]}"#,
        );
        let web = Tag::parse("web").unwrap();
        let observer = NodeId::from_bytes(node_key(2));
        if with_names {
            server.lock().names = vec![
                NameDef {
                    name: "pool.example.com".to_owned(),
                    targets: vec![NameSource::Tag { tag: web.clone() }],
                },
                NameDef {
                    name: "single.example.com".to_owned(),
                    targets: vec![NameSource::Node {
                        key: NodeId::from_bytes(node_key(5)),
                    }],
                },
            ];
        }
        rebuild_snapshot(&server);
        let mut previous = HashMap::<NodeId, Netmap>::new();
        let mut rng = 0xd6a1_4bc9_73f2_1e05u64;
        let mut observer_deltas = 0;
        let mut lagging_steps = 0;
        let steps = if with_names { 500 } else { 2000 };
        for step in 0..=steps {
            if step != 0 {
                rng ^= rng << 13;
                rng ^= rng >> 7;
                rng ^= rng << 17;
                let slot = 4 + (rng % 12) as u32;
                let id = NodeId::from_bytes(node_key(slot));
                let mut state = server.lock();
                match state.nodes.iter().position(|node| node.id == id) {
                    None => {
                        let mut node = test_node_record(node_key(slot), &format!("node-{slot:05}"));
                        if rng & 16 != 0 {
                            node.tags.push(web.clone());
                        }
                        state.nodes.push(node);
                    }
                    Some(index) if rng & 32 != 0 => {
                        state.nodes.swap_remove(index);
                    }
                    Some(index) => {
                        let tags = &mut state.nodes[index].tags;
                        if tags.is_empty() {
                            tags.push(web.clone());
                        } else {
                            tags.clear();
                        }
                    }
                }
                state.selector_generation += 1;
                state.netmap_version += 1;
                server.publish_netmap_version(&state);
                drop(state);
                // Advance the retry deadline without waiting on the wall clock
                // between operations.
                let mut cache = server.compiled.lock().unwrap();
                let entry = cache.as_mut().unwrap();
                entry.finished_at = if step % 7 == 0 {
                    Instant::now() - POLICY_COMPILE_SPACING
                } else {
                    Instant::now()
                };
            }
            let snapshot = server
                .netmap_snapshot_at(server.current_netmap_version(), true)
                .unwrap();
            lagging_steps += usize::from(server.compile_due_ms.load(Ordering::Relaxed) != 0);
            let mut fixed = snapshot_copy(&snapshot);
            // Deltas retain the relay ticket and server clock from their base.
            // Build all reference maps at one second so both compare exactly.
            fixed.now = 1_760_000_000;
            let context = fixed.context();
            let history = server.change_log.lock().unwrap();
            let mut current = HashMap::<NodeId, Netmap>::new();
            for node in &fixed.nodes {
                let id = node.id;
                let full = context.build(id, fixed.credentials(id).unwrap()).unwrap();
                if let Some(base) = previous.remove(&id) {
                    let delivered = match context.delta_since(
                        id,
                        base.version,
                        &history,
                        fixed.ticket_lifetime_secs,
                    ) {
                        Some(delta) => {
                            observer_deltas += usize::from(id == observer);
                            let mut view = MapView::new(id);
                            assert!(matches!(view.on_full(base), ViewOutcome::Apply(_)));
                            let ViewOutcome::Apply(merged) = view.on_delta(&delta) else {
                                panic!("delta did not apply at step {step} for {}", node.name);
                            };
                            (*merged).clone()
                        }
                        None => full.clone(),
                    };
                    assert_eq!(delivered, full, "step {step} for {}", node.name);
                    current.insert(id, delivered);
                } else {
                    current.insert(id, full);
                }
            }
            previous = current;
        }
        assert!(
            lagging_steps >= steps as usize * 85 / 100,
            "lagging steps: {lagging_steps}"
        );
        let wanted_deltas = if with_names { 25 } else { 1700 };
        assert!(
            observer_deltas >= wanted_deltas,
            "observer deltas: {observer_deltas}"
        );
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn each_whole_map_condition_is_recognised() {
        fn change_is_full(previous: &NetmapSnapshot, current: &NetmapSnapshot, force: u64) -> bool {
            netmap::change_is_full(
                &previous.context(),
                &current.context(),
                previous.revision(),
                current.revision(),
                force,
            )
        }

        let (directory, server) = loaded_server("full-conditions", 2);
        server.netmap_for(node_key(1)).expect("warm map");
        let base = server
            .netmap_snapshot_at(server.current_netmap_version(), true)
            .expect("snapshot");
        let copy = snapshot_copy(&base);
        assert!(
            !change_is_full(&base, &copy, 0),
            "an unchanged snapshot is a delta step"
        );
        assert!(
            !change_is_full(&base, &copy, base.version),
            "the forced threshold only covers versions below it"
        );

        // The compiled policy moved.
        let mut policy = snapshot_copy(&base);
        policy.policy_generation = base.policy_generation.saturating_add(1);
        assert!(change_is_full(&base, &policy, 0));

        // The relay set moved.
        let mut relays = snapshot_copy(&base);
        relays.relays.push(Relay {
            id: "r1".parse().expect("relay id"),
            key: NodeId::from_slice(&[9u8; 32]).expect("relay key"),
            udp: vec![EndpointAddr::parse("198.51.100.1:7301").expect("address")],
            tcp: Vec::new(),
            region: "default".to_owned(),
            shared: false,
        });
        assert!(change_is_full(&base, &relays, 0));

        // The network configuration moved.
        let mut network = snapshot_copy(&base);
        network.network.suffix.push('x');
        assert!(change_is_full(&base, &network, 0));

        // The announced next server key (or its switch time) moved.
        let mut keys = snapshot_copy(&base);
        keys.key_switch = Some((NodeId::from_slice(&[9u8; 32]).expect("key"), 42));
        assert!(change_is_full(&base, &keys, 0));

        // The lock material moved, in either direction.
        let lock = crate::lock::LockState {
            network_key: NodeId::from_slice(&[9u8; 32]).expect("network key"),
            signed_policy: "e30".to_owned(),
            members: Vec::new(),
            revoked_grants: Vec::new(),
            revoked_nodes: Vec::new(),
            checked: Default::default(),
        };
        let mut locked = snapshot_copy(&base);
        locked.lock = Some(lock.clone());
        assert!(change_is_full(&base, &locked, 0));
        assert!(change_is_full(&locked, &base, 0));

        // A clock-dependent snapshot is valid for one second only.
        let mut current_clock = snapshot_copy(&base);
        current_clock.valid_second = Some(base.now);
        assert!(change_is_full(&base, &current_clock, 0));
        let mut previous_clock = snapshot_copy(&base);
        previous_clock.valid_second = Some(base.now);
        assert!(change_is_full(&previous_clock, &base, 0));

        // A ticket refresh explicitly raises the whole-map generation.
        assert!(change_is_full(&base, &copy, base.version.saturating_add(1)));
        let _ = fs::remove_dir_all(&directory);
    }

    /// Registers one test node with a tag from its join key, as a real control
    /// connection does.
    fn register_with_secret(server: &Server, id: [u8; 32], name: &str, secret: &str) {
        let params = registration(Some(name), Some(secret), "host");
        server
            .register(id, params, "127.0.0.1:1000".parse().expect("address"))
            .expect("register");
    }

    /// A route with a standby router compiles to both routers, and only a
    /// connection that asked for standby routers receives the member: an older
    /// node rejects a map that carries it and must keep the preferred router.
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn standby_routers_reach_only_a_connection_that_asked_for_them() {
        let (directory, _report) = initialized("route-standby");
        let server = Server::open(&directory).expect("open");
        let mut secrets = Vec::new();
        for tag in ["router", "saas"] {
            let (_, secret) = server
                .create_join_key(JoinKeyRequest {
                    tags: vec![Tag::parse(tag).expect("tag")],
                    ephemeral: false,
                    reusable: true,
                    ttl_secs: None,
                    max_uses: None,
                    delegable: None,
                })
                .expect("key");
            secrets.push(secret);
        }
        register_with_secret(&server, node_key(1), "connector1", secrets[0].as_str());
        register_with_secret(&server, node_key(3), "connector2", secrets[0].as_str());
        register_with_secret(&server, node_key(2), "vendor1", secrets[1].as_str());
        apply_test_policy(
            &server,
            r#"{"rules":[],"tests":[],"endpoints":[],"routes":[{"name":"crm-db","via":["node:connector1","node:connector2"],"targets":["10.20.0.5"],"ports":["tcp:5432"],"src":["tag:saas"]}]}"#,
        );
        rebuild_snapshot(&server);
        let map_of = |push: NetmapPush| match decode_event_frame(&push.frames[0]) {
            PushEvent::Netmap(map) => *map,
            other => panic!("expected a whole map, got {other:?}"),
        };
        let mut asked = delta_request(true, false, 0);
        asked.route_standby = true;
        let with = map_of(
            server
                .netmap_push(node_key(2), asked)
                .await
                .expect("push")
                .expect("map"),
        );
        let route = &with.self_node.routes_out.as_ref().expect("routes")[0];
        assert_eq!(route.via, NodeId::from_bytes(node_key(1)));
        assert_eq!(route.standby, vec![NodeId::from_bytes(node_key(3))]);
        assert!(with
            .peers
            .iter()
            .any(|peer| peer.key == NodeId::from_bytes(node_key(3))));

        let mut older = delta_request(true, false, 0);
        older.route_standby = false;
        let push = server
            .netmap_push(node_key(2), older)
            .await
            .expect("push")
            .expect("map");
        assert!(
            !String::from_utf8_lossy(&push.frames[0]).contains("standby"),
            "a node that did not ask must not see the member"
        );
        let without = map_of(push);
        let route = &without.self_node.routes_out.as_ref().expect("routes")[0];
        assert_eq!(route.via, NodeId::from_bytes(node_key(1)));
        assert!(route.standby.is_empty());

        // Both routers serve the route for the source.
        for router in [1, 3] {
            let map = server.netmap_for(node_key(router)).expect("map");
            let inbound = map.self_node.routes_in.expect("routes_in");
            assert_eq!(inbound[0].src, vec![NodeId::from_bytes(node_key(2))]);
        }
    }

    /// Nodes in a locked network read the signed policy themselves, and an
    /// older one cannot read a route with standby routers.
    #[test]
    fn a_locked_network_refuses_a_route_with_standby_routers() {
        let (directory, _report, _key) = locked_initialized("route-standby-locked");
        let server = Server::open(&directory).expect("open");
        let error = server
            .propose(br#"{"rules":[],"tests":[],"endpoints":[],"routes":[{"name":"crm-db","via":["node:connector1","node:connector2"],"targets":["10.20.0.5"],"ports":["tcp:5432"],"src":["tag:saas"]}]}"#)
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidPolicy);
        assert!(
            error.message.contains("more than one router"),
            "{}",
            error.message
        );
    }

    /// This server has one network, so nothing can be shared into it.
    #[test]
    fn a_rule_for_a_shared_node_is_refused() {
        let (directory, _report) = initialized("shared-selector");
        let server = Server::open(&directory).expect("open");
        let error = server
            .propose(br#"{"rules":[{"src":["*"],"dst":["shared:db-acme"],"ports":["tcp:5432"]}],"tests":[],"endpoints":[]}"#)
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::InvalidPolicy);
        assert!(
            error.message.contains("shared:db-acme"),
            "{}",
            error.message
        );
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_route_source_change_reaches_the_router_as_a_whole_map() {
        let (directory, _report) = initialized("x1-route-self");
        let server = Server::open(&directory).expect("open");
        let (_, router_secret) = server
            .create_join_key(JoinKeyRequest {
                tags: vec![Tag::parse("router").expect("tag")],
                ephemeral: false,
                reusable: false,
                ttl_secs: None,
                max_uses: None,
                delegable: None,
            })
            .expect("router key");
        let (_, saas_secret) = server
            .create_join_key(JoinKeyRequest {
                tags: vec![Tag::parse("saas").expect("tag")],
                ephemeral: false,
                reusable: true,
                ttl_secs: None,
                max_uses: None,
                delegable: None,
            })
            .expect("saas key");
        register_with_secret(&server, node_key(1), "connector1", router_secret.as_str());
        apply_test_policy(
            &server,
            r#"{"rules":[],"tests":[],"endpoints":[],"routes":[{"name":"crm-db","via":"node:connector1","targets":["10.20.0.5"],"ports":["tcp:5432"],"src":["tag:saas"]}]}"#,
        );
        let first = server
            .netmap_push(node_key(1), delta_request(true, false, 0))
            .await
            .expect("push")
            .expect("map");
        assert_eq!(first.kind, NetmapKind::Full);
        let before = server.netmap_for(node_key(1)).expect("map");
        assert!(
            before
                .self_node
                .routes_in
                .as_deref()
                .unwrap_or(&[])
                .is_empty(),
            "no source with the tag exists yet"
        );
        // The tagged source joins: the router's own routes_in changes, and a
        // delta cannot carry the router's self, so its push must be a whole map.
        register_with_secret(&server, node_key(2), "vendor1", saas_secret.as_str());
        rebuild_snapshot(&server);
        let after_join = server
            .netmap_push(node_key(1), delta_request(false, false, first.version))
            .await
            .expect("push")
            .expect("map");
        assert_eq!(
            after_join.kind,
            NetmapKind::Full,
            "a router whose routes_in changed must not receive a delta"
        );
        let whole = server.netmap_for(node_key(1)).expect("map");
        assert!(
            !whole
                .self_node
                .routes_in
                .as_deref()
                .unwrap_or(&[])
                .is_empty(),
            "the router now admits the tagged source"
        );
        // The source leaves and the router must stop admitting it at once: its
        // routes_in shrinks, so its next push is a whole map too.
        server
            .remove_node(&NodeName::parse("vendor1").expect("name"), 0)
            .expect("remove");
        rebuild_snapshot(&server);
        let after_leave = server
            .netmap_push(node_key(1), delta_request(false, false, after_join.version))
            .await
            .expect("push")
            .expect("map");
        assert_eq!(after_leave.kind, NetmapKind::Full);
        let after = server.netmap_for(node_key(1)).expect("map");
        assert!(after
            .self_node
            .routes_in
            .as_deref()
            .unwrap_or(&[])
            .is_empty());
        let _ = fs::remove_dir_all(&directory);
    }
    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_change_outside_the_peer_list_is_pushed_whole() {
        let (directory, server) = loaded_server("delta-full", 3);
        let first = server
            .netmap_push(node_key(1), delta_request(true, false, 0))
            .await
            .expect("push")
            .expect("map");
        assert_eq!(first.kind, NetmapKind::Full);

        // A node entry change is a delta.
        server
            .set_services(
                node_key(2),
                &SetServicesParams {
                    services: vec![Service::new(latchet_proto::policy::Proto::Tcp, 8080)],
                    offers: Default::default(),
                },
            )
            .expect("services");
        rebuild_snapshot(&server);
        let delta = server
            .netmap_push(node_key(1), delta_request(false, false, first.version))
            .await
            .expect("push")
            .expect("map");
        assert_eq!(delta.kind, NetmapKind::Delta);

        // A policy change makes the next step a whole map.
        apply_test_policy(
            &server,
            r#"{"rules":[{"src":["*"],"dst":["*"],"ports":["tcp:443"]}],"tests":[],"endpoints":[]}"#,
        );
        rebuild_snapshot(&server);
        let after_policy = server
            .netmap_push(node_key(1), delta_request(false, false, delta.version))
            .await
            .expect("push")
            .expect("map");
        assert_eq!(
            after_policy.kind,
            NetmapKind::Full,
            "a policy change must not be delivered as a delta"
        );

        // A relay change makes the next step a whole map.
        server
            .add_relay(Relay {
                id: "r1".parse().expect("relay id"),
                key: NodeId::from_slice(&[9u8; 32]).expect("relay key"),
                udp: vec![EndpointAddr::parse("198.51.100.1:7301").expect("address")],
                tcp: Vec::new(),
                region: "default".to_owned(),
                shared: false,
            })
            .expect("relay");
        rebuild_snapshot(&server);
        let after_relay = server
            .netmap_push(
                node_key(1),
                delta_request(false, false, after_policy.version),
            )
            .await
            .expect("push")
            .expect("map");
        assert_eq!(after_relay.kind, NetmapKind::Full);

        // A ticket refresh makes the next step a whole map.
        server.refresh_maps().expect("refresh");
        rebuild_snapshot(&server);
        let after_refresh = server
            .netmap_push(
                node_key(1),
                delta_request(false, false, after_relay.version),
            )
            .await
            .expect("push")
            .expect("map");
        assert_eq!(after_refresh.kind, NetmapKind::Full);
        let _ = fs::remove_dir_all(&directory);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn delta_upserts_are_the_whole_map_peer_entries() {
        let (directory, server) = loaded_server("delta-bytes", 4);
        let first = server
            .netmap_push(node_key(1), delta_request(true, false, 0))
            .await
            .expect("push")
            .expect("map");
        let PushEvent::Netmap(base) = push_event(&first) else {
            panic!("the first push is a whole map");
        };
        server
            .set_services(
                node_key(2),
                &SetServicesParams {
                    services: vec![Service::new(latchet_proto::policy::Proto::Tcp, 8080)],
                    offers: Default::default(),
                },
            )
            .expect("services");
        rebuild_snapshot(&server);
        let push = server
            .netmap_push(node_key(1), delta_request(false, false, first.version))
            .await
            .expect("push")
            .expect("map");
        assert_eq!(push.kind, NetmapKind::Delta);
        let PushEvent::Delta(delta) = push_event(&push) else {
            panic!("a changed node entry is a delta");
        };
        let whole = server.netmap_for(node_key(1)).expect("whole map");
        assert_eq!(delta.version, whole.version);
        assert!(!delta.upsert.is_empty());
        for entry in &delta.upsert {
            let peer = whole
                .peers
                .iter()
                .find(|peer| peer.key == entry.key)
                .expect("an upserted peer is in the whole map");
            assert_eq!(
                serde_json::to_vec(entry).expect("delta entry encodes"),
                serde_json::to_vec(peer).expect("map entry encodes"),
                "a delta entry must be byte for byte the whole map entry"
            );
        }
        for key in &delta.remove {
            assert!(whole.peers.iter().all(|peer| peer.key != *key));
        }

        // Applying the delta to the map it names yields the whole map's peers.
        let mut view = latchet_core::netmap_view::MapView::new(NodeId::from_bytes(node_key(1)));
        assert!(matches!(
            view.on_full(*base),
            latchet_core::netmap_view::ViewOutcome::Apply(_)
        ));
        let outcome = view.on_delta(&delta);
        let latchet_core::netmap_view::ViewOutcome::Apply(merged) = outcome else {
            panic!("the delta applies on its base: {outcome:?}");
        };
        assert_eq!(merged.peers, whole.peers);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn shared_peer_entries_give_the_bytes_of_a_per_receiver_build() {
        let (directory, server) = loaded_server("shared-peers", 48);
        {
            let mut state = server.lock();
            for (position, node) in state.nodes.iter_mut().enumerate() {
                if position % 3 == 0 {
                    node.tags.push(Tag::parse("web").unwrap());
                }
                if position % 5 == 0 {
                    node.tags.push(Tag::parse("db").unwrap());
                }
                if position % 2 == 0 {
                    node.services = vec![Service::new(latchet_proto::policy::Proto::Tcp, 8080)];
                }
            }
            state.nodes[1].tags.push(Tag::parse("router").unwrap());
            state.selector_generation += 1;
            state.netmap_version += 1;
            server.publish_netmap_version(&state);
        }
        let policies = [
            r#"{"rules":[{"src":["*"],"dst":["*"],"ports":["*"]}],"tests":[],"endpoints":[]}"#,
            r#"{"rules":[{"src":["tag:web"],"dst":["tag:db"],"ports":["tcp:5432"]},{"src":["*"],"dst":["tag:web"],"ports":["tcp:443"]},{"src":["tag:db"],"dst":["tag:db"],"ports":["udp:53"]}],"tests":[],"endpoints":[]}"#,
            r#"{"rules":[{"src":["*"],"dst":["tag:web"],"ports":["tcp:443"]},{"src":["*"],"dst":["*"],"ports":["tcp:80"]}],"tests":[],"endpoints":[],"routes":[{"name":"db","via":"node:node-00002","targets":["10.20.0.5"],"ports":["tcp:5432"],"src":["tag:web"]}]}"#,
        ];
        for policy in policies {
            apply_test_policy(&server, policy);
            let snapshot = server
                .netmap_snapshot_at(server.current_netmap_version(), true)
                .expect("snapshot");
            let context = snapshot.context();
            // Twice: the first pass fills the shared entries, the second reads
            // them back for receivers that did not fill them.
            for pass in 0..2 {
                for node in snapshot.nodes.iter().rev() {
                    let whole = context
                        .push_full(node.id, snapshot.credentials(node.id).unwrap())
                        .expect("per-receiver map");
                    let shared = snapshot.push_full(node.id, true).expect("shared map");
                    assert_eq!(
                        whole.frames, shared.frames,
                        "pass {pass}, {} under {policy}",
                        node.name
                    );
                }
            }
            assert!(snapshot.shared.cached_bytes() > 0, "no entry was shared");
        }
        // The next snapshot starts from these entries: a changed record must be
        // encoded again, and every other entry carried over unchanged.
        let changed = server.lock().nodes[6].id;
        server
            .set_services(
                *changed.as_bytes(),
                &SetServicesParams {
                    services: vec![Service::new(latchet_proto::policy::Proto::Tcp, 9090)],
                    offers: Default::default(),
                },
            )
            .expect("services");
        let snapshot = server
            .netmap_snapshot_at(server.current_netmap_version(), true)
            .expect("snapshot");
        assert!(snapshot.shared.continues(), "the entries were not carried");
        let context = snapshot.context();
        for node in &snapshot.nodes {
            let whole = context
                .push_full(node.id, snapshot.credentials(node.id).unwrap())
                .expect("per-receiver map");
            let shared = snapshot.push_full(node.id, true).expect("shared map");
            assert_eq!(whole.frames, shared.frames, "carried, {}", node.name);
        }
        let _ = fs::remove_dir_all(&directory);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_live_node_keeps_receiving_deltas_while_deferred_builds_retry() {
        // In a join burst the compile lags and pushes are served from a
        // snapshot that is a little old, so the reaper raises the generation
        // once the deferred build may run. That raise only completes the view:
        // what changed since a live node's map is still a list of joined peers,
        // so the live node must keep receiving deltas. Whole maps here are what
        // kept every node's build at the full O(N) cost during a cold start.
        let (directory, report) = initialized("storm-retry-delta");
        let secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open");
        apply_test_policy(
            &server,
            r#"{"rules":[{"src":["*"],"dst":["*"],"ports":["*"]}],"tests":[],"endpoints":[]}"#,
        );
        server.compile_threshold_nanos.store(1, Ordering::Relaxed);
        let join = |index: u32| Registration {
            key: node_key(index),
            params: registration(
                Some(&format!("node-{index:05}")),
                Some(secret.as_str()),
                "host",
            ),
        };
        register_fixture_batch(&server, (1..=4).map(join));
        let first = server
            .netmap_push(node_key(1), delta_request(true, false, 0))
            .await
            .expect("push")
            .expect("map");
        let mut last = first.version;
        let PushEvent::Netmap(base) = push_event(&first) else {
            panic!("the first push is a whole map");
        };
        let mut view = latchet_core::netmap_view::MapView::new(NodeId::from_bytes(node_key(1)));
        assert!(matches!(
            view.on_full(*base),
            latchet_core::netmap_view::ViewOutcome::Apply(_)
        ));
        let mut applied = None;
        let mut kinds = Vec::new();
        for round in 0..4u32 {
            register_fixture_batch(&server, (0..5).map(|index| join(100 + round * 5 + index)));
            for retry in [false, true] {
                if retry {
                    let due = server
                        .compile_due_ms
                        .load(Ordering::Relaxed)
                        .max(server.snapshot_due_ms.load(Ordering::Relaxed));
                    assert!(due > 0, "round {round}: no deferred build to retry");
                    while unix_millis() < due {
                        std::thread::sleep(Duration::from_millis(20));
                    }
                    server.reap().expect("reap");
                }
                if let Some(push) = server
                    .netmap_push(node_key(1), delta_request(false, false, last))
                    .await
                    .expect("push")
                {
                    kinds.push((round, retry, push.kind));
                    last = push.version;
                    if let PushEvent::Delta(delta) = push_event(&push) {
                        let latchet_core::netmap_view::ViewOutcome::Apply(map) =
                            view.on_delta(&delta)
                        else {
                            panic!("round {round}: the delta did not apply");
                        };
                        applied = Some(map);
                    }
                }
            }
        }
        assert!(
            kinds.iter().any(|(_, retry, _)| *retry),
            "no push followed a retry"
        );
        let full: Vec<_> = kinds
            .iter()
            .filter(|(_, _, kind)| *kind == NetmapKind::Full)
            .collect();
        assert!(
            full.is_empty(),
            "whole maps to a live node: {full:?} of {kinds:?}"
        );
        // The deltas add up to the map a whole build gives at the same version.
        let applied = applied.expect("a delta was applied");
        let whole = server.netmap_for(node_key(1)).expect("whole map");
        assert_eq!(applied.version, whole.version);
        assert_eq!(applied.peers, whole.peers);
        assert_eq!(whole.peers.len(), 23, "every joined node is a peer");
        let _ = fs::remove_dir_all(&directory);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_two_thousand_node_join_sends_small_deltas() {
        // Measure the median delta size when one node joins a 2000-node network.
        let (directory, server) = loaded_server("delta-median", 2000);
        let warm = server
            .netmap_push(node_key(1), delta_request(true, false, 0))
            .await
            .expect("push")
            .expect("map");
        assert_eq!(warm.kind, NetmapKind::Full);
        {
            let mut guard = server.lock();
            guard
                .nodes
                .push(test_node_record(node_key(2001), "node-02001"));
            guard.selector_generation = guard.selector_generation.saturating_add(1);
            guard.netmap_version = guard.netmap_version.saturating_add(1);
            server.publish_netmap_version(&guard);
        }
        rebuild_snapshot(&server);
        // The deferred compile hides the node that joined, so the next snapshot
        // is a full step; wait for the reaper to retry it and build one that is
        // not lagging, exactly as a quiet network would.
        let _ = server
            .netmap_push(node_key(1), delta_request(false, false, warm.version))
            .await
            .expect("push");
        let due = server.compile_due_ms.load(Ordering::Relaxed);
        assert!(due > 0, "a 2000-node compile is spaced out");
        while unix_millis() < due {
            std::thread::sleep(Duration::from_millis(50));
        }
        server.reap().expect("reap");
        let rebuilt = server
            .netmap_push(node_key(1), delta_request(false, false, warm.version))
            .await
            .expect("push")
            .expect("map");
        // One more change, now on top of a complete snapshot: this is the step
        // every measured node receives as a delta. The changed node itself would
        // need a whole map (its own entry is what moved), so it stays outside the
        // loop.
        server
            .set_services(
                node_key(2001),
                &SetServicesParams {
                    services: vec![Service::new(latchet_proto::policy::Proto::Tcp, 8080)],
                    offers: Default::default(),
                },
            )
            .expect("services");
        rebuild_snapshot(&server);
        let mut sizes = Vec::with_capacity(2000);
        for index in 1..=2000u32 {
            let push = server
                .netmap_push(
                    node_key(index),
                    delta_request(false, false, rebuilt.version),
                )
                .await
                .expect("push")
                .expect("map");
            assert_eq!(push.kind, NetmapKind::Delta, "node {index}");
            sizes.push(push.bytes);
        }
        sizes.sort_unstable();
        let median = sizes[sizes.len() / 2];
        eprintln!(
            "perf: 2000-node join full map {} bytes, delta median {median} bytes",
            warm.bytes
        );
        assert!(
            median <= 2048,
            "the median delta is {median} bytes, over the 2 KB target"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn parts_of_a_delta_merge_into_the_whole_map() {
        let (directory, server) = loaded_server("delta-parts", 4);
        let first = server
            .netmap_push(node_key(1), delta_request(true, false, 0))
            .await
            .expect("push")
            .expect("map");
        let PushEvent::Netmap(base) = push_event(&first) else {
            panic!("the first push is a whole map");
        };
        server
            .set_services(
                node_key(2),
                &SetServicesParams {
                    services: vec![Service::new(latchet_proto::policy::Proto::Tcp, 8080)],
                    offers: Default::default(),
                },
            )
            .expect("services");
        rebuild_snapshot(&server);
        let push = server
            .netmap_push(node_key(1), delta_request(false, false, first.version))
            .await
            .expect("push")
            .expect("map");
        assert_eq!(push.kind, NetmapKind::Delta);
        // Split the delta event the way the server splits an event that does not
        // fit one frame, then reassemble it through the node's view.
        let payload = match decode_event_frame(&push.frames[0]) {
            PushEvent::Delta(delta) => PushEvent::Delta(delta).encode().expect("delta encodes"),
            other => panic!("expected a delta, got {other:?}"),
        };
        let half = payload.len().div_ceil(2);
        let parts = [
            NetmapPart::new(push.version, 0, 2, &payload[..half]),
            NetmapPart::new(push.version, 1, 2, &payload[half..]),
        ];
        let mut view = latchet_core::netmap_view::MapView::new(NodeId::from_bytes(node_key(1)));
        assert!(matches!(
            view.on_full(*base),
            latchet_core::netmap_view::ViewOutcome::Apply(_)
        ));
        let now = Instant::now();
        let mut applied = None;
        for part in &parts {
            if let latchet_core::netmap_view::ViewOutcome::Apply(map) = view.on_part(part, now) {
                applied = Some(map);
            }
        }
        let applied = applied.expect("the parts apply the delta");
        let whole = server.netmap_for(node_key(1)).expect("whole map");
        assert_eq!(applied.version, whole.version);
        assert_eq!(applied.peers, whole.peers);
        let _ = fs::remove_dir_all(&directory);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn admin_status_reports_the_push_statistics() {
        let (directory, server) = loaded_server("push-stats", 3);
        let first = server
            .netmap_push(node_key(1), delta_request(true, false, 0))
            .await
            .expect("push")
            .expect("map");
        server
            .set_services(
                node_key(2),
                &SetServicesParams {
                    services: vec![Service::new(latchet_proto::policy::Proto::Tcp, 8080)],
                    offers: Default::default(),
                },
            )
            .expect("services");
        rebuild_snapshot(&server);
        let delta = server
            .netmap_push(node_key(1), delta_request(false, false, first.version))
            .await
            .expect("push")
            .expect("map");
        assert_eq!(delta.kind, NetmapKind::Delta);
        let status = server.status_summary();
        assert_eq!(status["pushes"]["full"].as_u64(), Some(1));
        assert_eq!(status["pushes"]["delta"].as_u64(), Some(1));
        assert_eq!(status["pushes"]["parts"].as_u64(), Some(0));
        assert_eq!(status["pushes"]["max_map_parts"].as_u64(), Some(1));
        let histogram: u64 = [
            "up_to_256",
            "up_to_1024",
            "up_to_4096",
            "up_to_16384",
            "up_to_65536",
            "up_to_262144",
            "above_262144",
        ]
        .iter()
        .map(|bucket| {
            status["pushes"]["delta_bytes"][bucket]
                .as_u64()
                .unwrap_or(0)
        })
        .sum();
        assert_eq!(histogram, 1, "every delta lands in exactly one bucket");
        let _ = fs::remove_dir_all(&directory);
    }

    /// A server with `nodes` registered nodes under a permissive policy.
    ///
    /// Registering them is the realistic way and also exercises the state lock
    /// that the map path must not hold.
    fn loaded_server(name: &str, nodes: u32) -> (PathBuf, Arc<Server>) {
        let (directory, report) = initialized(name);
        let secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open");
        apply_test_policy(
            &server,
            r#"{"rules":[{"src":["*"],"dst":["*"],"ports":["*"]}],"tests":[],"endpoints":[]}"#,
        );
        register_fixture_batch(
            &server,
            (1..=nodes).map(|index| Registration {
                key: node_key(index),
                params: registration(
                    Some(&format!("node-{index:05}")),
                    Some(secret.as_str()),
                    "host",
                ),
            }),
        );
        (directory, server)
    }

    fn register_fixture_batch(server: &Server, requests: impl IntoIterator<Item = Registration>) {
        let replies: Vec<_> = requests
            .into_iter()
            .map(|request| {
                server
                    .enqueue_registration(request)
                    .expect("queue registration")
            })
            .collect();
        server.persistence_tick();
        for mut reply in replies {
            reply
                .try_recv()
                .expect("registration reply")
                .expect("register")
                .accept();
        }
    }

    /// A node record for tests that add a node without the registration path.
    fn test_node_record(id: [u8; 32], name: &str) -> NodeRecord {
        let node_id = NodeId::from_bytes(id);
        NodeRecord {
            id: node_id,
            name: NodeName::parse(name).expect("name"),
            tags: Vec::new(),
            ephemeral: false,
            registered_at: 1,
            expires_at: None,
            endpoints: Vec::new(),
            home_relay: None,
            services: Vec::new(),
            last_seen: 1,
            online: true,
            paused: false,
            offline_since: None,
            hostname: "host".to_owned(),
            os: "linux".to_owned(),
            arch: "x86_64".to_owned(),
            version: "0.1.0".to_owned(),
            join_key_id: None,
            delegation: None,
            parent: None,
            offers: Offers::default(),
            peer_relay_excluded: false,
        }
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn admin_stats_answers_while_registration_and_disconnect_locks_are_busy() {
        let (directory, server) = loaded_server("stats-storm", 2);
        let (shutdown, receiver) = watch::channel(false);
        let admin = tokio::spawn(crate::admin::serve(Arc::clone(&server), receiver));
        let socket = crate::admin::socket_path(&directory);
        tokio::time::timeout(Duration::from_secs(1), async {
            // The file appears before the socket listens, so only a connection
            // that is accepted shows that the server answers.
            while tokio::net::UnixStream::connect(&socket).await.is_err() {
                tokio::task::yield_now().await;
            }
        })
        .await
        .expect("admin socket ready");
        let (held, release) = (std::sync::Barrier::new(2), std::sync::Barrier::new(2));
        std::thread::scope(|scope| {
            scope.spawn(|| {
                let _live = server.live_connections.lock().unwrap();
                let _state = server.lock();
                held.wait();
                release.wait();
            });
            held.wait();
            let (response, stats) = std::sync::mpsc::channel();
            let path = &directory;
            scope.spawn(move || {
                let _ = response.send(crate::admin::request_blocking(
                    path,
                    "stats",
                    serde_json::json!({}),
                ));
            });
            let stats = stats.recv_timeout(Duration::from_secs(1));
            release.wait();
            let stats = stats
                .expect("admin stats answers within one second")
                .unwrap();
            assert_eq!(stats["registered_nodes"], 2);
            assert_eq!(stats["online_nodes"], 2);
            assert_eq!(stats["control_connections"], 2);
        });
        shutdown.send(true).unwrap();
        admin.await.unwrap().unwrap();
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn admin_status_finishes_while_a_disconnect_holds_the_counter() {
        // `connection_closed` holds the live connection counter while it takes
        // the node table. `status_summary` used to hold the table while it took
        // the counter, which is the opposite order: a status call during a join
        // or leave storm deadlocked the control plane, blocked every
        // registration on the table and stopped the accept loop. The holder
        // below reproduces the disconnect order; the status call must finish.
        use std::sync::mpsc;
        let (directory, server) = loaded_server("status-lock-order", 2);
        let (holding_tx, holding_rx) = mpsc::channel();
        let holder = {
            let server = Arc::clone(&server);
            std::thread::spawn(move || {
                let live = server
                    .live_connections
                    .lock()
                    .unwrap_or_else(|poisoned| poisoned.into_inner());
                let _ = holding_tx.send(());
                std::thread::sleep(Duration::from_millis(500));
                let guard = server.lock();
                drop(guard);
                drop(live);
            })
        };
        holding_rx
            .recv_timeout(Duration::from_secs(5))
            .expect("the disconnecting side took the counter");
        let (done_tx, done_rx) = mpsc::channel();
        let reader = {
            let server = Arc::clone(&server);
            std::thread::spawn(move || {
                server.status_summary();
                let _ = done_tx.send(());
            })
        };
        if done_rx.recv_timeout(Duration::from_secs(5)).is_err() {
            panic!("the status call deadlocked against a holding disconnect");
        }
        let _ = holder.join();
        let _ = reader.join();
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_restored_registration_refreshes_with_the_same_identity_and_without_a_secret() {
        let (directory, report) = initialized("restore-refresh");
        let secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open");
        let address = "127.0.0.1:1000".parse().expect("address");
        let before = server
            .register(
                key(1),
                registration(Some("api"), Some(secret.as_str()), "host"),
                address,
            )
            .expect("join");
        let backup = directory.join("backup.json");
        let standby = directory.join("standby");
        server.backup(&backup).expect("backup");
        crate::backup::restore(&backup, &standby, false).expect("restore");
        let restored = Server::open(&standby).expect("open restored state");
        assert!(!restored.snapshot().nodes[0].online);

        let after = restored
            .register(key(1), registration(None, None, "host"), address)
            .expect("refresh with the registered key");
        assert_eq!(after.name, before.name);
        let snapshot = restored.snapshot();
        assert_eq!(snapshot.nodes.len(), 1);
        assert!(snapshot.nodes[0].online);
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn an_unknown_saved_identity_registration_reports_node_removed() {
        let (directory, _report) = initialized("unknown-identity");
        let server = Server::open(&directory).expect("open");
        let error = server
            .register(
                key(9),
                registration(None, None, "host"),
                "127.0.0.1:1000".parse().expect("address"),
            )
            .expect_err("an unknown saved identity must not register");
        assert_eq!(error.code, ErrorCode::NodeRemoved);
        let _ = fs::remove_dir_all(directory);
    }

    #[test]
    fn a_node_stays_online_until_its_last_control_connection_ends() {
        // Reproducer for the hand-over race: a node may hold two connections
        // while it reconnects, and the old one can finish after the new one
        // registered. The old callback used to mark the node offline, and then
        // it stayed offline in every later map even though a live connection
        // existed.
        let (directory, report) = initialized("last-connection");
        let secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open");
        let address = || "127.0.0.1:1000".parse().expect("address");
        server
            .register(
                key(1),
                registration(Some("api"), Some(secret.as_str()), "host"),
                address(),
            )
            .expect("join");
        // The hand-over connection registers before the old one is gone.
        server
            .register(key(1), registration(None, None, "host"), address())
            .expect("refresh");
        // The old connection ends: the node still has one live connection.
        Server::connection_closed(&server, key(1), true);
        assert!(
            server.snapshot().nodes[0].online,
            "the node must stay online while one control connection is live"
        );
        // A callback for a connection that was never counted must change
        // nothing.
        Server::connection_closed(&server, key(1), false);
        assert!(server.snapshot().nodes[0].online);
        // The last connection ends.
        Server::connection_closed(&server, key(1), true);
        assert!(!server.snapshot().nodes[0].online);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_lagging_compile_is_retried_when_nothing_else_changes() {
        // A deferred compile hides the node that joined after it. If the
        // network stops changing, no push would ever carry the complete map
        // unless the reaper pulls a new generation once the spacing is over.
        let (directory, server) = loaded_server("lagging-compile", 2000);
        server.netmap_for(node_key(1)).expect("warm map");
        {
            let mut guard = server.lock();
            guard
                .nodes
                .push(test_node_record(node_key(2001), "node-02001"));
            guard.selector_generation = guard.selector_generation.saturating_add(1);
            guard.netmap_version = guard.netmap_version.saturating_add(1);
            server.publish_netmap_version(&guard);
        }
        // Building a snapshot now answers from the lagging compile and records
        // when it may be retried.
        server
            .netmap_snapshot_at(server.current_netmap_version(), false)
            .expect("snapshot");
        let due = server.compile_due_ms.load(Ordering::Relaxed);
        assert!(due > 0, "the compile must be spaced out at 2000 nodes");
        let before = server.current_netmap_version();
        while unix_millis() < due {
            std::thread::sleep(Duration::from_millis(50));
        }
        server.reap().expect("reap");
        assert!(
            server.current_netmap_version() > before,
            "the reaper must retry the lagging compile on an idle network"
        );
        let map = server.netmap_for(node_key(1)).expect("map");
        let joined = NodeId::from_bytes(node_key(2001));
        assert!(
            map.peers.iter().any(|peer| peer.key == joined),
            "the retried compile must contain the node that joined"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_node_the_compile_does_not_know_yet_gets_no_map_instead_of_an_empty_one() {
        // A start returns once the first map is applied, so a map without the
        // peers the node may reach makes the first dial fail with `not_found`.
        let (directory, server) = loaded_server("first-map-lag", 4);
        server.compile_threshold_nanos.store(1, Ordering::Relaxed);
        server.netmap_for(node_key(1)).expect("warm map");
        add_node(&server, 5);
        rebuild_snapshot(&server);
        let request = || delta_request(true, false, 0);
        let error = server
            .netmap_push(node_key(5), request())
            .await
            .expect_err("the compile lags");
        assert_eq!(error.code, ErrorCode::Unauthorized);
        let due = server.compile_due_ms.load(Ordering::Relaxed);
        assert!(due > 0, "the wait must end on an idle network too");
        while unix_millis() < due {
            std::thread::sleep(Duration::from_millis(20));
        }
        server.reap().expect("reap");
        let push = server
            .netmap_push(node_key(5), request())
            .await
            .expect("push")
            .expect("map");
        let PushEvent::Netmap(map) = push_event(&push) else {
            panic!("the first push is a whole map");
        };
        assert_eq!(map.peers.len(), 4);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_node_that_joins_between_the_compile_and_the_snapshot_is_not_forgotten() {
        let (directory, server) = loaded_server("compile-gap", 4);
        let compile = server.compiled().expect("compile");
        add_node(&server, 5);
        server.compile_due_ms.store(0, Ordering::Relaxed);
        server.build_netmap_snapshot(compile).expect("snapshot");
        assert!(
            server.compile_due_ms.load(Ordering::Relaxed) > 0,
            "nothing else would build this version again"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    fn add_node(server: &Server, index: u32) {
        let mut guard = server.lock();
        guard.nodes.push(test_node_record(
            node_key(index),
            &format!("node-{index:05}"),
        ));
        guard.selector_generation += 1;
        guard.netmap_version += 1;
        server.publish_netmap_version(&guard);
    }

    #[test]
    fn concurrent_map_builds_overlap() {
        // Reproducer for the serialised control plane: every map build used to
        // run while holding the global state lock, so concurrent builds queued
        // on one mutex and a registration burst starved behind them. Builds
        // outside the lock overlap, and the snapshot is taken once for the
        // whole version.
        //
        // The test proves the property with locks instead of a wall clock: the
        // state lock and both snapshot gates are held by this thread for the
        // whole run, so a build that took any of them could not finish. Four
        // builder threads rendezvous on a barrier before building, so all of
        // them are in flight together. A wall-clock speedup ratio could not
        // tell overlap from scheduler noise on a shared CI machine.
        let (directory, server) = loaded_server("concurrent-maps", 800);
        // Warm the snapshot cache so the builds are map builds only.
        server.netmap_for(node_key(1)).expect("warm map");
        let threads = 4;
        let per_thread = 5;
        let barrier = Arc::new(std::sync::Barrier::new(threads + 1));
        let (done, finished) = std::sync::mpsc::channel();
        let state_guard = server.lock();
        let snapshot_gate = server
            .snapshot_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        let compile_gate = server
            .compile_gate
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        for _ in 0..threads {
            let server = Arc::clone(&server);
            let barrier = Arc::clone(&barrier);
            let done = done.clone();
            std::thread::spawn(move || {
                barrier.wait();
                for _ in 0..per_thread {
                    server.netmap_for(node_key(1)).expect("map");
                }
                let _ = done.send(());
            });
        }
        barrier.wait();
        for _ in 0..threads {
            finished
                .recv_timeout(Duration::from_secs(120))
                .expect("a map build waited for a lock that serialises builds");
        }
        drop((state_guard, snapshot_gate, compile_gate));
        let _ = fs::remove_dir_all(&directory);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_push_serves_a_recent_snapshot_and_is_retried() {
        // Reproducer for the join-burst stall: every version bump used to make
        // every push rebuild the whole snapshot behind one gate, so sessions
        // stopped answering their own requests and clients hit the 15 s
        // request timeout. A recent snapshot is now served as it is, and the
        // reaper raises the generation at the retry deadline so the next push
        // carries the complete map.
        let (directory, server) = loaded_server("snapshot-spacing", 8);
        let warm = server
            .netmap_push(node_key(1), push_request(false, 0))
            .await
            .expect("push")
            .expect("map");
        // A node joins directly, as a registration would, inside the spacing.
        {
            let mut guard = server.lock();
            guard
                .nodes
                .push(test_node_record(node_key(9), "node-00009"));
            guard.selector_generation = guard.selector_generation.saturating_add(1);
            guard.netmap_version = guard.netmap_version.saturating_add(1);
            server.publish_netmap_version(&guard);
        }
        let lagging = server
            .netmap_push(node_key(1), push_request(false, warm.version))
            .await
            .expect("push");
        assert!(
            lagging.is_none(),
            "a stale snapshot carries no newer map, but the call must still arm the retry"
        );
        let due = server.snapshot_due_ms.load(Ordering::Relaxed);
        assert!(due > 0, "serving a lagging snapshot must schedule a retry");
        while unix_millis() < due {
            std::thread::sleep(Duration::from_millis(20));
        }
        let before = server.current_netmap_version();
        server.reap().expect("reap");
        assert!(
            server.current_netmap_version() > before,
            "the reaper must raise the generation at the snapshot deadline"
        );
        assert!(
            server.cached_netmap_snapshot_any().is_none(),
            "the retry must drop the snapshot so the next push rebuilds instead of skipping"
        );
        let fresh = server
            .netmap_push(node_key(1), push_request(false, warm.version))
            .await
            .expect("push")
            .expect("map");
        assert!(fresh.version > warm.version);
        let mut decoder = latchet_proto::control::FrameDecoder::new();
        decoder.push(&fresh.frames[0]).expect("frame");
        let payload = decoder.next_frame().expect("decode").expect("a frame");
        match latchet_proto::control::PushEvent::decode(&payload).expect("push event") {
            latchet_proto::control::PushEvent::Netmap(map) => {
                assert_eq!(map.version, fresh.version);
                assert_eq!(map.peers.len(), 8, "the joined node must be visible");
            }
            // The connection holds the warm map, so the change may arrive as
            // the delta that adds the joined node.
            latchet_proto::control::PushEvent::Delta(delta) => {
                assert_eq!(delta.version, fresh.version);
                assert_eq!(delta.base, warm.version);
                assert_eq!(delta.upsert.len(), 1, "the joined node must be visible");
            }
            other => panic!("expected a netmap, got {other:?}"),
        }
        let _ = fs::remove_dir_all(&directory);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_first_map_waits_for_the_snapshot_retry_instead_of_rebuilding() {
        // During a join burst every new node's first map used to force a full
        // O(N) snapshot rebuild behind one gate; pushes took seconds and the
        // clients timed out. A first map for a node missing from a recent
        // snapshot must wait for the scheduled retry instead.
        let (directory, server) = loaded_server("first-map-spacing", 8);
        let warm = server
            .netmap_push(node_key(1), push_request(false, 0))
            .await
            .expect("push")
            .expect("map");
        {
            let mut guard = server.lock();
            guard
                .nodes
                .push(test_node_record(node_key(9), "node-00009"));
            guard.selector_generation = guard.selector_generation.saturating_add(1);
            guard.netmap_version = guard.netmap_version.saturating_add(1);
            server.publish_netmap_version(&guard);
        }
        let waiting = server.netmap_push(node_key(9), push_request(true, 0)).await;
        assert!(
            waiting.is_err(),
            "a node missing from the recent snapshot must wait for the retry"
        );
        assert_eq!(
            server
                .cached_netmap_snapshot_any()
                .map(|snapshot| snapshot.version),
            Some(warm.version),
            "no rebuild may run behind the snapshot gate for a first map"
        );
        let due = server.snapshot_due_ms.load(Ordering::Relaxed);
        assert!(due > 0);
        while unix_millis() < due {
            std::thread::sleep(Duration::from_millis(20));
        }
        server.reap().expect("reap");
        let push = server
            .netmap_push(node_key(9), push_request(true, 0))
            .await
            .expect("push")
            .expect("map");
        let mut decoder = latchet_proto::control::FrameDecoder::new();
        decoder.push(&push.frames[0]).expect("frame");
        let payload = decoder.next_frame().expect("decode").expect("a frame");
        match latchet_proto::control::PushEvent::decode(&payload).expect("push event") {
            latchet_proto::control::PushEvent::Netmap(map) => {
                assert_eq!(map.self_node.key, NodeId::from_bytes(node_key(9)));
                assert_eq!(map.peers.len(), 8, "the rebuilt map lists every peer");
            }
            other => panic!("expected a netmap, got {other:?}"),
        }
        let _ = fs::remove_dir_all(&directory);
    }

    #[tokio::test(flavor = "multi_thread", worker_threads = 2)]
    async fn a_push_is_encoded_on_the_build_pool() {
        // The push path returns a framed map event, so the connection task only
        // writes bytes. The frame has to decode exactly like the one the
        // protocol defines.
        let (directory, server) = loaded_server("push-frame", 8);
        let push = server
            .netmap_push(node_key(1), push_request(false, 0))
            .await
            .expect("push")
            .expect("map");
        assert_eq!(push.version, server.current_netmap_version());
        let mut decoder = latchet_proto::control::FrameDecoder::new();
        decoder.push(&push.frames[0]).expect("frame");
        let payload = decoder.next_frame().expect("decode").expect("a frame");
        match latchet_proto::control::PushEvent::decode(&payload).expect("push event") {
            latchet_proto::control::PushEvent::Netmap(map) => {
                assert_eq!(map.version, push.version);
                assert_eq!(map.self_node.name.as_str(), "node-00001");
                assert_eq!(map.peers.len(), 7);
            }
            other => panic!("expected a netmap, got {other:?}"),
        }
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn map_build_pool_respects_parallelism_and_caps_concurrency() {
        assert_eq!(map_build_workers(1), 1);
        assert_eq!(map_build_workers(3), 3);
        assert_eq!(map_build_workers(4), 4);
        assert_eq!(map_build_workers(44), 4);
    }

    #[test]
    fn pushes_progress_during_continuous_first_map_arrivals() {
        let mut queue = BuildQueue::default();
        queue.push(BuildPriority::FirstMap, 'f');
        for _ in 0..10 {
            queue.push(BuildPriority::FirstMap, 'f');
            assert_eq!(queue.pop(), Some('f'));
        }
        queue.push(BuildPriority::Push, 'p');
        queue.push(BuildPriority::Push, 'q');
        assert_eq!(queue.pop(), Some('p'));
        for _ in 0..8 {
            queue.push(BuildPriority::FirstMap, 'f');
            assert_eq!(queue.pop(), Some('f'));
        }
        assert_eq!(queue.pop(), Some('q'));
        assert_eq!(queue.pop(), Some('f'));
    }

    #[test]
    fn a_first_map_is_taken_before_queued_pushes() {
        // A registering node's first map must not wait behind a burst of pushes.
        let mut queue: BuildQueue<char> = BuildQueue::default();
        for _ in 0..8 {
            queue.push(BuildPriority::Push, 'p');
        }
        queue.push(BuildPriority::FirstMap, 'f');
        let mut order = Vec::new();
        while let Some(item) = queue.pop() {
            order.push(item);
        }
        assert_eq!(order, vec!['f', 'p', 'p', 'p', 'p', 'p', 'p', 'p', 'p']);
    }

    #[test]
    fn a_new_snapshot_shares_unchanged_node_records() {
        // The node table is copy-on-write: a new map version must not deep copy
        // every record, and one unchanged record must be the same allocation.
        let (directory, server) = loaded_server("snapshot-cow", 32);
        let first = server
            .netmap_snapshot_at(server.current_netmap_version(), true)
            .expect("first snapshot");
        // Building again for the same version reuses the cached snapshot.
        let cached = server
            .netmap_snapshot_at(server.current_netmap_version(), false)
            .expect("cached snapshot");
        assert!(Arc::ptr_eq(&first, &cached));

        server
            .set_services(
                node_key(1),
                &SetServicesParams {
                    services: vec![Service {
                        proto: latchet_proto::policy::Proto::Tcp,
                        port: 8080,
                        available: None,
                    }],
                    offers: Default::default(),
                },
            )
            .expect("services");
        let second = server
            .netmap_snapshot_at(server.current_netmap_version(), true)
            .expect("second snapshot");
        let changed = NodeId::from_bytes(node_key(1));
        let unchanged = NodeId::from_bytes(node_key(2));
        let position = |snapshot: &NetmapSnapshot, node: NodeId| snapshot.index[&node];
        assert!(
            !Arc::ptr_eq(
                &first.nodes[position(&first, changed)],
                &second.nodes[position(&second, changed)]
            ),
            "the changed record must be a new allocation"
        );
        assert!(
            Arc::ptr_eq(
                &first.nodes[position(&first, unchanged)],
                &second.nodes[position(&second, unchanged)]
            ),
            "an unchanged record must be shared with the previous version"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_revoked_delegable_key_stops_the_parent_from_minting() {
        let (directory, report) = initialized("mint-revoked-key");
        let _root_secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open");
        let secret = delegable_key(&server, agent_scope(900, 4), None);
        register_node(&server, 1, "orchestrator", secret.as_str());
        let key_id = server
            .snapshot()
            .nodes
            .first()
            .and_then(|node| node.join_key_id)
            .expect("the parent joined with a key");
        server.revoke_join_key(key_id).expect("revoke");
        let error = server
            .mint_child_key(key(1), mint_params(&["agent"], 60, 1))
            .expect_err("a revoked delegable key must not delegate");
        assert_eq!(error.code, ErrorCode::DelegationDenied);
        let _ = fs::remove_dir_all(&directory);
    }
    #[test]
    fn service_reachability_reaches_the_receivers() {
        let (directory, report) = initialized("service-health-map");
        let secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open");
        let register = |pair: u8, name: &str| {
            let params = registration(Some(name), Some(secret.as_str()), "host");
            server
                .register(
                    key(pair),
                    params,
                    "127.0.0.1:1000".parse().expect("address"),
                )
                .expect("register");
        };
        register(1, "api");
        register(2, "client");
        server
            .set_services(
                key(1),
                &SetServicesParams {
                    services: vec![Service::with_health(
                        latchet_proto::policy::Proto::Tcp,
                        8000,
                        false,
                    )],
                    offers: Default::default(),
                },
            )
            .expect("set services");

        // The receiver sees the reachability the publisher reported.
        let map = server.netmap_for(key(2)).expect("map");
        let api = map
            .peers
            .iter()
            .find(|peer| peer.name.as_str() == "api")
            .expect("api is visible");
        assert_eq!(
            api.services,
            vec![Service::with_health(
                latchet_proto::policy::Proto::Tcp,
                8000,
                false
            )]
        );

        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_state_file_of_another_schema_is_refused_with_a_hint() {
        let (directory, _) = initialized("other-schema");
        let path = directory.join(SERVER_STATE_FILE);
        let original = fs::read(&path).expect("state file");
        let value: serde_json::Value = serde_json::from_slice(&original).expect("state json");
        let newer = {
            let mut value = value.clone();
            value["schema_version"] = serde_json::json!(STATE_SCHEMA_VERSION + 1);
            value
        };
        let older = {
            let mut value = value.clone();
            value["schema_version"] = serde_json::json!(STATE_SCHEMA_VERSION - 1);
            value
        };
        // A file that names its schema the way earlier builds did records none.
        let unnamed = {
            let mut value = value;
            let object = value.as_object_mut().expect("state object");
            object.remove("schema_version");
            object.insert("version".to_owned(), serde_json::json!(1));
            value
        };
        for (sample, found) in [
            (newer, Some(STATE_SCHEMA_VERSION + 1)),
            (older, Some(STATE_SCHEMA_VERSION - 1)),
            (unnamed, None),
        ] {
            fs::write(&path, serde_json::to_vec(&sample).expect("encode")).expect("write state");
            let error = match Server::open(&directory) {
                Ok(_) => panic!("schema {found:?} must be refused"),
                Err(error) => error,
            };
            assert!(
                matches!(
                    &error,
                    StartupError::OtherSchema { found: seen, supported }
                        if *seen == found && *supported == STATE_SCHEMA_VERSION
                ),
                "{error}"
            );
            let object = error.to_error_object();
            assert_eq!(object.code, ErrorCode::StateCorrupt);
            let shown = found.map_or_else(|| "none".to_owned(), |found| found.to_string());
            assert!(
                object.message.contains(&format!("state schema {shown}")),
                "{}",
                object.message
            );
            assert!(
                object.hint.contains("initialise a new data directory"),
                "the hint names the fix: {}",
                object.hint
            );
        }
        // The file this build wrote still opens.
        fs::write(&path, &original).expect("restore state");
        Server::open(&directory).expect("the current schema opens");
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_fresh_state_records_no_last_run_address() {
        let (directory, _) = initialized("last-run-fresh");
        let server = Server::open(&directory).expect("open");
        assert_eq!(server.config().last_run_address, "");
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_recorded_address_survives_a_restart_and_can_be_replaced() {
        let (directory, _) = initialized("last-run-record");
        let server = Server::open(&directory).expect("open");
        server
            .set_last_run_address("127.0.0.1:7300")
            .expect("record");
        server.save().expect("save");
        drop(server);

        let reopened = Server::open(&directory).expect("reopen");
        assert_eq!(reopened.config().last_run_address, "127.0.0.1:7300");
        reopened
            .set_last_run_address("127.0.0.1:7400")
            .expect("replace");
        reopened.save().expect("save");
        drop(reopened);

        let again = Server::open(&directory).expect("open again");
        assert_eq!(again.config().last_run_address, "127.0.0.1:7400");
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_stale_snapshot_cannot_overwrite_a_newer_one() {
        let (directory, _) = initialized("stale-snapshot");
        let server = Server::open(&directory).expect("open");
        server
            .update(false, false, |state| {
                state.config.last_run_address = "old".to_owned();
                Ok(())
            })
            .expect("old mutation");
        let old_generation = server
            .write_generation
            .load(std::sync::atomic::Ordering::Acquire);
        let old_bytes = {
            let guard = server.lock();
            server.encode_state(&guard).expect("encode old")
        };
        server
            .update(true, false, |state| {
                state.config.last_run_address = "new".to_owned();
                Ok(())
            })
            .expect("new mutation");
        server
            .write_state(old_generation, &old_bytes)
            .expect("stale write is skipped");
        let disk: serde_json::Value = serde_json::from_slice(
            &fs::read(directory.join(SERVER_STATE_FILE)).expect("state file"),
        )
        .expect("state json");
        assert_eq!(disk["config"]["last_run_address"], "new");
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn group_commit_admission_survives_only_after_commit() {
        let (directory, _) = initialized("group-commit-admission");
        let server = Server::open(&directory).expect("open");
        let (_, secret) = server
            .create_join_key(JoinKeyRequest {
                tags: vec![],
                ephemeral: false,
                reusable: true,
                ttl_secs: None,
                max_uses: Some(1),
                delegable: None,
            })
            .expect("create key");
        let request = |pair| Registration {
            key: key(pair),
            params: registration(None, Some(secret.as_str()), "host"),
        };
        let mut uncommitted = server.enqueue_registration(request(1)).expect("queue");
        assert!(matches!(
            uncommitted.try_recv(),
            Err(oneshot::error::TryRecvError::Empty)
        ));
        assert!(server.snapshot().nodes.is_empty());
        drop(server);
        assert!(matches!(
            uncommitted.try_recv(),
            Err(oneshot::error::TryRecvError::Closed)
        ));

        let server = Server::open(&directory).expect("reopen before any commit");
        let network = server.lock().network.id;
        let version = server.subscribe_netmap(&network);
        let mut first = server.enqueue_registration(request(2)).expect("queue");
        let mut contender = server.enqueue_registration(request(3)).expect("queue");
        server.fail_next_write.store(true, Ordering::Release);
        server.persistence_tick();
        for reply in [&mut first, &mut contender] {
            assert!(
                matches!(reply.try_recv().expect("failure reply"), Err(error) if error.code == ErrorCode::IoError)
            );
        }
        assert!(!version.has_changed().expect("watch open"));
        assert!(server.snapshot().nodes.is_empty());

        let mut first = server.enqueue_registration(request(2)).expect("queue");
        let mut contender = server.enqueue_registration(request(3)).expect("queue");
        server.persistence_tick();
        first
            .try_recv()
            .expect("success reply")
            .expect("committed")
            .accept();
        assert!(
            matches!(contender.try_recv().expect("rejection reply"), Err(error) if error.code == ErrorCode::JoinSecretExhausted)
        );
        assert!(version.has_changed().expect("watch open"));
        drop(server);
        let reopened = Server::open(&directory).expect("reopen after success without shutdown");
        assert_eq!(reopened.snapshot().nodes[0].id, NodeId::from_bytes(key(2)));
        let retry = request(3);
        assert_eq!(
            reopened
                .register(retry.key, retry.params, "127.0.0.1:1".parse().unwrap(),)
                .unwrap_err()
                .code,
            ErrorCode::JoinSecretExhausted
        );
        drop(reopened);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn group_commit_shutdown_rejects_queued_registrations() {
        let (directory, report) = initialized("group-commit-shutdown");
        let server = Server::open(&directory).expect("open");
        let request = || {
            let mut params = registration(None, None, "host");
            params.join_secret = Some(secret_from_token(&report.token));
            Registration {
                key: key(1),
                params,
            }
        };
        let mut pending = server.enqueue_registration(request()).expect("queue");
        server.stop_registrations();
        assert!(matches!(pending.try_recv(), Ok(Err(error)) if error.code == ErrorCode::IoError));
        assert!(
            matches!(server.enqueue_registration(request()), Err(error) if error.code == ErrorCode::IoError)
        );
        server.persistence_tick();
        server.flush().expect("shutdown flush");
        drop(server);
        assert!(Server::open(&directory)
            .unwrap()
            .snapshot()
            .nodes
            .is_empty());
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn a_policy_that_is_not_flushed_is_active_and_logged_later() {
        let (directory, _) = initialized("policy-not-flushed");
        let server = Server::open(&directory).expect("open");
        let body = br#"{"rules":[{"src":["*"],"dst":["*"],"ports":["tcp:80"]}],"tests":[],"endpoints":[]}"#;
        let proposal = server.propose(body).expect("propose");
        server.fail_next_sync.store(true, Ordering::Release);
        let error = server
            .apply_proposal(proposal.id, &proposal.policy_sha256, unix_now(), 42)
            .unwrap_err();
        assert_eq!(error.code, ErrorCode::IoError);
        assert_eq!(server.policy_show().1, proposal.policy_sha256);
        // An entry ahead of the state would keep the server from starting if a
        // crash brought the old state file back.
        assert_eq!(server.audit_summary().leaves, 0);
        server.flush_dirty().expect("retry");
        drop(server);
        let reopened = Server::open(&directory).expect("reopen");
        assert_eq!(reopened.policy_show().1, proposal.policy_sha256);
        assert_eq!(reopened.audit_summary().leaves, 1);
        drop(reopened);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn group_commit_policy_replays_audit_only_after_commit() {
        use latchet_proto::naming::{AUDIT_EXPORT_LEAVES_FILE, AUDIT_LEAVES_FILE};
        let (directory, _) = initialized("group-commit-policy");
        let server = Server::open(&directory).expect("open");
        let old = server.policy_show().1;
        let body = br#"{"rules":[{"src":["*"],"dst":["*"],"ports":["tcp:80"]}],"tests":[],"endpoints":[]}"#;
        let proposal = server.propose(body).expect("propose");
        let network = server.lock().network.id;
        let version = server.subscribe_netmap(&network);
        let apply = || server.apply_proposal(proposal.id, &proposal.policy_sha256, unix_now(), 42);
        server.fail_next_write.store(true, Ordering::Release);
        assert_eq!(apply().unwrap_err().code, ErrorCode::IoError);
        assert_eq!(server.policy_show().1, old);
        assert_eq!(server.audit_summary().leaves, 0);
        assert!(!version.has_changed().expect("watch open"));

        // Preserve the old audit file to simulate the crash window after the
        // policy commit and before the audit leaf was written.
        let leaves = directory.join(AUDIT_LEAVES_FILE);
        let old_leaves = fs::read(&leaves).unwrap();
        fs::remove_file(&leaves).unwrap();
        fs::create_dir(&leaves).unwrap();
        assert_eq!(apply().unwrap_err().code, ErrorCode::IoError);
        drop(server);
        fs::remove_dir(&leaves).unwrap();
        fs::write(leaves, old_leaves).unwrap();
        for _ in 0..2 {
            let reopened = Server::open(&directory).expect("recover pending approval");
            assert_eq!(reopened.policy_show().1, proposal.policy_sha256);
            assert_eq!(reopened.audit_summary().leaves, 1);
            let out = directory.join("export");
            reopened.audit_export(&out).expect("export");
            let bytes = fs::read(out.join(AUDIT_EXPORT_LEAVES_FILE)).unwrap();
            let entries = latchet_audit::parse_leaves_file(&bytes, 16).unwrap();
            let leaf = latchet_audit::Leaf::decode(&entries[0]).unwrap();
            assert_eq!(leaf.policy_version, reopened.snapshot().policy_version);
            assert_eq!(hex::encode(leaf.policy_sha256), proposal.policy_sha256);
            assert_eq!(leaf.proposal_id, proposal.id);
            assert_eq!(leaf.operator_uid, 42);
        }
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn a_removal_that_is_not_flushed_stays_removed_and_is_retried() {
        let (directory, report) = initialized("removal-not-flushed");
        let secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open");
        for (pair, name) in [(1, "gone"), (2, "kept")] {
            server
                .register(
                    key(pair),
                    registration(Some(name), Some(secret.as_str()), "host"),
                    "127.0.0.1:1000".parse().expect("address"),
                )
                .expect("register");
        }
        server.flush_dirty().expect("settle");
        let gone = NodeName::parse("gone").expect("name");
        let on_disk = || {
            fs::read_to_string(directory.join(SERVER_STATE_FILE))
                .expect("state file")
                .contains("\"name\":\"gone\"")
        };
        let in_memory = || server.snapshot().nodes.iter().any(|node| node.name == gone);
        assert!(on_disk());

        // The file was not replaced: nothing changed anywhere.
        server.fail_next_write.store(true, Ordering::Release);
        assert_eq!(
            server.remove_node(&gone, 0).unwrap_err().code,
            ErrorCode::IoError
        );
        assert!(on_disk() && in_memory());

        // The file was replaced: the removal holds, and the caller still hears
        // that it is not safely stored.
        let before = server.current_netmap_version();
        server.fail_next_sync.store(true, Ordering::Release);
        let error = server.remove_node(&gone, 0).unwrap_err();
        assert_eq!(error.code, ErrorCode::IoError);
        assert!(error.hint.contains("is still valid"), "{}", error.hint);
        assert!(!on_disk() && !in_memory());
        assert!(server.current_netmap_version() > before);
        assert!(
            server.persisted_generation.load(Ordering::Acquire)
                < server.write_generation.load(Ordering::Acquire)
        );

        server.flush_dirty().expect("retry");
        assert!(!on_disk() && !in_memory());
        assert_eq!(
            server.persisted_generation.load(Ordering::Acquire),
            server.write_generation.load(Ordering::Acquire)
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_failed_background_write_stays_dirty_and_is_retried() {
        let (directory, _) = initialized("failed-write-retry");
        let server = Server::open(&directory).expect("open");
        server
            .update(false, false, |state| {
                state.config.last_run_address = "retry-me".to_owned();
                Ok(())
            })
            .expect("mutation");
        server
            .fail_next_write
            .store(true, std::sync::atomic::Ordering::Release);
        assert!(server.flush_dirty().is_err());
        server.flush_dirty().expect("retry succeeds");
        let disk: serde_json::Value = serde_json::from_slice(
            &fs::read(directory.join(SERVER_STATE_FILE)).expect("state file"),
        )
        .expect("state json");
        assert_eq!(disk["config"]["last_run_address"], "retry-me");
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn pause_marks_node_paused_clears_reachability_and_preserves_identity() {
        let (directory, report) = initialized("pause-node");
        let secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open");
        server
            .register_embedded_relay(Relay {
                id: latchet_proto::netmap::RelayId::parse("r1").expect("relay"),
                key: NodeId::from_bytes([99u8; 32]),
                udp: vec![latchet_proto::ip::EndpointAddr::parse("127.0.0.1:7301").expect("addr")],
                tcp: Vec::new(),
                region: "local".to_owned(),
                shared: false,
            })
            .expect("relay");
        let register = |pair: u8, name: &str| {
            let params = registration(Some(name), Some(secret.as_str()), "host");
            server
                .register(
                    key(pair),
                    params,
                    "127.0.0.1:1000".parse().expect("address"),
                )
                .expect("register");
        };
        register(1, "mobile");
        register(2, "desktop");

        server
            .set_endpoints(
                key(1),
                &SetEndpointsParams {
                    candidates: vec![latchet_proto::netmap::Endpoint {
                        addr: latchet_proto::ip::EndpointAddr::parse("192.0.2.10:4000")
                            .expect("ep"),
                        kind: latchet_proto::netmap::EndpointKind::Host,
                    }],
                    home_relay: Some(latchet_proto::netmap::RelayId::parse("r1").expect("relay")),
                },
            )
            .expect("endpoints");

        let before = server.current_netmap_version();
        server.pause(key(1)).expect("pause");
        assert!(server.current_netmap_version() > before);

        // Offline notification from closing the control socket must keep paused state.
        server.offline(key(1));

        let snap = server.snapshot();
        let mobile = snap
            .nodes
            .iter()
            .find(|node| node.id == NodeId::from_bytes(key(1)))
            .expect("mobile stays registered");
        assert!(!mobile.online);
        assert!(mobile.paused);
        assert_eq!(mobile.offline_since, None);
        assert!(mobile.endpoints.is_empty());
        assert_eq!(mobile.home_relay, None);

        let peer_map = server.netmap_for(key(2)).expect("peer map");
        let paused_peer = peer_map
            .peers
            .iter()
            .find(|peer| peer.key == NodeId::from_bytes(key(1)))
            .expect("peer present");
        assert!(paused_peer.paused);
        assert!(!paused_peer.online);

        let paused_ver = server.current_netmap_version();
        let params = RegisterParams {
            protocol: latchet_proto::naming::PROTOCOL_VERSION,
            join_secret: None,
            ..registration(None, None, "host")
        };
        server
            .register(key(1), params, "127.0.0.1:1001".parse().expect("address"))
            .expect("resume register");
        assert!(server.current_netmap_version() > paused_ver);
        let resumed_map = server.netmap_for(key(2)).expect("resumed map");
        let resumed_peer = resumed_map
            .peers
            .iter()
            .find(|peer| peer.key == NodeId::from_bytes(key(1)))
            .expect("peer present");
        assert!(!resumed_peer.paused);
        assert!(resumed_peer.online);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn ephemeral_paused_node_is_kept_across_offline_grace() {
        let (directory, _) = initialized("pause-ephemeral");
        let server = Server::open(&directory).expect("open");
        let (_, secret) = server
            .create_join_key(JoinKeyRequest {
                tags: vec![],
                ephemeral: true,
                reusable: true,
                ttl_secs: None,
                max_uses: None,
                delegable: None,
            })
            .expect("ephemeral key");
        register_node(&server, 1, "ephemeral-silent", secret.as_str());
        register_node(&server, 2, "ephemeral-offline", secret.as_str());

        server.pause(key(1)).expect("pause");
        server.offline(key(2));

        let future = unix_now() + EPHEMERAL_GRACE_SECS + 120;
        let changed = server
            .reap_locked(&mut server.lock(), future)
            .expect("reap_locked");
        assert_eq!(changed, 1);
        let ids: Vec<NodeId> = server.snapshot().nodes.iter().map(|node| node.id).collect();
        assert!(
            ids.contains(&NodeId::from_bytes(key(1))),
            "paused ephemeral node must survive past offline grace"
        );
        assert!(
            !ids.contains(&NodeId::from_bytes(key(2))),
            "offline unpaused ephemeral node must be reaped"
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn same_key_ephemeral_replacement_preserves_name_and_policy_within_security_bounds() {
        let (directory, report) = initialized("ephemeral-replace");
        let permanent_secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open");
        let addr: SocketAddr = "127.0.0.1:1000".parse().expect("address");

        // Operator A reusable ephemeral key.
        let (_, op_a_secret) = server
            .create_join_key(JoinKeyRequest {
                tags: vec![tag("k8s-svc")],
                ephemeral: true,
                reusable: true,
                ttl_secs: None,
                max_uses: None,
                delegable: None,
            })
            .expect("op A key");
        // Operator B reusable ephemeral key (different key, same tags).
        let (_, op_b_secret) = server
            .create_join_key(JoinKeyRequest {
                tags: vec![tag("k8s-svc")],
                ephemeral: true,
                reusable: true,
                ttl_secs: None,
                max_uses: None,
                delegable: None,
            })
            .expect("op B key");

        // External caller peer + permanent node.
        let caller = server
            .register(
                key(1),
                registration(
                    Some("caller"),
                    Some(permanent_secret.as_str()),
                    "caller-host",
                ),
                addr,
            )
            .expect("caller");
        assert_eq!(caller.name.as_str(), "caller");
        let perm = server
            .register(
                key(2),
                registration(
                    Some("perm-db"),
                    Some(permanent_secret.as_str()),
                    "k8s-svc:c/default/perm-db",
                ),
                addr,
            )
            .expect("perm");
        assert_eq!(perm.name.as_str(), "perm-db");

        // Operator A creates ephemeral proxy for Service default/web.
        let svc_host = "k8s-svc:lab/default/web";
        let first = server
            .register(
                key(10),
                registration(Some("web-default"), Some(op_a_secret.as_str()), svc_host),
                addr,
            )
            .expect("first proxy");
        assert_eq!(first.name.as_str(), "web-default");

        // Apply policy explicitly targeting `node:web-default`.
        apply_test_policy(
            &server,
            r#"{"rules":[{"src":["node:caller"],"dst":["node:web-default"],"ports":["tcp:80"]}],"tests":[],"endpoints":[]}"#,
        );

        // Simulate abrupt pod death (offline without logout).
        server.offline(key(10));

        // Security boundary 1: a different ephemeral key (Operator B) MUST NOT
        // replace Operator A's node even with identical name and hostname.
        let hijacker = server
            .register(
                key(11),
                registration(Some("web-default"), Some(op_b_secret.as_str()), svc_host),
                addr,
            )
            .expect("different key falls back");
        assert_eq!(hijacker.name.as_str(), "web-default-2");

        // Security boundary 2: same Operator A key with a DIFFERENT Service
        // hostname MUST NOT replace default/web.
        let other_svc = server
            .register(
                key(12),
                registration(
                    Some("web-default"),
                    Some(op_a_secret.as_str()),
                    "k8s-svc:lab/other/web",
                ),
                addr,
            )
            .expect("different service falls back");
        assert_eq!(other_svc.name.as_str(), "web-default-3");

        // Security boundary 3: ephemeral key MUST NOT replace a permanent node.
        let perm_try = server
            .register(
                key(13),
                registration(
                    Some("perm-db"),
                    Some(op_a_secret.as_str()),
                    "k8s-svc:c/default/perm-db",
                ),
                addr,
            )
            .expect("permanent node protected");
        assert_eq!(perm_try.name.as_str(), "perm-db-2");

        // Happy path: recreated proxy pod for default/web uses Operator A key +
        // same explicit name + same Service hostname -> replaces key(10) in place,
        // keeps `web-default`, leaves zero offline ghost, and keeps policy rule live.
        let replacement = server
            .register(
                key(14),
                registration(Some("web-default"), Some(op_a_secret.as_str()), svc_host),
                addr,
            )
            .expect("replacement");
        assert_eq!(replacement.name.as_str(), "web-default");

        let snap = server.snapshot();
        assert!(
            !snap
                .nodes
                .iter()
                .any(|n| n.id == NodeId::from_bytes(key(10))),
            "old force-killed ephemeral node must be removed"
        );
        let new_node = snap
            .nodes
            .iter()
            .find(|n| n.id == NodeId::from_bytes(key(14)))
            .expect("new node present");
        assert_eq!(new_node.name.as_str(), "web-default");
        assert!(new_node.online);
        assert!(new_node.ephemeral);

        // Policy `node:caller -> node:web-default tcp:80` must immediately apply to key(14).
        let map = server.netmap_for(key(1)).expect("caller netmap");
        let peer = map
            .peers
            .iter()
            .find(|p| p.key == NodeId::from_bytes(key(14)))
            .expect("caller sees replacement web-default via node: policy");
        assert_eq!(peer.name.as_str(), "web-default");
        assert!(!map
            .peers
            .iter()
            .any(|p| p.key == NodeId::from_bytes(key(10))));

        // Security boundary 4: after graceful logout removes `web-default`,
        // another key or another Service hostname MUST NOT reclaim the
        // policy-referenced name, whereas the exact same workload (same join
        // key + same hostname) MAY reclaim it cleanly.
        server.logout(key(14)).expect("logout");
        let hijacker_after_logout = server
            .register(
                key(15),
                registration(Some("web-default"), Some(op_b_secret.as_str()), svc_host),
                addr,
            )
            .expect("other key after logout");
        assert_eq!(
            hijacker_after_logout.name.as_str(),
            "web-default-4",
            "different key must not reclaim policy-referenced name after logout"
        );
        let other_svc_after_logout = server
            .register(
                key(16),
                registration(
                    Some("web-default"),
                    Some(op_a_secret.as_str()),
                    "k8s-svc:lab/other/web",
                ),
                addr,
            )
            .expect("other service after logout");
        assert_eq!(
            other_svc_after_logout.name.as_str(),
            "web-default-5",
            "different service hostname must not reclaim policy-referenced name after logout"
        );
        let same_svc_after_logout = server
            .register(
                key(17),
                registration(Some("web-default"), Some(op_a_secret.as_str()), svc_host),
                addr,
            )
            .expect("same workload reclaims after logout");
        assert_eq!(same_svc_after_logout.name.as_str(), "web-default");

        // Security boundary 5: after an explicit admin removal, even the same
        // workload MUST NOT reclaim the policy-referenced name.
        server
            .remove_node(&same_svc_after_logout.name, 0)
            .expect("admin remove");
        let after_admin_remove = server
            .register(
                key(18),
                registration(Some("web-default"), Some(op_a_secret.as_str()), svc_host),
                addr,
            )
            .expect("register after admin remove");
        assert_eq!(
            after_admin_remove.name.as_str(),
            "web-default-6",
            "admin-removed policy-referenced name must stay reserved"
        );

        // Security boundary 6 (takeover invalidation): if `op_a` logs out of
        // `handoff-app`, then a permanent node legitimately takes `handoff-app`,
        // policy binds `node:handoff-app`, and the permanent node later expires,
        // `op_a` MUST NOT use its stale logout tombstone to reclaim `handoff-app`.
        let handoff_host = "k8s-svc:lab/default/handoff-app";
        let e1 = server
            .register(
                key(19),
                registration(
                    Some("handoff-app"),
                    Some(op_a_secret.as_str()),
                    handoff_host,
                ),
                addr,
            )
            .expect("e1");
        assert_eq!(e1.name.as_str(), "handoff-app");
        server.logout(key(19)).expect("e1 logout");

        let (_, expiring_perm_secret) = server
            .create_join_key(JoinKeyRequest {
                tags: vec![],
                ephemeral: false,
                reusable: false,
                ttl_secs: Some(60),
                max_uses: Some(1),
                delegable: None,
            })
            .expect("expiring perm key");
        let perm_takeover = server
            .register(
                key(20),
                registration(
                    Some("handoff-app"),
                    Some(expiring_perm_secret.as_str()),
                    "perm-host",
                ),
                addr,
            )
            .expect("permanent node takes over handoff-app");
        assert_eq!(perm_takeover.name.as_str(), "handoff-app");

        apply_test_policy(
            &server,
            r#"{"rules":[{"src":["node:caller"],"dst":["node:handoff-app"],"ports":["tcp:80"]}],"tests":[],"endpoints":[]}"#,
        );
        let future = unix_now() + 3600;
        let reaped = server
            .reap_locked(&mut server.lock(), future)
            .expect("reap expired permanent node");
        assert!(reaped >= 1, "expired permanent node must be reaped");

        let stale_attempt = server
            .register(
                key(21),
                registration(
                    Some("handoff-app"),
                    Some(op_a_secret.as_str()),
                    handoff_host,
                ),
                addr,
            )
            .expect("stale ephemeral owner falls back");
        assert_eq!(
            stale_attempt.name.as_str(),
            "handoff-app-2",
            "stale logout tombstone must not hijack a name taken over by another node"
        );

        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn tombstone_json_without_ephemeral_owner_remains_backward_compatible() {
        let id = NodeId::from_bytes(key(99));
        let legacy_json = serde_json::json!({
            "id": id,
            "reason": "expired",
            "at": 1_760_000_000u64,
        });
        let decoded: Tombstone =
            serde_json::from_value(legacy_json).expect("decode legacy tombstone");
        assert_eq!(decoded.id, id);
        assert_eq!(decoded.reason, TombstoneReason::Expired);
        assert_eq!(decoded.at, 1_760_000_000);
        assert!(decoded.ephemeral_owner.is_none());
        let encoded = serde_json::to_value(&decoded).expect("encode tombstone");
        assert!(
            encoded.get("ephemeral_owner").is_none(),
            "ephemeral_owner: None must be omitted on serialization"
        );
    }

    #[tokio::test]
    async fn endpoint_changes_while_a_direct_relay_reconnects() {
        use crate::control::Handler;
        use latchet_proto::control::DirectPeerPath;

        let (directory, report) = initialized("relay-endpoints");
        let server = Server::open(&directory).unwrap();
        let secret = secret_from_token(&report.token);
        register_node(&server, 1, "caller", secret.as_str());
        register_node(&server, 2, "edge", secret.as_str());
        let addr = "198.51.100.10:40000".parse().unwrap();
        let endpoints = |port| SetEndpointsParams {
            candidates: vec![Endpoint {
                kind: latchet_proto::netmap::EndpointKind::Host,
                addr: EndpointAddr::parse(&format!("198.51.100.10:{port}")).unwrap(),
            }],
            home_relay: None,
        };
        let offer = SetPeerRelayParams {
            capable: true,
            offer_host: true,
        };
        server.set_peer_relay(key(1), offer, addr).unwrap();
        server
            .report_paths(
                key(1),
                ReportPathsParams {
                    direct_peers: vec![DirectPeerPath {
                        peer: NodeId::from_bytes(key(2)),
                        rtt_ms: 12,
                    }],
                    udp_relay_ok: true,
                },
            )
            .unwrap();
        let caller = server.clone();
        let changes = std::thread::spawn(move || {
            for port in 40000..41000 {
                caller.set_endpoints(key(1), &endpoints(port)).unwrap();
            }
        });
        for _ in 0..100 {
            server.set_endpoints(key(2), &endpoints(50000)).unwrap();
            server.set_peer_relay(key(2), offer, addr).unwrap();
            server.disconnected(key(2), true).await;
            server
                .register(key(2), registration(None, None, "host"), addr)
                .unwrap();
        }
        changes.join().unwrap();
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn reconnect_during_disconnect_keeps_new_relay_offer() {
        let (directory, report) = initialized("relay-disconnect");
        let server = Server::open(&directory).unwrap();
        let key = key(77);
        let addr = "198.51.100.10:40000".parse().unwrap();
        let secret = secret_from_token(&report.token);
        server
            .register(
                key,
                registration(Some("host"), Some(secret.as_str()), "host"),
                addr,
            )
            .unwrap();
        server.connection_closed(key, true);
        let id = NodeId::from_bytes(key);
        server.cleanup_peer_relay_connection(key, || {
            server
                .register(key, registration(None, None, "host"), addr)
                .unwrap();
            server
                .set_endpoints(
                    key,
                    &SetEndpointsParams {
                        candidates: vec![Endpoint {
                            kind: latchet_proto::netmap::EndpointKind::Host,
                            addr: EndpointAddr::parse("198.51.100.10:50000").unwrap(),
                        }],
                        home_relay: None,
                    },
                )
                .unwrap();
            server
                .set_peer_relay(
                    key,
                    SetPeerRelayParams {
                        capable: true,
                        offer_host: true,
                    },
                    addr,
                )
                .unwrap();
            assert!(server.is_peer_relay_hosting(id));
        });
        assert!(server.is_peer_relay_hosting(id));
        fs::remove_dir_all(directory).unwrap();
    }

    /// The other end notices later that the direct path is gone.
    #[test]
    fn a_node_that_lost_its_direct_path_gets_a_place_from_a_measurement() {
        use latchet_proto::control::DirectPeerPath;
        const NODES: u32 = 30;
        let (directory, server) = loaded_server("wake-after-direct", NODES);
        let addr: SocketAddr = "198.51.100.10:40000".parse().unwrap();
        for index in 1..=NODES {
            let endpoints = SetEndpointsParams {
                candidates: vec![Endpoint {
                    kind: latchet_proto::netmap::EndpointKind::Host,
                    addr: EndpointAddr::parse(&format!("198.51.100.{index}:50000")).unwrap(),
                }],
                home_relay: None,
            };
            server.set_endpoints(node_key(index), &endpoints).unwrap();
            let relay = SetPeerRelayParams {
                capable: true,
                offer_host: true,
            };
            server.set_peer_relay(node_key(index), relay, addr).unwrap();
        }
        server.reconcile_peer_relays(false);
        let id = |i: u32| NodeId::from_bytes(node_key(i));
        let report = |from: u32, to: Option<u32>| {
            let direct_peers = to.map(|to| DirectPeerPath {
                peer: id(to),
                rtt_ms: 120,
            });
            let params = ReportPathsParams {
                direct_peers: direct_peers.into_iter().collect(),
                udp_relay_ok: true,
            };
            server.report_paths(node_key(from), params).unwrap();
        };
        let assigned = |i: u32| {
            let hub = server.peer_relay.lock().unwrap();
            hub.runtimes[&id(i)].assigned_relays.clone()
        };
        let wake = |from: u32, relay: NodeId| {
            let params = PeerRelayWakeParams {
                relay,
                peer: id(1),
                nonce: "AAAAAAAAAAAAAAAAAAAAAA".into(),
                in_use: false,
            };
            server.peer_relay_wake(node_key(from), params)
        };
        for from in 2..=NODES {
            report(from, Some(1));
        }
        report(1, Some(NODES));
        for from in 2..NODES {
            for relay in assigned(from) {
                if relay != id(1) {
                    let _ = wake(from, relay);
                }
            }
        }
        let has = assigned(1);
        let mut free = assigned(NODES).into_iter();
        let relay = free
            .find(|relay| *relay != id(1) && !has.contains(relay))
            .unwrap();
        let refused = wake(NODES, relay).unwrap_err();
        assert_eq!(refused.code, ErrorCode::RateLimited);
        report(NODES, None);
        wake(NODES, relay).unwrap();
        assert!(assigned(1).contains(&relay));
        // Measurements from both ends do not add up, and use counts for both.
        let pinned = |i: u32, end: u64| {
            let mut hub = server.peer_relay.lock().unwrap();
            let rt = hub.runtimes.get_mut(&id(i)).unwrap();
            let at = Instant::now() + Duration::from_secs(end);
            rt.wake_relays.clear();
            rt.wake_relays.insert(relay, at);
        };
        let left = |i: u32| {
            let hub = server.peer_relay.lock().unwrap();
            let until = hub.runtimes[&id(i)].wake_relays[&relay];
            until.saturating_duration_since(Instant::now()).as_secs()
        };
        report(NODES, Some(1));
        let ask = |in_use: bool| {
            let params = PeerRelayWakeParams {
                relay,
                peer: id(1),
                nonce: "AAAAAAAAAAAAAAAAAAAAAA".into(),
                in_use,
            };
            server.peer_relay_wake(node_key(NODES), params).unwrap();
            (left(NODES), left(1))
        };
        pinned(NODES, 100);
        pinned(1, 0);
        for _ in 0..2 {
            let (own, peer) = ask(false);
            assert!(own <= 100 && (290..=300).contains(&peer), "{own} {peer}");
        }
        let (own, peer) = ask(true);
        assert!(own >= 1190 && (1190..=1200).contains(&peer), "{own} {peer}");
        drop(server);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn a_relay_in_use_stays_when_others_become_shorter() {
        use latchet_proto::control::DirectPeerPath;
        const NODES: u32 = 12;
        let (directory, server) = loaded_server("relay-in-use", NODES);
        let addr: SocketAddr = "198.51.100.10:40000".parse().unwrap();
        for index in 1..=NODES {
            let endpoints = SetEndpointsParams {
                candidates: vec![Endpoint {
                    kind: latchet_proto::netmap::EndpointKind::Host,
                    addr: EndpointAddr::parse(&format!("198.51.100.{index}:50000")).unwrap(),
                }],
                home_relay: None,
            };
            server.set_endpoints(node_key(index), &endpoints).unwrap();
            let relay = SetPeerRelayParams {
                capable: true,
                offer_host: true,
            };
            server.set_peer_relay(node_key(index), relay, addr).unwrap();
        }
        server.reconcile_peer_relays(false);
        let id = |i: u32| NodeId::from_bytes(node_key(i));
        let report = |from: u32, rtt_ms: u16| {
            let params = ReportPathsParams {
                direct_peers: [1, 2]
                    .map(|i| DirectPeerPath {
                        peer: id(i),
                        rtt_ms,
                    })
                    .into(),
                udp_relay_ok: true,
            };
            server.report_paths(node_key(from), params).unwrap();
        };
        let assigned = |i: u32, relay: u32| {
            let hub = server.peer_relay.lock().unwrap();
            hub.runtimes[&id(i)].assigned_relays.contains(&id(relay))
        };
        for (relay, in_use) in [(5, false), (6, true)] {
            report(relay, 20);
            assert!(assigned(1, relay) && assigned(2, relay));
            let params = PeerRelayWakeParams {
                relay: id(relay),
                peer: id(2),
                nonce: "AAAAAAAAAAAAAAAAAAAAAA".into(),
                in_use,
            };
            server.peer_relay_wake(node_key(1), params).unwrap();
        }
        // Relays that are only measured do not take its place.
        for end in [1, 2] {
            let mut hub = server.peer_relay.lock().unwrap();
            let runtime = hub.runtimes.get_mut(&id(end)).unwrap();
            for relay in [3, 4, 11, 12] {
                assert!(runtime.wake(id(relay), true, false, Instant::now()));
            }
        }
        for from in 7..=10 {
            report(from, 5);
        }
        for end in [1, 2] {
            assert!(!assigned(end, 5), "{end}");
            assert!(assigned(end, 6), "{end}");
        }
        drop(server);
        fs::remove_dir_all(directory).unwrap();
    }

    #[test]
    fn a_burst_of_joins_does_not_plan_the_peer_relays_once_per_join() {
        const NODES: u32 = 20;
        let (directory, server) = loaded_server("relay-burst", NODES);
        server.compile_threshold_nanos.store(1, Ordering::Relaxed);
        let net = server.snapshot().network.id;
        let addr: SocketAddr = "198.51.100.10:40000".parse().unwrap();
        let mut receivers: Vec<_> = (1..=NODES)
            .map(|index| server.subscribe_peer_relay(&net, node_key(index)).unwrap())
            .collect();
        for index in 1..=NODES {
            let endpoints = SetEndpointsParams {
                candidates: vec![Endpoint {
                    kind: latchet_proto::netmap::EndpointKind::Host,
                    addr: EndpointAddr::parse(&format!("198.51.100.{index}:50000")).unwrap(),
                }],
                home_relay: None,
            };
            let relay = SetPeerRelayParams {
                capable: true,
                offer_host: true,
            };
            server.set_endpoints(node_key(index), &endpoints).unwrap();
            server.set_peer_relay(node_key(index), relay, addr).unwrap();
        }
        let mut drain = || -> Vec<Vec<usize>> {
            receivers
                .iter_mut()
                .map(|receiver| {
                    std::iter::from_fn(|| receiver.try_recv().ok())
                        .map(|event| match event {
                            PushEvent::PeerRelays(event) => event.relays.len(),
                            other => panic!("unexpected {other:?}"),
                        })
                        .collect()
                })
                .collect()
        };
        // Every plan of the network tells the nodes that joined before about
        // the newest one.
        let pushed: usize = drain().iter().map(Vec::len).sum();
        assert!(pushed <= 2, "{pushed} events for {NODES} joins");

        std::thread::sleep(POLICY_COMPILE_SPACING + Duration::from_millis(100));
        server.reap().expect("reap");
        for (index, events) in drain().iter().enumerate() {
            assert_eq!(events.last(), Some(&4), "node {} of the burst", index + 1);
        }

        // The nodes that leave together are planned for together too.
        for index in 1..NODES {
            server.connection_closed(node_key(index), true);
            server.cleanup_peer_relay_connection(node_key(index), || {});
        }
        assert!(drain().iter().all(Vec::is_empty));
        std::thread::sleep(POLICY_COMPILE_SPACING + Duration::from_millis(100));
        server.reap().expect("reap");
        assert_eq!(drain().last(), Some(&vec![0]), "every host has left");
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn concurrent_reconnect_set_peer_relay_receives_initial_snapshot() {
        let (directory, report) = initialized("peer-relay-reconnect");
        let secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open server");
        let addr: SocketAddr = "198.51.100.10:40000".parse().unwrap();
        let node_key = key(77);
        server
            .register(
                node_key,
                registration(Some("reconn-host"), Some(secret.as_str()), "host-a"),
                addr,
            )
            .expect("register");
        server
            .set_endpoints(
                node_key,
                &SetEndpointsParams {
                    candidates: vec![Endpoint {
                        kind: latchet_proto::netmap::EndpointKind::Host,
                        addr: EndpointAddr::parse("198.51.100.10:50000").unwrap(),
                    }],
                    home_relay: None,
                },
            )
            .expect("set_endpoints");
        server
            .report_paths(
                node_key,
                ReportPathsParams {
                    direct_peers: vec![],
                    udp_relay_ok: true,
                },
            )
            .expect("report_paths");
        let net_id = server.snapshot().network.id;

        // First connection subscribes and sends set_peer_relay -> receives v1 snapshot.
        let mut rx1 = server
            .subscribe_peer_relay(&net_id, node_key)
            .expect("subscribe conn 1");
        server
            .set_peer_relay(
                node_key,
                SetPeerRelayParams {
                    capable: true,
                    offer_host: true,
                },
                addr,
            )
            .expect("set_peer_relay conn 1");
        let ev1 = rx1.try_recv().expect("conn 1 initial peer_relays");
        let PushEvent::PeerRelays(pr1) = ev1 else {
            panic!("expected PeerRelays");
        };
        assert!(pr1.host_allowed);
        assert_eq!(pr1.version, 1);

        // Concurrent second connection arrives BEFORE conn 1 closes and sends set_peer_relay.
        let mut rx2 = server
            .subscribe_peer_relay(&net_id, node_key)
            .expect("subscribe conn 2");
        server
            .set_peer_relay(
                node_key,
                SetPeerRelayParams {
                    capable: true,
                    offer_host: true,
                },
                addr,
            )
            .expect("set_peer_relay conn 2");
        let ev2 = rx2
            .try_recv()
            .expect("conn 2 must immediately receive initial peer_relays snapshot");
        let PushEvent::PeerRelays(pr2) = ev2 else {
            panic!("expected PeerRelays");
        };
        assert!(pr2.host_allowed);
        assert!(pr2.version > pr1.version, "version must stay monotonic");

        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn stored_over_limit_policy_serves_unaffected_nodes_and_can_be_replaced() {
        let non_adjacent_ports = |start: u16, count: usize| -> Vec<String> {
            (0..count)
                .map(|i| format!("tcp:{}", start + (i as u16) * 2))
                .collect()
        };
        let p0 = non_adjacent_ports(1000, 64);
        let p1 = non_adjacent_ports(2000, 64);
        let p2 = non_adjacent_ports(3000, 64);
        let p3 = non_adjacent_ports(4000, 64);
        let p4 = non_adjacent_ports(5000, 64);
        let over_limit_json = serde_json::json!({
            "rules": [
                { "src": ["*"], "dst": ["*"], "ports": p0 },
                { "src": ["*"], "dst": ["*"], "ports": p1 },
                { "src": ["*"], "dst": ["*"], "ports": p2 },
                { "src": ["tag:a"], "dst": ["tag:b"], "ports": p3 },
                { "src": ["tag:a"], "dst": ["tag:b"], "ports": p4 },
            ],
            "tests": [],
            "endpoints": [],
        })
        .to_string();
        let corrected_json = serde_json::json!({
            "rules": [
                { "src": ["*"], "dst": ["*"], "ports": ["tcp:1000-1126", "tcp:2000-2126", "tcp:3000-3126"] },
                { "src": ["tag:a"], "dst": ["tag:b"], "ports": ["tcp:4000-4126", "tcp:5000-5126"] },
            ],
            "tests": [],
            "endpoints": [],
        })
        .to_string();

        let (directory, report) = initialized("over-limit-stored-policy");
        let default_secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open");
        let (_, secret_a) = server
            .create_join_key(JoinKeyRequest {
                tags: vec![Tag::parse("a").expect("tag a")],
                ephemeral: false,
                reusable: true,
                ttl_secs: None,
                max_uses: None,
                delegable: None,
            })
            .expect("join key a");
        let (_, secret_b) = server
            .create_join_key(JoinKeyRequest {
                tags: vec![Tag::parse("b").expect("tag b")],
                ephemeral: false,
                reusable: true,
                ttl_secs: None,
                max_uses: None,
                delegable: None,
            })
            .expect("join key b");

        // Register `other` first so proposing the 3 + 2 policy succeeds before
        // `tag:a` and `tag:b` nodes join; this lets us verify `apply_proposal`
        // still enforces the limit once the affected pair exists.
        server
            .register(
                key(3),
                registration(Some("other"), Some(default_secret.as_str()), "host-other"),
                "127.0.0.1:1003".parse().expect("address"),
            )
            .expect("register other");
        let pending_over_limit = server
            .propose(over_limit_json.as_bytes())
            .expect("propose succeeds before tag:a and tag:b nodes exist");

        server
            .register(
                key(1),
                registration(Some("alpha"), Some(secret_a.as_str()), "host-alpha"),
                "127.0.0.1:1001".parse().expect("address"),
            )
            .expect("register alpha");
        server
            .register(
                key(2),
                registration(Some("beta"), Some(secret_b.as_str()), "host-beta"),
                "127.0.0.1:1002".parse().expect("address"),
            )
            .expect("register beta");

        // Both apply and propose must still enforce the per-pair port bound.
        assert_eq!(
            server
                .apply_proposal(
                    pending_over_limit.id,
                    &pending_over_limit.policy_sha256,
                    unix_now(),
                    0,
                )
                .expect_err("apply must reject over-limit policy")
                .code,
            ErrorCode::InvalidPolicy
        );
        assert_eq!(
            server
                .propose(over_limit_json.as_bytes())
                .expect_err("propose must reject over-limit policy")
                .code,
            ErrorCode::InvalidPolicy
        );

        // Simulate the 3 + 2 policy already stored on disk before a restart.
        {
            let mut guard = server.lock();
            guard.policy_document =
                PolicyDocument::parse_json(over_limit_json.as_bytes()).expect("parse policy");
            guard.policy_sha256 = sha256_hex(over_limit_json.as_bytes());
            guard.policy_json = over_limit_json.clone();
            guard.policy_generation = guard.policy_generation.saturating_add(1);
        }
        server.save().expect("save");
        drop(server);

        let reopened = Server::open(&directory).expect("reopen with stored over-limit policy");

        // A node outside the affected (alpha -> beta) pair still gets its map.
        let other_map = reopened
            .netmap_for(key(3))
            .expect("node outside the over-limit pair must still get its map");
        assert_eq!(other_map.peers.len(), 2);

        // The affected nodes get a map they can read, or they would drop the
        // connection and come back for the same map without end.
        for affected in [key(1), key(2)] {
            let map = reopened.netmap_for(affected).expect("affected map");
            let text = serde_json::to_vec(&map).expect("encode");
            let read: Netmap = serde_json::from_slice(&text).expect("a node reads its map");
            assert_eq!(read.peers.len(), 2);
            let ports: Vec<usize> = read
                .peers
                .iter()
                .map(|peer| peer.allow_in.len().max(peer.allow_out.len()))
                .collect();
            assert!(ports.contains(&256), "the pair keeps what fits: {ports:?}");
        }

        // A corrected policy can be proposed and applied to replace the stored one.
        let fix = reopened
            .propose(corrected_json.as_bytes())
            .expect("corrected policy must be proposable");
        reopened
            .apply_proposal(fix.id, &fix.policy_sha256, unix_now(), 0)
            .expect("corrected policy must be applicable");

        // After applying the fix, every node builds its map cleanly.
        assert_eq!(
            reopened.netmap_for(key(1)).expect("alpha map").peers.len(),
            2
        );
        assert_eq!(
            reopened.netmap_for(key(2)).expect("beta map").peers.len(),
            2
        );
        assert_eq!(
            reopened.netmap_for(key(3)).expect("other map").peers.len(),
            2
        );

        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn concurrent_policy_apply_keeps_approval_log_atomic_across_restart() {
        let (directory, _) = initialized("concurrent-policy-apply-restart");
        let server = Server::open(&directory).expect("open");

        let make_policy = |port: u16| {
            serde_json::json!({
                "rules": [
                    { "src": ["tag:a"], "dst": ["tag:b"], "ports": [format!("tcp:{port}")] }
                ],
                "tests": [],
                "endpoints": [],
            })
            .to_string()
        };

        let now = unix_now();
        let baseline = server
            .propose(make_policy(7070).as_bytes())
            .expect("propose baseline");
        server
            .apply_proposal(baseline.id, &baseline.policy_sha256, now, 1000)
            .expect("apply baseline");

        let first = server
            .propose(make_policy(8080).as_bytes())
            .expect("propose first");
        let second = server
            .propose(make_policy(9090).as_bytes())
            .expect("propose second");
        // The second is meant to follow the first, as one proposed after it
        // would; one made from the baseline is refused.
        let first_sha = first.policy_sha256.clone();
        server
            .update(true, false, |state| {
                let proposal = state.proposals.iter_mut().find(|p| p.id == second.id);
                proposal.expect("second").base_policy_sha256 = first_sha;
                Ok(())
            })
            .expect("rebase the second");

        let start_second = Arc::new((Mutex::new(false), Condvar::new()));
        let second_wrote = Arc::new((Mutex::new(false), Condvar::new()));
        let second_raced = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let writes_seen = Arc::new(AtomicU64::new(0));
        let paused_once = Arc::new(std::sync::atomic::AtomicBool::new(false));

        {
            let start_second = Arc::clone(&start_second);
            let second_wrote = Arc::clone(&second_wrote);
            let writes_seen = Arc::clone(&writes_seen);
            *server.on_write_state.lock().expect("write hook") = Some(Arc::new(move || {
                let n = writes_seen.fetch_add(1, Ordering::SeqCst);
                if n == 0 {
                    let (lock, cvar) = &*start_second;
                    *lock.lock().expect("start_second") = true;
                    cvar.notify_all();
                } else {
                    let (lock, cvar) = &*second_wrote;
                    *lock.lock().expect("second_wrote") = true;
                    cvar.notify_all();
                }
            }));
        }
        {
            let second_wrote = Arc::clone(&second_wrote);
            let second_raced = Arc::clone(&second_raced);
            let paused_once = Arc::clone(&paused_once);
            *server
                .on_before_policy_approval
                .lock()
                .expect("approval hook") = Some(Arc::new(move || {
                if paused_once.swap(true, Ordering::SeqCst) {
                    return;
                }
                let (lock, cvar) = &*second_wrote;
                let guard = lock.lock().expect("second_wrote");
                let (guard, _) = cvar
                    .wait_timeout_while(guard, Duration::from_millis(80), |wrote| !*wrote)
                    .expect("wait");
                if *guard {
                    second_raced.store(true, Ordering::SeqCst);
                }
            }));
        }

        let (r1, r2) = std::thread::scope(|scope| {
            let s1 = Arc::clone(&server);
            let sha1 = first.policy_sha256.clone();
            let h1 = scope.spawn(move || s1.apply_proposal(first.id, &sha1, now + 1, 1000));

            let s2 = Arc::clone(&server);
            let start_second = Arc::clone(&start_second);
            let sha2 = second.policy_sha256.clone();
            let h2 = scope.spawn(move || {
                let (lock, cvar) = &*start_second;
                let guard = lock.lock().expect("start_second");
                let _guard = cvar
                    .wait_while(guard, |started| !*started)
                    .expect("wait start_second");
                s2.apply_proposal(second.id, &sha2, now + 2, 1000)
            });

            (h1.join().expect("thread 1"), h2.join().expect("thread 2"))
        });

        *server.on_write_state.lock().expect("write hook") = None;
        *server
            .on_before_policy_approval
            .lock()
            .expect("approval hook") = None;

        r1.expect("first concurrent apply");
        r2.expect("second concurrent apply");
        assert!(
            !second_raced.load(Ordering::SeqCst),
            "second policy apply must not write before the first approval-log entry is appended"
        );

        let export_path = directory.join("audit-export.json");
        let exported = server.audit_export(&export_path).expect("audit export");
        assert!(
            exported.leaves >= 3,
            "all three policy applications must be recorded in the approval log"
        );
        let active_version = server.lock().policy_version;
        drop(server);

        let reopened = Server::open(&directory).expect("reopen after concurrent policy apply");
        assert_eq!(reopened.lock().policy_version, active_version);

        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn state_lock_is_not_held_during_durable_disk_write() {
        let (directory, _) = initialized("state-unlocked-during-write");
        let server = Server::open(&directory).expect("open");
        let hook_ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let state_unlocked = Arc::new(std::sync::atomic::AtomicBool::new(false));

        {
            let hook_server = Arc::clone(&server);
            let hook_ran = Arc::clone(&hook_ran);
            let state_unlocked = Arc::clone(&state_unlocked);
            *server.on_write_state.lock().expect("hook") = Some(Arc::new(move || {
                hook_ran.store(true, Ordering::SeqCst);
                if hook_server.state.try_lock().is_ok() {
                    state_unlocked.store(true, Ordering::SeqCst);
                }
            }));
        }

        server
            .create_join_key(JoinKeyRequest {
                tags: vec![Tag::parse("web").expect("tag")],
                ephemeral: false,
                reusable: true,
                ttl_secs: None,
                max_uses: None,
                delegable: None,
            })
            .expect("create join key");
        *server.on_write_state.lock().expect("hook") = None;

        assert!(hook_ran.load(Ordering::SeqCst));
        assert!(
            state_unlocked.load(Ordering::SeqCst),
            "Server::state must not be held during write_state"
        );

        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn durable_commit_preserves_concurrent_batched_updates() {
        let (directory, report) = initialized("durable-preserves-batched");
        let secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open");
        for (i, name) in [(1u8, "alpha"), (2u8, "beta"), (3u8, "gamma")] {
            server
                .register(
                    key(i),
                    registration(Some(name), Some(secret.as_str()), &format!("host-{name}")),
                    format!("127.0.0.1:410{i}").parse().expect("address"),
                )
                .expect("register node");
        }

        let injected = Arc::new(std::sync::atomic::AtomicBool::new(false));
        {
            let hook_server = Arc::clone(&server);
            let injected = Arc::clone(&injected);
            *server.on_write_state.lock().expect("hook") = Some(Arc::new(move || {
                if injected.swap(true, Ordering::SeqCst) {
                    return;
                }
                hook_server
                    .set_endpoints(
                        key(1),
                        &SetEndpointsParams {
                            candidates: vec![Endpoint {
                                addr: latchet_proto::ip::EndpointAddr::parse("198.51.100.10:51820")
                                    .expect("ep"),
                                kind: latchet_proto::netmap::EndpointKind::Host,
                            }],
                            home_relay: None,
                        },
                    )
                    .expect("set_endpoints during write_state");
                hook_server
                    .set_services(
                        key(1),
                        &SetServicesParams {
                            services: vec![Service {
                                proto: latchet_proto::policy::Proto::Tcp,
                                port: 8080,
                                available: None,
                            }],
                            offers: Offers::default(),
                        },
                    )
                    .expect("set_services during write_state");
                hook_server
                    .set_node_peer_relay(&NodeName::parse("alpha").expect("name"), false)
                    .expect("set_node_peer_relay during write_state");
                hook_server.pause(key(2)).expect("pause during write_state");
                hook_server.offline(key(3));
                hook_server
                    .set_network_peer_relay(false)
                    .expect("set_network_peer_relay during write_state");
                hook_server
                    .set_last_run_address("10.0.0.1:7443")
                    .expect("set_last_run_address during write_state");
            }));
        }

        server
            .create_join_key(JoinKeyRequest {
                tags: vec![Tag::parse("worker").expect("tag")],
                ephemeral: false,
                reusable: true,
                ttl_secs: None,
                max_uses: None,
                delegable: None,
            })
            .expect("create join key");
        *server.on_write_state.lock().expect("hook") = None;

        assert!(injected.load(Ordering::SeqCst));
        {
            let guard = server.lock();
            let alpha = guard
                .nodes
                .iter()
                .find(|n| n.id == NodeId::from_bytes(key(1)))
                .expect("alpha node");
            assert_eq!(alpha.endpoints.len(), 1);
            assert_eq!(alpha.services.len(), 1);
            assert_eq!(alpha.services[0].port, 8080);
            assert!(alpha.peer_relay_excluded);

            let beta = guard
                .nodes
                .iter()
                .find(|n| n.id == NodeId::from_bytes(key(2)))
                .expect("beta node");
            assert!(beta.paused);
            assert!(!beta.online);
            assert!(beta.offline_since.is_none());

            let gamma = guard
                .nodes
                .iter()
                .find(|n| n.id == NodeId::from_bytes(key(3)))
                .expect("gamma node");
            assert!(!gamma.online);
            assert!(!gamma.paused);
            assert!(gamma.offline_since.is_some());

            assert!(!guard.config.peer_relay_enabled);
            assert_eq!(guard.config.last_run_address, "10.0.0.1:7443");
        }
        assert!(
            server.write_generation.load(Ordering::Acquire)
                > server.persisted_generation.load(Ordering::Acquire),
            "merged runtime updates must remain dirty until flushed"
        );
        server.flush_dirty().expect("flush merged updates");

        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn failed_durable_action_leaves_no_changes_in_state() {
        let (directory, _) = initialized("failed-durable-no-leak");
        let server = Server::open(&directory).expect("open");
        let before = server.lock().config.last_run_address.clone();

        let err = server
            .update(true, false, |state| {
                state.config.last_run_address = "mutated-before-error".to_owned();
                Err::<(), _>(ErrorObject::from_code(ErrorCode::InvalidArgument))
            })
            .expect_err("expected error");
        assert_eq!(err.code, ErrorCode::InvalidArgument);
        assert_eq!(server.lock().config.last_run_address, before);

        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn panic_in_durable_action_does_not_stop_subsequent_commits() {
        let (directory, _) = initialized("panic-durable-recovery");
        let server = Server::open(&directory).expect("open");
        let before = server.lock().config.last_run_address.clone();

        let panicked = std::panic::catch_unwind(std::panic::AssertUnwindSafe(|| {
            let _ = server.update(true, false, |state| {
                state.config.last_run_address = "mutated-before-panic".to_owned();
                panic!("simulated durable action panic");
                #[allow(unreachable_code)]
                Ok(())
            });
        }));
        assert!(panicked.is_err());
        assert_eq!(server.lock().config.last_run_address, before);

        server
            .create_join_key(JoinKeyRequest {
                tags: vec![Tag::parse("after-panic").expect("tag")],
                ephemeral: false,
                reusable: true,
                ttl_secs: None,
                max_uses: None,
                delegable: None,
            })
            .expect("subsequent durable commit must succeed after panic");
        server.flush_dirty().expect("flush_dirty after panic");

        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn logout_works_after_stop_registrations() {
        let (directory, report) = initialized("logout-after-stop-registrations");
        let secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open");
        server
            .register(
                key(1),
                registration(Some("alpha"), Some(secret.as_str()), "host-alpha"),
                "127.0.0.1:4201".parse().expect("address"),
            )
            .expect("register alpha");

        server.stop_registrations();
        server
            .logout(key(1))
            .expect("logout must keep working after stop_registrations");
        let guard = server.lock();
        let node = guard
            .nodes
            .iter()
            .find(|node| node.id == NodeId::from_bytes(key(1)))
            .expect("persistent node remains registered");
        assert!(!node.online, "logged out node must be offline");
        assert!(node.offline_since.is_some());
        drop(guard);

        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn idle_reap_does_not_clone_state_or_acquire_commit_gate() {
        let (directory, report) = initialized("idle-reap-no-clone");
        let secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open");
        let now = unix_now();
        register_node(&server, 1, "steady", secret.as_str());
        {
            let mut guard = server.lock();
            // A paused offline ephemeral node past EPHEMERAL_GRACE_SECS must
            // not be reaped.
            guard.nodes.push(NodeRecord {
                id: NodeId::from_bytes(key(2)),
                name: NodeName::parse("paused-ephemeral").expect("name"),
                tags: Vec::new(),
                ephemeral: true,
                registered_at: now.saturating_sub(EPHEMERAL_GRACE_SECS + 100),
                expires_at: None,
                endpoints: Vec::new(),
                home_relay: None,
                services: Vec::new(),
                last_seen: now.saturating_sub(EPHEMERAL_GRACE_SECS + 100),
                online: false,
                paused: true,
                offline_since: Some(now.saturating_sub(EPHEMERAL_GRACE_SECS + 10)),
                hostname: "paused".to_owned(),
                os: "linux".to_owned(),
                arch: "x86_64".to_owned(),
                version: "0.2.7".to_owned(),
                join_key_id: Some(1),
                delegation: None,
                parent: None,
                offers: Offers::default(),
                peer_relay_excluded: false,
            });
            // A recent tombstone within TOMBSTONE_RETENTION_SECS must not be
            // reaped.
            guard.tombstones.push(Tombstone {
                id: NodeId::from_bytes(key(3)),
                reason: TombstoneReason::Removed,
                at: now,
                ephemeral_owner: None,
            });
        }

        let clones_before = server.candidate_clones.load(Ordering::Relaxed);
        // Holding commit_gate proves an idle reap() never acquires it.
        let _commit = server.lock_commit_gate();
        assert_eq!(server.reap().expect("idle reap"), 0);
        drop(_commit);
        assert_eq!(
            server.candidate_clones.load(Ordering::Relaxed),
            clones_before,
            "idle reap must not clone ServerState",
        );

        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn reap_commits_only_when_reapable_work_exists() {
        let (directory, report) = initialized("reap-predicates");
        let secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open");
        let now = unix_now();
        register_node(&server, 1, "parent", secret.as_str());

        // 1. Expired node triggers commit and persists removal.
        {
            let mut guard = server.lock();
            guard.nodes.push(NodeRecord {
                id: NodeId::from_bytes(key(2)),
                name: NodeName::parse("expired-node").expect("name"),
                tags: Vec::new(),
                ephemeral: false,
                registered_at: now.saturating_sub(100),
                expires_at: Some(now.saturating_sub(1)),
                endpoints: Vec::new(),
                home_relay: None,
                services: Vec::new(),
                last_seen: now,
                online: true,
                paused: false,
                offline_since: None,
                hostname: "expired".to_owned(),
                os: "linux".to_owned(),
                arch: "x86_64".to_owned(),
                version: "0.2.7".to_owned(),
                join_key_id: Some(1),
                delegation: None,
                parent: None,
                offers: Offers::default(),
                peer_relay_excluded: false,
            });
        }
        let clones_before = server.candidate_clones.load(Ordering::Relaxed);
        assert_eq!(server.reap().expect("reap expired node"), 1);
        assert_eq!(
            server.candidate_clones.load(Ordering::Relaxed),
            clones_before + 1,
        );
        assert!(Server::open(&directory)
            .expect("reopen")
            .lock()
            .nodes
            .iter()
            .all(|node| node.id != NodeId::from_bytes(key(2))),);

        // 2. Offline unpaused ephemeral node past EPHEMERAL_GRACE_SECS triggers commit.
        {
            let mut guard = server.lock();
            guard.nodes.push(NodeRecord {
                id: NodeId::from_bytes(key(3)),
                name: NodeName::parse("offline-ephemeral").expect("name"),
                tags: Vec::new(),
                ephemeral: true,
                registered_at: now.saturating_sub(EPHEMERAL_GRACE_SECS + 10),
                expires_at: None,
                endpoints: Vec::new(),
                home_relay: None,
                services: Vec::new(),
                last_seen: now.saturating_sub(EPHEMERAL_GRACE_SECS + 10),
                online: false,
                paused: false,
                offline_since: Some(now.saturating_sub(EPHEMERAL_GRACE_SECS)),
                hostname: "ephemeral".to_owned(),
                os: "linux".to_owned(),
                arch: "x86_64".to_owned(),
                version: "0.2.7".to_owned(),
                join_key_id: Some(1),
                delegation: None,
                parent: None,
                offers: Offers::default(),
                peer_relay_excluded: false,
            });
        }
        let clones_before = server.candidate_clones.load(Ordering::Relaxed);
        assert_eq!(server.reap().expect("reap ephemeral node"), 1);
        assert_eq!(
            server.candidate_clones.load(Ordering::Relaxed),
            clones_before + 1,
        );

        // 3. Inactive child join keys: exactly MAX_EXPIRED_CHILD_KEYS is idle;
        // MAX_EXPIRED_CHILD_KEYS + 1 triggers commit and prunes the oldest.
        let parent_id = NodeId::from_bytes(key(1));
        {
            let mut guard = server.lock();
            for _ in 0..MAX_EXPIRED_CHILD_KEYS {
                let id = guard.next_join_key_id;
                guard.next_join_key_id += 1;
                guard.join_keys.push(JoinKeyRecord {
                    id,
                    secret_sha256: format!("{id:064x}"),
                    tags: Vec::new(),
                    ephemeral: false,
                    reusable: false,
                    created_at: now.saturating_sub(100),
                    expires_at: Some(now.saturating_sub(1)),
                    ttl_secs: None,
                    max_uses: Some(1),
                    uses: 0,
                    revoked: false,
                    delegable: None,
                    parent: Some(parent_id),
                    node_expiry_at: None,
                    persistent_child: false,
                    lock_grant: None,
                    replace_name: None,
                });
            }
        }
        let clones_before = server.candidate_clones.load(Ordering::Relaxed);
        assert_eq!(server.reap().expect("reap at child key limit"), 0);
        assert_eq!(
            server.candidate_clones.load(Ordering::Relaxed),
            clones_before,
            "MAX_EXPIRED_CHILD_KEYS inactive child keys must not clone state",
        );
        {
            let mut guard = server.lock();
            let id = guard.next_join_key_id;
            guard.next_join_key_id += 1;
            guard.join_keys.push(JoinKeyRecord {
                id,
                secret_sha256: format!("{id:064x}"),
                tags: Vec::new(),
                ephemeral: false,
                reusable: false,
                created_at: now.saturating_sub(100),
                expires_at: Some(now.saturating_sub(1)),
                ttl_secs: None,
                max_uses: Some(1),
                uses: 0,
                revoked: false,
                delegable: None,
                parent: Some(parent_id),
                node_expiry_at: None,
                persistent_child: false,
                lock_grant: None,
                replace_name: None,
            });
        }
        let clones_before = server.candidate_clones.load(Ordering::Relaxed);
        assert_eq!(server.reap().expect("reap excess child key"), 1);
        assert_eq!(
            server.candidate_clones.load(Ordering::Relaxed),
            clones_before + 1,
        );

        // 4. Expired tombstone triggers commit and persists removal.
        {
            let mut guard = server.lock();
            guard.tombstones.push(Tombstone {
                id: NodeId::from_bytes(key(4)),
                reason: TombstoneReason::Removed,
                at: now.saturating_sub(TOMBSTONE_RETENTION_SECS),
                ephemeral_owner: None,
            });
        }
        let clones_before = server.candidate_clones.load(Ordering::Relaxed);
        assert_eq!(server.reap().expect("reap expired tombstone"), 1);
        assert_eq!(
            server.candidate_clones.load(Ordering::Relaxed),
            clones_before + 1,
        );
        assert!(Server::open(&directory)
            .expect("reopen")
            .lock()
            .tombstones
            .iter()
            .all(|tombstone| tombstone.id != NodeId::from_bytes(key(4))),);

        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn idle_reap_still_runs_post_reap_maintenance() {
        let (directory, report) = initialized("idle-reap-maintenance");
        let secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open");
        register_node(&server, 1, "host", secret.as_str());

        // Arm all three post-reap maintenance paths without any expired work.
        let version_before = {
            let mut guard = server.lock();
            guard.child_leaves.push(b"pending-leaf".to_vec());
            guard.netmap_version
        };
        server.child_log_retry_ms.store(0, Ordering::Relaxed);
        server.compile_due_ms.store(1, Ordering::Relaxed);
        {
            let mut hub = server.peer_relay.lock().expect("peer_relay");
            hub.rebuild_due = true;
            hub.rebuild_after = None;
        }

        let clones_before = server.candidate_clones.load(Ordering::Relaxed);
        let _commit = server.lock_commit_gate();
        assert_eq!(server.reap().expect("idle reap with maintenance"), 0);
        drop(_commit);

        assert_eq!(
            server.candidate_clones.load(Ordering::Relaxed),
            clones_before,
            "idle reap maintenance must not clone ServerState",
        );
        let guard = server.lock();
        assert!(
            guard.child_leaves.is_empty(),
            "log_child_leaves must still drain queued leaves on idle reap",
        );
        assert!(
            guard.netmap_version > version_before,
            "retry_lagging_builds must still bump netmap_version on idle reap",
        );
        drop(guard);
        assert_eq!(server.compile_due_ms.load(Ordering::Relaxed), 0);
        assert!(
            !server.peer_relay.lock().expect("peer_relay").rebuild_due,
            "retry_peer_relays must still clear rebuild_due on idle reap",
        );

        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_reap_that_cannot_be_saved_still_runs_the_deferred_work() {
        let (directory, report) = initialized("failed-reap-maintenance");
        let secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open");
        register_node(&server, 1, "gone", secret.as_str());
        server.lock().nodes[0].expires_at = Some(1);
        for _ in 0..2 {
            let before = server.current_netmap_version();
            server.compile_due_ms.store(1, Ordering::Relaxed);
            server.fail_next_write.store(true, Ordering::Release);
            assert_eq!(server.reap().unwrap_err().code, ErrorCode::IoError);
            assert_eq!(server.snapshot().nodes.len(), 1);
            assert!(server.current_netmap_version() > before);
        }
        assert_eq!(server.reap().expect("the disk is back"), 1);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_join_that_was_written_but_not_flushed_holds() {
        let (directory, report) = initialized("unflushed-join");
        let secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open");
        server.fail_next_sync.store(true, Ordering::Release);
        try_register(&server, 1, secret.as_str()).expect("the state file holds the node");
        assert_eq!(server.snapshot().nodes.len(), 1);
        assert!(
            server.persisted_generation.load(Ordering::Acquire)
                < server.write_generation.load(Ordering::Acquire)
        );
        server.flush_dirty().expect("retry");
        drop(server);
        let server = Server::open(&directory).expect("open again");
        assert_eq!(server.snapshot().nodes.len(), 1);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn durable_commit_shares_events_arc_and_preserves_concurrent_reports() {
        let (directory, report) = initialized("shared-events-arc");
        let secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open");
        register_node(&server, 1, "alpha", secret.as_str());
        register_node(&server, 2, "beta", secret.as_str());
        let now = unix_now();

        let first_event = latchet_proto::control::ConnectionEvent {
            peer: NodeId::from_bytes(key(2)),
            dir: EventDirection::Outbound,
            proto: latchet_proto::policy::Proto::Tcp,
            port: 443,
            result: EventResult::Allowed,
            ts: now,
        };
        server
            .report_events(
                key(1),
                ReportEventsParams {
                    events: vec![first_event],
                },
            )
            .expect("report first event");

        // Without a concurrent event write, a durable commit must share the
        // existing Arc<Vec<EventSummary>> without deep-cloning it, and still
        // serialize the events array into server.json.
        let before_ptr = Arc::as_ptr(&server.lock().events);
        server
            .create_join_key(JoinKeyRequest {
                tags: vec![Tag::parse("commit-one").expect("tag")],
                ephemeral: false,
                reusable: false,
                ttl_secs: None,
                max_uses: Some(1),
                delegable: None,
            })
            .expect("durable commit one");
        assert_eq!(
            Arc::as_ptr(&server.lock().events),
            before_ptr,
            "durable commit without concurrent report_events must not deep-clone events",
        );

        // Verify wire format in server.json and persistence across reopen.
        let raw = fs::read(directory.join(SERVER_STATE_FILE)).expect("read server.json");
        let json: serde_json::Value = serde_json::from_slice(&raw).expect("valid json");
        assert_eq!(json["schema_version"], STATE_SCHEMA_VERSION);
        assert_eq!(json["events"].as_array().map(Vec::len), Some(1));
        let reopened = Server::open(&directory).expect("reopen after commit one");
        assert_eq!(reopened.event_summaries().len(), 1);
        assert_eq!(reopened.event_summaries()[0].port, 443);

        // With a concurrent report_events during write_state, Arc::make_mut
        // copies on write so the concurrent report survives merge_runtime_state.
        let hook_server = Arc::clone(&server);
        let ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let ran_hook = Arc::clone(&ran);
        *server.on_write_state.lock().expect("hook lock") = Some(Arc::new(move || {
            if !ran_hook.swap(true, Ordering::AcqRel) {
                hook_server
                    .report_events(
                        key(1),
                        ReportEventsParams {
                            events: vec![latchet_proto::control::ConnectionEvent {
                                peer: NodeId::from_bytes(key(2)),
                                dir: EventDirection::Outbound,
                                proto: latchet_proto::policy::Proto::Tcp,
                                port: 8443,
                                result: EventResult::Allowed,
                                ts: now,
                            }],
                        },
                    )
                    .expect("concurrent report_events");
            }
        }));

        server
            .create_join_key(JoinKeyRequest {
                tags: vec![Tag::parse("commit-two").expect("tag")],
                ephemeral: false,
                reusable: false,
                ttl_secs: None,
                max_uses: Some(1),
                delegable: None,
            })
            .expect("durable commit two");
        *server.on_write_state.lock().expect("hook lock") = None;
        assert!(ran.load(Ordering::Acquire));
        assert_ne!(
            Arc::as_ptr(&server.lock().events),
            before_ptr,
            "concurrent report_events during durable commit must copy on write",
        );

        let summaries = server.event_summaries();
        assert_eq!(summaries.len(), 2);
        assert!(summaries.iter().any(|event| event.port == 443));
        assert!(summaries.iter().any(|event| event.port == 8443));

        server.flush_dirty().expect("flush concurrent event");
        let reopened_after = Server::open(&directory).expect("reopen after flush");
        assert_eq!(reopened_after.event_summaries().len(), 2);

        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn child_audit_io_does_not_hold_server_locks() {
        let (directory, server) = gateway_with("child-audit-unlocked", &[]);
        let checks = Arc::new(AtomicU64::new(0));
        {
            let hook_server = Arc::clone(&server);
            let checks = Arc::clone(&checks);
            *server
                .on_before_child_audit_io
                .lock()
                .expect("child audit hook") = Some(Arc::new(move || {
                assert!(
                    hook_server.state.try_lock().is_ok(),
                    "Server::state must not be held during child audit I/O"
                );
                assert!(
                    hook_server.live_connections.try_lock().is_ok(),
                    "live_connections must not be held during child audit I/O"
                );
                assert!(
                    hook_server.commit_gate.try_lock().is_ok(),
                    "commit_gate must not be held during child audit I/O"
                );
                checks.fetch_add(1, Ordering::SeqCst);
            }));
        }

        // 1. commit_registrations (persistent child join)
        register_node(&server, 2, "sensor-a", child_secret(&server).as_str());
        register_node(&server, 3, "sensor-b", child_secret(&server).as_str());
        register_node(&server, 4, "sensor-c", child_secret(&server).as_str());
        assert_eq!(checks.load(Ordering::SeqCst), 3);

        // 2. remove_node
        server
            .remove_node(&node_name("sensor-a"), 1000)
            .expect("remove");
        assert_eq!(checks.load(Ordering::SeqCst), 4);

        // 3. expire_node
        server
            .expire_node(&node_name("sensor-b"), 1000)
            .expect("expire");
        assert_eq!(checks.load(Ordering::SeqCst), 5);

        // 4. reap
        for node in &mut server.lock().nodes {
            if node.name.as_str() == "sensor-c" {
                node.expires_at = Some(1);
            }
        }
        assert_eq!(server.reap().expect("reap"), 1);
        assert_eq!(checks.load(Ordering::SeqCst), 6);

        *server
            .on_before_child_audit_io
            .lock()
            .expect("child audit hook") = None;
        assert_eq!(verified_child_events(&server, &directory).len(), 6);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_persistent_child_join_does_not_wait_for_the_log_under_the_state_lock() {
        let (directory, server) = gateway_with("child-join-busy-log", &[]);
        let secret = child_secret(&server);
        let writing = server.audit.lock().expect("audit log");
        let joining = {
            let server = Arc::clone(&server);
            std::thread::spawn(move || {
                register_node(&server, 2, "sensor-a", secret.as_str());
            })
        };
        let deadline = std::time::Instant::now() + Duration::from_secs(10);
        // The join itself waits for its entry, but the node is committed and
        // the state is free for other requests.
        while !server.state.try_lock().is_ok_and(|state| {
            state
                .nodes
                .iter()
                .any(|node| node.name.as_str() == "sensor-a")
        }) {
            assert!(
                std::time::Instant::now() < deadline,
                "the join holds the server state while it waits for the approval log"
            );
            std::thread::sleep(Duration::from_millis(10));
        }
        drop(writing);
        joining.join().expect("join");
        assert_eq!(verified_child_events(&server, &directory).len(), 1);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn concurrent_child_log_snapshot_and_policy_apply_completes_without_false_corruption() {
        let (directory, server) = gateway_with("child-policy-race", &[(2, "sensor-a")]);
        let extra_leaf = latchet_audit::PersistentChildLeaf {
            event: latchet_audit::ChildEvent::Admitted,
            parent: key(1),
            child: key(99),
            key_id: 99,
            tags_sha256: tags_digest(&[tag("device")]),
            operator_uid: latchet_audit::NODE_OPERATOR_UID,
            recorded_at: unix_now() + 99,
        }
        .encode();

        // Phase 1: snapshot taken at v1 (policy_approval = None), while a concurrent
        // policy apply advances to v2 and another child leaf arrives in state.child_leaves.
        {
            let hook_server = Arc::clone(&server);
            let extra_leaf = extra_leaf.clone();
            let ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
            *server
                .on_before_child_audit_io
                .lock()
                .expect("child audit hook") = Some(Arc::new(move || {
                if ran.swap(true, Ordering::SeqCst) {
                    return;
                }
                let body = br#"{"rules":[{"src":["*"],"dst":["*"],"ports":["tcp:80"]}],"tests":[],"endpoints":[]}"#;
                let proposal = hook_server.propose(body).expect("propose v2");
                hook_server
                    .apply_proposal(proposal.id, &proposal.policy_sha256, unix_now(), 1000)
                    .expect("apply v2");
                // Simulate a concurrent child leaf queued after the snapshot was taken.
                hook_server.lock().child_leaves.push(extra_leaf.clone());
            }));
        }
        register_node(&server, 3, "sensor-b", child_secret(&server).as_str());
        *server
            .on_before_child_audit_io
            .lock()
            .expect("child audit hook") = None;
        // Only the flushed snapshot entries were pruned; the concurrently added leaf stays queued.
        assert_eq!(server.lock().child_leaves, vec![extra_leaf.clone()]);

        // Phase 2: snapshot taken at v2 (policy_approval = Some(v2)), while a concurrent
        // policy apply advances to v3.
        {
            let hook_server = Arc::clone(&server);
            let ran = Arc::new(std::sync::atomic::AtomicBool::new(false));
            *server
                .on_before_child_audit_io
                .lock()
                .expect("child audit hook") = Some(Arc::new(move || {
                if ran.swap(true, Ordering::SeqCst) {
                    return;
                }
                let body = br#"{"rules":[{"src":["*"],"dst":["*"],"ports":["tcp:443"]}],"tests":[],"endpoints":[]}"#;
                let proposal = hook_server.propose(body).expect("propose v3");
                hook_server
                    .apply_proposal(proposal.id, &proposal.policy_sha256, unix_now(), 1000)
                    .expect("apply v3");
            }));
        }
        server
            .log_child_leaves()
            .expect("snapshot v2 must succeed after concurrent v3 apply");
        *server
            .on_before_child_audit_io
            .lock()
            .expect("child audit hook") = None;
        assert!(server.lock().child_leaves.is_empty());

        let events = verified_child_events(&server, &directory);
        assert_eq!(events.len(), 3);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_proposal_made_from_an_older_policy_is_refused() {
        let (directory, _) = initialized("stale-proposal");
        let server = Server::open(&directory).expect("open");
        let older = server
            .propose(br#"{"rules":[{"src":["*"],"dst":["*"],"ports":["tcp:1"]}],"tests":[],"endpoints":[]}"#)
            .expect("older");
        apply_test_policy(&server, r#"{"rules":[],"tests":[],"endpoints":[]}"#);
        let review = server.proposal_diff(older.id).expect_err("stale review");
        assert_eq!(review.code, ErrorCode::InvalidRequest);
        let applied = server
            .apply_proposal(older.id, &older.policy_sha256, unix_now(), 0)
            .expect_err("stale apply");
        assert_eq!(applied.code, ErrorCode::InvalidRequest);
        assert!(server.snapshot().policy_document.rules.is_empty());
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_pending_proposal_is_reviewed_against_the_nodes_of_now() {
        let (directory, report) = initialized("review-now");
        let secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open");
        apply_test_policy(&server, r#"{"rules":[],"tests":[],"endpoints":[]}"#);
        let proposal = server
            .propose(br#"{"rules":[{"src":["*"],"dst":["*"],"ports":["tcp:5432"]}],"tests":[],"endpoints":[]}"#)
            .expect("proposal");
        assert!(server
            .proposal_diff(proposal.id)
            .expect("diff")
            .diff
            .added
            .is_empty());
        register_node(&server, 1, "app", secret.as_str());
        register_node(&server, 2, "db", secret.as_str());
        let report = server.proposal_diff(proposal.id).expect("diff");
        assert!(!report.diff.added.is_empty());
        assert!(report.widening);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_name_in_a_pending_proposal_stays_reserved() {
        let (directory, report) = initialized("pending-name");
        let secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open");
        register_node(&server, 1, "job", secret.as_str());
        server
            .propose(br#"{"rules":[{"src":["node:job"],"dst":["*"],"ports":["tcp:1"]}],"tests":[],"endpoints":[]}"#)
            .expect("proposal");
        server
            .remove_node(&NodeName::parse("job").expect("name"), 0)
            .expect("remove");
        let other = register_node(&server, 2, "job", secret.as_str());
        assert_eq!(other.name.as_str(), "job-2");
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_locked_grant_without_a_fixed_name_cannot_take_a_policy_name() {
        let (directory, _report, key_file) = locked_initialized("lock-policy-name");
        let server = Server::open(&directory).expect("open");
        let new_grant = crate::lock::new_grant(
            &key_file,
            vec![Tag::parse("svc").expect("tag")],
            false,
            None,
            3,
            1,
            None,
        )
        .expect("grant");
        let signed_grant =
            latchet_proto::b64::encode(&new_grant.grant.encode_signed(&new_grant.grant_signature));
        let (_, secret) = server
            .create_locked_join_key(
                JoinKeyRequest {
                    tags: Vec::new(),
                    ephemeral: false,
                    reusable: true,
                    ttl_secs: None,
                    max_uses: None,
                    delegable: None,
                },
                signed_grant,
            )
            .expect("key");
        let material = latchet_proto::identity::LockMaterial {
            network_key: server.snapshot().lock.expect("lock").network_key,
            grant: new_grant.grant,
            grant_signature: new_grant.grant_signature,
            admission_key: new_grant.admission_key,
        };
        let join = |pair: u8| {
            server.register(
                key(pair),
                locked_registration(
                    Some(secret.as_str()),
                    Some(proof_for(&material, NodeId::from_bytes(key(pair)))),
                ),
                "127.0.0.1:1000".parse().expect("address"),
            )
        };
        join(1).expect("first");
        server
            .propose(br#"{"rules":[{"src":["node:api"],"dst":["tag:svc"],"ports":["tcp:1"]}],"tests":[],"endpoints":[]}"#)
            .expect("proposal");
        server
            .remove_node(&NodeName::parse("api").expect("name"), 0)
            .expect("remove");
        assert_eq!(join(2).expect_err("reserved").code, ErrorCode::NameTaken);
        cleanup_locked(&directory, &key_file);
    }

    #[test]
    fn a_custom_name_follows_a_replaced_ephemeral_node() {
        let (directory, _) = initialized("name-follows");
        let server = Server::open(&directory).expect("open");
        let (_, secret) = server
            .create_join_key(JoinKeyRequest {
                tags: vec![],
                ephemeral: true,
                reusable: true,
                ttl_secs: None,
                max_uses: None,
                delegable: None,
            })
            .expect("ephemeral key");
        register_node(&server, 1, "web", secret.as_str());
        server
            .name_add(
                "shop.example.internal",
                &[NodeName::parse("web").expect("name")],
                &[],
            )
            .expect("name");
        server.offline(key(1));
        register_node(&server, 2, "web", secret.as_str());
        let targets = server.snapshot().names[0].targets.clone();
        assert_eq!(
            targets,
            vec![NameSource::Node {
                key: NodeId::from_bytes(key(2))
            }]
        );
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_restart_keeps_paused_ephemeral_nodes_and_waits_for_the_others() {
        let (directory, _) = initialized("restart-ephemeral");
        let server = Server::open(&directory).expect("open");
        let (_, secret) = server
            .create_join_key(JoinKeyRequest {
                tags: vec![],
                ephemeral: true,
                reusable: true,
                ttl_secs: None,
                max_uses: None,
                delegable: None,
            })
            .expect("ephemeral key");
        register_node(&server, 1, "paused", secret.as_str());
        register_node(&server, 2, "gone", secret.as_str());
        server.pause(key(1)).expect("pause");
        server.flush().expect("flush");
        drop(server);
        let server = Server::open(&directory).expect("reopen");
        let reap = |after: u64| {
            server
                .reap_locked(&mut server.lock(), unix_now() + after)
                .expect("reap")
        };
        assert_eq!(reap(EPHEMERAL_GRACE_SECS + 1), 0);
        assert_eq!(reap(2 * EPHEMERAL_GRACE_SECS + 1), 1);
        assert_eq!(server.snapshot().nodes[0].id, NodeId::from_bytes(key(1)));
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_wall_clock_set_forward_does_not_use_up_the_ephemeral_grace() {
        let (directory, _) = initialized("clock-jump");
        let server = Server::open(&directory).expect("open");
        let (_, secret) = server
            .create_join_key(JoinKeyRequest {
                tags: vec![],
                ephemeral: true,
                reusable: true,
                ttl_secs: None,
                max_uses: None,
                delegable: None,
            })
            .expect("ephemeral key");
        register_node(&server, 1, "job", secret.as_str());
        server.offline(key(1));
        // As if the wall clock had since moved an hour ahead of the server's.
        server.clock_base_ms.fetch_sub(3_600_000, Ordering::Relaxed);
        let removed = server
            .reap_locked(&mut server.lock(), unix_now() + 3600)
            .expect("reap");
        assert_eq!(removed, 0);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_start_that_cannot_write_does_not_call_the_data_damaged() {
        let (directory, _) = initialized("start-unwritable");
        fs::create_dir(directory.join("server.json.tmp")).expect("block the write");
        let error = Server::open(&directory).err().expect("start fails");
        assert_eq!(error.to_error_object().code, ErrorCode::IoError);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn removing_a_router_does_not_serve_the_lagging_compile() {
        let (directory, report) = initialized("router-left");
        let secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open");
        register_node(&server, 1, "source", secret.as_str());
        register_node(&server, 2, "router", secret.as_str());
        apply_test_policy(
            &server,
            r#"{"rules":[],"tests":[],"endpoints":[],"routes":[{"name":"db","via":"node:router","targets":["10.20.0.5"],"ports":["tcp:5432"],"src":["node:source"]}]}"#,
        );
        server.compile_threshold_nanos.store(1, Ordering::Relaxed);
        server.netmap_for(key(1)).expect("map");
        server
            .remove_node(&NodeName::parse("router").expect("name"), 0)
            .expect("remove");
        server.netmap_for(key(1)).expect("map without the router");
        let _ = fs::remove_dir_all(&directory);
    }

    /// A node that offers to host and could: it has a public address.
    fn offer_relay(server: &Server, pair: u8, host: bool) {
        server
            .set_endpoints(
                key(pair),
                &SetEndpointsParams {
                    candidates: vec![Endpoint {
                        kind: latchet_proto::netmap::EndpointKind::Host,
                        addr: EndpointAddr::parse(&format!("198.51.100.{pair}:50000")).unwrap(),
                    }],
                    home_relay: None,
                },
            )
            .expect("endpoints");
        server
            .set_peer_relay(
                key(pair),
                SetPeerRelayParams {
                    capable: true,
                    offer_host: host,
                },
                "198.51.100.10:40000".parse().unwrap(),
            )
            .expect("peer relay");
    }

    #[test]
    fn a_relay_list_that_did_not_fit_the_queue_is_sent_again() {
        let (directory, report) = initialized("relay-queue-full");
        let secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open");
        register_node(&server, 1, "node", secret.as_str());
        let (sender, mut receiver) = tokio::sync::mpsc::channel(1);
        sender
            .try_send(PushEvent::PeerRelays(Box::new(
                latchet_proto::control::PeerRelaysEvent {
                    version: 1,
                    host_allowed: false,
                    relays: Vec::new(),
                },
            )))
            .expect("fill");
        server
            .peer_relay
            .lock()
            .unwrap()
            .subscribers
            .insert(NodeId::from_bytes(key(1)), vec![sender]);
        offer_relay(&server, 1, true);
        receiver.try_recv().expect("the event that filled it");
        assert!(receiver.try_recv().is_err());
        server.reap().expect("reap");
        receiver.try_recv().expect("sent again");
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_relay_host_keeps_its_place_while_it_reconnects() {
        let (directory, report) = initialized("relay-departed");
        let secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open");
        server.peer_relay.lock().unwrap().grace = Duration::from_secs(10);
        register_node(&server, 1, "host", secret.as_str());
        register_node(&server, 2, "client", secret.as_str());
        offer_relay(&server, 1, true);
        offer_relay(&server, 2, false);
        server.reconcile_peer_relays(false);
        let listed = || {
            let hub = server.peer_relay.lock().unwrap();
            hub.runtimes[&NodeId::from_bytes(key(2))]
                .assigned_relays
                .contains(&NodeId::from_bytes(key(1)))
        };
        assert!(listed());
        server.connection_closed(key(1), true);
        server.cleanup_peer_relay_connection(key(1), || {});
        server.reconcile_peer_relays(false);
        assert!(listed());
        server.drop_departed_hosts(Instant::now() + Duration::from_secs(11));
        server.reap().expect("reap");
        assert!(!listed());
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn nothing_takes_a_relay_away_before_the_reports_are_in_after_a_start() {
        let (directory, report) = initialized("relay-settle");
        let secret = secret_from_token(&report.token);
        let server = Server::open(&directory).expect("open");
        register_node(&server, 1, "client", secret.as_str());
        let mut events = server
            .subscribe_peer_relay(&server.snapshot().network.id, key(1))
            .expect("events");
        server.peer_relay.lock().unwrap().settle_until =
            Some(Instant::now() + Duration::from_secs(60));
        offer_relay(&server, 1, false);
        server.reap().expect("reap");
        assert!(events.try_recv().is_err());
        server.peer_relay.lock().unwrap().settle_until = None;
        server.reap().expect("reap");
        events.try_recv().expect("the list once settled");
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_locked_network_refuses_a_lower_ingress_port_minimum() {
        let directory = test_directory("lock-low-port");
        let mut options = InitOptions::new(
            directory.clone(),
            "127.0.0.1:7300".to_owned(),
            "127.0.0.1".to_owned(),
        );
        options.lock = true;
        options.network_key_out = Some(directory.with_extension("key"));
        options.ingress_port_min = 443;
        let error = Server::init(&options).expect_err("refused");
        assert_eq!(error.code, ErrorCode::InvalidArgument);
        assert!(!directory.exists());
    }
}
