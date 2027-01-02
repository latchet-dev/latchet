//! Node state directory: the long lived key and the identity the server assigned.
//!
//! A persistent node keeps two files in its state directory:
//!
//! * `node.key` holds the 32 byte ed25519 seed of the node key and nothing else.
//!   It is the only secret in the directory.
//! * `state.json` holds what the control plane assigned to that key: the NodeId,
//!   the node name, the network, and the control endpoint
//!   together with the server key needed to verify it again. It contains no
//!   secret, so it may be inspected and copied.
//!
//! Keeping the server key and endpoint in `state.json` is what lets a node
//! reconnect without the join key: the token is only needed for the first
//! registration. Ephemeral nodes keep both values in memory and never touch the
//! file system.

use std::fmt;
use std::fs;
use std::io;
#[cfg(any(feature = "daemon", feature = "tun-state"))]
use std::net::Ipv4Addr;
use std::path::{Path, PathBuf};
use std::sync::Arc;

use latchet_proto::control::RegisterResult;
use latchet_proto::errors::{ErrorCode, ErrorObject};
#[cfg(feature = "daemon")]
use latchet_proto::identity::NetworkId;
use latchet_proto::identity::{ControlEndpoint, NodeId, NodeName};
use latchet_proto::limits::MAX_JOIN_TOKEN_ENDPOINTS;
use latchet_proto::netmap::Network;
use serde::{Deserialize, Serialize};
use zeroize::Zeroizing;

use crate::sys;
use crate::tls::{Identity, TlsError};

pub use latchet_proto::naming::{
    LOCAL_NAMES_FILE, NODE_CONFIG_FILE, NODE_KEY_FILE, SDK_LOCK_FILE, SDK_PID_FILE,
    SERVER_KEY_NEXT_FILE, STATE_FILE,
};
/// Largest `sdk.pid` payload read when inspecting an active SDK process.
#[cfg(feature = "daemon")]
const MAX_SDK_PID_BYTES: usize = 256;
/// Schema version written to [`STATE_FILE`].
///
/// From release 0.2.0 on, `state.json`, `node-config.json` and `published.json`
/// change only in ways an older file still reads: a new member is optional with
/// a serde default, and a file written before it existed is migrated in place
/// on the next write. `state_old` is kept only for files written before release
/// 0.1.0 and is never raised for a newer layout. Raise this version only for a
/// change that cannot be read in place, and then add a migration first.
pub const STATE_VERSION: u32 = 1;
/// Largest `node-config.json` this node accepts.
const MAX_NODE_CONFIG_BYTES: usize = 512;
/// Length of the stored node key seed.
pub const SEED_LEN: usize = 32;
/// How many replaced server keys `state.json` remembers.
const MAX_FORMER_SERVER_KEYS: usize = 8;
/// Largest `state.json` this node accepts, so a damaged file cannot be parsed
/// without bound.
const MAX_STATE_BYTES: usize = 64 * 1024;
/// Largest local names file this node reads. The TUN code writes at most
/// 12000 names of at most 253 bytes, about 3 MiB; the parser there checks the
/// exact layout, this only keeps a damaged file from being read without bound.
#[cfg(any(feature = "daemon", feature = "tun-state"))]
pub const MAX_LOCAL_NAMES_BYTES: usize = 4 * 1024 * 1024;
/// Largest `server-key-next.json` this node accepts.
///
/// The file holds one key and one timestamp; the bound is generous for the
/// format and tiny for a parser.
const MAX_SERVER_KEY_NEXT_BYTES: usize = 512;

/// Where the node keeps its key and the identity assigned to it.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum StateLocation {
    /// A directory on disk holding `node.key` and `state.json`.
    Directory(PathBuf),
    /// Nothing is written; the key and the identity only exist in memory.
    Memory,
}

impl StateLocation {
    /// Stores state in `path`, creating the directory when needed.
    pub fn directory(path: impl Into<PathBuf>) -> Self {
        StateLocation::Directory(path.into())
    }

    /// Keeps state in memory for the lifetime of the node.
    pub fn memory() -> Self {
        StateLocation::Memory
    }

    /// True when nothing may be written to disk.
    pub fn is_memory(&self) -> bool {
        matches!(self, StateLocation::Memory)
    }

    /// The directory, when there is one.
    pub fn path(&self) -> Option<&Path> {
        match self {
            StateLocation::Directory(path) => Some(path),
            StateLocation::Memory => None,
        }
    }
}

impl fmt::Display for StateLocation {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            StateLocation::Directory(path) => write!(f, "{}", path.display()),
            StateLocation::Memory => f.write_str("memory"),
        }
    }
}

/// The identity the control plane assigned to this node.
///
/// The file is written after every successful registration. It holds no secret:
/// the join key is never stored, so a copy of the directory is not a
/// credential.
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct NodeState {
    /// Schema version; a file written by another version is rejected.
    pub version: u32,
    /// This node's NodeId.
    pub node_id: NodeId,
    /// The node name the server assigned.
    pub name: NodeName,
    /// The control endpoint as `host:port`: the one that answered last.
    pub control: String,
    /// The other control endpoints of the network, in the order to try them.
    ///
    /// A file written before the list was kept has none, and reads as a single
    /// endpoint.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub control_fallbacks: Vec<String>,
    /// The canonical primary control endpoint when `control` is currently a
    /// backup endpoint. Omitted when `control` itself is the primary.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_primary: Option<String>,
    /// The endpoint of the last registration, when it is not `control`: a
    /// list from the server can start with one that never answered.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_reached: Option<String>,
    /// The address it was reached at, for when its name cannot be looked up at
    /// the next start.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control_address: Option<std::net::IpAddr>,
    /// The server key the control channel certificate must match.
    pub server_key: NodeId,
    /// Server keys this registration replaced. A join key naming one of them is
    /// for this server; none of them is trusted again.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub former_server_keys: Vec<NodeId>,
    /// Network id and suffix.
    ///
    /// A file written by release 0.1.1 also records the network's address range;
    /// it is read and dropped, and the next write leaves it out.
    #[serde(deserialize_with = "Network::read_lenient")]
    pub network: Network,
    /// The identity must have a valid lock record to restart.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub lock_required: bool,
}

impl NodeState {
    /// Builds the state to persist from a successful registration.
    pub fn from_registration(
        node_id: NodeId,
        server_key: NodeId,
        result: &RegisterResult,
        endpoints: &[ControlEndpoint],
    ) -> Self {
        Self::from_registration_with_primary(node_id, server_key, result, endpoints, None)
    }

    /// Builds the state to persist from a successful registration, recording
    /// the canonical primary endpoint whenever the node registered through a
    /// backup endpoint.
    pub fn from_registration_with_primary(
        node_id: NodeId,
        server_key: NodeId,
        result: &RegisterResult,
        endpoints: &[ControlEndpoint],
        primary: Option<&ControlEndpoint>,
    ) -> Self {
        let (first, rest) = endpoints
            .split_first()
            .expect("a node registers through at least one control endpoint");
        let control_primary = primary
            .filter(|candidate| *candidate != first && endpoints.contains(*candidate))
            .map(ToString::to_string);
        Self {
            version: STATE_VERSION,
            node_id,
            name: result.name.clone(),
            control: first.to_string(),
            control_fallbacks: rest.iter().map(ToString::to_string).collect(),
            control_primary,
            control_reached: None,
            control_address: None,
            server_key,
            former_server_keys: Vec::new(),
            network: result.network.clone(),
            lock_required: false,
        }
    }

    /// The canonical primary control endpoint recorded in the file, falling
    /// back to `control` when no separate primary is recorded.
    pub fn primary_endpoint(&self) -> Result<ControlEndpoint, ErrorObject> {
        let all = self.endpoints()?;
        if let Some(raw) = &self.control_primary {
            let parsed = ControlEndpoint::parse(raw).map_err(|_| {
                ErrorObject::new(
                    ErrorCode::StateCorrupt,
                    "The saved primary control endpoint is not a valid host:port pair.",
                )
            })?;
            if all.contains(&parsed) {
                return Ok(parsed);
            }
        }
        Ok(all[0].clone())
    }

    /// The host of the control endpoint this node last registered at, which
    /// proved to have the server key.
    pub fn reached_host(&self) -> Option<String> {
        let reached = self.control_reached.as_ref().unwrap_or(&self.control);
        let endpoint = ControlEndpoint::parse(reached).ok()?;
        Some(endpoint.host().to_owned())
    }

    /// The control endpoint to try first.
    pub fn endpoint(&self) -> Result<ControlEndpoint, ErrorObject> {
        self.endpoints().map(|mut all| all.remove(0))
    }

    /// Every control endpoint recorded in the file: the one that answered last
    /// first, then the others in the order they were given.
    pub fn endpoints(&self) -> Result<Vec<ControlEndpoint>, ErrorObject> {
        let corrupt = || {
            ErrorObject::new(
                ErrorCode::StateCorrupt,
                "The saved control endpoints are not valid host:port pairs.",
            )
        };
        if self.control_fallbacks.len() > MAX_JOIN_TOKEN_ENDPOINTS {
            return Err(corrupt());
        }
        std::iter::once(&self.control)
            .chain(&self.control_fallbacks)
            .map(|text| ControlEndpoint::parse(text).map_err(|_| corrupt()))
            .collect()
    }

    /// Follows a rotation of the server key.
    pub(crate) fn replace_server_key(&mut self, key: NodeId) {
        let old = std::mem::replace(&mut self.server_key, key);
        self.former_server_keys
            .retain(|former| *former != old && *former != key);
        self.former_server_keys.push(old);
        if self.former_server_keys.len() > MAX_FORMER_SERVER_KEYS {
            self.former_server_keys.remove(0);
        }
    }

    /// True when this state was written for `identity`'s key.
    pub fn belongs_to(&self, identity: &Identity) -> bool {
        self.node_id == NodeId::from_bytes(identity.node_key())
    }
}

/// Loads the assigned identity, returning `None` before the first registration
/// and in ephemeral mode.
pub fn load(location: &StateLocation) -> Result<Option<NodeState>, ErrorObject> {
    let Some(directory) = location.path() else {
        return Ok(None);
    };
    let path = directory.join(STATE_FILE);
    let Some(bytes) = read_state_file(&path, "state", MAX_STATE_BYTES)? else {
        return Ok(None);
    };
    let corrupt = |error| parse_error(&path, "state", error);
    // The version is read first: a file from an older release is not damaged,
    // it has a layout this release no longer reads.
    let document: serde_json::Value = serde_json::from_slice(&bytes).map_err(corrupt)?;
    if let Some(version) = document.get("version").and_then(serde_json::Value::as_u64) {
        if version < u64::from(STATE_VERSION) {
            return Err(ErrorObject::new(
                ErrorCode::StateOld,
                format!(
                    "The node state in {} was written by an older Latchet, and this release cannot read it.",
                    path.display()
                ),
            ));
        }
        if version > u64::from(STATE_VERSION) {
            return Err(ErrorObject::new(
                ErrorCode::StateCorrupt,
                format!(
                    "The state file {} uses unsupported schema version {version} (expected {STATE_VERSION}).",
                    path.display()
                ),
            ));
        }
    }
    let state: NodeState = serde_json::from_value(document).map_err(corrupt)?;
    Ok(Some(state))
}

/// Writes the assigned identity atomically. Does nothing in ephemeral mode.
pub fn save(location: &StateLocation, state: &NodeState) -> Result<(), ErrorObject> {
    let Some(directory) = location.path() else {
        return Ok(());
    };
    write_state_file(
        directory,
        STATE_FILE,
        serde_json::to_vec_pretty(state),
        "The node state could not be encoded.",
    )
}

/// What the local administrator switched on for this node.
///
/// It lives apart from `state.json` because it is the administrator's choice,
/// not something the control plane assigned, and it must survive a new
/// registration of the same node key.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq, Serialize, Deserialize)]
pub struct NodePreferences {
    /// The node offers to forward routed requests.
    #[serde(default)]
    pub router: bool,
    /// The daemon runs the TUN device. The SDK never reads it.
    #[serde(default, skip_serializing_if = "is_false")]
    pub tun: bool,
    /// The daemon serves the public ingress entries the network map assigns.
    #[serde(default, skip_serializing_if = "is_false")]
    pub gateway: bool,
    /// Loopback address of the daemon's local proxy, when it serves one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_proxy: Option<std::net::SocketAddr>,
    /// Network address of the local address block TUN mode chose, so the
    /// choice survives a restart.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub local_block: Option<std::net::Ipv4Addr>,
    /// Random seed that spreads node names over the chosen block, so a name
    /// keeps its address across restarts. Written as 32 hex characters.
    #[serde(default, skip_serializing_if = "Option::is_none", with = "seed_hex")]
    pub local_addr_seed: Option<[u8; 16]>,
    /// Whether the daemon offers to host peer relays. Absent (`None`) defaults
    /// to `true` for compatibility with 0.2.x `node-config.json` files.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub relay: Option<bool>,
    /// The daemon sends this machine's traffic through an exit node when an
    /// approved route offers one.
    #[serde(default, skip_serializing_if = "is_false")]
    pub exit_node: bool,
    /// Pinned exit router node key when a specific exit node is chosen.
    /// Absent when `exit_node` is off or in automatic mode.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_node_peer: Option<NodeId>,
    /// The node has run as a cross-organization connector: it may not route
    /// without its grant directory.
    #[serde(default, skip_serializing_if = "is_false")]
    pub cross_org: bool,
}

/// In-memory tri-state view of [`NodePreferences::exit_node`] and
/// [`NodePreferences::exit_node_peer`].
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub enum ExitNodePreference {
    /// Do not send default-route traffic through an exit node.
    #[default]
    Off,
    /// Automatically pick an approved exit router from the network map.
    Auto,
    /// Route default-route traffic only through this router (fail closed).
    Pinned(NodeId),
}

impl ExitNodePreference {
    /// True when exit-node routing is disabled.
    pub fn is_off(&self) -> bool {
        matches!(self, Self::Off)
    }

    /// True when exit-node routing is enabled (automatic or pinned).
    pub fn is_enabled(self) -> bool {
        !self.is_off()
    }

    /// The pinned router's node key, when a specific router is chosen.
    pub fn pinned(self) -> Option<NodeId> {
        match self {
            Self::Pinned(key) => Some(key),
            Self::Off | Self::Auto => None,
        }
    }
}

impl NodePreferences {
    /// Effective local peer-relay host preference (`true` when absent).
    pub fn relay_enabled(&self) -> bool {
        self.relay.unwrap_or(true)
    }

    /// Effective exit-node preference combining `exit_node` and `exit_node_peer`.
    pub fn exit_node_preference(&self) -> ExitNodePreference {
        if !self.exit_node {
            ExitNodePreference::Off
        } else if let Some(key) = self.exit_node_peer {
            ExitNodePreference::Pinned(key)
        } else {
            ExitNodePreference::Auto
        }
    }

    /// Updates `exit_node` and `exit_node_peer` to match `pref`.
    pub fn set_exit_node_preference(&mut self, pref: ExitNodePreference) {
        match pref {
            ExitNodePreference::Off => {
                self.exit_node = false;
                self.exit_node_peer = None;
            }
            ExitNodePreference::Auto => {
                self.exit_node = true;
                self.exit_node_peer = None;
            }
            ExitNodePreference::Pinned(key) => {
                self.exit_node = true;
                self.exit_node_peer = Some(key);
            }
        }
    }
}

mod seed_hex {
    use serde::{Deserialize, Deserializer, Serializer};

    pub fn serialize<S: Serializer>(value: &Option<[u8; 16]>, out: S) -> Result<S::Ok, S::Error> {
        match value {
            Some(seed) => out.serialize_str(&hex::encode(seed)),
            None => out.serialize_none(),
        }
    }

    pub fn deserialize<'de, D: Deserializer<'de>>(input: D) -> Result<Option<[u8; 16]>, D::Error> {
        let Some(text) = Option::<String>::deserialize(input)? else {
            return Ok(None);
        };
        let mut seed = [0u8; 16];
        if text.len() != 32 {
            return Err(serde::de::Error::custom(
                "the address seed must be 32 hexadecimal characters",
            ));
        }
        hex::decode_to_slice(&text, &mut seed)
            .map_err(|_| serde::de::Error::custom("the address seed must be hexadecimal"))?;
        Ok(Some(seed))
    }
}

fn is_false(value: &bool) -> bool {
    !*value
}

/// Loads the node preferences; a missing file means everything is off.
pub fn load_preferences(location: &StateLocation) -> Result<NodePreferences, ErrorObject> {
    let Some(directory) = location.path() else {
        return Ok(NodePreferences::default());
    };
    let path = directory.join(NODE_CONFIG_FILE);
    let Some(bytes) = read_state_file(&path, "node preferences", MAX_NODE_CONFIG_BYTES)? else {
        return Ok(NodePreferences::default());
    };
    let preferences: NodePreferences = serde_json::from_slice(&bytes)
        .map_err(|error| parse_error(&path, "node preferences", error))?;
    // The local proxy takes no credential, so an address other machines can
    // reach would hand the network to them.
    if preferences
        .local_proxy
        .is_some_and(|address| !address.ip().is_loopback())
    {
        return Err(ErrorObject::new(
            ErrorCode::StateCorrupt,
            format!(
                "The node preferences file {} gives the local proxy an address that is not a loopback address.",
                path.display()
            ),
        )
        .with_hint("Set local_proxy to 127.0.0.1:7378, or remove it, then start again."));
    }
    Ok(preferences)
}

/// Persists the node preferences. Does nothing in memory-only mode.
pub fn save_preferences(
    location: &StateLocation,
    config: &NodePreferences,
) -> Result<(), ErrorObject> {
    let Some(directory) = location.path() else {
        return Ok(());
    };
    write_state_file(
        directory,
        NODE_CONFIG_FILE,
        serde_json::to_vec(config),
        "The node preferences could not be encoded.",
    )
}

/// The address seed of TUN mode for a chosen local address block.
#[cfg(any(feature = "daemon", feature = "tun-state"))]
pub struct LocalBlockSeed {
    /// The seed that spreads peer names over the block.
    pub seed: [u8; 16],
    /// Why the block and the seed could not be kept, when they could not; the
    /// addresses then may change after a restart.
    pub not_kept: Option<ErrorObject>,
}

/// Keeps `block` as the node's local address block and returns the node's
/// address seed, making a random one the first time.
///
/// The seed is random and stays in `node-config.json`: anyone can know the
/// peer names, and a seed they could compute would let them choose a name that
/// lands on another name's slot. Without a state directory the seed is new on
/// every call. When the preferences cannot be read the seed is new as well and
/// nothing is written over the file.
#[cfg(any(feature = "daemon", feature = "tun-state"))]
pub fn keep_local_block(
    location: &StateLocation,
    block: Ipv4Addr,
) -> Result<LocalBlockSeed, ErrorObject> {
    let read = local_addr_seed(location)?;
    if read.not_kept.is_some() {
        return Ok(read);
    }
    Ok(LocalBlockSeed {
        seed: read.seed,
        not_kept: save_local_block(location, block, read.seed),
    })
}

/// The node's address seed as kept at `location`, or a new random one when
/// none is kept yet; nothing is written.
///
/// A caller that may still fail to use the block reads the seed with this and
/// keeps block and seed with [save_local_block] once the block works, so a
/// block that never ran is not remembered. When the preferences cannot be read
/// the seed is new and `not_kept` says why.
#[cfg(any(feature = "daemon", feature = "tun-state"))]
pub fn local_addr_seed(location: &StateLocation) -> Result<LocalBlockSeed, ErrorObject> {
    match load_preferences(location) {
        Ok(preferences) => Ok(LocalBlockSeed {
            seed: match preferences.local_addr_seed {
                Some(seed) => seed,
                None => random_seed()?,
            },
            not_kept: None,
        }),
        Err(error) => Ok(LocalBlockSeed {
            seed: random_seed()?,
            not_kept: Some(error),
        }),
    }
}

/// Keeps `block` and `seed` in the preferences at `location`; returns why
/// they could not be written, if they could not. Without a state directory
/// nothing is written.
#[cfg(any(feature = "daemon", feature = "tun-state"))]
pub fn save_local_block(
    location: &StateLocation,
    block: Ipv4Addr,
    seed: [u8; 16],
) -> Option<ErrorObject> {
    location.path()?;
    let mut preferences = match load_preferences(location) {
        Ok(preferences) => preferences,
        Err(error) => return Some(error),
    };
    if (preferences.local_block, preferences.local_addr_seed) == (Some(block), Some(seed)) {
        return None;
    }
    preferences.local_block = Some(block);
    preferences.local_addr_seed = Some(seed);
    save_preferences(location, &preferences).err()
}

#[cfg(any(feature = "daemon", feature = "tun-state"))]
fn random_seed() -> Result<[u8; 16], ErrorObject> {
    use ring::rand::SecureRandom;
    let mut seed = [0u8; 16];
    ring::rand::SystemRandom::new()
        .fill(&mut seed)
        .map_err(|_| {
            ErrorObject::new(
                ErrorCode::Internal,
                "No random bytes were available for the local address seed.",
            )
        })?;
    Ok(seed)
}

/// Reads the saved local names of TUN mode; `None` when there are none.
#[cfg(any(feature = "daemon", feature = "tun-state"))]
pub fn load_local_names(location: &StateLocation) -> Result<Option<Vec<u8>>, ErrorObject> {
    use std::io::Read;
    let Some(directory) = location.path() else {
        return Ok(None);
    };
    let path = directory.join(LOCAL_NAMES_FILE);
    let file = match fs::File::open(&path) {
        Ok(file) => file,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(io_error("read", &path, error)),
    };
    let mut bytes = Vec::new();
    file.take(MAX_LOCAL_NAMES_BYTES as u64 + 1)
        .read_to_end(&mut bytes)
        .map_err(|error| io_error("read", &path, error))?;
    if bytes.len() > MAX_LOCAL_NAMES_BYTES {
        return Err(ErrorObject::new(
            ErrorCode::StateCorrupt,
            format!(
                "The local names file {} is larger than {MAX_LOCAL_NAMES_BYTES} bytes.",
                path.display()
            ),
        ));
    }
    Ok(Some(bytes))
}

/// Writes the local names of TUN mode atomically. Does nothing in memory-only
/// mode.
#[cfg(any(feature = "daemon", feature = "tun-state"))]
pub fn save_local_names(location: &StateLocation, bytes: &[u8]) -> Result<(), ErrorObject> {
    let Some(directory) = location.path() else {
        return Ok(());
    };
    if bytes.len() > MAX_LOCAL_NAMES_BYTES {
        return Err(ErrorObject::new(
            ErrorCode::Internal,
            "The local names are larger than the file may be.",
        ));
    }
    create_state_directory(directory)?;
    let path = directory.join(LOCAL_NAMES_FILE);
    sys::write_atomic_private(&path, bytes).map_err(|error| io_error("write", &path, error))
}

/// Writes the local names file off the caller's thread.
///
/// A new table arrives with every change of the peer names, and on a large
/// network several can come in quick succession; only the latest one matters,
/// so a table that is still waiting when a newer one arrives is skipped. The
/// last table is on disk once the writer is dropped.
#[cfg(any(feature = "daemon", feature = "tun-state"))]
pub struct LocalNamesWriter {
    sender: Option<std::sync::mpsc::Sender<Vec<u8>>>,
    thread: Option<std::thread::JoinHandle<()>>,
}

#[cfg(any(feature = "daemon", feature = "tun-state"))]
impl LocalNamesWriter {
    /// A writer for the state directory, or `None` for a node without one.
    pub fn start(location: &StateLocation) -> Option<Self> {
        location.path()?;
        let location = location.clone();
        let (sender, receiver) = std::sync::mpsc::channel::<Vec<u8>>();
        let thread = std::thread::Builder::new()
            .name("latchet-local-names".into())
            .spawn(move || {
                while let Ok(mut bytes) = receiver.recv() {
                    while let Ok(newer) = receiver.try_recv() {
                        bytes = newer;
                    }
                    if let Err(error) = save_local_names(&location, &bytes) {
                        tracing::warn!(error = %error.message, "the local addresses of the peer names could not be saved; they may change after a restart");
                    }
                }
            })
            .ok()?;
        Some(Self {
            sender: Some(sender),
            thread: Some(thread),
        })
    }

    /// Hands over the latest table.
    pub fn save(&self, bytes: Vec<u8>) {
        if let Some(sender) = &self.sender {
            let _ = sender.send(bytes);
        }
    }
}

#[cfg(any(feature = "daemon", feature = "tun-state"))]
impl Drop for LocalNamesWriter {
    fn drop(&mut self) {
        self.sender.take();
        if let Some(thread) = self.thread.take() {
            let _ = thread.join();
        }
    }
}

/// The announced next server key, as it is persisted.
///
/// This is not part of `state.json` on purpose: it arrives after registration,
/// in a network map, and rewriting the identity file for it would mean a second
/// schema version for one optional value.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ServerKeyNextRecord {
    /// The announced key.
    pub key: NodeId,
    /// UNIX seconds when the server switches to it.
    pub at: u64,
}

/// Loads the announced next server key, if one was persisted.
pub fn load_server_key_next(
    location: &StateLocation,
) -> Result<Option<ServerKeyNextRecord>, ErrorObject> {
    let Some(directory) = location.path() else {
        return Ok(None);
    };
    let path = directory.join(SERVER_KEY_NEXT_FILE);
    let Some(bytes) = read_state_file(&path, "announced server key", MAX_SERVER_KEY_NEXT_BYTES)?
    else {
        return Ok(None);
    };
    let record: ServerKeyNextRecord = serde_json::from_slice(&bytes)
        .map_err(|error| parse_error(&path, "announced server key", error))?;
    if record.at == 0 {
        return Err(ErrorObject::new(
            ErrorCode::StateCorrupt,
            "The announced server key has a switch time of zero.",
        ));
    }
    Ok(Some(record))
}

/// Loads the announced next server key when the server that announced it is the
/// one this start trusts, and forgets it otherwise.
///
/// `registered_with` is the server key of the saved registration. A join key
/// for another network can reuse the directory, and the previous network's next
/// key must not be accepted there.
pub(crate) fn server_key_next_for(
    location: &StateLocation,
    registered_with: Option<NodeId>,
    pinned: NodeId,
) -> Result<Option<ServerKeyNextRecord>, ErrorObject> {
    if registered_with == Some(pinned) {
        return load_server_key_next(location);
    }
    clear_server_key_next(location)?;
    Ok(None)
}

/// Persists an announced next server key. Does nothing in memory-only mode.
pub fn save_server_key_next(
    location: &StateLocation,
    record: &ServerKeyNextRecord,
) -> Result<(), ErrorObject> {
    let Some(directory) = location.path() else {
        return Ok(());
    };
    write_state_file(
        directory,
        SERVER_KEY_NEXT_FILE,
        serde_json::to_vec(record),
        "The announced server key could not be encoded.",
    )
}

/// Removes the persisted announced next server key.
pub fn clear_server_key_next(location: &StateLocation) -> Result<(), ErrorObject> {
    let Some(directory) = location.path() else {
        return Ok(());
    };
    remove_saved_file(directory, SERVER_KEY_NEXT_FILE)
}

/// Forgets the saved identity (`state.json`, `node.key`, `server-key-next.json`)
/// only when the `state.json` currently on disk still belongs to `expected`.
///
/// Used when the server reports `node_removed` or `node_expired` so a removed
/// daemon never leaves a stale registration blocking re-login, while also never
/// deleting a newer identity that a concurrent reinstall already wrote into the
/// same directory. Saved node preferences (`node-config.json`) and any pinned
/// network lock (`lock-state.json`) are left untouched.
#[cfg(feature = "daemon")]
pub fn clear_identity_if_matches(
    location: &StateLocation,
    expected: NodeId,
) -> Result<bool, ErrorObject> {
    let Some(directory) = location.path() else {
        return Ok(false);
    };
    let state_path = directory.join(STATE_FILE);
    match fs::symlink_metadata(&state_path) {
        Ok(meta) if meta.file_type().is_symlink() => return Ok(false),
        Ok(_) => {}
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(false),
        Err(error) => {
            return Err(ErrorObject::new(
                ErrorCode::StateCorrupt,
                format!(
                    "The state file at {} could not be read: {error}",
                    state_path.display()
                ),
            ))
        }
    }
    let Some(saved) = load(location)? else {
        return Ok(false);
    };
    if saved.node_id != expected {
        return Ok(false);
    }
    note_former_network(location)?;
    // Remove state.json first so an interrupted deletion cannot leave a
    // state.json without its matching node.key.
    for name in [
        STATE_FILE,
        SERVER_KEY_NEXT_FILE,
        NODE_KEY_FILE,
        "cross-org-state.json",
    ] {
        remove_saved_file(directory, name)?;
    }
    if !has_other_networks(directory) {
        remove_saved_file(directory, LOCAL_NAMES_FILE)?;
    }
    Ok(true)
}

/// The files that belong to one network, the identity last.
///
/// Everything else in a state directory belongs to the machine: its settings
/// and the local addresses of the names.
pub const NETWORK_FILES: [&str; 9] = [
    NODE_KEY_FILE,
    SERVER_KEY_NEXT_FILE,
    latchet_proto::naming::PUBLISHED_FILE,
    latchet_proto::naming::PROXY_FILE,
    latchet_proto::naming::CLAIMS_FILE,
    latchet_proto::naming::FORMER_FILE,
    crate::lock::LOCK_STATE_FILE,
    // Keep the constant literal here so SDK builds without the `cross-org`
    // feature still clean up stale connector files on logout.
    "cross-org-state.json",
    STATE_FILE,
];

/// Forgets a registration after an explicit logout that the server accepted.
///
/// The settings of the machine go with its last network. While the machine is
/// in others, they stay.
pub fn clear_registration(location: &StateLocation) -> Result<(), ErrorObject> {
    let Some(directory) = location.path() else {
        return Ok(());
    };
    if has_other_networks(directory) {
        forget_network_roles(location)?;
    } else {
        remove_saved_file(directory, NODE_CONFIG_FILE)?;
        remove_saved_file(directory, LOCAL_NAMES_FILE)?;
    }
    remove_saved_file(directory, SDK_PID_FILE)?;
    for name in NETWORK_FILES {
        remove_saved_file(directory, name)?;
    }
    Ok(())
}

fn has_other_networks(directory: &Path) -> bool {
    directory
        .join(latchet_proto::naming::NETWORKS_FILE)
        .is_file()
}

/// Turns off what the settings let one network do with this machine, so the
/// next network in the same directory does not get it.
pub fn forget_network_roles(location: &StateLocation) -> Result<(), ErrorObject> {
    let saved = load_preferences(location)?;
    let kept = NodePreferences {
        router: false,
        gateway: false,
        cross_org: false,
        // Hosting peer relays is on by default; only the refusal is the user's.
        relay: saved.relay.filter(|on| !on),
        ..saved
    };
    if kept == saved {
        return Ok(());
    }
    save_preferences(location, &kept)
}

/// The network a device was in before, see [note_former_network].
#[cfg(feature = "daemon")]
#[derive(Serialize, Deserialize)]
struct Former {
    network: NetworkId,
    /// The server key, and the next one when it was announced. The id alone is
    /// what a server says.
    servers: Vec<NodeId>,
    /// The settings that were switched on since, for the next network.
    #[serde(default)]
    chosen: Vec<String>,
}

#[cfg(feature = "daemon")]
fn save_former(directory: &Path, former: &Former) -> Result<(), ErrorObject> {
    write_state_file(
        directory,
        latchet_proto::naming::FORMER_FILE,
        serde_json::to_vec(former),
        "The former network could not be encoded.",
    )
}

#[cfg(feature = "daemon")]
fn load_former(directory: &Path) -> Result<Option<Former>, ErrorObject> {
    let path = directory.join(latchet_proto::naming::FORMER_FILE);
    let bytes = read_state_file(&path, "former network", MAX_NODE_CONFIG_BYTES)?;
    // Without a network it is another one than any that is joined.
    Ok(bytes.map(|bytes| {
        serde_json::from_slice(&bytes).unwrap_or(Former {
            network: NetworkId::NONE,
            servers: Vec::new(),
            chosen: Vec::new(),
        })
    }))
}

/// Keeps which network the settings and ports in the directory are from, before
/// its registration is cleared or a join key replaces it.
#[cfg(feature = "daemon")]
pub fn note_former_network(location: &StateLocation) -> Result<(), ErrorObject> {
    let (Some(directory), Some(saved)) = (location.path(), load(location)?) else {
        return Ok(());
    };
    // One that cannot be read says nothing, and must not keep the identity.
    let next = load_server_key_next(location).ok().flatten();
    let next = next.map(|record| record.key);
    let former = Former {
        network: saved.network.id,
        servers: std::iter::once(saved.server_key).chain(next).collect(),
        chosen: Vec::new(),
    };
    save_former(directory, &former)
}

/// Says that a setting which is switched on while the device is in no network is
/// for the one it joins next.
#[cfg(feature = "daemon")]
pub fn note_chosen(location: &StateLocation, setting: &str) -> Result<(), ErrorObject> {
    let Some(directory) = location.path() else {
        return Ok(());
    };
    match load_former(directory)? {
        Some(mut former) if !former.chosen.iter().any(|one| one == setting) => {
            former.chosen.push(setting.to_owned());
            save_former(directory, &former)
        }
        _ => Ok(()),
    }
}

/// Clears what the network this device was in before left in the directory once
/// it has joined another one: its published ports and forwards, and what the
/// settings let it do. A device that is back in the same network goes on with
/// them. True when they were cleared.
#[cfg(feature = "daemon")]
pub fn settle_former_network(location: &StateLocation) -> Result<bool, ErrorObject> {
    let Some(directory) = location.path() else {
        return Ok(false);
    };
    let Some(former) = load_former(directory)? else {
        return Ok(false);
    };
    let Some(state) = load(location)? else {
        return Ok(false);
    };
    let is_same = state.network.id == former.network && former.servers.contains(&state.server_key);
    if !is_same {
        let saved = load_preferences(location)?;
        let is_chosen = |name: &str| former.chosen.iter().any(|one| one == name);
        let kept = NodePreferences {
            router: saved.router && is_chosen("router"),
            gateway: saved.gateway && is_chosen("gateway"),
            exit_node: saved.exit_node && is_chosen("exit-node"),
            exit_node_peer: if saved.exit_node && is_chosen("exit-node") {
                saved.exit_node_peer
            } else {
                None
            },
            relay: saved.relay.filter(|on| !on || is_chosen("relay")),
            ..saved
        };
        if kept != saved {
            save_preferences(location, &kept)?;
        }
        for name in [
            latchet_proto::naming::PUBLISHED_FILE,
            latchet_proto::naming::PROXY_FILE,
            latchet_proto::naming::CLAIMS_FILE,
        ] {
            remove_saved_file(directory, name)?;
        }
    }
    // Last: it says whose the rest is.
    remove_saved_file(directory, latchet_proto::naming::FORMER_FILE)?;
    Ok(!is_same)
}

/// An embedded SDK process currently holding a persistent state directory.
#[cfg(feature = "daemon")]
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ActiveSdkProcess {
    /// Process identifier recorded in `sdk.pid`, when readable.
    pub pid: Option<u32>,
}

/// Held by an embedded SDK node for as long as it uses a state directory.
///
/// The operating system releases the underlying file lock when this guard
/// drops or if the process exits abruptly, so a crashed SDK process never
/// leaves a false positive behind. The lock file itself is intentionally left
/// on disk when the guard drops to avoid an unlink race with a newly starting
/// SDK process on the same directory.
#[derive(Debug)]
pub struct SdkProcessLock {
    file: fs::File,
}

impl Drop for SdkProcessLock {
    fn drop(&mut self) {
        // Closing the file is not enough: a child process the application is
        // just starting holds a copy of it, and with it the lock, until it runs
        // its program.
        let _ = self.file.unlock();
    }
}

#[cfg(feature = "daemon")]
#[derive(Deserialize)]
struct SdkLockRecord {
    pid: u32,
}

/// Acquires the advisory `sdk.lock` file in `location` for an embedded SDK
/// node and records the process id in `sdk.pid`. Returns `None` in ephemeral
/// mode or when the lock cannot be taken.
pub fn acquire_sdk_lock(location: &StateLocation) -> Option<SdkProcessLock> {
    lock_sdk_directory(location.path()?).ok()
}

pub(crate) fn lock_sdk_directory(directory: &Path) -> Result<SdkProcessLock, ErrorObject> {
    create_state_directory(directory)?;
    let lock_path = directory.join(SDK_LOCK_FILE);
    let file = fs::OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|error| io_error("open", &lock_path, error))?;
    latchet_sys::try_lock_exclusive(&file).map_err(|error| match error {
        fs::TryLockError::WouldBlock => ErrorObject {
            code: ErrorCode::AlreadyRunning,
            message: "Another node is using this state directory.".into(),
            hint: "Stop that node or choose a different state directory.".into(),
        },
        fs::TryLockError::Error(error) => io_error("lock", &lock_path, error),
    })?;
    let line = format!("{{\"pid\":{}}}\n", std::process::id());
    let _ = sys::write_atomic_private(&directory.join(SDK_PID_FILE), line.as_bytes());
    Ok(SdkProcessLock { file })
}

/// Reports an embedded SDK process currently holding `state_dir`, or `None`
/// when no live SDK process holds its lock.
#[cfg(feature = "daemon")]
pub fn active_sdk_process(state_dir: &Path) -> Option<ActiveSdkProcess> {
    use std::io::Read;

    let lock_path = state_dir.join(SDK_LOCK_FILE);
    let file = fs::OpenOptions::new().read(true).open(&lock_path).ok()?;
    match file.try_lock_shared() {
        Ok(()) => {
            // A daemon can hold a shared lock. Only an SDK locks exclusively.
            let _ = file.unlock();
            None
        }
        Err(fs::TryLockError::WouldBlock) => {
            let pid = fs::OpenOptions::new()
                .read(true)
                .open(state_dir.join(SDK_PID_FILE))
                .ok()
                .and_then(|mut pid_file| {
                    let mut raw = Vec::new();
                    pid_file
                        .by_ref()
                        .take(MAX_SDK_PID_BYTES as u64)
                        .read_to_end(&mut raw)
                        .ok()
                        .and_then(|_| serde_json::from_slice::<SdkLockRecord>(&raw).ok())
                        .map(|record| record.pid)
                });
            Some(ActiveSdkProcess { pid })
        }
        Err(fs::TryLockError::Error(_)) => None,
    }
}

fn remove_saved_file(directory: &Path, name: &str) -> Result<(), ErrorObject> {
    let path = directory.join(name);
    match fs::remove_file(&path) {
        Ok(()) => Ok(()),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(()),
        Err(error) => Err(io_error("remove", &path, error)),
    }
}

/// Loads the node key, creating and persisting one on first use.
///
/// In ephemeral mode a fresh key is generated every time and nothing is written.
pub fn load_or_create_identity(location: &StateLocation) -> Result<Arc<Identity>, ErrorObject> {
    let Some(directory) = location.path() else {
        return Identity::generate()
            .map(Arc::new)
            .map_err(|error| tls_error(&error));
    };
    create_state_directory(directory)?;
    let path = directory.join(NODE_KEY_FILE);
    sys::secure_existing_node_key(&path)
        .map_err(|error| io_error("secure the node key", &path, error))?;
    // A first write cut short leaves an empty file. No node registered with it,
    // or there would be a state file.
    if fs::metadata(&path).is_ok_and(|meta| meta.len() == 0) && !directory.join(STATE_FILE).exists()
    {
        remove_saved_file(directory, NODE_KEY_FILE)?;
    }
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            let identity = Identity::generate().map_err(|error| tls_error(&error))?;
            let seed = identity.to_seed();
            sys::write_new_private(&path, &*seed)
                .map_err(|error| io_error("write", &path, error))?;
            return Ok(Arc::new(identity));
        }
        Err(error) => return Err(io_error("read", &path, error)),
    };
    let bytes = Zeroizing::new(bytes);
    check_private(&path)?;
    let seed: [u8; SEED_LEN] = bytes.as_slice().try_into().map_err(|_| {
        ErrorObject::new(
            ErrorCode::StateCorrupt,
            format!(
                "The node key {} does not hold a {SEED_LEN} byte ed25519 seed.",
                path.display()
            ),
        )
    })?;
    Identity::from_seed(&seed)
        .map(Arc::new)
        .map_err(|error| tls_error(&error))
}

/// Refuses to use a node key that other local users can read.
///
/// On Unix, report open modes with a fix because the key may already have leaked.
/// Windows repairs the key ACL before the file is read.
fn check_private(path: &Path) -> Result<(), ErrorObject> {
    let Ok(Some(mode)) = sys::file_mode(path) else {
        return Ok(());
    };
    if mode & 0o077 == 0 {
        return Ok(());
    }
    Err(ErrorObject::new(
        ErrorCode::PermissionDenied,
        format!(
            "The node key {} is readable by other local users (mode {mode:o}).",
            path.display()
        ),
    )
    .with_hint(format!(
        "Run chmod 600 {} and start the node again.",
        path.display()
    )))
}

fn read_state_file(path: &Path, name: &str, limit: usize) -> Result<Option<Vec<u8>>, ErrorObject> {
    match fs::read(path) {
        Ok(bytes) if bytes.len() <= limit => Ok(Some(bytes)),
        Ok(_) => Err(ErrorObject::new(
            ErrorCode::StateCorrupt,
            format!(
                "The {name} file {} is larger than {limit} bytes.",
                path.display()
            ),
        )),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(error) => Err(io_error("read", path, error)),
    }
}

fn write_state_file(
    directory: &Path,
    file: &str,
    encoded: serde_json::Result<Vec<u8>>,
    encoding_error: &str,
) -> Result<(), ErrorObject> {
    create_state_directory(directory)?;
    let bytes = encoded.map_err(|_| ErrorObject::new(ErrorCode::Internal, encoding_error))?;
    let path = directory.join(file);
    sys::write_atomic_private(&path, &bytes).map_err(|error| io_error("write", &path, error))
}

fn parse_error(path: &Path, name: &str, error: serde_json::Error) -> ErrorObject {
    ErrorObject::new(
        ErrorCode::StateCorrupt,
        format!(
            "The {name} file {} could not be parsed: {error}.",
            path.display()
        ),
    )
}

fn create_state_directory(directory: &Path) -> Result<(), ErrorObject> {
    sys::create_private_dir(directory)
        .map_err(|error| io_error("create the state directory", directory, error))
}

fn io_error(action: &str, path: &Path, error: io::Error) -> ErrorObject {
    ErrorObject::new(
        ErrorCode::IoError,
        format!("Could not {action} {}: {error}.", path.display()),
    )
}

fn tls_error(error: &TlsError) -> ErrorObject {
    ErrorObject::new(
        ErrorCode::Internal,
        format!("The node key could not be used: {error}."),
    )
}

#[cfg(test)]
mod tests;
