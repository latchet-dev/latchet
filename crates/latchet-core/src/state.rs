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
}

impl NodePreferences {
    /// Effective local peer-relay host preference (`true` when absent).
    pub fn relay_enabled(&self) -> bool {
        self.relay.unwrap_or(true)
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
mod tests {
    use super::*;
    use latchet_proto::identity::NodeId;

    fn directory(name: &str) -> PathBuf {
        let directory = std::env::temp_dir().join(format!(
            "latchet-node-state-{name}-{}-{}",
            std::process::id(),
            crate::server_key::unix_now()
        ));
        let _ = fs::remove_dir_all(&directory);
        fs::create_dir_all(&directory).expect("temp directory");
        directory
    }

    fn key(byte: u8) -> NodeId {
        NodeId::from_slice(&[byte; 32]).expect("node id")
    }

    fn sample_state() -> NodeState {
        NodeState {
            version: STATE_VERSION,
            node_id: key(1),
            name: NodeName::parse("laptop").expect("name"),
            control: "control.example:7000".to_owned(),
            control_fallbacks: vec!["198.51.100.7:7000".to_owned()],
            control_primary: Some("198.51.100.7:7000".to_owned()),
            control_reached: None,
            control_address: None,
            server_key: key(2),
            network: Network {
                id: latchet_proto::identity::NetworkId::from_bytes([3; 16]),
                suffix: "latchet.internal".to_owned(),
            },
            lock_required: true,
        }
    }

    /// Every member name of a JSON document, nested ones as `parent.child`.
    fn member_names(prefix: &str, value: &serde_json::Value, names: &mut Vec<String>) {
        if let serde_json::Value::Object(members) = value {
            for (name, inner) in members {
                let path = if prefix.is_empty() {
                    name.clone()
                } else {
                    format!("{prefix}.{name}")
                };
                member_names(&path, inner, names);
                names.push(path);
            }
        }
    }

    /// The layout of `state.json` for each format version. A change to
    /// [`NodeState`] fails this test until the layout is recorded here, so it is
    /// never a surprise. A new member must be optional and read in place; only
    /// a change that cannot be read that way raises [`STATE_VERSION`].
    const STATE_LAYOUTS: &[(u32, &str)] = &[(
        1,
        "control control_fallbacks control_primary lock_required name network network.id network.suffix node_id server_key version",
    )];

    #[test]
    fn a_changed_state_layout_needs_a_new_state_version() {
        let document = serde_json::to_value(sample_state()).expect("encode");
        let mut names = Vec::new();
        member_names("", &document, &mut names);
        names.sort_unstable();
        let layout = names.join(" ");
        let recorded = STATE_LAYOUTS
            .iter()
            .find(|(version, _)| *version == STATE_VERSION)
            .unwrap_or_else(|| {
                panic!("STATE_VERSION {STATE_VERSION} has no recorded layout; add `({STATE_VERSION}, \"{layout}\")` to STATE_LAYOUTS")
            });
        assert_eq!(
            recorded.1, layout,
            "the layout of state.json changed: record the new layout in STATE_LAYOUTS (and raise STATE_VERSION only if an old file cannot be read in place)"
        );
    }

    #[test]
    fn a_state_file_from_a_newer_release_with_more_members_still_loads() {
        let path = directory("newer-state");
        let location = StateLocation::directory(&path);
        save(&location, &sample_state()).expect("save");
        let mut newer: serde_json::Value =
            serde_json::from_slice(&fs::read(path.join(STATE_FILE)).expect("read")).expect("json");
        newer["added_later"] = serde_json::json!({"anything": [1, 2]});
        fs::write(
            path.join(STATE_FILE),
            serde_json::to_vec(&newer).expect("encode"),
        )
        .expect("write");
        assert_eq!(load(&location).expect("load"), Some(sample_state()));
        let _ = fs::remove_dir_all(&path);
    }

    #[test]
    fn a_state_file_from_0_1_1_loads_and_drops_the_address() {
        let path = directory("from-0-1-1");
        let location = StateLocation::directory(&path);
        save(&location, &sample_state()).expect("save");
        let mut old: serde_json::Value =
            serde_json::from_slice(&fs::read(path.join(STATE_FILE)).expect("read")).expect("json");
        old["ip"] = "100.64.0.2".into();
        old["network"]["range"] = "100.64.0.0/10".into();
        fs::write(
            path.join(STATE_FILE),
            serde_json::to_vec(&old).expect("encode"),
        )
        .expect("write");
        let loaded = load(&location).expect("load").expect("state");
        assert_eq!(loaded, sample_state());
        save(&location, &loaded).expect("save again");
        let text = fs::read_to_string(path.join(STATE_FILE)).expect("read");
        assert!(!text.contains("\"ip\""), "{text}");
        assert!(!text.contains("range"), "{text}");
        let _ = fs::remove_dir_all(&path);
    }

    #[test]
    fn a_state_file_without_a_range_loads() {
        let path = directory("no-range");
        let location = StateLocation::directory(&path);
        save(&location, &sample_state()).expect("save");
        let old: serde_json::Value =
            serde_json::from_slice(&fs::read(path.join(STATE_FILE)).expect("read")).expect("json");
        assert!(old["network"].get("range").is_none());
        assert_eq!(load(&location).expect("load"), Some(sample_state()));
        let _ = fs::remove_dir_all(&path);
    }

    #[test]
    fn a_state_file_with_only_one_control_endpoint_still_loads() {
        let path = directory("single-control");
        let location = StateLocation::directory(&path);
        save(&location, &sample_state()).expect("save");
        let mut old: serde_json::Value =
            serde_json::from_slice(&fs::read(path.join(STATE_FILE)).expect("read")).expect("json");
        old.as_object_mut()
            .expect("object")
            .remove("control_fallbacks");
        old.as_object_mut()
            .expect("object")
            .remove("control_primary");
        fs::write(
            path.join(STATE_FILE),
            serde_json::to_vec(&old).expect("encode"),
        )
        .expect("write");
        let loaded = load(&location).expect("load").expect("state");
        assert!(loaded.control_fallbacks.is_empty());
        assert!(loaded.control_primary.is_none());
        let endpoints = loaded.endpoints().expect("endpoints");
        assert_eq!(endpoints.len(), 1);
        assert_eq!(endpoints[0].to_string(), "control.example:7000");
        assert_eq!(
            loaded.primary_endpoint().expect("primary").to_string(),
            "control.example:7000"
        );
        let _ = fs::remove_dir_all(&path);
    }

    #[test]
    fn the_endpoint_list_keeps_its_order_and_its_bound() {
        let state = sample_state();
        let all = state.endpoints().expect("endpoints");
        assert_eq!(
            all.iter().map(ToString::to_string).collect::<Vec<_>>(),
            ["control.example:7000", "198.51.100.7:7000"]
        );
        let mut too_many = state.clone();
        too_many.control_fallbacks =
            vec!["198.51.100.7:7000".to_owned(); MAX_JOIN_TOKEN_ENDPOINTS + 1];
        assert_eq!(
            too_many.endpoints().unwrap_err().code,
            ErrorCode::StateCorrupt
        );
        let mut bad = state;
        bad.control_fallbacks = vec!["not an endpoint".to_owned()];
        assert_eq!(bad.endpoints().unwrap_err().code, ErrorCode::StateCorrupt);
    }

    #[test]
    fn a_state_file_from_another_release_is_not_reported_as_damaged() {
        let path = directory("old-state");
        let location = StateLocation::directory(&path);
        save(&location, &sample_state()).expect("save");
        assert!(load(&location).expect("load").is_some());

        // A format older than the first one this release reads.
        let mut old: serde_json::Value =
            serde_json::from_slice(&fs::read(path.join(STATE_FILE)).expect("read")).expect("json");
        old["version"] = 0.into();
        fs::write(
            path.join(STATE_FILE),
            serde_json::to_vec(&old).expect("encode"),
        )
        .expect("write");
        let error = load(&location).expect_err("an older file");
        assert_eq!(error.code, ErrorCode::StateOld);
        assert!(
            error.message.contains("written by an older Latchet"),
            "{}",
            error.message
        );
        assert!(
            !error.message.contains("missing field"),
            "{}",
            error.message
        );

        old["version"] = 99.into();
        fs::write(
            path.join(STATE_FILE),
            serde_json::to_vec(&old).expect("encode"),
        )
        .expect("write");
        let error = load(&location).expect_err("a newer file");
        assert_eq!(error.code, ErrorCode::StateCorrupt);
        assert!(error.message.contains("unsupported schema version 99"));

        // Real damage stays damage: broken JSON, a wrong member type under the
        // current version, a file with no version at all.
        fs::write(path.join(STATE_FILE), b"{ not json").expect("write");
        assert_eq!(load(&location).unwrap_err().code, ErrorCode::StateCorrupt);
        old["version"] = STATE_VERSION.into();
        old["name"] = 7.into();
        fs::write(
            path.join(STATE_FILE),
            serde_json::to_vec(&old).expect("encode"),
        )
        .expect("write");
        assert_eq!(load(&location).unwrap_err().code, ErrorCode::StateCorrupt);
        fs::write(path.join(STATE_FILE), b"{\"name\":\"x\"}").expect("write");
        assert_eq!(load(&location).unwrap_err().code, ErrorCode::StateCorrupt);
        let _ = fs::remove_dir_all(&path);
    }

    #[test]
    fn the_node_preferences_default_off_round_trip_and_reject_damage() {
        let path = directory("preferences");
        let location = StateLocation::directory(&path);
        assert_eq!(
            load_preferences(&location).expect("missing file"),
            NodePreferences::default()
        );
        save_preferences(
            &location,
            &NodePreferences {
                router: true,
                ..NodePreferences::default()
            },
        )
        .expect("save");
        assert!(load_preferences(&location).expect("load").router);
        let every = NodePreferences {
            router: true,
            tun: true,
            gateway: true,
            local_proxy: Some("127.0.0.1:7378".parse().expect("addr")),
            local_block: Some("198.19.0.0".parse().expect("block")),
            local_addr_seed: Some([0xab; 16]),
            relay: Some(false),
            exit_node: true,
        };
        save_preferences(&location, &every).expect("save every setting");
        assert_eq!(load_preferences(&location).expect("load every"), every);
        assert!(!load_preferences(&location)
            .expect("load every")
            .relay_enabled());
        // A new registration of the same key keeps the choice; logging out forgets it.
        clear_registration(&location).expect("logout");
        assert!(!load_preferences(&location).expect("after logout").router);
        assert!(load_preferences(&location)
            .expect("after logout")
            .relay_enabled());
        // A member this release does not know came from a newer one: a rollback
        // still reads the file and ignores it.
        fs::write(path.join(NODE_CONFIG_FILE), b"{\"router\":true,\"x\":1}").expect("write");
        assert!(load_preferences(&location).expect("newer file").router);
        fs::write(path.join(NODE_CONFIG_FILE), b"{\"router\":\"yes\"}").expect("write");
        assert_eq!(
            load_preferences(&location).unwrap_err().code,
            ErrorCode::StateCorrupt
        );
        fs::write(path.join(NODE_CONFIG_FILE), vec![b' '; 1024]).expect("write");
        assert_eq!(
            load_preferences(&location).unwrap_err().code,
            ErrorCode::StateCorrupt
        );
        // Memory-only nodes keep nothing.
        let memory = StateLocation::memory();
        save_preferences(
            &memory,
            &NodePreferences {
                router: true,
                ..NodePreferences::default()
            },
        )
        .expect("memory save");
        assert!(!load_preferences(&memory).expect("memory load").router);
        let _ = fs::remove_dir_all(&path);
    }

    #[test]
    fn preferences_keep_the_block_and_seed_and_old_files_still_load() {
        let path = directory("block-seed");
        let location = StateLocation::directory(&path);
        let seed: [u8; 16] = std::array::from_fn(|index| index as u8 * 17);
        let chosen = NodePreferences {
            local_block: Some("10.213.0.0".parse().expect("block")),
            local_addr_seed: Some(seed),
            ..NodePreferences::default()
        };
        save_preferences(&location, &chosen).expect("save");
        assert_eq!(load_preferences(&location).expect("load"), chosen);
        // The file spells the block in dotted form and the seed as 32 hex digits.
        let text = fs::read_to_string(path.join(NODE_CONFIG_FILE)).expect("read");
        assert!(text.contains("\"local_block\":\"10.213.0.0\""), "{text}");
        assert!(
            text.contains("\"local_addr_seed\":\"00112233445566778899aabbccddeeff\""),
            "{text}"
        );
        // Unset fields are not written.
        save_preferences(&location, &NodePreferences::default()).expect("save default");
        let text = fs::read_to_string(path.join(NODE_CONFIG_FILE)).expect("read");
        assert!(!text.contains("local_"), "{text}");
        // A file from before these fields reads with both empty.
        fs::write(
            path.join(NODE_CONFIG_FILE),
            b"{\"router\":true,\"tun\":true,\"local_proxy\":\"127.0.0.1:7378\"}",
        )
        .expect("write");
        let old = load_preferences(&location).expect("old file");
        assert!(old.router && old.tun);
        assert_eq!((old.local_block, old.local_addr_seed), (None, None));
        // A seed of the wrong length or alphabet is damage, not a short seed.
        for bad in ["\"00ff\"", "\"zz112233445566778899aabbccddeeff\""] {
            fs::write(
                path.join(NODE_CONFIG_FILE),
                format!("{{\"local_addr_seed\":{bad}}}"),
            )
            .expect("write");
            assert_eq!(
                load_preferences(&location).unwrap_err().code,
                ErrorCode::StateCorrupt
            );
        }
        // A local proxy on an address other machines reach is refused.
        fs::write(
            path.join(NODE_CONFIG_FILE),
            b"{\"local_proxy\":\"0.0.0.0:7378\"}",
        )
        .expect("write");
        assert_eq!(
            load_preferences(&location).unwrap_err().code,
            ErrorCode::StateCorrupt
        );
        let _ = fs::remove_dir_all(&path);
    }

    #[test]
    fn the_announced_next_key_round_trips() {
        let path = directory("next-key");
        let location = StateLocation::directory(&path);
        assert_eq!(load_server_key_next(&location).expect("load"), None);
        let record = ServerKeyNextRecord {
            key: key(9),
            at: 1_760_003_600,
        };
        save_server_key_next(&location, &record).expect("save");
        assert_eq!(load_server_key_next(&location).expect("load"), Some(record));
        // The file is owner only, like the other state material.
        if let Some(mode) = sys::file_mode(&path.join(SERVER_KEY_NEXT_FILE)).expect("permissions") {
            assert_eq!(mode, 0o600);
        }
        clear_server_key_next(&location).expect("clear");
        assert_eq!(load_server_key_next(&location).expect("load"), None);
        // Clearing twice is not an error.
        clear_server_key_next(&location).expect("clear again");
        let _ = fs::remove_dir_all(&path);
    }

    #[test]
    fn another_networks_announced_key_is_not_trusted() {
        let path = directory("next-key-moved");
        let location = StateLocation::directory(&path);
        let record = ServerKeyNextRecord {
            key: key(9),
            at: 1_760_003_600,
        };
        let load = |registered_with, pinned| {
            server_key_next_for(&location, registered_with, pinned).expect("load")
        };
        save_server_key_next(&location, &record).expect("save");
        assert_eq!(load(Some(key(1)), key(1)), Some(record));
        assert_eq!(load(Some(key(1)), key(2)), None);
        // Forgotten for good: the next start pins the new network's key.
        assert_eq!(load(Some(key(2)), key(2)), None);
        let _ = fs::remove_dir_all(&path);
    }

    #[test]
    fn a_damaged_announced_key_is_reported() {
        let path = directory("next-key-damaged");
        let location = StateLocation::directory(&path);
        fs::write(path.join(SERVER_KEY_NEXT_FILE), b"not json").expect("write");
        let error = load_server_key_next(&location).expect_err("damaged file");
        assert_eq!(error.code, ErrorCode::StateCorrupt);
        // A zero switch time is not an announcement either.
        fs::write(
            path.join(SERVER_KEY_NEXT_FILE),
            format!(r#"{{"key":"{}","at":0}}"#, key(1).to_hex()),
        )
        .expect("write");
        assert_eq!(
            load_server_key_next(&location)
                .expect_err("zero switch time")
                .code,
            ErrorCode::StateCorrupt
        );
        let _ = fs::remove_dir_all(&path);
    }

    #[test]
    fn a_memory_only_node_keeps_the_announcement_in_memory() {
        let location = StateLocation::Memory;
        let record = ServerKeyNextRecord {
            key: key(3),
            at: 1_760_003_600,
        };
        save_server_key_next(&location, &record).expect("save is a no-op");
        assert_eq!(load_server_key_next(&location).expect("load"), None);
        clear_server_key_next(&location).expect("clear is a no-op");
    }

    #[cfg(any(feature = "daemon", feature = "tun-state"))]
    #[test]
    fn the_local_address_seed_is_random_and_kept() {
        let path = directory("local-seed");
        let location = StateLocation::directory(&path);
        let block: Ipv4Addr = "100.127.0.0".parse().expect("block");
        let first = keep_local_block(&location, block).expect("seed");
        assert!(first.not_kept.is_none());
        assert_ne!(first.seed, [0; 16]);
        let saved = load_preferences(&location).expect("preferences");
        assert_eq!(saved.local_block, Some(block));
        assert_eq!(saved.local_addr_seed, Some(first.seed));
        // Another block keeps the seed; only the block changes.
        let other: Ipv4Addr = "198.19.0.0".parse().expect("block");
        let second = keep_local_block(&location, other).expect("seed");
        assert_eq!(second.seed, first.seed);
        assert_eq!(
            load_preferences(&location)
                .expect("preferences")
                .local_block,
            Some(other)
        );
        // Two directories get two seeds.
        let elsewhere = directory("local-seed-other");
        let third = keep_local_block(&StateLocation::directory(&elsewhere), block).expect("seed");
        assert_ne!(third.seed, first.seed);
        let _ = fs::remove_dir_all(&path);
        let _ = fs::remove_dir_all(&elsewhere);
    }

    #[cfg(any(feature = "daemon", feature = "tun-state"))]
    #[test]
    fn reading_the_seed_writes_nothing_until_the_block_is_kept() {
        let path = directory("local-seed-read");
        let location = StateLocation::directory(&path);
        let block: Ipv4Addr = "198.19.0.0".parse().expect("block");
        let read = local_addr_seed(&location).expect("seed");
        assert!(read.not_kept.is_none());
        assert!(!path.join(NODE_CONFIG_FILE).exists());
        assert!(save_local_block(&location, block, read.seed).is_none());
        let saved = load_preferences(&location).expect("preferences");
        assert_eq!(saved.local_block, Some(block));
        assert_eq!(saved.local_addr_seed, Some(read.seed));
        assert_eq!(local_addr_seed(&location).expect("seed").seed, read.seed);
        assert!(save_local_block(&StateLocation::Memory, block, read.seed).is_none());
        let _ = fs::remove_dir_all(&path);
    }

    #[cfg(any(feature = "daemon", feature = "tun-state"))]
    #[test]
    fn a_damaged_preferences_file_is_not_written_over_for_the_seed() {
        let path = directory("local-seed-damaged");
        let location = StateLocation::directory(&path);
        fs::write(path.join(NODE_CONFIG_FILE), b"{not json").expect("write");
        let block: Ipv4Addr = "100.127.0.0".parse().expect("block");
        let result = keep_local_block(&location, block).expect("seed");
        assert!(result.not_kept.is_some());
        assert_eq!(
            fs::read(path.join(NODE_CONFIG_FILE)).expect("read"),
            b"{not json"
        );
        let memory = keep_local_block(&StateLocation::Memory, block).expect("seed");
        assert!(memory.not_kept.is_none());
        assert_ne!(memory.seed, result.seed);
        let _ = fs::remove_dir_all(&path);
    }

    #[cfg(any(feature = "daemon", feature = "tun-state"))]
    #[test]
    fn the_local_names_file_is_bounded_and_cleared_on_logout() {
        let path = directory("local-names");
        let location = StateLocation::directory(&path);
        assert_eq!(load_local_names(&location).expect("load"), None);
        save_local_names(&location, b"table").expect("save");
        assert_eq!(
            load_local_names(&location).expect("load").as_deref(),
            Some(&b"table"[..])
        );
        fs::write(
            path.join(LOCAL_NAMES_FILE),
            vec![b'x'; MAX_LOCAL_NAMES_BYTES + 1],
        )
        .expect("write");
        assert_eq!(
            load_local_names(&location).expect_err("too large").code,
            ErrorCode::StateCorrupt
        );
        assert!(save_local_names(&location, &vec![b'x'; MAX_LOCAL_NAMES_BYTES + 1]).is_err());
        clear_registration(&location).expect("clear");
        assert!(!path.join(LOCAL_NAMES_FILE).exists());
        assert_eq!(
            load_local_names(&StateLocation::Memory).expect("load"),
            None
        );
        assert!(LocalNamesWriter::start(&StateLocation::Memory).is_none());
        let _ = fs::remove_dir_all(&path);
    }

    #[cfg(any(feature = "daemon", feature = "tun-state"))]
    #[test]
    fn the_local_names_writer_leaves_the_latest_table_on_disk() {
        let path = directory("local-names-writer");
        let location = StateLocation::directory(&path);
        let writer = LocalNamesWriter::start(&location).expect("a writer");
        for round in 0..50 {
            writer.save(format!("table {round}").into_bytes());
        }
        drop(writer);
        assert_eq!(
            load_local_names(&location).expect("load").as_deref(),
            Some(&b"table 49"[..])
        );
        let _ = fs::remove_dir_all(&path);
    }

    #[cfg(feature = "daemon")]
    #[test]
    fn clear_identity_if_matches_only_removes_matching_identity_and_keeps_preferences() {
        let path = directory("clear-identity-match");
        let location = StateLocation::directory(&path);
        let identity = load_or_create_identity(&location).expect("identity");
        let node_id = NodeId::from_bytes(identity.node_key());
        let mut saved = sample_state();
        saved.node_id = node_id;
        save(&location, &saved).expect("save state");
        save_preferences(
            &location,
            &NodePreferences {
                router: true,
                ..NodePreferences::default()
            },
        )
        .expect("save prefs");

        let other = NodeId::from_bytes([0xEE; 32]);
        assert!(!clear_identity_if_matches(&location, other).expect("mismatch"));
        assert!(path.join(STATE_FILE).exists());
        assert!(path.join(NODE_KEY_FILE).exists());

        assert!(clear_identity_if_matches(&location, node_id).expect("match"));
        assert!(!path.join(STATE_FILE).exists());
        assert!(!path.join(NODE_KEY_FILE).exists());
        assert!(path.join(NODE_CONFIG_FILE).exists());
        let _ = fs::remove_dir_all(&path);
    }

    #[cfg(feature = "daemon")]
    #[test]
    fn only_the_same_network_gets_what_the_former_one_left() {
        let path = directory("former-network");
        let location = StateLocation::directory(&path);
        let ports = path.join(latchet_proto::naming::PUBLISHED_FILE);
        let former = path.join(latchet_proto::naming::FORMER_FILE);
        let machine = NodePreferences {
            tun: true,
            relay: Some(false),
            ..NodePreferences::default()
        };
        let given = NodePreferences {
            router: true,
            gateway: true,
            exit_node: true,
            ..machine
        };
        let next_key = NodeId::from_bytes([0xA1; 32]);
        // Joins with a new node key, after the server removed the old one.
        let join = |change: &dyn Fn(&mut NodeState)| {
            let identity = load_or_create_identity(&location).unwrap();
            let mut state = sample_state();
            state.node_id = NodeId::from_bytes(identity.node_key());
            change(&mut state);
            save(&location, &state).unwrap();
            state.node_id
        };
        let removed = |node| {
            save_preferences(&location, &given).unwrap();
            fs::write(&ports, "x").unwrap();
            assert!(!settle_former_network(&location).unwrap());
            let record = ServerKeyNextRecord {
                key: next_key,
                at: 1,
            };
            save_server_key_next(&location, &record).unwrap();
            assert!(clear_identity_if_matches(&location, node).unwrap());
            assert!(!settle_former_network(&location).unwrap(), "in none yet");
        };
        let preferences = || load_preferences(&location).unwrap();

        removed(join(&|_| {}));
        note_chosen(&location, "router").unwrap();
        let node = join(&|state| state.server_key = next_key);
        assert!(!settle_former_network(&location).unwrap(), "the same one");
        assert!(preferences() == given && ports.exists() && !former.exists());

        // What was chosen for that one is not chosen for the next.
        removed(node);
        let node = join(&|state| state.network.id = NetworkId::from_bytes([9; 16]));
        assert!(settle_former_network(&location).unwrap());
        assert!(preferences() == machine && !ports.exists() && !former.exists());

        removed(node);
        note_chosen(&location, "router").unwrap();
        // Another server that says it is the same network.
        let node = join(&|state| {
            state.network.id = NetworkId::from_bytes([9; 16]);
            state.server_key = NodeId::from_bytes([0xA2; 32]);
        });
        assert!(settle_former_network(&location).unwrap());
        let router = NodePreferences {
            router: true,
            ..machine
        };
        assert!(preferences() == router && !ports.exists());

        // A file that cannot be read gives nothing away.
        removed(node);
        fs::write(&former, "{").unwrap();
        join(&|_| {});
        assert!(settle_former_network(&location).unwrap());
        assert_eq!(preferences(), machine);
        let _ = fs::remove_dir_all(&path);
    }

    #[test]
    fn a_logout_keeps_the_machine_settings_while_other_networks_are_left() {
        let path = directory("logout-one-of-several");
        let location = StateLocation::directory(&path);
        let machine_files = [NODE_CONFIG_FILE, LOCAL_NAMES_FILE];
        for others in [true, false] {
            fs::create_dir_all(&path).unwrap();
            for name in NETWORK_FILES.into_iter().chain([LOCAL_NAMES_FILE]) {
                fs::write(path.join(name), "x").unwrap();
            }
            let saved = NodePreferences {
                router: true,
                gateway: true,
                tun: true,
                exit_node: true,
                relay: Some(false),
                ..NodePreferences::default()
            };
            save_preferences(&location, &saved).unwrap();
            if others {
                fs::write(path.join(latchet_proto::naming::NETWORKS_FILE), "{}").unwrap();
            }
            clear_registration(&location).unwrap();
            for name in NETWORK_FILES {
                assert!(!path.join(name).exists(), "{name}");
            }
            for name in machine_files {
                assert_eq!(path.join(name).exists(), others, "{name}");
            }
            if others {
                let kept = load_preferences(&location).unwrap();
                let expected = NodePreferences {
                    router: false,
                    gateway: false,
                    ..saved
                };
                assert_eq!(kept, expected);
            }
            fs::remove_dir_all(&path).unwrap();
        }
    }

    #[cfg(feature = "daemon")]
    #[test]
    fn sdk_process_lock_tracks_live_owner_and_ignores_stale_files() {
        let path = directory("sdk-lock");
        let location = StateLocation::directory(&path);
        assert_eq!(active_sdk_process(&path), None);
        assert!(acquire_sdk_lock(&StateLocation::Memory).is_none());

        let held = acquire_sdk_lock(&location).expect("acquire sdk.lock");
        let active = active_sdk_process(&path).expect("active SDK lock detected");
        assert_eq!(active.pid, Some(std::process::id()));

        // A second handle to the same open file stands for the copy a child
        // process inherits.
        let inherited = held.file.try_clone().expect("copy of the lock file");
        drop(held);
        assert_eq!(active_sdk_process(&path), None);
        drop(inherited);

        // Unlocked lock/pid files left over from a crash must not report an active process.
        fs::write(path.join(SDK_LOCK_FILE), "").expect("write stale lock");
        fs::write(path.join(SDK_PID_FILE), "{\"pid\":999999}\n").expect("write stale pid");
        assert_eq!(active_sdk_process(&path), None);
        let _ = fs::remove_dir_all(&path);
    }
}
