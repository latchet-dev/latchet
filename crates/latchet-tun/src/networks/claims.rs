//! What a network last had on this device.
//!
//! A network that cannot be reached at a start has no map yet. Without this
//! file its names and addresses would look free, and another network could take
//! them for as long as it is away.

use std::io;
use std::path::Path;

use crate::ownership::{Claims, Served};
use latchet_core::state::{self, StateLocation};
use latchet_proto::identity::NetworkId;
use latchet_proto::ip::Ipv4Cidr;
use latchet_proto::naming::CLAIMS_FILE;
use serde::{Deserialize, Serialize};

const VERSION: u32 = 1;
/// The largest file that is read or written. The names of a network map of the
/// largest size fit.
const MAX_BYTES: u64 = 4 * 1024 * 1024;

#[derive(Serialize, Deserialize)]
struct Saved {
    version: u32,
    network: NetworkId,
    suffix: String,
    /// Whether the network had the suffix, and not only asked for it.
    held: bool,
    names: Vec<String>,
    #[serde(default)]
    nodes: Vec<String>,
    routes: Vec<Ipv4Cidr>,
    /// Whether it offered an exit node.
    #[serde(default)]
    exit: bool,
    #[serde(default, skip_serializing_if = "Served::is_empty")]
    served: Served,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    servers: Vec<std::net::Ipv4Addr>,
}

/// Writes what the network has.
pub fn save(dir: &Path, network: NetworkId, claims: &Claims) -> io::Result<()> {
    let mut saved = Saved {
        version: VERSION,
        network,
        suffix: claims.suffix.clone(),
        held: claims.held_suffix,
        names: claims.names.clone(),
        nodes: claims.nodes.clone(),
        routes: claims.routes.clone(),
        exit: claims.exit,
        served: claims.served.clone(),
        servers: claims.servers.clone(),
    };
    let mut bytes = serde_json::to_vec(&saved)?;
    if bytes.len() as u64 > MAX_BYTES {
        // The others take nothing of the network without them.
        saved.nodes.clear();
        saved.served = Served::default();
        bytes = serde_json::to_vec(&saved)?;
    }
    if bytes.len() as u64 > MAX_BYTES {
        return Err(io::Error::other("it is too large"));
    }
    latchet_core::sys::write_atomic_private(&dir.join(CLAIMS_FILE), &bytes)
}

/// Reads what the network last had. A file that cannot be used counts as none:
/// it only protects the names until the network is reached.
pub fn load(dir: &Path, network: NetworkId, control_host: &str) -> Option<Claims> {
    let saved: Saved = serde_json::from_slice(&read(dir)?).ok()?;
    if saved.version != VERSION || saved.network != network {
        return None;
    }
    Some(Claims {
        control_host: control_host.to_owned(),
        suffix: saved.suffix,
        held_suffix: saved.held,
        names: saved.names,
        nodes: saved.nodes,
        routes: saved.routes,
        exit: saved.exit,
        served: saved.served,
        servers: saved.servers,
        overlay_v6: Some(latchet_proto::names::network_prefix(&network)),
    })
}

/// What is known of the network the file is about. The file outlives the
/// membership when the server removes the device.
#[derive(Deserialize)]
pub struct Former {
    /// The network.
    pub network: NetworkId,
    /// The settings that were chosen after the membership was over, for the
    /// network that comes next.
    #[serde(default)]
    pub chosen: Vec<String>,
}

/// Reads whose the file is.
pub fn former(dir: &Path) -> Option<Former> {
    serde_json::from_slice(&read(dir)?).ok()
}

/// Notes in the file of a network that is over that a setting is for the next
/// one.
pub fn note_chosen(dir: &Path, setting: &str) -> io::Result<()> {
    let Some(mut chosen) = former(dir).map(|former| former.chosen) else {
        return Ok(());
    };
    if chosen.iter().any(|one| one == setting) {
        return Ok(());
    }
    chosen.push(setting.to_owned());
    let file = read(dir).ok_or(io::ErrorKind::NotFound)?;
    let mut file: serde_json::Value = serde_json::from_slice(&file)?;
    file["chosen"] = chosen.into();
    latchet_core::sys::write_atomic_private(&dir.join(CLAIMS_FILE), &serde_json::to_vec(&file)?)
}

fn read(dir: &Path) -> Option<Vec<u8>> {
    let path = dir.join(CLAIMS_FILE);
    if std::fs::metadata(&path).ok()?.len() > MAX_BYTES {
        return None;
    }
    std::fs::read(&path).ok()
}

/// The suffix a node saved with its identity, as all that is known of a
/// network which an earlier release joined.
pub fn suffix_of(dir: &Path, network: NetworkId, control_host: &str) -> Option<Claims> {
    let state = state::load(&StateLocation::directory(dir)).ok()??;
    (state.network.id == network).then(|| Claims {
        control_host: control_host.to_owned(),
        suffix: state.network.suffix,
        overlay_v6: Some(latchet_proto::names::network_prefix(&network)),
        ..Claims::default()
    })
}
