//! The networks this machine is in, as the state directory records them.
//!
//! The first network keeps its files in the state directory itself, where every
//! release looks for them. Each further one has a directory of its own below
//! `networks/`, and `networks.json` lists them in the order they were joined.
//! That file exists only while there is a further network, so a machine in one
//! network has the files it always had.
//!
//! No other network ever takes over the files of the first one, also not after
//! it was left: what they allow was given to that network.

use std::io;
use std::path::{Path, PathBuf};

use latchet_core::state::{self, StateLocation, NETWORK_FILES};
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::{NetworkId, NodeId};
use latchet_proto::naming::{NETWORKS_DIR, NETWORKS_FILE, STATE_FILE};
use serde::{Deserialize, Serialize};

/// Most networks one machine is in.
pub const MAX_NETWORKS: usize = 8;
/// The largest `networks.json` that is read.
const MAX_BYTES: u64 = 16 * 1024;
const VERSION: u32 = 1;

/// A network whose files are below `networks/`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Further {
    /// The network.
    pub id: NetworkId,
    /// The name of its directory.
    pub dir: String,
}

impl Further {
    /// Its state directory.
    pub fn path(&self, state_dir: &Path) -> PathBuf {
        state_dir.join(NETWORKS_DIR).join(&self.dir)
    }
}

/// The contents of `networks.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Joined {
    version: u32,
    /// The network whose exit node carries the machine's traffic, when one is
    /// in use and it is not the first network's. The settings then say that
    /// none is: a release that knows one network only would take the exit node
    /// of the first, which nobody chose.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit: Option<NetworkId>,
    /// Pinned exit router node key when a specific exit node is chosen on a
    /// further network (`exit` is `Some(id)` and not `NO_EXIT`).
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit_peer: Option<NodeId>,
    /// The further networks, in the order they were joined.
    pub networks: Vec<Further>,
}

impl Default for Joined {
    fn default() -> Self {
        Self {
            version: VERSION,
            exit: None,
            exit_peer: None,
            networks: Vec::new(),
        }
    }
}

/// In place of a network: the one whose exit node was in use is gone, and no
/// other is used before one is chosen.
pub const NO_EXIT: NetworkId = NetworkId::NONE;

impl Joined {
    /// Reads the list; a machine in one network has none.
    pub fn load(state_dir: &Path) -> Result<Self, ErrorObject> {
        let path = state_dir.join(NETWORKS_FILE);
        let damaged = |reason: &str| {
            ErrorObject::new(
                ErrorCode::StateCorrupt,
                format!("The list of networks {} {reason}.", path.display()),
            )
            .with_hint(
                "Restore the file from a backup. Without it, this device leaves every network but the first.",
            )
        };
        let bytes = match std::fs::metadata(&path) {
            Ok(meta) if meta.len() > MAX_BYTES => return Err(damaged("is too large")),
            Ok(_) => std::fs::read(&path),
            Err(error) => Err(error),
        };
        let bytes = match bytes {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Self::default()),
            Err(error) => return Err(io_error("read", &path, &error)),
        };
        let list: Self =
            serde_json::from_slice(&bytes).map_err(|_| damaged("could not be read"))?;
        if list.version != VERSION {
            return Err(damaged("was written by a newer release of Latchet")
                .with_hint("Update Latchet on this device, then try again."));
        }
        let distinct = |mut keys: Vec<&str>| {
            let count = keys.len();
            keys.sort_unstable();
            keys.dedup();
            keys.len() == count
        };
        let ids: Vec<String> = list.networks.iter().map(|n| n.id.to_string()).collect();
        if list.networks.len() >= MAX_NETWORKS
            || !list
                .networks
                .iter()
                .all(|network| is_dir_name(&network.dir))
            || !distinct(list.networks.iter().map(|n| n.dir.as_str()).collect())
            || !distinct(ids.iter().map(String::as_str).collect())
        {
            return Err(damaged("is damaged"));
        }
        Ok(list)
    }

    /// Whether the exit node of a further network is in use.
    pub fn exit_on(&self) -> bool {
        self.exit.is_some_and(|exit| exit != NO_EXIT)
    }

    /// Forgets that the exit node of a further network is in use.
    pub fn forget_exit(state_dir: &Path) -> Result<(), ErrorObject> {
        let mut list = Self::load(state_dir)?;
        let cleared_exit = list.exit.take().is_some();
        let cleared_peer = list.exit_peer.take().is_some();
        if cleared_exit || cleared_peer {
            list.save(state_dir)?;
        }
        Ok(())
    }

    /// Writes the list in one step, or removes it when it is empty.
    pub fn save(&self, state_dir: &Path) -> Result<(), ErrorObject> {
        let path = state_dir.join(NETWORKS_FILE);
        if self.networks.is_empty() {
            return match std::fs::remove_file(&path) {
                Err(error) if error.kind() != io::ErrorKind::NotFound => {
                    Err(io_error("remove", &path, &error))
                }
                _ => Ok(()),
            };
        }
        let bytes = serde_json::to_vec_pretty(self).map_err(|_| {
            ErrorObject::new(
                ErrorCode::Internal,
                "The list of networks could not be encoded.",
            )
        })?;
        latchet_core::sys::write_atomic_private(&path, &bytes)
            .map_err(|error| io_error("write", &path, &error))
    }
}

fn is_dir_name(name: &str) -> bool {
    // The first network has no directory of its own, so the names start at 2.
    name.parse::<u16>()
        .is_ok_and(|number| number >= 2 && name == number.to_string())
}

impl Joined {
    /// Makes the directory for a network that is about to be joined, and says
    /// its name. It counts only once the list has it.
    ///
    /// A directory that exists is never used again, listed or not: a join that
    /// was cut short can have left the key of a registered node in it.
    pub fn new_dir(&self, state_dir: &Path) -> Result<(String, PathBuf), ErrorObject> {
        if self.networks.len() + 1 >= MAX_NETWORKS {
            return Err(ErrorObject::new(
                ErrorCode::ResourceLimit,
                format!("This device is already in {MAX_NETWORKS} networks."),
            )
            .with_hint("Leave one of them first."));
        }
        let all = state_dir.join(NETWORKS_DIR);
        let name = (2..u16::MAX)
            .map(|number| number.to_string())
            .find(|name| std::fs::symlink_metadata(all.join(name)).is_err())
            .ok_or_else(|| ErrorObject::new(ErrorCode::ResourceLimit, "No directory is free."))?;
        let dir = all.join(&name);
        for dir in [&all, &dir] {
            latchet_core::sys::create_private_dir(dir)
                .map_err(|error| io_error("create", dir, &error))?;
        }
        Ok((name, dir))
    }
}

/// Whether the machine is in a network. `None` when this account may not look.
///
/// The one place that answers it: the first network can be gone while the
/// machine is still in others.
pub fn is_joined(state_dir: &Path) -> Option<bool> {
    for file in [STATE_FILE, NETWORKS_FILE] {
        match std::fs::symlink_metadata(state_dir.join(file)) {
            Ok(_) => return Some(true),
            Err(error) if error.kind() == io::ErrorKind::PermissionDenied => return None,
            Err(_) => {}
        }
    }
    Some(false)
}

/// Every directory of a further network, listed or not: a key that is left in
/// one must be found when the machine is cleaned.
pub fn further_dirs(state_dir: &Path) -> Vec<PathBuf> {
    let all = state_dir.join(NETWORKS_DIR);
    // Not followed: a link here is nothing Latchet made.
    let is_dir = |path: &Path| std::fs::symlink_metadata(path).is_ok_and(|meta| meta.is_dir());
    if !is_dir(&all) {
        return Vec::new();
    }
    let Ok(entries) = std::fs::read_dir(&all) else {
        return Vec::new();
    };
    let mut dirs: Vec<PathBuf> = entries
        .flatten()
        .filter(|entry| entry.file_name().to_str().is_some_and(is_dir_name))
        .map(|entry| entry.path())
        .filter(|dir| is_dir(dir))
        .collect();
    dirs.sort();
    dirs
}

/// Removes the directory of a network that was left, with the files Latchet
/// keeps there and nothing else.
pub fn remove_dir(dir: &Path) -> Result<(), ErrorObject> {
    let own = [
        state::NODE_CONFIG_FILE,
        state::SDK_LOCK_FILE,
        state::SDK_PID_FILE,
    ];
    // The identity first: the rest means nothing without it.
    for name in NETWORK_FILES.iter().rev().chain(&own) {
        match std::fs::remove_file(dir.join(name)) {
            Err(error) if error.kind() != io::ErrorKind::NotFound => {
                return Err(io_error("remove", &dir.join(name), &error));
            }
            _ => {}
        }
    }
    // Something else in it stays where it is.
    let _ = std::fs::remove_dir(dir);
    if let Some(all) = dir.parent() {
        let _ = std::fs::remove_dir(all);
    }
    Ok(())
}

fn io_error(action: &str, path: &Path, error: &io::Error) -> ErrorObject {
    ErrorObject::new(
        ErrorCode::IoError,
        format!("Could not {action} {}: {error}.", path.display()),
    )
}

/// The control plane host this state directory registered with.
///
/// Its name belongs to no network on this device, so it is never one the
/// server only named: that would take a name away from another network.
///
/// What is known of the way there is taken up as well, before a route of
/// another network can cover it.
pub fn control_host(state_dir: &Path) -> Option<String> {
    let location = StateLocation::directory(state_dir);
    let state = state::load(&location).ok().flatten()?;
    let host = state.reached_host()?;
    if let Some(address) = state.control_address {
        latchet_core::egress::recall_control(state.node_id, &host, address);
    }
    if let Ok(endpoints) = state.endpoints() {
        latchet_core::proxy::reserve_environment(&endpoints);
    }
    Some(host)
}

#[cfg(test)]
mod tests {
    use super::*;

    struct TempDir(PathBuf);

    impl TempDir {
        fn new() -> Self {
            static NEXT: std::sync::atomic::AtomicU32 = std::sync::atomic::AtomicU32::new(0);
            let number = NEXT.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
            let dir = std::env::temp_dir()
                .join(format!("latchet-joined-{}-{number}", std::process::id()));
            std::fs::create_dir_all(&dir).unwrap();
            Self(dir)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TempDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    fn network(byte: u8) -> NetworkId {
        NetworkId::from_bytes([byte; 16])
    }

    fn write(dir: &Path, name: &str, text: &str) {
        std::fs::create_dir_all(dir).unwrap();
        std::fs::write(dir.join(name), text).unwrap();
    }

    fn read(dir: &Path, name: &str) -> Option<String> {
        std::fs::read_to_string(dir.join(name)).ok()
    }

    /// Adds a further network whose files hold `tag`.
    fn add(root: &Path, list: &mut Joined, id: NetworkId, tag: &str) -> PathBuf {
        let (dir, path) = list.new_dir(root).unwrap();
        write(&path, state::NODE_KEY_FILE, tag);
        write(&path, STATE_FILE, tag);
        list.networks.push(Further { id, dir });
        list.save(root).unwrap();
        path
    }

    #[test]
    fn a_machine_in_one_network_has_no_list() {
        let root = TempDir::new();
        assert_eq!(is_joined(root.path()), Some(false));
        let mut list = Joined::load(root.path()).unwrap();
        assert_eq!(list, Joined::default());
        list.save(root.path()).unwrap();
        assert!(!root.path().join(NETWORKS_FILE).exists());

        add(root.path(), &mut list, network(2), "b");
        assert_eq!(Joined::load(root.path()).unwrap(), list);
        assert_eq!(is_joined(root.path()), Some(true));
        list.networks.clear();
        list.save(root.path()).unwrap();
        assert!(!root.path().join(NETWORKS_FILE).exists());
    }

    #[test]
    fn a_damaged_list_is_refused_and_never_names_another_directory() {
        let root = TempDir::new();
        let id = network(2);
        let entry = |id: &NetworkId, dir: &str| format!(r#"{{"id":"{id}","dir":"{dir}"}}"#);
        let two = format!("{},{}", entry(&id, "2"), entry(&network(3), "2"));
        let same = format!("{},{}", entry(&id, "2"), entry(&id, "3"));
        for (version, networks) in [
            (1, entry(&id, "../x")),
            (1, entry(&id, "02")),
            (1, entry(&id, "1")),
            (1, entry(&id, "70000")),
            (1, two),
            (1, same),
            (2, entry(&id, "2")),
        ] {
            let text = format!(r#"{{"version":{version},"networks":[{networks}]}}"#);
            write(root.path(), NETWORKS_FILE, &text);
            let error = Joined::load(root.path()).unwrap_err();
            assert_eq!(error.code, ErrorCode::StateCorrupt, "{text}");
        }
    }

    #[test]
    fn the_number_of_networks_is_limited() {
        let root = TempDir::new();
        let mut list = Joined::default();
        for byte in 2..=MAX_NETWORKS as u8 {
            add(root.path(), &mut list, network(byte), "x");
        }
        assert_eq!(
            list.new_dir(root.path()).unwrap_err().code,
            ErrorCode::ResourceLimit
        );
        let left = list.networks.remove(1);
        assert_eq!(list.new_dir(root.path()).unwrap().0, "9");
        std::fs::remove_dir_all(left.path(root.path())).unwrap();
        assert_eq!(list.new_dir(root.path()).unwrap().0, "3");
    }

    #[test]
    fn a_directory_keeps_what_latchet_did_not_put_there() {
        let root = TempDir::new();
        let mut list = Joined::default();
        let dir = add(root.path(), &mut list, network(2), "b");
        write(&dir, "notes.txt", "mine");
        remove_dir(&dir).unwrap();
        assert_eq!(read(&dir, STATE_FILE), None);
        assert_eq!(read(&dir, "notes.txt").as_deref(), Some("mine"));
        assert_eq!(further_dirs(root.path()), [dir]);
    }

    /// The host of the control plane belongs to no network. A server must not
    /// get a name of another network released by listing it as its own.
    #[test]
    fn the_control_host_is_the_one_that_answered() {
        let dir = TempDir::new();
        let mut map = crate::dns::block_fixture().2;
        map.network.suffix = "alpha-fox".to_owned();
        let state = |reached: Option<&str>| {
            let mut state = serde_json::json!({
                "version": 1,
                "node_id": map.self_node.key,
                "name": map.self_node.name,
                "control": "db.corp.example:443",
                "server_key": map.self_node.key,
                "network": map.network,
            });
            if let Some(reached) = reached {
                state["control_reached"] = reached.into();
            }
            std::fs::write(dir.path().join(STATE_FILE), state.to_string()).unwrap();
            control_host(dir.path())
        };
        assert_eq!(
            state(Some("real.example:443")).as_deref(),
            Some("real.example")
        );
        assert_eq!(state(None).as_deref(), Some("db.corp.example"));
    }

    #[test]
    fn further_exit_peer_round_trips_and_clears_on_forget() {
        let root = TempDir::new();
        let mut list = Joined::default();
        let net = network(2);
        add(root.path(), &mut list, net, "b");
        let peer = NodeId::from_bytes([0x42; 32]);
        list.exit = Some(net);
        list.exit_peer = Some(peer);
        list.save(root.path()).unwrap();

        let loaded = Joined::load(root.path()).unwrap();
        assert_eq!(loaded.exit, Some(net));
        assert_eq!(loaded.exit_peer, Some(peer));
        assert!(loaded.exit_on());

        Joined::forget_exit(root.path()).unwrap();
        let cleared = Joined::load(root.path()).unwrap();
        assert_eq!(cleared.exit, None);
        assert_eq!(cleared.exit_peer, None);
        assert!(!cleared.exit_on());
    }
}
