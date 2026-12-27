//! The networks this machine is in, as the state directory records them.
//!
//! The first network keeps its files in the state directory itself, where every
//! release looks for them. Each further one has a directory of its own below
//! `networks/`, and `networks.json` lists them in the order they were joined.
//! That file exists only while there is a further network, so a machine in one
//! network has the files it always had.
//!
//! When the first network is left, the next one takes its place at the next
//! start: its files move into the state directory, after everything the old
//! network was allowed there is gone.

use std::io;
use std::path::{Path, PathBuf};

use latchet_core::state::{self, StateLocation, NETWORK_FILES};
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::NetworkId;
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
    /// The network whose exit node may carry the machine's traffic, when it is
    /// not the first one.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub exit: Option<NetworkId>,
    /// The further networks, in the order they were joined.
    pub networks: Vec<Further>,
}

impl Default for Joined {
    fn default() -> Self {
        Self {
            version: VERSION,
            exit: None,
            networks: Vec::new(),
        }
    }
}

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
                "Restore the file from a backup, or remove it to keep only the first network.",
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
            return Err(damaged("was written by a newer release of Latchet"));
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
    name.parse::<usize>()
        .is_ok_and(|number| dir_numbers().contains(&number) && name == number.to_string())
}

/// The first network has no directory of its own, so the names start at 2.
fn dir_numbers() -> std::ops::RangeInclusive<usize> {
    2..=MAX_NETWORKS
}

impl Joined {
    /// Makes the directory for a network that is about to be joined, and says
    /// its name. It counts only once the list has it.
    pub fn new_dir(&self, state_dir: &Path) -> Result<(String, PathBuf), ErrorObject> {
        let name = dir_numbers()
            .map(|number| number.to_string())
            .find(|name| self.networks.iter().all(|network| network.dir != *name))
            .filter(|_| self.networks.len() + 1 < MAX_NETWORKS)
            .ok_or_else(|| {
                ErrorObject::new(
                    ErrorCode::ResourceLimit,
                    format!("This device is already in {MAX_NETWORKS} networks."),
                )
                .with_hint("Leave one of them first.")
            })?;
        let all = state_dir.join(NETWORKS_DIR);
        let dir = all.join(&name);
        // What an attempt that was cut short left there is no identity.
        remove_dir(&dir)?;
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
    dir_numbers()
        .map(|number| all.join(number.to_string()))
        .filter(|dir| is_dir(dir))
        .collect()
}

/// Removes the directory of a network that was left, with the files Latchet
/// keeps there and nothing else.
pub fn remove_dir(dir: &Path) -> Result<(), ErrorObject> {
    for name in NETWORK_FILES.iter().rev() {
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

/// Puts the next network in the place of a first one that was left.
///
/// Every step can be repeated, and the identity moves last, so a start that is
/// cut short is finished by the next one.
pub fn promote(state_dir: &Path) -> Result<(), ErrorObject> {
    let mut list = Joined::load(state_dir)?;
    let location = StateLocation::directory(state_dir.to_path_buf());
    if let Some(first) = state::load(&location)? {
        // The identity was moved, and the list was not written any more.
        let before = list.networks.len();
        list.networks
            .retain(|network| first.network.id != network.id);
        if list.networks.len() != before {
            list.save(state_dir)?;
        }
        return Ok(());
    }
    let Some(next) = list.networks.first().cloned() else {
        return Ok(());
    };
    state::forget_network_roles(&location)?;
    let from = next.path(state_dir);
    let half_moved = !from.join(state::NODE_KEY_FILE).exists();
    for name in NETWORK_FILES {
        let target = state_dir.join(name);
        match std::fs::rename(from.join(name), &target) {
            Ok(()) => {}
            Err(error) if error.kind() == io::ErrorKind::NotFound => {
                if !half_moved {
                    // A file only the old network had.
                    let _ = std::fs::remove_file(&target);
                }
            }
            Err(error) => return Err(io_error("move", &from.join(name), &error)),
        }
    }
    list.networks.remove(0);
    if list.exit == Some(next.id) {
        list.exit = None;
    }
    list.save(state_dir)?;
    remove_dir(&from)
}

fn io_error(action: &str, path: &Path, error: &io::Error) -> ErrorObject {
    ErrorObject::new(
        ErrorCode::IoError,
        format!("Could not {action} {}: {error}.", path.display()),
    )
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
            (1, entry(&id, "9")),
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
        list.networks.remove(1);
        assert_eq!(list.new_dir(root.path()).unwrap().0, "3");
    }

    #[test]
    fn the_next_network_takes_the_place_of_the_first() {
        let root = TempDir::new();
        let root = root.path();
        let mut list = Joined::default();
        let second = add(root, &mut list, network(2), "b");
        let third = add(root, &mut list, network(3), "c");
        list.exit = Some(network(2));
        list.save(root).unwrap();
        // What the first network left behind, and what the machine keeps.
        write(root, latchet_proto::naming::PUBLISHED_FILE, "a");
        write(root, state::LOCAL_NAMES_FILE, "names");
        write(
            root,
            state::NODE_CONFIG_FILE,
            r#"{"router":true,"tun":true,"gateway":true}"#,
        );

        promote(root).unwrap();
        assert_eq!(read(root, STATE_FILE).as_deref(), Some("b"));
        assert_eq!(read(root, state::NODE_KEY_FILE).as_deref(), Some("b"));
        assert_eq!(read(root, latchet_proto::naming::PUBLISHED_FILE), None);
        assert_eq!(
            read(root, state::LOCAL_NAMES_FILE).as_deref(),
            Some("names")
        );
        let kept = state::load_preferences(&StateLocation::directory(root)).unwrap();
        assert!(kept.tun && !kept.router && !kept.gateway);
        assert!(!second.exists() && third.exists());
        let left = Joined::load(root).unwrap();
        assert_eq!(left.networks.len(), 1);
        assert_eq!((left.networks[0].id, left.exit), (network(3), None));
    }

    #[test]
    fn a_move_that_was_cut_short_is_finished() {
        let root = TempDir::new();
        let root = root.path();
        let mut list = Joined::default();
        let second = add(root, &mut list, network(2), "b");
        write(&second, latchet_proto::naming::PUBLISHED_FILE, "b");
        for name in [state::NODE_KEY_FILE, latchet_proto::naming::PUBLISHED_FILE] {
            std::fs::rename(second.join(name), root.join(name)).unwrap();
        }
        promote(root).unwrap();
        for name in NETWORK_FILES {
            let expected = [
                state::NODE_KEY_FILE,
                STATE_FILE,
                latchet_proto::naming::PUBLISHED_FILE,
            ]
            .contains(&name)
            .then_some("b");
            assert_eq!(read(root, name).as_deref(), expected, "{name}");
        }
        assert!(!root.join(NETWORKS_FILE).exists());
        assert!(!root.join(NETWORKS_DIR).exists());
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
}
