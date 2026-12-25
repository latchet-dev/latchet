//! Per-network state directory layout and legacy single-node compatibility.
//!
//! A multi-node daemon keeps the primary network's files (`node.key`,
//! `state.json`, `node-config.json`, `published.json`, `proxy.json`,
//! `server-key-next.json`, `removed.txt`) alongside shared host files (the
//! local control socket, `local-names.txt`, `networks.json`) in the root
//! state directory so single-node installations, upgrades, and tooling remain
//! 100% compatible without moving files.
//!
//! Additional joined networks are isolated in `<state_dir>/networks/<slot>/`
//! subdirectories, each holding its own `node.key`, `state.json`,
//! `published.json`, `proxy.json`, `server-key-next.json`, and `removed.txt`.

use std::io;
use std::path::{Path, PathBuf};
use std::time::{SystemTime, UNIX_EPOCH};

use serde::{Deserialize, Serialize};

/// Subdirectory under the root state directory holding per-network slots.
pub const NETWORKS_DIR: &str = "networks";

/// Slot directory name used when migrating a legacy single-node state directory
/// or creating the first network slot.
pub const DEFAULT_SLOT_DIR: &str = "default";

/// Manifest file recording joined network slots in first-joined order.
pub const NETWORKS_MANIFEST_FILE: &str = "networks.json";

/// Current manifest schema version.
pub const MANIFEST_VERSION: u32 = 1;

/// Per-node state files moved from a legacy root state directory into
/// `networks/default/`.
const LEGACY_PER_NODE_FILES: &[&str] = &[
    latchet_proto::naming::NODE_KEY_FILE,
    latchet_proto::naming::STATE_FILE,
    "published.json",
    "proxy.json",
    "server-key-next.json",
    crate::sys::state_dir::REMOVAL_FILE,
];

/// One joined network slot recorded in `networks.json`.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkEntry {
    /// Subdirectory name under `<state_dir>/networks/<dir>/`.
    pub dir: String,
    /// Unix timestamp (seconds) when this network was joined.
    pub joined_at: u64,
    /// Network identifier once known from the netmap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub network_id: Option<String>,
    /// Network DNS suffix once known from the netmap.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub suffix: Option<String>,
    /// Node name inside this network once known.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub node_name: Option<String>,
    /// Optional control URL override for this network.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub control: Option<String>,
}

/// Ordered manifest of joined networks (first-joined order).
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct NetworkManifest {
    /// Schema version ([MANIFEST_VERSION]).
    pub version: u32,
    /// Joined network slots in first-joined order.
    pub networks: Vec<NetworkEntry>,
}

impl Default for NetworkManifest {
    fn default() -> Self {
        Self {
            version: MANIFEST_VERSION,
            networks: Vec::new(),
        }
    }
}

/// Returns the state directory for slot `dir`.
///
/// The primary `"default"` slot lives directly at `root` (unless a legacy
/// `networks/default/` subdirectory already exists) so single-node files
/// (`node.key`, `state.json`, `node-config.json`) stay in their standard
/// locations. Additional networks live under `<root>/networks/<dir>`.
pub fn slot_state_dir(root: &Path, dir: &str) -> PathBuf {
    if dir.is_empty() || dir == "." {
        return root.to_path_buf();
    }
    if dir == DEFAULT_SLOT_DIR {
        let nested = root.join(NETWORKS_DIR).join(DEFAULT_SLOT_DIR);
        if nested.is_dir() {
            return nested;
        }
        return root.to_path_buf();
    }
    root.join(NETWORKS_DIR).join(dir)
}

/// Removes only per-node files belonging to the root primary slot, leaving
/// shared daemon files (`networks.json`, `networks/`, `local-names.txt`,
/// `node-config.json`, control socket) untouched.
pub fn clear_root_slot_files(root: &Path) {
    for name in LEGACY_PER_NODE_FILES {
        let _ = std::fs::remove_file(root.join(name));
    }
}

/// Returns true if `root` contains any legacy single-node state file at top
/// level (`node.key`, `state.json`, `published.json`, etc.).
pub fn has_legacy_root_files(root: &Path) -> bool {
    LEGACY_PER_NODE_FILES
        .iter()
        .any(|name| std::fs::symlink_metadata(root.join(name)).is_ok())
}

/// Loads `<root>/networks.json` if it exists.
pub fn load_manifest(root: &Path) -> io::Result<Option<NetworkManifest>> {
    let path = root.join(NETWORKS_MANIFEST_FILE);
    match std::fs::read(&path) {
        Ok(bytes) => {
            let manifest: NetworkManifest = serde_json::from_slice(&bytes)
                .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
            Ok(Some(manifest))
        }
        Err(err) if err.kind() == io::ErrorKind::NotFound => Ok(None),
        Err(err) => Err(err),
    }
}

/// Persists `<root>/networks.json` with restrictive permissions.
pub fn save_manifest(root: &Path, manifest: &NetworkManifest) -> io::Result<()> {
    let mut bytes = serde_json::to_vec_pretty(manifest)
        .map_err(|err| io::Error::new(io::ErrorKind::InvalidData, err))?;
    bytes.push(b'\n');
    crate::sys::private_file::write_private(&root.join(NETWORKS_MANIFEST_FILE), &bytes)
}

/// Ensures `root` has a [`NetworkManifest`] when single-node state already
/// exists, keeping the primary network's files in place at `root`.
///
/// - If `networks.json` already exists, it is loaded and returned unchanged.
/// - If single-node files exist in `root`, they remain in place at `root`
///   (preserving `node.key`, `state.json`, `node-config.json`, publications,
///   and `local-names.txt`) and `networks.json` is written with the `default`
///   slot pointing at `root`.
/// - Otherwise (a fresh state directory), returns an empty manifest.
pub fn migrate_legacy_state_dir(root: &Path) -> io::Result<NetworkManifest> {
    if let Some(manifest) = load_manifest(root)? {
        return Ok(manifest);
    }

    if !has_legacy_root_files(root) {
        return Ok(NetworkManifest::default());
    }

    let manifest = NetworkManifest {
        version: MANIFEST_VERSION,
        networks: vec![NetworkEntry {
            dir: String::from(DEFAULT_SLOT_DIR),
            joined_at: unix_now(),
            network_id: None,
            suffix: None,
            node_name: None,
            control: None,
        }],
    };
    save_manifest(root, &manifest)?;
    Ok(manifest)
}

/// Allocates a unique, filesystem-safe slot directory name for a newly joined
/// network.
pub fn allocate_slot_dir(manifest: &NetworkManifest, hint: Option<&str>) -> String {
    let in_use = |candidate: &str| manifest.networks.iter().any(|e| e.dir == candidate);
    if let Some(raw) = hint {
        let sanitized: String = raw
            .trim()
            .to_ascii_lowercase()
            .chars()
            .map(|c| {
                if c.is_ascii_alphanumeric() || c == '-' {
                    c
                } else {
                    '-'
                }
            })
            .collect::<String>()
            .trim_matches('-')
            .chars()
            .take(32)
            .collect();
        if !sanitized.is_empty()
            && sanitized != DEFAULT_SLOT_DIR
            && sanitized != "."
            && !in_use(&sanitized)
        {
            return sanitized;
        }
    }
    if manifest.networks.is_empty() && !in_use(DEFAULT_SLOT_DIR) {
        return String::from(DEFAULT_SLOT_DIR);
    }
    for index in 1usize.. {
        let candidate = format!("net-{index}");
        if !in_use(&candidate) {
            return candidate;
        }
    }
    unreachable!("unbounded range")
}

/// Creates a directory with owner-only permissions on Unix.
pub fn create_private_dir(path: &Path) -> io::Result<()> {
    std::fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        let _ = std::fs::set_permissions(path, std::fs::Permissions::from_mode(0o700));
    }
    Ok(())
}

/// Current unix timestamp in seconds.
pub fn unix_now() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::sync::atomic::{AtomicU64, Ordering};

    struct TestDir(PathBuf);

    impl TestDir {
        fn new(label: &str) -> Self {
            static COUNTER: AtomicU64 = AtomicU64::new(0);
            let id = COUNTER.fetch_add(1, Ordering::Relaxed);
            let path = std::env::temp_dir().join(format!(
                "latchet-networks-test-{}-{}-{id}",
                std::process::id(),
                label
            ));
            let _ = std::fs::remove_dir_all(&path);
            std::fs::create_dir_all(&path).expect("create test dir");
            Self(path)
        }

        fn path(&self) -> &Path {
            &self.0
        }
    }

    impl Drop for TestDir {
        fn drop(&mut self) {
            let _ = std::fs::remove_dir_all(&self.0);
        }
    }

    #[test]
    fn migrates_legacy_single_node_state_dir_preserving_files() {
        let dir = TestDir::new("migrate");
        let root = dir.path();

        std::fs::write(root.join("node.key"), b"fake-key").unwrap();
        std::fs::write(root.join("state.json"), b"{\"version\":1}").unwrap();
        std::fs::write(root.join("published.json"), b"{\"ports\":[]}").unwrap();
        std::fs::write(root.join("node-config.json"), b"{\"router\":true}").unwrap();
        std::fs::write(root.join("local-names.txt"), b"latchet local-names 1\n").unwrap();

        let manifest = migrate_legacy_state_dir(root).expect("migrate");
        assert_eq!(manifest.networks.len(), 1);
        assert_eq!(manifest.networks[0].dir, DEFAULT_SLOT_DIR);

        // Primary slot remains at root so existing single-node files and
        // node-config.json stay in place.
        let default_dir = slot_state_dir(root, DEFAULT_SLOT_DIR);
        assert_eq!(default_dir, root);
        assert_eq!(
            std::fs::read(default_dir.join("node.key")).unwrap(),
            b"fake-key"
        );
        assert_eq!(
            std::fs::read(default_dir.join("state.json")).unwrap(),
            b"{\"version\":1}"
        );
        assert_eq!(
            std::fs::read(default_dir.join("published.json")).unwrap(),
            b"{\"ports\":[]}"
        );
        assert_eq!(
            std::fs::read(default_dir.join("node-config.json")).unwrap(),
            b"{\"router\":true}"
        );
        assert_eq!(
            std::fs::read(root.join("local-names.txt")).unwrap(),
            b"latchet local-names 1\n"
        );
        assert!(root.join(NETWORKS_MANIFEST_FILE).exists());

        // Second call is idempotent.
        let again = migrate_legacy_state_dir(root).expect("idempotent");
        assert_eq!(again, manifest);

        // Secondary slots live under `<root>/networks/<slot>`.
        assert_eq!(
            slot_state_dir(root, "staging"),
            root.join(NETWORKS_DIR).join("staging")
        );

        // Clearing the root slot removes only per-node files, not shared files.
        clear_root_slot_files(root);
        assert!(!root.join("node.key").exists());
        assert!(!root.join("state.json").exists());
        assert!(!root.join("published.json").exists());
        assert!(root.join("node-config.json").exists());
        assert!(root.join("local-names.txt").exists());
        assert!(root.join(NETWORKS_MANIFEST_FILE).exists());
    }

    #[test]
    fn empty_state_dir_returns_empty_manifest() {
        let dir = TestDir::new("empty");
        let manifest = migrate_legacy_state_dir(dir.path()).expect("empty");
        assert!(manifest.networks.is_empty());
        assert!(!dir.path().join(NETWORKS_MANIFEST_FILE).exists());
    }

    #[test]
    fn allocate_slot_dir_deduplicates_and_sanitizes() {
        let mut manifest = NetworkManifest::default();
        assert_eq!(allocate_slot_dir(&manifest, None), "default");
        assert_eq!(
            allocate_slot_dir(&manifest, Some("Work.Latchet.Internal")),
            "work-latchet-internal"
        );
        manifest.networks.push(NetworkEntry {
            dir: String::from("default"),
            joined_at: 1,
            network_id: None,
            suffix: None,
            node_name: None,
            control: None,
        });
        assert_eq!(allocate_slot_dir(&manifest, None), "net-1");
        assert_eq!(allocate_slot_dir(&manifest, Some("default")), "net-1");
    }
}
