//! Device records under `STATE/devices`, and what a start does about a change
//! the process died in the middle of.
//!
//! `devices/<id>/device.json` pins the device key; `devices/<id>/node/` is the
//! child node's own state. The id is derived from the device key, so one device
//! has one child state and never two.

use std::io;
use std::net::IpAddr;
use std::path::{Path, PathBuf};

use latchet_core::state::StateLocation;
use ring::digest::{digest, SHA256};
use serde::{Deserialize, Serialize};

use crate::limits::MAX_RECORD_FILE;
use crate::outbound::Forward;
use crate::sys;

const RECORD_FILE: &str = "device.json";
const NODE_DIR: &str = "node";
const REMOVING_SUFFIX: &str = ".removing";
/// The file a child node writes once the server has admitted it.
const JOINED_FILE: &str = latchet_proto::naming::STATE_FILE;

/// How far the approval of a device got.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum Status {
    /// Approved, the child has not joined yet.
    Joining,
    Active,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct Record {
    /// The pinned device key, SubjectPublicKeyInfo DER in hex. For a machine
    /// without a key, [`lan_key`] of the name it was added with.
    pub key: String,
    pub name: String,
    pub tags: Vec<String>,
    pub ports: Vec<u16>,
    pub status: Status,
    /// The child join key minted for this approval, to revoke it if unused.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub key_id: Option<String>,
    /// Where the device last connected from.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub address: Option<IpAddr>,
    /// The local machine behind the node, which has no key of its own.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lan: Option<IpAddr>,
    /// Where that machine may connect to through this host.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub forwards: Vec<Forward>,
    /// Its hardware address, known from its first use of a forward.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub hardware: Option<String>,
}

/// What stands for the key of a machine that has none. It is no
/// SubjectPublicKeyInfo, so no device can present it. It is made from the name,
/// so the node stays the same when the machine gets another address.
pub fn lan_key(name: &str) -> Vec<u8> {
    format!("lan:{name}").into_bytes()
}

/// The directory name of a device.
pub fn device_id(spki: &[u8]) -> String {
    hex::encode(&digest(&SHA256, spki).as_ref()[..16])
}

#[cfg(test)]
#[derive(Clone)]
struct IoHook(std::sync::Arc<dyn Fn() + Send + Sync>);

#[cfg(test)]
impl std::fmt::Debug for IoHook {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("IoHook")
    }
}

#[derive(Debug, Clone)]
pub struct Store {
    devices: PathBuf,
    #[cfg(test)]
    io_hook: Option<IoHook>,
}

/// What a start found on disk.
#[derive(Debug, Default)]
pub struct Recovered {
    pub devices: Vec<Record>,
    /// Join keys of approvals that did not finish, to revoke.
    pub abandoned_keys: Vec<String>,
    /// Device directories whose record could not be read; left as they are.
    pub unreadable: Vec<String>,
}

impl Store {
    pub fn open(state_dir: &Path) -> io::Result<Self> {
        let devices = state_dir.join("devices");
        sys::create_private_dir(&devices)?;
        Ok(Self {
            devices,
            #[cfg(test)]
            io_hook: None,
        })
    }

    #[cfg(test)]
    pub(crate) fn set_io_hook(&mut self, hook: Option<std::sync::Arc<dyn Fn() + Send + Sync>>) {
        self.io_hook = hook.map(IoHook);
    }

    fn dir(&self, id: &str) -> PathBuf {
        self.devices.join(id)
    }

    /// The state directory of a device's child node.
    pub fn node_dir(&self, id: &str) -> PathBuf {
        self.dir(id).join(NODE_DIR)
    }

    /// True when the server has admitted the child of this device.
    pub fn joined(&self, id: &str) -> bool {
        self.node_dir(id).join(JOINED_FILE).is_file()
    }

    /// The name the server gave the child of this device and the short form of
    /// its node key, from the child's own state.
    pub fn registered(&self, id: &str) -> Option<(String, String)> {
        let state = latchet_core::state::load(&StateLocation::directory(self.node_dir(id)));
        let state = state.ok()??;
        Some((state.name.as_str().to_owned(), state.node_id.short()))
    }

    pub fn save(&self, id: &str, record: &Record) -> io::Result<()> {
        #[cfg(test)]
        if let Some(hook) = &self.io_hook {
            (hook.0)();
        }
        sys::create_private_dir(&self.dir(id))?;
        // The directory itself has to survive a crash, not only the file in it.
        sys::sync_parent(&self.dir(id))?;
        let bytes = serde_json::to_vec(record).map_err(io::Error::other)?;
        if bytes.len() > MAX_RECORD_FILE {
            return Err(io::Error::other("the device record is too large"));
        }
        sys::write_private(&self.dir(id).join(RECORD_FILE), &bytes)
    }

    /// Forgets the approval and keeps the child's identity, so that a child
    /// the server may already know is reused, not doubled.
    pub fn unapprove(&self, id: &str) -> io::Result<()> {
        sys::remove_file_durably(&self.dir(id).join(RECORD_FILE))
    }

    /// Deletes everything about a device, the child's key included.
    ///
    /// The rename makes the deletion one step: a crash leaves either the whole
    /// device or a directory the next start deletes.
    pub fn remove(&self, id: &str) -> io::Result<()> {
        #[cfg(test)]
        if let Some(hook) = &self.io_hook {
            (hook.0)();
        }
        let doomed = self.devices.join(format!("{id}{REMOVING_SUFFIX}"));
        sys::remove_dir(&doomed)?;
        match sys::rename_durably(&self.dir(id), &doomed) {
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(()),
            other => other?,
        }
        sys::remove_dir(&doomed)
    }

    fn load(&self, id: &str) -> io::Result<Option<Record>> {
        let Some(bytes) = sys::read_bounded(&self.dir(id).join(RECORD_FILE), MAX_RECORD_FILE)?
        else {
            return Ok(None);
        };
        let record: Record = serde_json::from_slice(&bytes).map_err(io::Error::other)?;
        let spki = hex::decode(&record.key).map_err(io::Error::other)?;
        if device_id(&spki) != id {
            return Err(io::Error::other(
                "the record is in another device's directory",
            ));
        }
        Ok(Some(record))
    }

    /// Finishes or undoes what was half done and lists the approved devices.
    pub fn recover(&self) -> io::Result<Recovered> {
        let mut found = Recovered::default();
        for entry in std::fs::read_dir(&self.devices)? {
            let entry = entry?;
            let Some(id) = entry.file_name().to_str().map(str::to_owned) else {
                continue;
            };
            if id.ends_with(REMOVING_SUFFIX) {
                sys::remove_dir(&entry.path())?;
                continue;
            }
            let mut record = match self.load(&id) {
                Ok(Some(record)) => record,
                Ok(None) => continue,
                Err(_) => {
                    found.unreadable.push(id);
                    continue;
                }
            };
            match (record.status, self.joined(&id)) {
                (Status::Active, true) => found.devices.push(record),
                (Status::Joining, true) => {
                    record.status = Status::Active;
                    self.save(&id, &record)?;
                    found.devices.push(record);
                }
                (_, false) => {
                    found.abandoned_keys.extend(record.key_id);
                    self.unapprove(&id)?;
                }
            }
        }
        found.devices.sort_by(|a, b| a.name.cmp(&b.name));
        Ok(found)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn temporary(name: &str) -> PathBuf {
        let dir = std::env::temp_dir().join(format!("mcu-store-{name}-{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&dir);
        dir
    }

    fn record(key: &[u8], name: &str, status: Status) -> Record {
        Record {
            key: hex::encode(key),
            name: name.to_owned(),
            tags: vec!["device".to_owned()],
            ports: vec![80],
            status,
            key_id: Some(format!("k-{name}")),
            address: None,
            lan: None,
            forwards: Vec::new(),
            hardware: None,
        }
    }

    /// Writes what a child node leaves: its key, and its state once admitted.
    fn child(store: &Store, id: &str, admitted: bool) {
        sys::create_private_dir(&store.node_dir(id)).unwrap();
        std::fs::write(store.node_dir(id).join("node.key"), [0; 32]).unwrap();
        if admitted {
            std::fs::write(store.node_dir(id).join(JOINED_FILE), "{}").unwrap();
        }
    }

    #[test]
    fn a_start_finishes_or_undoes_every_half_done_change() {
        let dir = temporary("recover");
        let store = Store::open(&dir).unwrap();
        let save = |key: &[u8], name: &str, status| {
            let id = device_id(key);
            store.save(&id, &record(key, name, status)).unwrap();
            id
        };
        // Died after the record, before the child had a key.
        let minted = save(b"minted", "minted", Status::Joining);
        // Died during the join.
        let joining = save(b"joining", "joining", Status::Joining);
        child(&store, &joining, false);
        // Died after the join, before the record said so.
        let joined = save(b"joined", "joined", Status::Joining);
        child(&store, &joined, true);
        let active = save(b"active", "active", Status::Active);
        child(&store, &active, true);
        // Died between the two steps of a removal.
        let removed = save(b"removed", "removed", Status::Active);
        child(&store, &removed, true);
        std::fs::rename(
            store.dir(&removed),
            store.devices.join(format!("{removed}{REMOVING_SUFFIX}")),
        )
        .unwrap();

        for round in 0..2 {
            let found = store.recover().unwrap();
            let names: Vec<_> = found.devices.iter().map(|r| r.name.as_str()).collect();
            assert_eq!(names, ["active", "joined"], "round {round}");
            assert!(found.devices.iter().all(|r| r.status == Status::Active));
            let mut keys = found.abandoned_keys;
            keys.sort();
            if round == 0 {
                assert_eq!(keys, ["k-joining", "k-minted"]);
            } else {
                assert!(keys.is_empty());
            }
        }
        // The identity of an unfinished join stays for the next approval.
        assert!(store.node_dir(&joining).join("node.key").is_file());
        assert!(store.load(&joining).unwrap().is_none());
        assert!(store.load(&minted).unwrap().is_none());
        assert_eq!(std::fs::read_dir(&store.devices).unwrap().count(), 4);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_removal_deletes_the_child_key_and_can_be_repeated() {
        let dir = temporary("remove");
        let store = Store::open(&dir).unwrap();
        let id = device_id(b"key");
        store
            .save(&id, &record(b"key", "a", Status::Active))
            .unwrap();
        child(&store, &id, true);
        store.remove(&id).unwrap();
        store.remove(&id).unwrap();
        assert_eq!(std::fs::read_dir(&store.devices).unwrap().count(), 0);
        std::fs::remove_dir_all(dir).unwrap();
    }

    #[test]
    fn a_damaged_or_misplaced_record_is_not_trusted() {
        let dir = temporary("damaged");
        let store = Store::open(&dir).unwrap();
        store
            .save("aaaa", &record(b"other key", "a", Status::Active))
            .unwrap();
        let id = device_id(b"key");
        sys::create_private_dir(&store.dir(&id)).unwrap();
        std::fs::write(store.dir(&id).join(RECORD_FILE), "{").unwrap();
        let found = store.recover().unwrap();
        assert!(found.devices.is_empty());
        assert_eq!(found.unreadable.len(), 2);
        std::fs::remove_dir_all(dir).unwrap();
    }
}
