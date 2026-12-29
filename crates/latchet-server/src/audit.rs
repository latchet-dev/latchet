// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! The verifiable approval log of one data directory.
//!
//! Every successful policy apply appends one entry to an append-only leaves
//! file and replaces the checkpoint file with a fresh C2SP checkpoint signed by
//! a dedicated ed25519 log key. The key is generated at init, lives in the data
//! directory with mode 0600 and never leaves this process; auditors only need
//! its public half, which `admin audit key` prints.
//!
//! The leaves file is the authority and the checkpoint is its declared tree
//! head: on startup a checkpoint that is behind the leaves (a crash between the
//! two writes) is replaced, while a checkpoint that is ahead, malformed or
//! signed by another key refuses the start. That keeps the append-only property
//! checkable after a restart without inventing a second source of truth.

use std::collections::BTreeSet;
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::path::{Path, PathBuf};

use latchet_audit::{
    encode_leaves_file, leaf_entry, leaf_hash, parse_leaves_file, root_hash, sign_checkpoint,
    verify_checkpoint, Leaf, MerkleAccumulator, LEAVES_FILE_PREFIX, MAX_EXPORT_BYTES,
    MAX_LEAF_BYTES, MAX_LEAVES,
};
use latchet_core::sys::{sync_parent, write_atomic_private};
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::naming;
use ring::rand::SystemRandom;
use ring::signature::{Ed25519KeyPair, KeyPair};

/// The approval log of one data directory.
pub struct AuditLog {
    data_dir: PathBuf,
    key: Ed25519KeyPair,
    origin: String,
    /// Encoded entries, in log order.
    leaves: Vec<Vec<u8>>,
    /// Size of the leaves file. A file above [`MAX_EXPORT_BYTES`] could neither
    /// be read at the next start nor be verified.
    bytes: usize,
    /// The tree over `leaves`. An approval waits for the append, so it adds
    /// one leaf to this instead of hashing the whole history again.
    tree: MerkleAccumulator,
    /// The latest signed checkpoint note.
    checkpoint: Vec<u8>,
}

/// What `admin audit key` reports.
#[derive(Debug, Clone)]
pub struct AuditSummary {
    /// Public half of the log key, 64 lowercase hex characters.
    pub key: String,
    /// Checkpoint origin, `<network id>/latchet-approvals`.
    pub origin: String,
    /// Number of entries the log holds.
    pub leaves: u64,
    /// Root hash of the log, 64 lowercase hex characters.
    pub root: String,
}

/// What `admin audit export` wrote.
#[derive(Debug, Clone)]
pub struct ExportReport {
    /// Directory the export was written to.
    pub out: PathBuf,
    /// Number of entries exported.
    pub leaves: u64,
    /// Root hash of the exported log, 64 lowercase hex characters.
    pub root: String,
    /// SHA-256 of the checkpoint file, 64 lowercase hex characters.
    pub checkpoint_sha256: String,
}

impl AuditLog {
    /// Creates the log of a new network: a fresh key and an empty checkpoint.
    pub fn create(data_dir: &Path, network_id: &str) -> Result<Self, ErrorObject> {
        let key = generate_and_store_key(data_dir)?;
        let mut log = Self {
            data_dir: data_dir.to_path_buf(),
            key,
            origin: origin_of(network_id),
            leaves: Vec::new(),
            bytes: LEAVES_FILE_PREFIX.len(),
            tree: MerkleAccumulator::new(),
            checkpoint: Vec::new(),
        };
        let leaves_path = data_dir.join(naming::AUDIT_LEAVES_FILE);
        write_atomic_private(&leaves_path, LEAVES_FILE_PREFIX).map_err(|error| {
            io_error(format!(
                "The approval log file could not be created: {error}."
            ))
        })?;
        log.write_checkpoint()?;
        Ok(log)
    }

    /// Loads the log of an existing data directory.
    ///
    /// A data directory from a version that had no approval log gets one now,
    /// empty; its history starts with the next apply. A directory whose leaves
    /// file is malformed, or whose checkpoint is ahead of the leaves or signed
    /// by another key, refuses to start.
    pub fn open(data_dir: &Path, network_id: &str) -> Result<Self, ErrorObject> {
        let key_path = data_dir.join(naming::AUDIT_KEY_FILE);
        let leaves_path = data_dir.join(naming::AUDIT_LEAVES_FILE);
        let checkpoint_path = data_dir.join(naming::AUDIT_CHECKPOINT_FILE);
        let key = if key_path.exists() {
            load_key(&key_path)?
        } else {
            if leaves_path.exists() || checkpoint_path.exists() {
                return Err(corrupt(
                    "The approval log files exist without their signing key.",
                ));
            }
            generate_and_store_key(data_dir)?
        };
        let leaves = if leaves_path.exists() {
            let bytes = fs::read(&leaves_path).map_err(|error| {
                io_error(format!("The approval log file could not be read: {error}."))
            })?;
            let entries = parse_leaves_file(&bytes, MAX_LEAVES)
                .map_err(|error| corrupt(&format!("The approval log is not readable: {error}.")))?;
            for (index, entry) in entries.iter().enumerate() {
                Leaf::decode_kind(entry).map_err(|error| {
                    corrupt(&format!(
                        "Approval log entry {index} is not a valid record: {error}."
                    ))
                })?;
            }
            entries
        } else {
            // An empty file would stop the next start.
            write_atomic_private(&leaves_path, LEAVES_FILE_PREFIX).map_err(|error| {
                io_error(format!(
                    "The approval log file could not be created: {error}."
                ))
            })?;
            Vec::new()
        };
        // The tree is rebuilt from the raw entries on every start, so the head
        // checked below is the one the entries on disk produce.
        let mut tree = MerkleAccumulator::new();
        for entry in &leaves {
            tree.push(leaf_hash(entry));
        }
        let mut log = Self {
            data_dir: data_dir.to_path_buf(),
            key,
            origin: origin_of(network_id),
            bytes: LEAVES_FILE_PREFIX.len()
                + leaves.iter().map(|leaf| 4 + leaf.len()).sum::<usize>(),
            leaves,
            tree,
            checkpoint: Vec::new(),
        };
        let public_key = public_key_bytes(&log.key);
        let recomputed_root = log.root();
        let checkpoint_ok = if checkpoint_path.exists() {
            let bytes = fs::read(&checkpoint_path).map_err(|error| {
                io_error(format!(
                    "The approval log checkpoint could not be read: {error}."
                ))
            })?;
            match verify_checkpoint(&bytes, &public_key) {
                Ok(checkpoint) => {
                    if checkpoint.size > log.leaves.len() as u64 {
                        return Err(corrupt(
                            "The approval log checkpoint is ahead of the log entries.",
                        ));
                    }
                    // The checkpoint must be the head of a real prefix of the
                    // leaves. A checkpoint that is merely behind is the crash
                    // between the leaf append and the checkpoint write; a
                    // checkpoint whose root is not the root of its prefix means
                    // the entries were edited behind the log's back.
                    let prefix_root = if checkpoint.size == log.leaves.len() as u64 {
                        recomputed_root
                    } else {
                        log.root_of_prefix(checkpoint.size as usize)
                    };
                    if checkpoint.root != prefix_root {
                        return Err(corrupt(
                            "The approval log entries do not hash to the checkpoint.",
                        ));
                    }
                    checkpoint.size == log.leaves.len() as u64 && checkpoint.root == recomputed_root
                }
                Err(error) => {
                    return Err(corrupt(&format!(
                        "The approval log checkpoint does not verify: {error}."
                    )))
                }
            }
        } else {
            false
        };
        // A missing or stale checkpoint is a crash between the two writes (or a
        // data directory from before the log existed): the leaves are the
        // authority, so write the checkpoint for them now.
        if checkpoint_ok {
            log.checkpoint = fs::read(&checkpoint_path).map_err(|error| {
                io_error(format!(
                    "The approval log checkpoint could not be read: {error}."
                ))
            })?;
        } else {
            log.write_checkpoint()?;
        }
        Ok(log)
    }

    /// Refuses a change unless the log can take `entries` more of any kind.
    pub(crate) fn check_room(&self, entries: usize) -> Result<(), ErrorObject> {
        self.check_fits(entries, entries * (4 + MAX_LEAF_BYTES))
    }

    /// Refuses a persistent child unless the log, with `entries` more, stays
    /// within half of its limits. Children join without an administrator, so
    /// the other half is kept for administrators.
    pub(crate) fn check_child_room(&self, entries: usize) -> Result<(), ErrorObject> {
        if self.leaves.len() + entries > MAX_LEAVES / 2
            || self.bytes + entries * (4 + MAX_LEAF_BYTES) > MAX_EXPORT_BYTES / 2
        {
            return Err(ErrorObject::new(
                ErrorCode::ResourceLimit,
                "The approval log has no room for another persistent child.",
            )
            .with_hint(
                "An administrator has to start a new approval log on the server host, as the server documentation describes.",
            ));
        }
        Ok(())
    }

    fn check_fits(&self, entries: usize, bytes: usize) -> Result<(), ErrorObject> {
        if self.leaves.len() + entries > MAX_LEAVES || self.bytes + bytes > MAX_EXPORT_BYTES {
            return Err(
                ErrorObject::new(ErrorCode::ResourceLimit, "The approval log is full.").with_hint(
                    "Nodes can still be removed. On the server host, start a new approval log as the server documentation describes.",
                ),
            );
        }
        Ok(())
    }

    /// Makes the log behave as if only `room` bytes were left in its file.
    #[cfg(test)]
    pub(crate) fn leave_room(&mut self, room: usize) {
        self.bytes = MAX_EXPORT_BYTES - room;
    }

    pub(crate) fn reconcile_policy(
        &mut self,
        version: u64,
        digest: &str,
        signed_digest: Option<&str>,
        committed: Option<&latchet_audit::Leaf>,
    ) -> Result<(), ErrorObject> {
        let latest = self
            .leaves
            .iter()
            .rev()
            .find_map(|bytes| match Leaf::decode_kind(bytes) {
                Ok(latchet_audit::LeafKind::Policy(leaf)) => Some(leaf),
                _ => None,
            });
        if let Some(leaf) = committed {
            if leaf.policy_version != version
                || hex::encode(leaf.policy_sha256) != signed_digest.unwrap_or(digest)
            {
                return Err(corrupt(
                    "The stored approval does not match the active policy.",
                ));
            }
            if latest.as_ref() == Some(leaf) {
                if self.checkpoint.is_empty() {
                    self.write_checkpoint()?;
                }
                return Ok(());
            }
            if latest.as_ref().is_some_and(|last| {
                if signed_digest.is_some() {
                    last.policy_version >= version
                } else {
                    last.policy_version.checked_add(1) != Some(version)
                }
            }) {
                return Err(corrupt(
                    "The approval log does not match the active policy.",
                ));
            }
            // An entry ahead of the state would keep the server from starting.
            self.flush_directory()?;
            return self.append(leaf);
        }
        if latest.is_some_and(|last| {
            let logged_digest = hex::encode(last.policy_sha256);
            last.policy_version != version
                || (logged_digest != digest && signed_digest != Some(logged_digest.as_str()))
        }) {
            return Err(corrupt(
                "The approval log does not match the active policy.",
            ));
        }
        if self.checkpoint.is_empty() {
            self.write_checkpoint()?;
        }
        Ok(())
    }

    /// Appends a policy approval and publishes the new tree head.
    pub fn append(&mut self, leaf: &Leaf) -> Result<(), ErrorObject> {
        self.append_batch(vec![leaf.encode()])
    }

    /// Appends the entries of `leaves` that the log does not hold yet, as one
    /// batch.
    ///
    /// The state file names them first, so after a crash or a failed write the
    /// next call finds out here which of them were written.
    pub(crate) fn append_missing(&mut self, leaves: &[Vec<u8>]) -> Result<(), ErrorObject> {
        let mut missing: BTreeSet<&Vec<u8>> = leaves.iter().collect();
        for entry in self.leaves.iter().rev() {
            if missing.is_empty() {
                break;
            }
            missing.remove(entry);
        }
        if missing.is_empty() {
            return Ok(());
        }
        let batch = leaves
            .iter()
            .filter(|leaf| missing.contains(leaf))
            .cloned()
            .collect();
        self.flush_directory()?;
        self.append_batch(batch)
    }

    /// Flushes the state file's replacement before an entry that depends on it.
    ///
    /// The state file may have been replaced without its directory being
    /// flushed, and a crash could then bring the old one back.
    fn flush_directory(&self) -> Result<(), ErrorObject> {
        sync_parent(&self.data_dir.join(naming::AUDIT_LEAVES_FILE))
            .map_err(|error| io_error(format!("The data directory could not be flushed: {error}.")))
    }

    fn append_batch(&mut self, batch: Vec<Vec<u8>>) -> Result<(), ErrorObject> {
        let added = batch.iter().map(|leaf| 4 + leaf.len()).sum::<usize>();
        self.check_fits(batch.len(), added)?;
        let before = self.leaves.len();
        self.leaves.extend(batch);
        if let Err(error) = self.write_leaves() {
            self.leaves.truncate(before);
            return Err(error);
        }
        self.bytes += added;
        for leaf in &self.leaves[before..] {
            self.tree.push(leaf_hash(leaf));
        }
        self.checkpoint.clear();
        self.write_checkpoint()
    }

    // Atomic replacement lets restart see either the whole batch or none of
    // it, so what the state file recorded can be replayed after either outcome.
    fn write_leaves(&self) -> Result<(), ErrorObject> {
        let leaves = encode_leaves_file(&self.leaves).map_err(|error| {
            internal(&format!("The approval log could not be encoded: {error}."))
        })?;
        write_atomic_private(&self.data_dir.join(naming::AUDIT_LEAVES_FILE), &leaves)
            .map_err(|error| io_error(format!("The approval log could not be written: {error}.")))
    }

    /// Appends one cross-organization approval entry.
    pub fn append_cross_org_approval(
        &mut self,
        leaf: &latchet_audit::CrossOrgApprovalLeaf,
    ) -> Result<(), ErrorObject> {
        self.append_raw(leaf.encode())
    }

    /// Appends one cross-organization revocation entry.
    pub fn append_cross_org_revocation(
        &mut self,
        leaf: &latchet_audit::CrossOrgRevocationLeaf,
    ) -> Result<(), ErrorObject> {
        self.append_raw(leaf.encode())
    }

    /// Appends one node tags entry.
    pub fn append_node_tags(
        &mut self,
        leaf: &latchet_audit::NodeTagsLeaf,
    ) -> Result<(), ErrorObject> {
        self.append_raw(leaf.encode())
    }

    /// The encoded entries in log order, for read-only listing.
    pub fn encoded_leaves(&self) -> &[Vec<u8>] {
        &self.leaves
    }

    /// Appends one entry that the state file does not record.
    fn append_raw(&mut self, payload: Vec<u8>) -> Result<(), ErrorObject> {
        self.check_fits(1, 4 + payload.len())?;
        let entry = leaf_entry(&payload).map_err(|error| {
            internal(&format!("The approval log entry is not usable: {error}."))
        })?;
        let path = self.data_dir.join(naming::AUDIT_LEAVES_FILE);
        let mut file = OpenOptions::new()
            .append(true)
            .open(&path)
            .map_err(|error| {
                io_error(format!(
                    "The approval log file could not be opened: {error}."
                ))
            })?;
        let length_before = file
            .metadata()
            .map_err(|error| io_error(format!("The approval log file is not readable: {error}.")))?
            .len();
        if let Err(error) = file.write_all(&entry) {
            // A short write would leave a truncated entry that makes the whole
            // log unreadable on the next start; roll the file back instead.
            let _ = file.set_len(length_before);
            return Err(io_error(format!(
                "The approval log entry could not be written: {error}."
            )));
        }
        // The log is audit evidence: flush it before the checkpoint that
        // covers it is published.
        if let Err(error) = file.sync_data() {
            let _ = file.set_len(length_before);
            return Err(io_error(format!(
                "The approval log entry could not be flushed: {error}."
            )));
        }
        self.bytes += entry.len();
        self.tree.push(leaf_hash(&payload));
        self.leaves.push(payload);
        self.checkpoint.clear();
        self.write_checkpoint()
    }

    /// Writes the export of the whole log to `out`.
    pub fn export(&self, out: &Path) -> Result<ExportReport, ErrorObject> {
        fs::create_dir_all(out).map_err(|error| {
            io_error(format!(
                "The export directory could not be created: {error}."
            ))
        })?;
        let leaves = encode_leaves_file(&self.leaves).map_err(|error| {
            internal(&format!("The approval log could not be encoded: {error}."))
        })?;
        let leaves_path = out.join(naming::AUDIT_EXPORT_LEAVES_FILE);
        let checkpoint_path = out.join(naming::AUDIT_EXPORT_CHECKPOINT_FILE);
        write_atomic_private(&leaves_path, &leaves).map_err(|error| {
            io_error(format!(
                "The exported leaves file could not be written: {error}."
            ))
        })?;
        write_atomic_private(&checkpoint_path, &self.checkpoint).map_err(|error| {
            io_error(format!(
                "The exported checkpoint could not be written: {error}."
            ))
        })?;
        Ok(ExportReport {
            out: out.to_path_buf(),
            leaves: self.leaves.len() as u64,
            root: hex::encode(self.root()),
            checkpoint_sha256: crate::state::sha256_hex(&self.checkpoint),
        })
    }

    /// What `admin audit key` reports.
    pub fn summary(&self) -> AuditSummary {
        AuditSummary {
            key: hex::encode(public_key_bytes(&self.key)),
            origin: self.origin.clone(),
            leaves: self.leaves.len() as u64,
            root: hex::encode(self.root()),
        }
    }

    fn root(&self) -> [u8; 32] {
        self.tree.root()
    }

    /// Only the startup check needs the root of an older head; it hashes the
    /// prefix once.
    fn root_of_prefix(&self, count: usize) -> [u8; 32] {
        let hashes: Vec<[u8; 32]> = self.leaves[..count]
            .iter()
            .map(|entry| leaf_hash(entry))
            .collect();
        root_hash(&hashes)
    }

    fn write_checkpoint(&mut self) -> Result<(), ErrorObject> {
        let note = sign_checkpoint(
            &self.key,
            &self.origin,
            self.leaves.len() as u64,
            &self.root(),
        )
        .map_err(|error| internal(&format!("The checkpoint could not be signed: {error}.")))?;
        write_atomic_private(&self.data_dir.join(naming::AUDIT_CHECKPOINT_FILE), &note).map_err(
            |error| {
                io_error(format!(
                    "The approval log checkpoint could not be written: {error}."
                ))
            },
        )?;
        self.checkpoint = note;
        Ok(())
    }
}

fn origin_of(network_id: &str) -> String {
    format!("{network_id}{}", naming::AUDIT_ORIGIN_SUFFIX)
}

/// Generates the log key, writes its PKCS#8 document to the data directory and
/// returns the loaded pair.
///
/// ring can generate a PKCS#8 document but cannot export the seed of a key pair
/// it loaded, so generation and the write happen together and the file is
/// written with mode 0600 by [`write_atomic_private`].
fn generate_and_store_key(data_dir: &Path) -> Result<Ed25519KeyPair, ErrorObject> {
    let rng = SystemRandom::new();
    let document = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng)
        .map_err(|_| internal("The approval log key could not be generated."))?;
    let key = ring::signature::Ed25519KeyPair::from_pkcs8(document.as_ref())
        .map_err(|_| internal("The approval log key could not be parsed after generation."))?;
    write_atomic_private(&data_dir.join(naming::AUDIT_KEY_FILE), document.as_ref()).map_err(
        |error| {
            io_error(format!(
                "The approval log key could not be written: {error}."
            ))
        },
    )?;
    Ok(key)
}

fn load_key(path: &Path) -> Result<Ed25519KeyPair, ErrorObject> {
    let document = fs::read(path)
        .map_err(|error| io_error(format!("The approval log key could not be read: {error}.")))?;
    ring::signature::Ed25519KeyPair::from_pkcs8(&document)
        .map_err(|_| corrupt("The approval log key file is not a PKCS#8 ed25519 document."))
}

fn public_key_bytes(key: &Ed25519KeyPair) -> [u8; 32] {
    let mut bytes = [0u8; 32];
    bytes.copy_from_slice(key.public_key().as_ref());
    bytes
}

fn corrupt(message: &str) -> ErrorObject {
    ErrorObject::new(ErrorCode::StateCorrupt, message.to_owned())
}

fn internal(message: &str) -> ErrorObject {
    ErrorObject::new(ErrorCode::Internal, message.to_owned())
}

fn io_error(message: String) -> ErrorObject {
    ErrorObject::new(ErrorCode::IoError, message)
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::os::unix::fs::PermissionsExt;
    use std::path::PathBuf;
    use std::sync::Arc;

    use crate::state::{unix_now, InitOptions, Server};
    use latchet_audit::{parse_leaves_file, verify_checkpoint, verify_export};

    fn test_directory(name: &str) -> PathBuf {
        let directory = std::env::temp_dir().join(format!(
            "latchet-audit-{name}-{}-{}",
            std::process::id(),
            unix_now()
        ));
        let _ = std::fs::remove_dir_all(&directory);
        directory
    }

    fn initialized(name: &str) -> (PathBuf, Arc<Server>, String) {
        let directory = test_directory(name);
        let options = InitOptions::new(
            directory.clone(),
            "127.0.0.1:7300".to_owned(),
            "127.0.0.1".to_owned(),
        );
        let report = Server::init(&options).expect("init");
        let server = Server::open(&directory).expect("open");
        (directory, server, report.network_id.to_text())
    }

    fn propose_and_apply(server: &Server, operator_uid: u32) -> crate::state::ProposalSummary {
        let (document, _) = server.policy_show();
        let bytes = serde_json::to_vec(&document).expect("encode policy");
        let proposal = server.propose(&bytes).expect("propose");
        server
            .apply_proposal(
                proposal.id,
                &proposal.policy_sha256,
                unix_now(),
                operator_uid,
            )
            .expect("apply")
    }

    #[test]
    fn init_creates_a_key_and_an_empty_verifiable_log() {
        let (directory, server, network_id) = initialized("init");
        let summary = server.audit_summary();
        assert_eq!(summary.key.len(), 64);
        assert_eq!(
            summary.origin,
            format!("{network_id}{}", naming::AUDIT_ORIGIN_SUFFIX)
        );
        assert_eq!(summary.leaves, 0);
        let key_path = directory.join(naming::AUDIT_KEY_FILE);
        let mode = std::fs::metadata(&key_path)
            .expect("key metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "the log key must be owner-only");
        // The empty checkpoint verifies and hashes the empty tree.
        let public_key: [u8; 32] = {
            let mut bytes = [0u8; 32];
            hex::decode_to_slice(&summary.key, &mut bytes).expect("key hex");
            bytes
        };
        let checkpoint =
            std::fs::read(directory.join(naming::AUDIT_CHECKPOINT_FILE)).expect("checkpoint");
        let parsed = verify_checkpoint(&checkpoint, &public_key).expect("checkpoint verifies");
        assert_eq!(parsed.size, 0);
        assert_eq!(parsed.root, latchet_audit::empty_root());
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn an_apply_appends_one_verifiable_entry() {
        let (directory, server, _) = initialized("apply");
        let summary = propose_and_apply(&server, 4321);
        let audit = server.audit_summary();
        assert_eq!(audit.leaves, 1);
        let out = test_directory("apply-export");
        let exported = server.audit_export(&out).expect("export");
        assert_eq!(exported.leaves, 1);
        let leaves = std::fs::read(out.join(naming::AUDIT_EXPORT_LEAVES_FILE)).expect("leaves");
        let checkpoint =
            std::fs::read(out.join(naming::AUDIT_EXPORT_CHECKPOINT_FILE)).expect("checkpoint");
        let report = verify_export(&leaves, &checkpoint, &audit.key, None).expect("verify");
        assert_eq!(report.size, 1);
        let entries = parse_leaves_file(&leaves, 16).expect("entries");
        let leaf = Leaf::decode(&entries[0]).expect("leaf");
        assert_eq!(leaf.policy_version, 2, "init is version 1, the apply is 2");
        assert_eq!(leaf.proposal_id, summary.id);
        assert_eq!(leaf.operator_uid, 4321);
        let mut digest = [0u8; 32];
        hex::decode_to_slice(&summary.policy_sha256, &mut digest).expect("digest");
        assert_eq!(leaf.policy_sha256, digest);
        let _ = std::fs::remove_dir_all(&directory);
        let _ = std::fs::remove_dir_all(&out);
    }

    #[test]
    fn a_restart_continues_the_log_and_stays_consistent() {
        let (directory, server, _) = initialized("restart");
        propose_and_apply(&server, 1);
        let first = test_directory("restart-first");
        server.audit_export(&first).expect("first export");
        let first_checkpoint = std::fs::read(first.join(naming::AUDIT_EXPORT_CHECKPOINT_FILE))
            .expect("first checkpoint");
        drop(server);
        let reopened = Server::open(&directory).expect("reopen");
        assert_eq!(reopened.audit_summary().leaves, 1);
        propose_and_apply(&reopened, 2);
        assert_eq!(reopened.audit_summary().leaves, 2);
        let second = test_directory("restart-second");
        let exported = reopened.audit_export(&second).expect("second export");
        assert_eq!(exported.leaves, 2);
        let leaves = std::fs::read(second.join(naming::AUDIT_EXPORT_LEAVES_FILE)).expect("leaves");
        let checkpoint =
            std::fs::read(second.join(naming::AUDIT_EXPORT_CHECKPOINT_FILE)).expect("checkpoint");
        let report = verify_export(
            &leaves,
            &checkpoint,
            &reopened.audit_summary().key,
            Some(&first_checkpoint),
        )
        .expect("consistent with the first export");
        assert_eq!(report.previous.expect("previous").size, 1);
        let entries = parse_leaves_file(&leaves, 16).expect("entries");
        let second_leaf = Leaf::decode(&entries[1]).expect("leaf");
        assert_eq!(second_leaf.policy_version, 3);
        assert_eq!(second_leaf.operator_uid, 2);
        let _ = std::fs::remove_dir_all(&directory);
        let _ = std::fs::remove_dir_all(&first);
        let _ = std::fs::remove_dir_all(&second);
    }

    #[test]
    fn a_tampered_leaves_file_refuses_to_start() {
        let (directory, server, _) = initialized("tampered");
        propose_and_apply(&server, 1);
        drop(server);
        // Flip the last byte of the last entry: still decodable, but no longer
        // hashing to the signed checkpoint.
        let path = directory.join(naming::AUDIT_LEAVES_FILE);
        let mut bytes = std::fs::read(&path).expect("leaves");
        let last = bytes.len() - 1;
        bytes[last] ^= 1;
        std::fs::write(&path, &bytes).expect("tampered leaves");
        let error = match Server::open(&directory) {
            Ok(_) => panic!("a tampered log must not start"),
            Err(error) => error,
        };
        assert!(matches!(error, crate::state::StartupError::Corrupt(_)));
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_missing_key_with_existing_entries_refuses_to_start() {
        let (directory, server, _) = initialized("missing-key");
        propose_and_apply(&server, 1);
        drop(server);
        std::fs::remove_file(directory.join(naming::AUDIT_KEY_FILE)).expect("remove key");
        let error = match Server::open(&directory) {
            Ok(_) => panic!("a log without its key must not start"),
            Err(error) => error,
        };
        assert!(matches!(error, crate::state::StartupError::Corrupt(_)));
        let _ = std::fs::remove_dir_all(&directory);
    }
}
