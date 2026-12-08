// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Latchet contributors

//! The files an approval log export contains, and their verification.
//!
//! An export is two files: a leaves file (a type prefix followed by
//! length-prefixed entries, in log order) and the latest signed checkpoint. The
//! verifier needs nothing else: it re-hashes the entries, checks the checkpoint
//! signature with the log key the auditor was given, and, if a previous
//! checkpoint is supplied, checks with an RFC 6962 consistency proof that the
//! old tree is a prefix of the new one.

use crate::checkpoint::{verify_checkpoint, Checkpoint};
use crate::error::LogError;
use crate::leaf::{Leaf, MAX_LEAF_BYTES};
use crate::merkle::{
    consistency_proof, empty_root, leaf_hash, root_hash, verify_consistency, HASH_LEN,
};
use crate::note::NOTE_MAX_BYTES;

/// Type prefix of the leaves file.
pub const LEAVES_FILE_PREFIX: &[u8] = b"latchet-approval-log-leaves-1";
/// Largest accepted export file.
pub const MAX_EXPORT_BYTES: usize = 64 * 1024 * 1024;
/// Largest number of entries one export may contain.
pub const MAX_LEAVES: usize = 1_000_000;
/// Largest accepted checkpoint note.
pub const MAX_CHECKPOINT_BYTES: usize = NOTE_MAX_BYTES;

/// What one verification established.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct VerifyReport {
    /// Log origin read from the checkpoint.
    pub origin: String,
    /// Number of entries the export contains, and the checkpoint's tree size.
    pub size: u64,
    /// Root hash the entries hash to, equal to the checkpoint's root.
    pub root: [u8; HASH_LEN],
    /// The previous checkpoint, when one was supplied and checked.
    pub previous: Option<PreviousReport>,
}

/// The consistent previous tree head.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PreviousReport {
    /// Leaves the previous checkpoint covered.
    pub size: u64,
    /// Root hash of the previous checkpoint.
    pub root: [u8; HASH_LEN],
}

/// Encodes one entry as the length-prefixed record the leaves file stores.
pub fn leaf_entry(payload: &[u8]) -> Result<Vec<u8>, LogError> {
    if payload.is_empty() || payload.len() > MAX_LEAF_BYTES {
        return Err(LogError::LeavesMalformed);
    }
    let mut entry = Vec::with_capacity(4 + payload.len());
    entry.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    entry.extend_from_slice(payload);
    Ok(entry)
}

/// Encodes a whole leaves file from its entries.
pub fn encode_leaves_file(entries: &[Vec<u8>]) -> Result<Vec<u8>, LogError> {
    if entries.len() > MAX_LEAVES {
        return Err(LogError::TooManyLeaves);
    }
    let mut bytes = Vec::with_capacity(LEAVES_FILE_PREFIX.len() + entries.len() * 64);
    bytes.extend_from_slice(LEAVES_FILE_PREFIX);
    for entry in entries {
        bytes.extend_from_slice(&leaf_entry(entry)?);
    }
    if bytes.len() > MAX_EXPORT_BYTES {
        return Err(LogError::ExportTooLarge);
    }
    Ok(bytes)
}

/// Parses a leaves file into its entries, in log order.
pub fn parse_leaves_file(bytes: &[u8], max_leaves: usize) -> Result<Vec<Vec<u8>>, LogError> {
    if bytes.len() > MAX_EXPORT_BYTES {
        return Err(LogError::ExportTooLarge);
    }
    if !bytes.starts_with(LEAVES_FILE_PREFIX) {
        return Err(LogError::LeavesHeader);
    }
    let mut entries = Vec::new();
    let mut offset = LEAVES_FILE_PREFIX.len();
    while offset < bytes.len() {
        if bytes.len() - offset < 4 {
            return Err(LogError::LeavesMalformed);
        }
        let length = u32::from_be_bytes(
            bytes[offset..offset + 4]
                .try_into()
                .expect("four bytes in range"),
        ) as usize;
        offset += 4;
        if length == 0 || length > MAX_LEAF_BYTES || bytes.len() - offset < length {
            return Err(LogError::LeavesMalformed);
        }
        entries.push(bytes[offset..offset + length].to_vec());
        offset += length;
        if entries.len() > max_leaves {
            return Err(LogError::TooManyLeaves);
        }
    }
    Ok(entries)
}

/// Verifies an exported log against a log public key and an optional previous
/// checkpoint.
///
/// Offline check using only the exported files and public log key (without
/// network or control plane access). It rejects a malformed export, an entry that is not an approval record,
/// a checkpoint that was not signed by the given key, a root or size that does
/// not match the entries, and a previous checkpoint that is not a prefix of the
/// log.
pub fn verify_export(
    leaves_file: &[u8],
    checkpoint_note: &[u8],
    log_key_hex: &str,
    previous_note: Option<&[u8]>,
) -> Result<VerifyReport, LogError> {
    let public_key = parse_log_key(log_key_hex)?;
    let entries = parse_leaves_file(leaves_file, MAX_LEAVES)?;
    let mut hashes = Vec::with_capacity(entries.len());
    for (index, entry) in entries.iter().enumerate() {
        // Every kind of entry must decode: a policy apply, a cross-organization
        // approval or a cross-organization revocation. A record of an unknown
        // kind fails the export, so a log cannot silently grow a fourth kind.
        Leaf::decode_kind(entry).map_err(|_| LogError::LeafInvalid { index })?;
        hashes.push(leaf_hash(entry));
    }
    if checkpoint_note.len() > MAX_CHECKPOINT_BYTES {
        return Err(LogError::CheckpointMalformed);
    }
    let checkpoint: Checkpoint = verify_checkpoint(checkpoint_note, &public_key)?;
    let size = entries.len() as u64;
    if checkpoint.size != size {
        return Err(LogError::CheckpointSize {
            checkpoint: checkpoint.size,
            leaves: size,
        });
    }
    let root = root_hash(&hashes);
    if root != checkpoint.root {
        return Err(LogError::CheckpointRoot);
    }
    let previous = match previous_note {
        None => None,
        Some(bytes) => {
            if bytes.len() > MAX_CHECKPOINT_BYTES {
                return Err(LogError::CheckpointMalformed);
            }
            let previous_checkpoint = verify_checkpoint(bytes, &public_key)?;
            if previous_checkpoint.size > size {
                return Err(LogError::Consistency);
            }
            if previous_checkpoint.size == 0 {
                if previous_checkpoint.root != empty_root() {
                    return Err(LogError::CheckpointRoot);
                }
            } else {
                let prefix_root = root_hash(&hashes[..previous_checkpoint.size as usize]);
                if prefix_root != previous_checkpoint.root {
                    return Err(LogError::Consistency);
                }
                if previous_checkpoint.size < size {
                    let proof = consistency_proof(&hashes, previous_checkpoint.size, size)?;
                    verify_consistency(
                        previous_checkpoint.size,
                        &previous_checkpoint.root,
                        size,
                        &checkpoint.root,
                        &proof,
                    )?;
                } else if previous_checkpoint.root != checkpoint.root {
                    return Err(LogError::Consistency);
                }
            }
            Some(PreviousReport {
                size: previous_checkpoint.size,
                root: previous_checkpoint.root,
            })
        }
    };
    Ok(VerifyReport {
        origin: checkpoint.origin,
        size,
        root,
        previous,
    })
}

fn parse_log_key(text: &str) -> Result<[u8; 32], LogError> {
    if text.len() != 64 {
        return Err(LogError::LogKey);
    }
    let bytes = hex::decode(text).map_err(|_| LogError::LogKey)?;
    bytes.try_into().map_err(|_| LogError::LogKey)
}
