// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Latchet contributors

//! C2SP transparency log checkpoints.
//!
//! A checkpoint is a signed note whose text is exactly three lines: the log
//! origin, the decimal tree size and the base64 root hash. The origin of a
//! Latchet network is `<network id>/latchet-approvals` (the suffix is defined
//! once in the protocol crate); this module stays format-generic so the C2SP
//! public test vectors parse here too. The tree itself is [crate::merkle].

use ring::signature::Ed25519KeyPair;

use crate::error::LogError;
use crate::note::{parse_note, sign_note, verify_note, Note};

/// Largest accepted origin line.
pub const MAX_ORIGIN_BYTES: usize = 255;

/// One tree head a log signed.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Checkpoint {
    /// Log origin, `<network id>/latchet-approvals`.
    pub origin: String,
    /// Number of leaves in the tree.
    pub size: u64,
    /// Merkle tree hash at that size.
    pub root: [u8; 32],
}

impl Checkpoint {
    /// The three-line note text, ending in a newline.
    pub fn text(&self) -> String {
        format!(
            "{}\n{}\n{}\n",
            self.origin,
            self.size,
            crate::note::encode_std(&self.root)
        )
    }

    /// Parses the note text of a checkpoint.
    pub fn parse_text(text: &str) -> Result<Self, LogError> {
        let mut lines = text.split('\n');
        let origin = lines.next().ok_or(LogError::CheckpointMalformed)?;
        let size = lines.next().ok_or(LogError::CheckpointMalformed)?;
        let root = lines.next().ok_or(LogError::CheckpointMalformed)?;
        if lines.next() != Some("") || lines.next().is_some() {
            // Exactly three lines and the final newline; extension lines are
            // not part of this log's checkpoint.
            return Err(LogError::CheckpointMalformed);
        }
        if origin.is_empty()
            || origin.len() > MAX_ORIGIN_BYTES
            || origin
                .chars()
                .any(|character| character.is_whitespace() || (character as u32) < 0x20)
        {
            return Err(LogError::CheckpointMalformed);
        }
        if size.is_empty() || size.len() > 20 || !size.bytes().all(|byte| byte.is_ascii_digit()) {
            return Err(LogError::CheckpointMalformed);
        }
        if size.len() > 1 && size.starts_with('0') {
            return Err(LogError::CheckpointMalformed);
        }
        let size = size
            .parse::<u64>()
            .map_err(|_| LogError::CheckpointMalformed)?;
        let root = crate::note::decode_std(root, 32)?;
        if root.len() != 32 {
            return Err(LogError::CheckpointMalformed);
        }
        let mut root_bytes = [0u8; 32];
        root_bytes.copy_from_slice(&root);
        Ok(Self {
            origin: origin.to_owned(),
            size,
            root: root_bytes,
        })
    }
}

/// Signs a checkpoint and returns the complete note bytes.
pub fn sign_checkpoint(
    key_pair: &Ed25519KeyPair,
    origin: &str,
    size: u64,
    root: &[u8; 32],
) -> Result<Vec<u8>, LogError> {
    let checkpoint = Checkpoint {
        origin: origin.to_owned(),
        size,
        root: *root,
    };
    let text = checkpoint.text();
    // Validate the origin the same way a verifier will, so the server cannot
    // write a checkpoint that its own verifier rejects.
    Checkpoint::parse_text(&text)?;
    sign_note(&text, origin, key_pair)
}

/// Parses a checkpoint note and verifies its signature under `public_key`.
///
/// The signature must carry the checkpoint's own origin as its key name, which
/// is what C2SP recommends for a log signing itself. A note signed under
/// another name, or with another key id, is rejected.
pub fn verify_checkpoint(note_bytes: &[u8], public_key: &[u8; 32]) -> Result<Checkpoint, LogError> {
    let note: Note = parse_note(note_bytes)?;
    let checkpoint = Checkpoint::parse_text(&note.text)?;
    verify_note(&note, &checkpoint.origin, public_key)?;
    Ok(checkpoint)
}
