// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Latchet contributors
//
//! The verifiable approval log: data formats shared by the control plane and
//! the offline verifier.
//!
//! A log entry records that one policy document took effect. Entries are
//! hashed into an RFC 6962 Merkle tree (SHA-256, `0x00` leaf prefix, `0x01`
//! internal node prefix) and the tree head is published as a C2SP
//! `tlog-checkpoint` note signed with C2SP `signed-note` and ed25519. This
//! crate owns only those formats: it does no I/O, reads no clock and holds no
//! state, so the control plane that writes the log and the Apache command line
//! tool that verifies an exported copy share one implementation of the bytes
//! that make the log verifiable.
//!
//! The formats are documented in `docs/spec/approvals.md`; the auditor-facing
//! instructions are in `docs/audit.md`.

#![forbid(unsafe_code)]

mod checkpoint;
mod error;
mod export;
mod leaf;
mod merkle;
mod note;

pub use checkpoint::{sign_checkpoint, verify_checkpoint, Checkpoint};
pub use error::LogError;
pub use export::{
    encode_leaves_file, leaf_entry, parse_leaves_file, verify_export, VerifyReport,
    LEAVES_FILE_PREFIX, MAX_CHECKPOINT_BYTES, MAX_EXPORT_BYTES, MAX_LEAVES,
};
pub use leaf::{
    ChildEvent, CrossOrgApprovalLeaf, CrossOrgRevocationLeaf, Leaf, LeafKind, NodeTagsLeaf,
    PersistentChildLeaf, Role, CROSS_ORG_APPROVAL_TYPE_PREFIX, CROSS_ORG_REVOCATION_TYPE_PREFIX,
    LEAF_TYPE_PREFIX, MAX_LEAF_BYTES, NODE_OPERATOR_UID, NODE_TAGS_TYPE_PREFIX,
    PERSISTENT_CHILD_TYPE_PREFIX,
};
pub use merkle::{
    consistency_proof, empty_root, leaf_hash, node_hash, root_hash, verify_consistency,
    MerkleAccumulator,
};
pub use note::{
    key_id, parse_note, sign_note, verify_note, Note, NoteSignature, NOTE_MAX_BYTES,
    SIGNATURE_TYPE_ED25519,
};
