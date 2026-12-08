// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Latchet contributors

//! Errors of the approval log formats.
//!
//! The command line maps them onto stable error codes; the messages never
//! contain key material, log entries or paths.

use thiserror::Error;

/// Why an approval log object or an export could not be validated.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
pub enum LogError {
    /// The leaves file does not start with its type prefix.
    #[error("the export's leaves file does not have the expected header")]
    LeavesHeader,
    /// An entry of the leaves file has an invalid length or the file has trailing bytes.
    #[error(
        "the export's leaves file is truncated, has a trailing byte or an invalid entry length"
    )]
    LeavesMalformed,
    /// The leaves file holds more entries than the limit allows.
    #[error("the export has more log entries than the limit allows")]
    TooManyLeaves,
    /// The export or one of its files is larger than the limit allows.
    #[error("the export is larger than the limit allows")]
    ExportTooLarge,
    /// One log entry does not decode as an approval record.
    #[error("log entry {index} is not a valid approval record")]
    LeafInvalid {
        /// Zero-based entry index.
        index: usize,
    },
    /// The checkpoint note is not a valid signed note.
    #[error("the checkpoint is not a valid signed note")]
    NoteMalformed,
    /// The checkpoint note has an invalid origin, size or root line.
    #[error("the checkpoint is not a valid tlog checkpoint")]
    CheckpointMalformed,
    /// No signature on the checkpoint matches the given key.
    #[error("the checkpoint does not carry a signature from the given log key")]
    CheckpointSignature,
    /// The checkpoint names a tree size different from the number of entries.
    #[error("the checkpoint size {checkpoint} does not match the {leaves} log entries")]
    CheckpointSize {
        /// Size written in the checkpoint.
        checkpoint: u64,
        /// Number of entries in the export.
        leaves: u64,
    },
    /// The checkpoint root does not hash from the exported entries.
    #[error("the checkpoint root does not match the exported entries")]
    CheckpointRoot,
    /// The log key argument is not a 32-byte ed25519 public key in hex.
    #[error("the log key is not 64 lowercase hexadecimal characters")]
    LogKey,
    /// A note signature is not valid.
    #[error("a note signature is not valid")]
    NoteSignature,
    /// A note signature line is not in the C2SP signed-note form.
    #[error("a note signature line is not in the signed-note form")]
    SignatureLine,
    /// The requested consistency proof range is not `0 < m < n`.
    #[error("the consistency proof range is outside `0 < m < n`")]
    ProofRange,
    /// The consistency proof does not relate the two tree heads.
    #[error("the previous checkpoint is not a prefix of the log")]
    Consistency,
}

impl LogError {
    /// The stable error code the command line reports for this failure.
    pub const fn code(&self) -> &'static str {
        match self {
            LogError::LogKey => "invalid_argument",
            LogError::Consistency => "audit_inconsistent",
            _ => "audit_log_invalid",
        }
    }
}
