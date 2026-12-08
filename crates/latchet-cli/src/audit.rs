// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Latchet contributors

//! Offline verification of an exported approval log.
//!
//! Offline verifier without network, control plane, or private key access: it takes
//! the directory `admin audit export` wrote, the log key that
//! `admin audit key` printed, and optionally an older checkpoint, and checks
//! that the entries hash to the signed tree head and that the older head is a
//! prefix of this one. The formats live in `latchet-audit`; this module only
//! reads files and turns failures into the command's error objects.

use std::fs;
use std::path::Path;

use latchet_audit::{verify_export, LogError, VerifyReport};
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::naming;

/// Verifies one exported approval log directory.
///
/// `previous` is the path of a checkpoint file from an earlier export; when it
/// is given, the append-only property between the two tree heads is checked with
/// an RFC 6962 consistency proof.
pub fn verify(
    directory: &Path,
    log_key: &str,
    previous: Option<&Path>,
) -> Result<VerifyReport, ErrorObject> {
    let leaves_path = directory.join(naming::AUDIT_EXPORT_LEAVES_FILE);
    let checkpoint_path = directory.join(naming::AUDIT_EXPORT_CHECKPOINT_FILE);
    let leaves = read(&leaves_path, "leaves file")?;
    let checkpoint = read(&checkpoint_path, "checkpoint")?;
    let previous_bytes = match previous {
        Some(path) => Some(read(path, "previous checkpoint")?),
        None => None,
    };
    let report = verify_export(&leaves, &checkpoint, log_key, previous_bytes.as_deref())
        .map_err(error_object)?;
    // The log belongs to one network; its origin is how an auditor tells two
    // Latchet logs apart before trusting either signature.
    if !report.origin.ends_with(naming::AUDIT_ORIGIN_SUFFIX) {
        return Err(ErrorObject::new(
            ErrorCode::AuditLogInvalid,
            format!(
                "The checkpoint origin {:?} is not an approval log origin.",
                report.origin
            ),
        )
        .with_hint(format!(
            "Verify an export of a Latchet approval log; the origin ends with {}.",
            naming::AUDIT_ORIGIN_SUFFIX
        )));
    }
    Ok(report)
}

fn read(path: &Path, what: &str) -> Result<Vec<u8>, ErrorObject> {
    fs::read(path).map_err(|error| {
        if error.kind() == std::io::ErrorKind::NotFound {
            ErrorObject::new(
                ErrorCode::NotFound,
                format!("The {what} is missing: {}.", path.display()),
            )
            .with_hint("Run latchet-server admin audit export --out DIR and verify that directory.")
        } else {
            ErrorObject::new(
                ErrorCode::IoError,
                format!("The {what} could not be read: {error}."),
            )
        }
    })
}

fn error_object(error: LogError) -> ErrorObject {
    let code = match error {
        LogError::Consistency => ErrorCode::AuditInconsistent,
        LogError::LogKey => ErrorCode::InvalidArgument,
        _ => ErrorCode::AuditLogInvalid,
    };
    ErrorObject::new(code, format!("The approval log did not verify: {error}."))
}

#[cfg(test)]
mod tests {
    use super::*;
    use latchet_audit::{encode_leaves_file, leaf_hash, root_hash, sign_checkpoint, Leaf};
    use ring::signature::{Ed25519KeyPair, KeyPair};

    const ORIGIN: &str = "u7Ql2mYb9Xe4Tz1pRc3aBw/latchet-approvals";

    fn key() -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[3u8; 32]).expect("seed")
    }

    fn key_hex() -> String {
        key()
            .public_key()
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect()
    }

    fn leaf(index: u64) -> Leaf {
        Leaf {
            policy_version: index + 1,
            policy_sha256: [index as u8; 32],
            proposal_id: index + 10,
            applied_at: 1_760_000_000 + index,
            operator_uid: 0,
        }
    }

    fn export(directory: &Path, count: u64, offset: u64) -> (Vec<u8>, Vec<u8>) {
        std::fs::create_dir_all(directory).expect("directory");
        let entries: Vec<Vec<u8>> = (0..count)
            .map(|index| leaf(index + offset).encode())
            .collect();
        let hashes: Vec<[u8; 32]> = entries.iter().map(|entry| leaf_hash(entry)).collect();
        let leaves = encode_leaves_file(&entries).expect("leaves");
        let checkpoint =
            sign_checkpoint(&key(), ORIGIN, count, &root_hash(&hashes)).expect("checkpoint");
        std::fs::write(directory.join(naming::AUDIT_EXPORT_LEAVES_FILE), &leaves).expect("write");
        std::fs::write(
            directory.join(naming::AUDIT_EXPORT_CHECKPOINT_FILE),
            &checkpoint,
        )
        .expect("write");
        (leaves, checkpoint)
    }

    fn temporary(name: &str) -> std::path::PathBuf {
        let path = std::env::temp_dir().join(format!(
            "latchet-audit-cli-{name}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .expect("clock")
                .as_nanos()
        ));
        let _ = std::fs::remove_dir_all(&path);
        path
    }

    #[test]
    fn a_valid_export_verifies() {
        let directory = temporary("valid");
        export(&directory, 3, 0);
        let report = verify(&directory, &key_hex(), None).expect("verify");
        assert_eq!(report.origin, ORIGIN);
        assert_eq!(report.size, 3);
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_tampered_entry_fails() {
        let directory = temporary("tampered");
        let (leaves, _) = export(&directory, 3, 0);
        let mut tampered = leaves;
        let last = tampered.len() - 1;
        tampered[last] ^= 1;
        std::fs::write(directory.join(naming::AUDIT_EXPORT_LEAVES_FILE), &tampered).expect("write");
        let error = verify(&directory, &key_hex(), None).expect_err("tampered");
        assert_eq!(error.code, ErrorCode::AuditLogInvalid);
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_wrong_key_fails() {
        let directory = temporary("wrong-key");
        export(&directory, 2, 0);
        let other = Ed25519KeyPair::from_seed_unchecked(&[44u8; 32]).expect("seed");
        let other_hex: String = other
            .public_key()
            .as_ref()
            .iter()
            .map(|byte| format!("{byte:02x}"))
            .collect();
        let error = verify(&directory, &other_hex, None).expect_err("wrong key");
        assert_eq!(error.code, ErrorCode::AuditLogInvalid);
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_foreign_origin_fails() {
        let directory = temporary("origin");
        export(&directory, 1, 0);
        // A checkpoint for another system's log: same key, wrong origin shape.
        let entries = [leaf(0).encode()];
        let hashes: Vec<[u8; 32]> = entries.iter().map(|entry| leaf_hash(entry)).collect();
        let checkpoint = sign_checkpoint(
            &key(),
            "example.com/behind-the-sofa",
            1,
            &root_hash(&hashes),
        )
        .expect("checkpoint");
        std::fs::write(
            directory.join(naming::AUDIT_EXPORT_CHECKPOINT_FILE),
            &checkpoint,
        )
        .expect("write");
        let error = verify(&directory, &key_hex(), None).expect_err("origin");
        assert_eq!(error.code, ErrorCode::AuditLogInvalid);
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_previous_checkpoint_is_checked_for_consistency() {
        let directory = temporary("previous");
        let (_, checkpoint) = export(&directory, 2, 0);
        let previous_path = directory.join("previous.txt");
        std::fs::write(&previous_path, &checkpoint).expect("write");
        // The log then grew to four entries; the old checkpoint is a prefix.
        let (_, _) = export(&directory, 4, 0);
        let report = verify(&directory, &key_hex(), Some(&previous_path)).expect("consistent");
        let previous = report.previous.expect("previous report");
        assert_eq!(previous.size, 2);
        let _ = std::fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_previous_checkpoint_from_another_log_fails() {
        let directory = temporary("foreign-previous");
        export(&directory, 4, 0);
        let foreign = temporary("foreign-log");
        let (_, foreign_checkpoint) = export(&foreign, 2, 100);
        let previous_path = directory.join("previous.txt");
        std::fs::write(&previous_path, &foreign_checkpoint).expect("write");
        let error = verify(&directory, &key_hex(), Some(&previous_path)).expect_err("inconsistent");
        assert_eq!(error.code, ErrorCode::AuditInconsistent);
        let _ = std::fs::remove_dir_all(&directory);
        let _ = std::fs::remove_dir_all(&foreign);
    }
}
