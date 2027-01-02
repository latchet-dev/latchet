// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! Self-contained backups of one server data directory.
//!
//! A backup is one JSON document holding the data directory's private files, so
//! restoring it recreates the same network identity, the same approval log and
//! the same network lock material without a second copy of the directory. It is
//! written by the running server over the local admin socket, under the state
//! lock that every persistence write takes, so the file bytes in it are the ones
//! a restart would read rather than a mix of two writes.
//!
//! A bundle contains the server's ed25519 private key, so the file is exactly as
//! sensitive as the key itself: it is written 0600 and the restore checks the
//! approval log checkpoint signature before it writes anything. It is never
//! encrypted, because the only key available to encrypt it with is the one
//! inside it.

use std::collections::BTreeSet;
use std::fs::{self, File, OpenOptions};
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use latchet_core::sys::write_atomic_private;
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::naming;
use ring::signature::{Ed25519KeyPair, KeyPair};
use serde::{Deserialize, Serialize};

use crate::keys;
use crate::state::{self, ServerState, SERVER_STATE_FILE};

/// Marker of a Latchet server backup.
pub const BUNDLE_FORMAT: &str = "latchet-server-backup";
/// Version of the bundle layout this build writes and reads.
pub const BUNDLE_FORMAT_VERSION: u32 = 1;
/// Largest accepted bundle file, in bytes.
///
/// A state file of ten thousand registered nodes is a few megabytes; the limit
/// is generous for that and still bounds the memory one restore may allocate
/// from a file the operator names.
pub const MAX_BUNDLE_BYTES: u64 = 128 * 1024 * 1024;
/// Largest accepted content of one file inside a bundle, in bytes.
pub const MAX_FILE_BYTES: usize = 64 * 1024 * 1024;
/// File one running server holds a lock on inside the data directory.
pub const SERVER_LOCK_FILE: &str = "server.lock";
/// Files a restore needs: without any of them the identity or the audit trail is
/// incomplete.
pub const REQUIRED_FILES: [&str; 6] = [
    SERVER_STATE_FILE,
    naming::POLICY_FILE,
    keys::SERVER_KEY_FILE,
    naming::AUDIT_KEY_FILE,
    naming::AUDIT_LEAVES_FILE,
    naming::AUDIT_CHECKPOINT_FILE,
];
/// Files a backup carries only when the data directory has them.
pub const OPTIONAL_FILES: [&str; 1] = [keys::SERVER_KEY_NEXT_FILE];

/// The files of one consistent data directory snapshot.
pub struct Snapshot {
    /// Network id the server state names.
    pub network_id: String,
    /// Schema version of the captured state file.
    pub schema_version: u32,
    /// File name and exact bytes, in a stable order.
    pub files: Vec<(String, Vec<u8>)>,
}

/// What a backup wrote.
#[derive(Debug, Clone)]
pub struct BackupReport {
    /// File the bundle was written to.
    pub out: PathBuf,
    /// Size of the written bundle, in bytes.
    pub bytes: u64,
    /// Data directory files the bundle carries.
    pub files: Vec<String>,
    /// Network id of the captured state.
    pub network_id: String,
    /// Schema version of the captured state file.
    pub schema_version: u32,
    /// Approval log entries the checkpoint covers.
    pub audit_leaves: u64,
}

/// What a restore wrote.
#[derive(Debug, Clone)]
pub struct RestoreReport {
    /// UNIX seconds when the backup was taken.
    pub created_at: u64,
    /// Data directory the files were written into.
    pub data_dir: PathBuf,
    /// Data directory files the restore wrote.
    pub files: Vec<String>,
    /// Network id the restored state names.
    pub network_id: String,
    /// Schema version of the restored state file.
    pub schema_version: u32,
    /// Approval log entries the restored checkpoint covers.
    pub audit_leaves: u64,
}

/// One file inside a bundle.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct BundleFile {
    /// Name inside the data directory.
    name: String,
    /// SHA-256 of the content, lowercase hexadecimal.
    sha256: String,
    /// Content, unpadded base64url.
    content: String,
}

/// The bundle document.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
struct Bundle {
    /// [BUNDLE_FORMAT].
    format: String,
    /// [BUNDLE_FORMAT_VERSION] the writer used.
    format_version: u32,
    /// UNIX seconds when the snapshot was taken.
    created_at: u64,
    /// Network id of the captured state.
    network_id: String,
    /// Schema version of the captured server state file.
    schema_version: u32,
    /// Data directory files.
    files: Vec<BundleFile>,
}

impl Snapshot {
    /// The approval log entries the captured checkpoint covers.
    fn audit_leaves(&self) -> u64 {
        let checkpoint = self
            .files
            .iter()
            .find(|(name, _)| name == naming::AUDIT_CHECKPOINT_FILE)
            .map(|(_, bytes)| bytes.as_slice());
        checkpoint
            .and_then(|bytes| std::str::from_utf8(bytes).ok())
            .and_then(|text| text.lines().nth(1))
            .and_then(|size| size.parse::<u64>().ok())
            .unwrap_or(0)
    }
}

/// Writes a snapshot as one bundle file.
///
/// The file is created 0600 by [`write_atomic_private`]: whoever can read it
/// can act as the control plane of the network.
pub(crate) fn write_bundle(out: &Path, snapshot: &Snapshot) -> Result<BackupReport, ErrorObject> {
    if snapshot.files.is_empty() {
        return Err(ErrorObject::new(
            ErrorCode::Internal,
            "The backup snapshot holds no files.",
        ));
    }
    let mut files = Vec::with_capacity(snapshot.files.len());
    for (name, bytes) in &snapshot.files {
        if bytes.len() > MAX_FILE_BYTES {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("The data directory file {name} is too large to back up."),
            )
            .with_hint("Back up the data directory with a filesystem snapshot instead."));
        }
        files.push(BundleFile {
            name: name.clone(),
            sha256: state::sha256_hex(bytes),
            content: latchet_proto::b64::encode(bytes),
        });
    }
    let bundle = Bundle {
        format: BUNDLE_FORMAT.to_owned(),
        format_version: BUNDLE_FORMAT_VERSION,
        created_at: state::unix_now(),
        network_id: snapshot.network_id.clone(),
        schema_version: snapshot.schema_version,
        files,
    };
    let bytes = serde_json::to_vec(&bundle).map_err(|error| {
        ErrorObject::new(
            ErrorCode::Internal,
            format!("The backup could not be encoded: {error}."),
        )
    })?;
    if bytes.len() as u64 > MAX_BUNDLE_BYTES {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "The data directory is too large for a backup bundle.",
        )
        .with_hint("Back up the data directory with a filesystem snapshot instead."));
    }
    if let Some(parent) = out.parent() {
        if !parent.as_os_str().is_empty() {
            fs::create_dir_all(parent).map_err(|error| {
                ErrorObject::new(
                    ErrorCode::IoError,
                    format!(
                        "The backup directory {} could not be created: {error}.",
                        parent.display()
                    ),
                )
            })?;
        }
    }
    write_atomic_private(out, &bytes).map_err(|error| {
        ErrorObject::new(
            ErrorCode::IoError,
            format!(
                "The backup file {} could not be written: {error}.",
                out.display()
            ),
        )
    })?;
    Ok(BackupReport {
        out: out.to_path_buf(),
        bytes: bytes.len() as u64,
        files: snapshot
            .files
            .iter()
            .map(|(name, _)| name.clone())
            .collect(),
        network_id: snapshot.network_id.clone(),
        schema_version: snapshot.schema_version,
        audit_leaves: snapshot.audit_leaves(),
    })
}

/// Restores a bundle into a stopped server's data directory.
///
/// Everything is checked before the target directory is touched, so a refused
/// restore leaves whatever is there unchanged.
pub fn restore(from: &Path, data: &Path, force: bool) -> Result<RestoreReport, ErrorObject> {
    let bytes = read_bundle(from)?;
    let bundle = decode_bundle(&bytes)?;
    let files = verified_files(&bundle)?;
    let state_bytes = files
        .iter()
        .find(|(name, _)| name == SERVER_STATE_FILE)
        .map(|(_, bytes)| bytes.clone())
        .expect("the required set contains the state file");
    let restored: ServerState = ServerState::decode(&state_bytes).map_err(|error| {
        ErrorObject::new(
            ErrorCode::StateCorrupt,
            format!(
                "The state file in the backup cannot be used by this build: {}",
                error
            ),
        )
        .with_hint("Restore it with the latchet-server version that wrote the backup.")
    })?;
    let network_id = restored.network.id.to_text();
    if network_id != bundle.network_id {
        return Err(ErrorObject::new(
            ErrorCode::StateCorrupt,
            "The backup names a different network than its state file.",
        )
        .with_hint("The backup file is inconsistent; take a new one."));
    }
    let policy_bytes = files
        .iter()
        .find(|(name, _)| name == naming::POLICY_FILE)
        .map(|(_, bytes)| bytes.as_slice())
        .expect("the required set contains the policy file");
    if state::sha256_hex(policy_bytes) != restored.policy_sha256
        || (!restored.policy_json.is_empty() && policy_bytes != restored.policy_json.as_bytes())
    {
        return Err(ErrorObject::new(
            ErrorCode::StateCorrupt,
            "The policy in the backup is not the one the state file recorded.",
        )
        .with_hint("The backup file is inconsistent; take a new one."));
    }
    let audit = verify_audit(&files)?;
    if audit.origin != format!("{network_id}{}", naming::AUDIT_ORIGIN_SUFFIX) {
        return Err(ErrorObject::new(
            ErrorCode::StateCorrupt,
            "The approval log in the backup belongs to a different network.",
        )
        .with_hint("The backup file is inconsistent; take a new one."));
    }
    let audit_leaves = audit.size;

    ensure_stopped(data)?;
    let non_empty = data
        .read_dir()
        .map(|mut entries| entries.next().is_some())
        .unwrap_or(false);
    if non_empty && !force {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("The target directory {} is not empty.", data.display()),
        )
        .with_hint(
            "Restore into an empty directory, or pass --force to overwrite the files the backup carries.",
        ));
    }
    fs::create_dir_all(data).map_err(|error| {
        ErrorObject::new(
            ErrorCode::IoError,
            format!(
                "The data directory {} could not be created: {error}.",
                data.display()
            ),
        )
    })?;
    fs::set_permissions(data, fs::Permissions::from_mode(0o700)).map_err(|error| {
        ErrorObject::new(
            ErrorCode::IoError,
            format!(
                "The data directory {} could not be made owner-only: {error}.",
                data.display()
            ),
        )
    })?;
    // A rotation announced after the backup exists only here, and the nodes that
    // followed it accept no other key. Keep it while the key it replaces is the
    // one the backup has.
    let same_server_key = files.iter().any(|(name, content)| {
        name == keys::SERVER_KEY_FILE
            && fs::read(data.join(name)).is_ok_and(|current| current == *content)
    });
    for (name, content) in &files {
        write_atomic_private(&data.join(name), content).map_err(|error| {
            ErrorObject::new(
                ErrorCode::IoError,
                format!("The restored file {name} could not be written: {error}."),
            )
        })?;
    }
    // A rotation or a network key left over from a different data directory
    // would outlive the restore and change how the restored network behaves, so
    // --force drops the files this bundle does not carry.
    if force {
        for name in OPTIONAL_FILES {
            if name == keys::SERVER_KEY_NEXT_FILE && same_server_key {
                continue;
            }
            if !files.iter().any(|(present, _)| present == name) {
                let _ = fs::remove_file(data.join(name));
            }
        }
    }
    Ok(RestoreReport {
        created_at: bundle.created_at,
        data_dir: data.to_path_buf(),
        files: files.iter().map(|(name, _)| name.clone()).collect(),
        network_id,
        schema_version: restored.schema_version,
        audit_leaves,
    })
}

/// Reads the bundle file, refusing one larger than [MAX_BUNDLE_BYTES].
fn read_bundle(path: &Path) -> Result<Vec<u8>, ErrorObject> {
    let metadata = fs::metadata(path).map_err(|error| {
        ErrorObject::new(
            ErrorCode::IoError,
            format!(
                "The backup file {} could not be read: {error}.",
                path.display()
            ),
        )
        .with_hint("Check the path passed to --from.")
    })?;
    if metadata.len() > MAX_BUNDLE_BYTES {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("The backup file {} is too large.", path.display()),
        )
        .with_hint("A Latchet server backup is a JSON document; this file is not one."));
    }
    fs::read(path).map_err(|error| {
        ErrorObject::new(
            ErrorCode::IoError,
            format!(
                "The backup file {} could not be read: {error}.",
                path.display()
            ),
        )
    })
}

/// Parses the bundle document and checks its marker and format version.
fn decode_bundle(bytes: &[u8]) -> Result<Bundle, ErrorObject> {
    let bundle: Bundle = serde_json::from_slice(bytes).map_err(|error| {
        ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!("The file is not a Latchet server backup: {error}."),
        )
        .with_hint("Pass the file written by latchet-server admin backup.")
    })?;
    if bundle.format != BUNDLE_FORMAT {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            "The file is not a Latchet server backup.",
        )
        .with_hint("Pass the file written by latchet-server admin backup."));
    }
    if bundle.format_version > BUNDLE_FORMAT_VERSION {
        return Err(ErrorObject::new(
            ErrorCode::InvalidArgument,
            format!(
                "The backup uses format version {} and this build reads up to {}.",
                bundle.format_version, BUNDLE_FORMAT_VERSION
            ),
        )
        .with_hint("Restore the backup with the latchet-server version that wrote it."));
    }
    Ok(bundle)
}

/// Checks every file's checksum and returns the verified contents.
fn verified_files(bundle: &Bundle) -> Result<Vec<(String, Vec<u8>)>, ErrorObject> {
    let mut seen = BTreeSet::new();
    let mut files = Vec::with_capacity(bundle.files.len());
    for file in &bundle.files {
        let known = REQUIRED_FILES.contains(&file.name.as_str())
            || OPTIONAL_FILES.contains(&file.name.as_str());
        if !known {
            return Err(ErrorObject::new(
                ErrorCode::InvalidArgument,
                format!("The backup carries an unknown file {}.", file.name),
            )
            .with_hint("The backup was not written by this build; do not restore it."));
        }
        if !seen.insert(file.name.clone()) {
            return Err(ErrorObject::new(
                ErrorCode::StateCorrupt,
                format!("The backup carries {} more than once.", file.name),
            )
            .with_hint("The backup file is inconsistent; take a new one."));
        }
        let content = latchet_proto::b64::decode(&file.content, MAX_FILE_BYTES).map_err(|_| {
            ErrorObject::new(
                ErrorCode::StateCorrupt,
                format!("The content of {} is not readable.", file.name),
            )
            .with_hint("The backup file is incomplete; take a new one.")
        })?;
        if state::sha256_hex(&content) != file.sha256 {
            return Err(ErrorObject::new(
                ErrorCode::StateCorrupt,
                format!("The content of {} does not match its checksum.", file.name),
            )
            .with_hint("The backup file is damaged; take a new one."));
        }
        files.push((file.name.clone(), content));
    }
    for required in REQUIRED_FILES {
        if !seen.contains(required) {
            return Err(ErrorObject::new(
                ErrorCode::StateCorrupt,
                format!("The backup does not carry {required}."),
            )
            .with_hint("The backup file is incomplete; take a new one."));
        }
    }
    Ok(files)
}

/// Verifies the restored approval log: its checkpoint signature, its tree head
/// and the size of its leaf file.
///
/// The first start after a restore repeats this check with the same code path,
/// so a bundle whose log was tampered with after the backup refuses to start
/// instead of publishing a log that cannot be audited.
fn verify_audit(files: &[(String, Vec<u8>)]) -> Result<latchet_audit::VerifyReport, ErrorObject> {
    let find = |name: &str| {
        files
            .iter()
            .find(|(file, _)| file == name)
            .map(|(_, bytes)| bytes.as_slice())
            .expect("checked by verified_files")
    };
    let key_bytes = find(naming::AUDIT_KEY_FILE);
    let key = Ed25519KeyPair::from_pkcs8(key_bytes).map_err(|_| {
        ErrorObject::new(
            ErrorCode::StateCorrupt,
            "The approval log key in the backup is not a PKCS#8 ed25519 document.",
        )
        .with_hint("The backup file is damaged or was replaced; take a new one.")
    })?;
    let public_key = hex::encode(key.public_key().as_ref());
    let report = latchet_audit::verify_export(
        find(naming::AUDIT_LEAVES_FILE),
        find(naming::AUDIT_CHECKPOINT_FILE),
        &public_key,
        None,
    )
    .map_err(|error| {
        ErrorObject::new(
            ErrorCode::StateCorrupt,
            format!("The approval log in the backup does not verify: {error}."),
        )
        .with_hint("The backup file is damaged or was edited; take a new one.")
    })?;
    Ok(report)
}

/// Refuses a data directory whose server is still running.
///
/// The admin socket answering is the direct evidence; the lock file is the
/// second, for a server that is starting up or shutting down and has not bound
/// the socket yet.
fn ensure_stopped(data: &Path) -> Result<(), ErrorObject> {
    if !data.exists() {
        return Ok(());
    }
    let socket = crate::admin::socket_path(data);
    if std::os::unix::net::UnixStream::connect(&socket).is_ok() {
        return Err(already_running(data));
    }
    let lock_path = data.join(SERVER_LOCK_FILE);
    if !lock_path.exists() {
        return Ok(());
    }
    let file: File = match OpenOptions::new().write(true).open(&lock_path) {
        Ok(file) => file,
        Err(_) => return Ok(()),
    };
    match file.try_lock() {
        Ok(()) => Ok(()),
        Err(std::fs::TryLockError::WouldBlock) => Err(already_running(data)),
        Err(std::fs::TryLockError::Error(error)) => Err(ErrorObject::new(
            ErrorCode::IoError,
            format!("The data directory lock could not be checked: {error}."),
        )),
    }
}

fn already_running(data: &Path) -> ErrorObject {
    ErrorObject::new(
        ErrorCode::AlreadyRunning,
        format!(
            "A server is still running on the data directory {}.",
            data.display()
        ),
    )
    .with_hint("Stop the server first; a restore only runs while nothing holds the data directory.")
}
#[cfg(test)]
mod tests {
    use std::os::unix::fs::PermissionsExt;
    use std::sync::Arc;

    use super::*;

    fn test_directory(name: &str) -> PathBuf {
        let directory = std::env::temp_dir().join(format!(
            "latchet-backup-{name}-{}-{}",
            std::process::id(),
            state::unix_now()
        ));
        let _ = fs::remove_dir_all(&directory);
        directory
    }

    fn initialized(name: &str) -> (PathBuf, Arc<state::Server>) {
        let directory = test_directory(name);
        let options = state::InitOptions::new(
            directory.clone(),
            "127.0.0.1:7300".to_owned(),
            "127.0.0.1".to_owned(),
        );
        state::Server::init(&options).expect("init");
        let server = state::Server::open(&directory).expect("open");
        (directory, server)
    }

    fn apply_one_proposal(server: &state::Server) {
        let (document, _) = server.policy_show();
        let bytes = serde_json::to_vec(&document).expect("policy");
        let proposal = server.propose(&bytes).expect("propose");
        server
            .apply_proposal(proposal.id, &proposal.policy_sha256, state::unix_now(), 0)
            .expect("apply");
    }

    fn backup_to(server: &state::Server, name: &str) -> PathBuf {
        let out = test_directory(name).join("backup.json");
        server.backup(&out).expect("backup");
        out
    }

    fn bundle_value(path: &Path) -> serde_json::Value {
        serde_json::from_slice(&fs::read(path).expect("read bundle")).expect("bundle json")
    }

    fn write_bundle_value(path: &Path, value: &serde_json::Value) {
        fs::write(path, serde_json::to_vec(value).expect("encode")).expect("write bundle");
    }

    fn file_entry<'a>(value: &'a mut serde_json::Value, name: &str) -> &'a mut serde_json::Value {
        value["files"]
            .as_array_mut()
            .expect("files")
            .iter_mut()
            .find(|file| file["name"] == name)
            .expect("file entry")
    }

    #[test]
    fn a_backup_is_owner_only_and_holds_every_private_file() {
        let (directory, server) = initialized("mode");
        let out = backup_to(&server, "mode-target");

        let mode = fs::metadata(&out).expect("metadata").permissions().mode() & 0o777;
        assert_eq!(mode, 0o600, "a backup equals the server private key");

        let bytes = fs::read(&out).expect("read");
        let bundle = decode_bundle(&bytes).expect("decode");
        assert_eq!(bundle.format, BUNDLE_FORMAT);
        assert_eq!(bundle.format_version, BUNDLE_FORMAT_VERSION);
        assert_eq!(bundle.schema_version, state::STATE_SCHEMA_VERSION);
        let files = verified_files(&bundle).expect("verified");
        // The policy entry is derived from the committed state. The other
        // entries are copies of the original files.
        for name in REQUIRED_FILES {
            let (_, content) = files
                .iter()
                .find(|(file, _)| file == name)
                .unwrap_or_else(|| panic!("{name} is in the bundle"));
            let expected = if name == naming::POLICY_FILE {
                server.snapshot().policy_json.into_bytes()
            } else {
                fs::read(directory.join(name)).expect("data file")
            };
            assert_eq!(content, &expected, "{name} round-trips");
        }
        assert_eq!(verify_audit(&files).expect("audit verifies").size, 0);
    }

    #[test]
    fn backup_to_an_existing_directory_reports_the_io_error_and_hint() {
        let (directory, server) = initialized("backup-path-error");
        let out = directory.join("backup.json");
        fs::create_dir(&out).expect("reserve the output path as a directory");

        let error = server
            .backup(&out)
            .expect_err("a directory cannot be replaced with a backup");
        assert_eq!(error.code, ErrorCode::IoError);
        assert_eq!(error.hint, ErrorCode::IoError.hint());
        assert!(out.is_dir());
        fs::remove_dir_all(&directory).expect("remove test directory");
    }

    #[test]
    fn a_restored_directory_opens_with_its_audit_log_and_lock_material() {
        let (directory, server) = initialized("restore");
        apply_one_proposal(&server);
        let out = backup_to(&server, "restore-target");

        let restored = test_directory("restore-into");
        let report = restore(&out, &restored, false).expect("restore");
        assert_eq!(report.network_id, server.snapshot().network.id.to_text());
        assert_eq!(report.schema_version, state::STATE_SCHEMA_VERSION);
        assert_eq!(report.audit_leaves, 1);
        for name in REQUIRED_FILES {
            let expected = if name == naming::POLICY_FILE {
                server.snapshot().policy_json.into_bytes()
            } else {
                fs::read(directory.join(name)).expect("source file")
            };
            assert_eq!(
                fs::read(restored.join(name)).expect("restored file"),
                expected
            );
        }
        // The first start after a restore re-verifies the approval log
        // checkpoint signature as part of opening the data directory.
        let reopened = state::Server::open(&restored).expect("the restored directory opens");
        assert_eq!(reopened.audit_summary().leaves, 1);
        let _ = fs::remove_dir_all(&directory);
        let _ = fs::remove_dir_all(&restored);
    }

    #[test]
    fn a_tampered_approval_log_checkpoint_refuses_to_restore() {
        let (directory, server) = initialized("tamper");
        apply_one_proposal(&server);
        let out = backup_to(&server, "tamper-target");
        let mut value = bundle_value(&out);
        // A different log key with matching checksums: the bundle is intact, but
        // the checkpoint was not signed by the key it carries.
        let (other_directory, _other) = initialized("tamper-other");
        let other_key = fs::read(other_directory.join(naming::AUDIT_KEY_FILE)).expect("other key");
        let entry = file_entry(&mut value, naming::AUDIT_KEY_FILE);
        entry["content"] = serde_json::json!(latchet_proto::b64::encode(&other_key));
        entry["sha256"] = serde_json::json!(state::sha256_hex(&other_key));
        write_bundle_value(&out, &value);
        let restored = test_directory("tamper-into");
        let error = restore(&out, &restored, false).expect_err("a foreign log key must be refused");
        assert_eq!(error.code, ErrorCode::StateCorrupt);
        assert!(error.message.contains("approval log"), "{}", error.message);
        assert!(!restored.exists(), "a refused restore writes nothing");
        let _ = fs::remove_dir_all(&directory);
        let _ = fs::remove_dir_all(&other_directory);
    }

    #[test]
    fn the_first_start_after_a_restore_verifies_the_checkpoint_signature() {
        let (directory, server) = initialized("first-start");
        apply_one_proposal(&server);
        let out = backup_to(&server, "first-start-target");
        let restored = test_directory("first-start-into");
        restore(&out, &restored, false).expect("restore");
        state::Server::open(&restored).expect("the untouched restore opens");
        // Editing the restored checkpoint after the restore is what the first
        // start's verification is for.
        let checkpoint = restored.join(naming::AUDIT_CHECKPOINT_FILE);
        let mut bytes = fs::read(&checkpoint).expect("checkpoint");
        bytes[8] ^= 1;
        fs::write(&checkpoint, &bytes).expect("write checkpoint");
        let error = match state::Server::open(&restored) {
            Ok(_) => panic!("a tampered checkpoint must refuse the start"),
            Err(error) => error,
        };
        assert!(error.to_string().contains("checkpoint"), "{error}");
        let _ = fs::remove_dir_all(&directory);
        let _ = fs::remove_dir_all(&restored);
    }

    #[test]
    fn a_bundle_whose_content_was_edited_refuses_to_restore() {
        let (_directory, server) = initialized("edited");
        let out = backup_to(&server, "edited-target");
        let mut value = bundle_value(&out);
        let entry = file_entry(&mut value, naming::POLICY_FILE);
        let content = entry["content"].as_str().expect("content").to_owned();
        let replacement = if content.starts_with('A') { "B" } else { "A" };
        entry["content"] = serde_json::json!(format!("{replacement}{}", &content[1..]));
        write_bundle_value(&out, &value);
        let restored = test_directory("edited-into");
        let error =
            restore(&out, &restored, false).expect_err("a checksum mismatch must be refused");
        assert_eq!(error.code, ErrorCode::StateCorrupt);
        assert!(error.message.contains("checksum"), "{}", error.message);
        let _ = fs::remove_dir_all(&_directory);
    }

    #[test]
    fn a_bundle_whose_policy_is_not_the_recorded_document_refuses_to_restore() {
        let (directory, server) = initialized("policy-digest");
        let out = backup_to(&server, "policy-digest-target");
        let mut value = bundle_value(&out);
        // An edited policy with a matching checksum: the bundle is intact but
        // the state file recorded a different document.
        let mut edited = server.snapshot().policy_json.into_bytes();
        edited.extend_from_slice(b" ");
        let entry = file_entry(&mut value, naming::POLICY_FILE);
        entry["content"] = serde_json::json!(latchet_proto::b64::encode(&edited));
        entry["sha256"] = serde_json::json!(state::sha256_hex(&edited));
        write_bundle_value(&out, &value);
        let restored = test_directory("policy-digest-into");
        let error = restore(&out, &restored, false).expect_err("the policy digest must match");
        assert_eq!(error.code, ErrorCode::StateCorrupt);
        assert!(error.message.contains("policy"), "{}", error.message);
        assert!(!restored.exists(), "a refused restore writes nothing");
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_backup_written_by_a_newer_format_refuses_to_restore() {
        let (_directory, server) = initialized("format");
        let out = backup_to(&server, "format-target");
        let mut value = bundle_value(&out);
        value["format_version"] = serde_json::json!(BUNDLE_FORMAT_VERSION + 1);
        write_bundle_value(&out, &value);
        let restored = test_directory("format-into");
        let error = restore(&out, &restored, false).expect_err("format version must be refused");
        assert_eq!(error.code, ErrorCode::InvalidArgument);
        assert!(error.hint.contains("version"), "{}", error.hint);
        let _ = fs::remove_dir_all(&_directory);
    }

    #[test]
    fn restore_refuses_a_running_server() {
        let (_directory, server) = initialized("running");
        let out = backup_to(&server, "running-target");
        let stopped = test_directory("running-into");
        fs::create_dir_all(&stopped).expect("create");
        // A live admin socket is what a running server looks like from outside.
        let live = std::os::unix::net::UnixListener::bind(crate::admin::socket_path(&stopped))
            .expect("live socket");
        let error = restore(&out, &stopped, true).expect_err("a running server must be refused");
        assert_eq!(error.code, ErrorCode::AlreadyRunning);
        assert!(error.hint.contains("Stop the server"), "{}", error.hint);
        drop(live);
        let _ = fs::remove_dir_all(&stopped);
        let _ = fs::remove_dir_all(&_directory);
    }

    #[test]
    fn restore_refuses_a_non_empty_directory_without_force_and_force_overwrites() {
        let (_directory, server) = initialized("force");
        let out = backup_to(&server, "force-target");
        let target = test_directory("force-into");
        fs::create_dir_all(&target).expect("create");
        fs::write(target.join("stray"), b"keep me").expect("stray");
        let error = restore(&out, &target, false).expect_err("a non-empty directory needs --force");
        assert_eq!(error.code, ErrorCode::InvalidArgument);
        assert!(error.hint.contains("--force"), "{}", error.hint);
        assert!(
            !target.join(SERVER_STATE_FILE).exists(),
            "nothing was written"
        );

        let report = restore(&out, &target, true).expect("--force restores");
        assert_eq!(report.files.len(), REQUIRED_FILES.len());
        assert!(target.join(SERVER_STATE_FILE).exists());
        assert_eq!(
            fs::read(target.join("stray")).expect("stray stays"),
            b"keep me",
            "files the backup does not carry are left alone"
        );
        let state_mode = fs::metadata(target.join(SERVER_STATE_FILE))
            .expect("metadata")
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(state_mode, 0o600);
        let _ = fs::remove_dir_all(&target);
        let _ = fs::remove_dir_all(&_directory);
    }

    #[test]
    fn a_locked_network_backs_up_and_restores_its_lock_material() {
        let directory = test_directory("locked");
        let key_file = test_directory("locked-key").join("network.key");
        let options = state::InitOptions::new(
            directory.clone(),
            "127.0.0.1:7300".to_owned(),
            "127.0.0.1".to_owned(),
        );
        let mut options = options;
        options.lock = true;
        options.network_key_out = Some(key_file);
        state::Server::init(&options).expect("init");
        let server = state::Server::open(&directory).expect("open");
        let out = backup_to(&server, "locked-target");
        let restored = test_directory("locked-into");
        restore(&out, &restored, false).expect("restore");
        let reopened = state::Server::open(&restored).expect("the locked directory opens");
        let lock_state = reopened.snapshot().lock.expect("lock material is restored");
        assert_eq!(
            lock_state.network_key,
            server.snapshot().lock.expect("lock").network_key
        );
        assert!(!lock_state.signed_policy.is_empty());
        let _ = fs::remove_dir_all(&directory);
        let _ = fs::remove_dir_all(&restored);
    }

    #[test]
    fn a_restore_moves_the_map_version_past_what_the_server_sent() {
        let (directory, server) = initialized("version-floor");
        let out = backup_to(&server, "version-floor-out");
        // Whatever the server goes on to send stays below the clock.
        let sent = state::unix_millis();
        let target = test_directory("version-floor-into");
        restore(&out, &target, false).expect("restore");
        let restored = state::Server::open(&target).expect("open");
        assert!(restored.snapshot().netmap_version >= sent);
        let _ = fs::remove_dir_all(&target);
        let _ = fs::remove_dir_all(&directory);
    }

    #[test]
    fn a_forced_restore_keeps_an_announced_server_key() {
        let (directory, server) = initialized("keep-next");
        let out = backup_to(&server, "keep-next-out");
        let next = directory.join(keys::SERVER_KEY_NEXT_FILE);
        fs::write(&next, b"announced after the backup").expect("next key");
        drop(server);
        restore(&out, &directory, true).expect("restore");
        assert!(next.exists(), "the only copy of the next key was removed");
        // With another base key it belongs to another network and goes.
        fs::write(directory.join(keys::SERVER_KEY_FILE), b"another").expect("key");
        restore(&out, &directory, true).expect("restore");
        assert!(!next.exists());
        let _ = fs::remove_dir_all(&directory);
    }
}
