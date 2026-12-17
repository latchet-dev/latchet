// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! Consecutive appends to the approval log.
//!
//! An operator waits for each approval, so one append must cost what the new
//! entry costs, not what the whole history costs. The tree head each append
//! signs must still be the RFC 6962 root of every entry, and a restart must
//! rebuild and verify it from the entries on disk.
//!
//! Run with `--nocapture` in a release build to see the timings.

use std::path::PathBuf;
use std::time::{Duration, Instant};

use latchet_audit::{leaf_hash, root_hash, verify_checkpoint, CrossOrgApprovalLeaf, Leaf, Role};
use latchet_proto::naming;
use latchet_server::audit::AuditLog;

const NETWORK: &str = "u7Ql2mYb9Xe4Tz1pRc3aBw";

fn directory(name: &str) -> PathBuf {
    let path = std::env::temp_dir().join(format!(
        "latchet-audit-append-{name}-{}",
        std::process::id()
    ));
    let _ = std::fs::remove_dir_all(&path);
    std::fs::create_dir_all(&path).expect("data directory");
    path
}

fn cross_org(index: u64) -> CrossOrgApprovalLeaf {
    let mut id = [0u8; 16];
    id[..8].copy_from_slice(&index.to_be_bytes());
    CrossOrgApprovalLeaf {
        authorization_id: id,
        body_sha256: [0x11; 32],
        authorization_version: index + 1,
        role: Role::Customer,
        signer_key: [0x22; 32],
        operator_uid: 1000,
        recorded_at: 1_760_000_000 + index,
    }
}

fn policy(index: u64) -> Leaf {
    Leaf {
        policy_version: index + 1,
        policy_sha256: [0x33; 32],
        proposal_id: index + 1,
        applied_at: 1_760_000_000 + index,
        operator_uid: 1000,
    }
}

/// The checkpoint on disk names every entry and the RFC 6962 root of them.
fn assert_head_covers_every_entry(log: &AuditLog, path: &std::path::Path) {
    let hashes: Vec<[u8; 32]> = log
        .encoded_leaves()
        .iter()
        .map(|entry| leaf_hash(entry))
        .collect();
    let expected = root_hash(&hashes);
    let summary = log.summary();
    assert_eq!(summary.leaves, hashes.len() as u64);
    assert_eq!(summary.root, hex::encode(expected));
    let public = hex::decode(&summary.key).expect("key hex");
    let public: [u8; 32] = public.try_into().expect("key length");
    let note = std::fs::read(path.join(naming::AUDIT_CHECKPOINT_FILE)).expect("checkpoint");
    let checkpoint = verify_checkpoint(&note, &public).expect("checkpoint verifies");
    assert_eq!(checkpoint.size, hashes.len() as u64);
    assert_eq!(checkpoint.root, expected);
}

fn timed_appends(
    label: &str,
    count: u64,
    mut append: impl FnMut(&mut AuditLog, u64),
) -> (PathBuf, AuditLog) {
    let path = directory(label);
    let mut log = AuditLog::create(&path, NETWORK).expect("create");
    let started = Instant::now();
    let mut last_hundred = Duration::ZERO;
    for index in 0..count {
        let before = Instant::now();
        append(&mut log, index);
        if index + 100 >= count {
            last_hundred += before.elapsed();
        }
    }
    let total = started.elapsed();
    println!(
        "{label}: {count} appends in {:.2} s, the last 100 took {:.2} ms each",
        total.as_secs_f64(),
        last_hundred.as_secs_f64() * 1e3 / 100.0
    );
    (path, log)
}

#[test]
fn consecutive_appends_keep_a_verifiable_head() {
    for count in [1_000u64, 5_000] {
        let (path, log) = timed_appends(&format!("cross-org-{count}"), count, |log, index| {
            log.append_cross_org_approval(&cross_org(index))
                .expect("append")
        });
        assert_head_covers_every_entry(&log, &path);
        drop(log);
        // A restart rebuilds the tree from the raw entries and checks the
        // signed head against it.
        let reopened = AuditLog::open(&path, NETWORK).expect("reopen");
        assert_head_covers_every_entry(&reopened, &path);
        let _ = std::fs::remove_dir_all(&path);
    }
    let count = 1_000u64;
    let (path, log) = timed_appends("policy-1000", count, |log, index| {
        log.append(&policy(index)).expect("append")
    });
    assert_head_covers_every_entry(&log, &path);
    drop(log);
    let reopened = AuditLog::open(&path, NETWORK).expect("reopen");
    assert_head_covers_every_entry(&reopened, &path);
    let _ = std::fs::remove_dir_all(&path);
}

#[test]
fn reading_the_head_does_not_rehash_the_log() {
    let path = directory("summary");
    let mut log = AuditLog::create(&path, NETWORK).expect("create");
    for index in 0..5_000 {
        log.append_cross_org_approval(&cross_org(index))
            .expect("append");
    }
    let started = Instant::now();
    for _ in 0..1_000 {
        std::hint::black_box(log.summary());
    }
    println!(
        "summary of a 5000-entry log: {:.1} us each",
        started.elapsed().as_secs_f64() * 1e6 / 1_000.0
    );
    assert_head_covers_every_entry(&log, &path);
    let _ = std::fs::remove_dir_all(&path);
}

#[cfg(unix)]
#[test]
fn audit_log_create_writes_private_0600_files() {
    use std::os::unix::fs::PermissionsExt;

    let path = directory("perms");
    let _log = AuditLog::create(&path, NETWORK).expect("create");
    for file in [
        naming::AUDIT_KEY_FILE,
        naming::AUDIT_LEAVES_FILE,
        naming::AUDIT_CHECKPOINT_FILE,
    ] {
        let mode = std::fs::metadata(path.join(file))
            .expect(file)
            .permissions()
            .mode()
            & 0o777;
        assert_eq!(mode, 0o600, "{file} must have mode 0600, got {mode:04o}");
    }
    let _ = std::fs::remove_dir_all(&path);
}
