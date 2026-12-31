// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

use super::*;

/// Pre-change sequential removal implementation kept as a reference oracle for
/// equivalence checks and before-vs-after benchmarks.
fn sequential_remove_node_and_children(
    state: &mut ServerState,
    target: NodeId,
    reason: TombstoneReason,
    now: u64,
    operator_uid: u32,
) -> usize {
    let mut removed = 0;
    let mut pending = vec![target];
    while let Some(parent) = pending.pop() {
        let Some(index) = state.nodes.iter().position(|node| node.id == parent) else {
            continue;
        };
        let node = state.nodes.remove(index);
        record_child(
            &mut state.child_leaves,
            &node,
            latchet_audit::ChildEvent::Removed,
            operator_uid,
            now,
        );
        clear_ephemeral_owner_for_name(&mut state.tombstones, &node.name);
        let ephemeral_owner = if reason == TombstoneReason::Expired
            && node.ephemeral
            && node.parent.is_none()
            && node.delegation.is_none()
            && !node.hostname.is_empty()
        {
            node.join_key_id.map(|join_key_id| EphemeralOwner {
                name: node.name.clone(),
                join_key_id,
                hostname: node.hostname.clone(),
            })
        } else {
            None
        };
        state.tombstones.push(Tombstone {
            id: node.id,
            reason,
            at: now,
            ephemeral_owner,
        });
        for child in &state.nodes {
            if child.parent == Some(parent) {
                pending.push(child.id);
            }
        }
        for record in &mut state.join_keys {
            if record.parent == Some(parent) {
                record.revoked = true;
            }
        }
        removed += 1;
    }
    while state.tombstones.len() > MAX_TOMBSTONES {
        state.tombstones.remove(0);
    }
    state
        .tombstones
        .retain(|tombstone| now.saturating_sub(tombstone.at) < TOMBSTONE_RETENTION_SECS);
    if removed > 0 {
        state.selector_generation = state.selector_generation.saturating_add(1);
    }
    removed
}

fn sequential_reap_locked(state: &mut ServerState, now: u64) -> usize {
    let mut changes = 0;
    let mut gone = Vec::new();
    for node in &state.nodes {
        if node_is_reapable(node, now) {
            gone.push(node.id);
        }
    }
    for id in gone {
        changes += sequential_remove_node_and_children(
            state,
            id,
            TombstoneReason::Expired,
            now,
            latchet_audit::NODE_OPERATOR_UID,
        );
    }
    changes += prune_child_join_keys(state, now);
    let before = state.tombstones.len();
    state
        .tombstones
        .retain(|tombstone| now.saturating_sub(tombstone.at) < TOMBSTONE_RETENTION_SECS);
    if state.tombstones.len() != before {
        changes += 1;
    }
    changes
}

fn synthetic_join_key(id: u64, parent: Option<NodeId>, now: u64) -> JoinKeyRecord {
    JoinKeyRecord {
        id,
        secret_sha256: format!("{id:064x}"),
        tags: Vec::new(),
        ephemeral: true,
        reusable: true,
        created_at: now.saturating_sub(60),
        expires_at: Some(now + 3600),
        ttl_secs: Some(3600),
        max_uses: None,
        uses: 0,
        revoked: false,
        delegable: None,
        parent,
        node_expiry_at: None,
        persistent_child: false,
        lock_grant: None,
        replace_name: None,
    }
}

fn synthetic_node(
    index: u32,
    name: &str,
    ephemeral: bool,
    parent: Option<NodeId>,
    join_key_id: Option<u64>,
    hostname: &str,
    expires_at: Option<u64>,
) -> NodeRecord {
    let mut node = test_node_record(node_key(index), name);
    node.ephemeral = ephemeral;
    node.parent = parent;
    node.join_key_id = join_key_id;
    node.hostname = hostname.to_owned();
    node.expires_at = expires_at;
    node.online = true;
    node
}

fn seed_scale_state(
    server: &Server,
    node_count: usize,
    expired_count: usize,
    join_key_count: usize,
    tombstone_count: usize,
    now: u64,
) -> ServerState {
    let mut state = server.lock().clone();
    state.nodes.clear();
    state.nodes.reserve(node_count);
    for i in 0..node_count {
        let idx = (i + 1) as u32;
        let expired = i < expired_count;
        let mut node = synthetic_node(
            idx,
            &format!("worker-{idx:05}"),
            true,
            None,
            Some(1),
            &format!("host-{idx:05}"),
            if expired {
                Some(now.saturating_sub(1))
            } else {
                Some(now + 3600)
            },
        );
        // Wire every 20th expired node as a child of an earlier expired parent
        // so transitive child expansion is exercised at scale.
        if expired && i >= 20 && i % 20 == 0 {
            node.parent = Some(NodeId::from_bytes(node_key((i - 19) as u32)));
            node.expires_at = Some(now + 3600);
        }
        state.nodes.push(node);
    }

    state.join_keys.clear();
    state.join_keys.reserve(join_key_count);
    for k in 0..join_key_count {
        let parent = if k < expired_count {
            Some(NodeId::from_bytes(node_key((k + 1) as u32)))
        } else {
            Some(NodeId::from_bytes(node_key(
                (node_count - (k % 100)) as u32,
            )))
        };
        state
            .join_keys
            .push(synthetic_join_key(100 + k as u64, parent, now));
    }

    state.tombstones.clear();
    state.tombstones.reserve(tombstone_count);
    for t in 0..tombstone_count {
        let id = NodeId::from_bytes(node_key(100_000 + t as u32));
        let owner_name = NodeName::parse(&format!("worker-{:05}", (t % node_count) + 1))
            .expect("tombstone name");
        state.tombstones.push(Tombstone {
            id,
            reason: TombstoneReason::Expired,
            at: now.saturating_sub(10),
            ephemeral_owner: Some(EphemeralOwner {
                name: owner_name,
                join_key_id: 1,
                hostname: format!("old-host-{t}"),
            }),
        });
    }
    state
}

#[test]
fn batch_reap_locked_matches_sequential_removal() {
    let (directory, _report) = initialized("reap-batch-equiv");
    let server = Server::open(&directory).expect("open");
    let now = unix_now() + 10_000;

    let mut base = server.lock().clone();
    base.nodes.clear();
    base.join_keys.clear();
    base.tombstones.clear();
    base.child_leaves.clear();

    let p1 = NodeId::from_bytes(node_key(1));
    let p2 = NodeId::from_bytes(node_key(2));
    let p3 = NodeId::from_bytes(node_key(3));
    let c1_persist = NodeId::from_bytes(node_key(4));
    let c1_ephem = NodeId::from_bytes(node_key(5));
    let gc1_persist = NodeId::from_bytes(node_key(6));

    // Mix of surviving nodes, expired parents, persistent and ephemeral
    // children, transitive grandchildren, and duplicate names.
    base.nodes.push(synthetic_node(
        10,
        "keep-first",
        false,
        None,
        Some(1),
        "keep-1",
        Some(now + 3600),
    ));
    // Expired parent with persistent + ephemeral children + grandchild.
    base.nodes.push(synthetic_node(
        1,
        "parent-expired",
        true,
        None,
        Some(10),
        "h-p1",
        Some(now - 5),
    ));
    base.nodes.push(synthetic_node(
        4,
        "child-persistent",
        false,
        Some(p1),
        Some(11),
        "h-c1p",
        Some(now + 3600),
    ));
    base.nodes.push(synthetic_node(
        5,
        "child-ephemeral",
        true,
        Some(p1),
        Some(12),
        "h-c1e",
        Some(now - 1),
    ));
    base.nodes.push(synthetic_node(
        6,
        "grandchild-persistent",
        false,
        Some(c1_persist),
        Some(13),
        "h-gc1",
        Some(now + 3600),
    ));
    // Surviving parent with surviving persistent child.
    base.nodes.push(synthetic_node(
        2,
        "parent-live",
        false,
        None,
        Some(1),
        "h-p2",
        Some(now + 3600),
    ));
    base.nodes.push(synthetic_node(
        20,
        "live-child",
        false,
        Some(p2),
        Some(14),
        "h-lc",
        Some(now + 3600),
    ));
    // Duplicate name case 1: ephemeral expired first, then another ephemeral
    // with the same name expired later -> last ephemeral owns reclaim.
    base.nodes.push(synthetic_node(
        30,
        "dup-ephem",
        true,
        None,
        Some(20),
        "host-a",
        Some(now - 10),
    ));
    base.nodes.push(synthetic_node(
        31,
        "dup-ephem",
        true,
        None,
        Some(21),
        "host-b",
        Some(now - 2),
    ));
    // Duplicate name case 2: ephemeral expired first, then permanent node with
    // the same name expired later -> permanent clears reclaim claim.
    base.nodes.push(synthetic_node(
        32,
        "dup-perm",
        true,
        None,
        Some(22),
        "host-c",
        Some(now - 10),
    ));
    base.nodes.push(synthetic_node(
        33,
        "dup-perm",
        false,
        None,
        Some(23),
        "host-d",
        Some(now - 2),
    ));
    // Offline ephemeral node past grace period.
    let mut offline_ephem =
        synthetic_node(3, "offline-ephem", true, None, Some(24), "host-e", None);
    offline_ephem.online = false;
    offline_ephem.offline_since = Some(now - EPHEMERAL_GRACE_SECS - 1);
    base.nodes.push(offline_ephem);
    // Final surviving node to check relative order preservation.
    base.nodes.push(synthetic_node(
        40,
        "keep-last",
        false,
        None,
        Some(1),
        "keep-2",
        Some(now + 3600),
    ));

    // Delegated join keys owned by expired parent, expired child, grandchild,
    // offline ephemeral node, and surviving parent.
    base.join_keys.push(synthetic_join_key(100, Some(p1), now));
    base.join_keys
        .push(synthetic_join_key(101, Some(c1_ephem), now));
    base.join_keys
        .push(synthetic_join_key(102, Some(gc1_persist), now));
    base.join_keys.push(synthetic_join_key(103, Some(p3), now));
    base.join_keys.push(synthetic_join_key(104, Some(p2), now));

    // Full tombstone buffer (4096 entries): first 50 expired, rest fresh,
    // including pre-existing ephemeral_owner claims matching removed names and
    // surviving names.
    for i in 0..MAX_TOMBSTONES {
        let at = if i < 50 {
            now.saturating_sub(TOMBSTONE_RETENTION_SECS + 10)
        } else {
            now.saturating_sub(60)
        };
        let owner_name = match i {
            60 => Some("dup-ephem"),
            61 => Some("dup-perm"),
            62 => Some("offline-ephem"),
            63 => Some("keep-first"),
            _ => None,
        };
        base.tombstones.push(Tombstone {
            id: NodeId::from_bytes(node_key(50_000 + i as u32)),
            reason: TombstoneReason::Expired,
            at,
            ephemeral_owner: owner_name.map(|name| EphemeralOwner {
                name: NodeName::parse(name).expect("name"),
                join_key_id: 999,
                hostname: "prior-host".to_owned(),
            }),
        });
    }

    let mut batch_state = base.clone();
    let mut seq_state = base.clone();
    let initial_selector_gen = base.selector_generation;

    let batch_changes = server
        .reap_locked(&mut batch_state, now)
        .expect("batch reap_locked");
    let seq_changes = sequential_reap_locked(&mut seq_state, now);

    assert_eq!(batch_changes, seq_changes);
    assert_eq!(batch_state.nodes, seq_state.nodes);
    assert_eq!(batch_state.join_keys, seq_state.join_keys);
    assert_eq!(batch_state.tombstones, seq_state.tombstones);
    assert_eq!(batch_state.child_leaves, seq_state.child_leaves);
    assert!(batch_state.selector_generation > initial_selector_gen);
    assert!(seq_state.selector_generation > initial_selector_gen);

    // Confirm duplicate-name reclaim invariants explicitly.
    let dup_ephem_owners: Vec<&EphemeralOwner> = batch_state
        .tombstones
        .iter()
        .filter_map(|t| t.ephemeral_owner.as_ref())
        .filter(|o| o.name.as_str() == "dup-ephem")
        .collect();
    assert_eq!(dup_ephem_owners.len(), 1);
    assert_eq!(dup_ephem_owners[0].join_key_id, 21);
    assert_eq!(dup_ephem_owners[0].hostname, "host-b");

    let dup_perm_owners: Vec<&EphemeralOwner> = batch_state
        .tombstones
        .iter()
        .filter_map(|t| t.ephemeral_owner.as_ref())
        .filter(|o| o.name.as_str() == "dup-perm")
        .collect();
    assert!(dup_perm_owners.is_empty());

    let keep_first_owners: Vec<&EphemeralOwner> = batch_state
        .tombstones
        .iter()
        .filter_map(|t| t.ephemeral_owner.as_ref())
        .filter(|o| o.name.as_str() == "keep-first")
        .collect();
    assert_eq!(keep_first_owners.len(), 1);

    // Also check exact equivalence for Removed and Replaced reasons via
    // remove_nodes_and_children.
    for reason in [TombstoneReason::Removed, TombstoneReason::Replaced] {
        let mut batch_r = base.clone();
        let mut seq_r = base.clone();
        let targets = [
            p1,
            NodeId::from_bytes(node_key(30)),
            NodeId::from_bytes(node_key(31)),
        ];
        let b_removed = remove_nodes_and_children(&mut batch_r, &targets, reason, now, 1000);
        let mut s_removed = 0;
        for &target in &targets {
            s_removed += sequential_remove_node_and_children(&mut seq_r, target, reason, now, 1000);
        }
        assert_eq!(b_removed, s_removed);
        assert_eq!(batch_r.nodes, seq_r.nodes);
        assert_eq!(batch_r.join_keys, seq_r.join_keys);
        assert_eq!(batch_r.tombstones, seq_r.tombstones);
        assert_eq!(batch_r.child_leaves, seq_r.child_leaves);
        assert!(batch_r.selector_generation > initial_selector_gen);
    }

    let _ = fs::remove_dir_all(&directory);
}

#[test]
fn reap_locked_batch_scales_linearly() {
    let (directory, _report) = initialized("reap-batch-scale");
    let server = Server::open(&directory).expect("open");
    let now = unix_now() + 10_000;

    let mut state_2500 = seed_scale_state(&server, MAX_NODES, 2_500, 2_000, MAX_TOMBSTONES, now);
    let mut state_5000 = seed_scale_state(&server, MAX_NODES, 5_000, 2_000, MAX_TOMBSTONES, now);

    // Warm up allocator/caches once with a small state.
    let mut warmup = seed_scale_state(&server, 200, 100, 50, 100, now);
    let _ = server.reap_locked(&mut warmup, now).expect("warmup");

    let t0 = Instant::now();
    let removed_2500 = server.reap_locked(&mut state_2500, now).expect("reap 2500");
    let elapsed_2500 = t0.elapsed();

    let t1 = Instant::now();
    let removed_5000 = server.reap_locked(&mut state_5000, now).expect("reap 5000");
    let elapsed_5000 = t1.elapsed();

    assert_eq!(state_2500.nodes.len(), MAX_NODES - 2_500);
    assert_eq!(state_5000.nodes.len(), MAX_NODES - 5_000);
    assert_eq!(state_5000.tombstones.len(), MAX_TOMBSTONES);
    assert_eq!(removed_2500, 2_500 + (2_000 - MAX_EXPIRED_CHILD_KEYS));
    assert_eq!(removed_5000, 5_000 + (2_000 - MAX_EXPIRED_CHILD_KEYS));

    // Even in unoptimized debug builds, the linear pass for N=10,000, R=5,000
    // completes in tens of milliseconds; quadratic Vec::remove takes seconds.
    assert!(
        elapsed_5000 < Duration::from_secs(1),
        "reap_locked(N=10000, R=5000) took {elapsed_5000:?}, exceeding linear budget"
    );
    let ratio = elapsed_5000.as_secs_f64() / elapsed_2500.as_secs_f64().max(1e-6);
    assert!(
        ratio < 2.5,
        "doubling R from 2500 to 5000 scaled by {ratio:.2}x ({elapsed_2500:?} -> {elapsed_5000:?}), expected < 2.5x"
    );

    let _ = fs::remove_dir_all(&directory);
}

#[test]
#[ignore]
fn benchmark_reap_locked_before_and_after() {
    let (directory, _report) = initialized("reap-batch-bench");
    let server = Server::open(&directory).expect("open");
    let now = unix_now() + 10_000;

    for expired in [2_000usize, 2_500, 5_000] {
        let base = seed_scale_state(&server, MAX_NODES, expired, 2_000, MAX_TOMBSTONES, now);

        let mut seq_state = base.clone();
        let t_seq = Instant::now();
        let seq_removed = sequential_reap_locked(&mut seq_state, now);
        let seq_elapsed = t_seq.elapsed();

        let mut batch_state = base;
        let t_batch = Instant::now();
        let batch_removed = server
            .reap_locked(&mut batch_state, now)
            .expect("batch reap_locked");
        let batch_elapsed = t_batch.elapsed();

        assert_eq!(batch_removed, seq_removed);
        assert_eq!(batch_state.nodes.len(), seq_state.nodes.len());
        assert_eq!(batch_state.tombstones.len(), seq_state.tombstones.len());

        let speedup = seq_elapsed.as_secs_f64() / batch_elapsed.as_secs_f64().max(1e-9);
        println!(
            "N={} K=2000 T={} R={}: sequential={:?} batch={:?} speedup={:.1}x",
            MAX_NODES, MAX_TOMBSTONES, expired, seq_elapsed, batch_elapsed, speedup
        );
        if expired == 5_000 {
            assert!(
                speedup >= 10.0,
                "expected at least 10x speedup at R=5000, got {speedup:.2}x"
            );
        }
    }

    let _ = fs::remove_dir_all(&directory);
}
