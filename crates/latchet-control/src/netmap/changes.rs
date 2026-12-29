// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Latchet contributors

//! What changed between network map versions.
//!
//! A delta push is only possible while the server still remembers how a
//! receiver's version became the newest one. This module keeps that record: for
//! every map version it stores which node entries changed and whether anything
//! outside the peer list changed. It also bounds itself, because a busy network
//! produces a version per change and the record must not grow with uptime.
//!
//! The log is written by one place (the map snapshot builder) and read by every
//! push, so the caller guards it; it holds no lock itself.

use std::collections::{BTreeSet, VecDeque};

use latchet_proto::identity::{NodeId, Tag};
use latchet_proto::limits::{MAX_NETMAP_CHANGE_RECORDS, MAX_NETMAP_CHANGE_VERSIONS};
use latchet_proto::names::{NameDef, NameSource};

use std::collections::HashSet;
use std::sync::Arc;

use super::{NetmapContext, NodeSource};

/// Snapshot information used to decide whether a delta is safe.
#[derive(Clone, Copy)]
pub struct SnapshotVersion {
    pub valid_second: Option<u64>,
    pub policy_generation: u64,
    pub key_switch: Option<(NodeId, u64)>,
}

/// Computes one step before the caller publishes the snapshot.
///
/// Keep unchanged records in the same allocation across snapshots so a join or
/// leave only copies that one record. A compile can also change routes or
/// ingress for an otherwise unchanged receiver, which requires a full map.
pub fn change_between<N: NodeSource>(
    previous: Option<(&NetmapContext<'_, Arc<N>>, SnapshotVersion)>,
    current: &NetmapContext<'_, Arc<N>>,
    current_version: SnapshotVersion,
    force_full: u64,
) -> NetmapChange {
    let (previous, previous_version) = match previous {
        Some((context, version)) => (Some(context), version),
        None => (None, current_version),
    };
    let mut changed = Vec::new();
    let mut removed = Vec::new();
    // The custom names a receiver sees depend on which nodes exist and on their
    // tags, and a delta carries neither the names nor a change to them.
    let mut names_need_full = false;
    if let Some(previous) = previous {
        let mut keys: HashSet<NodeId> = HashSet::with_capacity(current.nodes.len());
        let mut changed_set: HashSet<NodeId> = HashSet::new();
        for node in current.nodes {
            let id = node.netmap_node().id;
            keys.insert(id);
            let unchanged = previous
                .index
                .get(&id)
                .is_some_and(|position| Arc::ptr_eq(&previous.nodes[*position], node));
            if !unchanged {
                changed.push(id);
                changed_set.insert(id);
                let before_tags = previous
                    .index
                    .get(&id)
                    .map(|position| previous.nodes[*position].netmap_node().tags);
                names_need_full |= match before_tags {
                    None => names_mention(current.inputs.names, id, node.netmap_node().tags),
                    Some(before) => {
                        before != node.netmap_node().tags
                            && (names_mention(current.inputs.names, id, before)
                                || names_mention(current.inputs.names, id, node.netmap_node().tags))
                    }
                };
            }
        }
        removed.extend(
            previous
                .nodes
                .iter()
                .map(|node| node.netmap_node().id)
                .filter(|id| !keys.contains(id)),
        );
        for id in &removed {
            if let Some(position) = previous.index.get(id) {
                names_need_full |= names_mention(
                    previous.inputs.names,
                    *id,
                    previous.nodes[*position].netmap_node().tags,
                );
            }
        }
        // Who a shared node has room for decides who sees it, and neither its
        // record nor the policy shows a change there.
        for left_out in [previous.left_out, current.left_out].into_iter().flatten() {
            for &shared in left_out.keys() {
                let nodes = |context: &NetmapContext<'_, Arc<N>>| {
                    context.left_out.and_then(|all| all.get(&shared)).cloned()
                };
                if keys.contains(&shared)
                    && nodes(previous) != nodes(current)
                    && changed_set.insert(shared)
                {
                    changed.push(shared);
                }
            }
        }
        // A node record can be unchanged while the map a node receives
        // changes: routes_in/routes_out and ingress come from the compiled
        // policy, not from the record, and a new or removed route source
        // recompiles them for existing nodes. A delta never carries the
        // receiver's own self, so such a receiver must be marked changed
        // (chain.touches then makes its push a whole map); other receivers
        // still get the delta.
        let before = previous.inputs.compiled;
        let after = current.inputs.compiled;
        if previous_version.policy_generation == current_version.policy_generation
            && !std::ptr::eq(before, after)
        {
            // Include nodes entering or leaving the compile and existing nodes
            // whose name or tags changed while an older compile was served.
            for id in before
                .covered_node_ids()
                .filter(|&id| after.selector_input(id).is_none())
                .chain(
                    after
                        .covered_node_ids()
                        .filter(|&id| before.selector_input(id) != after.selector_input(id)),
                )
            {
                if changed_set.insert(id) {
                    changed.push(id);
                }
                // A node entering or leaving the compile becomes visible or
                // hidden to receivers without its record changing, and a name
                // that points at it then changes for them.
                let tags = |context: &NetmapContext<'_, Arc<N>>| {
                    context
                        .index
                        .get(&id)
                        .map(|position| context.nodes[*position].netmap_node().tags.to_vec())
                };
                names_need_full |= tags(current)
                    .is_some_and(|tags| names_mention(current.inputs.names, id, &tags))
                    || tags(previous)
                        .is_some_and(|tags| names_mention(previous.inputs.names, id, &tags));
            }
            for node in current.nodes {
                let id = node.netmap_node().id;
                if changed_set.contains(&id) {
                    continue;
                }
                let differs = previous.inputs.compiled.routes_in_for(id)
                    != current.inputs.compiled.routes_in_for(id)
                    || previous.inputs.compiled.routes_out_for(id)
                        != current.inputs.compiled.routes_out_for(id)
                    || previous.inputs.compiled.ingress_for(id)
                        != current.inputs.compiled.ingress_for(id);
                if differs {
                    changed.push(id);
                    changed_set.insert(id);
                }
            }
        }
    }
    NetmapChange {
        base: previous.map_or(current.inputs.version.saturating_sub(1), |previous| {
            previous.inputs.version
        }),
        base_now: previous.map_or(current.inputs.now, |previous| previous.inputs.now),
        version: current.inputs.version,
        changed,
        removed,
        full: names_need_full
            || previous.is_none_or(|previous| {
                change_is_full(
                    previous,
                    current,
                    previous_version,
                    current_version,
                    force_full,
                )
            }),
        now: current.inputs.now,
    }
}

/// True when a custom name points at this node by key or at one of its tags.
fn names_mention(names: &[NameDef], node: NodeId, tags: &[Tag]) -> bool {
    names.iter().any(|def| {
        def.targets.iter().any(|source| match source {
            NameSource::Node { key } => *key == node,
            NameSource::Tag { tag } => tags.contains(tag),
        })
    })
}

/// True when a snapshot step includes a change that a delta cannot carry.
pub fn change_is_full<N: NodeSource>(
    previous: &NetmapContext<'_, N>,
    current: &NetmapContext<'_, N>,
    previous_version: SnapshotVersion,
    current_version: SnapshotVersion,
    force_full_upto: u64,
) -> bool {
    current_version.valid_second.is_some()
        || previous_version.valid_second.is_some()
        || current_version.policy_generation != previous_version.policy_generation
        || current.inputs.relays != previous.inputs.relays
        || current.inputs.network != previous.inputs.network
        || current.inputs.names != previous.inputs.names
        || current.multihop_offers() != previous.multihop_offers()
        || current_version.key_switch != previous_version.key_switch
        || current.inputs.lock != previous.inputs.lock
        || previous.inputs.version < force_full_upto
}

/// One step from a map version to the next.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NetmapChange {
    /// The version a receiver must have applied for this step to apply.
    pub base: u64,
    /// The clock second the base snapshot was built at.
    ///
    /// A delta leaves the receiver's relay ticket alone, so the server has to
    /// know how old the map the receiver applied is: that map's ticket expires
    /// one ticket lifetime after this second.
    pub base_now: u64,
    /// The version this step produces.
    pub version: u64,
    /// Node entries that were added or updated.
    pub changed: Vec<NodeId>,
    /// Node entries that were removed.
    pub removed: Vec<NodeId>,
    /// True when something outside the peer list changed: the compiled policy,
    /// the relays, the network, the announced server key, the lock material, or
    /// a version raised to refresh relay tickets.
    ///
    /// A chain that contains one of these cannot be sent as a delta.
    pub full: bool,
    /// The clock second the target snapshot was built at, used to decide whether
    /// the receiver's relay ticket is still fresh enough to keep using it.
    pub now: u64,
}

impl NetmapChange {
    /// The number of node records this step keeps alive.
    pub fn records(&self) -> usize {
        self.changed.len() + self.removed.len()
    }
}

/// The steps that take one receiver from its version to the newest one.
pub struct Chain<'a> {
    steps: Vec<&'a NetmapChange>,
}

impl Chain<'_> {
    /// The steps, oldest first.
    pub fn steps(&self) -> &[&NetmapChange] {
        &self.steps
    }

    /// The version the chain starts at.
    pub fn base(&self) -> u64 {
        self.steps[0].base
    }

    /// The version the chain produces.
    pub fn version(&self) -> u64 {
        self.steps[self.steps.len() - 1].version
    }

    /// The clock second the base snapshot of the chain was built at.
    pub fn base_now(&self) -> u64 {
        self.steps[0].base_now
    }

    /// The clock second of the newest snapshot in the chain.
    pub fn now(&self) -> u64 {
        self.steps[self.steps.len() - 1].now
    }

    /// Every node id the chain names, changed or removed, once each.
    pub fn node_ids(&self) -> Vec<NodeId> {
        let mut seen = BTreeSet::new();
        for step in &self.steps {
            for id in step.changed.iter().chain(step.removed.iter()) {
                seen.insert(*id);
            }
        }
        seen.into_iter().collect()
    }

    /// True when the chain may have changed the receiver's own entry, which a
    /// delta cannot express: a delta never carries this node's own `self`.
    pub fn touches(&self, node: NodeId) -> bool {
        self.steps.iter().any(|step| {
            step.changed
                .iter()
                .chain(step.removed.iter())
                .any(|id| *id == node)
        })
    }
}

/// The bounded record of recent map versions.
#[derive(Debug, Default)]
pub struct ChangeLog {
    entries: VecDeque<NetmapChange>,
    records: usize,
}

impl ChangeLog {
    /// An empty log.
    pub fn new() -> Self {
        Self::default()
    }

    /// Records one step and enforces both bounds.
    ///
    /// The caller records every snapshot it builds, in version order. A step that
    /// does not continue the newest version (a rebuilt version, a cleared cache,
    /// a restart) breaks the chain, and a broken chain is recorded as a full step
    /// so no delta can be built across it. The oldest steps are dropped once
    /// either bound is exceeded.
    pub fn record(&mut self, mut change: NetmapChange) {
        match self.entries.back() {
            Some(last) if change.version <= last.version => {
                // The same or an older version came around again; nothing before
                // it can be trusted as a chain any more.
                self.clear();
                change.full = true;
            }
            Some(last) if change.base != last.version => {
                // A gap: the step does not start where the newest one ended, so a
                // receiver cannot be carried across it by a delta.
                change.full = true;
            }
            None => {
                // The first step after a restart or a cleared log has no base.
                change.full = true;
            }
            Some(_) => {}
        }
        self.records += change.records();
        self.entries.push_back(change);
        self.prune();
    }

    /// Forgets everything. Used when the node table cannot be compared with the
    /// previous version any more.
    pub fn clear(&mut self) {
        self.entries.clear();
        self.records = 0;
    }

    /// Forgets the newest step, for a caller that decided not to ship it.
    pub fn pop_newest(&mut self) -> Option<NetmapChange> {
        let change = self.entries.pop_back()?;
        self.records = self.records.saturating_sub(change.records());
        Some(change)
    }

    /// The number of recorded versions.
    pub fn versions(&self) -> usize {
        self.entries.len()
    }

    /// The number of node records the log keeps alive.
    pub fn records(&self) -> usize {
        self.records
    }

    /// The newest recorded version.
    pub fn newest_version(&self) -> Option<u64> {
        self.entries.back().map(|change| change.version)
    }

    /// The steps that take a receiver from its base version to the newest one.
    ///
    /// Returns `None` when no such chain is on record: the receiver is too far
    /// behind, the version was never recorded (a restart), a step in the chain is
    /// full, or the versions do not link up. The caller then sends a whole map.
    pub fn chain(&self, base: u64, version: u64) -> Option<Chain<'_>> {
        if base >= version {
            return None;
        }
        let mut steps: Vec<&NetmapChange> = Vec::new();
        let mut wanted = version;
        loop {
            let change = self
                .entries
                .iter()
                .rev()
                .find(|candidate| candidate.version == wanted)?;
            if change.full {
                return None;
            }
            steps.push(change);
            if change.base == base {
                break;
            }
            if change.base < base {
                return None;
            }
            wanted = change.base;
        }
        steps.reverse();
        Some(Chain { steps })
    }

    /// Drops the oldest steps until both bounds hold.
    fn prune(&mut self) {
        while self.entries.len() > MAX_NETMAP_CHANGE_VERSIONS
            || self.records > MAX_NETMAP_CHANGE_RECORDS
        {
            let Some(change) = self.entries.pop_front() else {
                break;
            };
            self.records = self.records.saturating_sub(change.records());
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn id(byte: u8) -> NodeId {
        NodeId::from_slice(&[byte; 32]).unwrap()
    }

    fn step(base: u64, version: u64, changed: usize) -> NetmapChange {
        let ids: Vec<u8> = (0..changed).map(|index| index as u8).collect();
        step_ids(base, version, &ids)
    }

    fn step_ids(base: u64, version: u64, ids: &[u8]) -> NetmapChange {
        NetmapChange {
            base,
            base_now: 1_760_000_000 + base,
            version,
            changed: ids.iter().map(|byte| id(*byte)).collect(),
            removed: Vec::new(),
            full: false,
            now: 1_760_000_000 + version,
        }
    }

    /// A log whose first step (the one that starts the chain) is already in.
    fn log_with_chain(steps: usize) -> ChangeLog {
        let mut log = ChangeLog::new();
        log.record(step(9, 10, 1));
        for index in 0..steps {
            let base = 10 + index as u64;
            log.record(step(base, base + 1, 1));
        }
        log
    }

    #[test]
    fn a_chain_links_consecutive_versions() {
        let mut log = ChangeLog::new();
        // The first step after a start has no base and is full.
        log.record(step(9, 10, 1));
        assert!(log.chain(9, 10).is_none());
        log.record(step_ids(10, 11, &[2, 3]));
        log.record(step_ids(11, 12, &[4]));
        let chain = log.chain(10, 12).expect("the chain is on record");
        assert_eq!(chain.base(), 10);
        assert_eq!(chain.version(), 12);
        assert_eq!(chain.now(), 1_760_000_012);
        assert_eq!(chain.base_now(), 1_760_000_010);
        assert_eq!(chain.steps().len(), 2);
        assert_eq!(
            chain.node_ids(),
            vec![id(2), id(3), id(4)],
            "one id per changed record, deduplicated and sorted"
        );
        assert!(chain.touches(id(2)));
        assert!(!chain.touches(id(9)));
    }

    #[test]
    fn a_gap_in_the_versions_breaks_the_chain() {
        let mut log = ChangeLog::new();
        log.record(step(9, 10, 1));
        log.record(step(10, 11, 1));
        // The next snapshot starts at a version the log never produced, so the
        // step cannot follow the newest one and is recorded as full.
        log.record(step(12, 13, 1));
        assert!(log.chain(10, 13).is_none());
        assert!(log.chain(11, 13).is_none());
        assert!(log.chain(12, 13).is_none());
        // The step before the gap is still usable.
        assert!(log.chain(10, 11).is_some());
    }

    #[test]
    fn a_version_jump_without_a_gap_is_one_chain_step() {
        let mut log = ChangeLog::new();
        log.record(step(9, 10, 1));
        // A snapshot may be built for a version several changes ahead; the step
        // carries every change in between, so a receiver can cross it.
        log.record(step(10, 13, 1));
        assert!(log.chain(10, 13).is_some());
        assert!(log.chain(9, 10).is_none(), "the first step has no base");
    }

    #[test]
    fn a_full_step_in_the_middle_breaks_the_chain() {
        let mut log = ChangeLog::new();
        log.record(step(9, 10, 1));
        log.record(step(10, 11, 1));
        let mut full = step(11, 12, 1);
        full.full = true;
        log.record(full);
        assert!(log.chain(10, 12).is_none());
        assert!(log.chain(11, 12).is_none());
        assert!(log.chain(10, 11).is_some());
    }

    #[test]
    fn a_receiver_outside_the_log_gets_no_chain() {
        let log = log_with_chain(2);
        assert!(log.chain(5, 12).is_none(), "too far behind");
        assert!(log.chain(12, 11).is_none(), "walking backwards");
        assert!(log.chain(11, 11).is_none(), "nothing to do");
        assert!(log.chain(11, 99).is_none(), "a version never recorded");
        assert!(log.chain(11, 12).is_some());
    }

    #[test]
    fn a_rebuilt_version_clears_the_log() {
        let mut log = log_with_chain(2);
        let before = log.versions();
        assert!(before >= 2);
        // A snapshot built again for a version that is not newer: nothing before
        // it can be a chain any more.
        log.record(step(11, 11, 1));
        assert_eq!(log.versions(), 1);
        assert_eq!(log.newest_version(), Some(11));
        assert_eq!(log.records(), 1);
    }

    #[test]
    fn the_version_bound_drops_the_oldest_steps() {
        let mut log = ChangeLog::new();
        log.record(step(0, 1, 1));
        for version in 1..=(MAX_NETMAP_CHANGE_VERSIONS as u64 + 5) {
            log.record(step(version, version + 1, 1));
        }
        assert_eq!(log.versions(), MAX_NETMAP_CHANGE_VERSIONS);
        assert!(
            log.chain(1, log.newest_version().unwrap()).is_none(),
            "a receiver behind the oldest kept step cannot be carried by a delta"
        );
        assert!(log
            .chain(
                log.newest_version().unwrap() - 1,
                log.newest_version().unwrap()
            )
            .is_some());
    }

    #[test]
    fn the_record_bound_drops_the_oldest_steps() {
        let mut log = ChangeLog::new();
        log.record(step(0, 1, 1));
        let per_step = 2_000;
        let steps = 120;
        for version in 1..=steps as u64 {
            log.record(step(version, version + 1, per_step));
        }
        assert!(
            log.records() <= MAX_NETMAP_CHANGE_RECORDS,
            "the record bound is what bounds the memory, not the version count"
        );
        assert!(log.versions() < steps + 1);
        // The newest step is always kept, so the next push still has a base.
        assert_eq!(log.newest_version(), Some(steps as u64 + 1));
    }

    #[test]
    fn popping_the_newest_step_restores_the_record_count() {
        let mut log = log_with_chain(1);
        let before = log.records();
        let popped = log.pop_newest().expect("a step was recorded");
        assert_eq!(log.records(), before - popped.records());
        assert_eq!(log.versions(), 1);
        assert!(log.pop_newest().is_some());
        assert!(log.pop_newest().is_none());
        assert_eq!(log.records(), 0);
    }

    #[test]
    fn a_step_that_names_no_nodes_is_still_a_step() {
        let mut log = ChangeLog::new();
        log.record(step(0, 1, 0));
        log.record(step(1, 2, 0));
        let chain = log.chain(1, 2).expect("an empty chain is a chain");
        assert!(chain.node_ids().is_empty());
        assert_eq!(chain.steps()[0].records(), 0);
        assert_eq!(log.records(), 0);
    }
}
