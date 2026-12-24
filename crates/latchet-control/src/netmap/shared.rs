// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Latchet contributors

//! Peer entries encoded once per snapshot and shared between receivers.
//!
//! A whole map lists every peer a node may see, so a burst of first maps costs
//! one encoded peer entry per receiver and peer: four million entries when two
//! thousand nodes join at once, each built from a handful of small allocations.
//! Most receivers see a given peer exactly the same way, because the entry only
//! depends on the policy groups the receiver takes part in. Receivers with the
//! same groups form a class; the encoded entry of a peer is kept once per class and snapshot, and
//! a receiver's map is the concatenation of its class's entries.
//!
//! The output is the same bytes the per-receiver build produces. Anything the
//! class does not capture (a route relation, routes in the receiver's own map)
//! takes the per-receiver build instead.
//!
//! A join burst builds a new snapshot every few hundred milliseconds, each with
//! a handful of new nodes. A snapshot that kept its predecessor's compiled
//! policy, relays and lock material therefore starts each class from the
//! predecessor's entries of the records that did not change.

use std::collections::{BTreeSet, HashMap, HashSet};
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex, OnceLock};

use latchet_proto::control::LENGTH_PREFIX_LEN;
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::{NodeId, Tag};
use latchet_proto::limits::{MAX_CONTROL_FRAME, MAX_NETMAP_PEERS, MAX_NETMAP_REASSEMBLY};
use latchet_proto::names::{validate_names, NameEntry, NameSource, NameTarget, MAX_NAME_TARGETS};
use latchet_proto::netmap::{NetmapError, Peer, RelayId};

use super::{
    buffers, encode_map_event, frame_push, netmap_too_large, MapCredentials, NetmapContext,
    NodeRecord, NodeSource,
};
use crate::{NetmapKind, NetmapPush};

/// Encoded bytes kept per snapshot, across all classes.
///
/// One class of a two thousand node network holds about half a megabyte. A
/// network whose receivers mostly differ in their groups would need one copy
/// per receiver; past this budget the remaining entries are built per receiver
/// as before, so the memory stays bounded whatever the policy looks like.
const SHARED_PEER_BYTES: usize = 16 * 1024 * 1024;

/// What a peer entry depends on besides the peer: the receiver's policy
/// groups.
#[derive(Clone, PartialEq, Eq, Hash)]
struct ClassKey {
    groups: Vec<(usize, bool, bool)>,
}

/// One class's entries, indexed by node position in the snapshot.
struct ClassEntries {
    /// Candidate peers in map order: the peers the class can see, plus the
    /// node that founded the class, which the other members may see.
    order: Vec<usize>,
    /// What the class sees of each node, filled on first use by whichever
    /// receiver asks first.
    slots: Vec<OnceLock<Slot>>,
    /// Whether distinct members of this class have outbound access to each
    /// other.
    intra_out: bool,
    /// Outbound-visible targets for every custom name definition, sorted by
    /// name and filled once per class and snapshot.
    names: OnceLock<Vec<CachedName>>,
}

/// Precomputed class-level targets for one `NameDef`.
struct CachedName {
    /// Position of the definition in `MapInputs::names`.
    def_index: usize,
    /// Up to `MAX_NAME_TARGETS` outbound-visible class targets, sorted by key.
    targets: Vec<NodeId>,
}

/// One node as a class sees it.
#[derive(Clone)]
enum Slot {
    /// The class does not see the node.
    Hidden,
    /// The encoded peer entry, and whether the class has outbound access to it.
    Entry { bytes: Arc<[u8]>, allow_out: bool },
    /// The entry does not validate; every receiver of the class fails alike.
    Invalid(String),
    /// The snapshot's byte budget was spent before this entry; receivers that
    /// need it are built on their own.
    OverBudget,
}

/// The shared entries of one snapshot.
pub struct SharedPeers {
    classes: Mutex<HashMap<ClassKey, Arc<ClassEntries>>>,
    bytes: AtomicUsize,
    previous: OnceLock<Previous>,
}

/// The predecessor's entries a snapshot may start from.
struct Previous {
    classes: HashMap<ClassKey, Arc<ClassEntries>>,
    /// For each node of this snapshot, its position in the predecessor when
    /// its record is the one the predecessor encoded from.
    carried: Vec<Option<u32>>,
}

impl Default for SharedPeers {
    fn default() -> Self {
        Self {
            classes: Mutex::new(HashMap::new()),
            bytes: AtomicUsize::new(0),
            previous: OnceLock::new(),
        }
    }
}

impl SharedPeers {
    pub fn new() -> Self {
        Self::default()
    }

    /// Lets this snapshot reuse the entries its predecessor encoded.
    ///
    /// Only a predecessor with the same compiled policy, relays and lock
    /// material qualifies, because those are the inputs an entry takes from
    /// outside its own record; `same` tells whether a record is the one the
    /// predecessor encoded. Entries the predecessor itself carried over are not
    /// passed on unless one of its receivers used them, so no snapshot keeps a
    /// chain of older ones alive.
    pub fn continue_from<N: NodeSource>(
        &self,
        previous: &SharedPeers,
        previous_context: &NetmapContext<'_, N>,
        context: &NetmapContext<'_, N>,
        same: fn(&N, &N) -> bool,
    ) {
        let inputs = &previous_context.inputs;
        if !std::ptr::eq(inputs.compiled, context.inputs.compiled)
            || inputs.relays != context.inputs.relays
            || inputs.lock != context.inputs.lock
        {
            return;
        }
        let classes = previous
            .classes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .clone();
        // Both snapshots are alive here, so `same` compares the records the
        // predecessor's entries were encoded from; nothing of the predecessor
        // but its entries is kept.
        let carried = context
            .nodes
            .iter()
            .map(|node| {
                let old = *previous_context.index.get(&node.netmap_node().id)?;
                let old_node = previous_context.nodes.get(old)?;
                same(old_node, node).then_some(old as u32)
            })
            .collect();
        let _ = self.previous.set(Previous { classes, carried });
    }

    /// True when this snapshot starts from its predecessor's entries.
    pub fn continues(&self) -> bool {
        self.previous.get().is_some()
    }

    /// Encoded bytes held for this snapshot.
    pub fn cached_bytes(&self) -> usize {
        self.bytes.load(Ordering::Relaxed)
    }
}

impl<N: NodeSource> NetmapContext<'_, N> {
    /// Builds, encodes and frames one whole map, sharing peer entries with the
    /// receivers that see the network the same way.
    pub fn push_full_shared(
        &self,
        shared: &SharedPeers,
        receiver: NodeId,
        credentials: MapCredentials,
    ) -> Result<NetmapPush, ErrorObject> {
        let node = self
            .node(receiver)
            .ok_or_else(|| ErrorObject::from_code(ErrorCode::Unauthorized))?;
        // Receivers of one class see the same peers, unless a shared node has
        // no room for some of them.
        if self
            .left_out
            .is_some_and(|left_out| left_out.values().any(|nodes| nodes.contains(&receiver)))
        {
            return self.push_full(receiver, credentials);
        }
        let Some(class) = self.class_entries(shared, node) else {
            return self.push_full(receiver, credentials);
        };
        let (map_relays, relay_ids) = self.receiver_relays();
        // The first pass fills the entries and measures them; the second copies
        // them straight into the frame. No list of the entries is collected in
        // between: every allocation here contends on the allocator with the
        // other build workers.
        let mut count = 0usize;
        let mut length = 0usize;
        // Positions are compared instead of ids: reading every peer's record
        // only to skip the receiver costs a cache miss per peer and map.
        let own = self.index.get(&receiver).copied();
        for &position in &class.order {
            if Some(position) == own {
                continue;
            }
            // A worker that reaches an entry another one is encoding waits for
            // it instead of encoding it as well: right after a policy change
            // every worker starts on the same class at once.
            let slot = class.slots[position].get_or_init(|| {
                let peer = self.nodes[position].netmap_node();
                self.encode_slot(shared, node, peer, &relay_ids)
            });
            match slot {
                Slot::Hidden => {}
                Slot::Entry { bytes, .. } => {
                    length += bytes.len() + 1;
                    count += 1;
                }
                Slot::Invalid(reason) => return Err(map_invalid(reason)),
                Slot::OverBudget => return self.push_full(receiver, credentials),
            }
        }
        if count > MAX_NETMAP_PEERS {
            return Err(map_invalid("too many peers"));
        }
        // Everything outside the peer list goes through the ordinary build and
        // its validation; the entries were validated when they were encoded.
        // A node with routes has no class, so the route check against the peer
        // list, which this map does not carry, never runs here.
        let mut map = self.assemble(node, Vec::new(), map_relays, credentials, false)?;
        let names = self.receiver_names(&class, own, node);
        if !names.is_empty() {
            validate_names(&names)
                .map_err(|error| map_invalid(&NetmapError::from(error).to_string()))?;
            map.names = Some(names);
        }
        let skeleton = encode_map_event(&map)?;
        let marker = b"\"peers\":[]";
        let mut found = skeleton
            .windows(marker.len())
            .enumerate()
            .filter(|(_, window)| *window == marker)
            .map(|(offset, _)| offset);
        let (Some(offset), None) = (found.next(), found.next()) else {
            return Err(map_invalid("no single peer list"));
        };
        let split = offset + marker.len() - 1;
        let total = skeleton.len() + length;
        if total > MAX_NETMAP_REASSEMBLY {
            return Err(netmap_too_large());
        }
        let payload_len = total - usize::from(count > 0);
        // A map that fits one frame is written behind its length prefix in the
        // buffer that goes to the connection, so the payload is never copied
        // into a second buffer of the same size.
        let single = payload_len <= MAX_CONTROL_FRAME;
        let prefix = if single { LENGTH_PREFIX_LEN } else { 0 };
        let mut out = buffers::take(prefix + payload_len);
        if single {
            out.extend_from_slice(&(payload_len as u32).to_be_bytes());
        }
        out.extend_from_slice(&skeleton[..split]);
        let mut first = true;
        for &position in &class.order {
            if Some(position) == own {
                continue;
            }
            let Some(Slot::Entry { bytes, .. }) = class.slots[position].get() else {
                continue;
            };
            if !first {
                out.push(b',');
            }
            first = false;
            out.extend_from_slice(bytes);
        }
        out.extend_from_slice(&skeleton[split..]);
        if !single {
            return frame_push(map.version, NetmapKind::Full, out);
        }
        Ok(NetmapPush {
            version: map.version,
            kind: NetmapKind::Full,
            frames: vec![out],
            bytes: payload_len,
        })
    }

    /// Computes the class-wide outbound-visible targets for every custom name
    /// definition once per class and snapshot.
    fn build_class_names(&self, class: &ClassEntries, own: Option<usize>) -> Vec<CachedName> {
        let mut visible_keys: HashSet<NodeId> = HashSet::with_capacity(class.order.len());
        let mut by_tag: HashMap<&Tag, Vec<NodeId>> = HashMap::new();
        for &position in &class.order {
            // The receiver that initializes this cache skipped its own slot in
            // the peer loop; its outbound visibility to the rest of the class
            // is decided by whether the class has intra-class outbound access.
            let allow_out = if Some(position) == own {
                class.intra_out
            } else {
                matches!(
                    class.slots[position].get(),
                    Some(Slot::Entry {
                        allow_out: true,
                        ..
                    })
                )
            };
            if !allow_out {
                continue;
            }
            let peer = self.nodes[position].netmap_node();
            visible_keys.insert(peer.id);
            for tag in peer.tags {
                by_tag.entry(tag).or_default().push(peer.id);
            }
        }
        // Only the smallest MAX_NAME_TARGETS ids per tag can ever survive the
        // per-name cap after unioning with other sources.
        for ids in by_tag.values_mut() {
            ids.sort_unstable();
            ids.dedup();
            ids.truncate(MAX_NAME_TARGETS);
        }
        let mut cached: Vec<CachedName> = self
            .inputs
            .names
            .iter()
            .enumerate()
            .map(|(def_index, def)| {
                let mut targets: BTreeSet<NodeId> = BTreeSet::new();
                for source in &def.targets {
                    match source {
                        NameSource::Node { key } => {
                            if visible_keys.contains(key) {
                                targets.insert(*key);
                            }
                        }
                        NameSource::Tag { tag } => {
                            if let Some(ids) = by_tag.get(tag) {
                                targets.extend(ids.iter().copied());
                            }
                        }
                    }
                }
                CachedName {
                    def_index,
                    targets: targets.into_iter().take(MAX_NAME_TARGETS).collect(),
                }
            })
            .collect();
        cached.sort_by(|left, right| {
            self.inputs.names[left.def_index]
                .name
                .cmp(&self.inputs.names[right.def_index].name)
        });
        cached
    }

    /// Resolves one receiver's custom names from the class cache, merging the
    /// receiver itself when the class lacks intra-class outbound access.
    fn receiver_names(
        &self,
        class: &ClassEntries,
        own: Option<usize>,
        node: NodeRecord<'_>,
    ) -> Vec<NameEntry> {
        if self.inputs.names.is_empty() {
            return Vec::new();
        }
        let cached = class
            .names
            .get_or_init(|| self.build_class_names(class, own));
        let mut entries = Vec::with_capacity(cached.len());
        for item in cached {
            let def = &self.inputs.names[item.def_index];
            let matches_self = !class.intra_out
                && def.targets.iter().any(|source| match source {
                    NameSource::Node { key } => *key == node.id,
                    NameSource::Tag { tag } => node.tags.contains(tag),
                });
            if !matches_self {
                if item.targets.is_empty() {
                    continue;
                }
                entries.push(NameEntry {
                    name: def.name.clone(),
                    targets: item
                        .targets
                        .iter()
                        .map(|&key| NameTarget::Node { key })
                        .collect(),
                });
                continue;
            }
            let mut targets = Vec::with_capacity((item.targets.len() + 1).min(MAX_NAME_TARGETS));
            match item.targets.binary_search(&node.id) {
                Ok(_) => {
                    targets.extend(item.targets.iter().map(|&key| NameTarget::Node { key }));
                }
                Err(pos) if pos < MAX_NAME_TARGETS => {
                    targets.extend(
                        item.targets[..pos]
                            .iter()
                            .map(|&key| NameTarget::Node { key }),
                    );
                    targets.push(NameTarget::Node { key: node.id });
                    let remaining = MAX_NAME_TARGETS - targets.len();
                    targets.extend(
                        item.targets[pos..]
                            .iter()
                            .take(remaining)
                            .map(|&key| NameTarget::Node { key }),
                    );
                }
                Err(_) => {
                    targets.extend(item.targets.iter().map(|&key| NameTarget::Node { key }));
                }
            }
            entries.push(NameEntry {
                name: def.name.clone(),
                targets,
            });
        }
        entries
    }

    /// Encodes one entry for a class, within the snapshot's byte budget.
    fn encode_slot(
        &self,
        shared: &SharedPeers,
        node: NodeRecord<'_>,
        peer: NodeRecord<'_>,
        relay_ids: &BTreeSet<RelayId>,
    ) -> Slot {
        let Some(entry) = self.peer_entry(node, peer, relay_ids) else {
            return Slot::Hidden;
        };
        let allow_out = !entry.allow_out.is_empty();
        let encoded = match encode_peer(&entry) {
            Ok(encoded) => encoded,
            Err(reason) => return Slot::Invalid(reason),
        };
        let size = encoded.len();
        if shared.bytes.fetch_add(size, Ordering::Relaxed) + size > SHARED_PEER_BYTES {
            shared.bytes.fetch_sub(size, Ordering::Relaxed);
            return Slot::OverBudget;
        }
        Slot::Entry {
            bytes: Arc::from(encoded),
            allow_out,
        }
    }

    /// The class of one receiver in this snapshot, created on first use.
    fn class_entries(
        &self,
        shared: &SharedPeers,
        node: NodeRecord<'_>,
    ) -> Option<Arc<ClassEntries>> {
        let groups = self.inputs.compiled.view_class(node.id)?;
        let intra_out = groups
            .iter()
            .any(|&(_, is_source, is_destination)| is_source && is_destination);
        let key = ClassKey { groups };
        let mut classes = shared
            .classes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(class) = classes.get(&key) {
            return Some(Arc::clone(class));
        }
        // The founder's visible peers plus the founder itself cover every
        // member's visible peers: a member differs from the founder only in
        // which of the two of them it is.
        let mut order: Vec<usize> = self
            .inputs
            .compiled
            .visible_peers(node.id)
            .into_iter()
            .chain(std::iter::once(node.id))
            .filter_map(|id| self.index.get(&id).copied())
            .collect();
        // The per-receiver build lists peers by id and then sorts them by name
        // with a stable sort; doing the same keeps equal names in the same order.
        order.sort_by_key(|&position| self.nodes[position].netmap_node().id);
        order.sort_by(|&left, &right| {
            self.nodes[left]
                .netmap_node()
                .name
                .as_str()
                .cmp(self.nodes[right].netmap_node().name.as_str())
        });
        let slots: Vec<OnceLock<Slot>> = (0..self.nodes.len()).map(|_| OnceLock::new()).collect();
        if let Some(previous) = shared.previous.get() {
            if let Some(carried) = previous.classes.get(&key) {
                for (slot, old) in slots.iter().zip(&previous.carried) {
                    let Some(old) = old else {
                        continue;
                    };
                    // The byte budget is this snapshot's own.
                    match carried.slots[*old as usize].get() {
                        None | Some(Slot::OverBudget) => {}
                        Some(entry) => {
                            let _ = slot.set(entry.clone());
                        }
                    }
                }
            }
        }
        let class = Arc::new(ClassEntries {
            order,
            slots,
            intra_out,
            names: OnceLock::new(),
        });
        classes.insert(key, Arc::clone(&class));
        Some(class)
    }
}

/// Encodes one peer entry exactly as it appears inside a map's peer list.
fn encode_peer(peer: &Peer) -> Result<Vec<u8>, String> {
    peer.validate().map_err(|error| error.to_string())?;
    serde_json::to_vec(peer).map_err(|_| "a peer entry did not encode".to_owned())
}

fn map_invalid(reason: &str) -> ErrorObject {
    ErrorObject::new(
        ErrorCode::Internal,
        format!("The server produced a network map that does not validate: {reason}."),
    )
}
