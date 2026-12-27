// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Latchet contributors

//! Network map assembly, version tracking, and delivery.

use std::collections::{BTreeSet, HashMap};
use std::io;
use std::sync::{Arc, OnceLock};

use latchet_policy::{CompiledPolicy, PolicyError};
use latchet_proto::control::{encode_frame, PushEvent, LENGTH_PREFIX_LEN, MIN_FRAME_LEN};
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::{NodeId, NodeName, Tag};
use latchet_proto::limits::{
    MAX_ALLOW_ENTRIES, MAX_MULTIHOP_OFFERS, MAX_MULTIHOP_SHARE, MAX_NETMAP_PARTS,
    MAX_NETMAP_PART_PAYLOAD, MAX_NETMAP_REASSEMBLY,
};
use latchet_proto::lock::GRANT_ID_LEN;
use latchet_proto::names::{
    node_ip6, NameDef, NameEntry, NameSource, NameTarget, MAX_NAME_TARGETS,
};
use latchet_proto::netmap::{
    Endpoint, IngressEndpoint, MultihopOffer, Netmap, NetmapDelta, NetmapPart, Network, Offers,
    Peer, PeerLock, Relay, RelayId, RelayTicket, SelfNode, ServerKeyNext, Service,
};
use latchet_proto::policy::AllowList;
use latchet_proto::relay::relay_wire_id;

use crate::{NetmapKind, NetmapPush, NetmapRequest};

mod buffers;
mod changes;
mod foreign;
mod shared;
#[cfg(test)]
mod tests;
pub use buffers::recycle;
pub use changes::{
    change_between, change_is_full, Chain, ChangeLog, NetmapChange, SnapshotVersion,
};
pub use foreign::{
    foreign_name, network_label, push_with_shared, ActiveShare, ForeignNode, LeftOut,
    ReceiverRelays, ReceiverState, SharedNode, SharedPush, SharedSource, SharedView,
};
pub use shared::SharedPeers;

/// The fields of a registered node used to build maps.
#[derive(Clone, Copy)]
pub struct NodeRecord<'a> {
    pub id: NodeId,
    pub name: &'a NodeName,
    pub tags: &'a [Tag],
    pub expires_at: Option<u64>,
    pub endpoints: &'a [Endpoint],
    pub home_relay: Option<&'a RelayId>,
    pub services: &'a [Service],
    pub online: bool,
    pub paused: bool,
    pub offers: &'a Offers,
}

/// Borrows the map fields from an already loaded record.
///
/// Implementations only project data so snapshot builders can reuse their node
/// allocations without copying fields or exposing their persistence model.
pub trait NodeSource {
    fn netmap_node(&self) -> NodeRecord<'_>;
}

impl NodeSource for NodeRecord<'_> {
    fn netmap_node(&self) -> NodeRecord<'_> {
        *self
    }
}

impl<T: NodeSource> NodeSource for Arc<T> {
    fn netmap_node(&self) -> NodeRecord<'_> {
        self.as_ref().netmap_node()
    }
}

/// Public proof chain as stored for one member.
#[derive(Debug, Clone, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct MemberProof {
    pub node: NodeId,
    pub grant: String,
    pub member: String,
}

/// Lock material, including pending revocations that make a delta unsafe.
#[derive(Clone, Copy, PartialEq, Eq)]
pub struct LockMaterial<'a> {
    pub network_key: NodeId,
    pub signed_policy: &'a str,
    pub members: &'a [MemberProof],
    pub revoked_grants: &'a [[u8; GRANT_ID_LEN]],
    pub revoked_nodes: &'a [NodeId],
}

/// Signed values prepared by the caller for this receiver and clock second.
pub struct MapCredentials {
    pub relay_ticket: RelayTicket,
    pub server_key_next: Option<ServerKeyNext>,
    /// Whether the receiver asked for standby routers; an older release
    /// rejects a route that carries them, so it gets the preferred router only.
    pub route_standby: bool,
}

/// Network-wide fields shared by every receiver of a snapshot.
pub struct MapInputs<'a> {
    pub relays: &'a [Relay],
    pub network: &'a Network,
    pub compiled: &'a CompiledPolicy,
    pub version: u64,
    pub now: u64,
    pub lock: Option<LockMaterial<'a>>,
    /// The custom names the administrator defined.
    pub names: &'a [NameDef],
}

/// Map assembly over an immutable node table and a matching id-to-position index.
pub struct NetmapContext<'a, N> {
    nodes: &'a [N],
    index: &'a HashMap<NodeId, usize>,
    inputs: MapInputs<'a>,
    multihop_offers: &'a [MultihopOffer],
    left_out: Option<&'a LeftOut>,
    /// Context-local fallback index used when no snapshot-level `SharedPeers`
    /// is attached.
    local_names: OnceLock<NameIndex>,
    /// Optional snapshot-level index borrowed from `SharedPeers`.
    shared_names: Option<&'a OnceLock<NameIndex>>,
}

impl<'a, N: NodeSource> NetmapContext<'a, N> {
    pub fn new(nodes: &'a [N], index: &'a HashMap<NodeId, usize>, inputs: MapInputs<'a>) -> Self {
        Self {
            nodes,
            index,
            inputs,
            multihop_offers: &[],
            left_out: None,
            local_names: OnceLock::new(),
            shared_names: None,
        }
    }

    /// Reuses the snapshot-level custom-name index held by `shared` across
    /// ephemeral contexts built from the same snapshot.
    pub fn with_shared_names(mut self, shared: &'a SharedPeers) -> Self {
        self.shared_names = Some(&shared.names);
        self
    }

    /// Hides shared nodes from the nodes that did not fit in their maps
    /// ([`ReceiverState::left_out`]).
    pub fn with_left_out(mut self, left_out: &'a LeftOut) -> Self {
        self.left_out = Some(left_out);
        self
    }

    /// Attaches candidate multihop relay-pair offers evaluated for this snapshot.
    ///
    /// Offers are emitted only when the receiver's signed relay ticket carries
    /// `mh: true` and both relays exist in the map.
    pub fn with_multihop_offers(mut self, offers: &'a [MultihopOffer]) -> Self {
        self.multihop_offers = offers;
        self
    }

    /// Returns the raw configured multihop offer slice for snapshot diffing.
    pub(crate) fn multihop_offers(&self) -> &[MultihopOffer] {
        self.multihop_offers
    }

    /// Builds and checks one receiver's full map against the reassembly bound.
    pub fn build_checked(
        &self,
        receiver: NodeId,
        credentials: MapCredentials,
    ) -> Result<Netmap, ErrorObject> {
        let map = self.build(receiver, credentials)?;
        encode_map_event(&map)?;
        Ok(map)
    }

    /// Builds, encodes and frames one full map.
    pub fn push_full(
        &self,
        receiver: NodeId,
        credentials: MapCredentials,
    ) -> Result<NetmapPush, ErrorObject> {
        let map = self.build(receiver, credentials)?;
        push_map(&map)
    }

    /// Builds, encodes and frames one full map while reusing `shared`'s
    /// snapshot-level custom-name index.
    pub(crate) fn push_full_with_shared(
        &self,
        receiver: NodeId,
        credentials: MapCredentials,
        shared: &SharedPeers,
    ) -> Result<NetmapPush, ErrorObject> {
        let node = self
            .node(receiver)
            .ok_or_else(|| ErrorObject::from_code(ErrorCode::Unauthorized))?;
        let map = self.build_node_with_shared(node, credentials, Some(shared))?;
        push_map(&map)
    }

    /// Builds one receiver's map from its already signed credentials.
    pub fn build(
        &self,
        receiver: NodeId,
        credentials: MapCredentials,
    ) -> Result<Netmap, ErrorObject> {
        let node = self
            .node(receiver)
            .ok_or_else(|| ErrorObject::from_code(ErrorCode::Unauthorized))?;
        self.build_node_with_shared(node, credentials, None)
    }
}

/// Tells the operator which pair lost ports, at most once a minute: every map
/// of every node in such a pair comes through here.
fn warn_ports_left_out(node: &NodeName, peer: &NodeName) {
    static LAST: std::sync::Mutex<Option<std::time::Instant>> = std::sync::Mutex::new(None);
    let now = std::time::Instant::now();
    let mut last = LAST.lock().unwrap_or_else(|error| error.into_inner());
    if last.is_some_and(|last| now.duration_since(last).as_secs() < 60) {
        return;
    }
    *last = Some(now);
    tracing::warn!(
        node = node.as_str(),
        peer = peer.as_str(),
        limit = MAX_ALLOW_ENTRIES,
        "the access policy has too many separate ports for these two nodes; the rest are not allowed. Use port ranges or fewer rules"
    );
}

impl<N: NodeSource> NetmapContext<'_, N> {
    /// The record of one node, if this version has it.
    fn node(&self, node_id: NodeId) -> Option<NodeRecord<'_>> {
        let position = self.index.get(&node_id)?;
        Some(self.nodes[*position].netmap_node())
    }

    /// True when a shared node's map has no room for this receiver.
    fn is_left_out(&self, shared: NodeId, receiver: NodeId) -> bool {
        self.left_out
            .and_then(|left_out| left_out.get(&shared))
            .is_some_and(|nodes| nodes.contains(&receiver))
    }

    /// The relays every receiver sees, and their ids.
    fn receiver_relays(&self) -> (Vec<Relay>, BTreeSet<RelayId>) {
        let mut relays = self.inputs.relays.to_vec();
        relays.sort_by(|left, right| left.id.cmp(&right.id));
        let ids = relays.iter().map(|relay| relay.id.clone()).collect();
        (relays, ids)
    }

    /// One peer entry as the given receiver sees it, or `None` when the receiver
    /// must not see the peer at all.
    ///
    /// This is the single place a peer entry is produced, so an entry carried by
    /// a delta is byte for byte the entry the whole map of the same version
    /// carries: only the inputs that belong to the receiver change it.
    fn peer_entry(
        &self,
        self_node: NodeRecord<'_>,
        peer: NodeRecord<'_>,
        relay_ids: &BTreeSet<RelayId>,
    ) -> Option<Peer> {
        if self.is_left_out(peer.id, self_node.id) {
            return None;
        }
        let mut peer_allow = self.inputs.compiled.peer_allow(self_node.id, peer.id);
        // A stored policy can name more port ranges for one pair than a map may
        // carry, for example after a node got another tag. The node would refuse
        // the whole map and reconnect without end, so the rest is left out.
        for list in [&mut peer_allow.allow_in, &mut peer_allow.allow_out] {
            if list.len() > MAX_ALLOW_ENTRIES {
                *list = AllowList::canonicalise(list.as_slice()[..MAX_ALLOW_ENTRIES].to_vec());
                warn_ports_left_out(self_node.name, peer.name);
            }
        }
        // A route makes a source and its router visible to each other even
        // though neither grants the other a port: the source must be able to
        // open a session to the router, and the router must know who dialled.
        if peer_allow.allow_in.is_empty()
            && peer_allow.allow_out.is_empty()
            && !self.inputs.compiled.is_route_related(self_node.id, peer.id)
        {
            return None;
        }
        let mut endpoints = peer.endpoints.to_vec();
        endpoints.sort_by_key(|endpoint| (endpoint.kind.rank(), endpoint.addr));
        endpoints.dedup_by_key(|endpoint| endpoint.addr);
        let mut services = peer.services.to_vec();
        services.sort_by_key(|service| (proto_rank(service.proto), service.port));
        services.dedup_by_key(|service| (proto_rank(service.proto), service.port));
        let mut tags = peer.tags.to_vec();
        tags.sort();
        tags.dedup();
        let home_relay = peer
            .home_relay
            .cloned()
            .filter(|relay| relay_ids.contains(relay));
        Some(Peer {
            key: peer.id,
            name: peer.name.clone(),
            ip6: node_ip6(&self.inputs.network.id, &peer.id),
            tags,
            online: peer.online,
            endpoints,
            home_relay,
            services,
            allow_in: peer_allow.allow_in,
            allow_out: peer_allow.allow_out,
            // The proof chain of the peer, carried as data so each node can
            // verify it; a map never states that a peer is valid.
            lock: peer_lock_of(self.inputs.lock, peer.id),
            offers: peer.offers.clone(),
            paused: peer.paused,
            shared: false,
        })
    }

    /// Returns the snapshot-level custom-name index, building it at most once.
    pub(crate) fn name_index<'b>(&'b self, shared: Option<&'b SharedPeers>) -> &'b NameIndex {
        let slot = shared
            .map(|s| &s.names)
            .or(self.shared_names)
            .unwrap_or(&self.local_names);
        slot.get_or_init(|| NameIndex::build(self.nodes, self.index, self.inputs.names))
    }

    /// Builds one node's map: its visible peers with the two compiled allow
    /// lists, the relays, a fresh relay ticket and the public ingress assigned
    /// to it.
    fn build_node(
        &self,
        self_node: NodeRecord<'_>,
        material: MapCredentials,
    ) -> Result<Netmap, ErrorObject> {
        self.build_node_with_shared(self_node, material, None)
    }

    fn build_node_with_shared(
        &self,
        self_node: NodeRecord<'_>,
        material: MapCredentials,
        shared: Option<&SharedPeers>,
    ) -> Result<Netmap, ErrorObject> {
        let (map_relays, relay_ids) = self.receiver_relays();
        let mut peers = Vec::new();
        let mut allowed = if self.inputs.names.is_empty() {
            Vec::new()
        } else {
            let mut flags = vec![false; self.nodes.len()];
            if let Some(&own) = self.index.get(&self_node.id) {
                flags[own] = true;
            }
            flags
        };
        for peer_id in self.inputs.compiled.visible_peers(self_node.id) {
            let Some(position) = self.index.get(&peer_id).copied() else {
                continue;
            };
            if let Some(entry) =
                self.peer_entry(self_node, self.nodes[position].netmap_node(), &relay_ids)
            {
                if !allowed.is_empty() && !entry.allow_out.is_empty() {
                    allowed[position] = true;
                }
                peers.push(entry);
            }
        }
        peers.sort_by(|left, right| left.name.as_str().cmp(right.name.as_str()));
        let names = if self.inputs.names.is_empty() {
            Vec::new()
        } else {
            self.name_index(shared)
                .resolve(|position| allowed[position])
        };
        self.assemble(self_node, peers, map_relays, material, names)
    }

    /// Wraps a receiver's peer list into its whole map and validates it.
    fn assemble(
        &self,
        self_node: NodeRecord<'_>,
        peers: Vec<Peer>,
        map_relays: Vec<Relay>,
        material: MapCredentials,
        names: Vec<NameEntry>,
    ) -> Result<Netmap, ErrorObject> {
        let mut self_tags = self_node.tags.to_vec();
        self_tags.sort();
        self_tags.dedup();
        let endpoints: Vec<IngressEndpoint> = self
            .inputs
            .compiled
            .ingress_for(self_node.id)
            .iter()
            .map(|entry| entry.to_netmap())
            .collect();
        // A node no route matches receives none, so a route is invisible to
        // every node it does not apply to.
        let mut routes_out = self.inputs.compiled.routes_out_for(self_node.id).to_vec();
        if !material.route_standby {
            for route in &mut routes_out {
                route.standby.clear();
            }
        }
        let routes_in = self.inputs.compiled.routes_in_for(self_node.id).to_vec();
        let ticket_mh = material
            .relay_ticket
            .decoded_payload()
            .ok()
            .is_some_and(|payload| payload.mh == Some(true));
        let multihop_offers = if ticket_mh {
            visible_multihop_offers(self.multihop_offers, &map_relays)
        } else {
            Vec::new()
        };
        let map = Netmap {
            version: self.inputs.version.max(1),
            network: self.inputs.network.clone(),
            self_node: SelfNode {
                key: self_node.id,
                name: self_node.name.clone(),
                ip6: node_ip6(&self.inputs.network.id, &self_node.id),
                tags: self_tags,
                expires_at: self_node.expires_at,
                routes_out: (!routes_out.is_empty()).then_some(routes_out),
                routes_in: (!routes_in.is_empty()).then_some(routes_in),
            },
            peers,
            relays: map_relays,
            relay_ticket: material.relay_ticket,
            endpoints,
            server_time: self.inputs.now,
            server_key_next: material.server_key_next,
            // A locked network always carries its current signed policy.
            lock_policy: self.inputs.lock.map(|lock| lock.signed_policy.to_owned()),
            names: (!names.is_empty()).then_some(names),
            multihop_offers: (!multihop_offers.is_empty()).then_some(multihop_offers),
        };
        map.validate().map_err(|error| {
            ErrorObject::new(
                ErrorCode::Internal,
                format!("The server produced a network map that does not validate: {error}."),
            )
        })?;
        Ok(map)
    }

    /// Builds a delta from the receiver's version when the chain is still
    /// available and the relay ticket carried by that version remains fresh.
    ///
    /// `last_version` is a version of the network: use [`Delivery::delta_base`],
    /// not what a connection reports.
    pub fn delta_since(
        &self,
        node_id: NodeId,
        last_version: u64,
        history: &ChangeLog,
        ticket_lifetime_secs: u64,
    ) -> Option<NetmapDelta> {
        let steps = ChainSteps::of(node_id, last_version, self.inputs.version, history)?;
        self.delta_from(node_id, &steps, ticket_lifetime_secs)
    }

    /// Builds a delta from what a chain names, after the caller released the
    /// change log: building the entries is the expensive part, and the log is
    /// shared by every push and by the snapshot builder.
    pub fn delta_from(
        &self,
        node_id: NodeId,
        steps: &ChainSteps,
        ticket_lifetime_secs: u64,
    ) -> Option<NetmapDelta> {
        if !ticket_keeps_map_fresh(steps.base_now, steps.now, ticket_lifetime_secs) {
            tracing::debug!(
                base_now = steps.base_now,
                now = steps.now,
                "delta: ticket stale"
            );
            return None;
        }
        let delta = self.delta_for(node_id, steps);
        if delta.is_none() {
            tracing::debug!(touches = steps.touches, "delta: not expressible");
        }
        delta
    }

    /// The delta that turns the map at the chain's base into this version.
    ///
    /// Returns `None` when the change cannot be expressed as a delta: a delta
    /// never carries the receiver's own `self`, and a receiver that left this
    /// snapshot has nothing to merge onto.
    fn delta_for(&self, node_id: NodeId, steps: &ChainSteps) -> Option<NetmapDelta> {
        let self_node = self.node(node_id)?;
        if steps.touches {
            return None;
        }
        let (_, relay_ids) = self.receiver_relays();
        let mut upsert = Vec::new();
        let mut remove = Vec::new();
        for &id in &steps.node_ids {
            match self.node(id) {
                Some(peer) => match self.peer_entry(self_node, peer, &relay_ids) {
                    Some(entry) => upsert.push(entry),
                    // Still registered, but no longer visible to this receiver.
                    // A removal of a key the receiver does not have is harmless.
                    None => remove.push(id),
                },
                None => remove.push(id),
            }
        }
        upsert.sort_by(|left, right| left.name.as_str().cmp(right.name.as_str()));
        remove.sort();
        Some(NetmapDelta {
            base: steps.base,
            version: steps.version,
            upsert,
            remove,
        })
    }
}

/// What one receiver's chain carries, copied out of the change log.
pub struct ChainSteps {
    base: u64,
    version: u64,
    base_now: u64,
    now: u64,
    node_ids: Vec<NodeId>,
    touches: bool,
}

impl ChainSteps {
    /// The chain from `last_version` to `version` for one receiver, or `None`
    /// when the log has no such chain.
    pub fn of(
        node_id: NodeId,
        last_version: u64,
        version: u64,
        history: &ChangeLog,
    ) -> Option<Self> {
        let Some(chain) = history.chain(last_version, version) else {
            tracing::debug!(
                last_version,
                version,
                newest = ?history.newest_version(),
                versions = history.versions(),
                "delta: no chain"
            );
            return None;
        };
        let touches = chain.touches(node_id);
        Some(Self {
            base: chain.base(),
            version: chain.version(),
            base_now: chain.base_now(),
            now: chain.now(),
            // A chain that touches the receiver cannot become a delta, so its
            // ids are not needed.
            node_ids: if touches {
                Vec::new()
            } else {
                chain.node_ids()
            },
            touches,
        })
    }
}

/// Pre-expanded custom DNS name candidates for one snapshot.
///
/// Built at most once per snapshot so full-map receivers do not rebuild a peer
/// tag map or linearly scan peer tags for each `NameSource::Tag` target.
pub(crate) struct NameIndex {
    entries: Vec<IndexedName>,
}

struct IndexedName {
    name: String,
    /// Snapshot candidates matching this name's sources, deduplicated and
    /// sorted by `NodeId`. Each pair holds the node id and its position in the
    /// snapshot's `nodes` slice.
    candidates: Vec<(NodeId, usize)>,
}

impl NameIndex {
    pub(crate) fn build<N: NodeSource>(
        nodes: &[N],
        index: &HashMap<NodeId, usize>,
        defs: &[NameDef],
    ) -> Self {
        if defs.is_empty() {
            return Self {
                entries: Vec::new(),
            };
        }
        let mut by_tag: HashMap<&Tag, Vec<(NodeId, usize)>> = HashMap::new();
        for def in defs {
            for source in &def.targets {
                if let NameSource::Tag { tag } = source {
                    by_tag.entry(tag).or_default();
                }
            }
        }
        if !by_tag.is_empty() {
            for (pos, node) in nodes.iter().enumerate() {
                let rec = node.netmap_node();
                for tag in rec.tags {
                    if let Some(list) = by_tag.get_mut(&tag) {
                        list.push((rec.id, pos));
                    }
                }
            }
            for list in by_tag.values_mut() {
                list.sort_unstable_by_key(|&(id, _)| id);
                list.dedup_by_key(|&mut (id, _)| id);
            }
        }
        let mut entries = Vec::with_capacity(defs.len());
        for def in defs {
            let candidates = match def.targets.as_slice() {
                [NameSource::Tag { tag }] => by_tag.get(tag).cloned().unwrap_or_default(),
                [NameSource::Node { key }] => index
                    .get(key)
                    .copied()
                    .map(|pos| vec![(*key, pos)])
                    .unwrap_or_default(),
                targets => {
                    let mut list = Vec::new();
                    for source in targets {
                        match source {
                            NameSource::Node { key } => {
                                if let Some(&pos) = index.get(key) {
                                    list.push((*key, pos));
                                }
                            }
                            NameSource::Tag { tag } => {
                                if let Some(matches) = by_tag.get(tag) {
                                    list.extend_from_slice(matches);
                                }
                            }
                        }
                    }
                    list.sort_unstable_by_key(|&(id, _)| id);
                    list.dedup_by_key(|&mut (id, _)| id);
                    list
                }
            };
            if candidates.is_empty() {
                continue;
            }
            entries.push(IndexedName {
                name: def.name.clone(),
                candidates,
            });
        }
        entries.sort_by(|left, right| left.name.cmp(&right.name));
        Self { entries }
    }

    /// Resolves the custom names one receiver can see.
    ///
    /// A name is kept only when at least one of its targets is the receiver
    /// itself or an outbound-allowed peer in the receiver's map, and its target
    /// list keeps at most `MAX_NAME_TARGETS` entries in ascending `NodeId`
    /// order. Visibility, not presence, decides: a node going offline never
    /// changes what a name resolves to.
    pub(crate) fn resolve(&self, mut is_visible: impl FnMut(usize) -> bool) -> Vec<NameEntry> {
        let mut entries = Vec::new();
        for indexed in &self.entries {
            let mut targets = Vec::new();
            for &(key, position) in &indexed.candidates {
                if is_visible(position) {
                    if targets.is_empty() {
                        targets.reserve_exact(MAX_NAME_TARGETS.min(indexed.candidates.len()));
                    }
                    targets.push(NameTarget::Node { key });
                    if targets.len() == MAX_NAME_TARGETS {
                        break;
                    }
                }
            }
            if !targets.is_empty() {
                if entries.is_empty() {
                    entries.reserve(self.entries.len());
                }
                entries.push(NameEntry {
                    name: indexed.name.clone(),
                    targets,
                });
            }
        }
        entries
    }
}

/// Filters and canonicalises configured multihop offers for one map's relays.
fn visible_multihop_offers(offers: &[MultihopOffer], relays: &[Relay]) -> Vec<MultihopOffer> {
    let mut visible: Vec<MultihopOffer> = offers
        .iter()
        .copied()
        .filter(|offer| {
            offer.entry != offer.exit
                && offer.share <= MAX_MULTIHOP_SHARE
                && relays
                    .iter()
                    .any(|relay| relay_wire_id(relay.key) == offer.entry)
                && relays
                    .iter()
                    .any(|relay| relay_wire_id(relay.key) == offer.exit)
        })
        .collect();
    visible.sort_by_key(|offer| (offer.entry, offer.exit));
    visible.dedup_by_key(|offer| (offer.entry, offer.exit));
    visible.truncate(MAX_MULTIHOP_OFFERS);
    visible
}

/// The proof chain of one peer as a map member, when the node may receive it.
fn peer_lock_of(lock: Option<LockMaterial<'_>>, peer: NodeId) -> Option<PeerLock> {
    lock.and_then(|lock| lock.members.iter().find(|proof| proof.node == peer))
        .map(|proof| PeerLock {
            grant: proof.grant.clone(),
            member: proof.member.clone(),
        })
}

/// One network map event, encoded exactly as the control channel sends it.
///
/// It exists so that the size of the event can be measured while the map is
/// still borrowed, without cloning a map that may already be large.
#[derive(serde::Serialize)]
struct NetmapEvent<'a> {
    event: &'static str,
    data: &'a Netmap,
}

/// One delta event, encoded exactly as the control channel sends it.
#[derive(serde::Serialize)]
struct NetmapDeltaEvent<'a> {
    event: &'static str,
    data: &'a NetmapDelta,
}

/// Encodes one map event and enforces the reassembly bound.
pub fn encode_map_event(map: &Netmap) -> Result<Vec<u8>, ErrorObject> {
    encode_event(&NetmapEvent {
        event: "netmap",
        data: map,
    })
}

/// Encodes one delta event and enforces the reassembly bound.
fn encode_delta_event(delta: &NetmapDelta) -> Result<Vec<u8>, ErrorObject> {
    encode_event(&NetmapDeltaEvent {
        event: "netmap_delta",
        data: delta,
    })
}

/// Serializes one event and refuses anything above the reassembly bound.
///
/// The bound is enforced while writing instead of after: a wide node table can
/// encode to a multiple of the reassembly limit, and allocating that buffer just
/// to reject it would let one network spend memory it can never send.
fn encode_event<T: serde::Serialize>(event: &T) -> Result<Vec<u8>, ErrorObject> {
    let mut writer = BoundedBuffer::new(MAX_NETMAP_REASSEMBLY);
    if let Err(error) = serde_json::to_writer(&mut writer, event) {
        if writer.overflowed() {
            return Err(netmap_too_large());
        }
        return Err(ErrorObject::new(
            ErrorCode::Internal,
            format!("A network map event could not be encoded: {error}."),
        ));
    }
    Ok(writer.into_inner())
}

/// A write target that refuses to grow past a limit.
struct BoundedBuffer {
    bytes: Vec<u8>,
    limit: usize,
    overflowed: bool,
}

impl BoundedBuffer {
    fn new(limit: usize) -> Self {
        Self {
            bytes: Vec::new(),
            limit,
            overflowed: false,
        }
    }

    fn overflowed(&self) -> bool {
        self.overflowed
    }

    fn into_inner(self) -> Vec<u8> {
        self.bytes
    }
}

impl io::Write for BoundedBuffer {
    fn write(&mut self, data: &[u8]) -> io::Result<usize> {
        if self.bytes.len() + data.len() > self.limit {
            self.overflowed = true;
            return Err(io::Error::other("a network map event is too large"));
        }
        self.bytes.extend_from_slice(data);
        Ok(data.len())
    }

    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

/// The error a map event above the reassembly bound is rejected with.
fn netmap_too_large() -> ErrorObject {
    let limit = MAX_NETMAP_REASSEMBLY;
    ErrorObject::new(
        ErrorCode::NetmapTooLarge,
        format!(
            "The network map for this node is larger than the {limit} byte limit a node can reassemble."
        ),
    )
    .with_hint(
        "Reduce the number of nodes, published services or public ingress entries in this network.",
    )
}

/// Frames a full map, splitting it into parts when it does not fit one frame.
pub fn push_map(map: &Netmap) -> Result<NetmapPush, ErrorObject> {
    frame_push(map.version, NetmapKind::Full, encode_map_event(map)?)
}

/// Frames one encoded event, splitting it into parts when it does not fit.
fn frame_push(version: u64, kind: NetmapKind, payload: Vec<u8>) -> Result<NetmapPush, ErrorObject> {
    let bytes = payload.len();
    if bytes <= latchet_proto::limits::MAX_CONTROL_FRAME {
        let frame = frame_one(&payload)?;
        return Ok(NetmapPush {
            version,
            kind,
            frames: vec![frame],
            bytes,
        });
    }
    let count = part_count(bytes);
    let mut frames = Vec::with_capacity(count);
    for (index, slice) in payload.chunks(MAX_NETMAP_PART_PAYLOAD).enumerate() {
        let part = NetmapPart::new(version, index as u8, count as u8, slice);
        let event = PushEvent::Part(Box::new(part));
        let encoded = event.encode().map_err(|_| {
            ErrorObject::new(
                ErrorCode::Internal,
                "A network map part could not be encoded.".to_owned(),
            )
        })?;
        frames.push(encode_frame(&encoded).map_err(frame_error)?);
    }
    Ok(NetmapPush {
        version,
        kind,
        frames,
        bytes,
    })
}

/// Frames one payload that fits a control frame, in a reused buffer when it
/// is large.
fn frame_one(payload: &[u8]) -> Result<Vec<u8>, ErrorObject> {
    if payload.len() < MIN_FRAME_LEN {
        return encode_frame(payload).map_err(frame_error);
    }
    let mut frame = buffers::take(LENGTH_PREFIX_LEN + payload.len());
    frame.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    frame.extend_from_slice(payload);
    Ok(frame)
}

/// The number of parts one payload is split into.
///
/// A payload is bounded by the reassembly limit and one part carries at most
/// [MAX_NETMAP_PART_PAYLOAD] bytes, so the result stays within the protocol's
/// part bound: 32 MiB is 48 parts, below the 64 the wire format allows.
fn part_count(payload_len: usize) -> usize {
    payload_len
        .div_ceil(MAX_NETMAP_PART_PAYLOAD)
        .clamp(1, MAX_NETMAP_PARTS)
}

/// The internal error a framing failure is reported as.
fn frame_error(error: impl std::fmt::Display) -> ErrorObject {
    ErrorObject::new(
        ErrorCode::Internal,
        format!("A network map event could not be framed: {error}."),
    )
}
/// Rejects a candidate policy whose maps a node could not reassemble.
///
/// Building every node's map to measure it costs one full map per node, which
/// is quadratic work at thousands of nodes. The bound that decides the
/// reassembly limit is cheaper: a node's peer list is at most the whole node
/// set, and each peer carries at most the widest members the registered nodes
/// and the compiled policy can actually produce. When that worst case fits,
/// every real map fits and nothing is built. When it does not, the maps are
/// built and measured exactly as before, largest first, so an oversized policy
/// fails on the first build and a policy inside the limit is still accepted on
/// its real size, never on the estimate.
pub fn check_map_sizes<N: NodeSource>(
    nodes: &[N],
    inputs: MapInputs<'_>,
    credentials: impl Fn(NodeRecord<'_>) -> Result<MapCredentials, ErrorObject>,
) -> Result<(), ErrorObject> {
    if worst_case_map_bound(nodes, inputs.compiled) <= MAX_NETMAP_REASSEMBLY {
        return Ok(());
    }
    let compiled = inputs.compiled;
    let index = nodes
        .iter()
        .enumerate()
        .map(|(position, node)| (node.netmap_node().id, position))
        .collect();
    let context = NetmapContext::new(nodes, &index, inputs);
    // Largest peer lists first: a policy that overflows fails on the first
    // build instead of after measuring the whole network.
    let mut candidates: Vec<usize> = (0..nodes.len()).collect();
    let widths: Vec<usize> = nodes
        .iter()
        .map(|node| compiled.visible_peers(node.netmap_node().id).len())
        .collect();
    candidates.sort_by_key(|&position| std::cmp::Reverse(widths[position]));
    for position in candidates {
        let node = nodes[position].netmap_node();
        let map = context
            .build_node(node, credentials(node)?)
            .map_err(too_large)?;
        encode_map_event(&map).map_err(too_large)?;
    }
    Ok(())
}

/// The error a candidate policy gets when one of its maps cannot be sent.
fn too_large(error: ErrorObject) -> ErrorObject {
    if error.code == ErrorCode::NetmapTooLarge {
        PolicyError::NetmapTooLarge {
            message: format!(
                "The policy would make a network map larger than the {MAX_NETMAP_REASSEMBLY} bytes a node can reassemble."
            ),
        }
        .to_error_object()
    } else {
        error
    }
}

/// The largest map this policy can produce, as an upper bound in bytes.
///
/// The estimate is taken from the registered nodes and the compiled groups, so
/// it tracks what the network actually carries: the widest peer record, the
/// longest port list the groups can put on one pair. It still overcounts (every
/// optional member present, longest identifiers), which is what makes it safe
/// as a skip.
fn worst_case_map_bound<N: NodeSource>(records: &[N], compiled: &CompiledPolicy) -> usize {
    use latchet_proto::limits as proto_limits;
    let nodes = records.len();
    if nodes == 0 {
        return 0;
    }
    // The widest values any registered node actually carries, plus the format's
    // fixed members at their longest text form.
    let mut name_len = 8;
    let mut tags_len = 8;
    let mut endpoints_len = 8;
    let mut services_len = 8;
    for record in records {
        let node = record.netmap_node();
        name_len = name_len.max(node.name.as_str().len());
        tags_len = tags_len.max(node.tags.len() * (proto_limits::MAX_TAG_LEN + 12));
        endpoints_len = endpoints_len.max(node.endpoints.len() * 128);
        services_len = services_len.max(node.services.len() * 24);
    }
    // The longest port list one pair can receive: the union of the ports of the
    // groups covering it, bounded by the per-pair entry bound the compiler
    // enforces and by the total the document can contribute.
    let group_ports: usize = compiled
        .groups_port_total()
        .min(proto_limits::MAX_ALLOW_ENTRIES);
    let per_peer = 64 // key text
        + name_len
        + tags_len
        + 8 // online
        + endpoints_len
        + 64 // home relay
        + services_len
        + 2 * group_ports * 24
        + 512 // capabilities and lock proof at their largest
        ;
    let peers = nodes.min(proto_limits::MAX_NETMAP_PEERS).saturating_sub(1);
    let self_node = 1024 + 2 * (proto_limits::MAX_ROUTES_PER_NODE * 512);
    let relays = proto_limits::MAX_NETMAP_RELAYS * 256;
    let ingress = proto_limits::MAX_INGRESS_ENDPOINTS * 512;
    peers * per_peer + self_node + relays + ingress + 256 + 128
}

fn proto_rank(proto: latchet_proto::policy::Proto) -> u8 {
    match proto {
        latchet_proto::policy::Proto::Tcp => 0,
        latchet_proto::policy::Proto::Udp => 1,
    }
}

/// Lifetime of a relay ticket, in seconds.
pub const TICKET_LIFETIME_SECS: u64 = 3600;
/// Remaining lifetime at which a ticket is refreshed for connected nodes.
pub const TICKET_REFRESH_SECS: u64 = 1800;

/// How long into a ticket's life the server refreshes it, in seconds.
///
/// The protocol default refreshes after 1500 seconds, leaving thirty-five
/// minutes of margin. A shortened lifetime keeps the same shape by refreshing
/// a third of the way in, which always leaves at least two thirds of the
/// ticket's life unused.
pub fn ticket_refresh_seconds(lifetime_secs: u64) -> u64 {
    let default_margin = TICKET_LIFETIME_SECS.saturating_sub(TICKET_REFRESH_SECS) + 300;
    lifetime_secs
        .saturating_sub(default_margin)
        .max(lifetime_secs / 3)
        .max(5)
}

/// True when the receiver's current relay ticket has enough life left for a
/// delta to keep using it.
///
/// A delta carries no new ticket, so the server sends a whole map once the
/// ticket of the map the receiver applied is close enough to expiry. The
/// threshold is the ticket refresh cadence: at that age the ticket has 1800
/// seconds left with the protocol default, and the refresh timer re-issues
/// tickets for every watched connection from then on.
fn ticket_keeps_map_fresh(base_now: u64, now: u64, lifetime_secs: u64) -> bool {
    now.saturating_sub(base_now) < ticket_refresh_seconds(lifetime_secs)
}

/// How a snapshot can advance a receiver's map.
pub struct Delivery {
    pub delta_base: Option<u64>,
}

/// Chooses a delivery for this connection, if the snapshot can advance it.
///
/// `version` is the network's and `lead` how far the node is ahead of it
/// ([`crate::Handler::subscribe_node`]), zero for a node without one. The change
/// log counts in the network's versions, so the last version of a node with a
/// lead is no base for a delta: it would skip changes. Such a node always gets
/// whole maps.
pub fn delivery(version: u64, lead: u64, request: &NetmapRequest) -> Option<Delivery> {
    let version = version + lead;
    let newer = version > request.last_version;
    if request.force_full {
        if version < request.last_version {
            return None;
        }
    } else if !request.first_map && !newer {
        return None;
    }
    Some(Delivery {
        delta_base: (!request.first_map
            && !request.force_full
            && newer
            && lead == 0
            && request.last_version > 0)
            .then_some(request.last_version),
    })
}

/// Frames a delta, or leaves the caller to send a full map if it cannot fit.
pub fn try_push_delta(delta: &NetmapDelta) -> Result<Option<NetmapPush>, ErrorObject> {
    match encode_delta_event(delta) {
        Ok(payload) => frame_push(delta.version, NetmapKind::Delta, payload).map(Some),
        Err(_) => Ok(None),
    }
}
