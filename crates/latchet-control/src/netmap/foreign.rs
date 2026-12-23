// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Latchet contributors

//! Nodes that appear in the map of a network they are not registered in.
//!
//! A share makes one node `S` of network `X` reachable from network `Y`. Both
//! sides are built from snapshots the caller already holds, one after the
//! other, so no build ever needs both networks at once:
//!
//! * In `Y`, `S` is one more record ([`ForeignNode`]) in the node table and one
//!   more [`latchet_policy::NodeInfo::foreign`] in the compile. Everything else,
//!   deltas included, works as for any node.
//! * In `X`, only the map of `S` changes. [`NetmapContext::shared_sources`]
//!   lists who may reach `S` from `Y`, [`SharedView::new`] turns the lists of
//!   all its shares into entries, and [`NetmapContext::push_with_shared`] adds
//!   them to the map `S` would get without shares.

use std::collections::{BTreeSet, HashMap, HashSet};

use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::{NetworkId, NodeId, NodeName};
use latchet_proto::limits::{
    MAX_NETMAP_PEERS, MAX_NETMAP_RELAYS, MAX_NODE_NAME_LEN, MAX_SHARED_PEERS, MAX_SHARED_RELAYS,
};
use latchet_proto::names::node_ip6;
use latchet_proto::netmap::{Endpoint, Offers, Peer, Relay, RelayId, Service};
use latchet_proto::policy::AllowList;

use super::{push_map, MapCredentials, NetmapContext, NodeRecord, NodeSource};
use crate::NetmapPush;

/// Longest network label used in the name of a foreign node, in bytes.
const MAX_LABEL_LEN: usize = 20;

/// The label that tells whose node a foreign node is: the first label of its
/// network's suffix, cut to 20 bytes.
pub fn network_label(suffix: &str) -> &str {
    let first = suffix.split('.').next().unwrap_or_default();
    first[..first.len().min(MAX_LABEL_LEN)].trim_end_matches('-')
}

/// The name of a node in a network it is not registered in:
/// `<node>-<label>`, with a number when that is taken.
///
/// The node's part gives way when the whole does not fit one DNS label.
pub fn foreign_name(node: &NodeName, label: &str, taken: impl Fn(&NodeName) -> bool) -> NodeName {
    let mut number = 1u64;
    loop {
        let tail = match number {
            1 => format!("-{label}"),
            _ => format!("-{label}-{number}"),
        };
        let room = MAX_NODE_NAME_LEN.saturating_sub(tail.len());
        let text = node.as_str();
        let head = text[..text.len().min(room)].trim_end_matches('-');
        // A suffix is validated when the network is created, so its label
        // always makes a name.
        let Ok(name) = NodeName::parse(&format!("{head}{tail}")) else {
            return node.clone();
        };
        if !taken(&name) {
            return name;
        }
        number += 1;
    }
}

/// The relay through which `viewer` reaches a peer of another network: the
/// viewer's entry for the peer's home relay, or the first relay both have.
///
/// The relays of a shared node are those of its network and [`added_relays`].
///
/// Relays are compared by key, because the two networks may list the same
/// relay under different ids.
pub fn viewer_home_relay(
    peer_home: Option<&RelayId>,
    peer_relays: &[Relay],
    viewer_relays: &[Relay],
) -> Option<RelayId> {
    let home = peer_home
        .and_then(|id| peer_relays.iter().find(|relay| relay.id == *id))
        .and_then(|home| viewer_relays.iter().find(|relay| relay.key == home.key));
    let common = || {
        viewer_relays
            .iter()
            .filter(|relay| has_key(peer_relays, relay))
            .min_by(|left, right| left.id.cmp(&right.id))
    };
    home.or_else(common).map(|relay| relay.id.clone())
}

fn has_key(relays: &[Relay], relay: &Relay) -> bool {
    relays.iter().any(|known| known.key == relay.key)
}

/// A shared node as a record of the receiving network's node table.
///
/// It carries only what that network may see: no tags, no offers and only the
/// published services inside the scope.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ForeignNode {
    id: NodeId,
    name: NodeName,
    endpoints: Vec<Endpoint>,
    home_relay: Option<RelayId>,
    services: Vec<Service>,
    online: bool,
    paused: bool,
    offers: Offers,
}

impl ForeignNode {
    /// `node` is the record in its own network, `name` the share's name in the
    /// receiving one, and `home_relay` comes from [`viewer_home_relay`].
    pub fn new(
        node: NodeRecord<'_>,
        name: NodeName,
        scope: &AllowList,
        home_relay: Option<RelayId>,
    ) -> Self {
        Self {
            id: node.id,
            name,
            endpoints: node.endpoints.to_vec(),
            home_relay,
            services: node
                .services
                .iter()
                .filter(|service| scope.allows(service.proto, service.port))
                .cloned()
                .collect(),
            online: node.online,
            paused: node.paused,
            offers: Offers::default(),
        }
    }
}

impl NodeSource for ForeignNode {
    fn netmap_node(&self) -> NodeRecord<'_> {
        NodeRecord {
            id: self.id,
            name: &self.name,
            tags: &[],
            expires_at: None,
            endpoints: &self.endpoints,
            home_relay: self.home_relay.as_ref(),
            services: &self.services,
            online: self.online,
            paused: self.paused,
            offers: &self.offers,
        }
    }
}

/// A node of the receiving network that may reach the shared node, copied out
/// of that network's snapshot.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SharedSource {
    pub id: NodeId,
    /// Its name in its own network.
    pub name: NodeName,
    pub endpoints: Vec<Endpoint>,
    /// Its home relay, as listed in its own network.
    pub home_relay: Option<RelayId>,
    pub online: bool,
    pub paused: bool,
    /// The ports of the shared node it may reach.
    pub allow: AllowList,
}

/// The relays the nodes of a receiving network have.
#[derive(Clone, Copy)]
pub struct ReceiverRelays<'a> {
    pub relays: &'a [Relay],
    /// Tells a relay that is dedicated to the receiver's organization, which
    /// the shared node is given only when there is no other.
    pub dedicated: &'a dyn Fn(&Relay) -> bool,
}

/// One active share, as the shared node's map needs it.
pub struct ActiveShare<'a> {
    /// [`network_label`] of the receiving network.
    pub label: &'a str,
    pub relays: ReceiverRelays<'a>,
    /// From [`NetmapContext::shared_sources`], the earliest registered first.
    pub sources: Vec<SharedSource>,
}

/// What a shared node's map carries on top of its own network.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SharedView {
    /// Relays added so that both sides have one in common, marked as shared.
    pub relays: Vec<Relay>,
    /// Foreign peers, in the order in which they are kept when room runs out.
    pub peers: Vec<Peer>,
    /// Nodes that would be peers but do not fit. They must not see the shared
    /// node either: pass them to [`NetmapContext::with_left_out`].
    pub left_out: Vec<NodeId>,
}

impl SharedView {
    /// Builds the entries of every active share of one node.
    ///
    /// `network` and `relays` are the shared node's own, `own_peers` is the
    /// number of peers its map has without shares, and `taken` tells whether a
    /// name is used in its network. Shares must come in a stable order.
    pub fn new(
        network: &NetworkId,
        relays: &[Relay],
        own_peers: usize,
        taken: impl Fn(&NodeName) -> bool,
        shares: Vec<ActiveShare<'_>>,
    ) -> Self {
        let receivers: Vec<_> = shares.iter().map(|share| share.relays).collect();
        let added = added_relays(relays, &receivers);
        let all: Vec<Relay> = relays.iter().chain(&added).cloned().collect();
        let room = MAX_SHARED_PEERS.min(MAX_NETMAP_PEERS.saturating_sub(own_peers));
        let mut view = Self {
            relays: added,
            ..Self::default()
        };
        let mut names: BTreeSet<NodeName> = BTreeSet::new();
        let longest = shares.iter().map(|share| share.sources.len()).max();
        // One node per share and round, so that a large network cannot take
        // the room of a small one.
        for turn in 0..longest.unwrap_or(0) {
            for share in &shares {
                let Some(source) = share.sources.get(turn) else {
                    continue;
                };
                if view.peers.len() >= room {
                    view.left_out.push(source.id);
                    continue;
                }
                let name = foreign_name(&source.name, share.label, |name| {
                    taken(name) || names.contains(name)
                });
                names.insert(name.clone());
                let mut endpoints = source.endpoints.clone();
                endpoints.sort_by_key(|endpoint| (endpoint.kind.rank(), endpoint.addr));
                endpoints.dedup_by_key(|endpoint| endpoint.addr);
                view.peers.push(Peer {
                    key: source.id,
                    name,
                    ip6: node_ip6(network, &source.id),
                    tags: Vec::new(),
                    online: source.online,
                    endpoints,
                    home_relay: viewer_home_relay(
                        source.home_relay.as_ref(),
                        share.relays.relays,
                        &all,
                    ),
                    services: Vec::new(),
                    allow_in: source.allow.clone(),
                    allow_out: AllowList::empty(),
                    lock: None,
                    offers: Offers::default(),
                    paused: source.paused,
                    shared: true,
                });
            }
        }
        view
    }
}

/// The relays a shared node needs besides those of its network: one for each
/// receiving network it has no relay in common with.
///
/// Both sides of every share depend on the result, so all active shares of the
/// node must be passed, in the same order each time.
pub fn added_relays(own: &[Relay], receivers: &[ReceiverRelays<'_>]) -> Vec<Relay> {
    let room = MAX_SHARED_RELAYS.min(MAX_NETMAP_RELAYS.saturating_sub(own.len()));
    let mut added: Vec<Relay> = Vec::new();
    for receiver in receivers {
        let common = |relay: &Relay| has_key(own, relay) || has_key(&added, relay);
        if added.len() >= room || receiver.relays.iter().any(common) {
            continue;
        }
        let pick = receiver
            .relays
            .iter()
            // A map lists a relay id once.
            .filter(|relay| !own.iter().chain(&added).any(|known| known.id == relay.id))
            .min_by_key(|relay| ((receiver.dedicated)(relay), relay.id.clone()));
        if let Some(relay) = pick {
            added.push(Relay {
                shared: true,
                ..relay.clone()
            });
        }
    }
    added
}

impl<N: NodeSource> NetmapContext<'_, N> {
    /// The nodes of this network that may reach a node shared into it, by id.
    pub fn shared_sources(&self, shared: NodeId) -> Vec<SharedSource> {
        self.inputs
            .compiled
            .visible_peers(shared)
            .into_iter()
            .filter_map(|id| {
                let allow = self.inputs.compiled.allowed(id, shared);
                let node = self.node(id).filter(|_| !allow.is_empty())?;
                Some(SharedSource {
                    id,
                    name: node.name.clone(),
                    endpoints: node.endpoints.to_vec(),
                    home_relay: node.home_relay.cloned(),
                    online: node.online,
                    paused: node.paused,
                    allow,
                })
            })
            .collect()
    }

    /// Builds, encodes and frames the whole map of a shared node.
    ///
    /// Only for a connection that declared `accept_shared_peers`
    /// ([`crate::NetmapRequest::shared_peers`]); any other gets the ordinary
    /// map. `version` is this node's own: the network's version plus the lead
    /// [`crate::Handler::subscribe_node`] reports.
    ///
    /// When the whole does not fit a map, foreign peers are dropped until it
    /// does, so a share never costs the node its own network.
    pub fn push_with_shared(
        &self,
        receiver: NodeId,
        credentials: MapCredentials,
        view: &SharedView,
        version: u64,
    ) -> Result<NetmapPush, ErrorObject> {
        let mut own = self.build(receiver, credentials)?;
        own.version = version;
        if !view.peers.is_empty() {
            own.relays.extend(view.relays.iter().cloned());
            own.relays.sort_by(|left, right| left.id.cmp(&right.id));
        }
        let mut keep = view.peers.len();
        loop {
            let mut map = own.clone();
            merge_shared(&mut map.peers, &view.peers[..keep]);
            map.validate().map_err(|error| {
                ErrorObject::new(
                    ErrorCode::Internal,
                    format!(
                        "The server produced a network map with shares that does not validate: {error}."
                    ),
                )
            })?;
            match push_map(&map) {
                Err(error) if error.code == ErrorCode::NetmapTooLarge && keep > 0 => {
                    keep /= 2;
                    tracing::warn!(keep, "left foreign peers out of a map that is too large");
                }
                result => return result,
            }
        }
    }
}

/// Adds foreign peers to a peer list and keeps it sorted by name.
///
/// A node shared in the other direction is already listed under its share's
/// name, with the ports this node may reach; it gains the ports it may use
/// here and the mark, and stays one entry.
fn merge_shared(peers: &mut Vec<Peer>, foreign: &[Peer]) {
    let known: HashMap<NodeId, usize> = peers
        .iter()
        .enumerate()
        .map(|(position, peer)| (peer.key, position))
        .collect();
    for entry in foreign {
        match known.get(&entry.key) {
            Some(&position) => {
                peers[position].allow_in = entry.allow_in.clone();
                peers[position].shared = true;
            }
            None => peers.push(entry.clone()),
        }
    }
    peers.sort_by(|left, right| left.name.as_str().cmp(right.name.as_str()));
}

/// For each node shared into a network, the nodes there that the limits left
/// out of its map.
pub type LeftOut = HashMap<NodeId, HashSet<NodeId>>;
