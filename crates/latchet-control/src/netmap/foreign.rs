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
//!   all its shares into entries, and [`push_with_shared`] adds them to the map
//!   `S` would get without shares.

use std::collections::{BTreeSet, HashMap};

use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::{NetworkId, NodeId, NodeName};
use latchet_proto::limits::{
    MAX_NETMAP_PEERS, MAX_NETMAP_RELAYS, MAX_NODE_NAME_LEN, MAX_SHARED_PEERS, MAX_SHARED_RELAYS,
};
use latchet_proto::names::node_ip6;
use latchet_proto::netmap::{Endpoint, Netmap, Offers, Peer, Relay, RelayId, Service};
use latchet_proto::policy::AllowList;

use super::{push_map, NetmapContext, NodeRecord, NodeSource};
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
    NameNumbers::default().name(node, label, taken)
}

/// The next number to try for each name that was already numbered.
///
/// Whoever names the nodes of a receiving network can give a thousand of them
/// one shortened name. Without this, each would try the numbers of all before
/// it.
#[derive(Default)]
struct NameNumbers(HashMap<(String, usize), u64>);

impl NameNumbers {
    /// Within one build, a name that is taken must stay taken.
    fn name(
        &mut self,
        node: &NodeName,
        label: &str,
        taken: impl Fn(&NodeName) -> bool,
    ) -> NodeName {
        let mut number = 1u64;
        loop {
            let digits = match number {
                1 => String::new(),
                _ => format!("-{number}"),
            };
            let room = MAX_NODE_NAME_LEN.saturating_sub(label.len() + 1 + digits.len());
            let text = node.as_str();
            let head = text[..text.len().min(room)].trim_end_matches('-');
            let stem = format!("{head}-{label}");
            // More digits shorten the stem, so numbers of one length have one.
            let next = self.0.entry((stem.clone(), digits.len())).or_insert(number);
            if *next > number {
                number = *next;
                continue;
            }
            *next = number + 1;
            // A suffix is validated when the network is created, so its label
            // always makes a name.
            let Ok(name) = NodeName::parse(&format!("{stem}{digits}")) else {
                return node.clone();
            };
            if !taken(&name) {
                return name;
            }
            number += 1;
        }
    }
}

/// The relay through which `viewer` reaches a peer of another network: the
/// viewer's entry for the peer's home relay, or the first relay both have.
///
/// Relays are compared by key, because the two networks may list the same
/// relay under different ids.
pub(super) fn viewer_home_relay(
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
///
/// The table does not show what else the caller has to refuse. The name must
/// not be that of a node, another share, a custom name or a managed service of
/// the receiving network, now or later. And a foreign node, on either side, is
/// never a public ingress target, custom name target, router or delegation
/// parent.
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
    /// receiving one, and `home_relay` is that of the stored
    /// [`ReceiverState`]. While that state is not active the record is left out
    /// of the node table; the node may stay in the compile.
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
    /// When it was registered, in any unit that grows with time. Decides who
    /// keeps a place when there is not enough room.
    pub registered_at: u64,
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
    /// Tells a relay that accepts a ticket with the claim `xn`. Asked for the
    /// relays of the shared node's network as well.
    pub supports: &'a dyn Fn(&Relay) -> bool,
}

/// One share that is accepted and neither ended nor suspended, as the shared
/// node's map needs it.
pub struct ActiveShare<'a> {
    /// [`network_label`] of the receiving network.
    pub label: &'a str,
    pub relays: ReceiverRelays<'a>,
    /// From [`NetmapContext::shared_sources`].
    pub sources: Vec<SharedSource>,
}

/// The shared node in its own network.
pub struct SharedNode<'a> {
    pub network: &'a NetworkId,
    pub relays: &'a [Relay],
    pub home_relay: Option<&'a RelayId>,
    /// The number of peers its map has without shares, including those the
    /// caller adds to the map after [`NetmapContext::build`]. The number of nodes
    /// its policy makes visible will do; a higher number only leaves less room.
    pub own_peers: usize,
}

/// What the maps of one receiving network take from the shared node's side.
///
/// It depends on the shared node's network and on every other network the node
/// is shared into, so the maps of a receiving network do not compute it. The
/// step that carries a change to the other networks does, once per shared node:
/// it builds the node's map with [`push_with_shared`], stores each returned state
/// with its share, and raises the version of a receiving network only when the
/// state stored for it changed. That covers a relay added for one share that
/// moves another, and a node that gets or loses its place.
///
/// The maps of a receiving network read the stored state, and of the other
/// network nothing but the shared node's record.
#[derive(Debug, Clone, Default, PartialEq, Eq, serde::Serialize, serde::Deserialize)]
pub struct ReceiverState {
    /// False while there is no relay both sides could use. The share then has no
    /// effect: the shared node is not in the receiving network's node table,
    /// and its ticket does not name that network in `xn`.
    pub active: bool,
    /// The shared node's home relay, as the receiving network lists it.
    pub home_relay: Option<RelayId>,
    /// Nodes of the receiving network the shared node has no room for. They
    /// must not see it either: pass them to [`NetmapContext::with_left_out`].
    pub left_out: BTreeSet<NodeId>,
}

/// What a shared node's map carries on top of its own network.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct SharedView {
    /// Relays added so that both sides have one in common, marked as shared.
    pub relays: Vec<Relay>,
    /// Foreign peers, in the order in which they are kept when room runs out.
    pub peers: Vec<Peer>,
    /// The share each peer comes from, as a position in `receivers`.
    share_of: Vec<usize>,
    /// One for each share, in the order the shares were given.
    pub receivers: Vec<ReceiverState>,
}

impl SharedView {
    /// Builds the entries of every active share of one node.
    ///
    /// `taken` tells whether a name is used in the node's network. All shares of
    /// the node must be given, in the same order each time: they compete for
    /// room, and a relay added for one serves the others.
    pub fn new(
        node: &SharedNode<'_>,
        taken: impl Fn(&NodeName) -> bool,
        mut shares: Vec<ActiveShare<'_>>,
    ) -> Self {
        let relays: Vec<_> = shares.iter().map(|share| share.relays).collect();
        let added = added_relays(node.relays, &relays);
        let all: Vec<Relay> = node.relays.iter().chain(&added).cloned().collect();
        let room = MAX_SHARED_PEERS.min(MAX_NETMAP_PEERS.saturating_sub(node.own_peers));
        let mut view = Self {
            relays: added,
            receivers: relays
                .iter()
                .map(|receiver| ReceiverState {
                    active: node.relays.iter().all(receiver.supports)
                        && receiver.relays.iter().any(|relay| has_key(&all, relay)),
                    home_relay: viewer_home_relay(node.home_relay, &all, receiver.relays),
                    left_out: BTreeSet::new(),
                })
                .collect(),
            ..Self::default()
        };
        for (share, receiver) in shares.iter_mut().zip(&mut view.receivers) {
            if !receiver.active {
                *receiver = ReceiverState::default();
                share.sources.clear();
            }
            share
                .sources
                .sort_by_key(|source| (source.registered_at, source.id));
        }
        let mut numbers = NameNumbers::default();
        let mut names: BTreeSet<NodeName> = BTreeSet::new();
        let longest = shares.iter().map(|share| share.sources.len()).max();
        // One node per share and round, so that a large network cannot take
        // the room of a small one.
        for turn in 0..longest.unwrap_or(0) {
            for (position, share) in shares.iter().enumerate() {
                let Some(source) = share.sources.get(turn) else {
                    continue;
                };
                if view.peers.len() >= room {
                    view.receivers[position].left_out.insert(source.id);
                    continue;
                }
                let name = numbers.name(&source.name, share.label, |name| {
                    taken(name) || names.contains(name)
                });
                names.insert(name.clone());
                let mut endpoints = source.endpoints.clone();
                endpoints.sort_by_key(|endpoint| (endpoint.kind.rank(), endpoint.addr));
                endpoints.dedup_by_key(|endpoint| endpoint.addr);
                view.share_of.push(position);
                view.peers.push(Peer {
                    key: source.id,
                    name,
                    ip6: node_ip6(node.network, &source.id),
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
/// Its ticket is refused by a relay that does not support sharing, so such a
/// relay is never added.
pub(super) fn added_relays(own: &[Relay], receivers: &[ReceiverRelays<'_>]) -> Vec<Relay> {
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
            .filter(|relay| (receiver.supports)(relay))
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
    /// The nodes of this network that may reach a node shared into it.
    ///
    /// `registered_at` gives [`SharedSource::registered_at`] of a node.
    pub fn shared_sources(
        &self,
        shared: NodeId,
        registered_at: impl Fn(NodeId) -> u64,
    ) -> Vec<SharedSource> {
        self.inputs
            .compiled
            .visible_peers(shared)
            .into_iter()
            .filter_map(|id| {
                let allow = self.inputs.compiled.allowed(id, shared);
                let node = self.node(id).filter(|_| !allow.is_empty())?;
                Some(SharedSource {
                    id,
                    registered_at: registered_at(id),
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
}

/// The map of a shared node, and what it means for the receiving networks.
pub struct SharedPush {
    pub push: NetmapPush,
    /// [`SharedView::receivers`] with the nodes added that did not fit the
    /// size of a map. These are the states to store.
    pub receivers: Vec<ReceiverState>,
}

/// Adds foreign peers and relays to a node's own map, encodes and frames it.
///
/// `own` is the map from [`NetmapContext::build`], with whatever peers the
/// caller added to it, in any order. Its ticket names in `xn` the networks of
/// the shares that are active in `view.receivers`.
///
/// Only for a connection that declared `accept_shared_peers`
/// ([`crate::NetmapRequest::shared_peers`]); any other gets the ordinary map.
/// `version` is this node's own: the network's version plus the lead
/// [`crate::Handler::subscribe_node`] reports. The result is always a whole map.
///
/// A version promises every change up to it, so the lead is read first, then
/// the shares and the data of the receiving networks; the version of the node's
/// own network comes from the same transaction as that network's data. Read the
/// other way round, a map could carry the number of a change it lacks, and the
/// node would never be sent that change.
///
/// When the whole does not fit a map, foreign peers are dropped until it does,
/// so a share never costs the node its own network. For the same reason a
/// locked network's map is sent without the shares, which a lock ends.
pub fn push_with_shared(
    mut own: Netmap,
    view: &SharedView,
    version: u64,
) -> Result<SharedPush, ErrorObject> {
    let locked = SharedView {
        receivers: vec![ReceiverState::default(); view.receivers.len()],
        ..SharedView::default()
    };
    let view = if own.lock_policy.is_some() {
        &locked
    } else {
        view
    };
    own.version = version;
    let mut keep = view.peers.len();
    let push = loop {
        let mut map = own.clone();
        if keep > 0 {
            let relays = std::sync::Arc::make_mut(&mut map.relays);
            relays.extend(view.relays.iter().cloned());
            relays.sort_by(|left, right| left.id.cmp(&right.id));
        }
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
            Err(error) if error.code == ErrorCode::NetmapTooLarge && keep > 0 => keep /= 2,
            result => break result?,
        }
    };
    let mut receivers = view.receivers.clone();
    for (peer, &share) in view.peers.iter().zip(&view.share_of).skip(keep) {
        receivers[share].left_out.insert(peer.key);
    }
    Ok(SharedPush { push, receivers })
}

/// Adds foreign peers to a peer list and keeps it sorted by name.
///
/// A node shared in the other direction is already listed under its share's
/// name, with the ports this node may reach; it gains the ports it may use
/// here and the mark, and stays one entry.
fn merge_shared(peers: &mut Vec<std::sync::Arc<Peer>>, foreign: &[Peer]) {
    let known: HashMap<NodeId, usize> = peers
        .iter()
        .enumerate()
        .map(|(position, peer)| (peer.key, position))
        .collect();
    for entry in foreign {
        match known.get(&entry.key) {
            Some(&position) => {
                let peer = std::sync::Arc::make_mut(&mut peers[position]);
                peer.allow_in = entry.allow_in.clone();
                peer.shared = true;
            }
            None => peers.push(std::sync::Arc::new(entry.clone())),
        }
    }
    peers.sort_by(|left, right| left.name.as_str().cmp(right.name.as_str()));
}

/// For each node shared into a network, the nodes there that the limits left
/// out of its map ([`ReceiverState::left_out`]).
pub type LeftOut = HashMap<NodeId, BTreeSet<NodeId>>;
