//! The node's view of the network map: whole maps, deltas and sharded maps.
//!
//! The control channel can deliver a map three ways: whole, as the change since
//! the version the node applied, or sliced into parts because it does not fit one
//! frame. This module is the state machine that turns those events back into one
//! map, and nothing else: it does no crypto and no policy work, so it can be
//! driven directly by the connection, by tests and by a fuzz target.
//!
//! The invariants are the ones the protocol depends on:
//!
//! * a delta is applied only on top of exactly the version it names, and the
//!   result is the map that version would have carried whole;
//! * parts are reassembled for one version at a time, in order, inside the
//!   reassembly bound, and are discarded after the reassembly deadline;
//! * anything the node cannot turn into a valid next map becomes a resync request
//!   instead of a guess.
//!
//! Verification stays with the caller: [crate::control] runs the relay ticket and
//! schema checks on whatever this module produces, exactly as it did when every
//! push was a whole map.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use latchet_proto::control::PushEvent;
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::NodeId;
use latchet_proto::limits::{
    MAX_CONTROL_FRAME, MAX_NETMAP_PART_PAYLOAD, MAX_NETMAP_REASSEMBLY, NETMAP_PART_TIMEOUT_SECS,
};
use latchet_proto::netmap::{Netmap, NetmapDelta, NetmapError, NetmapPart, Peer};

/// Largest map a node keeps, as encoded bytes, whichever way it arrived.
///
/// iOS ends a packet tunnel extension that uses more than about 50 MB, and with
/// it every network of the device. A map costs many times its size in peers,
/// names and addresses: 1 MiB is about 2,000 peers with three addresses and
/// three ports each, or 4,300 bare ones, and takes up to 27 MB when a new map
/// replaces the last one.
const MAX_MAP: usize = if cfg!(feature = "packet-extension") {
    MAX_CONTROL_FRAME
} else {
    MAX_NETMAP_REASSEMBLY
};

/// The nodes of this process that can hold a map.
static HOLDERS: AtomicUsize = AtomicUsize::new(0);

/// Counts a node as one that holds a map, until it is dropped.
#[derive(Debug)]
pub struct MapHolder(());

impl Default for MapHolder {
    fn default() -> Self {
        HOLDERS.fetch_add(1, Ordering::Relaxed);
        Self(())
    }
}

impl Drop for MapHolder {
    fn drop(&mut self) {
        HOLDERS.fetch_sub(1, Ordering::Relaxed);
    }
}

/// The part of a large limit that a node keeps however many others run.
const LEAST_MAP: usize = 8 * 1024 * 1024;

/// What one node may hold while `holders` nodes run. Equal parts keep a network
/// with a large map from taking the room of the others. The limit of a packet
/// tunnel extension is less than [LEAST_MAP], and divided without a floor.
fn share(limit: usize, holders: usize) -> usize {
    let least = if limit > LEAST_MAP { LEAST_MAP } else { 0 };
    (limit / holders.max(1)).max(least)
}

/// Why a node asks the server for a whole map.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ResyncReason {
    /// A delta arrived before any map was applied.
    NoMapYet,
    /// A delta names a base that is not the version the node applied.
    BaseMismatch {
        /// The version the node applied, or zero when it applied none.
        applied: u64,
        /// The base the delta named.
        base: u64,
    },
    /// A part sequence was interrupted by another event.
    PartInterrupted,
    /// A part did not fit the version, the count or the index its sequence had.
    PartGap,
    /// The reassembled payload was not a map event.
    PartRejected,
    /// The parts of one map did not arrive within the reassembly deadline.
    PartTimeout,
    /// The caller's own verification refused the map that was just applied.
    VerifyFailed,
    /// A delta or a part sequence arrived while a resync was already pending.
    ResyncPending,
}

/// What the caller does with the outcome.
///
/// An Apply hands over the map that is now the view; the caller verifies and
/// publishes it. Ignore means the event was stale or useless. Resync asks the
/// caller to send one `netmap_resync` request; Reject means the event was
/// malformed and the view stays as it was.
#[derive(Debug, Clone, PartialEq)]
pub enum ViewOutcome {
    /// A new map is now the view.
    Apply(Arc<Netmap>),
    /// Nothing to do.
    Ignore,
    /// The event cannot be applied and a whole map is needed.
    Resync(ResyncReason),
    /// The event is malformed; the view is unchanged.
    Reject(ErrorObject),
}

impl ViewOutcome {
    /// The reason the caller should send one `netmap_resync` request, if any.
    pub fn needs_resync(&self) -> Option<ResyncReason> {
        match self {
            ViewOutcome::Resync(reason) => Some(*reason),
            _ => None,
        }
    }
}

/// Merges one delta into the map it names.
///
/// The base is left untouched, so a caller that fails the checks afterwards can
/// keep the map it already has. The result is ordered exactly like a whole map:
/// peers sorted by name, which makes the merged map indistinguishable from the
/// one the server would have sent whole.
///
/// Every node merges every change, so the merge builds the new peer list in one
/// pass and copies each surviving peer once: the base peers the delta does not
/// name are already in name order, and so are the upserts, so the two are
/// merged side by side. A renamed peer is an upsert of a key the base has; its
/// old entry is dropped by key and the new one lands at its new name.
pub fn merge_delta(base: &Netmap, delta: &NetmapDelta) -> Result<Netmap, NetmapError> {
    delta.validate()?;
    if delta.base != base.version {
        return Err(NetmapError::DeltaVersion);
    }
    for peer in &delta.upsert {
        peer.validate_ip6(&base.network.id)?;
    }
    let mut changed: Vec<NodeId> = delta
        .remove
        .iter()
        .copied()
        .chain(delta.upsert.iter().map(|peer| peer.key))
        .collect();
    latchet_proto::sort::sort(&mut changed);
    let mut kept = base
        .peers
        .iter()
        .filter(|peer| changed.binary_search(&peer.key).is_err())
        .peekable();
    let mut upserts = delta.upsert.iter().peekable();
    let mut peers: Vec<Peer> = Vec::with_capacity(base.peers.len() + delta.upsert.len());
    loop {
        let next = match (kept.peek(), upserts.peek()) {
            (Some(old), Some(new)) => match old
                .name
                .as_str()
                .as_bytes()
                .cmp(new.name.as_str().as_bytes())
            {
                std::cmp::Ordering::Less => kept.next(),
                std::cmp::Ordering::Greater => upserts.next(),
                // An upsert that takes the name of a peer it does not replace.
                std::cmp::Ordering::Equal => return Err(NetmapError::PeersNotSorted),
            },
            (Some(_), None) => kept.next(),
            (None, Some(_)) => upserts.next(),
            (None, None) => break,
        };
        if let Some(peer) = next {
            peers.push(peer.clone());
        }
    }
    // The base is a validated map, so its peers are strictly ordered; this
    // keeps the merge from trusting that for a base built some other way.
    if peers
        .windows(2)
        .any(|pair| pair[0].name.as_str().as_bytes() >= pair[1].name.as_str().as_bytes())
    {
        return Err(NetmapError::PeersNotSorted);
    }
    Ok(Netmap {
        version: delta.version,
        network: base.network.clone(),
        self_node: base.self_node.clone(),
        peers,
        relays: base.relays.clone(),
        relay_ticket: base.relay_ticket.clone(),
        endpoints: base.endpoints.clone(),
        server_time: base.server_time,
        server_key_next: base.server_key_next.clone(),
        lock_policy: base.lock_policy.clone(),
        // A change to the names is never expressed as a delta, so the base's
        // names are still the names of the new version.
        names: base.names.clone(),
        multihop_offers: base.multihop_offers.clone(),
    })
}

/// The parts of one map that have arrived so far.
#[derive(Debug)]
struct PartBuffer {
    version: u64,
    count: u8,
    next: u8,
    bytes: Vec<u8>,
    deadline: Instant,
}

/// The node's current view and the in-flight part sequence.
///
/// One per control connection. It keeps the applied map so a delta can be merged
/// without asking the server for anything, and it keeps at most one part sequence
/// so the memory a connection can make the node hold stays bounded.
#[derive(Debug)]
pub struct MapView {
    self_id: NodeId,
    applied: Option<Arc<Netmap>>,
    parts: Option<PartBuffer>,
    resync_pending: bool,
    /// The encoded size of the applied map at most: what the deltas since the
    /// last exact count add is counted, what they replace is not taken off.
    size: usize,
    /// [MAX_MAP], or less in a test, for all nodes together.
    limit: usize,
}

impl MapView {
    /// Creates an empty view for one node.
    pub fn new(self_id: NodeId) -> Self {
        Self {
            self_id,
            applied: None,
            parts: None,
            resync_pending: false,
            size: 0,
            limit: MAX_MAP,
        }
    }

    fn limit(&self) -> usize {
        share(self.limit, HOLDERS.load(Ordering::Relaxed))
    }

    /// The map this node currently holds, if any.
    pub fn applied(&self) -> Option<&Netmap> {
        self.applied.as_deref()
    }

    /// The version this node holds, zero before the first map.
    pub fn applied_version(&self) -> u64 {
        self.applied.as_ref().map_or(0, |map| map.version)
    }

    /// The number of reassembled bytes waiting for more parts.
    pub fn buffered_bytes(&self) -> usize {
        self.parts.as_ref().map_or(0, |parts| parts.bytes.len())
    }

    /// True while a resync is outstanding: deltas and parts are ignored until a
    /// whole map arrives.
    pub fn resync_pending(&self) -> bool {
        self.resync_pending
    }

    /// Starts over on a new connection: the applied map survives, the transient
    /// sequence and the pending resync do not.
    pub fn reset_for_connection(&mut self) {
        self.parts = None;
        self.resync_pending = false;
    }

    /// Applies a whole map.
    ///
    /// A map that is not newer than the applied one is ignored, except after a
    /// resync: the server may answer a resync with the version the node already
    /// holds, and that map is authoritative because the node asked for it.
    pub fn on_full(&mut self, map: Netmap) -> ViewOutcome {
        if map.self_node.key != self.self_id {
            return ViewOutcome::Reject(map_for_another_node());
        }
        let applied = self.applied_version();
        if map.version <= applied && !self.resync_pending {
            return ViewOutcome::Ignore;
        }
        let size = encoded_len(&map);
        if size > self.limit() {
            return ViewOutcome::Reject(ErrorObject::from_code(ErrorCode::NetmapTooLarge));
        }
        self.size = size;
        let map = Arc::new(map);
        self.applied = Some(Arc::clone(&map));
        self.parts = None;
        self.resync_pending = false;
        ViewOutcome::Apply(map)
    }

    /// Applies a delta on top of the version it names.
    pub fn on_delta(&mut self, delta: &NetmapDelta) -> ViewOutcome {
        if self.resync_pending {
            return ViewOutcome::Resync(ResyncReason::ResyncPending);
        }
        let Some(base) = self.applied.as_deref() else {
            self.resync_pending = true;
            return ViewOutcome::Resync(ResyncReason::NoMapYet);
        };
        if delta.base != base.version {
            self.resync_pending = true;
            return ViewOutcome::Resync(ResyncReason::BaseMismatch {
                applied: base.version,
                base: delta.base,
            });
        }
        match merge_delta(base, delta) {
            Ok(merged) => {
                // Deltas that each fit can still add up to a map that does not.
                let mut size = self.size + encoded_len(delta);
                if size > self.limit() {
                    size = encoded_len(&merged);
                }
                if size > self.limit() {
                    return ViewOutcome::Reject(ErrorObject::from_code(ErrorCode::NetmapTooLarge));
                }
                self.size = size;
                let merged = Arc::new(merged);
                self.applied = Some(Arc::clone(&merged));
                self.parts = None;
                ViewOutcome::Apply(merged)
            }
            // A delta that passed the decoder but cannot be merged is malformed;
            // the view stays as it was and the next whole map repairs it.
            Err(error) => ViewOutcome::Reject(delta_error(error)),
        }
    }

    /// Adds one part of a map that does not fit one frame.
    pub fn on_part(&mut self, part: &NetmapPart, now: Instant) -> ViewOutcome {
        // The answer to a resync can itself come in parts. Only a sequence from
        // its start is the answer, and on_delta still refuses a delta.
        if self.resync_pending && self.parts.is_none() && part.index != 0 {
            return ViewOutcome::Resync(ResyncReason::ResyncPending);
        }
        // A part that does not fit its own numbering is a protocol error and may
        // not disturb an assembly in progress.
        if part.validate().is_err() {
            self.parts = None;
            self.resync_pending = true;
            return ViewOutcome::Resync(ResyncReason::PartRejected);
        }
        if !self.resync_pending && part.version <= self.applied_version() {
            return ViewOutcome::Ignore;
        }
        let bytes = match part.bytes() {
            Ok(bytes) if bytes.len() <= MAX_NETMAP_PART_PAYLOAD => bytes,
            // The bound is enforced by the decoder; a part that slips past it is
            // treated as a protocol error rather than buffered.
            _ => {
                self.parts = None;
                self.resync_pending = true;
                return ViewOutcome::Resync(ResyncReason::PartRejected);
            }
        };
        let count = part.count;
        let index = part.index;
        let version = part.version;
        // Start a new sequence on index zero, or keep the running one when the
        // version and count agree. Anything else is a gap: the server writes the
        // parts of one version back to back, so a missing one cannot be recovered.
        match self.parts.as_mut() {
            Some(buffer) if buffer.version == version && buffer.count == count => {
                if buffer.next != index {
                    self.parts = None;
                    self.resync_pending = true;
                    return ViewOutcome::Resync(ResyncReason::PartGap);
                }
            }
            Some(_) => {
                self.parts = None;
                self.resync_pending = true;
                return ViewOutcome::Resync(ResyncReason::PartGap);
            }
            None => {
                if index != 0 {
                    self.resync_pending = true;
                    return ViewOutcome::Resync(ResyncReason::PartGap);
                }
                self.parts = Some(PartBuffer {
                    version,
                    count,
                    next: 0,
                    bytes: Vec::new(),
                    deadline: now + Duration::from_secs(NETMAP_PART_TIMEOUT_SECS),
                });
            }
        }
        let limit = self.limit();
        let buffer = self
            .parts
            .as_mut()
            .expect("a part sequence was just started or checked");
        if buffer.bytes.len() + bytes.len() > limit {
            self.parts = None;
            self.resync_pending = true;
            return ViewOutcome::Reject(ErrorObject::from_code(ErrorCode::NetmapTooLarge));
        }
        buffer.bytes.extend_from_slice(&bytes);
        buffer.next += 1;
        if buffer.next < buffer.count {
            return ViewOutcome::Ignore;
        }
        let Some(buffer) = self.parts.take() else {
            return ViewOutcome::Ignore;
        };
        // The reassembled bytes are the payload of exactly one event, so the same
        // decoder and the same application path serve a sharded map.
        match PushEvent::decode(&buffer.bytes) {
            Ok(PushEvent::Netmap(map)) => self.on_full(*map),
            Ok(PushEvent::Delta(delta)) => self.on_delta(&delta),
            Ok(_) | Err(_) => {
                self.resync_pending = true;
                ViewOutcome::Resync(ResyncReason::PartRejected)
            }
        }
    }

    /// Drops a part sequence that did not finish in time.
    ///
    /// Called from the connection's watchdog; the caller sends the resync the
    /// returned outcome asks for.
    pub fn on_timeout(&mut self, now: Instant) -> ViewOutcome {
        let Some(buffer) = self.parts.as_ref() else {
            return ViewOutcome::Ignore;
        };
        if now < buffer.deadline {
            return ViewOutcome::Ignore;
        }
        self.parts = None;
        self.resync_pending = true;
        ViewOutcome::Resync(ResyncReason::PartTimeout)
    }

    /// Drops the map the caller just applied because its verification failed.
    ///
    /// The view has already advanced to that map's version, so a delta arriving
    /// next would merge onto a map the node did not accept. A pending resync makes
    /// the view ignore deltas and parts until an authoritative whole map arrives;
    /// the server answers a resync with the current map even when its version is
    /// not newer.
    pub fn on_verification_failed(&mut self) -> ViewOutcome {
        self.resync_pending = true;
        ViewOutcome::Resync(ResyncReason::VerifyFailed)
    }

    /// Reports that another event arrived between two parts.
    ///
    /// Parts of one version must be consecutive on the connection; an event in
    /// between means the rest cannot be trusted, so the partial map is dropped.
    pub fn on_other_event(&mut self) -> ViewOutcome {
        if self.parts.take().is_none() {
            return ViewOutcome::Ignore;
        }
        self.resync_pending = true;
        ViewOutcome::Resync(ResyncReason::PartInterrupted)
    }
}

/// The size of a map or a delta as the server would send it.
fn encoded_len(map: &impl serde::Serialize) -> usize {
    struct Count(usize);
    impl std::io::Write for Count {
        fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
            self.0 += data.len();
            Ok(data.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }
    let mut count = Count(0);
    serde_json::to_writer(&mut count, map).expect("netmap values always serialise");
    count.0
}

/// The error a map for another node is rejected with.
fn map_for_another_node() -> ErrorObject {
    ErrorObject::new(
        ErrorCode::NetmapInvalid,
        "The network map belongs to another node.",
    )
}

/// The error a delta that cannot be merged is rejected with.
fn delta_error(error: NetmapError) -> ErrorObject {
    ErrorObject::new(
        ErrorCode::NetmapInvalid,
        format!("The network map delta is not valid: {error}."),
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    use latchet_proto::identity::{NetworkId, NodeName};
    use latchet_proto::limits::MAX_NETMAP_DELTA_ENTRIES;
    use latchet_proto::netmap::{Network, RelayTicket, SelfNode, Service};
    use latchet_proto::policy::{AllowList, Proto};

    fn key(byte: u8) -> NodeId {
        NodeId::from_slice(&[byte; 32]).unwrap()
    }

    fn peer(seed: u8, name: &str, port: u16) -> Peer {
        Peer {
            ip6: latchet_proto::names::node_ip6(
                &NetworkId::from_slice(&[9u8; 16]).unwrap(),
                &key(seed),
            ),
            key: key(seed),
            name: NodeName::parse(name).unwrap(),
            tags: Vec::new(),
            online: true,
            paused: false,
            endpoints: Vec::new(),
            home_relay: None,
            services: vec![Service {
                proto: Proto::Tcp,
                port,
                available: None,
            }],
            allow_in: AllowList::empty(),
            allow_out: AllowList::empty(),
            lock: None,
            offers: Default::default(),
            shared: false,
        }
    }

    fn map(version: u64, peers: Vec<Peer>) -> Netmap {
        Netmap {
            version,
            network: Network {
                id: NetworkId::from_slice(&[9u8; 16]).unwrap(),
                suffix: "latchet.internal".to_owned(),
            },
            self_node: SelfNode {
                key: key(1),
                name: NodeName::parse("node-a").unwrap(),
                tags: Vec::new(),
                expires_at: None,
                routes_out: None,
                routes_in: None,
                ip6: latchet_proto::names::node_ip6(
                    &NetworkId::from_slice(&[9u8; 16]).unwrap(),
                    &key(1),
                ),
            },
            peers,
            relays: Vec::new(),
            relay_ticket: {
                // The map validator parses the ticket payload, so a fixture has
                // to carry the real object and not one opaque placeholder.
                let payload = latchet_proto::netmap::RelayTicketPayload::new(
                    key(1),
                    NetworkId::from_slice(&[9u8; 16]).unwrap(),
                    1_760_003_600,
                );
                RelayTicket::from_raw(&serde_json::to_vec(&payload).unwrap(), &[0u8; 64])
            },
            endpoints: Vec::new(),
            server_time: 1_760_000_000,
            server_key_next: None,
            lock_policy: None,
            names: None,
            multihop_offers: None,
        }
    }

    fn delta(base: u64, version: u64, upsert: Vec<Peer>, remove: Vec<NodeId>) -> NetmapDelta {
        NetmapDelta {
            base,
            version,
            upsert,
            remove,
        }
    }

    fn view_with(version: u64, peers: Vec<Peer>) -> MapView {
        let mut view = MapView::new(key(1));
        let outcome = view.on_full(map(version, peers));
        assert!(matches!(outcome, ViewOutcome::Apply(_)), "{outcome:?}");
        view
    }

    fn applied_peer_names(view: &MapView) -> Vec<&str> {
        view.applied()
            .expect("a map was applied")
            .peers
            .iter()
            .map(|peer| peer.name.as_str())
            .collect()
    }

    #[test]
    fn a_delta_applies_on_exactly_its_base() {
        let mut view = view_with(7, vec![peer(2, "db", 5432), peer(3, "web", 80)]);
        let outcome = view.on_delta(&delta(7, 8, vec![peer(2, "db", 6432)], vec![key(3)]));
        let ViewOutcome::Apply(map) = outcome else {
            panic!("a delta on its base applies: {outcome:?}");
        };
        assert_eq!(map.version, 8);
        assert_eq!(applied_peer_names(&view), ["db"]);
        assert_eq!(map.peers[0].services[0].port, 6432);
        assert_eq!(view.applied_version(), 8);
        assert!(!view.resync_pending());
    }

    #[test]
    fn a_delta_on_another_base_asks_for_a_whole_map() {
        let mut view = view_with(7, vec![peer(2, "db", 5432)]);
        let outcome = view.on_delta(&delta(6, 8, vec![], vec![]));
        assert_eq!(
            outcome,
            ViewOutcome::Resync(ResyncReason::BaseMismatch {
                applied: 7,
                base: 6
            })
        );
        assert_eq!(view.applied_version(), 7);
        assert!(view.resync_pending());
        // While the resync is pending, further deltas are not applied either.
        assert_eq!(
            view.on_delta(&delta(7, 9, vec![], vec![])),
            ViewOutcome::Resync(ResyncReason::ResyncPending)
        );
    }

    #[test]
    fn a_delta_before_the_first_map_asks_for_a_whole_map() {
        let mut view = MapView::new(key(1));
        assert_eq!(
            view.on_delta(&delta(1, 2, vec![], vec![])),
            ViewOutcome::Resync(ResyncReason::NoMapYet)
        );
        assert_eq!(view.applied_version(), 0);
    }

    #[test]
    fn a_version_jump_applies_when_the_base_matches() {
        let mut view = view_with(7, vec![peer(2, "db", 5432)]);
        let outcome = view.on_delta(&delta(7, 20, vec![peer(4, "api", 8080)], vec![]));
        let ViewOutcome::Apply(map) = outcome else {
            panic!("a delta may jump versions: {outcome:?}");
        };
        assert_eq!(map.version, 20);
        assert_eq!(applied_peer_names(&view), ["api", "db"]);
    }

    #[test]
    fn a_stale_whole_map_is_ignored_unless_a_resync_is_pending() {
        let mut view = view_with(7, vec![peer(2, "db", 5432)]);
        assert_eq!(
            view.on_full(map(7, vec![peer(2, "db", 5432)])),
            ViewOutcome::Ignore
        );
        assert_eq!(view.on_full(map(3, vec![])), ViewOutcome::Ignore);
        assert_eq!(view.applied_version(), 7);

        // After a resync the server may answer with the same version, and that
        // map is authoritative because the node asked for it.
        assert!(view
            .on_delta(&delta(6, 8, vec![], vec![]))
            .needs_resync()
            .is_some());
        let outcome = view.on_full(map(7, vec![peer(2, "db", 5432)]));
        assert!(matches!(outcome, ViewOutcome::Apply(_)), "{outcome:?}");
        assert!(!view.resync_pending());
    }

    #[test]
    fn a_map_whose_verification_failed_is_replaced_by_a_whole_map() {
        let mut view = view_with(7, vec![peer(2, "db", 5432)]);
        assert_eq!(
            view.on_verification_failed(),
            ViewOutcome::Resync(ResyncReason::VerifyFailed)
        );
        assert!(view.resync_pending());
        // Nothing may merge onto a map the caller rejected.
        assert_eq!(
            view.on_delta(&delta(7, 8, vec![], vec![])),
            ViewOutcome::Resync(ResyncReason::ResyncPending)
        );
        // The whole map the server answers with may carry the same version.
        let outcome = view.on_full(map(7, vec![peer(2, "db", 5432)]));
        assert!(matches!(outcome, ViewOutcome::Apply(_)), "{outcome:?}");
        assert!(!view.resync_pending());
    }

    #[test]
    fn a_map_for_another_node_is_rejected() {
        let mut view = MapView::new(key(1));
        let mut other = map(1, vec![]);
        other.self_node.key = key(9);
        let outcome = view.on_full(other);
        assert!(matches!(outcome, ViewOutcome::Reject(_)), "{outcome:?}");
        assert_eq!(view.applied_version(), 0);
    }

    #[test]
    fn removing_an_unknown_key_is_a_no_op() {
        let mut view = view_with(7, vec![peer(2, "db", 5432)]);
        let outcome = view.on_delta(&delta(7, 8, vec![], vec![key(9)]));
        let ViewOutcome::Apply(map) = outcome else {
            panic!("an unknown removal is harmless: {outcome:?}");
        };
        assert_eq!(map.peers.len(), 1);
    }

    #[test]
    fn an_upsert_replaces_by_key_and_resorts_by_name() {
        let mut view = view_with(7, vec![peer(2, "db", 5432), peer(3, "web", 80)]);
        let outcome = view.on_delta(&delta(7, 8, vec![peer(2, "aaa", 1)], vec![]));
        let ViewOutcome::Apply(map) = outcome else {
            panic!("{outcome:?}");
        };
        let names: Vec<&str> = map.peers.iter().map(|peer| peer.name.as_str()).collect();
        assert_eq!(names, ["aaa", "web"]);
        assert_eq!(map.peers[0].key, key(2));
    }

    #[test]
    fn a_malformed_delta_leaves_the_view_alone() {
        let mut view = view_with(7, vec![peer(2, "db", 5432)]);
        // Two entries with one key cannot be applied and must not be guessed at.
        let bad = delta(7, 8, vec![peer(2, "aaa", 1), peer(2, "bbb", 2)], vec![]);
        let outcome = view.on_delta(&bad);
        assert!(matches!(outcome, ViewOutcome::Reject(_)), "{outcome:?}");
        assert_eq!(view.applied_version(), 7);
        assert_eq!(applied_peer_names(&view), ["db"]);
    }

    fn event_payload(version: u64, peers: Vec<Peer>) -> Vec<u8> {
        PushEvent::Netmap(Box::new(map(version, peers)))
            .encode()
            .expect("the event encodes")
    }

    fn split(payload: &[u8], count: usize) -> Vec<NetmapPart> {
        let count = count.clamp(1, payload.len().max(1));
        let chunk = payload.len().div_ceil(count).max(1);
        let slices: Vec<&[u8]> = payload.chunks(chunk).collect();
        let total = slices.len();
        slices
            .iter()
            .enumerate()
            .map(|(index, bytes)| NetmapPart::new(20, index as u8, total as u8, bytes))
            .collect()
    }

    #[test]
    fn parts_in_order_apply_the_map() {
        let now = Instant::now();
        let mut view = MapView::new(key(1));
        let parts = split(&event_payload(20, vec![peer(2, "db", 5432)]), 3);
        assert!(parts.len() > 1, "the map event must need parts");
        let mut applied = None;
        for part in &parts {
            if let ViewOutcome::Apply(map) = view.on_part(part, now) {
                applied = Some(map);
            }
        }
        let applied = applied.expect("the sequence applies");
        assert_eq!(applied.version, 20);
        assert_eq!(view.applied_version(), 20);
        assert_eq!(view.buffered_bytes(), 0);
    }

    #[test]
    fn the_nodes_of_an_extension_share_one_limit() {
        assert_eq!(share(MAX_CONTROL_FRAME, 0), MAX_CONTROL_FRAME);
        assert_eq!(share(MAX_CONTROL_FRAME, 1), MAX_CONTROL_FRAME);
        assert_eq!(share(MAX_CONTROL_FRAME, 4), MAX_CONTROL_FRAME / 4);
        assert_eq!(share(MAX_NETMAP_REASSEMBLY, 2), MAX_NETMAP_REASSEMBLY / 2);
        assert_eq!(share(MAX_NETMAP_REASSEMBLY, 8), LEAST_MAP);

        // A whole map in one frame is measured too.
        let mut view = MapView::new(key(1));
        view.limit = 100;
        assert_eq!(
            view.on_full(map(10, vec![peer(2, "db", 5432)])),
            ViewOutcome::Reject(ErrorObject::from_code(ErrorCode::NetmapTooLarge))
        );
        assert_eq!(view.applied_version(), 0);
    }

    #[test]
    fn a_map_above_the_limit_of_the_build_is_refused() {
        let too_large = ViewOutcome::Reject(ErrorObject::from_code(ErrorCode::NetmapTooLarge));
        let mut view = view_with(10, vec![]);
        view.limit = encoded_len(&map(10, vec![peer(2, "db", 5432)])) + 100;
        assert!(matches!(
            view.on_delta(&delta(10, 11, vec![peer(2, "db", 5432)], vec![])),
            ViewOutcome::Apply(_)
        ));
        assert_eq!(
            view.on_delta(&delta(11, 12, vec![peer(3, "web", 443)], vec![])),
            too_large
        );
        assert_eq!(view.applied_version(), 11);

        let now = Instant::now();
        let parts = split(&event_payload(20, vec![peer(2, "db", 5432)]), 2);
        view.limit = parts[0].bytes().unwrap().len();
        assert_eq!(view.on_part(&parts[0], now), ViewOutcome::Ignore);
        assert_eq!(view.on_part(&parts[1], now), too_large);
        assert_eq!(view.buffered_bytes(), 0);
    }

    #[test]
    fn parts_out_of_order_ask_for_a_whole_map() {
        let now = Instant::now();
        let mut view = MapView::new(key(1));
        let mut parts = split(&event_payload(20, vec![]), 3);
        parts.swap(0, 2);
        assert_eq!(
            view.on_part(&parts[0], now),
            ViewOutcome::Resync(ResyncReason::PartGap),
            "a sequence that does not start at zero is a gap"
        );
        assert!(view.on_part(&parts[1], now).needs_resync().is_some());
        assert_eq!(view.applied_version(), 0);
    }

    #[test]
    fn a_part_of_another_version_breaks_the_sequence() {
        let now = Instant::now();
        let mut view = MapView::new(key(1));
        let parts = split(&event_payload(20, vec![]), 3);
        assert_eq!(view.on_part(&parts[0], now), ViewOutcome::Ignore);
        let mut other = parts[1].clone();
        other.version = 21;
        assert_eq!(
            view.on_part(&other, now),
            ViewOutcome::Resync(ResyncReason::PartGap)
        );
        assert_eq!(view.buffered_bytes(), 0);
    }

    #[test]
    fn parts_that_never_finish_time_out() {
        let now = Instant::now();
        let mut view = MapView::new(key(1));
        let parts = split(&event_payload(20, vec![]), 3);
        assert_eq!(view.on_part(&parts[0], now), ViewOutcome::Ignore);
        assert_eq!(
            view.on_timeout(now + Duration::from_secs(NETMAP_PART_TIMEOUT_SECS - 1)),
            ViewOutcome::Ignore
        );
        assert_eq!(
            view.on_timeout(now + Duration::from_secs(NETMAP_PART_TIMEOUT_SECS)),
            ViewOutcome::Resync(ResyncReason::PartTimeout)
        );
        assert_eq!(view.buffered_bytes(), 0);
        assert!(view.resync_pending());
    }

    #[test]
    fn a_resync_can_be_answered_in_parts() {
        let now = Instant::now();
        let mut view = view_with(20, vec![]);
        view.on_verification_failed();
        let parts = split(&event_payload(20, vec![peer(2, "db", 5432)]), 3);
        // The tail of an earlier sequence is not the answer.
        assert!(view.on_part(&parts[1], now).needs_resync().is_some());
        let outcomes: Vec<_> = parts.iter().map(|part| view.on_part(part, now)).collect();
        assert!(matches!(outcomes.last(), Some(ViewOutcome::Apply(_))));
        assert!(!view.resync_pending());
    }

    #[test]
    fn an_event_between_parts_drops_the_buffer() {
        let now = Instant::now();
        let mut view = MapView::new(key(1));
        let parts = split(&event_payload(20, vec![]), 3);
        assert_eq!(view.on_part(&parts[0], now), ViewOutcome::Ignore);
        assert_eq!(
            view.on_other_event(),
            ViewOutcome::Resync(ResyncReason::PartInterrupted)
        );
        assert_eq!(view.buffered_bytes(), 0);
        // A part after the interruption starts over only at index zero.
        assert!(view.on_part(&parts[1], now).needs_resync().is_some());
    }

    #[test]
    fn parts_of_an_applied_version_are_ignored() {
        let now = Instant::now();
        let mut view = view_with(20, vec![]);
        let parts = split(&event_payload(20, vec![]), 2);
        for part in &parts {
            assert_eq!(view.on_part(part, now), ViewOutcome::Ignore);
        }
        assert_eq!(view.buffered_bytes(), 0);
        assert!(!view.resync_pending());
    }

    #[test]
    fn parts_that_reassemble_to_a_delta_apply_it() {
        let now = Instant::now();
        let mut view = view_with(7, vec![peer(2, "db", 5432)]);
        let delta = delta(7, 8, vec![peer(3, "web", 80)], vec![]);
        let payload = PushEvent::Delta(Box::new(delta))
            .encode()
            .expect("the delta event encodes");
        let parts = split(&payload, 2);
        let mut applied = None;
        for part in &parts {
            if let ViewOutcome::Apply(map) = view.on_part(part, now) {
                applied = Some(map);
            }
        }
        let applied = applied.expect("the delta applies");
        assert_eq!(applied.version, 8);
        assert_eq!(applied_peer_names(&view), ["db", "web"]);
    }

    #[test]
    fn a_reassembly_that_is_not_an_event_asks_for_a_whole_map() {
        let now = Instant::now();
        let mut view = MapView::new(key(1));
        let junk = b"not an event";
        let parts = [
            NetmapPart::new(20, 0, 2, &junk[..6]),
            NetmapPart::new(20, 1, 2, &junk[6..]),
        ];
        assert_eq!(view.on_part(&parts[0], now), ViewOutcome::Ignore);
        assert_eq!(
            view.on_part(&parts[1], now),
            ViewOutcome::Resync(ResyncReason::PartRejected)
        );
        assert_eq!(view.applied_version(), 0);
    }

    #[test]
    fn a_new_connection_keeps_the_map_and_drops_the_rest() {
        let now = Instant::now();
        let mut view = MapView::new(key(1));
        let parts = split(&event_payload(20, vec![]), 3);
        assert_eq!(view.on_part(&parts[0], now), ViewOutcome::Ignore);
        assert!(view
            .on_delta(&delta(1, 2, vec![], vec![]))
            .needs_resync()
            .is_some());
        assert!(view.resync_pending());
        view.reset_for_connection();
        assert!(!view.resync_pending());
        assert_eq!(view.buffered_bytes(), 0);
        // The first map on the new connection is whole and applies at once.
        let outcome = view.on_full(map(3, vec![]));
        assert!(matches!(outcome, ViewOutcome::Apply(_)), "{outcome:?}");
    }

    #[test]
    fn a_delta_may_not_name_more_entries_than_the_protocol_allows() {
        let base = map(7, vec![]);
        let mut too_many = delta(7, 8, Vec::new(), Vec::new());
        too_many.upsert = vec![peer(2, "db", 5432); MAX_NETMAP_DELTA_ENTRIES + 1];
        assert_eq!(
            merge_delta(&base, &too_many).unwrap_err(),
            NetmapError::DeltaEntries
        );
        // The same bound applies to the removal list.
        let mut too_many_removals = delta(7, 8, Vec::new(), Vec::new());
        too_many_removals.remove = vec![key(2); MAX_NETMAP_DELTA_ENTRIES + 1];
        assert!(merge_delta(&base, &too_many_removals).is_err());
    }

    #[test]
    fn the_merge_result_is_a_map_the_protocol_accepts() {
        let base = map(7, vec![peer(2, "db", 5432), peer(3, "web", 80)]);
        let merged = merge_delta(&base, &delta(7, 8, vec![peer(2, "db", 6432)], vec![key(3)]))
            .expect("the delta merges");
        merged.validate().expect("the merged map validates");
        assert_eq!(merged.peers.len(), 1);
        assert_eq!(merged.version, 8);
    }

    #[test]
    fn a_delta_carries_a_paused_peer() {
        let base = map(7, vec![peer(2, "db", 5432)]);
        let mut paused_peer = peer(2, "db", 5432);
        paused_peer.online = false;
        paused_peer.paused = true;
        let merged = merge_delta(&base, &delta(7, 8, vec![paused_peer], vec![]))
            .expect("a paused peer merges");
        assert!(merged.peers[0].paused);
        merged.validate().expect("merged validates");
    }
}
