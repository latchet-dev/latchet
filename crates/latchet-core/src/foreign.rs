// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Latchet contributors

//! How long this node may serve the peers of another network.
//!
//! A share is ended by the control plane, which a node may be cut off from. The
//! relay ticket in every map bounds that: once the ticket of the applied map has
//! expired without a new map, the node drops the peers that are not of its own
//! network. Peers of its own network are not affected.

use std::sync::{Arc, Mutex, MutexGuard};
use std::time::{Duration, Instant, SystemTime};

use latchet_proto::netmap::{Netmap, Peer, RelayTicket};

/// How often the time left is looked at. The runtime's timers stop while the
/// machine sleeps, so waiting for the whole time left would add the sleep to it.
const CHECK_INTERVAL: Duration = Duration::from_secs(5);

/// The time left for the foreign peers of the applied map, if it has any.
#[derive(Debug, Default)]
pub(crate) struct ForeignPeers(Mutex<Option<Lease>>);

#[derive(Debug)]
struct Lease {
    ticket: RelayTicket,
    valid_for: Duration,
    arrived: Instant,
    arrived_wall: SystemTime,
    /// True once the peers were taken out of the applied map.
    dropped: bool,
}

impl Lease {
    fn left(&self, now: Instant, wall: SystemTime) -> Duration {
        // The monotonic clock may stop during sleep and the wall clock may be
        // set back, so the one that saw more time pass counts.
        let monotonic = now.saturating_duration_since(self.arrived);
        let wall = wall.duration_since(self.arrived_wall).unwrap_or_default();
        self.valid_for.saturating_sub(monotonic.max(wall))
    }
}

impl ForeignPeers {
    /// Takes note of a map that is about to be applied and returns it, without
    /// its foreign peers when their time is already over.
    pub(crate) fn admit(&self, map: Arc<Netmap>) -> Arc<Netmap> {
        self.admit_at(map, Instant::now(), SystemTime::now())
    }

    fn admit_at(&self, map: Arc<Netmap>, now: Instant, wall: SystemTime) -> Arc<Netmap> {
        let mut lease = self.lock();
        if !has_foreign(&map) {
            *lease = None;
            return map;
        }
        // A delta carries no ticket: the merged map has the one of the map it
        // builds on, whose time keeps running.
        let known = lease
            .take()
            .filter(|lease| lease.ticket == *map.relay_ticket)
            .unwrap_or_else(|| Lease {
                ticket: (*map.relay_ticket).clone(),
                valid_for: valid_for(&map),
                arrived: now,
                arrived_wall: wall,
                dropped: false,
            });
        let expired = known.left(now, wall).is_zero();
        *lease = Some(Lease {
            dropped: expired,
            ..known
        });
        if expired {
            without_foreign(&map)
        } else {
            map
        }
    }

    /// True when this peer may not be served any more.
    pub(crate) fn refuses(&self, peer: &Peer) -> bool {
        peer.shared && self.expired_at(Instant::now(), SystemTime::now())
    }

    fn expired_at(&self, now: Instant, wall: SystemTime) -> bool {
        self.lock()
            .as_ref()
            .is_some_and(|lease| lease.left(now, wall).is_zero())
    }

    /// When to look again, or `None` while there is nothing to drop.
    pub(crate) fn next_check(&self) -> Option<Duration> {
        self.lock()
            .as_ref()
            .filter(|lease| !lease.dropped)
            .map(|lease| {
                lease
                    .left(Instant::now(), SystemTime::now())
                    .min(CHECK_INTERVAL)
            })
    }

    /// The map without its foreign peers, once, when their time is over.
    pub(crate) fn expire(&self, map: &Arc<Netmap>) -> Option<Arc<Netmap>> {
        let mut lease = self.lock();
        let lease = lease.as_mut().filter(|lease| !lease.dropped)?;
        if !lease.left(Instant::now(), SystemTime::now()).is_zero() {
            return None;
        }
        lease.dropped = true;
        Some(without_foreign(map))
    }

    /// True while the applied map lacks foreign peers it arrived with.
    pub(crate) fn dropped(&self) -> bool {
        self.lock().as_ref().is_some_and(|lease| lease.dropped)
    }

    fn lock(&self) -> MutexGuard<'_, Option<Lease>> {
        self.0.lock().unwrap_or_else(|error| error.into_inner())
    }
}

/// The time the map's ticket has left, by the clock of the server that made
/// both, so this machine's clock does not matter.
fn valid_for(map: &Netmap) -> Duration {
    let expires_at = map
        .relay_ticket
        .decoded_payload()
        .map_or(0, |payload| payload.exp);
    Duration::from_secs(expires_at.saturating_sub(map.server_time))
}

pub(crate) fn has_foreign(map: &Netmap) -> bool {
    map.peers.iter().any(|peer| peer.shared)
}

/// The rest of the map stays valid: nothing in it may refer to a foreign peer.
fn without_foreign(map: &Arc<Netmap>) -> Arc<Netmap> {
    let mut map = Netmap::clone(map);
    map.peers.retain(|peer| !peer.shared);
    Arc::new(map)
}

#[cfg(test)]
mod tests {
    use super::*;
    use latchet_proto::identity::{NetworkId, NodeId, NodeName};
    use latchet_proto::netmap::{Network, RelayTicketPayload, SelfNode};
    use latchet_proto::policy::AllowList;

    fn id(seed: u8) -> NodeId {
        NodeId::from_bytes([seed; 32])
    }

    fn peer(seed: u8, shared: bool) -> Peer {
        Peer {
            ip6: latchet_proto::names::node_ip6(&NetworkId::from_bytes([9; 16]), &id(seed)),
            key: id(seed),
            name: NodeName::parse(&format!("n{seed}")).unwrap(),
            tags: Vec::new(),
            online: true,
            paused: false,
            endpoints: Vec::new(),
            home_relay: None,
            services: Vec::new(),
            allow_in: AllowList::empty(),
            allow_out: AllowList::empty(),
            lock: None,
            offers: Default::default(),
            shared,
        }
    }

    fn map(version: u64, exp: u64, server_time: u64, peers: Vec<Peer>) -> Arc<Netmap> {
        let net = NetworkId::from_bytes([9; 16]);
        let ticket = RelayTicketPayload::new(id(1), net, exp).encode().unwrap();
        Arc::new(Netmap {
            version,
            network: Arc::new(Network {
                id: net,
                suffix: "latchet.internal".to_owned(),
            }),
            self_node: Arc::new(SelfNode {
                key: id(1),
                name: NodeName::parse("self").unwrap(),
                tags: Vec::new(),
                expires_at: None,
                routes_out: None,
                routes_in: None,
                ip6: latchet_proto::names::node_ip6(&net, &id(1)),
            }),
            peers: peers.into_iter().map(Arc::new).collect(),
            relays: Arc::new(Vec::new()),
            relay_ticket: Arc::new(RelayTicket::from_raw(&ticket, &[0; 64])),
            endpoints: Arc::new(Vec::new()),
            server_time,
            server_key_next: None,
            lock_policy: None,
            names: None,
            multihop_offers: None,
        })
    }

    const HOUR: Duration = Duration::from_secs(3600);

    #[test]
    fn the_time_left_counts_from_the_arrival_by_either_clock() {
        let gate = ForeignPeers::default();
        let (now, wall) = (Instant::now(), SystemTime::now());
        // The server's clock is years off; only the difference matters.
        let peers = vec![peer(2, false), peer(3, true)];
        let applied = gate.admit_at(map(1, 7_200, 3_600, peers), now, wall);
        assert_eq!(applied.peers.len(), 2);
        let second = Duration::from_secs(1);
        assert!(!gate.expired_at(now + HOUR - second, wall));
        assert!(gate.expired_at(now + HOUR, wall));
        // The machine slept: the monotonic clock stood still.
        assert!(gate.expired_at(now + second, wall + HOUR));
        // The clock was set back.
        assert!(!gate.expired_at(now + second, wall - HOUR));
        assert!(gate.expired_at(now + HOUR, wall - HOUR));
    }

    #[test]
    fn a_map_with_the_same_ticket_does_not_buy_time() {
        let gate = ForeignPeers::default();
        let (now, wall) = (Instant::now(), SystemTime::now());
        let peers = || vec![peer(2, false), peer(3, true)];
        gate.admit_at(map(1, 7_200, 3_600, peers()), now, wall);
        gate.admit_at(map(2, 7_200, 3_600, peers()), now + HOUR / 2, wall);
        assert!(gate.expired_at(now + HOUR, wall));
        let late = gate.admit_at(map(3, 7_200, 3_600, peers()), now + HOUR, wall);
        assert_eq!(late.peers.len(), 1);
        assert!(!late.peers[0].shared);
        assert!(gate.dropped());
        // A new ticket brings them back.
        let renewed = gate.admit_at(map(4, 10_800, 7_200, peers()), now + HOUR, wall);
        assert_eq!(renewed.peers.len(), 2);
        assert!(!gate.dropped() && !gate.expired_at(now + HOUR, wall));
    }

    #[test]
    fn a_map_without_foreign_peers_never_expires() {
        let gate = ForeignPeers::default();
        let own = map(1, 1, 3_600, vec![peer(2, false)]);
        assert!(Arc::ptr_eq(&gate.admit(Arc::clone(&own)), &own));
        assert!(gate.next_check().is_none() && gate.expire(&own).is_none());
    }

    #[test]
    fn expired_peers_are_dropped_once() {
        let gate = ForeignPeers::default();
        let applied = map(1, 100, 100, vec![peer(2, false), peer(3, true)]);
        // A ticket without any time left never lets a foreign peer in.
        assert_eq!(gate.admit(Arc::clone(&applied)).peers.len(), 1);
        assert!(gate.expire(&applied).is_none());
        assert!(gate.refuses(&peer(3, true)) && !gate.refuses(&peer(2, false)));
    }
}
