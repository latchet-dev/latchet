// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! The authenticated session table and the outbound queue of a TCP session.
//!
//! A session exists only because an AUTH succeeded, and it holds exactly the
//! five things the protocol allows: the source address, the node, the network,
//! the time of the last valid message and the rate limiter state, excluding
//! payloads, tickets, and cookies.
//!
//! A UDP session answers on the socket it arrived on. A TCP session answers on
//! its TLS connection, which is owned by the connection task, so the session
//! holds a bounded queue of already framed messages instead of a socket. The
//! queue is preallocated and drops under pressure: the relay never grows a
//! buffer for a slow peer.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use latchet_proto::identity::{NetworkId, NodeId};
use latchet_proto::limits::MAX_RELAY_TCP_MESSAGE;
use latchet_proto::relay::{relay_network_id, RelayNetworkId};
use tokio::sync::{watch, Notify};

use crate::limit::SessionRates;

/// The transport a session arrived on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Transport {
    /// The relay's UDP listener.
    Udp,
    /// The relay's TCP listener with TLS.
    Tcp,
}

/// The key of a session: its transport and the source address.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct SourceAddr {
    transport: Transport,
    address: SocketAddr,
}

impl SourceAddr {
    /// The key of a session on a transport.
    pub fn new(transport: Transport, address: SocketAddr) -> Self {
        Self { transport, address }
    }

    /// The key of a UDP session.
    pub fn udp(address: SocketAddr) -> Self {
        Self {
            transport: Transport::Udp,
            address,
        }
    }

    /// The key of a TCP session.
    pub fn tcp(address: SocketAddr) -> Self {
        Self {
            transport: Transport::Tcp,
            address,
        }
    }

    /// The transport.
    pub fn transport(self) -> Transport {
        self.transport
    }

    /// The source address.
    pub fn address(self) -> SocketAddr {
        self.address
    }
}

/// Where the relay sends a message to a session.
#[derive(Debug)]
pub enum Outbound {
    /// The session's own UDP address.
    Udp,
    /// A TCP session's connection queue.
    Tcp(Arc<OutQueue>),
}

/// One framed message of the TCP fallback: a `u16` length and the message.
#[derive(Debug, Clone)]
pub struct Frame {
    len: u16,
    bytes: [u8; MAX_RELAY_TCP_MESSAGE + 2],
}

impl Frame {
    /// Frames one relay message, or `None` when it does not fit the limit.
    pub fn from_message(message: &[u8]) -> Option<Self> {
        if message.is_empty() || message.len() > MAX_RELAY_TCP_MESSAGE {
            return None;
        }
        let mut frame = Self {
            len: 0,
            bytes: [0u8; MAX_RELAY_TCP_MESSAGE + 2],
        };
        frame.bytes[..2].copy_from_slice(&(message.len() as u16).to_be_bytes());
        frame.bytes[2..2 + message.len()].copy_from_slice(message);
        frame.len = (message.len() + 2) as u16;
        Some(frame)
    }

    /// The frame as it goes on the wire.
    pub fn as_slice(&self) -> &[u8] {
        &self.bytes[..usize::from(self.len)]
    }
}

/// A bounded, preallocated queue of frames for one TCP session.
///
/// The queue is also the close signal of a session: when the session is
/// replaced or expires, the queue is closed and both the writer and the reader
/// of the connection stop, so the connection does not outlive its session.
#[derive(Debug)]
pub struct OutQueue {
    frames: Mutex<VecDeque<Frame>>,
    capacity: usize,
    signal: Notify,
    closed: AtomicBool,
    closed_tx: watch::Sender<bool>,
    closed_rx: watch::Receiver<bool>,
}

impl OutQueue {
    /// A queue that holds at most `capacity` frames and drops beyond that.
    pub fn new(capacity: usize) -> Self {
        let (closed_tx, closed_rx) = watch::channel(false);
        Self {
            frames: Mutex::new(VecDeque::with_capacity(capacity)),
            capacity,
            signal: Notify::new(),
            closed: AtomicBool::new(false),
            closed_tx,
            closed_rx,
        }
    }

    /// Pushes one frame, dropping it when the queue is full or closed.
    ///
    /// Dropping is the correct behaviour: a relay must not buffer for a slow
    /// peer and must never apply backpressure to the sender's path.
    pub fn push(&self, frame: Frame) -> bool {
        if self.is_closed() {
            return false;
        }
        let mut frames = self.lock();
        if frames.len() >= self.capacity {
            return false;
        }
        frames.push_back(frame);
        drop(frames);
        self.signal.notify_one();
        true
    }

    /// Closes the queue and wakes both ends of the connection.
    pub fn close(&self) {
        if !self.closed.swap(true, Ordering::AcqRel) {
            let _ = self.closed_tx.send(true);
            self.signal.notify_one();
        }
    }

    /// True once the queue is closed.
    pub fn is_closed(&self) -> bool {
        self.closed.load(Ordering::Acquire)
    }

    /// Waits until the queue is closed.
    pub async fn closed(&self) {
        let mut rx = self.closed_rx.clone();
        while !*rx.borrow_and_update() {
            if rx.changed().await.is_err() {
                return;
            }
        }
    }

    /// The next frame, or `None` when the queue was closed and drained.
    pub async fn next(&self) -> Option<Frame> {
        loop {
            if let Some(frame) = self.pop() {
                return Some(frame);
            }
            if self.is_closed() {
                return None;
            }
            let mut closed = self.closed_rx.clone();
            tokio::select! {
                _ = self.signal.notified() => continue,
                _ = closed.changed() => continue,
            }
        }
    }

    fn pop(&self) -> Option<Frame> {
        self.lock().pop_front()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, VecDeque<Frame>> {
        // The queue is plain data and every critical section is a push or a
        // pop, so a panic while holding it cannot leave it inconsistent.
        self.frames
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }
}

/// An authenticated session.
#[derive(Debug)]
pub struct Session {
    node: NodeId,
    net: NetworkId,
    last_seen_ms: u64,
    /// Ticket expiry in UNIX seconds. A session never outlives its ticket: a
    /// removed node keeps relay access only until the ticket the server issued
    /// before its removal expires.
    expires_at: u64,
    multihop: (bool, Option<u8>),
    rates: SessionRates,
    out: Outbound,
}

impl Session {
    /// A session created by a successful AUTH.
    pub fn new(
        node: NodeId,
        net: NetworkId,
        now_ms: u64,
        expires_at: u64,
        out: Outbound,
        limits: &crate::config::RelayLimits,
    ) -> Self {
        Self {
            node,
            net,
            last_seen_ms: now_ms,
            expires_at,
            multihop: (false, None),
            rates: SessionRates::new(limits),
            out,
        }
    }

    /// The ticket expiry in UNIX seconds.
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    /// Extends a session that re-authenticated with a later ticket.
    ///
    /// The rate-limit state is deliberately untouched: re-authenticating must
    /// not be a way to reset the per-session caps.
    pub fn refresh(&mut self, now_ms: u64, expires_at: u64) {
        self.last_seen_ms = now_ms;
        self.expires_at = self.expires_at.max(expires_at);
    }

    /// Applies the signed multihop claims from an accepted ticket.
    pub fn set_multihop(&mut self, enabled: bool, profile: Option<u8>) {
        self.multihop = (enabled, profile);
    }

    /// Multihop entitlement and optional constraint profile from the ticket.
    pub fn multihop(&self) -> (bool, Option<u8>) {
        self.multihop
    }

    /// The authenticated identity: network and node from the verified ticket.
    pub fn identity(&self) -> (NetworkId, NodeId) {
        (self.net, self.node)
    }

    /// The authenticated node.
    pub fn node(&self) -> NodeId {
        self.node
    }

    /// The network the ticket was issued for.
    pub fn net(&self) -> NetworkId {
        self.net
    }

    /// The network by reference, for iterators over live sessions.
    pub fn net_ref(&self) -> &NetworkId {
        &self.net
    }

    /// Where a reply to this session goes.
    pub fn outbound(&self) -> &Outbound {
        &self.out
    }

    /// Records a valid message from the node.
    pub fn touch(&mut self, now_ms: u64) {
        self.last_seen_ms = now_ms;
    }

    /// The limiter state of this session.
    pub fn rates_mut(&mut self) -> &mut SessionRates {
        &mut self.rates
    }

    /// True when the session is idle for longer than the timeout, or when its
    /// ticket has expired.
    pub fn is_expired(&self, now_ms: u64, expiry_ms: u64, unix_secs: u64) -> bool {
        unix_secs >= self.expires_at || now_ms.saturating_sub(self.last_seen_ms) > expiry_ms
    }
}

/// What happened when a session was added.
#[derive(Debug)]
pub enum Inserted {
    /// The session was added, possibly removing a roaming session and a displaced session.
    Ok([Option<Box<Session>>; 2]),
    /// The table is full.
    Full,
}

/// The bounded session table, indexed by source address, `(network, node)`, and `node`.
#[derive(Debug)]
pub struct SessionTable {
    capacity: usize,
    by_address: HashMap<SourceAddr, Session>,
    by_identity: HashMap<(NetworkId, NodeId), SourceAddr>,
    by_node: HashMap<NodeId, Vec<(NetworkId, SourceAddr)>>,
}

impl SessionTable {
    /// An empty table that holds at most `capacity` sessions.
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            by_address: HashMap::new(),
            by_identity: HashMap::new(),
            by_node: HashMap::new(),
        }
    }

    /// The number of sessions.
    pub fn len(&self) -> usize {
        self.by_address.len()
    }

    /// True when the table is empty.
    pub fn is_empty(&self) -> bool {
        self.by_address.is_empty()
    }

    /// The session at a source address.
    pub fn get(&self, address: &SourceAddr) -> Option<&Session> {
        self.by_address.get(address)
    }

    /// The session at a source address, mutably.
    pub fn get_mut(&mut self, address: &SourceAddr) -> Option<&mut Session> {
        self.by_address.get_mut(address)
    }

    /// The source address of a node's session within a network.
    pub fn address_of(&self, net: NetworkId, node: NodeId) -> Option<SourceAddr> {
        self.by_identity.get(&(net, node)).copied()
    }

    /// Finds the unique session for `node` matching an 8-byte transit network identifier.
    ///
    /// Returns `None` if zero or ambiguously multiple sessions hash to the same identifier.
    pub fn address_by_node_and_transit_net(
        &self,
        sender_network: RelayNetworkId,
        node: NodeId,
    ) -> Option<(NetworkId, SourceAddr)> {
        let entries = self.by_node.get(&node)?;
        let mut matched = None;
        for &(net, address) in entries {
            if relay_network_id(net) == sender_network {
                if matched.is_some() {
                    return None;
                }
                matched = Some((net, address));
            }
        }
        matched
    }

    /// Adds a session.
    ///
    /// A new session for an identity replaces its previous session and any
    /// other session using the source address.
    pub fn insert(&mut self, address: SourceAddr, session: Session) -> Inserted {
        let identity = session.identity();
        let roamed = match self.by_identity.get(&identity).copied() {
            Some(previous) if previous != address => self.remove(&previous),
            _ => None,
        };
        let known = self.by_address.contains_key(&address);
        if !known && self.by_address.len() >= self.capacity {
            return Inserted::Full;
        }
        let displaced = self.remove(&address);
        self.by_address.insert(address, session);
        self.by_identity.insert(identity, address);
        self.by_node
            .entry(identity.1)
            .or_default()
            .push((identity.0, address));
        Inserted::Ok([roamed.map(Box::new), displaced.map(Box::new)])
    }

    /// Removes the session at a source address.
    pub fn remove(&mut self, address: &SourceAddr) -> Option<Session> {
        let session = self.by_address.remove(address)?;
        let identity = session.identity();
        self.by_identity.remove(&identity);
        if let Some(entries) = self.by_node.get_mut(&identity.1) {
            entries.retain(|&(net, addr)| !(net == identity.0 && addr == *address));
            if entries.is_empty() {
                self.by_node.remove(&identity.1);
            }
        }
        Some(session)
    }

    /// Removes the session at a source address if it has expired.
    pub fn remove_expired(
        &mut self,
        address: &SourceAddr,
        now_ms: u64,
        expiry_ms: u64,
        unix_secs: u64,
    ) -> Option<Session> {
        let expired = self
            .by_address
            .get(address)
            .map(|session| session.is_expired(now_ms, expiry_ms, unix_secs))?;
        if expired {
            self.remove(address)
        } else {
            None
        }
    }

    /// The networks that hold at least one live session, for the shared
    /// budget table: an AUTH counts them from here, so every removal path is
    /// correct without a release call to forget.
    pub fn networks_in_use(&self) -> impl Iterator<Item = &NetworkId> {
        self.by_address.values().map(|session| session.net_ref())
    }

    /// Sessions one network holds at once.
    pub fn count_in_net(&self, net: NetworkId) -> usize {
        self.by_address
            .values()
            .filter(|session| session.net() == net)
            .count()
    }

    /// Removes every expired session and returns them.
    pub fn expire(&mut self, now_ms: u64, expiry_ms: u64, unix_secs: u64) -> Vec<Session> {
        let expired: Vec<SourceAddr> = self
            .by_address
            .iter()
            .filter(|(_, session)| session.is_expired(now_ms, expiry_ms, unix_secs))
            .map(|(address, _)| *address)
            .collect();
        let mut removed = Vec::with_capacity(expired.len());
        for address in expired {
            if let Some(session) = self.remove(&address) {
                removed.push(session);
            }
        }
        removed
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn address(port: u16) -> SourceAddr {
        SourceAddr::udp(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
    }

    fn session(node_byte: u8, now_ms: u64) -> Session {
        Session::new(
            NodeId::from_bytes([node_byte; 32]),
            NetworkId::from_bytes([0x31; 16]),
            now_ms,
            u64::MAX,
            Outbound::Udp,
            &crate::config::RelayLimits::default(),
        )
    }

    #[test]
    fn a_session_ends_at_its_ticket_expiry() {
        let mut entry = session(1, 0);
        entry = Session::new(
            entry.node(),
            entry.net(),
            0,
            1_000,
            Outbound::Udp,
            &crate::config::RelayLimits::default(),
        );
        assert!(!entry.is_expired(0, u64::MAX, 999));
        assert!(entry.is_expired(0, u64::MAX, 1_000));
        assert!(entry.is_expired(0, u64::MAX, 2_000));
    }

    #[test]
    fn refreshing_a_session_keeps_its_rate_state() {
        let limits = crate::config::RelayLimits {
            session_packets_per_sec: 1,
            session_packets_burst: 1,
            ..crate::config::RelayLimits::default()
        };
        let mut entry = Session::new(
            NodeId::from_bytes([7; 32]),
            NetworkId::from_bytes([0x31; 16]),
            0,
            1_000,
            Outbound::Udp,
            &limits,
        );
        assert!(entry.rates_mut().allow_packet(0, 1));
        assert!(!entry.rates_mut().allow_packet(0, 1));
        entry.refresh(0, 2_000);
        assert_eq!(entry.expires_at(), 2_000);
        assert!(
            !entry.rates_mut().allow_packet(0, 1),
            "re-authenticating must not refill the session bucket"
        );
    }

    #[test]
    fn a_refresh_never_shortens_the_ticket_expiry() {
        let mut entry = Session::new(
            NodeId::from_bytes([2; 32]),
            NetworkId::from_bytes([0x31; 16]),
            0,
            1_000,
            Outbound::Udp,
            &crate::config::RelayLimits::default(),
        );
        entry.refresh(10, 500);
        assert_eq!(entry.expires_at(), 1_000);
    }

    #[test]
    fn a_session_is_found_by_address_and_by_identity() {
        let mut table = SessionTable::new(10);
        let key = address(1000);
        assert!(matches!(
            table.insert(key, session(1, 0)),
            Inserted::Ok([None, None])
        ));
        assert_eq!(table.len(), 1);
        assert_eq!(
            table.get(&key).map(|session| session.node()),
            Some(NodeId::from_bytes([1u8; 32]))
        );
        assert_eq!(
            table.address_of(
                NetworkId::from_bytes([0x31; 16]),
                NodeId::from_bytes([1u8; 32])
            ),
            Some(key)
        );
    }

    #[test]
    fn a_second_auth_for_a_node_replaces_the_previous_session() {
        let mut table = SessionTable::new(10);
        let first = address(1000);
        let second = address(2000);
        table.insert(first, session(1, 0));
        let replaced = match table.insert(second, session(1, 10)) {
            Inserted::Ok([roamed, None]) => roamed.expect("previous session"),
            Inserted::Ok(_) => panic!("unexpected displaced session"),
            Inserted::Full => panic!("table is not full"),
        };
        assert_eq!(replaced.node(), NodeId::from_bytes([1u8; 32]));
        assert_eq!(table.len(), 1);
        assert!(table.get(&first).is_none());
        assert_eq!(
            table.address_of(replaced.net(), replaced.node()),
            Some(second)
        );
    }

    #[test]
    fn the_table_is_bounded() {
        let mut table = SessionTable::new(2);
        table.insert(address(1000), session(1, 0));
        table.insert(address(2000), session(2, 0));
        assert!(matches!(
            table.insert(address(3000), session(3, 0)),
            Inserted::Full
        ));
        assert_eq!(table.len(), 2);
        // Re-authenticating at a known address still works when full.
        assert!(matches!(
            table.insert(address(1000), session(1, 10)),
            Inserted::Ok(_)
        ));
    }

    #[test]
    fn sessions_expire_after_the_timeout() {
        let mut table = SessionTable::new(10);
        let expiry_ms = crate::config::SESSION_EXPIRY_SECS * 1000;
        table.insert(address(1000), session(1, 0));
        assert!(table.expire(59_000, expiry_ms, 0).is_empty());
        assert!(table.expire(60_000, expiry_ms, 0).is_empty());
        let removed = table.expire(61_000, expiry_ms, 0);
        assert_eq!(removed.len(), 1);
        assert!(table.is_empty());
        assert!(table
            .address_of(
                NetworkId::from_bytes([0x31; 16]),
                NodeId::from_bytes([1u8; 32])
            )
            .is_none());
    }

    #[test]
    fn a_touched_session_survives_the_expiry() {
        let mut table = SessionTable::new(10);
        let key = address(1000);
        table.insert(key, session(1, 0));
        table.get_mut(&key).unwrap().touch(50_000);
        assert!(table.remove_expired(&key, 60_001, 60_000, 0).is_none());
        assert!(table.remove_expired(&key, 200_000, 60_000, 0).is_some());
    }

    #[test]
    fn the_queue_drops_frames_that_do_not_fit() {
        let frame = Frame::from_message(&[0x29]).expect("frame");
        assert_eq!(frame.as_slice(), &[0x00, 0x01, 0x29]);
        assert!(Frame::from_message(&[]).is_none());
        assert!(Frame::from_message(&vec![0u8; MAX_RELAY_TCP_MESSAGE + 1]).is_none());
    }

    #[tokio::test]
    async fn the_queue_is_bounded_and_closes() {
        let queue = OutQueue::new(1);
        assert!(queue.push(Frame::from_message(&[0x29]).expect("frame")));
        assert!(!queue.push(Frame::from_message(&[0x29]).expect("frame")));
        assert_eq!(
            queue.next().await.map(|frame| frame.as_slice().to_vec()),
            Some(vec![0x00, 0x01, 0x29])
        );
        queue.close();
        assert!(queue.is_closed());
        assert!(queue.next().await.is_none());
        queue.closed().await;
    }

    #[test]
    fn sessions_are_counted_per_network() {
        let mut table = SessionTable::new(100);
        let net_a = NetworkId::from_bytes([0x31; 16]);
        let net_b = NetworkId::from_bytes([0x32; 16]);
        let make = |node: u8, net: NetworkId, _port: u16| {
            Session::new(
                NodeId::from_bytes([node; 32]),
                net,
                0,
                u64::MAX,
                Outbound::Udp,
                &crate::config::RelayLimits::default(),
            )
        };
        table.insert(address(1), make(1, net_a, 1));
        table.insert(address(2), make(2, net_a, 2));
        table.insert(address(3), make(3, net_b, 3));
        assert_eq!(table.count_in_net(net_a), 2);
        assert_eq!(table.count_in_net(net_b), 1);
        let distinct: std::collections::HashSet<_> = table.networks_in_use().collect();
        assert_eq!(distinct.len(), 2);
        // A replaced session does not double-count its network.
        table.insert(address(4), make(2, net_a, 4));
        assert_eq!(table.count_in_net(net_a), 2);
        let distinct: std::collections::HashSet<_> = table.networks_in_use().collect();
        assert_eq!(distinct.len(), 2);
    }

    #[test]
    fn transit_network_lookup_isolates_multiple_networks_per_node() {
        let mut table = SessionTable::new(100);
        let net_a = NetworkId::from_bytes([0x31; 16]);
        let net_b = NetworkId::from_bytes([0x32; 16]);
        let net_c = NetworkId::from_bytes([0x33; 16]);
        let target = NodeId::from_bytes([0x09; 32]);
        let make = |net: NetworkId| {
            Session::new(
                target,
                net,
                0,
                u64::MAX,
                Outbound::Udp,
                &crate::config::RelayLimits::default(),
            )
        };
        let addr_a = address(10);
        let addr_b = address(20);
        table.insert(addr_a, make(net_a));
        table.insert(addr_b, make(net_b));

        assert_eq!(
            table.address_by_node_and_transit_net(relay_network_id(net_a), target),
            Some((net_a, addr_a))
        );
        assert_eq!(
            table.address_by_node_and_transit_net(relay_network_id(net_b), target),
            Some((net_b, addr_b))
        );
        assert_eq!(
            table.address_by_node_and_transit_net(relay_network_id(net_c), target),
            None
        );

        table.remove(&addr_a);
        assert_eq!(
            table.address_by_node_and_transit_net(relay_network_id(net_a), target),
            None
        );
        assert_eq!(
            table.address_by_node_and_transit_net(relay_network_id(net_b), target),
            Some((net_b, addr_b))
        );
    }
}
