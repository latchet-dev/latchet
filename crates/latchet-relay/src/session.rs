// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! Platform relay TCP fallback framing/queue and session table wrapper over
//! `latchet_relay_core::SessionTable`.

use std::collections::VecDeque;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};

use latchet_proto::identity::{NetworkId, NodeId};
use latchet_proto::limits::MAX_RELAY_TCP_MESSAGE;
use latchet_proto::relay::RelayNetworkId;
use latchet_relay_core::session::{
    Inserted as CoreInserted, Session as CoreSession, SessionTable as CoreSessionTable, SourceKey,
};
use tokio::sync::{watch, Notify};

/// The transport a session arrived on.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Transport {
    /// The relay's UDP listener.
    Udp,
    /// The relay's TCP listener with TLS.
    Tcp,
}

/// The key of a platform-relay session: its transport and source address.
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

    fn into_key(self) -> SourceKey {
        match self.transport {
            Transport::Udp => SourceKey::Udp(self.address),
            Transport::Tcp => SourceKey::Tcp(self.address),
        }
    }

    fn from_key(key: SourceKey) -> Option<Self> {
        match key {
            SourceKey::Udp(address) => Some(Self::udp(address)),
            SourceKey::Tcp(address) => Some(Self::tcp(address)),
            SourceKey::ViaPlatformRelay { .. } => None,
        }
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

    /// Waits for at least one frame, then copies all remaining ready frames
    /// into `out` under a single mutex lock up to `max_bytes`.
    ///
    /// Always pops at least one frame when available so a single frame cannot
    /// stall the queue even if `max_bytes` is smaller than that frame. Returns
    /// the number of frames drained, or `0` once the queue is closed and empty.
    pub async fn drain_into(&self, out: &mut Vec<u8>, max_bytes: usize) -> usize {
        out.clear();
        loop {
            let drained = self.try_drain_into(out, max_bytes);
            if drained > 0 {
                return drained;
            }
            if self.is_closed() {
                return 0;
            }
            let mut closed = self.closed_rx.clone();
            tokio::select! {
                _ = self.signal.notified() => continue,
                _ = closed.changed() => continue,
            }
        }
    }

    fn try_drain_into(&self, out: &mut Vec<u8>, max_bytes: usize) -> usize {
        let mut frames = self.lock();
        let Some(first) = frames.pop_front() else {
            return 0;
        };
        out.extend_from_slice(first.as_slice());
        let mut count = 1usize;
        while let Some(next) = frames.front() {
            if out.len().saturating_add(next.as_slice().len()) > max_bytes {
                break;
            }
            if let Some(frame) = frames.pop_front() {
                out.extend_from_slice(frame.as_slice());
                count += 1;
            }
        }
        count
    }

    fn pop(&self) -> Option<Frame> {
        self.lock().pop_front()
    }

    fn lock(&self) -> std::sync::MutexGuard<'_, VecDeque<Frame>> {
        self.frames
            .lock()
            .unwrap_or_else(|error| error.into_inner())
    }
}

/// Authenticated platform-relay session backed by `latchet_relay_core::Session`.
pub type Session = CoreSession<Outbound>;

/// Result of inserting a session into [`SessionTable`].
pub type Inserted = CoreInserted<Outbound>;

/// Bounded platform-relay session table wrapping `latchet_relay_core::SessionTable`.
#[derive(Debug)]
pub struct SessionTable {
    inner: CoreSessionTable<Outbound>,
}

impl SessionTable {
    /// An empty table that holds at most `capacity` sessions.
    pub fn new(capacity: usize) -> Self {
        Self {
            inner: CoreSessionTable::new(capacity),
        }
    }

    /// The number of sessions.
    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// True when the table is empty.
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// The session at a source address.
    pub fn get(&self, address: &SourceAddr) -> Option<&Session> {
        self.inner.get(&address.into_key())
    }

    /// The session at a source address, mutably.
    pub fn get_mut(&mut self, address: &SourceAddr) -> Option<&mut Session> {
        self.inner.get_mut(&address.into_key())
    }

    /// The source address of a node's session within a network.
    pub fn address_of(&self, net: NetworkId, node: NodeId) -> Option<SourceAddr> {
        self.inner.key_of(net, node).and_then(SourceAddr::from_key)
    }

    /// The source address of a node of another network that the session at
    /// `sender` may send to because of a share.
    pub fn foreign_address_of(&self, sender: &SourceAddr, node: NodeId) -> Option<SourceAddr> {
        self.inner
            .foreign_key_of(&sender.into_key(), node)
            .and_then(SourceAddr::from_key)
    }

    /// Finds the session of a node shared into the network an 8-byte transit
    /// identifier stands for, and that network.
    pub fn foreign_address_by_transit_net(
        &self,
        sender_network: RelayNetworkId,
        node: NodeId,
    ) -> Option<(NetworkId, SourceAddr)> {
        let (net, key) = self
            .inner
            .foreign_key_by_transit_net(sender_network, node)?;
        Some((net, SourceAddr::from_key(key)?))
    }

    /// Finds the unique session for `node` matching an 8-byte transit network identifier.
    pub fn address_by_node_and_transit_net(
        &self,
        sender_network: RelayNetworkId,
        node: NodeId,
    ) -> Option<(NetworkId, SourceAddr)> {
        let (net, key) = self
            .inner
            .key_by_node_and_transit_net(sender_network, node)?;
        Some((net, SourceAddr::from_key(key)?))
    }

    /// Adds a session, replacing any prior session for the same identity or address.
    pub fn insert(&mut self, address: SourceAddr, session: Session) -> Inserted {
        self.inner.insert(address.into_key(), session)
    }

    /// Removes the session at a source address.
    pub fn remove(&mut self, address: &SourceAddr) -> Option<Session> {
        self.inner.remove(&address.into_key())
    }

    /// Removes the session at a source address if it has expired.
    pub fn remove_expired(
        &mut self,
        address: &SourceAddr,
        now_ms: u64,
        expiry_ms: u64,
        unix_secs: u64,
    ) -> Option<Session> {
        self.inner
            .remove_expired(&address.into_key(), now_ms, expiry_ms, unix_secs)
    }

    /// The networks that hold at least one live session.
    pub fn networks_in_use(&self) -> impl Iterator<Item = &NetworkId> {
        self.inner.networks_in_use()
    }

    /// Sessions one network holds at once.
    pub fn count_in_net(&self, net: NetworkId) -> usize {
        self.inner.count_in_net(net)
    }

    /// Removes every expired session and returns them.
    pub fn expire(&mut self, now_ms: u64, expiry_ms: u64, unix_secs: u64) -> Vec<Session> {
        self.inner.expire(now_ms, expiry_ms, unix_secs)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use latchet_proto::relay::relay_network_id;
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
            &crate::config::RelayLimits::default().to_forward_limits(),
        )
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

    #[tokio::test]
    async fn drain_into_coalesces_ready_frames_up_to_byte_limit() {
        let queue = OutQueue::new(8);
        let payloads: Vec<Vec<u8>> = (0..5u8).map(|i| vec![i; 10]).collect();
        for payload in &payloads {
            assert!(queue.push(Frame::from_message(payload).expect("frame")));
        }

        // Each frame is 12 bytes (2-byte length + 10-byte payload).
        // A 30-byte limit drains 2 frames (24 bytes) and leaves 3 queued.
        let mut out = Vec::new();
        let count = queue.drain_into(&mut out, 30).await;
        assert_eq!(count, 2);
        assert_eq!(out.len(), 24);

        // Draining with a larger limit takes the remaining 3 frames together.
        let count = queue.drain_into(&mut out, 1024).await;
        assert_eq!(count, 3);
        assert_eq!(out.len(), 36);

        // Once closed and empty, drain_into returns 0.
        queue.close();
        assert_eq!(queue.drain_into(&mut out, 1024).await, 0);
        assert!(out.is_empty());
    }

    #[test]
    fn transit_network_lookup_isolates_multiple_networks_per_node() {
        let mut table = SessionTable::new(100);
        let net_a = NetworkId::from_bytes([0x31; 16]);
        let net_b = NetworkId::from_bytes([0x32; 16]);
        let net_c = NetworkId::from_bytes([0x33; 16]);
        let target = NodeId::from_bytes([0x09; 32]);
        let limits = crate::config::RelayLimits::default().to_forward_limits();
        let addr_a = address(10);
        let addr_b = address(20);
        table.insert(
            addr_a,
            Session::new(target, net_a, 0, u64::MAX, Outbound::Udp, &limits),
        );
        table.insert(
            addr_b,
            Session::new(target, net_b, 0, u64::MAX, Outbound::Udp, &limits),
        );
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
        let _ = session(1, 0);
    }
}
