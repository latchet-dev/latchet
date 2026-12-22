//! Synchronous, runtime-free authenticated session table parameterized over
//! outbound transport handle `O`.

use std::collections::HashMap;
use std::net::SocketAddr;

use latchet_proto::identity::{NetworkId, NodeId};
use latchet_proto::relay::{relay_network_id, RelayNetworkId};

use crate::config::ForwardLimits;
use crate::limit::SessionRates;

/// The transport identity of an authenticated session.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SourceKey {
    /// Direct UDP endpoint.
    Udp(SocketAddr),
    /// TCP/TLS fallback connection endpoint (platform relay only).
    Tcp(SocketAddr),
    /// Chained client arriving inside an authenticated platform relay's `RECV`.
    ViaPlatformRelay {
        /// Platform relay carrying the encapsulated session.
        relay: NodeId,
        /// Authenticated peer identity from outer `RECV.src`.
        peer: NodeId,
    },
}

/// An authenticated session with outbound transport metadata `O`.
#[derive(Debug)]
pub struct Session<O> {
    node: NodeId,
    net: NetworkId,
    last_seen_ms: u64,
    expires_at: u64,
    multihop: (bool, Option<u8>),
    rates: SessionRates,
    out: O,
}

impl<O> Session<O> {
    /// Creates a session after a successful `AUTH`.
    pub fn new(
        node: NodeId,
        net: NetworkId,
        now_ms: u64,
        expires_at: u64,
        out: O,
        limits: &ForwardLimits,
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

    /// Ticket expiry in UNIX seconds.
    pub fn expires_at(&self) -> u64 {
        self.expires_at
    }

    /// Extends a session that re-authenticated with a newer ticket without
    /// resetting its per-session rate limiters.
    pub fn refresh(&mut self, now_ms: u64, expires_at: u64) {
        self.last_seen_ms = now_ms;
        self.expires_at = self.expires_at.max(expires_at);
    }

    /// Applies signed multihop claims from an accepted platform ticket.
    pub fn set_multihop(&mut self, enabled: bool, profile: Option<u8>) {
        self.multihop = (enabled, profile);
    }

    /// Multihop entitlement and optional constraint profile from the ticket.
    pub fn multihop(&self) -> (bool, Option<u8>) {
        self.multihop
    }

    /// Authenticated `(network, node)` identity from the verified ticket.
    pub fn identity(&self) -> (NetworkId, NodeId) {
        (self.net, self.node)
    }

    /// Authenticated node identity.
    pub fn node(&self) -> NodeId {
        self.node
    }

    /// Authenticated network identity.
    pub fn net(&self) -> NetworkId {
        self.net
    }

    /// Authenticated network identity by reference.
    pub fn net_ref(&self) -> &NetworkId {
        &self.net
    }

    /// Outbound transport metadata.
    pub fn outbound(&self) -> &O {
        &self.out
    }

    /// Records a valid message from the node.
    pub fn touch(&mut self, now_ms: u64) {
        self.last_seen_ms = now_ms;
    }

    /// Mutable access to this session's rate limiters.
    pub fn rates_mut(&mut self) -> &mut SessionRates {
        &mut self.rates
    }

    /// True when the session has exceeded its idle timeout or ticket expiry.
    pub fn is_expired(&self, now_ms: u64, expiry_ms: u64, unix_secs: u64) -> bool {
        unix_secs >= self.expires_at || now_ms.saturating_sub(self.last_seen_ms) > expiry_ms
    }
}

/// Result of inserting a session into [`SessionTable`].
#[derive(Debug)]
pub enum Inserted<O> {
    /// Session inserted; up to two displaced/roamed previous sessions are returned.
    Ok([Option<Box<Session<O>>>; 2]),
    /// Session table is at capacity.
    Full,
}

/// Bounded session table indexed by [`SourceKey`], `(NetworkId, NodeId)`, and `NodeId`.
#[derive(Debug)]
pub struct SessionTable<O> {
    capacity: usize,
    by_source: HashMap<SourceKey, Session<O>>,
    by_identity: HashMap<(NetworkId, NodeId), SourceKey>,
    by_node: HashMap<NodeId, Vec<(NetworkId, SourceKey)>>,
}

impl<O> SessionTable<O> {
    /// Builds an empty table holding at most `capacity` sessions.
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            by_source: HashMap::new(),
            by_identity: HashMap::new(),
            by_node: HashMap::new(),
        }
    }

    /// Maximum number of concurrent sessions allowed.
    pub fn capacity(&self) -> usize {
        self.capacity
    }

    /// Current number of active sessions.
    pub fn len(&self) -> usize {
        self.by_source.len()
    }

    /// True when no sessions are active.
    pub fn is_empty(&self) -> bool {
        self.by_source.is_empty()
    }

    /// Looks up a session by source key.
    pub fn get(&self, key: &SourceKey) -> Option<&Session<O>> {
        self.by_source.get(key)
    }

    /// Looks up a session mutably by source key.
    pub fn get_mut(&mut self, key: &SourceKey) -> Option<&mut Session<O>> {
        self.by_source.get_mut(key)
    }

    /// Finds the active source key for `(net, node)`.
    pub fn key_of(&self, net: NetworkId, node: NodeId) -> Option<SourceKey> {
        self.by_identity.get(&(net, node)).copied()
    }

    /// Finds the unique session for `node` matching an 8-byte transit network identifier.
    pub fn key_by_node_and_transit_net(
        &self,
        sender_network: RelayNetworkId,
        node: NodeId,
    ) -> Option<(NetworkId, SourceKey)> {
        let entries = self.by_node.get(&node)?;
        let mut matched = None;
        for &(net, key) in entries {
            if relay_network_id(net) == sender_network {
                if matched.is_some() {
                    return None;
                }
                matched = Some((net, key));
            }
        }
        matched
    }

    /// Inserts a session, replacing any previous session for the same identity or source key.
    pub fn insert(&mut self, key: SourceKey, session: Session<O>) -> Inserted<O> {
        let identity = session.identity();
        let roamed = match self.by_identity.get(&identity).copied() {
            Some(previous) if previous != key => self.remove(&previous),
            _ => None,
        };
        let known = self.by_source.contains_key(&key);
        if !known && self.by_source.len() >= self.capacity {
            return Inserted::Full;
        }
        let mut displaced = self.remove(&key);
        let mut roamed = roamed;
        let mut session = session;
        // The limits belong to the identity: a session that replaces its own
        // predecessor continues with what that one had left.
        if let Some(previous) = roamed
            .as_mut()
            .or(displaced.as_mut())
            .filter(|previous| previous.identity() == identity)
        {
            std::mem::swap(&mut session.rates, &mut previous.rates);
        }
        self.by_source.insert(key, session);
        self.by_identity.insert(identity, key);
        self.by_node
            .entry(identity.1)
            .or_default()
            .push((identity.0, key));
        Inserted::Ok([roamed.map(Box::new), displaced.map(Box::new)])
    }

    /// Removes the session at `key`.
    pub fn remove(&mut self, key: &SourceKey) -> Option<Session<O>> {
        let session = self.by_source.remove(key)?;
        let identity = session.identity();
        self.by_identity.remove(&identity);
        if let Some(entries) = self.by_node.get_mut(&identity.1) {
            entries.retain(|&(net, existing)| !(net == identity.0 && existing == *key));
            if entries.is_empty() {
                self.by_node.remove(&identity.1);
            }
        }
        Some(session)
    }

    /// Removes the session for `(net, node)` if present.
    pub fn remove_by_identity(&mut self, net: NetworkId, node: NodeId) -> Option<Session<O>> {
        let key = self.by_identity.get(&(net, node)).copied()?;
        self.remove(&key)
    }

    /// Removes the session at `key` if it has expired.
    pub fn remove_expired(
        &mut self,
        key: &SourceKey,
        now_ms: u64,
        expiry_ms: u64,
        unix_secs: u64,
    ) -> Option<Session<O>> {
        let expired = self
            .by_source
            .get(key)
            .map(|session| session.is_expired(now_ms, expiry_ms, unix_secs))?;
        if expired {
            self.remove(key)
        } else {
            None
        }
    }

    /// Clears all active sessions and returns them.
    pub fn clear(&mut self) -> Vec<Session<O>> {
        self.by_identity.clear();
        self.by_node.clear();
        self.by_source.drain().map(|(_, s)| s).collect()
    }

    /// Iterator over networks with at least one active session.
    pub fn networks_in_use(&self) -> impl Iterator<Item = &NetworkId> {
        self.by_source.values().map(|session| session.net_ref())
    }

    /// Number of active sessions belonging to `net`.
    pub fn count_in_net(&self, net: NetworkId) -> usize {
        self.by_source
            .values()
            .filter(|session| session.net() == net)
            .count()
    }

    /// Removes every expired session and returns them.
    pub fn expire(&mut self, now_ms: u64, expiry_ms: u64, unix_secs: u64) -> Vec<Session<O>> {
        let expired: Vec<SourceKey> = self
            .by_source
            .iter()
            .filter(|(_, session)| session.is_expired(now_ms, expiry_ms, unix_secs))
            .map(|(key, _)| *key)
            .collect();
        let mut removed = Vec::with_capacity(expired.len());
        for key in expired {
            if let Some(session) = self.remove(&key) {
                removed.push(session);
            }
        }
        removed
    }
}
