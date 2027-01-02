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
    /// When the session last carried a connection rather than a probe, or
    /// when it began: one that is new may be about to.
    carried_ms: u64,
    expires_at: u64,
    multihop: (bool, Option<u8>),
    /// The other networks the node is shared into, and the expiry of the ticket
    /// that said so.
    shared_into: (u64, Box<[NetworkId]>),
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
            carried_ms: now_ms,
            expires_at,
            multihop: (false, None),
            shared_into: (0, Box::default()),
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

    /// Applies the networks a ticket says the node is shared into, unless a
    /// ticket that expires later already said otherwise: an older ticket must
    /// not bring an ended share back.
    pub fn set_shared_into(&mut self, ticket_expires_at: u64, networks: Vec<NetworkId>) {
        if ticket_expires_at >= self.shared_into.0 {
            self.shared_into = (ticket_expires_at, networks.into_boxed_slice());
        }
    }

    /// True when the node is shared into this other network.
    pub fn is_shared_into(&self, network: NetworkId) -> bool {
        self.shared_into.1.contains(&network)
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

    /// Outbound transport metadata.
    pub fn outbound(&self) -> &O {
        &self.out
    }

    /// Records a valid message from the node.
    pub fn touch(&mut self, now_ms: u64) {
        self.last_seen_ms = now_ms;
    }

    /// Records a packet of a connection to or from the node.
    pub fn carry(&mut self, now_ms: u64) {
        self.carried_ms = now_ms;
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

/// Bounded session table indexed by [`SourceKey`], `(NetworkId, NodeId)`, `NodeId`, and `NetworkId`.
#[derive(Debug)]
pub struct SessionTable<O> {
    capacity: usize,
    by_source: HashMap<SourceKey, Session<O>>,
    by_identity: HashMap<(NetworkId, NodeId), SourceKey>,
    by_node: HashMap<NodeId, Vec<(NetworkId, SourceKey)>>,
    by_net_count: HashMap<NetworkId, usize>,
}

impl<O> SessionTable<O> {
    /// Builds an empty table holding at most `capacity` sessions.
    pub fn new(capacity: usize) -> Self {
        Self {
            capacity,
            by_source: HashMap::new(),
            by_identity: HashMap::new(),
            by_node: HashMap::new(),
            by_net_count: HashMap::new(),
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

    /// Finds the session of `node` in another network that the session at
    /// `sender` may send to, because one of the two nodes is shared into the
    /// network of the other.
    ///
    /// Only for a destination [`key_of`](Self::key_of) does not find: within
    /// one network no share is ever needed.
    pub fn foreign_key_of(&self, sender: &SourceKey, node: NodeId) -> Option<SourceKey> {
        let from = self.by_source.get(sender)?;
        self.by_node
            .get(&node)?
            .iter()
            .find(|(net, key)| {
                from.is_shared_into(*net)
                    || self
                        .by_source
                        .get(key)
                        .is_some_and(|to| to.is_shared_into(from.net))
            })
            .map(|&(_, key)| key)
    }

    /// Finds the session of a node that is shared into the network an 8-byte
    /// transit identifier stands for, and that network.
    ///
    /// Only for a destination
    /// [`key_by_node_and_transit_net`](Self::key_by_node_and_transit_net) does
    /// not find.
    pub fn foreign_key_by_transit_net(
        &self,
        sender_network: RelayNetworkId,
        node: NodeId,
    ) -> Option<(NetworkId, SourceKey)> {
        self.by_node.get(&node)?.iter().find_map(|(_, key)| {
            self.by_source
                .get(key)?
                .shared_into
                .1
                .iter()
                .find(|net| relay_network_id(**net) == sender_network)
                .map(|net| (*net, *key))
        })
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

    /// Removes the session that has carried no connection for the longest time,
    /// if that is at least `idle_ms`.
    pub fn remove_unused(&mut self, now_ms: u64, idle_ms: u64) -> Option<Session<O>> {
        let (key, session) = self.by_source.iter().min_by_key(|(_, s)| s.carried_ms)?;
        if now_ms.saturating_sub(session.carried_ms) < idle_ms {
            return None;
        }
        let key = *key;
        self.remove(&key)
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
            if previous.shared_into.0 > session.shared_into.0 {
                std::mem::swap(&mut session.shared_into, &mut previous.shared_into);
            }
        }
        self.by_source.insert(key, session);
        self.by_identity.insert(identity, key);
        self.by_node
            .entry(identity.1)
            .or_default()
            .push((identity.0, key));
        *self.by_net_count.entry(identity.0).or_insert(0) += 1;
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
        if let Some(count) = self.by_net_count.get_mut(&identity.0) {
            *count -= 1;
            if *count == 0 {
                self.by_net_count.remove(&identity.0);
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
        self.by_net_count.clear();
        self.by_source.drain().map(|(_, s)| s).collect()
    }

    /// Number of active sessions belonging to `net`.
    pub fn count_in_net(&self, net: NetworkId) -> usize {
        self.by_net_count.get(&net).copied().unwrap_or(0)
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

#[cfg(test)]
mod tests {
    use super::*;
    use std::collections::HashSet;

    #[test]
    fn only_a_session_without_a_connection_gives_up_its_place() {
        let mut table = SessionTable::new(3);
        for i in 1..=3 {
            let session = make_session(node(i), net(1), 1000 * u64::from(i), 100);
            assert!(matches!(
                table.insert(udp_key(u16::from(i)), session),
                Inserted::Ok(_)
            ));
        }
        assert!(table.remove_unused(60_999, 60_000).is_none());
        table.get_mut(&udp_key(1)).unwrap().carry(50_000);
        table.get_mut(&udp_key(3)).unwrap().touch(61_000);
        assert!(table.remove_unused(61_999, 60_000).is_none());
        let removed = table.remove_unused(62_000, 60_000).unwrap();
        assert_eq!(removed.node(), node(2));
        assert!(table.remove_unused(62_000, 60_000).is_none());
        assert_eq!(table.len(), 2);
    }
    use std::net::Ipv4Addr;

    fn udp_key(port: u16) -> SourceKey {
        SourceKey::Udp(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
    }

    fn net(byte: u8) -> NetworkId {
        NetworkId::from_bytes([byte; 16])
    }

    fn node(byte: u8) -> NodeId {
        NodeId::from_bytes([byte; 32])
    }

    fn make_session(n: NodeId, network: NetworkId, now_ms: u64, expires_at: u64) -> Session<()> {
        Session::new(
            n,
            network,
            now_ms,
            expires_at,
            (),
            &ForwardLimits::default(),
        )
    }

    fn active_networks(table: &SessionTable<()>) -> Vec<NetworkId> {
        table.by_net_count.keys().copied().collect()
    }

    #[test]
    fn per_network_counts_track_inserts_roaming_displacements_removals_and_clear() {
        let mut table = SessionTable::new(4);
        let net_a = net(0x11);
        let net_b = net(0x22);
        let net_c = net(0x33);

        assert_eq!(table.count_in_net(net_a), 0);
        assert!(active_networks(&table).is_empty());

        // Insert two sessions into net_a and one into net_b.
        assert!(matches!(
            table.insert(udp_key(1), make_session(node(1), net_a, 10, 100)),
            Inserted::Ok([None, None])
        ));
        assert!(matches!(
            table.insert(udp_key(2), make_session(node(2), net_a, 10, 100)),
            Inserted::Ok([None, None])
        ));
        assert!(matches!(
            table.insert(udp_key(3), make_session(node(3), net_b, 10, 100)),
            Inserted::Ok([None, None])
        ));
        assert_eq!(table.count_in_net(net_a), 2);
        assert_eq!(table.count_in_net(net_b), 1);
        assert_eq!(table.count_in_net(net_c), 0);

        // by_net_count tracks only active networks with non-zero counts.
        let nets = active_networks(&table);
        assert_eq!(nets.len(), 2);
        assert_eq!(
            nets.into_iter().collect::<HashSet<_>>(),
            HashSet::from([net_a, net_b])
        );

        // Roaming replacement: (net_a, node 1) moves from port 1 to port 4.
        assert!(matches!(
            table.insert(udp_key(4), make_session(node(1), net_a, 20, 200)),
            Inserted::Ok([Some(_), None])
        ));
        assert_eq!(table.count_in_net(net_a), 2);
        assert_eq!(table.count_in_net(net_b), 1);

        // Source displacement across networks: (net_c, node 4) displaces (net_b, node 3) at port 3.
        assert!(matches!(
            table.insert(udp_key(3), make_session(node(4), net_c, 20, 200)),
            Inserted::Ok([None, Some(_)])
        ));
        assert_eq!(table.count_in_net(net_a), 2);
        assert_eq!(table.count_in_net(net_b), 0);
        assert_eq!(table.count_in_net(net_c), 1);
        let nets = active_networks(&table);
        assert_eq!(nets.len(), 2);
        assert_eq!(
            nets.into_iter().collect::<HashSet<_>>(),
            HashSet::from([net_a, net_c])
        );

        // Combined roaming + source displacement: (net_a, node 2) roams from port 2 to port 3,
        // displacing (net_c, node 4).
        assert!(matches!(
            table.insert(udp_key(3), make_session(node(2), net_a, 30, 300)),
            Inserted::Ok([Some(_), Some(_)])
        ));
        assert_eq!(table.count_in_net(net_a), 2);
        assert_eq!(table.count_in_net(net_c), 0);
        assert_eq!(active_networks(&table), vec![net_a]);

        // Capacity rejection must not mutate counts.
        let mut small = SessionTable::new(1);
        assert!(matches!(
            small.insert(udp_key(10), make_session(node(10), net_a, 0, 100)),
            Inserted::Ok(_)
        ));
        assert!(matches!(
            small.insert(udp_key(11), make_session(node(11), net_b, 0, 100)),
            Inserted::Full
        ));
        assert_eq!(small.count_in_net(net_a), 1);
        assert_eq!(small.count_in_net(net_b), 0);
        assert_eq!(active_networks(&small), vec![net_a]);

        // Explicit remove and remove_by_identity drop zero-count entries immediately.
        assert!(table.remove(&udp_key(4)).is_some());
        assert_eq!(table.count_in_net(net_a), 1);
        assert_eq!(active_networks(&table), vec![net_a]);

        assert!(table.remove_by_identity(net_a, node(2)).is_some());
        assert_eq!(table.count_in_net(net_a), 0);
        assert!(active_networks(&table).is_empty());

        // Expire and remove_expired update counts cleanly.
        table.insert(udp_key(1), make_session(node(1), net_a, 10, 50));
        table.insert(udp_key(2), make_session(node(2), net_a, 10, 500));
        table.insert(udp_key(3), make_session(node(3), net_b, 10, 60));
        assert_eq!(table.count_in_net(net_a), 2);
        assert_eq!(table.count_in_net(net_b), 1);

        assert!(table.remove_expired(&udp_key(1), 10, 1_000, 50).is_some());
        assert_eq!(table.count_in_net(net_a), 1);
        assert_eq!(table.count_in_net(net_b), 1);

        let expired = table.expire(10, 1_000, 60);
        assert_eq!(expired.len(), 1);
        assert_eq!(table.count_in_net(net_a), 1);
        assert_eq!(table.count_in_net(net_b), 0);
        assert_eq!(active_networks(&table), vec![net_a]);

        // Clear empties counts and by_net_count.
        let cleared = table.clear();
        assert_eq!(cleared.len(), 1);
        assert_eq!(table.count_in_net(net_a), 0);
        assert!(active_networks(&table).is_empty());
    }
}
