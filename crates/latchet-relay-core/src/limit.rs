//! Token buckets and bounded tables for pre-authentication, per-session,
//! per-network, and whole-relay rate limits.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;

use latchet_proto::identity::{NetworkId, NodeId};
use latchet_proto::ip::source_prefix;
use latchet_proto::relay_stats::NetworkStats;

use crate::config::ForwardLimits;

/// How long a pre-auth source may be idle before its limiter entry is discarded.
const SOURCE_IDLE_MS: u64 = 120_000;

/// How often a full source table is pruned, at most.
const SOURCE_PRUNE_INTERVAL_MS: u64 = 1_000;

/// How long a network with no live session may sit in the table before eviction.
pub const NETWORK_IDLE_MS: u64 = 300_000;

/// Key in the pre-authentication source limiter table.
///
/// Direct UDP/TCP traffic is keyed by source IP (IPv6 by /64); chained traffic arriving via a
/// platform relay is keyed by the authenticated outer `RECV.src` peer identity so
/// one misbehaving chained peer cannot lock out other peers sharing the same
/// platform relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum PreAuthSourceKey {
    /// Direct UDP or TCP/TLS source, as [`source_prefix`] reduces it.
    UdpIp(IpAddr),
    /// Authenticated peer identity carried inside a platform relay `RECV`.
    PlatformPeer(NodeId),
}

impl From<IpAddr> for PreAuthSourceKey {
    fn from(ip: IpAddr) -> Self {
        Self::UdpIp(source_prefix(ip))
    }
}

/// A token bucket with continuous refill.
#[derive(Debug, Clone, Copy)]
pub struct TokenBucket {
    tokens: f64,
    capacity: f64,
    per_sec: f64,
    last_ms: u64,
}

impl TokenBucket {
    /// A bucket that starts full.
    pub fn new(capacity: u64, per_sec: u64) -> Self {
        Self {
            tokens: capacity as f64,
            capacity: capacity as f64,
            per_sec: per_sec as f64,
            last_ms: 0,
        }
    }

    /// Takes `amount` tokens if the bucket has them.
    pub fn try_take(&mut self, now_ms: u64, amount: f64) -> bool {
        self.refill(now_ms);
        if self.tokens >= amount {
            self.tokens -= amount;
            true
        } else {
            false
        }
    }

    fn refill(&mut self, now_ms: u64) {
        let elapsed_ms = now_ms.saturating_sub(self.last_ms);
        if elapsed_ms > 0 {
            let added = elapsed_ms as f64 / 1000.0 * self.per_sec;
            self.tokens = (self.tokens + added).min(self.capacity);
            self.last_ms = now_ms;
        }
    }
}

/// The `PEER_GONE` limits of one session.
#[derive(Debug)]
struct PeerGoneRates {
    source: TokenBucket,
    pairs: VecDeque<(NodeId, u64)>,
    pair_capacity: usize,
    pair_interval_ms: u64,
}

impl PeerGoneRates {
    fn new(limits: &ForwardLimits) -> Self {
        Self {
            source: TokenBucket::new(
                u64::from(limits.peer_gone_per_source_per_sec),
                u64::from(limits.peer_gone_per_source_per_sec),
            ),
            pairs: VecDeque::new(),
            pair_capacity: limits.peer_gone_pair_capacity,
            pair_interval_ms: 1000 / u64::from(limits.peer_gone_per_pair_per_sec),
        }
    }

    fn allow(&mut self, dst: NodeId, now_ms: u64) -> bool {
        self.pairs
            .retain(|(_, last)| now_ms.saturating_sub(*last) < self.pair_interval_ms);
        if self.pairs.iter().any(|(node, _)| *node == dst) || self.pairs.len() >= self.pair_capacity
        {
            return false;
        }
        if !self.source.try_take(now_ms, 1.0) {
            return false;
        }
        self.pairs.push_back((dst, now_ms));
        true
    }
}

/// `AUTH` messages an authenticated session may have verified in one burst, and
/// per second after it. A node renews once per ticket, with a few
/// retransmissions, while each verification costs signature checks under the
/// relay's state lock.
const SESSION_AUTH_BURST: u64 = 5;
const SESSION_AUTH_PER_SEC: u64 = 1;

/// The per-session limiters of an authenticated node.
#[derive(Debug)]
pub struct SessionRates {
    packets: TokenBucket,
    bytes: Option<TokenBucket>,
    peer_gone: PeerGoneRates,
    auth: TokenBucket,
}

impl SessionRates {
    /// Builds the limiter from the configured forwarding limits.
    pub fn new(limits: &ForwardLimits) -> Self {
        Self {
            packets: TokenBucket::new(
                u64::from(limits.session_packets_burst),
                u64::from(limits.session_packets_per_sec),
            ),
            bytes: (limits.session_bytes_per_sec > 0).then(|| {
                TokenBucket::new(limits.session_bytes_burst, limits.session_bytes_per_sec)
            }),
            peer_gone: PeerGoneRates::new(limits),
            auth: TokenBucket::new(SESSION_AUTH_BURST, SESSION_AUTH_PER_SEC),
        }
    }

    /// Charges one forwarded packet of `payload_len` bytes.
    pub fn allow_packet(&mut self, now_ms: u64, payload_len: u64) -> bool {
        self.packets.try_take(now_ms, 1.0) && self.allow_bytes(now_ms, payload_len)
    }

    /// Charges one re-authentication of the session.
    pub fn allow_auth(&mut self, now_ms: u64) -> bool {
        self.auth.try_take(now_ms, 1.0)
    }

    /// Charges forwarded payload bytes without charging a packet.
    pub fn allow_bytes(&mut self, now_ms: u64, payload_len: u64) -> bool {
        match &mut self.bytes {
            Some(bytes) => bytes.try_take(now_ms, payload_len as f64),
            None => true,
        }
    }

    /// True when a `PEER_GONE` for this destination may be sent now.
    pub fn allow_peer_gone(&mut self, dst: NodeId, now_ms: u64) -> bool {
        self.peer_gone.allow(dst, now_ms)
    }
}

/// The pre-authentication limiters of one source key.
#[derive(Debug)]
pub struct SourceEntry {
    last_seen_ms: u64,
    packets: TokenBucket,
    hellos: TokenBucket,
    auth_failures: u32,
    auth_window_start_ms: u64,
    auth_failure_limit: u32,
}

impl SourceEntry {
    fn new(limits: &ForwardLimits, now_ms: u64) -> Self {
        Self {
            last_seen_ms: now_ms,
            packets: TokenBucket::new(
                u64::from(limits.preauth_packets_burst),
                u64::from(limits.preauth_packets_per_sec),
            ),
            hellos: TokenBucket::new(
                u64::from(limits.hellos_burst),
                u64::from(limits.hellos_per_sec),
            ),
            auth_failures: 0,
            auth_window_start_ms: now_ms,
            auth_failure_limit: limits.auth_failures_per_minute,
        }
    }

    /// Charges one datagram.
    pub fn take_datagram(&mut self, now_ms: u64) -> bool {
        self.packets.try_take(now_ms, 1.0)
    }

    /// Charges one `HELLO`.
    pub fn take_hello(&mut self, now_ms: u64) -> bool {
        self.hellos.try_take(now_ms, 1.0)
    }

    /// True when another `AUTH` may be processed at all.
    pub fn auth_allowed(&mut self, now_ms: u64) -> bool {
        self.roll_window(now_ms);
        self.auth_failures < self.auth_failure_limit
    }

    /// Counts one failed `AUTH`.
    pub fn record_auth_failure(&mut self, now_ms: u64) {
        self.roll_window(now_ms);
        self.auth_failures = self.auth_failures.saturating_add(1);
    }

    fn roll_window(&mut self, now_ms: u64) {
        if now_ms.saturating_sub(self.auth_window_start_ms) >= 60_000 {
            self.auth_window_start_ms = now_ms;
            self.auth_failures = 0;
        }
    }
}

/// The fixed-capacity pre-authentication limiter.
#[derive(Debug)]
pub struct PreAuthLimiter {
    limits: ForwardLimits,
    entries: HashMap<PreAuthSourceKey, SourceEntry>,
    last_prune_ms: u64,
    unproven: TokenBucket,
}

impl PreAuthLimiter {
    /// Builds an empty limiter from `limits`.
    pub fn new(limits: ForwardLimits) -> Self {
        Self {
            limits,
            entries: HashMap::new(),
            last_prune_ms: 0,
            unproven: TokenBucket::new(
                limits.unproven_packets_burst,
                limits.unproven_packets_per_sec,
            ),
        }
    }

    /// Charges the coarse limiter for one datagram from an unproven source.
    pub fn allow_unproven(&mut self, now_ms: u64) -> bool {
        self.unproven.try_take(now_ms, 1.0)
    }

    /// Returns the entry for a source key, creating one when there is room.
    pub fn entry(
        &mut self,
        source: impl Into<PreAuthSourceKey>,
        now_ms: u64,
    ) -> Option<&mut SourceEntry> {
        let key = source.into();
        if !self.entries.contains_key(&key) {
            if self.entries.len() >= self.limits.source_table_capacity {
                if now_ms.saturating_sub(self.last_prune_ms) >= SOURCE_PRUNE_INTERVAL_MS {
                    let idle_before = now_ms.saturating_sub(SOURCE_IDLE_MS);
                    self.entries
                        .retain(|_, entry| entry.last_seen_ms >= idle_before);
                    self.last_prune_ms = now_ms;
                }
                while self.entries.len() >= self.limits.source_table_capacity {
                    let oldest = self
                        .entries
                        .iter()
                        .min_by_key(|(_, entry)| entry.last_seen_ms)
                        .map(|(source, _)| *source)?;
                    self.entries.remove(&oldest);
                }
            }
            self.entries
                .insert(key, SourceEntry::new(&self.limits, now_ms));
        }
        let entry = self.entries.get_mut(&key)?;
        entry.last_seen_ms = now_ms;
        Some(entry)
    }

    /// Drops entries that have been idle long enough to carry no state.
    pub fn expire(&mut self, now_ms: u64) {
        let idle_before = now_ms.saturating_sub(SOURCE_IDLE_MS);
        self.entries
            .retain(|_, entry| entry.last_seen_ms >= idle_before);
    }

    /// Number of tracked source keys.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when no source key is tracked.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// The per-network limiters and fixed network table.
#[derive(Debug)]
pub struct NetworkTable {
    limits: ForwardLimits,
    entries: HashMap<NetworkId, NetworkEntry>,
}

#[derive(Debug)]
struct NetworkEntry {
    bytes: Option<TokenBucket>,
    last_seen_ms: u64,
    rx_bytes: u64,
    tx_bytes: u64,
    rx_packets: u64,
    tx_packets: u64,
}

impl NetworkTable {
    /// Builds an empty table with the configured capacity and rates.
    pub fn new(limits: ForwardLimits) -> Self {
        Self {
            limits,
            entries: HashMap::new(),
        }
    }

    /// Decides whether one more session for `net` may be admitted.
    pub fn allow_session(&mut self, net: NetworkId, live: usize, now_ms: u64) -> bool {
        if live >= self.limits.network_max_sessions {
            return false;
        }
        if let Some(entry) = self.entries.get_mut(&net) {
            entry.last_seen_ms = now_ms;
            return true;
        }
        if self.entries.len() >= self.limits.network_table_capacity {
            let idle_before = now_ms.saturating_sub(NETWORK_IDLE_MS);
            self.entries
                .retain(|_, entry| entry.last_seen_ms >= idle_before);
            if self.entries.len() >= self.limits.network_table_capacity {
                return false;
            }
        }
        let bytes = if self.limits.network_bytes_per_sec > 0 {
            Some(TokenBucket::new(
                self.limits.network_bytes_burst,
                self.limits.network_bytes_per_sec,
            ))
        } else {
            None
        };
        self.entries.insert(
            net,
            NetworkEntry {
                bytes,
                last_seen_ms: now_ms,
                rx_bytes: 0,
                tx_bytes: 0,
                rx_packets: 0,
                tx_packets: 0,
            },
        );
        true
    }

    /// Charges one forwarded payload to the network's byte bucket.
    pub fn allow_bytes(&mut self, net: NetworkId, now_ms: u64, payload_len: u64) -> bool {
        let Some(entry) = self.entries.get_mut(&net) else {
            return true;
        };
        entry.last_seen_ms = now_ms;
        match &mut entry.bytes {
            Some(bucket) => bucket.try_take(now_ms, payload_len as f64),
            None => true,
        }
    }

    /// Records one forwarded payload received from an authenticated node of `net`.
    pub fn record_rx(&mut self, net: NetworkId, now_ms: u64, payload_len: u64) {
        if let Some(entry) = self.entry_for_stats(net, now_ms) {
            entry.rx_bytes = entry.rx_bytes.saturating_add(payload_len);
            entry.rx_packets = entry.rx_packets.saturating_add(1);
        }
    }

    /// Records one forwarded payload delivered to an authenticated node of `net`.
    pub fn record_tx(&mut self, net: NetworkId, now_ms: u64, payload_len: u64) {
        if let Some(entry) = self.entry_for_stats(net, now_ms) {
            entry.tx_bytes = entry.tx_bytes.saturating_add(payload_len);
            entry.tx_packets = entry.tx_packets.saturating_add(1);
        }
    }

    fn entry_for_stats(&mut self, net: NetworkId, now_ms: u64) -> Option<&mut NetworkEntry> {
        if !self.entries.contains_key(&net) {
            if self.entries.len() >= self.limits.network_table_capacity {
                return None;
            }
            let bytes = if self.limits.network_bytes_per_sec > 0 {
                Some(TokenBucket::new(
                    self.limits.network_bytes_burst,
                    self.limits.network_bytes_per_sec,
                ))
            } else {
                None
            };
            self.entries.insert(
                net,
                NetworkEntry {
                    bytes,
                    last_seen_ms: now_ms,
                    rx_bytes: 0,
                    tx_bytes: 0,
                    rx_packets: 0,
                    tx_packets: 0,
                },
            );
        }
        let entry = self.entries.get_mut(&net)?;
        entry.last_seen_ms = now_ms;
        Some(entry)
    }

    /// Returns aggregate per-network forwarding counters sorted by network id.
    pub fn stats(&self) -> Vec<NetworkStats> {
        let mut rows: Vec<NetworkStats> = self
            .entries
            .iter()
            .map(|(&network, entry)| NetworkStats {
                network,
                rx_bytes: entry.rx_bytes,
                tx_bytes: entry.tx_bytes,
                rx_packets: entry.rx_packets,
                tx_packets: entry.tx_packets,
            })
            .collect();
        rows.sort_by_key(|row| *row.network.as_bytes());
        rows
    }

    /// Drops entries whose network has no live session and has been idle past the limit.
    pub fn prune(&mut self, now_ms: u64, mut is_live: impl FnMut(NetworkId) -> bool) {
        let idle_before = now_ms.saturating_sub(NETWORK_IDLE_MS);
        self.entries
            .retain(|net, entry| entry.last_seen_ms >= idle_before || is_live(*net));
    }

    /// Number of tracked networks.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when no network is tracked.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// The total forwarding budget of the whole relay, or none when unlimited.
#[derive(Debug)]
pub struct TotalByteLimiter {
    bytes: Option<TokenBucket>,
}

impl TotalByteLimiter {
    /// Builds the limiter from the configured total rate.
    pub fn new(limits: ForwardLimits) -> Self {
        Self {
            bytes: if limits.total_bytes_per_sec > 0 {
                Some(TokenBucket::new(
                    limits.total_bytes_burst,
                    limits.total_bytes_per_sec,
                ))
            } else {
                None
            },
        }
    }

    /// Charges one forwarded payload against the relay's total budget.
    pub fn allow(&mut self, now_ms: u64, payload_len: u64) -> bool {
        match &mut self.bytes {
            Some(bucket) => bucket.try_take(now_ms, payload_len as f64),
            None => true,
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    #[test]
    fn platform_peer_keys_are_isolated_from_udp_ips_and_each_other() {
        let mut limiter = PreAuthLimiter::new(ForwardLimits::peer_relay_default());
        let peer_a = PreAuthSourceKey::PlatformPeer(NodeId::from_bytes([1; 32]));
        let peer_b = PreAuthSourceKey::PlatformPeer(NodeId::from_bytes([2; 32]));
        let ip = PreAuthSourceKey::UdpIp(IpAddr::V4(Ipv4Addr::new(198, 51, 100, 1)));

        for _ in 0..10 {
            limiter.entry(peer_a, 0).unwrap().record_auth_failure(0);
        }
        assert!(!limiter.entry(peer_a, 0).unwrap().auth_allowed(0));
        assert!(limiter.entry(peer_b, 0).unwrap().auth_allowed(0));
        assert!(limiter.entry(ip, 0).unwrap().auth_allowed(0));
    }

    #[test]
    fn unproven_bucket_uses_configured_peer_relay_bounds() {
        let limits = ForwardLimits {
            unproven_packets_per_sec: 5,
            unproven_packets_burst: 5,
            ..ForwardLimits::peer_relay_default()
        };
        let mut limiter = PreAuthLimiter::new(limits);
        for _ in 0..5 {
            assert!(limiter.allow_unproven(0));
        }
        assert!(!limiter.allow_unproven(0));
        assert!(limiter.allow_unproven(1_000));
    }

    #[test]
    fn peer_gone_pair_capacity_is_enforced() {
        let limits = ForwardLimits {
            peer_gone_pair_capacity: 2,
            peer_gone_per_source_per_sec: 100,
            ..ForwardLimits::peer_relay_default()
        };
        let mut rates = SessionRates::new(&limits);
        assert!(rates.allow_peer_gone(NodeId::from_bytes([1; 32]), 0));
        assert!(rates.allow_peer_gone(NodeId::from_bytes([2; 32]), 0));
        assert!(!rates.allow_peer_gone(NodeId::from_bytes([3; 32]), 0));
    }

    #[test]
    fn peer_gone_evicts_expired_pairs_after_interval() {
        let limits = ForwardLimits {
            peer_gone_pair_capacity: 2,
            peer_gone_per_pair_per_sec: 1,
            peer_gone_per_source_per_sec: 100,
            ..ForwardLimits::peer_relay_default()
        };
        let mut rates = SessionRates::new(&limits);
        let a = NodeId::from_bytes([1; 32]);
        let b = NodeId::from_bytes([2; 32]);
        let c = NodeId::from_bytes([3; 32]);
        let d = NodeId::from_bytes([4; 32]);

        assert!(rates.allow_peer_gone(a, 0));
        assert!(rates.allow_peer_gone(b, 500));
        // Capacity is full while both entries are still inside the 1000ms window.
        assert!(!rates.allow_peer_gone(c, 999));

        // At t = 1000, `a` expires while `b` (recorded at 500) remains active.
        assert!(rates.allow_peer_gone(c, 1_000));
        assert!(!rates.allow_peer_gone(b, 1_000));
        assert!(!rates.allow_peer_gone(d, 1_000));

        // At t = 1500, `b` expires while `c` remains active.
        assert!(rates.allow_peer_gone(d, 1_500));
        assert!(!rates.allow_peer_gone(c, 1_500));
    }

    #[test]
    fn peer_gone_source_rejection_does_not_consume_pair_slot() {
        let limits = ForwardLimits {
            peer_gone_pair_capacity: 3,
            peer_gone_per_pair_per_sec: 1,
            peer_gone_per_source_per_sec: 2,
            ..ForwardLimits::peer_relay_default()
        };
        let mut rates = SessionRates::new(&limits);
        let a = NodeId::from_bytes([1; 32]);
        let b = NodeId::from_bytes([2; 32]);
        let c = NodeId::from_bytes([3; 32]);
        let d = NodeId::from_bytes([4; 32]);

        // Drain the 2-token source bucket with `a` and `b`.
        assert!(rates.allow_peer_gone(a, 0));
        assert!(rates.allow_peer_gone(b, 0));
        // Source bucket is empty; `c` is rejected and must not occupy the 3rd pair slot.
        assert!(!rates.allow_peer_gone(c, 0));

        // After 500ms, 1 source token refills while `a` and `b` are still active.
        // `d` succeeds, proving `c` did not consume the remaining pair slot.
        assert!(rates.allow_peer_gone(d, 500));

        // Verify a source-rejected destination itself is not blocked once a token refills.
        let mut rates_same_dst = SessionRates::new(&limits);
        assert!(rates_same_dst.allow_peer_gone(a, 0));
        assert!(rates_same_dst.allow_peer_gone(b, 0));
        assert!(!rates_same_dst.allow_peer_gone(c, 0));
        assert!(rates_same_dst.allow_peer_gone(c, 500));
    }

    #[test]
    fn peer_gone_pair_or_capacity_rejection_does_not_spend_source_token() {
        let limits = ForwardLimits {
            peer_gone_pair_capacity: 2,
            peer_gone_per_pair_per_sec: 1,
            peer_gone_per_source_per_sec: 2,
            ..ForwardLimits::peer_relay_default()
        };
        let mut rates = SessionRates::new(&limits);
        let a = NodeId::from_bytes([1; 32]);
        let b = NodeId::from_bytes([2; 32]);

        assert!(rates.allow_peer_gone(a, 0));
        // Duplicate active pair must reject without taking the second source token.
        assert!(!rates.allow_peer_gone(a, 0));
        assert!(rates.allow_peer_gone(b, 0));

        // Capacity rejection must also not consume a source token.
        let cap_limits = ForwardLimits {
            peer_gone_pair_capacity: 1,
            peer_gone_per_pair_per_sec: 10,
            peer_gone_per_source_per_sec: 2,
            ..ForwardLimits::peer_relay_default()
        };
        let mut cap_rates = SessionRates::new(&cap_limits);
        assert!(cap_rates.allow_peer_gone(a, 0));
        assert!(!cap_rates.allow_peer_gone(b, 0));
        // After 100ms, `a` expires; only 0.2 tokens refilled, so `b` can only succeed
        // if the rejected call at t = 0 did not spend the second token.
        assert!(cap_rates.allow_peer_gone(b, 100));
    }

    #[test]
    fn one_ipv6_subnet_shares_one_source_entry() {
        let mut limiter = PreAuthLimiter::new(crate::config::ForwardLimits::default());
        let ip = |text: &str| text.parse::<IpAddr>().expect("address");
        for text in ["2001:db8:1:2::1", "2001:db8:1:2:ffff:ffff:ffff:9"] {
            assert!(limiter.entry(ip(text), 0).is_some());
        }
        assert_eq!(limiter.len(), 1);
        assert!(limiter.entry(ip("2001:db8:1:3::1"), 0).is_some());
        assert_eq!(limiter.len(), 2);
        // A mapped address is the IPv4 client, not a member of the ::/64.
        for text in ["::ffff:198.51.100.1", "198.51.100.1", "::ffff:198.51.100.2"] {
            assert!(limiter.entry(ip(text), 0).is_some());
        }
        assert_eq!(limiter.len(), 4);
    }

    #[test]
    fn network_table_prune_checks_liveness_only_for_idle_entries() {
        let mut table = NetworkTable::new(ForwardLimits::default());
        let recent = NetworkId::from_bytes([0x11; 16]);
        let idle_live = NetworkId::from_bytes([0x22; 16]);
        let idle_dead = NetworkId::from_bytes([0x33; 16]);

        assert!(table.allow_session(idle_live, 0, 100));
        assert!(table.allow_session(idle_dead, 0, 100));
        assert!(table.allow_session(recent, 0, NETWORK_IDLE_MS + 100));

        let mut checked = Vec::new();
        table.prune(NETWORK_IDLE_MS + 200, |net| {
            checked.push(net);
            net == idle_live
        });

        assert_eq!(table.len(), 2);
        assert!(!checked.contains(&recent));
        assert!(checked.contains(&idle_live));
        assert!(checked.contains(&idle_dead));
        assert_eq!(checked.len(), 2);

        // Pruning again when idle_live is no longer live removes it while keeping recent.
        table.prune(NETWORK_IDLE_MS + 200, |_| false);
        assert_eq!(table.len(), 1);
        let stats = table.stats();
        assert_eq!(stats.len(), 1);
        assert_eq!(stats[0].network, recent);
    }
}
