// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! Token buckets and the two bounded tables they live in.
//!
//! Every limit is a bucket with continuous refill: traffic above the rate is
//! dropped and nothing is queued, so a relay under load degrades exactly like a
//! congested network. The pre-authentication limiter is the only structure the
//! relay keeps before a successful AUTH. It is keyed by source address and its
//! size is fixed, so it cannot be grown by a sender, it holds no NodeId and it
//! is not a session table.

use std::collections::{HashMap, VecDeque};
use std::net::IpAddr;

use latchet_proto::identity::{NetworkId, NodeId};
use latchet_proto::relay_stats::{
    NetworkStats, RelayDemandStats, RelayPairStats, RelayServiceClass, MAX_STATS_DEMANDS,
};

use crate::config::RelayLimits;

/// How long an address may be idle before its limiter entry is discarded.
const SOURCE_IDLE_MS: u64 = 120_000;

/// How often a full source table is pruned, at most.
const SOURCE_PRUNE_INTERVAL_MS: u64 = 1_000;

/// How many PEER_GONE pairs one session remembers.
///
/// The per-source limit already bounds PEER_GONE to ten per second; the pair
/// table only adds "not more than once per second for the same destination".
/// Once it is full the relay stops answering instead of growing, which is the
/// conservative direction: a notification is optional, amplification is not.
const PEER_GONE_PAIR_CAPACITY: usize = 64;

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

/// The PEER_GONE limits of one session.
#[derive(Debug)]
struct PeerGoneRates {
    source: TokenBucket,
    pairs: VecDeque<(NodeId, u64)>,
    pair_interval_ms: u64,
}

impl PeerGoneRates {
    fn new(limits: &RelayLimits) -> Self {
        Self {
            source: TokenBucket::new(
                u64::from(limits.peer_gone_per_source_per_sec),
                u64::from(limits.peer_gone_per_source_per_sec),
            ),
            pairs: VecDeque::new(),
            pair_interval_ms: 1000 / u64::from(limits.peer_gone_per_pair_per_sec),
        }
    }

    fn allow(&mut self, dst: NodeId, now_ms: u64) -> bool {
        match self.pairs.iter().position(|(node, _)| *node == dst) {
            Some(index) => {
                let last = self.pairs[index].1;
                if now_ms.saturating_sub(last) < self.pair_interval_ms {
                    return false;
                }
                self.pairs[index].1 = now_ms;
            }
            None => {
                if self.pairs.len() >= PEER_GONE_PAIR_CAPACITY {
                    return false;
                }
                self.pairs.push_back((dst, now_ms));
            }
        }
        self.source.try_take(now_ms, 1.0)
    }
}

/// The per-session limiters of an authenticated node.
#[derive(Debug)]
pub struct SessionRates {
    packets: TokenBucket,
    bytes: TokenBucket,
    peer_gone: PeerGoneRates,
}

impl SessionRates {
    /// Builds the limiter from the configured limits.
    pub fn new(limits: &RelayLimits) -> Self {
        Self {
            packets: TokenBucket::new(
                u64::from(limits.session_packets_burst),
                u64::from(limits.session_packets_per_sec),
            ),
            bytes: TokenBucket::new(limits.session_bytes_burst, limits.session_bytes_per_sec),
            peer_gone: PeerGoneRates::new(limits),
        }
    }

    /// Charges one forwarded packet of `payload_len` bytes.
    pub fn allow_packet(&mut self, now_ms: u64, payload_len: u64) -> bool {
        if !self.packets.try_take(now_ms, 1.0) {
            return false;
        }
        self.bytes.try_take(now_ms, payload_len as f64)
    }

    /// Charges forwarded payload bytes without charging a packet.
    pub fn allow_bytes(&mut self, now_ms: u64, payload_len: u64) -> bool {
        self.bytes.try_take(now_ms, payload_len as f64)
    }

    /// True when a PEER_GONE for this destination may be sent now.
    pub fn allow_peer_gone(&mut self, dst: NodeId, now_ms: u64) -> bool {
        self.peer_gone.allow(dst, now_ms)
    }
}

/// The pre-authentication limiters of one source address.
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
    fn new(limits: &RelayLimits, now_ms: u64) -> Self {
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

    /// Charges one HELLO.
    pub fn take_hello(&mut self, now_ms: u64) -> bool {
        self.hellos.try_take(now_ms, 1.0)
    }

    /// True when another AUTH may be processed at all.
    pub fn auth_allowed(&mut self, now_ms: u64) -> bool {
        self.roll_window(now_ms);
        self.auth_failures < self.auth_failure_limit
    }

    /// Counts one failed AUTH.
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

/// The fixed capacity pre-authentication limiter.
#[derive(Debug)]
pub struct PreAuthLimiter {
    limits: RelayLimits,
    entries: HashMap<IpAddr, SourceEntry>,
    last_prune_ms: u64,
    /// A coarse bound on datagrams whose source address is not yet proven.
    ///
    /// The per-source buckets are charged only after the cookie check, so an
    /// off-path spoofer cannot spend a real client's budget; this global bucket
    /// still bounds the work unproven traffic can cause.
    unproven: TokenBucket,
}

impl PreAuthLimiter {
    /// Builds an empty limiter.
    pub fn new(limits: RelayLimits) -> Self {
        // One address table's worth of the per-source datagram budget, with a
        // floor so a tiny table does not throttle a normal relay.
        let unproven = (limits.source_table_capacity as u64)
            .saturating_mul(u64::from(limits.preauth_packets_per_sec))
            .max(10_000);
        Self {
            limits,
            entries: HashMap::new(),
            last_prune_ms: 0,
            unproven: TokenBucket::new(unproven, unproven),
        }
    }

    /// Charges the coarse limiter for one datagram from an unproven source.
    ///
    /// Everything before the cookie check runs against this bucket instead of
    /// the per-source buckets, so spoofed packets cannot starve a real client.
    pub fn allow_unproven(&mut self, now_ms: u64) -> bool {
        self.unproven.try_take(now_ms, 1.0)
    }

    /// Returns the entry for a source address, creating one when there is room.
    ///
    /// `None` means the table is full of live entries, and the caller drops the
    /// datagram without a reply. Idle entries are pruned when the table is full,
    /// because an entry whose buckets have refilled and whose AUTH window has
    /// passed no longer carries any information.
    pub fn entry(&mut self, address: IpAddr, now_ms: u64) -> Option<&mut SourceEntry> {
        if !self.entries.contains_key(&address) {
            if self.entries.len() >= self.limits.source_table_capacity {
                if now_ms.saturating_sub(self.last_prune_ms) >= SOURCE_PRUNE_INTERVAL_MS {
                    let idle_before = now_ms.saturating_sub(SOURCE_IDLE_MS);
                    self.entries
                        .retain(|_, entry| entry.last_seen_ms >= idle_before);
                    self.last_prune_ms = now_ms;
                }
                // The table is an eviction cache, not a deny list: a new source
                // takes the slot of the least recently seen one instead of being
                // ignored, so spoofed traffic cannot shut new clients out.
                while self.entries.len() >= self.limits.source_table_capacity {
                    let oldest = self
                        .entries
                        .iter()
                        .min_by_key(|(_, entry)| entry.last_seen_ms)
                        .map(|(address, _)| *address)?;
                    self.entries.remove(&oldest);
                }
            }
            self.entries
                .insert(address, SourceEntry::new(&self.limits, now_ms));
        }
        let entry = self.entries.get_mut(&address)?;
        entry.last_seen_ms = now_ms;
        Some(entry)
    }

    /// Drops entries that have been idle long enough to carry no state.
    pub fn expire(&mut self, now_ms: u64) {
        let idle_before = now_ms.saturating_sub(SOURCE_IDLE_MS);
        self.entries
            .retain(|_, entry| entry.last_seen_ms >= idle_before);
    }

    /// Number of tracked source addresses.
    pub fn len(&self) -> usize {
        self.entries.len()
    }

    /// True when no source address is tracked.
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}

/// How long a network with no live session may sit in the table before its
/// entry is discarded. A network that is being attacked does not defend its
/// own entry: the eviction only ever drops state, never access.
const NETWORK_IDLE_MS: u64 = 300_000;

/// The per-network limiters and the fixed network table.
///
/// Nothing here exists before a successful AUTH: the network id comes from
/// the ticket the relay just verified, and the table itself is fixed size.
/// An entry is two counters and a bucket, so a relay that serves the full
/// table holds a bounded amount of state no matter how much traffic flows.
///
/// The session count is deliberately not stored here. It is read from the
/// session table at AUTH time, which makes every removal path (idle expiry,
/// ticket expiry, replacement, shutdown) correct by construction instead of
/// trusting every call site to release exactly once.
#[derive(Debug)]
pub struct NetworkTable {
    limits: RelayLimits,
    entries: HashMap<NetworkId, NetworkEntry>,
}

/// One network's state: the optional byte bucket, aggregate forwarding
/// counters, and when it was last seen.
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
    pub fn new(limits: RelayLimits) -> Self {
        Self {
            limits,
            entries: HashMap::new(),
        }
    }

    /// Decides whether one more session for `net` may be admitted.
    ///
    /// `live` is the sessions the network already holds, counted from the
    /// session table itself so no removal path can make the count drift. The
    /// table entry is created here, because a network that was just admitted
    /// will forward bytes in a moment; a full table whose entries are all
    /// live refuses the new network instead of evicting one.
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

    /// Charges one forwarded payload to the network's byte bucket. A network
    /// with no configured rate, or one whose entry was pruned between AUTH
    /// and this packet, is allowed: the per-session bucket still applies.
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

    /// Drops entries whose network has no live session and that have been
    /// idle past the limit. Entries of live networks are never dropped.
    pub fn prune(&mut self, live: &[NetworkId], now_ms: u64) {
        let idle_before = now_ms.saturating_sub(NETWORK_IDLE_MS);
        self.entries
            .retain(|net, entry| entry.last_seen_ms >= idle_before || live.contains(net));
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
    pub fn new(limits: RelayLimits) -> Self {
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

/// Bounded per-`(src_relay, dst_relay)` multihop rate limiters and forwarding counters.
#[derive(Debug)]
pub struct RelayPairTable {
    limits: RelayLimits,
    entries: HashMap<(NodeId, NodeId), RelayPairEntry>,
}

#[derive(Debug)]
struct RelayPairEntry {
    packets: TokenBucket,
    bytes: TokenBucket,
    last_seen_ms: u64,
    total_bytes: u64,
    total_packets: u64,
    rate_limited: u64,
}

impl RelayPairTable {
    /// Builds an empty table bounded by `limits.max_relay_pairs`.
    pub fn new(limits: RelayLimits) -> Self {
        Self {
            limits,
            entries: HashMap::new(),
        }
    }

    /// Checks and consumes the packet and byte rate limit for `(src_relay, dst_relay)`.
    ///
    /// Creates an entry up to `limits.max_relay_pairs`; once full, unknown pairs fail closed.
    pub fn allow(
        &mut self,
        src_relay: NodeId,
        dst_relay: NodeId,
        now_ms: u64,
        payload_len: u64,
    ) -> bool {
        let key = (src_relay, dst_relay);
        if !self.entries.contains_key(&key) {
            if self.entries.len() >= self.limits.max_relay_pairs {
                // Evict only pairs idle beyond NETWORK_IDLE_MS with zero recent demand.
                let idle_before = now_ms.saturating_sub(NETWORK_IDLE_MS);
                if let Some(evict) = self
                    .entries
                    .iter()
                    .filter(|(_, entry)| entry.last_seen_ms < idle_before)
                    .min_by_key(|(_, entry)| entry.last_seen_ms)
                    .map(|(&pair, _)| pair)
                {
                    self.entries.remove(&evict);
                } else {
                    return false;
                }
            }
            self.entries.insert(
                key,
                RelayPairEntry {
                    packets: TokenBucket::new(
                        u64::from(self.limits.pair_packets_burst),
                        u64::from(self.limits.pair_packets_per_sec),
                    ),
                    bytes: TokenBucket::new(
                        self.limits.pair_bytes_burst,
                        self.limits.pair_bytes_per_sec,
                    ),
                    last_seen_ms: now_ms,
                    total_bytes: 0,
                    total_packets: 0,
                    rate_limited: 0,
                },
            );
        }
        let Some(entry) = self.entries.get_mut(&key) else {
            return false;
        };
        entry.last_seen_ms = now_ms;
        if !entry.packets.try_take(now_ms, 1.0) || !entry.bytes.try_take(now_ms, payload_len as f64)
        {
            entry.rate_limited = entry.rate_limited.saturating_add(1);
            return false;
        }
        true
    }

    /// Records an actually forwarded/delivered packet for an already admitted pair.
    pub fn record_forwarded(&mut self, src_relay: NodeId, dst_relay: NodeId, payload_len: u64) {
        if let Some(entry) = self.entries.get_mut(&(src_relay, dst_relay)) {
            entry.total_bytes = entry.total_bytes.saturating_add(payload_len);
            entry.total_packets = entry.total_packets.saturating_add(1);
        }
    }

    /// Exports sorted per-pair statistics for the local snapshot.
    pub fn stats(&self) -> Vec<RelayPairStats> {
        let mut rows: Vec<RelayPairStats> = self
            .entries
            .iter()
            .map(|(&(src_relay, dst_relay), entry)| RelayPairStats {
                src_relay,
                dst_relay,
                bytes: entry.total_bytes,
                packets: entry.total_packets,
                rate_limited: entry.rate_limited,
            })
            .collect();
        rows.sort_by_key(|row| (*row.src_relay.as_bytes(), *row.dst_relay.as_bytes()));
        rows
    }
}

/// Bounded cumulative multihop demand counters keyed by `(exit_relay, service_class)`.
#[derive(Debug, Default)]
pub struct DemandTable {
    entries: HashMap<(NodeId, RelayServiceClass), u64>,
}

impl DemandTable {
    /// Adds `bytes` toward `peer` for `service_class`, bounded by [`MAX_STATS_DEMANDS`].
    pub fn record(&mut self, peer: NodeId, service_class: RelayServiceClass, bytes: u64) {
        let key = (peer, service_class);
        if let Some(total) = self.entries.get_mut(&key) {
            *total = total.saturating_add(bytes);
            return;
        }
        if self.entries.len() < MAX_STATS_DEMANDS {
            self.entries.insert(key, bytes);
        }
    }

    /// Exports sorted demand rows for the local snapshot.
    pub fn stats(&self) -> Vec<RelayDemandStats> {
        let mut rows: Vec<RelayDemandStats> = self
            .entries
            .iter()
            .map(|(&(peer, service_class), &bytes)| RelayDemandStats {
                peer,
                service_class,
                bytes,
            })
            .collect();
        rows.sort_by_key(|row| (*row.peer.as_bytes(), row.service_class));
        rows
    }
}

#[cfg(test)]
mod tests {
    use std::net::Ipv4Addr;

    use super::*;

    #[test]
    fn a_bucket_allows_a_burst_then_refills() {
        let mut bucket = TokenBucket::new(100, 500);
        for _ in 0..100 {
            assert!(bucket.try_take(0, 1.0));
        }
        assert!(!bucket.try_take(0, 1.0));
        // 100 ms at 500 per second is fifty more tokens.
        for _ in 0..50 {
            assert!(bucket.try_take(100, 1.0));
        }
        assert!(!bucket.try_take(100, 1.0));
        // The bucket never grows past its capacity no matter how long it idles.
        let mut allowed = 0;
        for _ in 0..200 {
            if bucket.try_take(10_000_000, 1.0) {
                allowed += 1;
            }
        }
        assert_eq!(allowed, 100);
    }

    #[test]
    fn a_byte_bucket_charges_the_payload_size() {
        let mut bucket = TokenBucket::new(1400, 1400);
        assert!(bucket.try_take(0, 1350.0));
        assert!(!bucket.try_take(0, 1350.0));
        assert!(bucket.try_take(1000, 1350.0));
    }

    #[test]
    fn peer_gone_is_limited_per_pair_and_per_source() {
        let limits = RelayLimits::default();
        let mut rates = SessionRates::new(&limits);
        let first = NodeId::from_bytes([1u8; 32]);
        assert!(rates.allow_peer_gone(first, 0));
        assert!(!rates.allow_peer_gone(first, 100));
        assert!(rates.allow_peer_gone(first, 1000));
        // Ten per second per source in total.
        let mut allowed = 0;
        for byte in 0u8..20 {
            let dst = NodeId::from_bytes([byte; 32]);
            if rates.allow_peer_gone(dst, 2000) {
                allowed += 1;
            }
        }
        assert_eq!(allowed, 10);
        // The pair table is bounded: a node that talks to many missing
        // destinations cannot grow it.
        let mut rates = SessionRates::new(&limits);
        for byte in 0u8..255 {
            rates.allow_peer_gone(NodeId::from_bytes([byte; 32]), 0);
        }
        assert!(rates.peer_gone.pairs.len() <= PEER_GONE_PAIR_CAPACITY);
    }

    #[test]
    fn forwarded_packets_are_limited_per_packet_and_per_byte() {
        let limits = RelayLimits::default();
        let mut rates = SessionRates::new(&limits);
        // The packet burst is the binding limit for full sized payloads, so
        // exactly the burst is allowed at one instant.
        let mut allowed = 0;
        for _ in 0..limits.session_packets_burst {
            if rates.allow_packet(0, 1000) {
                allowed += 1;
            }
        }
        assert_eq!(allowed, limits.session_packets_burst);
        assert!(
            !rates.allow_packet(0, 1000),
            "a packet beyond the burst must be dropped"
        );
        // One second later the rate part of the bucket is available again.
        assert!(rates.allow_packet(1000, 1000));
    }

    #[test]
    fn auth_failures_are_limited_per_minute_and_the_window_rolls() {
        let limits = RelayLimits::default();
        let mut entry = SourceEntry::new(&limits, 0);
        for _ in 0..limits.auth_failures_per_minute {
            assert!(entry.auth_allowed(0));
            entry.record_auth_failure(0);
        }
        assert!(!entry.auth_allowed(0));
        // Further attempts are dropped for the rest of the minute.
        assert!(!entry.auth_allowed(59_999));
        assert!(entry.auth_allowed(60_000));
    }

    #[test]
    fn hello_and_datagram_buckets_are_separate() {
        let limits = RelayLimits::default();
        let mut entry = SourceEntry::new(&limits, 0);
        for _ in 0..limits.hellos_burst {
            assert!(entry.take_hello(0));
        }
        assert!(!entry.take_hello(0));
        // Datagrams themselves are still accepted; only HELLOs are limited.
        assert!(entry.take_datagram(0));
    }

    #[test]
    fn the_source_table_evicts_the_least_recently_seen_entry() {
        let limits = RelayLimits {
            source_table_capacity: 2,
            ..RelayLimits::default()
        };
        let mut limiter = PreAuthLimiter::new(limits);
        let first = Ipv4Addr::new(192, 0, 2, 1);
        let second = Ipv4Addr::new(192, 0, 2, 2);
        let third = Ipv4Addr::new(192, 0, 2, 3);
        assert!(limiter.entry(first.into(), 0).is_some());
        assert!(limiter.entry(second.into(), 0).is_some());
        // Touch the first entry, so the second becomes the least recently seen.
        assert!(limiter.entry(first.into(), 10).is_some());
        // A new source is never ignored: it takes the oldest entry's slot.
        assert!(limiter.entry(third.into(), 20).is_some());
        assert_eq!(limiter.len(), 2);
        assert!(limiter.entries.contains_key(&IpAddr::from(first)));
        assert!(limiter.entries.contains_key(&IpAddr::from(third)));
        assert!(!limiter.entries.contains_key(&IpAddr::from(second)));
    }

    #[test]
    fn the_source_table_still_prunes_idle_entries() {
        let limits = RelayLimits {
            source_table_capacity: 2,
            ..RelayLimits::default()
        };
        let mut limiter = PreAuthLimiter::new(limits);
        let first = Ipv4Addr::new(192, 0, 2, 1);
        let second = Ipv4Addr::new(192, 0, 2, 2);
        let third = Ipv4Addr::new(192, 0, 2, 3);
        assert!(limiter.entry(first.into(), 0).is_some());
        assert!(limiter.entry(second.into(), 0).is_some());
        // Once the old entries are idle their state is worth nothing, so they
        // are removed rather than evicted one at a time.
        let later = SOURCE_IDLE_MS + 2 * SOURCE_PRUNE_INTERVAL_MS;
        assert!(limiter.entry(third.into(), later).is_some());
        assert_eq!(limiter.len(), 1);
    }

    #[test]
    fn a_network_admits_sessions_up_to_its_cap_and_refuses_beyond() {
        let limits = RelayLimits {
            network_max_sessions: 2,
            ..RelayLimits::default()
        };
        let mut table = NetworkTable::new(limits);
        let net = NetworkId::from_bytes([1; 16]);
        assert!(table.allow_session(net, 0, 0));
        assert!(table.allow_session(net, 1, 0));
        // The third session would exceed the cap the operator set.
        assert!(!table.allow_session(net, 2, 0));
    }

    #[test]
    fn a_full_table_refuses_a_new_network_but_never_a_live_one() {
        let limits = RelayLimits {
            network_table_capacity: 1,
            network_max_sessions: 100,
            ..RelayLimits::default()
        };
        let mut table = NetworkTable::new(limits);
        let a = NetworkId::from_bytes([1; 16]);
        let b = NetworkId::from_bytes([2; 16]);
        assert!(table.allow_session(a, 3, 0));
        // The table is full of a live network: the new one is refused at AUTH
        // instead of evicting state a live network depends on.
        assert!(!table.allow_session(b, 0, 1000));
        // Pruning with both networks live keeps both entries (a live network's
        // entry is never dropped), so the refusal above was a capacity one.
        table.prune(&[a, b], 2000);
        assert_eq!(table.len(), 1);
    }

    #[test]
    fn an_idle_network_entry_is_pruned_and_the_slot_reused() {
        let limits = RelayLimits {
            network_table_capacity: 1,
            network_max_sessions: 100,
            ..RelayLimits::default()
        };
        let mut table = NetworkTable::new(limits);
        let a = NetworkId::from_bytes([1; 16]);
        let b = NetworkId::from_bytes([2; 16]);
        assert!(table.allow_session(a, 0, 0));
        // Past the idle limit, with no live sessions, the entry is dropped.
        table.prune(&[], 10 * NETWORK_IDLE_MS);
        assert!(table.is_empty());
        assert!(table.allow_session(b, 0, 10 * NETWORK_IDLE_MS));
        assert_eq!(table.len(), 1);
    }

    #[test]
    fn a_network_byte_budget_drops_above_the_rate_and_refills() {
        let limits = RelayLimits {
            network_bytes_per_sec: 1000,
            network_bytes_burst: 1500,
            ..RelayLimits::default()
        };
        let mut table = NetworkTable::new(limits);
        let net = NetworkId::from_bytes([3; 16]);
        assert!(table.allow_session(net, 0, 0));
        // The burst carries the first packets; the budget drops the rest.
        assert!(table.allow_bytes(net, 0, 1000));
        assert!(table.allow_bytes(net, 0, 400));
        assert!(!table.allow_bytes(net, 0, 200));
        // Half a second refills half the rate.
        assert!(table.allow_bytes(net, 500, 400));
        assert!(!table.allow_bytes(net, 500, 600));
    }

    #[test]
    fn an_unlimited_network_byte_budget_never_drops() {
        let limits = RelayLimits::default();
        assert_eq!(limits.network_bytes_per_sec, 0);
        let mut table = NetworkTable::new(limits);
        let net = NetworkId::from_bytes([4; 16]);
        table.allow_session(net, 0, 0);
        for index in 0..10_000u64 {
            assert!(table.allow_bytes(net, index, 1400));
        }
    }

    #[test]
    fn the_total_byte_budget_caps_every_session_together() {
        let limits = RelayLimits {
            total_bytes_per_sec: 1000,
            total_bytes_burst: 1200,
            ..RelayLimits::default()
        };
        let mut total = TotalByteLimiter::new(limits);
        // The burst carries 1200 bytes; everything above drops until refill.
        assert!(total.allow(0, 1000));
        assert!(total.allow(0, 200));
        assert!(!total.allow(0, 100));
        assert!(total.allow(500, 400));
    }

    #[test]
    fn an_unlimited_total_never_drops() {
        let mut total = TotalByteLimiter::new(RelayLimits::default());
        for index in 0..10_000u64 {
            assert!(total.allow(index, 1400));
        }
    }

    #[test]
    fn the_default_limits_keep_the_current_behaviour() {
        let limits = RelayLimits::default();
        assert_eq!(
            limits.total_bytes_per_sec, 0,
            "the total budget is unlimited by default"
        );
        assert_eq!(
            limits.network_bytes_per_sec, 0,
            "the per-network budget is unlimited by default"
        );
        assert_eq!(limits.network_max_sessions, 1_000);
        assert_eq!(limits.network_table_capacity, 10_000);
        assert!(limits.validate().is_ok());
    }

    #[test]
    fn misconfigured_new_limits_are_refused() {
        assert!(RelayLimits {
            network_max_sessions: 0,
            ..RelayLimits::default()
        }
        .validate()
        .is_err());
        assert!(RelayLimits {
            network_table_capacity: 0,
            ..RelayLimits::default()
        }
        .validate()
        .is_err());
        assert!(RelayLimits {
            total_bytes_per_sec: 10,
            total_bytes_burst: 10, // below one maximum payload
            ..RelayLimits::default()
        }
        .validate()
        .is_err());
        assert!(RelayLimits {
            network_bytes_per_sec: 10,
            network_bytes_burst: 10, // below one maximum payload
            ..RelayLimits::default()
        }
        .validate()
        .is_err());
    }

    #[test]
    fn relay_pair_table_bounds_capacity_and_tracks_rate_limits() {
        let limits = RelayLimits {
            pair_packets_per_sec: 10,
            pair_packets_burst: 2,
            pair_bytes_per_sec: 2_000,
            pair_bytes_burst: 1_500,
            max_relay_pairs: 2,
            ..RelayLimits::default()
        };
        let mut pairs = RelayPairTable::new(limits);
        let a = NodeId::from_bytes([1; 32]);
        let b = NodeId::from_bytes([2; 32]);
        let c = NodeId::from_bytes([3; 32]);
        assert!(pairs.allow(a, b, 0, 1000));
        pairs.record_forwarded(a, b, 1000);
        // Byte burst leaves 500 bytes, so another 1000-byte packet is rate-limited.
        assert!(!pairs.allow(a, b, 0, 1000));
        assert!(pairs.allow(a, c, 0, 500));
        pairs.record_forwarded(a, c, 500);
        // A third active pair cannot evict live pairs above max_relay_pairs.
        assert!(!pairs.allow(b, c, 100, 100));
        // After a full refill interval, `(a, b)` forwards again cleanly.
        assert!(pairs.allow(a, b, 1_000, 500));
        pairs.record_forwarded(a, b, 500);
        assert_eq!(
            pairs.stats(),
            vec![
                RelayPairStats {
                    src_relay: a,
                    dst_relay: b,
                    bytes: 1500,
                    packets: 2,
                    rate_limited: 1,
                },
                RelayPairStats {
                    src_relay: a,
                    dst_relay: c,
                    bytes: 500,
                    packets: 1,
                    rate_limited: 0,
                },
            ]
        );
    }

    #[test]
    fn demand_table_sorts_by_peer_and_service_class() {
        let mut demand = DemandTable::default();
        let peer_a = NodeId::from_bytes([0x0a; 32]);
        let peer_b = NodeId::from_bytes([0x0b; 32]);
        demand.record(peer_b, RelayServiceClass::Bulk, 100);
        demand.record(peer_a, RelayServiceClass::Bulk, 200);
        demand.record(peer_a, RelayServiceClass::Interactive, 300);
        demand.record(peer_a, RelayServiceClass::Interactive, 400);
        assert_eq!(
            demand.stats(),
            vec![
                RelayDemandStats {
                    peer: peer_a,
                    service_class: RelayServiceClass::Interactive,
                    bytes: 700,
                },
                RelayDemandStats {
                    peer: peer_a,
                    service_class: RelayServiceClass::Bulk,
                    bytes: 200,
                },
                RelayDemandStats {
                    peer: peer_b,
                    service_class: RelayServiceClass::Bulk,
                    bytes: 100,
                },
            ]
        );
    }
}
