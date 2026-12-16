// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! Core limiters re-exported from `latchet-relay-core`, plus multihop relay-pair
//! and demand tables specific to dedicated platform relays.

use std::collections::HashMap;

use latchet_proto::identity::NodeId;
use latchet_proto::relay_stats::{
    RelayDemandStats, RelayPairStats, RelayServiceClass, MAX_STATS_DEMANDS,
};
pub use latchet_relay_core::limit::{
    NetworkTable, PreAuthLimiter, PreAuthSourceKey, SessionRates, SourceEntry, TokenBucket,
    TotalByteLimiter, NETWORK_IDLE_MS,
};

use crate::config::RelayLimits;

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
    use super::*;
    use latchet_proto::identity::NetworkId;
    use std::net::Ipv4Addr;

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
        assert!(!pairs.allow(a, b, 0, 1000));
        assert!(pairs.allow(a, c, 0, 500));
        pairs.record_forwarded(a, c, 500);
        assert!(!pairs.allow(b, c, 100, 100));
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

    #[test]
    fn forwarded_limits_round_trip_through_core_tables() {
        let limits = RelayLimits {
            source_table_capacity: 2,
            network_max_sessions: 2,
            total_bytes_per_sec: 1000,
            total_bytes_burst: 1500,
            ..RelayLimits::default()
        };
        let mut preauth = PreAuthLimiter::new(limits.to_forward_limits());
        let first = Ipv4Addr::new(192, 0, 2, 1);
        let second = Ipv4Addr::new(192, 0, 2, 2);
        let third = Ipv4Addr::new(192, 0, 2, 3);
        assert!(preauth.entry(std::net::IpAddr::V4(first), 0).is_some());
        assert!(preauth.entry(std::net::IpAddr::V4(second), 0).is_some());
        assert!(preauth.entry(std::net::IpAddr::V4(third), 10).is_some());
        assert_eq!(preauth.len(), 2);

        let mut net_table = NetworkTable::new(limits.to_forward_limits());
        let net = NetworkId::from_bytes([1; 16]);
        assert!(net_table.allow_session(net, 0, 0));
        assert!(net_table.allow_session(net, 1, 0));
        assert!(!net_table.allow_session(net, 2, 0));

        let mut total = TotalByteLimiter::new(limits.to_forward_limits());
        assert!(total.allow(0, 1500));
        assert!(!total.allow(0, 100));
    }
}
