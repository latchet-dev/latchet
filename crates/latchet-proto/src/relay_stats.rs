//! Bounded codec for the read-only local statistics snapshot exported by a relay.
//!
//! A relay exports only aggregate counters per network and inter-relay link
//! measurements over its owner-only local Unix socket. Session details beyond
//! network and relay identifiers, and all payload bytes, are excluded by the
//! schema.

use std::collections::HashSet;

use serde::{Deserialize, Serialize};

use crate::identity::{NetworkId, NodeId};
use crate::limits::MAX_STATS_RELAY_PAIRS;

/// Current format version of the relay statistics snapshot.
pub const RELAY_STATS_VERSION: u32 = 1;

/// Maximum serialized size accepted for one statistics snapshot (2 MiB).
pub const MAX_RELAY_STATS_SNAPSHOT: usize = 2 * 1024 * 1024;

/// Maximum number of per-network entries accepted in one snapshot.
pub const MAX_STATS_NETWORKS: usize = 10_000;

/// Maximum number of inter-relay link entries accepted in one snapshot.
pub const MAX_STATS_LINKS: usize = 1_024;

/// Maximum number of inter-relay demand entries accepted in one snapshot.
pub const MAX_STATS_DEMANDS: usize = 1_024;

/// Traffic class for inter-relay demand accounting.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RelayServiceClass {
    /// Latency-sensitive traffic.
    Interactive,
    /// Throughput-oriented traffic.
    Bulk,
}

/// Cumulative forwarding counters for one authenticated network.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct NetworkStats {
    /// Network identifier from the authenticated relay ticket.
    pub network: NetworkId,
    /// Forwarded payload bytes received from authenticated nodes of this network.
    pub rx_bytes: u64,
    /// Forwarded payload bytes delivered to authenticated nodes of this network.
    pub tx_bytes: u64,
    /// Forwarded packets received from authenticated nodes of this network.
    pub rx_packets: u64,
    /// Forwarded packets delivered to authenticated nodes of this network.
    pub tx_packets: u64,
}

/// Measurement counters for one inter-relay link to a neighbor relay.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayLinkStats {
    /// Full Ed25519 public key of the neighbor relay.
    pub peer: NodeId,
    /// Median round-trip time in microseconds, when at least one probe succeeded.
    pub rtt_p50_us: Option<u64>,
    /// 95th-percentile round-trip time in microseconds, when at least one probe succeeded.
    pub rtt_p95_us: Option<u64>,
    /// Inter-probe RTT variation in microseconds, when measured.
    pub jitter_us: Option<u64>,
    /// Number of inter-relay probes sent on this link.
    pub probes_sent: u64,
    /// Number of inter-relay probes lost on this link.
    pub probes_lost: u64,
    /// Transit bytes carried across this link.
    pub bytes: u64,
    /// Transit packets carried across this link.
    pub packets: u64,
}

/// Inter-relay demand counter toward one peer relay for one traffic class.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayDemandStats {
    /// Full Ed25519 public key of the destination peer relay.
    pub peer: NodeId,
    /// Service class of the multihop traffic.
    pub service_class: RelayServiceClass,
    /// Cumulative multihop payload bytes demanded for this peer and class.
    pub bytes: u64,
}

/// Categorized multihop envelope drop and rejection counters.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MultihopDropStats {
    /// Multihop frames received when forwarding is disabled.
    pub multihop_unsupported: u64,
    /// `MULTIHOP_SEND` rejected because ticket lacks `mh` or network is outside `share`.
    pub multihop_not_offered: u64,
    /// Multihop frame dropped because no healthy route or valid table existed.
    pub multihop_no_route: u64,
    /// `TRANSIT` frame dropped because `remaining_hops` reached zero.
    pub hops_exhausted: u64,
    /// `TRANSIT` frame dropped because `remaining_hops` exceeded the protocol limit.
    pub hop_limit_exceeded: u64,
    /// `TRANSIT` frame dropped at exit because destination session network disagreed.
    pub network_mismatch: u64,
    /// Neighbor links excluded after failing bidirectional MTU probes.
    pub mtu_insufficient: u64,
    /// Multihop frames dropped after exceeding a per-relay-pair forwarding bucket.
    pub pair_rate_limited: u64,
}

/// Per-relay-pair multihop forwarding totals and rate-limit drops.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayPairStats {
    /// Upstream or entry relay Ed25519 public key.
    pub src_relay: NodeId,
    /// Intended exit relay Ed25519 public key.
    pub dst_relay: NodeId,
    /// Cumulative forwarded payload bytes for this pair.
    pub bytes: u64,
    /// Cumulative forwarded packets for this pair.
    pub packets: u64,
    /// Packets dropped for exceeding this pair's forwarding rate limit.
    pub rate_limited: u64,
}

/// Optional multihop forwarding and drop counters exported in a snapshot.
#[derive(Debug, Clone, PartialEq, Eq, Default, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct MultihopStats {
    /// Payload bytes received via `MULTIHOP_SEND` and admitted at entry.
    pub entry_bytes: u64,
    /// Packets received via `MULTIHOP_SEND` and admitted at entry.
    pub entry_packets: u64,
    /// Payload bytes forwarded across intermediate `TRANSIT` hops.
    pub transit_bytes: u64,
    /// Packets forwarded across intermediate `TRANSIT` hops.
    pub transit_packets: u64,
    /// Payload bytes delivered via `RECV` from inbound `TRANSIT` at exit.
    pub exit_bytes: u64,
    /// Packets delivered via `RECV` from inbound `TRANSIT` at exit.
    pub exit_packets: u64,
    /// Categorized multihop drop and rejection counters.
    pub drops: MultihopDropStats,
    /// Per-`(src_relay, dst_relay)` multihop counters, sorted by keys.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub pairs: Vec<RelayPairStats>,
}

fn deserialize_present<'de, D: serde::Deserializer<'de>, T: Deserialize<'de>>(
    deserializer: D,
) -> Result<Option<T>, D::Error> {
    // Missing fields mean omitted; explicit JSON null is rejected so callers
    // cannot mask missing sections behind null values.
    T::deserialize(deserializer).map(Some)
}

/// One read-only statistics snapshot emitted by a relay.
#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RelayStatsSnapshot {
    /// Snapshot schema version (always [`RELAY_STATS_VERSION`]).
    pub version: u32,
    /// Full Ed25519 public key of the exporting relay.
    pub relay: NodeId,
    /// Relay clock reading in UNIX seconds when the snapshot was taken.
    pub timestamp_unix: u64,
    /// Aggregate per-network forwarding counters, sorted by network id.
    pub networks: Vec<NetworkStats>,
    /// Inter-relay link RTT, loss, and volume counters, sorted by peer key.
    pub links: Vec<RelayLinkStats>,
    /// Inter-relay multihop demand counters, sorted by `(peer, service_class)`.
    pub demand: Vec<RelayDemandStats>,
    /// Optional multihop forwarding, drop, and per-pair counters.
    #[serde(
        default,
        deserialize_with = "deserialize_present",
        skip_serializing_if = "Option::is_none"
    )]
    pub multihop: Option<MultihopStats>,
}

/// Why a relay statistics snapshot was rejected.
#[derive(Debug, Clone, Copy, PartialEq, Eq, thiserror::Error)]
pub enum RelayStatsError {
    /// The input was empty or exceeded [`MAX_RELAY_STATS_SNAPSHOT`].
    #[error("relay statistics snapshot length out of range")]
    Length,
    /// The bytes were not valid under the wire JSON profile or schema.
    #[error("invalid relay statistics payload")]
    Payload,
    /// The snapshot declared an unsupported version.
    #[error("unsupported relay statistics version")]
    UnsupportedVersion,
    /// One of the arrays exceeded its protocol cap.
    #[error("relay statistics entry count exceeds limit")]
    TooManyEntries,
    /// Duplicate network, link peer, or demand key appeared in the snapshot.
    #[error("duplicate key in relay statistics snapshot")]
    DuplicateEntry,
    /// A link entry had inconsistent probe loss or RTT fields.
    #[error("inconsistent link measurements in relay statistics snapshot")]
    InvalidLinkStats,
}

impl RelayStatsSnapshot {
    /// Serializes the snapshot as compact JSON followed by a newline, enforcing
    /// the size bound.
    pub fn encode(&self) -> Result<Vec<u8>, RelayStatsError> {
        self.validate()?;
        let mut bytes = serde_json::to_vec(self).map_err(|_| RelayStatsError::Payload)?;
        bytes.push(b'\n');
        if bytes.len() > MAX_RELAY_STATS_SNAPSHOT {
            return Err(RelayStatsError::Length);
        }
        Ok(bytes)
    }

    /// Parses and validates one bounded relay statistics snapshot.
    pub fn decode(bytes: &[u8]) -> Result<Self, RelayStatsError> {
        if bytes.is_empty() || bytes.len() > MAX_RELAY_STATS_SNAPSHOT {
            return Err(RelayStatsError::Length);
        }
        let snapshot: Self =
            crate::json::from_slice(bytes).map_err(|_| RelayStatsError::Payload)?;
        snapshot.validate()?;
        Ok(snapshot)
    }

    /// Validates version, entry caps, uniqueness, and link metric invariants.
    pub fn validate(&self) -> Result<(), RelayStatsError> {
        if self.version != RELAY_STATS_VERSION {
            return Err(RelayStatsError::UnsupportedVersion);
        }
        if self.networks.len() > MAX_STATS_NETWORKS
            || self.links.len() > MAX_STATS_LINKS
            || self.demand.len() > MAX_STATS_DEMANDS
            || self
                .multihop
                .as_ref()
                .is_some_and(|mh| mh.pairs.len() > MAX_STATS_RELAY_PAIRS)
        {
            return Err(RelayStatsError::TooManyEntries);
        }
        let mut seen_networks = HashSet::with_capacity(self.networks.len());
        for entry in &self.networks {
            if !seen_networks.insert(entry.network) {
                return Err(RelayStatsError::DuplicateEntry);
            }
        }
        let mut seen_links = HashSet::with_capacity(self.links.len());
        for link in &self.links {
            if !seen_links.insert(link.peer) {
                return Err(RelayStatsError::DuplicateEntry);
            }
            if link.probes_lost > link.probes_sent {
                return Err(RelayStatsError::InvalidLinkStats);
            }
            let rtt_ok = match (link.rtt_p50_us, link.rtt_p95_us) {
                (Some(p50), Some(p95)) => link.probes_sent > link.probes_lost && p95 >= p50,
                (None, None) => link.probes_sent == link.probes_lost,
                _ => false,
            };
            if !rtt_ok {
                return Err(RelayStatsError::InvalidLinkStats);
            }
            if link.jitter_us.is_some() && link.probes_sent == link.probes_lost {
                return Err(RelayStatsError::InvalidLinkStats);
            }
        }
        let mut seen_demand = HashSet::with_capacity(self.demand.len());
        for item in &self.demand {
            if !seen_demand.insert((item.peer, item.service_class)) {
                return Err(RelayStatsError::DuplicateEntry);
            }
        }
        if let Some(mh) = &self.multihop {
            let mut seen_pairs = HashSet::with_capacity(mh.pairs.len());
            for pair in &mh.pairs {
                if !seen_pairs.insert((pair.src_relay, pair.dst_relay)) {
                    return Err(RelayStatsError::DuplicateEntry);
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const TEST_VECTOR_JSON: &str = concat!(
        r#"{"version":1,"#,
        r#""relay":"0404040404040404040404040404040404040404040404040404040404040404","#,
        r#""timestamp_unix":1760000000,"#,
        r#""networks":[{"network":"EREREREREREREREREREREQ","rx_bytes":2400,"tx_bytes":2400,"rx_packets":2,"tx_packets":2}],"#,
        r#""links":[{"peer":"0505050505050505050505050505050505050505050505050505050505050505","rtt_p50_us":12000,"rtt_p95_us":15000,"jitter_us":500,"probes_sent":60,"probes_lost":1,"bytes":65536,"packets":64}],"#,
        r#""demand":[{"peer":"0505050505050505050505050505050505050505050505050505050505050505","service_class":"interactive","bytes":4096}]}"#,
        "\n"
    );

    fn sample_snapshot() -> RelayStatsSnapshot {
        RelayStatsSnapshot {
            version: RELAY_STATS_VERSION,
            relay: NodeId::from_bytes([0x04; 32]),
            timestamp_unix: 1_760_000_000,
            networks: vec![NetworkStats {
                network: NetworkId::from_bytes([0x11; 16]),
                rx_bytes: 2400,
                tx_bytes: 2400,
                rx_packets: 2,
                tx_packets: 2,
            }],
            links: vec![RelayLinkStats {
                peer: NodeId::from_bytes([0x05; 32]),
                rtt_p50_us: Some(12_000),
                rtt_p95_us: Some(15_000),
                jitter_us: Some(500),
                probes_sent: 60,
                probes_lost: 1,
                bytes: 65_536,
                packets: 64,
            }],
            demand: vec![RelayDemandStats {
                peer: NodeId::from_bytes([0x05; 32]),
                service_class: RelayServiceClass::Interactive,
                bytes: 4096,
            }],
            multihop: None,
        }
    }

    const MULTIHOP_TEST_VECTOR_JSON: &str = concat!(
        r#"{"version":1,"#,
        r#""relay":"0404040404040404040404040404040404040404040404040404040404040404","#,
        r#""timestamp_unix":1760000000,"#,
        r#""networks":[{"network":"EREREREREREREREREREREQ","rx_bytes":2400,"tx_bytes":2400,"rx_packets":2,"tx_packets":2}],"#,
        r#""links":[{"peer":"0505050505050505050505050505050505050505050505050505050505050505","rtt_p50_us":12000,"rtt_p95_us":15000,"jitter_us":500,"probes_sent":60,"probes_lost":1,"bytes":65536,"packets":64}],"#,
        r#""demand":[{"peer":"0505050505050505050505050505050505050505050505050505050505050505","service_class":"interactive","bytes":4096}],"#,
        r#""multihop":{"entry_bytes":4096,"entry_packets":4,"transit_bytes":2048,"transit_packets":2,"exit_bytes":1024,"exit_packets":1,"#,
        r#""drops":{"multihop_unsupported":0,"multihop_not_offered":1,"multihop_no_route":0,"hops_exhausted":0,"hop_limit_exceeded":0,"network_mismatch":2,"mtu_insufficient":0,"pair_rate_limited":0},"#,
        r#""pairs":[{"src_relay":"0404040404040404040404040404040404040404040404040404040404040404","dst_relay":"0606060606060606060606060606060606060606060606060606060606060606","bytes":4096,"packets":4,"rate_limited":0}]}}"#,
        "\n"
    );

    #[test]
    fn multihop_test_vector_round_trips_byte_for_byte() {
        let mut snapshot = sample_snapshot();
        snapshot.multihop = Some(MultihopStats {
            entry_bytes: 4096,
            entry_packets: 4,
            transit_bytes: 2048,
            transit_packets: 2,
            exit_bytes: 1024,
            exit_packets: 1,
            drops: MultihopDropStats {
                multihop_not_offered: 1,
                network_mismatch: 2,
                ..MultihopDropStats::default()
            },
            pairs: vec![RelayPairStats {
                src_relay: NodeId::from_bytes([0x04; 32]),
                dst_relay: NodeId::from_bytes([0x06; 32]),
                bytes: 4096,
                packets: 4,
                rate_limited: 0,
            }],
        });
        let encoded = snapshot.encode().expect("encode");
        assert_eq!(
            std::str::from_utf8(&encoded).expect("utf8"),
            MULTIHOP_TEST_VECTOR_JSON
        );
        let decoded =
            RelayStatsSnapshot::decode(MULTIHOP_TEST_VECTOR_JSON.as_bytes()).expect("decode");
        assert_eq!(decoded, snapshot);
    }

    #[test]
    fn rejects_null_multihop_and_duplicate_or_excess_pairs() {
        let with_null = TEST_VECTOR_JSON.replace(r#""demand":["#, r#""multihop":null,"demand":["#);
        assert_eq!(
            RelayStatsSnapshot::decode(with_null.as_bytes()),
            Err(RelayStatsError::Payload)
        );

        let mut dup_pair = sample_snapshot();
        let pair = RelayPairStats {
            src_relay: NodeId::from_bytes([0x04; 32]),
            dst_relay: NodeId::from_bytes([0x06; 32]),
            bytes: 100,
            packets: 1,
            rate_limited: 0,
        };
        dup_pair.multihop = Some(MultihopStats {
            pairs: vec![pair, pair],
            ..MultihopStats::default()
        });
        assert_eq!(dup_pair.validate(), Err(RelayStatsError::DuplicateEntry));

        let mut too_many = sample_snapshot();
        let pairs = (0..=MAX_STATS_RELAY_PAIRS)
            .map(|i| {
                let mut dst = [0u8; 32];
                dst[..2].copy_from_slice(&(i as u16).to_be_bytes());
                RelayPairStats {
                    src_relay: NodeId::from_bytes([0x04; 32]),
                    dst_relay: NodeId::from_bytes(dst),
                    bytes: 0,
                    packets: 0,
                    rate_limited: 0,
                }
            })
            .collect();
        too_many.multihop = Some(MultihopStats {
            pairs,
            ..MultihopStats::default()
        });
        assert_eq!(too_many.validate(), Err(RelayStatsError::TooManyEntries));
    }

    #[test]
    fn test_vector_round_trips_byte_for_byte() {
        let snapshot = sample_snapshot();
        let encoded = snapshot.encode().expect("encode");
        assert_eq!(
            std::str::from_utf8(&encoded).expect("utf8"),
            TEST_VECTOR_JSON
        );
        let decoded = RelayStatsSnapshot::decode(TEST_VECTOR_JSON.as_bytes()).expect("decode");
        assert_eq!(decoded, snapshot);
    }

    #[test]
    fn rejects_empty_oversized_unknown_fields_and_bad_version() {
        assert_eq!(
            RelayStatsSnapshot::decode(b""),
            Err(RelayStatsError::Length)
        );
        let oversized = vec![b' '; MAX_RELAY_STATS_SNAPSHOT + 1];
        assert_eq!(
            RelayStatsSnapshot::decode(&oversized),
            Err(RelayStatsError::Length)
        );
        let bad_version = TEST_VECTOR_JSON.replace("\"version\":1", "\"version\":2");
        assert_eq!(
            RelayStatsSnapshot::decode(bad_version.as_bytes()),
            Err(RelayStatsError::UnsupportedVersion)
        );
        let unknown_field = TEST_VECTOR_JSON.replace("\"version\":1", "\"version\":1,\"extra\":0");
        assert_eq!(
            RelayStatsSnapshot::decode(unknown_field.as_bytes()),
            Err(RelayStatsError::Payload)
        );
    }

    #[test]
    fn rejects_duplicate_entries_and_inconsistent_link_metrics() {
        let mut dup_net = sample_snapshot();
        dup_net.networks.push(dup_net.networks[0]);
        assert_eq!(dup_net.validate(), Err(RelayStatsError::DuplicateEntry));

        let mut dup_link = sample_snapshot();
        dup_link.links.push(dup_link.links[0]);
        assert_eq!(dup_link.validate(), Err(RelayStatsError::DuplicateEntry));

        let mut dup_demand = sample_snapshot();
        dup_demand.demand.push(dup_demand.demand[0]);
        assert_eq!(dup_demand.validate(), Err(RelayStatsError::DuplicateEntry));

        let mut bad_rtt = sample_snapshot();
        bad_rtt.links[0].rtt_p95_us = Some(10_000);
        assert_eq!(bad_rtt.validate(), Err(RelayStatsError::InvalidLinkStats));

        let mut lost_gt_sent = sample_snapshot();
        lost_gt_sent.links[0].probes_lost = 61;
        assert_eq!(
            lost_gt_sent.validate(),
            Err(RelayStatsError::InvalidLinkStats)
        );

        let mut rtt_without_reply = sample_snapshot();
        rtt_without_reply.links[0].probes_lost = 60;
        assert_eq!(
            rtt_without_reply.validate(),
            Err(RelayStatsError::InvalidLinkStats)
        );

        // Zero successful probes is valid when RTT and jitter are all None.
        let mut all_lost = sample_snapshot();
        all_lost.links[0].probes_lost = 60;
        all_lost.links[0].rtt_p50_us = None;
        all_lost.links[0].rtt_p95_us = None;
        all_lost.links[0].jitter_us = None;
        assert!(all_lost.validate().is_ok());
    }
}
