//! Shared TUN traceroute probe policy, slot accounting, and TTL classification.
//!
//! Both the userspace TUN bridge (`latchet-cli`) and the system-stack rewrite
//! engine (`latchet-tun::rewrite`) enforce the same concurrency caps, timeout
//! budgets, and hop-expiration rules for peer and routed traceroute probes.
//! Keeping those rules here ensures both TUN modes stay in lockstep.

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr};
use std::time::Duration;

use crate::rewrite::{PeerRoute, RoutedIcmpPath};

/// Maximum in-flight pings or traceroute probes allowed per `(destination, ttl_tag)` slot.
pub const PROBE_PER_SLOT_LIMIT: u8 = 4;

/// Maximum in-flight pings or traceroute probes allowed across all destinations.
pub const PROBE_TOTAL_LIMIT: u32 = 64;

/// Timeout for peer pings and exit-router hop pings.
pub const EXIT_PING_TIMEOUT: Duration = Duration::from_secs(1);

/// Timeout for routed ICMP echo and past-exit traceroute probes.
///
/// The exit node enforces a 1 s ICMP timeout; this allows extra headroom for
/// the session round trip so a late-arriving exit reply is not cut off.
pub const ROUTED_PROBE_TIMEOUT: Duration = Duration::from_secs(2);

/// Classification of a probe's TTL against a visible peer's route.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PeerProbeDecision<'a> {
    /// The probe expires at the relay hop before reaching the peer.
    RelayHop(&'a str),
    /// The probe expires before reaching a direct peer (e.g. TTL 0); stay silent.
    ExpiredSilent,
    /// The probe has enough TTL to reach the peer.
    Arrived,
}

/// Classifies whether a probe with `ttl` expires at a relay hop or reaches `route`.
pub fn classify_peer_probe(route: &PeerRoute, ttl: u8) -> PeerProbeDecision<'_> {
    let hops: u8 = if route.relay.is_some() { 2 } else { 1 };
    if ttl < hops {
        match route.relay.as_ref() {
            Some(relay) => PeerProbeDecision::RelayHop(relay.as_str()),
            None => PeerProbeDecision::ExpiredSilent,
        }
    } else {
        PeerProbeDecision::Arrived
    }
}

/// Classification of a routed traceroute probe's TTL against the Latchet
/// segment leading to the exit router.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RoutedProbeDecision<'a> {
    /// Case 1 (`ttl < hops`): expires at the relay hop before reaching the exit router.
    RelayHop(&'a str),
    /// Case 1 (`ttl < hops`) with no relay (TTL 0); stay silent.
    ExpiredSilent,
    /// Case 2 (`ttl == hops`): expires at the exit router itself.
    ExitRouter {
        /// Overlay IPv4 address of the exit router, or `None` when unknown.
        router_ip: Option<Ipv4Addr>,
    },
    /// Case 3 (`ttl > hops`): continues past the exit router with `remaining_ttl`.
    PastExit {
        /// Remaining TTL to send from the exit node (`ttl - hops`).
        remaining_ttl: u8,
    },
}

/// Classifies a routed traceroute probe using the 3-case Latchet hop state machine
/// (`ttl < hops`, `ttl == hops`, `ttl > hops`).
pub fn classify_routed_probe(routed: &RoutedIcmpPath, ttl: u8) -> RoutedProbeDecision<'_> {
    let hops = routed.latchet_hops();
    if ttl < hops {
        match routed.relay.as_ref() {
            Some(relay) => RoutedProbeDecision::RelayHop(relay.as_str()),
            None => RoutedProbeDecision::ExpiredSilent,
        }
    } else if ttl == hops {
        RoutedProbeDecision::ExitRouter {
            router_ip: routed.router_ip,
        }
    } else {
        RoutedProbeDecision::PastExit {
            remaining_ttl: routed.remaining_ttl(ttl).unwrap_or(ttl - hops),
        }
    }
}

/// Concurrency slot tracker for in-flight pings and traceroute probes.
///
/// Enforces [`PROBE_PER_SLOT_LIMIT`] in-flight requests per `(IpAddr, u8)` slot
/// and [`PROBE_TOTAL_LIMIT`] in total. Ordinary pings use tag `0`; traceroute
/// probes use their IPv4 TTL (`1..=MAX_TRACEROUTE_TTL`). Requests over either
/// limit are rejected and counted in [`Self::dropped`].
#[derive(Debug, Default)]
pub struct ProbeSlots {
    per_slot: HashMap<(IpAddr, u8), u8>,
    in_flight: u32,
    dropped: u64,
}

impl ProbeSlots {
    /// Creates an empty slot tracker.
    pub fn new() -> Self {
        Self::default()
    }

    /// Attempts to reserve one slot for `(destination, tag)`.
    ///
    /// Returns `true` when admitted, or `false` (and increments the drop
    /// counter) when either the per-slot or total cap is reached.
    pub fn admit(&mut self, slot: (IpAddr, u8)) -> bool {
        let in_flight = self.per_slot.get(&slot).copied().unwrap_or(0);
        if in_flight >= PROBE_PER_SLOT_LIMIT || self.in_flight >= PROBE_TOTAL_LIMIT {
            self.dropped = self.dropped.saturating_add(1);
            return false;
        }
        *self.per_slot.entry(slot).or_insert(0) += 1;
        self.in_flight += 1;
        true
    }

    /// Releases one previously admitted slot.
    pub fn release(&mut self, slot: (IpAddr, u8)) {
        if let Some(count) = self.per_slot.get_mut(&slot) {
            *count = count.saturating_sub(1);
            if *count == 0 {
                self.per_slot.remove(&slot);
            }
        }
        self.in_flight = self.in_flight.saturating_sub(1);
    }

    /// Total number of probes currently in flight across all slots.
    pub fn in_flight(&self) -> u32 {
        self.in_flight
    }

    /// Number of probes rejected because a concurrency cap was reached.
    pub fn dropped(&self) -> u64 {
        self.dropped
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use latchet_proto::netmap::RelayId;

    fn relay_id(name: &str) -> RelayId {
        RelayId::parse(name).expect("valid relay id")
    }

    #[test]
    fn peer_probe_classification_direct_and_relayed() {
        let direct = PeerRoute {
            relay: None,
            rtt_ms: Some(10),
        };
        assert_eq!(
            classify_peer_probe(&direct, 0),
            PeerProbeDecision::ExpiredSilent
        );
        assert_eq!(classify_peer_probe(&direct, 1), PeerProbeDecision::Arrived);
        assert_eq!(classify_peer_probe(&direct, 64), PeerProbeDecision::Arrived);

        let relayed = PeerRoute {
            relay: Some(relay_id("eu-west")),
            rtt_ms: Some(25),
        };
        assert_eq!(
            classify_peer_probe(&relayed, 0),
            PeerProbeDecision::RelayHop("eu-west")
        );
        assert_eq!(
            classify_peer_probe(&relayed, 1),
            PeerProbeDecision::RelayHop("eu-west")
        );
        assert_eq!(classify_peer_probe(&relayed, 2), PeerProbeDecision::Arrived);
        assert_eq!(classify_peer_probe(&relayed, 5), PeerProbeDecision::Arrived);
    }

    #[test]
    fn routed_probe_classification_covers_all_three_cases() {
        let router = Ipv4Addr::new(100, 64, 0, 2);
        let direct = RoutedIcmpPath {
            router_ip: Some(router),
            relay: None,
        };
        assert_eq!(
            classify_routed_probe(&direct, 0),
            RoutedProbeDecision::ExpiredSilent
        );
        assert_eq!(
            classify_routed_probe(&direct, 1),
            RoutedProbeDecision::ExitRouter {
                router_ip: Some(router),
            }
        );
        assert_eq!(
            classify_routed_probe(&direct, 2),
            RoutedProbeDecision::PastExit { remaining_ttl: 1 }
        );
        assert_eq!(
            classify_routed_probe(&direct, 5),
            RoutedProbeDecision::PastExit { remaining_ttl: 4 }
        );

        let relayed = RoutedIcmpPath {
            router_ip: None,
            relay: Some(relay_id("us-east")),
        };
        assert_eq!(
            classify_routed_probe(&relayed, 1),
            RoutedProbeDecision::RelayHop("us-east")
        );
        assert_eq!(
            classify_routed_probe(&relayed, 2),
            RoutedProbeDecision::ExitRouter { router_ip: None }
        );
        assert_eq!(
            classify_routed_probe(&relayed, 3),
            RoutedProbeDecision::PastExit { remaining_ttl: 1 }
        );
    }

    #[test]
    fn probe_slots_enforce_per_slot_and_total_caps() {
        let mut slots = ProbeSlots::new();
        let dest = IpAddr::V4(Ipv4Addr::new(100, 64, 0, 5));

        for _ in 0..PROBE_PER_SLOT_LIMIT {
            assert!(slots.admit((dest, 0)));
        }
        assert!(!slots.admit((dest, 0)));
        assert_eq!(slots.dropped(), 1);
        assert_eq!(slots.in_flight(), u32::from(PROBE_PER_SLOT_LIMIT));

        // Different TTL tag to the same destination gets its own slot.
        assert!(slots.admit((dest, 1)));
        slots.release((dest, 1));

        for _ in 0..PROBE_PER_SLOT_LIMIT {
            slots.release((dest, 0));
        }
        assert_eq!(slots.in_flight(), 0);

        for last in 1..=PROBE_TOTAL_LIMIT {
            let addr = IpAddr::V4(Ipv4Addr::new(100, 64, 1, last as u8));
            assert!(slots.admit((addr, 0)));
        }
        assert!(!slots.admit((IpAddr::V4(Ipv4Addr::new(100, 64, 2, 1)), 0)));
        assert_eq!(slots.dropped(), 2);
        assert_eq!(slots.in_flight(), PROBE_TOTAL_LIMIT);
    }
}
