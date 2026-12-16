// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Latchet contributors

//! Peer-relay eligibility, automatic Tier 1/2/3 candidate selection, ticket
//! refresh scheduling, and NAT-punch address filtering shared by `latchet-server`
//! and hosted control planes.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};
use std::net::IpAddr;
use std::time::{Duration, Instant};

use latchet_proto::control::{
    DirectPeerPath, PeerRelayCandidate, PeerRelayPunchEvent, PeerRelayPunchKind, PeerRelaysEvent,
};
use latchet_proto::identity::{NetworkId, NodeId};
use latchet_proto::ip::EndpointAddr;
use latchet_proto::limits::{
    DEFAULT_PEER_RELAY_TICKET_TTL_SECS, MAX_PEER_RELAYS_EVENT, MAX_PEER_RELAYS_PROACTIVE,
    MAX_PEER_RELAY_SCOPED_PEERS, MAX_PEER_RELAY_TICKET_TTL_SECS, MAX_PEER_RELAY_UDP_ADDRS,
    MIN_PEER_RELAY_TICKET_TTL_SECS,
};
use latchet_proto::netmap::{peer_relay_id, Endpoint, EndpointKind, RelayId, RelayTicket};

/// Computes the ticket refresh interval in seconds for a given ticket lifetime:
/// `max(lifetime.saturating_sub(600), lifetime / 2, 5)`.
pub fn ticket_refresh_interval_secs(lifetime_secs: u64) -> u64 {
    let clamped = lifetime_secs.clamp(
        MIN_PEER_RELAY_TICKET_TTL_SECS,
        MAX_PEER_RELAY_TICKET_TTL_SECS,
    );
    clamped.saturating_sub(600).max(clamped / 2).max(5)
}

/// Snapshot of one node's state fed into the peer-relay selector.
#[derive(Debug, Clone)]
pub struct NodeSnapshot {
    /// Node identity.
    pub id: NodeId,
    /// True when the node currently holds an active control connection.
    pub online: bool,
    /// True when the node is paused in silent power mode.
    pub paused: bool,
    /// True when an administrator excluded this node from hosting peer relays.
    pub admin_excluded: bool,
    /// Published reachability candidates (`set_endpoints`).
    pub endpoints: Vec<Endpoint>,
    /// Chosen platform home relay (`set_endpoints`).
    pub home_relay: Option<RelayId>,
    /// Visible peer keys from this node's compiled `netmap.peers[]`.
    pub visible_peers: Vec<NodeId>,
}

/// Ephemeral per-connection runtime state tracked for a node's peer-relay support.
#[derive(Debug, Clone, Default)]
pub struct RuntimeNodeState {
    /// True once the node called `set_peer_relay { capable: true, .. }`.
    pub capable: bool,
    /// Local hosting consent from `set_peer_relay.offer_host`.
    pub offer_host: bool,
    /// Verified direct UDP peer paths reported via `report_paths`.
    pub direct_peers: Vec<DirectPeerPath>,
    /// Whether the node currently holds an authenticated UDP session to a platform relay.
    pub udp_relay_ok: bool,
    /// Source IP of the node's current control connection.
    pub control_ip: Option<IpAddr>,
    /// Monotonic `peer_relays.version` sent on the current connection.
    pub last_version: u64,
    /// Most recently pushed `host_allowed` value.
    pub last_host_allowed: Option<bool>,
    /// Most recently pushed relay keys (for wake authorization).
    pub assigned_relays: Vec<NodeId>,
    /// Most recently pushed candidate plans (for detecting endpoint, home_relay, or peer changes).
    pub last_candidates: Vec<CandidatePlan>,
    /// On-demand wake additions `(relay_id -> expires_at)`, capped at 4 extra.
    pub wake_relays: HashMap<NodeId, Instant>,
    /// When tickets were last issued for this node.
    pub tickets_issued_at: Option<Instant>,
}

/// Extracted valid unicast UDP addresses for a peer-relay host (`1..=4`, unique),
/// preferring reflexive and globally routable candidates before private host ones.
pub fn select_host_udp_addrs(endpoints: &[Endpoint]) -> Vec<EndpointAddr> {
    let mut ranked: Vec<(u8, EndpointAddr)> = Vec::new();
    for ep in endpoints {
        if !ep.addr.is_valid_unicast_endpoint() {
            continue;
        }
        let priority = match ep.kind {
            EndpointKind::Reflexive => 0,
            EndpointKind::Host | EndpointKind::Manual
                if EndpointAddr::is_globally_routable_ip(ep.addr.ip()) =>
            {
                1
            }
            EndpointKind::Manual => 2,
            EndpointKind::Host => 3,
        };
        ranked.push((priority, ep.addr));
    }
    ranked.sort_by_key(|(prio, _)| *prio);
    let mut out = Vec::with_capacity(MAX_PEER_RELAY_UDP_ADDRS);
    for (_, addr) in ranked {
        if !out.contains(&addr) {
            out.push(addr);
            if out.len() >= MAX_PEER_RELAY_UDP_ADDRS {
                break;
            }
        }
    }
    out
}

/// Filters a caller's endpoints for `peer_relay_punch.addrs` sent to host `R`
/// (`docs/spec/peer-relay.md` §3.3 & §5.5).
pub fn filter_punch_addrs(
    caller_endpoints: &[Endpoint],
    caller_control_ip: IpAddr,
    host_endpoints: &[Endpoint],
    host_control_ip: Option<IpAddr>,
) -> Vec<EndpointAddr> {
    let same_control_ip = host_control_ip == Some(caller_control_ip);
    let mut out = Vec::with_capacity(MAX_PEER_RELAY_UDP_ADDRS);
    for ep in caller_endpoints {
        if !ep.addr.is_valid_unicast_endpoint() {
            continue;
        }
        if host_endpoints.iter().any(|h| h.addr == ep.addr) {
            continue;
        }
        let ip = ep.addr.ip();
        let allowed = if ip == caller_control_ip {
            true
        } else if EndpointAddr::is_private_or_ula_ip(ip) {
            ep.kind == EndpointKind::Host && same_control_ip
        } else {
            false
        };
        if allowed && !out.contains(&ep.addr) {
            out.push(ep.addr);
            if out.len() >= MAX_PEER_RELAY_UDP_ADDRS {
                break;
            }
        }
    }
    out
}

/// Returns whether node `R` satisfies the control-plane eligibility criteria (§2.1 & §2.2).
pub fn is_server_eligible(
    node: &NodeSnapshot,
    runtime: &RuntimeNodeState,
    network_enabled: bool,
    has_reverse_direct_path: bool,
) -> bool {
    if !network_enabled
        || !node.online
        || node.paused
        || node.admin_excluded
        || !runtime.capable
        || !runtime.offer_host
    {
        return false;
    }
    let udp = select_host_udp_addrs(&node.endpoints);
    if udp.is_empty() {
        return false;
    }
    let has_direct = !runtime.direct_peers.is_empty() || has_reverse_direct_path;
    let has_global_host = node.endpoints.iter().any(|ep| {
        ep.kind == EndpointKind::Host
            && ep.addr.is_valid_unicast_endpoint()
            && EndpointAddr::is_globally_routable_ip(ep.addr.ip())
    });
    let has_reflexive = node
        .endpoints
        .iter()
        .any(|ep| ep.kind == EndpointKind::Reflexive && ep.addr.is_valid_unicast_endpoint());
    has_direct || has_global_host || (has_reflexive && runtime.udp_relay_ok)
}

/// Deterministic non-cryptographic tie-breaker (FNV-1a 64-bit) for spreading
/// relay assignments across eligible hosts.
fn spread_rank(network: NetworkId, seed_a: NodeId, seed_b: NodeId, host: NodeId) -> u64 {
    let mut hash: u64 = 0xcbf2_9ce4_8422_2325;
    for slice in [
        network.as_bytes().as_slice(),
        seed_a.as_bytes().as_slice(),
        seed_b.as_bytes().as_slice(),
        host.as_bytes().as_slice(),
    ] {
        for &byte in slice {
            hash ^= u64::from(byte);
            hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        }
    }
    hash
}

/// Direct RTT between `a` and `b` if either reports a verified direct path to the other.
fn direct_rtt(runtimes: &HashMap<NodeId, RuntimeNodeState>, a: NodeId, b: NodeId) -> Option<u32> {
    let rtt_ab = runtimes
        .get(&a)
        .and_then(|rt| rt.direct_peers.iter().find(|p| p.peer == b))
        .map(|p| u32::from(p.rtt_ms));
    let rtt_ba = runtimes
        .get(&b)
        .and_then(|rt| rt.direct_peers.iter().find(|p| p.peer == a))
        .map(|p| u32::from(p.rtt_ms));
    match (rtt_ab, rtt_ba) {
        (Some(x), Some(y)) => Some(x.min(y)),
        (Some(x), None) | (None, Some(x)) => Some(x),
        (None, None) => None,
    }
}

/// Computed peer-relay assignment for one capable online node before ticket signing.
#[derive(Debug, Clone)]
pub struct NodeAssignment {
    /// Whether this node is permitted to host peer relaying (`host_allowed`).
    pub host_allowed: bool,
    /// Selected candidates sorted ascending by `key`, capped at `MAX_PEER_RELAYS_EVENT` (8).
    pub candidates: Vec<CandidatePlan>,
}

/// One unsigned peer-relay candidate entry ready for ticket signing.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CandidatePlan {
    /// Peer-relay host key.
    pub key: NodeId,
    /// Validated unicast UDP addresses (`1..=4`).
    pub udp: Vec<EndpointAddr>,
    /// Platform home relay for chaining, if any.
    pub home_relay: Option<RelayId>,
    /// Scoped capable peer keys (`[]` for general when all visible peers are capable;
    /// explicit sorted unique list when any visible peer is 0.2.x).
    pub peers: Vec<NodeId>,
}

/// Computes `host_allowed` and symmetric Tier 1/2/3 peer-relay assignments for
/// every online `peer_relay_capable` node in a network.
pub fn compute_network_assignments(
    network: NetworkId,
    network_enabled: bool,
    nodes: &[NodeSnapshot],
    runtimes: &HashMap<NodeId, RuntimeNodeState>,
    now: Instant,
) -> HashMap<NodeId, NodeAssignment> {
    let by_id: HashMap<NodeId, &NodeSnapshot> = nodes.iter().map(|n| (n.id, n)).collect();
    let capable_set: HashSet<NodeId> = nodes
        .iter()
        .filter(|n| n.online && runtimes.get(&n.id).is_some_and(|rt| rt.capable))
        .map(|n| n.id)
        .collect();

    // Precompute reverse direct paths so a host whose peer reports a direct path to it qualifies.
    let mut has_reverse_direct: HashSet<NodeId> = HashSet::new();
    for (src, rt) in runtimes {
        if by_id.get(src).is_some_and(|n| n.online) {
            for dp in &rt.direct_peers {
                if by_id.contains_key(&dp.peer) {
                    has_reverse_direct.insert(dp.peer);
                }
            }
        }
    }

    // 1. Determine eligible hosts and their validated UDP addresses.
    let mut eligible_hosts: Vec<NodeId> = Vec::new();
    let mut host_udp: HashMap<NodeId, Vec<EndpointAddr>> = HashMap::new();
    let mut host_allowed_map: HashMap<NodeId, bool> = HashMap::new();
    for node in nodes {
        let Some(rt) = runtimes.get(&node.id) else {
            continue;
        };
        if !rt.capable || !node.online {
            continue;
        }
        let allowed = is_server_eligible(
            node,
            rt,
            network_enabled,
            has_reverse_direct.contains(&node.id),
        );
        host_allowed_map.insert(node.id, allowed);
        if allowed {
            let udp = select_host_udp_addrs(&node.endpoints);
            if !udp.is_empty() {
                eligible_hosts.push(node.id);
                host_udp.insert(node.id, udp);
            }
        }
    }
    eligible_hosts.sort_by_key(|id| *id.as_bytes());

    // 2. Track per-client proactive assignments (capped at 4) and per-host load.
    let mut proactive: HashMap<NodeId, Vec<NodeId>> = HashMap::new();
    let mut host_load: HashMap<NodeId, usize> =
        eligible_hosts.iter().map(|&id| (id, 0usize)).collect();

    // 2a. Symmetric Tier 1 & Tier 2 selection across mutually visible capable pairs (A < B).
    let mut pairs: Vec<(NodeId, NodeId)> = Vec::new();
    for node in nodes {
        if !capable_set.contains(&node.id) {
            continue;
        }
        for &peer in &node.visible_peers {
            if node.id.as_bytes() < peer.as_bytes() && capable_set.contains(&peer) {
                pairs.push((node.id, peer));
            }
        }
    }
    pairs.sort_by_key(|(a, b)| (*a.as_bytes(), *b.as_bytes()));
    pairs.dedup();

    for (a, b) in pairs {
        // Score eligible hosts for this pair: (tier, rtt_sum, load, spread_hash).
        let mut best: Option<(u8, u32, usize, u64, NodeId)> = None;
        for &r in &eligible_hosts {
            if r == a || r == b {
                continue;
            }
            let rtt_a = direct_rtt(runtimes, r, a);
            let rtt_b = direct_rtt(runtimes, r, b);
            let r_node = by_id[&r];
            let r_rt = &runtimes[&r];
            let (tier, rtt_sum) = match (rtt_a, rtt_b) {
                (Some(da), Some(db)) => (1u8, da.saturating_add(db)),
                (Some(d), None) | (None, Some(d))
                    if r_rt.udp_relay_ok && r_node.home_relay.is_some() =>
                {
                    (2u8, d)
                }
                (None, None) if r_rt.udp_relay_ok && r_node.home_relay.is_some() => {
                    // Tier 2 general bridge (only if no direct-end bridge exists).
                    (2u8, u32::MAX / 2)
                }
                _ => continue,
            };
            let load = host_load.get(&r).copied().unwrap_or(0);
            let score = (tier, rtt_sum, load, spread_rank(network, a, b, r), r);
            if best.is_none_or(|cur| score < cur) {
                best = Some(score);
            }
        }
        if let Some((_, _, _, _, r)) = best {
            for client in [a, b] {
                let list = proactive.entry(client).or_default();
                if !list.contains(&r) && list.len() < MAX_PEER_RELAYS_PROACTIVE {
                    list.push(r);
                    *host_load.entry(r).or_insert(0) += 1;
                }
            }
        }
    }

    // 2b. Fill remaining proactive slots (up to 4) for each capable node from Tier 3 hosts.
    let mut capable_sorted: Vec<NodeId> = capable_set.iter().copied().collect();
    capable_sorted.sort_by_key(|id| *id.as_bytes());
    for client in &capable_sorted {
        let list = proactive.entry(*client).or_default();
        if list.len() >= MAX_PEER_RELAYS_PROACTIVE {
            continue;
        }
        let mut remaining: Vec<(u8, u32, usize, u64, NodeId)> = eligible_hosts
            .iter()
            .copied()
            .filter(|&r| r != *client && !list.contains(&r))
            .map(|r| {
                let r_node = by_id[&r];
                let r_rt = &runtimes[&r];
                let (tier, rtt) = match direct_rtt(runtimes, r, *client) {
                    Some(d) => (1u8, d),
                    None if r_rt.udp_relay_ok && r_node.home_relay.is_some() => (2u8, 0),
                    None => (3u8, 0),
                };
                let load = host_load.get(&r).copied().unwrap_or(0);
                (
                    tier,
                    rtt,
                    load,
                    spread_rank(network, *client, *client, r),
                    r,
                )
            })
            .collect();
        remaining.sort();
        for (_, _, _, _, r) in remaining {
            if list.len() >= MAX_PEER_RELAYS_PROACTIVE {
                break;
            }
            list.push(r);
            *host_load.entry(r).or_insert(0) += 1;
        }
    }

    // 3. Build per-client NodeAssignment, adding active on-demand wake entries (up to 8 total)
    //    and applying mixed 0.2.x explicit `peers` rules (§5.4 & §11).
    let mut out = HashMap::new();
    for &client in &capable_sorted {
        let node = by_id[&client];
        let rt = &runtimes[&client];
        let host_allowed = host_allowed_map.get(&client).copied().unwrap_or(false);

        let mut visible_capable: Vec<NodeId> = node
            .visible_peers
            .iter()
            .copied()
            .filter(|p| *p != client && capable_set.contains(p))
            .collect();
        visible_capable.sort_by_key(|id| *id.as_bytes());
        visible_capable.dedup();
        if visible_capable.len() > MAX_PEER_RELAY_SCOPED_PEERS {
            visible_capable.truncate(MAX_PEER_RELAY_SCOPED_PEERS);
        }

        // Mixed 0.2.x check: if ANY visible peer in netmap.peers[] is NOT peer_relay_capable,
        // `relays[].peers` MUST be populated explicitly with ONLY capable peers (never empty `[]`).
        let is_mixed = node
            .visible_peers
            .iter()
            .any(|p| *p != client && !capable_set.contains(p));

        let mut selected: BTreeSet<NodeId> = BTreeSet::new();
        if !is_mixed || !visible_capable.is_empty() {
            if let Some(pro) = proactive.get(&client) {
                for &r in pro {
                    if r != client && host_udp.contains_key(&r) {
                        selected.insert(r);
                    }
                }
            }
            // Add unexpired on-demand wake relays up to MAX_PEER_RELAYS_EVENT (8).
            let mut wake_sorted: Vec<(Instant, NodeId)> = rt
                .wake_relays
                .iter()
                .filter(|(&r, &exp)| exp > now && r != client && host_udp.contains_key(&r))
                .map(|(&r, &exp)| (exp, r))
                .collect();
            wake_sorted.sort_by(|a, b| b.0.cmp(&a.0));
            for (_, r) in wake_sorted {
                if selected.len() >= MAX_PEER_RELAYS_EVENT {
                    break;
                }
                selected.insert(r);
            }
        }

        let mut candidates: Vec<CandidatePlan> = selected
            .into_iter()
            .filter_map(|r| {
                let udp = host_udp.get(&r)?.clone();
                let r_node = by_id[&r];
                let peers = if is_mixed {
                    visible_capable
                        .iter()
                        .copied()
                        .filter(|&p| p != r)
                        .collect::<Vec<_>>()
                } else {
                    Vec::new()
                };
                if is_mixed && peers.is_empty() {
                    return None;
                }
                Some(CandidatePlan {
                    key: r,
                    udp,
                    home_relay: r_node.home_relay.clone(),
                    peers,
                })
            })
            .collect();
        candidates.sort_by_key(|c| *c.key.as_bytes());
        if candidates.len() > MAX_PEER_RELAYS_EVENT {
            candidates.truncate(MAX_PEER_RELAYS_EVENT);
        }

        out.insert(
            client,
            NodeAssignment {
                host_allowed,
                candidates,
            },
        );
    }

    out
}

/// Builds a signed [`PeerRelaysEvent`] from a [`NodeAssignment`].
pub fn build_peer_relays_event<F>(
    version: u64,
    assignment: &NodeAssignment,
    mut sign_ticket: F,
) -> Option<PeerRelaysEvent>
where
    F: FnMut(NodeId) -> Option<RelayTicket>,
{
    let mut relays = Vec::with_capacity(assignment.candidates.len());
    for plan in &assignment.candidates {
        let ticket = sign_ticket(plan.key)?;
        relays.push(PeerRelayCandidate {
            id: peer_relay_id(plan.key),
            key: plan.key,
            udp: plan.udp.clone(),
            home_relay: plan.home_relay.clone(),
            peers: plan.peers.clone(),
            ticket,
        });
    }
    let event = PeerRelaysEvent {
        version,
        host_allowed: assignment.host_allowed,
        relays,
    };
    event.validate().ok()?;
    Some(event)
}

/// Builds a validated `"punch"` event for host `R`, or `None` if no safe address survived filtering.
pub fn build_punch_event(
    caller: NodeId,
    relay: NodeId,
    nonce: String,
    caller_endpoints: &[Endpoint],
    caller_control_ip: IpAddr,
    host_endpoints: &[Endpoint],
    host_control_ip: Option<IpAddr>,
) -> Option<PeerRelayPunchEvent> {
    let addrs = filter_punch_addrs(
        caller_endpoints,
        caller_control_ip,
        host_endpoints,
        host_control_ip,
    );
    if addrs.is_empty() {
        return None;
    }
    let event = PeerRelayPunchEvent {
        kind: PeerRelayPunchKind::Punch,
        node: caller,
        relay,
        nonce: Some(nonce),
        addrs: Some(addrs),
    };
    event.validate().ok()?;
    Some(event)
}

/// Builds a validated `"wake"` event for target peer `B`.
pub fn build_wake_event(caller: NodeId, relay: NodeId) -> Option<PeerRelayPunchEvent> {
    let event = PeerRelayPunchEvent {
        kind: PeerRelayPunchKind::Wake,
        node: caller,
        relay,
        nonce: None,
        addrs: None,
    };
    event.validate().ok()?;
    Some(event)
}

/// Helper to check whether two candidate plans differ in membership, host
/// permission, UDP endpoints, `home_relay`, or scoped `peers` (excluding ticket expiry).
pub fn assignment_changed(
    prev_host_allowed: Option<bool>,
    prev_candidates: &[CandidatePlan],
    next: &NodeAssignment,
) -> bool {
    prev_host_allowed != Some(next.host_allowed) || prev_candidates != next.candidates.as_slice()
}

/// Default TTL for peer-relay tickets when not overridden by server configuration.
pub const DEFAULT_TICKET_TTL: Duration = Duration::from_secs(DEFAULT_PEER_RELAY_TICKET_TTL_SECS);

/// How long an on-demand wake relay addition stays pinned in a woken peer's list.
pub const WAKE_RELAY_TTL: Duration = Duration::from_secs(300);

/// Key used to deduplicate wake rate limits per `(caller, relay, peer)`.
pub type WakeKey = (NodeId, NodeId);

/// Bounded per-session wake rate limiter: 1 per 15s per `(relay, peer)` and 10 per minute overall.
#[derive(Debug, Default)]
pub struct WakeRateLimiter {
    per_pair: BTreeMap<WakeKey, Instant>,
    recent: Vec<Instant>,
}

impl WakeRateLimiter {
    /// Checks and records one `peer_relay_wake` call for `(relay, peer)`.
    pub fn try_acquire(&mut self, relay: NodeId, peer: NodeId, now: Instant) -> bool {
        let minute_ago = now.checked_sub(Duration::from_secs(60));
        if let Some(cutoff) = minute_ago {
            self.recent.retain(|&ts| ts > cutoff);
        }
        if self.recent.len() >= 10 {
            return false;
        }
        if let Some(&last) = self.per_pair.get(&(relay, peer)) {
            if now.saturating_duration_since(last) < Duration::from_secs(15) {
                return false;
            }
        }
        // Keep per-pair map bounded.
        if self.per_pair.len() >= 64 {
            let cutoff = now.checked_sub(Duration::from_secs(15));
            self.per_pair.retain(|_, ts| cutoff.is_none_or(|c| *ts > c));
            if self.per_pair.len() >= 64 {
                if let Some(oldest) = self
                    .per_pair
                    .iter()
                    .min_by_key(|(_, ts)| **ts)
                    .map(|(k, _)| *k)
                {
                    self.per_pair.remove(&oldest);
                }
            }
        }
        self.per_pair.insert((relay, peer), now);
        self.recent.push(now);
        true
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::Ipv4Addr;

    fn node(byte: u8, visible: Vec<NodeId>, udp: &str, kind: EndpointKind) -> NodeSnapshot {
        NodeSnapshot {
            id: NodeId::from_bytes([byte; 32]),
            online: true,
            paused: false,
            admin_excluded: false,
            endpoints: vec![Endpoint {
                addr: EndpointAddr::parse(udp).unwrap(),
                kind,
            }],
            home_relay: Some(RelayId::parse("r1").unwrap()),
            visible_peers: visible,
        }
    }

    #[test]
    fn mixed_02x_network_populates_explicit_capable_peers_only() {
        let net = NetworkId::from_bytes([1; 16]);
        let a = NodeId::from_bytes([1; 32]);
        let b_old = NodeId::from_bytes([2; 32]);
        let c = NodeId::from_bytes([3; 32]);
        let r = NodeId::from_bytes([4; 32]);

        let nodes = vec![
            node(
                1,
                vec![b_old, c],
                "198.51.100.1:4000",
                EndpointKind::Reflexive,
            ),
            node(2, vec![a, c], "198.51.100.2:4000", EndpointKind::Reflexive),
            node(
                3,
                vec![a, b_old],
                "198.51.100.3:4000",
                EndpointKind::Reflexive,
            ),
            node(4, vec![], "198.51.100.4:4000", EndpointKind::Reflexive),
        ];
        let mut runtimes = HashMap::new();
        for (id, offer_host) in [(a, false), (c, false), (r, true)] {
            runtimes.insert(
                id,
                RuntimeNodeState {
                    capable: true,
                    offer_host,
                    udp_relay_ok: true,
                    ..Default::default()
                },
            );
        }

        let assignments = compute_network_assignments(net, true, &nodes, &runtimes, Instant::now());
        // Old 0.2.x node b_old gets no assignment.
        assert!(!assignments.contains_key(&b_old));
        // Capable node A has a 0.2.x visible peer (b_old), so relays[].peers MUST be explicit [c].
        let a_plan = &assignments[&a];
        assert_eq!(a_plan.candidates.len(), 1);
        assert_eq!(a_plan.candidates[0].key, r);
        assert_eq!(a_plan.candidates[0].peers, vec![c]);
    }

    #[test]
    fn tier1_direct_both_ends_beats_tier3_and_assigns_symmetrically() {
        let net = NetworkId::from_bytes([2; 16]);
        let a = NodeId::from_bytes([1; 32]);
        let b = NodeId::from_bytes([2; 32]);
        let r_tier1 = NodeId::from_bytes([10; 32]);
        let r_tier3 = NodeId::from_bytes([11; 32]);

        let nodes = vec![
            node(1, vec![b], "198.51.100.1:4000", EndpointKind::Reflexive),
            node(2, vec![a], "198.51.100.2:4000", EndpointKind::Reflexive),
            node(
                10,
                vec![a, b],
                "198.51.100.10:4000",
                EndpointKind::Reflexive,
            ),
            node(11, vec![], "198.51.100.11:4000", EndpointKind::Reflexive),
        ];
        let mut runtimes = HashMap::new();
        runtimes.insert(
            a,
            RuntimeNodeState {
                capable: true,
                offer_host: false,
                udp_relay_ok: true,
                ..Default::default()
            },
        );
        runtimes.insert(
            b,
            RuntimeNodeState {
                capable: true,
                offer_host: false,
                udp_relay_ok: true,
                ..Default::default()
            },
        );
        runtimes.insert(
            r_tier1,
            RuntimeNodeState {
                capable: true,
                offer_host: true,
                udp_relay_ok: true,
                direct_peers: vec![
                    DirectPeerPath { peer: a, rtt_ms: 8 },
                    DirectPeerPath { peer: b, rtt_ms: 9 },
                ],
                ..Default::default()
            },
        );
        runtimes.insert(
            r_tier3,
            RuntimeNodeState {
                capable: true,
                offer_host: true,
                udp_relay_ok: true,
                ..Default::default()
            },
        );

        let assignments = compute_network_assignments(net, true, &nodes, &runtimes, Instant::now());
        assert!(assignments[&a].candidates.iter().any(|c| c.key == r_tier1));
        assert!(assignments[&b].candidates.iter().any(|c| c.key == r_tier1));
        assert!(assignments[&r_tier1].host_allowed);
    }

    #[test]
    fn filter_punch_addrs_rejects_foreign_and_unsafe_ips() {
        let caller_ip = IpAddr::V4(Ipv4Addr::new(198, 51, 100, 7));
        let host_ip = IpAddr::V4(Ipv4Addr::new(203, 0, 113, 10));
        let host_eps = vec![Endpoint {
            addr: EndpointAddr::parse("203.0.113.10:41234").unwrap(),
            kind: EndpointKind::Reflexive,
        }];
        let caller_eps = vec![
            Endpoint {
                addr: EndpointAddr::parse("127.0.0.1:4000").unwrap(),
                kind: EndpointKind::Host,
            },
            Endpoint {
                addr: EndpointAddr::parse("192.0.2.99:4000").unwrap(), // spoofed foreign public IP
                kind: EndpointKind::Reflexive,
            },
            Endpoint {
                addr: EndpointAddr::parse("10.0.0.5:4000").unwrap(), // private, different NAT
                kind: EndpointKind::Host,
            },
            Endpoint {
                addr: EndpointAddr::parse("198.51.100.7:41000").unwrap(), // matches caller control IP
                kind: EndpointKind::Reflexive,
            },
        ];
        let filtered = filter_punch_addrs(&caller_eps, caller_ip, &host_eps, Some(host_ip));
        assert_eq!(
            filtered,
            vec![EndpointAddr::parse("198.51.100.7:41000").unwrap()]
        );

        // When caller and host share control IP, private host candidate is also allowed.
        let filtered_same = filter_punch_addrs(&caller_eps, caller_ip, &host_eps, Some(caller_ip));
        assert_eq!(filtered_same.len(), 2);
    }

    #[test]
    fn ticket_refresh_interval_matches_spec() {
        assert_eq!(ticket_refresh_interval_secs(1800), 1200);
        // Wait: spec §4.3 says max(lifetime - 600, lifetime / 2, 5):
        // 1800 - 600 = 1200, 1800 / 2 = 900 -> max is 1200.
        assert_eq!(ticket_refresh_interval_secs(600), 300);
        assert_eq!(ticket_refresh_interval_secs(60), 30);
    }
}
