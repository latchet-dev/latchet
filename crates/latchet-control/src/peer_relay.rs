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
    /// Assigned relays that carry traffic, and until when they stay if others
    /// become shorter. They take no place from `wake_relays`.
    pub used_relays: HashMap<NodeId, Instant>,
    /// When tickets were last issued for this node.
    pub tickets_issued_at: Option<Instant>,
}

impl RuntimeNodeState {
    /// Keep at most four extra relays. A pair that also has a `direct` path
    /// only takes a free place, and gives it up to a pair that has none. It
    /// keeps the place for longer when the relay is `in_use` and not only
    /// measured. Returns whether the relay got one.
    pub fn wake(&mut self, relay: NodeId, direct: bool, in_use: bool, now: Instant) -> bool {
        self.wake_relays.retain(|_, exp| *exp > now);
        let most = MAX_PEER_RELAYS_EVENT - MAX_PEER_RELAYS_PROACTIVE;
        if direct && self.wake_relays.len() >= most && !self.wake_relays.contains_key(&relay) {
            return false;
        }
        hold(
            &mut self.wake_relays,
            most,
            relay,
            now + ttl(direct, in_use),
        )
    }

    /// Keeps a relay that is in use while it is assigned anyway.
    pub fn keep(&mut self, relay: NodeId, direct: bool, now: Instant) {
        self.used_relays.retain(|_, exp| *exp > now);
        let until = now + ttl(direct, true);
        hold(&mut self.used_relays, MAX_PEER_RELAYS_EVENT, relay, until);
    }
}

fn ttl(direct: bool, in_use: bool) -> Duration {
    match (direct, in_use) {
        (true, false) => WAKE_RELAY_TTL,
        (true, true) => WAKE_RELAY_TTL * 4,
        (false, false) => WAKE_RELAY_TTL * 5,
        (false, true) => WAKE_RELAY_TTL * 12,
    }
}

/// Holds `relay` until then. The first of more than `most` to expire has to go,
/// which may be the new one. Returns whether it stayed.
fn hold(relays: &mut HashMap<NodeId, Instant>, most: usize, relay: NodeId, until: Instant) -> bool {
    let held = relays.entry(relay).or_insert(until);
    *held = until.max(*held);
    if relays.len() > most {
        let first = relays
            .iter()
            .min_by_key(|(key, exp)| (**exp, **key == relay));
        if let Some(old) = first.map(|(key, _)| *key) {
            relays.remove(&old);
        }
    }
    relays.contains_key(&relay)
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
    let mut index = RelayIndex::default();
    index.rebuild(network, network_enabled, nodes.to_vec(), runtimes, now)
}

type Ring = BTreeSet<(u64, NodeId)>;

/// Network-local host and subscription indexes. Direct reports are stored once
/// by the caller and once in reverse RTT order for destination lookups.
#[derive(Default)]
pub struct RelayIndex {
    nodes: HashMap<NodeId, NodeSnapshot>,
    policy: Option<std::sync::Arc<latchet_policy::CompiledPolicy>>,
    hosts: Ring,
    bridges: Ring,
    incoming: HashMap<NodeId, BTreeSet<(u16, NodeId)>>,
    users: HashMap<NodeId, HashSet<NodeId>>,
    enabled: bool,
}

fn position(net: NetworkId, key: NodeId) -> (u64, NodeId) {
    (spread_rank(net, key, key, key), key)
}

impl RelayIndex {
    /// Supply the compiled policy for group-based visibility on the next rebuild.
    pub fn set_policy(&mut self, policy: std::sync::Arc<latchet_policy::CompiledPolicy>) {
        self.policy = Some(policy);
    }

    /// Snapshot membership, endpoints and policy only on network changes.
    pub fn rebuild(
        &mut self,
        net: NetworkId,
        enabled: bool,
        nodes: Vec<NodeSnapshot>,
        runtime: &HashMap<NodeId, RuntimeNodeState>,
        now: Instant,
    ) -> HashMap<NodeId, NodeAssignment> {
        *self = Self {
            enabled,
            policy: self.policy.take(),
            nodes: nodes.into_iter().map(|n| (n.id, n)).collect(),
            ..Default::default()
        };
        if let Some(policy) = &self.policy {
            let online = |id| self.nodes.get(&id).is_some_and(|n| n.online);
            let scopes = policy.relay_scopes_among(online, |id| {
                runtime.get(&id).is_some_and(|r| r.capable) && online(id)
            });
            for (id, peers) in scopes {
                if let Some(node) = self.nodes.get_mut(&id) {
                    node.visible_peers = peers;
                }
            }
        }
        for (&id, rt) in runtime {
            if self.nodes.get(&id).is_some_and(|n| n.online) {
                for p in &rt.direct_peers {
                    if self.nodes.contains_key(&p.peer) {
                        self.incoming
                            .entry(p.peer)
                            .or_default()
                            .insert((p.rtt_ms, id));
                    }
                }
            }
        }
        for &id in runtime.keys() {
            self.update_host(net, id, runtime);
        }
        self.plan(net, runtime.keys().copied(), runtime, now)
    }

    /// Whether the network currently permits hosting.
    pub fn enabled(&self) -> bool {
        self.enabled
    }

    /// The last network snapshot, indexed by node key.
    pub fn node(&self, id: NodeId) -> Option<&NodeSnapshot> {
        self.nodes.get(&id)
    }

    fn update_host(
        &mut self,
        net: NetworkId,
        id: NodeId,
        runtime: &HashMap<NodeId, RuntimeNodeState>,
    ) -> bool {
        let pos = position(net, id);
        let node = self.nodes.get(&id);
        let rt = runtime.get(&id);
        let eligible = node.zip(rt).is_some_and(|(n, r)| {
            is_server_eligible(
                n,
                r,
                self.enabled,
                self.incoming.get(&id).is_some_and(|v| !v.is_empty()),
            )
        });
        let bridge = eligible
            && rt.is_some_and(|r| r.udp_relay_ok)
            && node.is_some_and(|n| n.home_relay.is_some());
        let changed = if eligible {
            self.hosts.insert(pos)
        } else {
            self.hosts.remove(&pos)
        };
        let bridge_changed = if bridge {
            self.bridges.insert(pos)
        } else {
            self.bridges.remove(&pos)
        };
        changed || bridge_changed
    }

    fn update_host_clients(
        &mut self,
        net: NetworkId,
        host: NodeId,
        runtime: &HashMap<NodeId, RuntimeNodeState>,
        clients: &mut HashSet<NodeId>,
    ) {
        // While a network has no more hosts than a node takes, every new host
        // belongs in every node's list. Past that, a new host is not pushed
        // to nodes that already have enough candidates: their tickets stay
        // valid and the periodic ticket refresh reranks them. Cascading each
        // new host to its ring neighbours sent tens of pushes per path report
        // while a large network converged.
        if self.update_host(net, host, runtime) {
            if self.hosts.contains(&position(net, host))
                && self.hosts.len() <= MAX_PEER_RELAYS_PROACTIVE
            {
                clients.extend(runtime.keys().copied());
            }
            if let Some(users) = self.users.get(&host) {
                clients.extend(users);
            }
        }
    }

    /// Apply a new endpoint set or home relay for a node already in the index
    /// and replan clients affected by the address or eligibility change.
    /// Returns `None` when the node is not in the index yet; the caller then
    /// rebuilds.
    pub fn refresh_endpoints(
        &mut self,
        net: NetworkId,
        id: NodeId,
        endpoints: Vec<Endpoint>,
        home_relay: Option<RelayId>,
        runtime: &HashMap<NodeId, RuntimeNodeState>,
        now: Instant,
    ) -> Option<HashMap<NodeId, NodeAssignment>> {
        let stored = self.nodes.get_mut(&id)?;
        stored.endpoints = endpoints;
        stored.home_relay = home_relay;
        let mut clients = self.users.get(&id).cloned().unwrap_or_default();
        clients.insert(id);
        self.update_host_clients(net, id, runtime, &mut clients);
        Some(self.plan(net, clients, runtime, now))
    }

    /// Update the host and the nodes that use it.
    pub fn update(
        &mut self,
        net: NetworkId,
        id: NodeId,
        previous: &[DirectPeerPath],
        runtime: &HashMap<NodeId, RuntimeNodeState>,
        now: Instant,
    ) -> HashMap<NodeId, NodeAssignment> {
        let mut touched = HashSet::from([id]);
        for p in previous {
            if let Some(back) = self.incoming.get_mut(&p.peer) {
                back.remove(&(p.rtt_ms, id));
                touched.insert(p.peer);
            }
        }
        if let Some(rt) = runtime.get(&id) {
            for p in &rt.direct_peers {
                if self.nodes.contains_key(&p.peer) {
                    self.incoming
                        .entry(p.peer)
                        .or_default()
                        .insert((p.rtt_ms, id));
                    touched.insert(p.peer);
                }
            }
        }
        let mut clients = touched.clone();
        for host in touched {
            self.update_host_clients(net, host, runtime, &mut clients);
        }
        self.plan(net, clients, runtime, now)
    }

    /// Reissue tickets or include a wake without reranking unrelated nodes.
    pub fn plan(
        &mut self,
        net: NetworkId,
        clients: impl IntoIterator<Item = NodeId>,
        runtime: &HashMap<NodeId, RuntimeNodeState>,
        now: Instant,
    ) -> HashMap<NodeId, NodeAssignment> {
        let mut out = HashMap::new();
        let capable = |id: &NodeId| {
            runtime.get(id).is_some_and(|rt| rt.capable)
                && self.nodes.get(id).is_some_and(|n| n.online)
        };
        for client in clients {
            if !capable(&client) {
                continue;
            }
            let rt = &runtime[&client];
            let node = &self.nodes[&client];
            let mut ranked = BTreeMap::<NodeId, u16>::new();
            for (rtt, r) in rt.direct_peers.iter().map(|p| (p.rtt_ms, p.peer)).chain(
                self.incoming
                    .get(&client)
                    .into_iter()
                    .flatten()
                    .copied()
                    .take(latchet_proto::limits::MAX_DIRECT_PATH_PEERS),
            ) {
                // A node that just left has no runtime but stays in the index
                // until the next rebuild.
                if r != client && runtime.contains_key(&r) && self.hosts.contains(&position(net, r))
                {
                    ranked
                        .entry(r)
                        .and_modify(|x| *x = (*x).min(rtt))
                        .or_insert(rtt);
                }
            }
            let mut choices = Vec::new();
            for (r, rtt) in ranked {
                let other = runtime[&r]
                    .direct_peers
                    .iter()
                    .map(|p| (p.rtt_ms, p.peer))
                    .chain(
                        self.incoming
                            .get(&r)
                            .into_iter()
                            .flatten()
                            .copied()
                            .take(latchet_proto::limits::MAX_DIRECT_PATH_PEERS),
                    )
                    .filter(|(_, p)| {
                        *p != client
                            && capable(p)
                            && self.policy.as_ref().map_or_else(
                                || node.visible_peers.contains(p),
                                |policy| policy.is_visible(client, *p),
                            )
                    })
                    .map(|(d, _)| d)
                    .min();
                let tier = if other.is_some() {
                    1
                } else if self.bridges.contains(&position(net, r)) {
                    2
                } else {
                    3
                };
                choices.push((
                    tier,
                    u32::from(rtt) + u32::from(other.unwrap_or(0)),
                    spread_rank(net, client, client, r),
                    r,
                ));
            }
            let start = position(net, client);
            for (tier, ring) in [(2, &self.bridges), (3, &self.hosts)] {
                for (rank, &(_, r)) in ring
                    .range(start..)
                    .chain(ring.range(..start))
                    .filter(|(_, r)| *r != client)
                    .take(MAX_PEER_RELAYS_PROACTIVE)
                    .enumerate()
                {
                    choices.push((tier, u32::MAX, rank as u64, r));
                }
            }
            choices.sort_unstable();
            let mut selected = BTreeSet::new();
            for (_, _, _, r) in choices {
                selected.insert(r);
                if selected.len() == MAX_PEER_RELAYS_PROACTIVE {
                    break;
                }
            }
            // What is in use is held for longer than what is only measured.
            let mut added: Vec<_> = rt.wake_relays.iter().chain(&rt.used_relays).collect();
            added.sort_unstable_by(|a, b| b.1.cmp(a.1).then(a.0.cmp(b.0)));
            for (&r, &exp) in added {
                if exp > now
                    && r != client
                    && self.hosts.contains(&position(net, r))
                    && selected.len() < MAX_PEER_RELAYS_EVENT
                {
                    selected.insert(r);
                }
            }
            let mixed = node.visible_peers.iter().any(|p| {
                *p != client && !capable(p) && self.nodes.get(p).is_some_and(|n| n.online)
            });
            let mut candidates = Vec::new();
            for key in selected {
                let host = &self.nodes[&key];
                let mut peers = Vec::new();
                if mixed {
                    peers.extend(
                        node.visible_peers
                            .iter()
                            .copied()
                            .filter(|p| *p != key && *p != client && capable(p))
                            .take(MAX_PEER_RELAY_SCOPED_PEERS),
                    );
                    if peers.is_empty() {
                        continue;
                    }
                }
                candidates.push(CandidatePlan {
                    key,
                    udp: select_host_udp_addrs(&host.endpoints),
                    home_relay: host.home_relay.clone(),
                    peers,
                });
            }
            for key in &rt.assigned_relays {
                if let Some(users) = self.users.get_mut(key) {
                    users.remove(&client);
                }
            }
            for c in &candidates {
                self.users.entry(c.key).or_default().insert(client);
            }
            out.insert(
                client,
                NodeAssignment {
                    host_allowed: self.hosts.contains(&start),
                    candidates,
                },
            );
        }
        out
    }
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

/// How long an on-demand wake relay addition that is only measured stays pinned in
/// a woken peer's list. The next measurement begins later than that. One in use
/// stays four times as long. Without a direct path it is five times, and twelve
/// times in use, so that the relays a pair keeps ready do not push out the one
/// that it or another pair uses.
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
    fn first_relay_endpoint_reaches_existing_clients() {
        let net = NetworkId::from_bytes([1; 16]);
        let client = node(1, vec![], "198.51.100.1:4000", EndpointKind::Reflexive);
        let mut host = node(2, vec![], "198.51.100.2:4000", EndpointKind::Reflexive);
        let endpoints = std::mem::take(&mut host.endpoints);
        let (a, r) = (client.id, host.id);
        let runtime = HashMap::from([(a, false), (r, true)].map(|(id, offer_host)| {
            (
                id,
                RuntimeNodeState {
                    capable: true,
                    offer_host,
                    udp_relay_ok: true,
                    ..Default::default()
                },
            )
        }));
        let now = Instant::now();
        let mut index = RelayIndex::default();
        let initial = index.rebuild(net, true, vec![client, host], &runtime, now);
        assert!(initial[&a].candidates.is_empty());
        let updates = index
            .refresh_endpoints(net, r, endpoints, None, &runtime, now)
            .unwrap();
        assert_eq!(updates[&a].candidates[0].key, r);
    }

    #[test]
    fn a_host_that_left_before_the_next_rebuild_is_skipped() {
        let net = NetworkId::from_bytes([1; 16]);
        let client = node(1, vec![], "198.51.100.1:4000", EndpointKind::Reflexive);
        let host = node(2, vec![], "198.51.100.2:4000", EndpointKind::Reflexive);
        let (a, r) = (client.id, host.id);
        let endpoints = client.endpoints.clone();
        let state = |offer_host, direct_peers| RuntimeNodeState {
            capable: true,
            offer_host,
            udp_relay_ok: true,
            direct_peers,
            ..Default::default()
        };
        let path = DirectPeerPath { peer: r, rtt_ms: 5 };
        let mut runtime = HashMap::from([(a, state(false, vec![path])), (r, state(true, vec![]))]);
        let now = Instant::now();
        let mut index = RelayIndex::default();
        let initial = index.rebuild(net, true, vec![client, host], &runtime, now);
        assert_eq!(initial[&a].candidates[0].key, r);

        runtime.remove(&r);
        index.plan(net, [a], &runtime, now);
        index.refresh_endpoints(net, a, endpoints, None, &runtime, now);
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

    #[test]
    fn measurements_do_not_push_out_a_relay_in_use() {
        let id = |i: u8| NodeId::from_bytes([i; 32]);
        let minute = Duration::from_secs(60);
        let now = Instant::now();
        let mut hub = RuntimeNodeState::default();
        // One used without a direct path, one used beside it, and two measured.
        assert!(hub.wake(id(1), false, true, now));
        assert!(hub.wake(id(2), true, true, now));
        for at in (4..60).step_by(4) {
            let now = now + minute * at;
            for i in [1, 2] {
                assert!(hub.wake(id(i), i == 2, true, now));
            }
            for i in [3, 4] {
                assert!(hub.wake(id(i + at as u8), true, false, now), "{i} {at}");
            }
            assert!(!hub.wake(id(100), true, false, now));
            assert!(!hub.wake(id(100), true, true, now));
            // A pair without a direct path takes the place of a measurement.
            assert!(hub.wake(id(200), false, false, now));
            assert_eq!(hub.wake_relays.len(), 4);
            for i in [1, 2, 200] {
                assert!(hub.wake_relays.contains_key(&id(i)), "{i} {at}");
            }
            hub.wake_relays.remove(&id(200));
            hub.wake_relays
                .retain(|relay, _| [1, 2].contains(&relay.as_bytes()[0]));
        }
        // Nor do the relays that a pair without a direct path keeps ready.
        let mut ready = hub.clone();
        for at in (56..120).step_by(4) {
            let now = now + minute * at;
            assert!(ready.wake(id(1), false, true, now));
            if at % 20 == 0 {
                for i in [10, 11, 12, 13] {
                    assert!(ready.wake(id(i), false, false, now + minute * 2));
                }
            }
            assert!(ready.wake_relays.contains_key(&id(1)), "{at}");
        }
        // The places are free again once nobody asks for them.
        let later = now + minute * 56;
        for (wait, left) in [(19, 2), (21, 1), (61, 0)] {
            let mut hub = hub.clone();
            hub.wake_relays
                .retain(|_, exp| *exp > later + minute * wait);
            assert_eq!(hub.wake_relays.len(), left, "{wait}");
        }
    }

    #[test]
    fn a_relay_that_gets_no_place_is_refused() {
        let id = |i: u8| NodeId::from_bytes([i; 32]);
        let now = Instant::now();
        let mut hub = RuntimeNodeState::default();
        for i in 1..5 {
            assert!(hub.wake(id(i), false, true, now));
        }
        assert!(!hub.wake(id(5), false, false, now));
        assert_eq!(hub.wake_relays.len(), 4);
        assert!(hub.wake(id(5), false, true, now));
    }
}
