// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! Authenticated inter-relay neighbor links, bidirectional MTU verification,
//! and periodic RTT/loss probing (`0x30..=0x35`).
//!
//! Only peers pinned in the active verified routing table's `neighbors` list
//! may establish links. Handshakes reuse the relay's stateless challenge cookies
//! so unauthenticated peers cannot create per-peer state or amplify replies.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Instant;

use latchet_proto::identity::NodeId;
use latchet_proto::ip::EndpointAddr;
use latchet_proto::limits::{
    LINK_MTU_PROBE_LEN, LINK_PROBE_TIMEOUT_COUNT, MAX_NEIGHBOR_LINK_ADDRS,
};
use latchet_proto::relay::{
    link_auth_ok_signing_input, link_auth_signing_input, LinkAuth, LinkAuthOk, LinkProbe,
    LinkProbeAck, Nonce, RelayLinkMessage,
};
use latchet_proto::relay_stats::RelayLinkStats;
use latchet_proto::routing_table::RoutingTable;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{Ed25519KeyPair, UnparsedPublicKey, ED25519};

const HANDSHAKE_RETRY_MS: u64 = 500;
const MTU_PROBE_RETRY_MS: u64 = 500;
const MTU_PROBE_TIMEOUT_MS: u64 = 1_500;
/// How long a link stays unused after an MTU check before it is set up again.
const MTU_RECHECK_MS: u64 = 60_000;
const PROBE_INTERVAL_MS: u64 = 1_000;
const PROBE_TIMEOUT_MS: u64 = 1_000;
const MAX_RTT_SAMPLES: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum MtuState {
    Unverified,
    Pending { started_ms: u64, last_sent_ms: u64 },
    Verified,
    Insufficient { since_ms: u64 },
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum OutboundPhase {
    InboundOnly,
    Idle { next_attempt_ms: u64 },
    HelloSent { nonce: Nonce, sent_wall: Instant },
    AuthSent { nonce: Nonce, sent_wall: Instant },
    Authenticated,
}

#[derive(Debug, Clone, Copy)]
struct PendingProbe {
    seq: u64,
    sent_at_us: u64,
    sent_ms: u64,
    sent_instant: Instant,
    is_mtu: bool,
    expected_len: usize,
}

#[derive(Debug)]
struct EndpointLink {
    addr: SocketAddr,
    configured: bool,
    priority: usize,
    inbound_authenticated: bool,
    outbound: OutboundPhase,
    mtu: MtuState,
    consecutive_misses: u32,
    next_seq: u64,
    pending_probe: Option<PendingProbe>,
    last_probe_sent_ms: u64,
    rtts_us: VecDeque<u64>,
    probes_sent: u64,
    probes_lost: u64,
    bytes: u64,
    packets: u64,
}

impl EndpointLink {
    fn new(addr: SocketAddr, configured: bool, priority: usize) -> Self {
        Self {
            addr,
            configured,
            priority,
            inbound_authenticated: false,
            outbound: if configured {
                OutboundPhase::Idle { next_attempt_ms: 0 }
            } else {
                OutboundPhase::InboundOnly
            },
            mtu: MtuState::Unverified,
            consecutive_misses: 0,
            next_seq: 1,
            pending_probe: None,
            last_probe_sent_ms: 0,
            rtts_us: VecDeque::with_capacity(MAX_RTT_SAMPLES),
            probes_sent: 0,
            probes_lost: 0,
            bytes: 0,
            packets: 0,
        }
    }

    fn is_inbound_trusted(&self) -> bool {
        self.inbound_authenticated || matches!(self.outbound, OutboundPhase::Authenticated)
    }

    fn is_healthy(&self) -> bool {
        self.configured
            && matches!(self.outbound, OutboundPhase::Authenticated)
            && matches!(self.mtu, MtuState::Verified)
            && self.consecutive_misses < LINK_PROBE_TIMEOUT_COUNT
    }

    fn record_rtt(&mut self, rtt_us: u64) {
        if self.rtts_us.len() == MAX_RTT_SAMPLES {
            self.rtts_us.pop_front();
        }
        self.rtts_us.push_back(rtt_us);
    }

    fn start_mtu_probe(&mut self, now_ms: u64, now_us: u64) -> Option<Vec<u8>> {
        let seq = self.next_seq;
        self.next_seq = self.next_seq.saturating_add(1);
        let probe = LinkProbe::mtu(seq, now_us);
        let bytes = RelayLinkMessage::Probe(probe).encode().ok()?;
        self.mtu = MtuState::Pending {
            started_ms: now_ms,
            last_sent_ms: now_ms,
        };
        self.pending_probe = Some(PendingProbe {
            seq,
            sent_at_us: now_us,
            sent_ms: now_ms,
            sent_instant: Instant::now(),
            is_mtu: true,
            expected_len: LINK_MTU_PROBE_LEN,
        });
        self.last_probe_sent_ms = now_ms;
        Some(bytes)
    }
}

#[derive(Debug, Default)]
struct PeerLinks {
    endpoints: Vec<EndpointLink>,
    inbound_bytes: u64,
    inbound_packets: u64,
}

impl PeerLinks {
    fn sort_endpoints(&mut self) {
        // Configured addresses stay grouped before inbound-only slots; IPv4 precedes IPv6
        // because smaller IP header overhead gives better effective QUIC payload margin.
        self.endpoints.sort_by_key(|ep| {
            (
                !ep.configured,
                !ep.addr.is_ipv4(),
                ep.priority,
                canonical_addr_key(ep.addr),
            )
        });
    }
}

/// Lock-free snapshot of currently healthy inter-relay endpoints used during forwarding.
#[derive(Debug, Default, Clone)]
pub struct LinkHealthSnapshot {
    endpoints: HashMap<NodeId, Vec<(SocketAddr, bool)>>,
}

impl LinkHealthSnapshot {
    /// Injects a healthy endpoint in unit tests without running a full socket handshake.
    #[cfg(test)]
    pub(crate) fn insert_healthy_for_test(&mut self, peer: NodeId, addr: SocketAddr) {
        let addr = canonical_sockaddr(addr);
        self.endpoints
            .entry(peer)
            .or_default()
            .push((addr, addr.is_ipv4()));
    }

    /// Returns true if a specific address (or any healthy address) for `peer` is ready.
    pub fn is_healthy(&self, peer: NodeId, explicit_addr: Option<EndpointAddr>) -> bool {
        self.select_addr(peer, explicit_addr).is_some()
    }

    /// Selects the preferred healthy UDP address for sending `TRANSIT` to `peer`.
    pub fn select_addr(
        &self,
        peer: NodeId,
        explicit_addr: Option<EndpointAddr>,
    ) -> Option<SocketAddr> {
        let candidates = self.endpoints.get(&peer)?;
        if let Some(target) = explicit_addr {
            let target_sa = canonical_sockaddr(target.to_socket_addr());
            return candidates
                .iter()
                .find(|(addr, _)| *addr == target_sa)
                .map(|(addr, _)| *addr);
        }
        candidates
            .iter()
            .find(|(_, is_v4)| *is_v4)
            .or_else(|| candidates.first())
            .map(|(addr, _)| *addr)
    }
}

/// Outbound datagram produced by the link manager handshake or probe loop.
#[derive(Debug)]
pub struct OutboundLinkDatagram {
    /// Remote UDP relay socket address.
    pub to: SocketAddr,
    /// Encoded `0x30..=0x35` datagram bytes.
    pub bytes: Vec<u8>,
}

/// Tracks authenticated neighbor links, probe RTT/loss statistics, and path MTU verification.
#[derive(Debug)]
pub struct LinkTable {
    local: NodeId,
    peers: HashMap<NodeId, PeerLinks>,
    by_addr: HashMap<SocketAddr, NodeId>,
    health_snapshot: Arc<LinkHealthSnapshot>,
    rng: SystemRandom,
    origin: Instant,
}

impl LinkTable {
    /// Creates an empty link table for `local`.
    pub fn new(local: NodeId) -> Self {
        Self {
            local,
            peers: HashMap::new(),
            by_addr: HashMap::new(),
            health_snapshot: Arc::new(LinkHealthSnapshot::default()),
            rng: SystemRandom::new(),
            origin: Instant::now(),
        }
    }

    fn now_us(&self) -> u64 {
        self.origin.elapsed().as_micros().min(u128::from(u64::MAX)) as u64
    }

    /// Reconciles link state against the active verified routing table (or clears on `None`).
    pub fn sync_with_table(&mut self, table: Option<&RoutingTable>) {
        let Some(table) = table else {
            self.peers.clear();
            self.by_addr.clear();
            self.refresh_health_snapshot();
            return;
        };
        let mut allowed: HashMap<NodeId, Vec<(SocketAddr, usize)>> =
            HashMap::with_capacity(table.neighbors.len());
        for &neighbor in &table.neighbors {
            allowed.insert(neighbor, Vec::new());
        }
        for link in &table.neighbor_links {
            if let Some(entry) = allowed.get_mut(&link.peer) {
                for (idx, ep) in link.addrs.iter().enumerate() {
                    entry.push((canonical_sockaddr(ep.to_socket_addr()), idx));
                }
            }
        }
        self.peers.retain(|peer, _| allowed.contains_key(peer));
        for (peer, desired) in allowed {
            let group = self.peers.entry(peer).or_default();
            for existing in &mut group.endpoints {
                if let Some(&(_, priority)) =
                    desired.iter().find(|(addr, _)| *addr == existing.addr)
                {
                    existing.configured = true;
                    existing.priority = priority;
                    if matches!(existing.outbound, OutboundPhase::InboundOnly) {
                        existing.outbound = OutboundPhase::Idle { next_attempt_ms: 0 };
                    }
                } else {
                    existing.configured = false;
                    existing.priority = usize::MAX;
                    if !existing.inbound_authenticated {
                        existing.outbound = OutboundPhase::InboundOnly;
                        existing.pending_probe = None;
                    }
                }
            }
            group
                .endpoints
                .retain(|ep| ep.configured || ep.inbound_authenticated);
            for (addr, priority) in desired {
                if !group.endpoints.iter().any(|ep| ep.addr == addr) {
                    group
                        .endpoints
                        .push(EndpointLink::new(addr, true, priority));
                }
            }
            group.sort_endpoints();
        }
        self.rebuild_addr_index();
        self.refresh_health_snapshot();
    }

    fn rebuild_addr_index(&mut self) {
        self.by_addr.clear();
        for (&peer, group) in &self.peers {
            for ep in &group.endpoints {
                if ep.configured || ep.inbound_authenticated {
                    self.by_addr.insert(ep.addr, peer);
                }
            }
        }
    }

    /// Returns the authenticated neighbor key associated with UDP `source`, if any.
    pub fn authenticated_peer(&self, source: SocketAddr) -> Option<NodeId> {
        let source = canonical_sockaddr(source);
        let &peer = self.by_addr.get(&source)?;
        let group = self.peers.get(&peer)?;
        let ep = group.endpoints.iter().find(|ep| ep.addr == source)?;
        ep.is_inbound_trusted().then_some(peer)
    }

    /// Returns a cheap, lock-free snapshot of healthy outbound neighbor endpoints.
    pub fn health_snapshot(&self) -> Arc<LinkHealthSnapshot> {
        Arc::clone(&self.health_snapshot)
    }

    fn build_health_snapshot(&self) -> LinkHealthSnapshot {
        let mut endpoints = HashMap::with_capacity(self.peers.len());
        for (&peer, group) in &self.peers {
            let healthy: Vec<(SocketAddr, bool)> = group
                .endpoints
                .iter()
                .filter(|ep| ep.is_healthy())
                .map(|ep| (ep.addr, ep.addr.is_ipv4()))
                .collect();
            if !healthy.is_empty() {
                endpoints.insert(peer, healthy);
            }
        }
        LinkHealthSnapshot { endpoints }
    }

    fn refresh_health_snapshot(&mut self) {
        self.health_snapshot = Arc::new(self.build_health_snapshot());
    }

    /// Records inbound authenticated `0x2C TRANSIT` volume for `peer`.
    pub fn record_inbound_transit(&mut self, peer: NodeId, source: SocketAddr, payload_len: u64) {
        let source = canonical_sockaddr(source);
        let Some(group) = self.peers.get_mut(&peer) else {
            return;
        };
        if let Some(ep) = group.endpoints.iter_mut().find(|ep| ep.addr == source) {
            ep.bytes = ep.bytes.saturating_add(payload_len);
            ep.packets = ep.packets.saturating_add(1);
        } else {
            group.inbound_bytes = group.inbound_bytes.saturating_add(payload_len);
            group.inbound_packets = group.inbound_packets.saturating_add(1);
        }
    }

    /// Records outbound `0x2C TRANSIT` volume delivered to `peer` at `target`.
    pub fn record_outbound_transit(&mut self, peer: NodeId, target: SocketAddr, payload_len: u64) {
        let target = canonical_sockaddr(target);
        let Some(group) = self.peers.get_mut(&peer) else {
            return;
        };
        if let Some(ep) = group.endpoints.iter_mut().find(|ep| ep.addr == target) {
            ep.bytes = ep.bytes.saturating_add(payload_len);
            ep.packets = ep.packets.saturating_add(1);
        }
    }

    /// Accepts a verified inbound `LINK_AUTH` and returns a signed `LINK_AUTH_OK` reply.
    pub fn accept_inbound_auth(
        &mut self,
        source: SocketAddr,
        observed: EndpointAddr,
        auth: &LinkAuth,
        signer: &Ed25519KeyPair,
    ) -> Option<Vec<u8>> {
        let source = canonical_sockaddr(source);
        if auth.dst_relay != self.local || auth.src_relay == self.local {
            return None;
        }
        let group = self.peers.get_mut(&auth.src_relay)?;
        let signing_input =
            link_auth_signing_input(&auth.cookie, auth.src_relay, auth.dst_relay, auth.nonce);
        UnparsedPublicKey::new(&ED25519, auth.src_relay.as_bytes())
            .verify(&signing_input, &auth.signature)
            .ok()?;

        if let Some(ep) = group.endpoints.iter_mut().find(|ep| ep.addr == source) {
            ep.inbound_authenticated = true;
        } else {
            let inbound_count = group.endpoints.iter().filter(|ep| !ep.configured).count();
            if inbound_count >= MAX_NEIGHBOR_LINK_ADDRS {
                return None;
            }
            let mut ep = EndpointLink::new(source, false, usize::MAX);
            ep.inbound_authenticated = true;
            group.endpoints.push(ep);
            group.sort_endpoints();
        }
        self.by_addr.insert(source, auth.src_relay);

        let reply_input =
            link_auth_ok_signing_input(auth.nonce, auth.src_relay, self.local, observed);
        let mut signature = [0u8; 64];
        signature.copy_from_slice(signer.sign(&reply_input).as_ref());
        RelayLinkMessage::AuthOk(LinkAuthOk {
            nonce: auth.nonce,
            observed_addr: observed,
            signature,
        })
        .encode()
        .ok()
    }

    /// Handles an inbound `LINK_CHALLENGE` for an outstanding dial and returns `LINK_AUTH`.
    pub fn handle_challenge(
        &mut self,
        source: SocketAddr,
        nonce: Nonce,
        cookie: [u8; 16],
        signer: &Ed25519KeyPair,
    ) -> Option<Vec<u8>> {
        let source = canonical_sockaddr(source);
        let auth_nonce = self.fresh_nonce()?;
        let &peer = self.by_addr.get(&source)?;
        let group = self.peers.get_mut(&peer)?;
        let ep = group.endpoints.iter_mut().find(|ep| ep.addr == source)?;
        match ep.outbound {
            OutboundPhase::HelloSent {
                nonce: expected, ..
            } if expected == nonce => {}
            _ => return None,
        }
        let input = link_auth_signing_input(&cookie, self.local, peer, auth_nonce);
        let mut signature = [0u8; 64];
        signature.copy_from_slice(signer.sign(&input).as_ref());
        let encoded = RelayLinkMessage::Auth(LinkAuth {
            nonce: auth_nonce,
            src_relay: self.local,
            dst_relay: peer,
            cookie,
            signature,
        })
        .encode()
        .ok()?;
        ep.outbound = OutboundPhase::AuthSent {
            nonce: auth_nonce,
            sent_wall: Instant::now(),
        };
        Some(encoded)
    }

    /// Handles an inbound `LINK_AUTH_OK`, promoting the link and starting its MTU probe.
    pub fn handle_auth_ok(
        &mut self,
        source: SocketAddr,
        ok: &LinkAuthOk,
        now_ms: u64,
    ) -> Option<Vec<u8>> {
        let source = canonical_sockaddr(source);
        let now_us = self.now_us();
        let &peer = self.by_addr.get(&source)?;
        let group = self.peers.get_mut(&peer)?;
        let ep = group.endpoints.iter_mut().find(|ep| ep.addr == source)?;
        match ep.outbound {
            OutboundPhase::AuthSent {
                nonce: expected, ..
            } if expected == ok.nonce => {}
            _ => return None,
        }
        let input = link_auth_ok_signing_input(ok.nonce, self.local, peer, ok.observed_addr);
        UnparsedPublicKey::new(&ED25519, peer.as_bytes())
            .verify(&input, &ok.signature)
            .ok()?;

        let was_healthy = ep.is_healthy();
        ep.outbound = OutboundPhase::Authenticated;
        ep.consecutive_misses = 0;
        let reply = if matches!(ep.mtu, MtuState::Unverified | MtuState::Insufficient { .. }) {
            ep.start_mtu_probe(now_ms, now_us)
        } else {
            None
        };
        if ep.is_healthy() != was_healthy {
            self.refresh_health_snapshot();
        }
        reply
    }

    /// Verifies that `source` is an authenticated link and answers `LINK_PROBE` with equal length.
    pub fn handle_probe(&self, source: SocketAddr, probe: &LinkProbe) -> Option<Vec<u8>> {
        let _peer = self.authenticated_peer(source)?;
        let ack = LinkProbeAck::reply_to(probe, self.now_us());
        RelayLinkMessage::ProbeAck(ack).encode().ok()
    }

    /// Processes a matching `LINK_PROBE_ACK`, recording RTT and promoting verified MTU paths.
    pub fn handle_probe_ack(&mut self, source: SocketAddr, ack: &LinkProbeAck) {
        let source = canonical_sockaddr(source);
        let Some(&peer) = self.by_addr.get(&source) else {
            return;
        };
        let Some(group) = self.peers.get_mut(&peer) else {
            return;
        };
        let Some(ep) = group.endpoints.iter_mut().find(|ep| ep.addr == source) else {
            return;
        };
        let Some(pending) = ep.pending_probe else {
            return;
        };
        if pending.seq != ack.seq || pending.sent_at_us != ack.echoed_sent_at_us {
            return;
        }
        if ack.total_len != pending.expected_len {
            return;
        }
        let rtt_us = pending
            .sent_instant
            .elapsed()
            .as_micros()
            .min(u128::from(u64::MAX)) as u64;
        let was_healthy = ep.is_healthy();
        ep.pending_probe = None;
        ep.probes_sent = ep.probes_sent.saturating_add(1);
        ep.consecutive_misses = 0;
        ep.record_rtt(rtt_us);
        if pending.is_mtu {
            ep.mtu = MtuState::Verified;
        }
        if ep.is_healthy() != was_healthy {
            self.refresh_health_snapshot();
        }
    }

    /// Advances all outbound handshakes, MTU verifications, and 1/s probe timers.
    pub fn poll_outbound(
        &mut self,
        now_ms: u64,
        mtu_insufficient_drops: &AtomicU64,
    ) -> Vec<OutboundLinkDatagram> {
        let now_us = self.now_us();
        let mut out = Vec::new();
        let mut health_changed = false;
        let rng = &self.rng;
        for (&peer, group) in &mut self.peers {
            for ep in &mut group.endpoints {
                if !ep.configured {
                    continue;
                }
                let was_healthy = ep.is_healthy();
                if let Some(msg) = advance_endpoint(
                    self.local,
                    peer,
                    ep,
                    now_ms,
                    now_us,
                    rng,
                    mtu_insufficient_drops,
                ) {
                    out.push(OutboundLinkDatagram {
                        to: ep.addr,
                        bytes: msg,
                    });
                }
                if ep.is_healthy() != was_healthy {
                    health_changed = true;
                }
            }
        }
        if health_changed {
            self.refresh_health_snapshot();
        }
        out
    }

    /// Exports one sorted `RelayLinkStats` entry per neighbor in the active table.
    pub fn stats_rows(&self, active: Option<&RoutingTable>) -> Vec<RelayLinkStats> {
        let Some(table) = active else {
            return Vec::new();
        };
        let mut rows = Vec::with_capacity(table.neighbors.len());
        for &peer in &table.neighbors {
            rows.push(self.peer_stats(peer));
        }
        rows.sort_by_key(|row| *row.peer.as_bytes());
        rows
    }

    fn peer_stats(&self, peer: NodeId) -> RelayLinkStats {
        let Some(group) = self.peers.get(&peer) else {
            return empty_link_stats(peer);
        };
        let mut probes_sent = 0u64;
        let mut probes_lost = 0u64;
        let mut bytes = group.inbound_bytes;
        let mut packets = group.inbound_packets;
        let mut all_rtts = Vec::new();
        let mut jitter_sum = 0u64;
        let mut jitter_count = 0u64;

        for ep in &group.endpoints {
            probes_sent = probes_sent.saturating_add(ep.probes_sent);
            probes_lost = probes_lost.saturating_add(ep.probes_lost);
            bytes = bytes.saturating_add(ep.bytes);
            packets = packets.saturating_add(ep.packets);
            if !ep.rtts_us.is_empty() {
                all_rtts.extend(ep.rtts_us.iter().copied());
                let slice: Vec<u64> = ep.rtts_us.iter().copied().collect();
                for pair in slice.windows(2) {
                    jitter_sum = jitter_sum.saturating_add(pair[0].abs_diff(pair[1]));
                    jitter_count = jitter_count.saturating_add(1);
                }
            }
        }
        if probes_sent <= probes_lost || all_rtts.is_empty() {
            let balanced_lost = probes_lost.min(probes_sent);
            let balanced_sent = if all_rtts.is_empty() {
                balanced_lost
            } else {
                probes_sent
            };
            return RelayLinkStats {
                peer,
                rtt_p50_us: None,
                rtt_p95_us: None,
                jitter_us: None,
                probes_sent: balanced_sent,
                probes_lost: balanced_lost,
                bytes,
                packets,
            };
        }
        all_rtts.sort_unstable();
        let n = all_rtts.len();
        let p50_idx = (50 * n).div_ceil(100).saturating_sub(1);
        let p95_idx = (95 * n).div_ceil(100).saturating_sub(1);
        RelayLinkStats {
            peer,
            rtt_p50_us: Some(all_rtts[p50_idx]),
            rtt_p95_us: Some(all_rtts[p95_idx]),
            jitter_us: (jitter_count > 0).then(|| jitter_sum / jitter_count),
            probes_sent,
            probes_lost,
            bytes,
            packets,
        }
    }

    fn fresh_nonce(&self) -> Option<Nonce> {
        let mut nonce = [0u8; 16];
        self.rng.fill(&mut nonce).ok()?;
        Some(nonce)
    }
}

fn empty_link_stats(peer: NodeId) -> RelayLinkStats {
    RelayLinkStats {
        peer,
        rtt_p50_us: None,
        rtt_p95_us: None,
        jitter_us: None,
        probes_sent: 0,
        probes_lost: 0,
        bytes: 0,
        packets: 0,
    }
}

fn advance_endpoint(
    local: NodeId,
    peer: NodeId,
    ep: &mut EndpointLink,
    now_ms: u64,
    now_us: u64,
    rng: &SystemRandom,
    mtu_insufficient_drops: &AtomicU64,
) -> Option<Vec<u8>> {
    match ep.outbound {
        OutboundPhase::InboundOnly => None,
        OutboundPhase::Idle { next_attempt_ms } if now_ms >= next_attempt_ms => {
            send_link_hello(local, peer, ep, rng)
        }
        OutboundPhase::Idle { .. } => None,
        OutboundPhase::HelloSent { sent_wall, .. } | OutboundPhase::AuthSent { sent_wall, .. } => {
            if sent_wall.elapsed().as_millis() >= u128::from(HANDSHAKE_RETRY_MS) {
                send_link_hello(local, peer, ep, rng)
            } else {
                None
            }
        }
        OutboundPhase::Authenticated => {
            advance_authenticated_endpoint(ep, now_ms, now_us, mtu_insufficient_drops)
        }
    }
}

fn send_link_hello(
    local: NodeId,
    peer: NodeId,
    ep: &mut EndpointLink,
    rng: &SystemRandom,
) -> Option<Vec<u8>> {
    let mut nonce = [0u8; 16];
    rng.fill(&mut nonce).ok()?;
    let encoded = RelayLinkMessage::Hello(latchet_proto::relay::LinkHello {
        nonce,
        src_relay: local,
        dst_relay: peer,
    })
    .encode()
    .ok()?;
    ep.outbound = OutboundPhase::HelloSent {
        nonce,
        sent_wall: Instant::now(),
    };
    Some(encoded)
}

fn advance_authenticated_endpoint(
    ep: &mut EndpointLink,
    now_ms: u64,
    now_us: u64,
    mtu_insufficient_drops: &AtomicU64,
) -> Option<Vec<u8>> {
    match ep.mtu {
        MtuState::Unverified => return ep.start_mtu_probe(now_ms, now_us),
        MtuState::Pending {
            started_ms,
            last_sent_ms,
        } => {
            if now_ms.saturating_sub(started_ms) >= MTU_PROBE_TIMEOUT_MS {
                ep.pending_probe = None;
                ep.probes_sent = ep.probes_sent.saturating_add(1);
                ep.probes_lost = ep.probes_lost.saturating_add(1);
                ep.mtu = MtuState::Insufficient { since_ms: now_ms };
                mtu_insufficient_drops.fetch_add(1, Ordering::Relaxed);
                return None;
            }
            if now_ms.saturating_sub(last_sent_ms) >= MTU_PROBE_RETRY_MS {
                let seq = ep.next_seq;
                ep.next_seq = ep.next_seq.saturating_add(1);
                let bytes = RelayLinkMessage::Probe(LinkProbe::mtu(seq, now_us))
                    .encode()
                    .ok()?;
                ep.mtu = MtuState::Pending {
                    started_ms,
                    last_sent_ms: now_ms,
                };
                ep.pending_probe = Some(PendingProbe {
                    seq,
                    sent_at_us: now_us,
                    sent_ms: now_ms,
                    sent_instant: Instant::now(),
                    is_mtu: true,
                    expected_len: LINK_MTU_PROBE_LEN,
                });
                ep.last_probe_sent_ms = now_ms;
                return Some(bytes);
            }
            return None;
        }
        MtuState::Insufficient { since_ms } => {
            // A loss burst looks the same as a small MTU, and a peer that
            // restarted needs a new handshake before it answers at all.
            if now_ms.saturating_sub(since_ms) >= MTU_RECHECK_MS {
                ep.outbound = OutboundPhase::Idle {
                    next_attempt_ms: now_ms,
                };
                ep.mtu = MtuState::Unverified;
            }
            return None;
        }
        MtuState::Verified => {}
    }

    if let Some(pending) = ep.pending_probe {
        if !pending.is_mtu && now_ms.saturating_sub(pending.sent_ms) >= PROBE_TIMEOUT_MS {
            ep.pending_probe = None;
            ep.probes_sent = ep.probes_sent.saturating_add(1);
            ep.probes_lost = ep.probes_lost.saturating_add(1);
            ep.consecutive_misses = ep.consecutive_misses.saturating_add(1);
            if ep.consecutive_misses >= LINK_PROBE_TIMEOUT_COUNT {
                // Trigger fresh re-handshake after sustained blackout so restarted peers
                // re-establish authentication automatically while keeping loss stats.
                ep.outbound = OutboundPhase::Idle {
                    next_attempt_ms: now_ms,
                };
                ep.mtu = MtuState::Unverified;
                return None;
            }
        }
    }
    if ep.pending_probe.is_none()
        && now_ms.saturating_sub(ep.last_probe_sent_ms) >= PROBE_INTERVAL_MS
    {
        let seq = ep.next_seq;
        ep.next_seq = ep.next_seq.saturating_add(1);
        let probe = LinkProbe::new(seq, now_us);
        let bytes = RelayLinkMessage::Probe(probe).encode().ok()?;
        ep.pending_probe = Some(PendingProbe {
            seq,
            sent_at_us: now_us,
            sent_ms: now_ms,
            sent_instant: Instant::now(),
            is_mtu: false,
            expected_len: probe.total_len,
        });
        ep.last_probe_sent_ms = now_ms;
        return Some(bytes);
    }
    None
}

pub use latchet_relay_core::canonical_sockaddr;

fn canonical_addr_key(addr: SocketAddr) -> ([u8; 16], u16) {
    match addr.ip() {
        std::net::IpAddr::V4(ip) => {
            let mut bytes = [0u8; 16];
            bytes[..4].copy_from_slice(&ip.octets());
            (bytes, addr.port())
        }
        std::net::IpAddr::V6(ip) => (ip.octets(), addr.port()),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::auth::Authenticator;
    use latchet_proto::routing_table::NeighborLink;
    use ring::signature::KeyPair;
    use std::net::{Ipv4Addr, Ipv6Addr};

    fn kp(seed: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).expect("keypair")
    }

    fn nid(kp: &Ed25519KeyPair) -> NodeId {
        NodeId::from_bytes(kp.public_key().as_ref().try_into().expect("32 bytes"))
    }

    #[test]
    fn link_handshake_mtu_and_probe_failover_work_end_to_end() {
        let local_kp = kp(0x11);
        let peer_kp = kp(0x12);
        let server_kp = kp(0x13);
        let local = nid(&local_kp);
        let peer = nid(&peer_kp);
        let peer_v4: SocketAddr = SocketAddr::from((Ipv4Addr::LOCALHOST, 41001));
        let peer_v6: SocketAddr = SocketAddr::from((Ipv6Addr::LOCALHOST, 41002));
        let peer_v4_ep = EndpointAddr::from_socket_addr(peer_v4).unwrap();
        let peer_v6_ep = EndpointAddr::from_socket_addr(peer_v6).unwrap();

        let mut table = RoutingTable::new(local, 1, 9_999_999, vec![peer]);
        // Put IPv6 first in config to prove IPv4 preference still selects the v4 link.
        table.neighbor_links = vec![NeighborLink {
            peer,
            addrs: vec![peer_v6_ep, peer_v4_ep],
        }];

        let mut links_a = LinkTable::new(local);
        links_a.sync_with_table(Some(&table));
        assert!(!links_a.health_snapshot().is_healthy(peer, None));

        let mut links_b = LinkTable::new(peer);
        let mut peer_table = RoutingTable::new(peer, 1, 9_999_999, vec![local]);
        peer_table.neighbor_links = vec![NeighborLink {
            peer: local,
            addrs: vec![EndpointAddr::new(Ipv4Addr::LOCALHOST, 41000)],
        }];
        links_b.sync_with_table(Some(&peer_table));

        let auth_b = Authenticator::new(vec![nid(&server_kp)], peer).unwrap();
        let drops = AtomicU64::new(0);
        let outgoing = links_a.poll_outbound(0, &drops);
        assert_eq!(outgoing.len(), 2);

        for pkt in outgoing {
            let RelayLinkMessage::Hello(hello) = RelayLinkMessage::decode(&pkt.bytes).unwrap()
            else {
                panic!("expected LINK_HELLO");
            };
            let source_a = SocketAddr::from((Ipv4Addr::LOCALHOST, 41000));
            let challenge = auth_b.link_challenge(
                EndpointAddr::from_socket_addr(source_a).unwrap(),
                &hello,
                100,
            );
            let link_auth_bytes = links_a
                .handle_challenge(pkt.to, challenge.nonce, challenge.cookie, &local_kp)
                .expect("LINK_AUTH");
            assert!(link_auth_bytes.len() >= 161);
            let RelayLinkMessage::Auth(link_auth) =
                RelayLinkMessage::decode(&link_auth_bytes).unwrap()
            else {
                panic!("expected LINK_AUTH");
            };
            assert!(auth_b.link_cookie_proven(
                EndpointAddr::from_socket_addr(source_a).unwrap(),
                &link_auth,
                100
            ));
            let ok_bytes = links_b
                .accept_inbound_auth(
                    source_a,
                    EndpointAddr::from_socket_addr(source_a).unwrap(),
                    &link_auth,
                    &peer_kp,
                )
                .expect("LINK_AUTH_OK");
            assert!(ok_bytes.len() <= link_auth_bytes.len());
            let RelayLinkMessage::AuthOk(ok) = RelayLinkMessage::decode(&ok_bytes).unwrap() else {
                panic!("expected LINK_AUTH_OK");
            };
            let mtu_probe_bytes = links_a
                .handle_auth_ok(pkt.to, &ok, 20)
                .expect("immediate MTU probe");
            assert_eq!(mtu_probe_bytes.len(), LINK_MTU_PROBE_LEN);
            let RelayLinkMessage::Probe(mtu_probe) =
                RelayLinkMessage::decode(&mtu_probe_bytes).unwrap()
            else {
                panic!("expected MTU probe");
            };
            // Simulate IPv6 path answering MTU probe cleanly and IPv4 path dropping oversized MTU probes.
            if pkt.to == peer_v6 {
                let ack_bytes = links_b.handle_probe(source_a, &mtu_probe).expect("MTU ack");
                assert_eq!(ack_bytes.len(), mtu_probe_bytes.len());
                let RelayLinkMessage::ProbeAck(ack) = RelayLinkMessage::decode(&ack_bytes).unwrap()
                else {
                    panic!("expected MTU ack");
                };
                links_a.handle_probe_ack(pkt.to, &ack);
            }
        }

        // Force MTU timeout on v4 endpoint while v6 is healthy.
        let _ = links_a.poll_outbound(2_000, &drops);
        assert_eq!(drops.load(Ordering::Relaxed), 1);
        let snap = links_a.health_snapshot();
        assert!(!snap.is_healthy(peer, Some(peer_v4_ep)));
        assert!(snap.is_healthy(peer, Some(peer_v6_ep)));
        assert_eq!(snap.select_addr(peer, None), Some(peer_v6));

        // The failed check is not final: the link is set up again later.
        let _ = links_a.poll_outbound(62_000, &drops);
        let retried = links_a.poll_outbound(62_001, &drops);
        assert!(retried.iter().any(|pkt| pkt.to == peer_v4
            && matches!(
                RelayLinkMessage::decode(&pkt.bytes),
                Ok(RelayLinkMessage::Hello(_))
            )));
    }

    fn assert_snapshot_matches_fresh_scan(
        links: &LinkTable,
        peers: &[(NodeId, Vec<EndpointAddr>)],
    ) {
        let cached = links.health_snapshot();
        let fresh = links.build_health_snapshot();
        for (peer, addrs) in peers {
            assert_eq!(
                cached.is_healthy(*peer, None),
                fresh.is_healthy(*peer, None)
            );
            assert_eq!(
                cached.select_addr(*peer, None),
                fresh.select_addr(*peer, None)
            );
            for &ep in addrs {
                assert_eq!(
                    cached.is_healthy(*peer, Some(ep)),
                    fresh.is_healthy(*peer, Some(ep))
                );
                assert_eq!(
                    cached.select_addr(*peer, Some(ep)),
                    fresh.select_addr(*peer, Some(ep))
                );
            }
        }
    }

    #[test]
    fn health_snapshot_reuses_arc_on_steady_state_and_rebuilds_on_transitions() {
        let local_kp = kp(0x21);
        let peer_kp = kp(0x22);
        let server_kp = kp(0x23);
        let local = nid(&local_kp);
        let peer = nid(&peer_kp);
        let peer_v4_a = SocketAddr::from((Ipv4Addr::LOCALHOST, 42001));
        let peer_v4_b = SocketAddr::from((Ipv4Addr::LOCALHOST, 42002));
        let peer_v4_a_ep = EndpointAddr::from_socket_addr(peer_v4_a).unwrap();
        let peer_v4_b_ep = EndpointAddr::from_socket_addr(peer_v4_b).unwrap();
        let local_src = SocketAddr::from((Ipv4Addr::LOCALHOST, 42000));
        let local_src_ep = EndpointAddr::from_socket_addr(local_src).unwrap();
        let tracked = vec![(peer, vec![peer_v4_a_ep, peer_v4_b_ep])];

        let mut links_a = LinkTable::new(local);
        let empty_1 = links_a.health_snapshot();
        let empty_2 = links_a.health_snapshot();
        assert!(Arc::ptr_eq(&empty_1, &empty_2));
        assert_snapshot_matches_fresh_scan(&links_a, &tracked);

        let mut table = RoutingTable::new(local, 1, 9_999_999, vec![peer]);
        table.neighbor_links = vec![NeighborLink {
            peer,
            addrs: vec![peer_v4_a_ep, peer_v4_b_ep],
        }];
        links_a.sync_with_table(Some(&table));
        let after_sync = links_a.health_snapshot();
        assert!(!Arc::ptr_eq(&empty_1, &after_sync));
        assert!(Arc::ptr_eq(&after_sync, &links_a.health_snapshot()));
        assert_snapshot_matches_fresh_scan(&links_a, &tracked);

        let mut links_b = LinkTable::new(peer);
        let mut peer_table = RoutingTable::new(peer, 1, 9_999_999, vec![local]);
        peer_table.neighbor_links = vec![NeighborLink {
            peer: local,
            addrs: vec![local_src_ep],
        }];
        links_b.sync_with_table(Some(&peer_table));
        let auth_b = Authenticator::new(vec![nid(&server_kp)], peer).unwrap();
        let drops = AtomicU64::new(0);

        // Starting handshakes does not change health, so cached Arc is reused.
        let outgoing = links_a.poll_outbound(0, &drops);
        assert_eq!(outgoing.len(), 2);
        assert!(Arc::ptr_eq(&after_sync, &links_a.health_snapshot()));

        // Complete handshake + MTU probe on both addresses.
        let mut prev = after_sync;
        for pkt in outgoing {
            let RelayLinkMessage::Hello(hello) = RelayLinkMessage::decode(&pkt.bytes).unwrap()
            else {
                panic!("expected LINK_HELLO");
            };
            let challenge = auth_b.link_challenge(local_src_ep, &hello, 100);
            let auth_bytes = links_a
                .handle_challenge(pkt.to, challenge.nonce, challenge.cookie, &local_kp)
                .unwrap();
            let RelayLinkMessage::Auth(auth) = RelayLinkMessage::decode(&auth_bytes).unwrap()
            else {
                panic!("expected LINK_AUTH");
            };
            let ok_bytes = links_b
                .accept_inbound_auth(local_src, local_src_ep, &auth, &peer_kp)
                .unwrap();
            let RelayLinkMessage::AuthOk(ok) = RelayLinkMessage::decode(&ok_bytes).unwrap() else {
                panic!("expected LINK_AUTH_OK");
            };

            // MTU is still Unverified during handle_auth_ok, so health remains false (Arc reused).
            let mtu_bytes = links_a.handle_auth_ok(pkt.to, &ok, 20).unwrap();
            assert!(Arc::ptr_eq(&prev, &links_a.health_snapshot()));

            let RelayLinkMessage::Probe(mtu_probe) = RelayLinkMessage::decode(&mtu_bytes).unwrap()
            else {
                panic!("expected MTU probe");
            };
            let ack_bytes = links_b.handle_probe(local_src, &mtu_probe).unwrap();
            let RelayLinkMessage::ProbeAck(ack) = RelayLinkMessage::decode(&ack_bytes).unwrap()
            else {
                panic!("expected MTU ack");
            };

            // handle_probe_ack verifies MTU -> transitions to healthy -> new Arc.
            links_a.handle_probe_ack(pkt.to, &ack);
            let next = links_a.health_snapshot();
            assert!(!Arc::ptr_eq(&prev, &next));
            assert_snapshot_matches_fresh_scan(&links_a, &tracked);
            prev = next;
        }
        assert_eq!(prev.select_addr(peer, None), Some(peer_v4_a));

        // Repeated steady-state health_snapshot and traffic counter updates reuse the same Arc.
        assert!(Arc::ptr_eq(&prev, &links_a.health_snapshot()));
        links_a.record_inbound_transit(peer, peer_v4_a, 1200);
        links_a.record_outbound_transit(peer, peer_v4_a, 1200);
        assert!(Arc::ptr_eq(&prev, &links_a.health_snapshot()));

        // Routine 1/s probe send and ack on healthy endpoints reuse the same Arc.
        let probes = links_a.poll_outbound(1_100, &drops);
        assert_eq!(probes.len(), 2);
        assert!(Arc::ptr_eq(&prev, &links_a.health_snapshot()));
        for pkt in probes {
            let RelayLinkMessage::Probe(probe) = RelayLinkMessage::decode(&pkt.bytes).unwrap()
            else {
                panic!("expected routine probe");
            };
            let ack_bytes = links_b.handle_probe(local_src, &probe).unwrap();
            let RelayLinkMessage::ProbeAck(ack) = RelayLinkMessage::decode(&ack_bytes).unwrap()
            else {
                panic!("expected routine probe ack");
            };
            links_a.handle_probe_ack(pkt.to, &ack);
        }
        assert!(Arc::ptr_eq(&prev, &links_a.health_snapshot()));

        // Reordering priority via sync_with_table rebuilds the snapshot and updates select_addr.
        let mut reordered = RoutingTable::new(local, 2, 9_999_999, vec![peer]);
        reordered.neighbor_links = vec![NeighborLink {
            peer,
            addrs: vec![peer_v4_b_ep, peer_v4_a_ep],
        }];
        links_a.sync_with_table(Some(&reordered));
        let after_reorder = links_a.health_snapshot();
        assert!(!Arc::ptr_eq(&prev, &after_reorder));
        assert_eq!(after_reorder.select_addr(peer, None), Some(peer_v4_b));
        assert_snapshot_matches_fresh_scan(&links_a, &tracked);
        prev = after_reorder;

        // Force LINK_PROBE_TIMEOUT_COUNT consecutive missed probes on peer_v4_b via poll_outbound
        // while keeping peer_v4_a alive.
        let mut t = 2_200u64;
        let ack_a = |links_a: &mut LinkTable, sent: Vec<OutboundLinkDatagram>| {
            for pkt in sent {
                if pkt.to == peer_v4_a {
                    let RelayLinkMessage::Probe(probe) =
                        RelayLinkMessage::decode(&pkt.bytes).unwrap()
                    else {
                        panic!("expected probe");
                    };
                    let ack_bytes = links_b.handle_probe(local_src, &probe).unwrap();
                    let RelayLinkMessage::ProbeAck(ack) =
                        RelayLinkMessage::decode(&ack_bytes).unwrap()
                    else {
                        panic!("expected probe ack");
                    };
                    links_a.handle_probe_ack(pkt.to, &ack);
                }
            }
        };
        let initial_probes = links_a.poll_outbound(t, &drops);
        assert_eq!(initial_probes.len(), 2);
        ack_a(&mut links_a, initial_probes);
        assert!(Arc::ptr_eq(&prev, &links_a.health_snapshot()));

        for miss in 0..LINK_PROBE_TIMEOUT_COUNT {
            t += PROBE_TIMEOUT_MS;
            let sent = links_a.poll_outbound(t, &drops);
            ack_a(&mut links_a, sent);
            if miss + 1 < LINK_PROBE_TIMEOUT_COUNT {
                // Below threshold: still healthy, Arc unchanged.
                assert!(Arc::ptr_eq(&prev, &links_a.health_snapshot()));
            }
        }
        let after_timeout = links_a.health_snapshot();
        assert!(!Arc::ptr_eq(&prev, &after_timeout));
        assert!(!after_timeout.is_healthy(peer, Some(peer_v4_b_ep)));
        assert!(after_timeout.is_healthy(peer, Some(peer_v4_a_ep)));
        assert_eq!(after_timeout.select_addr(peer, None), Some(peer_v4_a));
        assert_snapshot_matches_fresh_scan(&links_a, &tracked);

        // Verify handle_auth_ok rebuilds when transitioning an endpoint with Verified MTU to healthy.
        {
            let ep = links_a
                .peers
                .get_mut(&peer)
                .unwrap()
                .endpoints
                .iter_mut()
                .find(|ep| ep.addr == peer_v4_b)
                .unwrap();
            ep.mtu = MtuState::Verified;
            ep.outbound = OutboundPhase::AuthSent {
                nonce: [0x5A; 16],
                sent_wall: Instant::now(),
            };
        }
        let input = link_auth_ok_signing_input([0x5A; 16], local, peer, local_src_ep);
        let mut sig = [0u8; 64];
        sig.copy_from_slice(peer_kp.sign(&input).as_ref());
        let ok = LinkAuthOk {
            nonce: [0x5A; 16],
            observed_addr: local_src_ep,
            signature: sig,
        };
        assert!(links_a.handle_auth_ok(peer_v4_b, &ok, t).is_none());
        let after_reauth = links_a.health_snapshot();
        assert!(!Arc::ptr_eq(&after_timeout, &after_reauth));
        assert!(after_reauth.is_healthy(peer, Some(peer_v4_b_ep)));
        assert_snapshot_matches_fresh_scan(&links_a, &tracked);

        // Clearing via sync_with_table(None) produces a new empty snapshot.
        links_a.sync_with_table(None);
        let after_clear = links_a.health_snapshot();
        assert!(!Arc::ptr_eq(&after_reauth, &after_clear));
        assert!(!after_clear.is_healthy(peer, None));
        assert_snapshot_matches_fresh_scan(&links_a, &tracked);
    }
}
