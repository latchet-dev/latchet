// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! Signed routing table management, 120-second transit grace handover,
//! and multihop forwarding data plane (`0x2B MULTIHOP_SEND`, `0x2C TRANSIT`).

use std::collections::HashMap;
use std::io::{self, Read as _};
use std::net::SocketAddr;
use std::path::PathBuf;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use latchet_proto::identity::NodeId;
use latchet_proto::ip::EndpointAddr;
use latchet_proto::limits::MAX_TRANSIT_RULES;
use latchet_proto::relay::{
    multihop_eligible, relay_network_id, relay_wire_id, MultihopDrop, MultihopMessage, RelayWireId,
    MAX_REMAINING_RELAY_HOPS, RELAY_LINK_AUTH, RELAY_LINK_AUTH_OK, RELAY_LINK_CHALLENGE,
    RELAY_LINK_HELLO, RELAY_LINK_PROBE, RELAY_LINK_PROBE_ACK, RELAY_MULTIHOP_SEND, RELAY_RECV,
    RELAY_TRANSIT,
};
use latchet_proto::relay_stats::{
    MultihopDropStats, MultihopStats, RelayPairStats, RelayServiceClass, RelayStatsSnapshot,
    RELAY_STATS_VERSION,
};
use latchet_proto::routing_table::{
    ForwardFlowQuery, ForwardReject, IndexedRoutingTable, RoutingTable, TransitForwardStep,
    TransitRule, MAX_ROUTING_TABLE_FILE,
};

use crate::link::LinkHealthSnapshot;
use crate::server::{close_outbound, stopped, MultihopDrops, Next, RelayInner, State};
use crate::session::{Frame, Outbound, SourceAddr, Transport};

#[derive(Debug, Clone, Copy)]
struct GraceTransitEntry {
    rule: TransitRule,
    expires_at_unix: u64,
}

/// Active signed routing table and 120-second transit label grace store.
#[derive(Debug, Default)]
pub struct TableStore {
    active: Option<Arc<IndexedRoutingTable>>,
    grace_transit: HashMap<u32, GraceTransitEntry>,
}

impl TableStore {
    /// Returns a cheap `Arc` clone of the active indexed table if it has not expired.
    pub fn active_unexpired(&self, now_unix: u64) -> Option<Arc<IndexedRoutingTable>> {
        self.active
            .as_ref()
            .filter(|table| !table.is_expired(now_unix))
            .cloned()
    }

    /// Expires the active table (and clears transit grace) once `exp` is reached.
    ///
    /// Returns `true` if an active table just expired so callers can prune links.
    pub fn expire_if_needed(&mut self, now_unix: u64, expirations: &AtomicU64) -> bool {
        self.grace_transit
            .retain(|_, entry| entry.expires_at_unix > now_unix);
        if self
            .active
            .as_ref()
            .is_some_and(|table| table.is_expired(now_unix))
        {
            self.active = None;
            self.grace_transit.clear();
            expirations.fetch_add(1, Ordering::Relaxed);
            return true;
        }
        false
    }

    /// Installs a verified higher-version table, preserving removed transit tags for grace.
    ///
    /// Returns `Some(active_arc)` if `table` replaced an older (or empty) active table.
    pub fn install(
        &mut self,
        table: RoutingTable,
        now_unix: u64,
    ) -> Option<Arc<IndexedRoutingTable>> {
        if let Some(previous) = &self.active {
            if table.version <= previous.version {
                return None;
            }
        }
        let installed = Arc::new(IndexedRoutingTable::new(table));
        if let Some(previous) = &self.active {
            let deadline = previous.transit_grace_deadline(now_unix);
            self.grace_transit.retain(|tag, entry| {
                entry.expires_at_unix > now_unix && installed.find_transit_rule(*tag).is_none()
            });
            if deadline > now_unix {
                for rule in &previous.transit {
                    if installed.find_transit_rule(rule.tag).is_none()
                        && self.grace_transit.len() < MAX_TRANSIT_RULES
                    {
                        self.grace_transit.insert(
                            rule.tag,
                            GraceTransitEntry {
                                rule: *rule,
                                expires_at_unix: deadline,
                            },
                        );
                    }
                }
            }
        } else {
            self.grace_transit.clear();
        }
        self.active = Some(Arc::clone(&installed));
        Some(installed)
    }

    /// Looks up a transit forwarding rule in the active table or unexpired grace store.
    pub fn lookup_transit(
        &self,
        path_tag: u32,
        remaining_hops: u8,
        destination: RelayWireId,
        now_unix: u64,
        links: &LinkHealthSnapshot,
    ) -> Result<(NodeId, TransitForwardStep), ForwardReject> {
        let Some(table) = self.active_unexpired(now_unix) else {
            return match remaining_hops {
                0 => Err(ForwardReject::HopsExhausted),
                n if n > MAX_REMAINING_RELAY_HOPS => Err(ForwardReject::HopLimitExceeded),
                1 => Err(ForwardReject::HopsExhausted),
                _ => Err(ForwardReject::NoRoute),
            };
        };
        match table.lookup_transit_with_exit(path_tag, remaining_hops, destination, |peer, addr| {
            links.is_healthy(peer, addr)
        }) {
            Ok(resolved) => return Ok(resolved),
            Err(ForwardReject::NoRoute) => {}
            Err(reason) => return Err(reason),
        }
        if path_tag == 0 || destination == relay_wire_id(table.table().relay) {
            return Err(ForwardReject::NoRoute);
        }
        let Some(grace) = self.grace_transit.get(&path_tag) else {
            return Err(ForwardReject::NoRoute);
        };
        if grace.expires_at_unix <= now_unix || relay_wire_id(grace.rule.exit) != destination {
            return Err(ForwardReject::NoRoute);
        }
        let new_hops = remaining_hops - 1;
        if table.contains_neighbor(&grace.rule.next_hop)
            && links.is_healthy(grace.rule.next_hop, grace.rule.next_hop_addr)
            && (new_hops > 1 || relay_wire_id(grace.rule.next_hop) == destination)
        {
            return Ok((
                grace.rule.exit,
                TransitForwardStep {
                    next_hop: grace.rule.next_hop,
                    next_hop_addr: grace.rule.next_hop_addr,
                    remaining_hops: new_hops,
                    is_backup: false,
                },
            ));
        }
        if let Some(backup) = grace.rule.backup_next_hop {
            if table.contains_neighbor(&backup)
                && links.is_healthy(backup, grace.rule.backup_next_hop_addr)
                && (new_hops > 1 || relay_wire_id(backup) == destination)
            {
                return Ok((
                    grace.rule.exit,
                    TransitForwardStep {
                        next_hop: backup,
                        next_hop_addr: grace.rule.backup_next_hop_addr,
                        remaining_hops: new_hops,
                        is_backup: true,
                    },
                ));
            }
        }
        Err(ForwardReject::NoRoute)
    }
}

/// Atomic multihop drop and traffic volume counters maintained on forwarding tasks.
#[derive(Default)]
pub struct MultihopCounters {
    pub(crate) entry_bytes: AtomicU64,
    pub(crate) entry_packets: AtomicU64,
    pub(crate) transit_bytes: AtomicU64,
    pub(crate) transit_packets: AtomicU64,
    pub(crate) exit_bytes: AtomicU64,
    pub(crate) exit_packets: AtomicU64,
    pub(crate) unsupported: AtomicU64,
    pub(crate) not_offered: AtomicU64,
    pub(crate) no_route: AtomicU64,
    pub(crate) hops_exhausted: AtomicU64,
    pub(crate) hop_limit_exceeded: AtomicU64,
    pub(crate) network_mismatch: AtomicU64,
    pub(crate) mtu_insufficient: AtomicU64,
    pub(crate) pair_rate_limited: AtomicU64,
}

impl MultihopCounters {
    /// Records an unconfigured-forwarding envelope drop reason.
    pub fn record_drop(&self, reason: MultihopDrop) {
        let counter = match reason {
            MultihopDrop::Unsupported => &self.unsupported,
            MultihopDrop::HopsExhausted => &self.hops_exhausted,
            MultihopDrop::HopLimitExceeded => &self.hop_limit_exceeded,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// Records a rule/route evaluation drop reason.
    pub fn record_reject(&self, reason: ForwardReject) {
        let counter = match reason {
            ForwardReject::NotOffered => &self.not_offered,
            ForwardReject::NoRoute => &self.no_route,
            ForwardReject::HopsExhausted => &self.hops_exhausted,
            ForwardReject::HopLimitExceeded => &self.hop_limit_exceeded,
        };
        counter.fetch_add(1, Ordering::Relaxed);
    }

    /// Reads the process-local drop snapshot for public accessors.
    pub fn to_drops(&self) -> MultihopDrops {
        MultihopDrops {
            multihop_unsupported: self.unsupported.load(Ordering::Relaxed),
            multihop_not_offered: self.not_offered.load(Ordering::Relaxed),
            multihop_no_route: self.no_route.load(Ordering::Relaxed),
            hops_exhausted: self.hops_exhausted.load(Ordering::Relaxed),
            hop_limit_exceeded: self.hop_limit_exceeded.load(Ordering::Relaxed),
            network_mismatch: self.network_mismatch.load(Ordering::Relaxed),
            mtu_insufficient: self.mtu_insufficient.load(Ordering::Relaxed),
            pair_rate_limited: self.pair_rate_limited.load(Ordering::Relaxed),
        }
    }

    /// Builds the optional `multihop` section of `RelayStatsSnapshot`.
    pub fn to_stats(
        &self,
        has_routing_rules: bool,
        pairs: Vec<RelayPairStats>,
    ) -> Option<MultihopStats> {
        let stats = MultihopStats {
            entry_bytes: self.entry_bytes.load(Ordering::Relaxed),
            entry_packets: self.entry_packets.load(Ordering::Relaxed),
            transit_bytes: self.transit_bytes.load(Ordering::Relaxed),
            transit_packets: self.transit_packets.load(Ordering::Relaxed),
            exit_bytes: self.exit_bytes.load(Ordering::Relaxed),
            exit_packets: self.exit_packets.load(Ordering::Relaxed),
            drops: MultihopDropStats {
                multihop_unsupported: self.unsupported.load(Ordering::Relaxed),
                multihop_not_offered: self.not_offered.load(Ordering::Relaxed),
                multihop_no_route: self.no_route.load(Ordering::Relaxed),
                hops_exhausted: self.hops_exhausted.load(Ordering::Relaxed),
                hop_limit_exceeded: self.hop_limit_exceeded.load(Ordering::Relaxed),
                network_mismatch: self.network_mismatch.load(Ordering::Relaxed),
                mtu_insufficient: self.mtu_insufficient.load(Ordering::Relaxed),
                pair_rate_limited: self.pair_rate_limited.load(Ordering::Relaxed),
            },
            pairs,
        };
        let empty_counters = stats.entry_bytes == 0
            && stats.entry_packets == 0
            && stats.transit_bytes == 0
            && stats.transit_packets == 0
            && stats.exit_bytes == 0
            && stats.exit_packets == 0
            && stats.drops == MultihopDropStats::default()
            && stats.pairs.is_empty();
        if empty_counters && !has_routing_rules {
            None
        } else {
            Some(stats)
        }
    }
}

/// Outcome of handling one `0x2B` or `0x2C` envelope on the forwarding path.
pub enum MultihopAction {
    Nothing,
    Handled {
        inbound_link: Option<(NodeId, u64)>,
    },
    ForwardOwned {
        to: SocketAddr,
        datagram: Vec<u8>,
        next_hop: NodeId,
        payload_len: u64,
    },
    ForwardSlice {
        to: SocketAddr,
        start: usize,
        end: usize,
        outbound_link: Option<(NodeId, u64)>,
        inbound_link: Option<(NodeId, u64)>,
    },
}

/// Handles `0x2B MULTIHOP_SEND` from an authenticated UDP or TLS fallback session.
#[allow(clippy::too_many_arguments)]
pub(crate) fn handle_multihop_send(
    forwarding_enabled: bool,
    local: NodeId,
    wire_id: RelayWireId,
    expiry_ms: u64,
    active_table: Option<&IndexedRoutingTable>,
    links: &LinkHealthSnapshot,
    counters: &MultihopCounters,
    state: &mut State,
    key: SourceAddr,
    buffer: &[u8],
    now_ms: u64,
    unix_secs: u64,
) -> MultihopAction {
    if let Some(expired) = state
        .sessions
        .remove_expired(&key, now_ms, expiry_ms, unix_secs)
    {
        close_outbound(&expired);
    }
    let Some(session) = state.sessions.get_mut(&key) else {
        return MultihopAction::Nothing;
    };
    session.touch(now_ms);
    if !session.rates_mut().allow_packet(now_ms, 0) {
        return MultihopAction::Nothing;
    }
    let Ok(MultihopMessage::Send {
        destination,
        dst,
        payload,
    }) = MultihopMessage::decode(buffer)
    else {
        return MultihopAction::Nothing;
    };
    if !forwarding_enabled {
        if destination != wire_id {
            counters.unsupported.fetch_add(1, Ordering::Relaxed);
        }
        return MultihopAction::Nothing;
    }
    let Some(table) = active_table else {
        counters.no_route.fetch_add(1, Ordering::Relaxed);
        return MultihopAction::Nothing;
    };
    let payload_len = payload.len() as u64;
    let (sender_node, sender_net, (mh_allowed, cp)) = {
        let Some(session) = state.sessions.get_mut(&key) else {
            return MultihopAction::Nothing;
        };
        if !session.rates_mut().allow_bytes(now_ms, payload_len) {
            return MultihopAction::Nothing;
        }
        (session.node(), session.net(), session.multihop())
    };
    if !mh_allowed {
        counters.not_offered.fetch_add(1, Ordering::Relaxed);
        return MultihopAction::Nothing;
    }

    let sender_network = relay_network_id(sender_net);
    let query = ForwardFlowQuery {
        exit: destination,
        cp: cp.unwrap_or(0),
        service_class: RelayServiceClass::Interactive,
        sender_network,
        src: sender_node,
        dst,
    };
    if query.exit == relay_wire_id(table.table().relay) {
        counters.record_reject(ForwardReject::NoRoute);
        return MultihopAction::Nothing;
    }
    let Some(rule) = table.find_forward_rule(query.exit, query.cp, query.service_class) else {
        counters.record_reject(ForwardReject::NotOffered);
        return MultihopAction::Nothing;
    };
    let exit_relay = rule.exit;
    if multihop_eligible(sender_network, wire_id, destination, rule.share) {
        state
            .demand
            .record(exit_relay, query.service_class, payload_len);
    }

    let selected = match table
        .select_forward_path_for_rule(rule, &query, |peer, addr| links.is_healthy(peer, addr))
    {
        Ok(selected) => selected,
        Err(reason) => {
            counters.record_reject(reason);
            return MultihopAction::Nothing;
        }
    };
    let Some(target_addr) = links.select_addr(selected.next_hop, selected.next_hop_addr) else {
        counters.no_route.fetch_add(1, Ordering::Relaxed);
        return MultihopAction::Nothing;
    };

    if !state.total.allow(now_ms, payload_len)
        || !state.networks.allow_bytes(sender_net, now_ms, payload_len)
    {
        return MultihopAction::Nothing;
    }
    if !state
        .pair_limits
        .allow(local, exit_relay, now_ms, payload_len)
    {
        counters.pair_rate_limited.fetch_add(1, Ordering::Relaxed);
        return MultihopAction::Nothing;
    }

    let Ok(datagram) = (MultihopMessage::Transit {
        path_tag: selected.path_tag,
        remaining_hops: selected.remaining_hops,
        sender_network,
        destination,
        src: sender_node,
        dst,
        payload,
    })
    .encode() else {
        return MultihopAction::Nothing;
    };

    state
        .pair_limits
        .record_forwarded(local, exit_relay, payload_len);
    state.networks.record_rx(sender_net, now_ms, payload_len);
    counters
        .entry_bytes
        .fetch_add(payload_len, Ordering::Relaxed);
    counters.entry_packets.fetch_add(1, Ordering::Relaxed);

    MultihopAction::ForwardOwned {
        to: target_addr,
        datagram,
        next_hop: selected.next_hop,
        payload_len,
    }
}

/// Handles `0x2C TRANSIT` from an authenticated inter-relay neighbor UDP link.
#[allow(clippy::too_many_arguments)]
pub(crate) fn handle_transit(
    inner: &RelayInner,
    transport: Transport,
    source: SocketAddr,
    buffer: &mut [u8],
    now_ms: u64,
    unix_secs: u64,
) -> MultihopAction {
    if transport != Transport::Udp {
        return MultihopAction::Nothing;
    }
    let len = buffer.len();
    let Ok(MultihopMessage::Transit {
        path_tag,
        remaining_hops,
        sender_network,
        destination,
        src,
        dst,
        payload,
    }) = MultihopMessage::decode(buffer)
    else {
        return MultihopAction::Nothing;
    };
    let payload_len = payload.len() as u64;

    if !inner.multihop_enabled {
        let msg = MultihopMessage::Transit {
            path_tag,
            remaining_hops,
            sender_network,
            destination,
            src,
            dst,
            payload,
        };
        if let Err(reason) = msg.check_destination(inner.wire_id) {
            inner.multihop.record_drop(reason);
        }
        return MultihopAction::Nothing;
    }

    let (upstream_peer, links_snap) = {
        let mut tables = inner.tables.lock().unwrap_or_else(|e| e.into_inner());
        let expired = tables.expire_if_needed(unix_secs, &inner.routing_table_expirations);
        let active = tables.active_unexpired(unix_secs);
        drop(tables);
        let mut links = inner.links.lock().unwrap_or_else(|e| e.into_inner());
        if expired {
            links.sync_with_table(active.as_deref().map(IndexedRoutingTable::table));
        }
        let Some(upstream) = links.authenticated_peer(source) else {
            return MultihopAction::Nothing;
        };
        (upstream, links.health_snapshot())
    };

    if remaining_hops == 0 {
        inner
            .multihop
            .hops_exhausted
            .fetch_add(1, Ordering::Relaxed);
        return MultihopAction::Nothing;
    }
    if remaining_hops > MAX_REMAINING_RELAY_HOPS {
        inner
            .multihop
            .hop_limit_exceeded
            .fetch_add(1, Ordering::Relaxed);
        return MultihopAction::Nothing;
    }

    if destination == inner.wire_id {
        let has_table = {
            let tables = inner.tables.lock().unwrap_or_else(|e| e.into_inner());
            tables.active_unexpired(unix_secs).is_some()
        };
        if !has_table {
            inner.multihop.no_route.fetch_add(1, Ordering::Relaxed);
            return MultihopAction::Nothing;
        }
        return handle_transit_exit(
            inner,
            upstream_peer,
            sender_network,
            src,
            dst,
            buffer,
            len,
            payload_len,
            now_ms,
            unix_secs,
        );
    }

    let step_result = {
        let tables = inner.tables.lock().unwrap_or_else(|e| e.into_inner());
        tables.lookup_transit(
            path_tag,
            remaining_hops,
            destination,
            unix_secs,
            &links_snap,
        )
    };
    let (exit_relay, step) = match step_result {
        Ok(res) => res,
        Err(reason) => {
            inner.multihop.record_reject(reason);
            return MultihopAction::Nothing;
        }
    };
    let Some(target_addr) = links_snap.select_addr(step.next_hop, step.next_hop_addr) else {
        inner.multihop.no_route.fetch_add(1, Ordering::Relaxed);
        return MultihopAction::Nothing;
    };

    {
        let mut state = inner.lock();
        if !state
            .pair_limits
            .allow(upstream_peer, exit_relay, now_ms, payload_len)
        {
            inner
                .multihop
                .pair_rate_limited
                .fetch_add(1, Ordering::Relaxed);
            return MultihopAction::Nothing;
        }
        state
            .pair_limits
            .record_forwarded(upstream_peer, exit_relay, payload_len);
    }

    // Decrement remaining hops in place; payload and inner metadata stay untouched.
    buffer[5] = step.remaining_hops;
    inner
        .multihop
        .transit_bytes
        .fetch_add(payload_len, Ordering::Relaxed);
    inner
        .multihop
        .transit_packets
        .fetch_add(1, Ordering::Relaxed);
    MultihopAction::ForwardSlice {
        to: target_addr,
        start: 0,
        end: len,
        outbound_link: Some((step.next_hop, payload_len)),
        inbound_link: Some((upstream_peer, payload_len)),
    }
}

#[allow(clippy::too_many_arguments)]
fn handle_transit_exit(
    inner: &RelayInner,
    upstream_peer: NodeId,
    sender_network: [u8; 8],
    src: NodeId,
    dst: NodeId,
    buffer: &mut [u8],
    len: usize,
    payload_len: u64,
    now_ms: u64,
    unix_secs: u64,
) -> MultihopAction {
    let mut state = inner.lock();
    if !state
        .pair_limits
        .allow(upstream_peer, inner.relay_key, now_ms, payload_len)
    {
        inner
            .multihop
            .pair_rate_limited
            .fetch_add(1, Ordering::Relaxed);
        return MultihopAction::Nothing;
    }

    // The traffic counts against the network it comes from, which for a
    // destination shared into that network is not the destination's own.
    let Some((payer_net, destination)) = state
        .sessions
        .address_by_node_and_transit_net(sender_network, dst)
        .or_else(|| {
            state
                .sessions
                .foreign_address_by_transit_net(sender_network, dst)
        })
    else {
        inner
            .multihop
            .network_mismatch
            .fetch_add(1, Ordering::Relaxed);
        return MultihopAction::Nothing;
    };
    if state
        .sessions
        .get(&destination)
        .is_some_and(|session| session.is_expired(now_ms, inner.expiry_ms, unix_secs))
    {
        if let Some(expired) = state.sessions.remove(&destination) {
            close_outbound(&expired);
        }
        inner
            .multihop
            .network_mismatch
            .fetch_add(1, Ordering::Relaxed);
        return MultihopAction::Nothing;
    }
    let Some(dest_session) = state.sessions.get(&destination) else {
        inner
            .multihop
            .network_mismatch
            .fetch_add(1, Ordering::Relaxed);
        return MultihopAction::Nothing;
    };
    let (udp, queue) = match dest_session.outbound() {
        Outbound::Udp => (true, None),
        Outbound::Tcp(queue) => (false, Some(Arc::clone(queue))),
    };

    if !state.total.allow(now_ms, payload_len)
        || !state.networks.allow_bytes(payer_net, now_ms, payload_len)
    {
        return MultihopAction::Nothing;
    }

    // Rewrite the trailing transit bytes into a RECV header at offset 53 (86 - 33)
    // so the opaque payload at 86..len stays untouched in place.
    buffer[53] = RELAY_RECV;
    buffer[54..86].copy_from_slice(src.as_bytes());
    if udp {
        state
            .pair_limits
            .record_forwarded(upstream_peer, inner.relay_key, payload_len);
        state.networks.record_tx(payer_net, now_ms, payload_len);
        inner
            .multihop
            .exit_bytes
            .fetch_add(payload_len, Ordering::Relaxed);
        inner.multihop.exit_packets.fetch_add(1, Ordering::Relaxed);
        MultihopAction::ForwardSlice {
            to: destination.address(),
            start: 53,
            end: len,
            outbound_link: None,
            inbound_link: Some((upstream_peer, payload_len)),
        }
    } else {
        if let Some(queue) = queue {
            if let Some(frame) = Frame::from_message(&buffer[53..len]) {
                if queue.push(frame) {
                    state
                        .pair_limits
                        .record_forwarded(upstream_peer, inner.relay_key, payload_len);
                    state.networks.record_tx(payer_net, now_ms, payload_len);
                    inner
                        .multihop
                        .exit_bytes
                        .fetch_add(payload_len, Ordering::Relaxed);
                    inner.multihop.exit_packets.fetch_add(1, Ordering::Relaxed);
                    return MultihopAction::Handled {
                        inbound_link: Some((upstream_peer, payload_len)),
                    };
                }
            }
        }
        MultihopAction::Nothing
    }
}

/// Dispatches pre-auth and post-auth inter-relay UDP link messages (`0x30..=0x35`).
pub(crate) fn handle_link_message(
    inner: &RelayInner,
    source: SocketAddr,
    observed: EndpointAddr,
    transport: Transport,
    buffer: &[u8],
    now_ms: u64,
    unix_secs: u64,
) -> Option<Vec<u8>> {
    if transport != Transport::Udp || !inner.multihop_enabled {
        return None;
    }
    let message = latchet_proto::relay::RelayLinkMessage::decode(buffer).ok()?;
    let active = {
        let mut tables = inner.tables.lock().unwrap_or_else(|e| e.into_inner());
        let expired = tables.expire_if_needed(unix_secs, &inner.routing_table_expirations);
        let active = tables.active_unexpired(unix_secs);
        drop(tables);
        if expired {
            let mut links = inner.links.lock().unwrap_or_else(|e| e.into_inner());
            links.sync_with_table(active.as_deref().map(IndexedRoutingTable::table));
        }
        active?
    };

    match message {
        latchet_proto::relay::RelayLinkMessage::Hello(hello) => {
            if hello.dst_relay != inner.relay_key || !active.contains_neighbor(&hello.src_relay) {
                return None;
            }
            {
                let mut state = inner.lock();
                if !state.preauth.allow_unproven(now_ms) {
                    return None;
                }
            }
            inner
                .auth
                .link_challenge(observed, &hello, unix_secs)
                .encode_reply()
        }
        latchet_proto::relay::RelayLinkMessage::Challenge(challenge) => {
            let mut links = inner.links.lock().unwrap_or_else(|e| e.into_inner());
            links.handle_challenge(source, challenge.nonce, challenge.cookie, &inner.signer)
        }
        latchet_proto::relay::RelayLinkMessage::Auth(auth) => {
            if auth.dst_relay != inner.relay_key || !active.contains_neighbor(&auth.src_relay) {
                return None;
            }
            if !inner.auth.link_cookie_proven(observed, &auth, unix_secs) {
                return None;
            }
            {
                let mut state = inner.lock();
                if !state.preauth.allow_unproven(now_ms) {
                    return None;
                }
                let entry = state.preauth.entry(source.ip(), now_ms)?;
                if !entry.take_datagram(now_ms) || !entry.auth_allowed(now_ms) {
                    return None;
                }
            }
            let mut links = inner.links.lock().unwrap_or_else(|e| e.into_inner());
            let reply = links.accept_inbound_auth(source, observed, &auth, &inner.signer);
            if reply.is_none() {
                drop(links);
                let mut state = inner.lock();
                if let Some(entry) = state.preauth.entry(source.ip(), now_ms) {
                    entry.record_auth_failure(now_ms);
                }
            }
            reply
        }
        latchet_proto::relay::RelayLinkMessage::AuthOk(ok) => {
            let mut links = inner.links.lock().unwrap_or_else(|e| e.into_inner());
            links.handle_auth_ok(source, &ok, now_ms)
        }
        latchet_proto::relay::RelayLinkMessage::Probe(probe) => {
            let links = inner.links.lock().unwrap_or_else(|e| e.into_inner());
            links.handle_probe(source, &probe)
        }
        latchet_proto::relay::RelayLinkMessage::ProbeAck(ack) => {
            let mut links = inner.links.lock().unwrap_or_else(|e| e.into_inner());
            links.handle_probe_ack(source, &ack);
            None
        }
    }
}

trait EncodeChallengeExt {
    fn encode_reply(&self) -> Option<Vec<u8>>;
}

impl EncodeChallengeExt for latchet_proto::relay::LinkChallenge {
    fn encode_reply(&self) -> Option<Vec<u8>> {
        latchet_proto::relay::RelayLinkMessage::Challenge(*self)
            .encode()
            .ok()
    }
}

/// Builds a read-only aggregate statistics snapshot without exposing client identities or payloads.
pub(crate) fn build_stats_snapshot(inner: &RelayInner, relay_key: NodeId) -> RelayStatsSnapshot {
    let now_unix = inner.clock.unix_secs();
    let (active, expired) = {
        let mut tables = inner.tables.lock().unwrap_or_else(|e| e.into_inner());
        let expired = tables.expire_if_needed(now_unix, &inner.routing_table_expirations);
        let active = tables.active_unexpired(now_unix);
        (active, expired)
    };
    let links = {
        let mut links = inner.links.lock().unwrap_or_else(|e| e.into_inner());
        if expired {
            links.sync_with_table(None);
        }
        links.stats_rows(active.as_deref().map(IndexedRoutingTable::table))
    };
    let (networks, demand, pairs) = {
        let state = inner.lock();
        (
            state.networks.stats(),
            state.demand.stats(),
            state.pair_limits.stats(),
        )
    };
    let has_routing_rules = active.as_ref().is_some_and(|table| {
        !table.forward.is_empty() || !table.transit.is_empty() || !table.neighbor_links.is_empty()
    });
    let multihop = inner.multihop.to_stats(has_routing_rules, pairs);
    RelayStatsSnapshot {
        version: RELAY_STATS_VERSION,
        relay: relay_key,
        timestamp_unix: now_unix,
        networks,
        links,
        demand,
        multihop,
    }
}

/// Dispatches multihop data-plane and inter-relay link messages (`0x2B`, `0x2C`, `0x30..=0x35`).
#[allow(clippy::too_many_arguments)]
pub(crate) fn dispatch_multihop_or_link(
    inner: &RelayInner,
    kind: u8,
    buffer: &mut [u8],
    source: SocketAddr,
    observed: EndpointAddr,
    transport: Transport,
    now_ms: u64,
    unix_secs: u64,
) -> Option<Next> {
    if matches!(
        kind,
        RELAY_LINK_HELLO
            | RELAY_LINK_CHALLENGE
            | RELAY_LINK_AUTH
            | RELAY_LINK_AUTH_OK
            | RELAY_LINK_PROBE
            | RELAY_LINK_PROBE_ACK
    ) {
        return Some(
            match handle_link_message(
                inner, source, observed, transport, buffer, now_ms, unix_secs,
            ) {
                Some(reply) => Next::Reply(reply),
                None => Next::Nothing,
            },
        );
    }
    if kind == RELAY_TRANSIT {
        let action = handle_transit(inner, transport, source, buffer, now_ms, unix_secs);
        return Some(apply_multihop_action(inner, source, action));
    }
    if kind == RELAY_MULTIHOP_SEND {
        let (active_table, links_snap) = if inner.multihop_enabled {
            let mut tables = inner.tables.lock().unwrap_or_else(|e| e.into_inner());
            let expired = tables.expire_if_needed(unix_secs, &inner.routing_table_expirations);
            let active = tables.active_unexpired(unix_secs);
            drop(tables);
            let mut links = inner.links.lock().unwrap_or_else(|e| e.into_inner());
            if expired {
                links.sync_with_table(active.as_deref().map(IndexedRoutingTable::table));
            }
            (active, links.health_snapshot())
        } else {
            (None, LinkHealthSnapshot::default())
        };
        let key = SourceAddr::new(transport, source);
        let action = {
            let mut state = inner.lock();
            handle_multihop_send(
                inner.multihop_enabled,
                inner.relay_key,
                inner.wire_id,
                inner.expiry_ms,
                active_table.as_deref(),
                &links_snap,
                &inner.multihop,
                &mut state,
                key,
                buffer,
                now_ms,
                unix_secs,
            )
        };
        return Some(apply_multihop_action(inner, source, action));
    }
    None
}

fn apply_multihop_action(inner: &RelayInner, source: SocketAddr, action: MultihopAction) -> Next {
    match action {
        MultihopAction::Nothing => Next::Nothing,
        MultihopAction::Handled { inbound_link } => {
            if let Some((peer, bytes)) = inbound_link {
                let mut links = inner.links.lock().unwrap_or_else(|e| e.into_inner());
                links.record_inbound_transit(peer, source, bytes);
            }
            Next::Nothing
        }
        MultihopAction::ForwardOwned {
            to,
            datagram,
            next_hop,
            payload_len,
        } => {
            let mut links = inner.links.lock().unwrap_or_else(|e| e.into_inner());
            links.record_outbound_transit(next_hop, to, payload_len);
            Next::ForwardOwned { to, datagram }
        }
        MultihopAction::ForwardSlice {
            to,
            start,
            end,
            outbound_link,
            inbound_link,
        } => {
            if outbound_link.is_some() || inbound_link.is_some() {
                let mut links = inner.links.lock().unwrap_or_else(|e| e.into_inner());
                if let Some((peer, bytes)) = inbound_link {
                    links.record_inbound_transit(peer, source, bytes);
                }
                if let Some((peer, bytes)) = outbound_link {
                    links.record_outbound_transit(peer, to, bytes);
                }
            }
            Next::ForwardSlice { to, start, end }
        }
    }
}

/// Polls the signed local routing table file and drives atomic swap + link reconciliation.
pub(crate) async fn poll_routing_table(
    inner: Arc<RelayInner>,
    path: PathBuf,
    local: NodeId,
    interval: std::time::Duration,
) {
    let mut shutdown = inner.shutdown.clone();
    let mut tick = tokio::time::interval(interval);
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = stopped(&mut shutdown) => return,
            _ = tick.tick() => {}
            _ = inner.reload_notify.notified() => {}
        }
        let now = inner.clock.unix_secs();
        {
            let mut tables = inner.tables.lock().unwrap_or_else(|e| e.into_inner());
            if tables.expire_if_needed(now, &inner.routing_table_expirations) {
                drop(tables);
                let mut links = inner.links.lock().unwrap_or_else(|e| e.into_inner());
                links.sync_with_table(None);
            }
        }
        let load_path = path.clone();
        let load = async move {
            tokio::task::spawn_blocking(move || {
                let file = std::fs::File::open(&load_path)?;
                let mut bytes = Vec::new();
                file.take((MAX_ROUTING_TABLE_FILE + 1) as u64)
                    .read_to_end(&mut bytes)?;
                Ok::<_, io::Error>(bytes)
            })
            .await
            .map_err(io::Error::other)?
        };
        let result = tokio::select! {
            _ = stopped(&mut shutdown) => return,
            result = load => result,
        };
        let Ok(bytes) = result else {
            inner
                .routing_table_rejections
                .fetch_add(1, Ordering::Relaxed);
            tracing::debug!("routing table could not be read");
            continue;
        };
        match RoutingTable::verify_file(
            &bytes,
            &inner.auth.server_keys(),
            local,
            inner.clock.unix_secs(),
        ) {
            Ok(table) => {
                let installed = {
                    let mut tables = inner.tables.lock().unwrap_or_else(|e| e.into_inner());
                    tables.install(table, inner.clock.unix_secs())
                };
                if let Some(active) = installed {
                    let mut links = inner.links.lock().unwrap_or_else(|e| e.into_inner());
                    links.sync_with_table(Some(active.table()));
                    drop(links);
                    inner.link_notify.notify_one();
                }
            }
            Err(error) => {
                inner
                    .routing_table_rejections
                    .fetch_add(1, Ordering::Relaxed);
                tracing::warn!(%error, "routing table rejected");
            }
        }
    }
}

/// Periodically advances outbound inter-relay link handshakes, MTU checks, and 1/s probes.
pub(crate) async fn run_links(inner: Arc<RelayInner>) {
    let mut shutdown = inner.shutdown.clone();
    let mut tick = tokio::time::interval(std::time::Duration::from_millis(100));
    tick.set_missed_tick_behavior(tokio::time::MissedTickBehavior::Skip);
    loop {
        tokio::select! {
            _ = stopped(&mut shutdown) => return,
            _ = tick.tick() => {}
            _ = inner.link_notify.notified() => {}
        }
        let unix_secs = inner.clock.unix_secs();
        let now_ms = inner.clock.now_millis();
        let active = {
            let mut tables = inner.tables.lock().unwrap_or_else(|e| e.into_inner());
            let expired = tables.expire_if_needed(unix_secs, &inner.routing_table_expirations);
            let active = tables.active_unexpired(unix_secs);
            drop(tables);
            if expired {
                let mut links = inner.links.lock().unwrap_or_else(|e| e.into_inner());
                links.sync_with_table(None);
            }
            active
        };
        if active.is_none() {
            continue;
        }
        let datagrams = {
            let mut links = inner.links.lock().unwrap_or_else(|e| e.into_inner());
            links.poll_outbound(now_ms, &inner.multihop.mtu_insufficient)
        };
        if let Some(udp) = inner.udp.first() {
            let is_ipv6 = crate::server::socket_is_ipv6(udp);
            for pkt in datagrams {
                let _ = udp
                    .send_to(&pkt.bytes, crate::server::udp_target(is_ipv6, pkt.to))
                    .await;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use latchet_proto::routing_table::{ForwardPath, ForwardRule, NeighborLink};

    fn k(b: u8) -> NodeId {
        NodeId::from_bytes([b; 32])
    }

    #[test]
    fn table_store_preserves_removed_transit_labels_for_120s_capped_at_old_exp() {
        let local = k(1);
        let mid = k(2);
        let exit = k(3);
        let mut t1 = RoutingTable::new(local, 1, 1000, vec![mid, exit]);
        t1.neighbor_links = vec![NeighborLink {
            peer: exit,
            addrs: vec![EndpointAddr::parse("127.0.0.1:7302").unwrap()],
        }];
        t1.transit = vec![TransitRule {
            tag: 42,
            exit,
            next_hop: exit,
            next_hop_addr: None,
            backup_next_hop: None,
            backup_next_hop_addr: None,
        }];

        let mut store = TableStore::default();
        assert!(store.install(t1, 950).is_some());

        let mut health = LinkHealthSnapshot::default();
        health.insert_healthy_for_test(exit, "127.0.0.1:7302".parse().unwrap());
        let (_resolved_exit, active_step) = store
            .lookup_transit(42, 2, relay_wire_id(exit), 950, &health)
            .expect("active transit rule matches");
        assert_eq!(active_step.next_hop, exit);
        assert_eq!(active_step.remaining_hops, 1);

        let mut t2 = RoutingTable::new(local, 2, 2000, vec![mid, exit]);
        t2.transit = vec![TransitRule {
            tag: 99,
            exit,
            next_hop: exit,
            next_hop_addr: None,
            backup_next_hop: None,
            backup_next_hop_addr: None,
        }];
        t2.forward = vec![ForwardRule {
            exit,
            cp: 0,
            service_class: RelayServiceClass::Interactive,
            share: 1000,
            paths: vec![ForwardPath {
                tag: 0,
                next_hop: exit,
                next_hop_addr: None,
                hops: 1,
                weight: 100,
            }],
            backup: None,
        }];
        // Swapped at 950: grace deadline = min(950 + 120, old exp 1000) = 1000.
        assert!(store.install(t2, 950).is_some());
        assert_eq!(store.grace_transit.get(&42).unwrap().expires_at_unix, 1000);
        assert!(!store.grace_transit.contains_key(&99));
        let (_grace_exit, grace_step) = store
            .lookup_transit(42, 2, relay_wire_id(exit), 999, &health)
            .expect("superseded tag remains valid inside grace window");
        assert_eq!(grace_step.next_hop, exit);
        assert_eq!(grace_step.remaining_hops, 1);

        // After 1000, expired grace entry is pruned while active v2 remains until 2000.
        let expirations = AtomicU64::new(0);
        assert!(!store.expire_if_needed(1000, &expirations));
        assert!(store.grace_transit.is_empty());
        assert!(store.active_unexpired(1000).is_some());
        assert_eq!(expirations.load(Ordering::Relaxed), 0);

        assert!(store.expire_if_needed(2000, &expirations));
        assert!(store.active_unexpired(2000).is_none());
        assert_eq!(expirations.load(Ordering::Relaxed), 1);
    }

    #[test]
    fn table_store_lookup_transit_handles_failover_grace_neighbor_removal_and_rejects() {
        let local = k(1);
        let exit = k(3);
        let exit_wire = relay_wire_id(exit);
        let primary_addr = EndpointAddr::parse("127.0.0.1:7302").unwrap();
        let backup_addr = EndpointAddr::parse("127.0.0.1:7303").unwrap();

        let mut t1 = RoutingTable::new(local, 1, 1000, vec![exit]);
        t1.neighbor_links = vec![NeighborLink {
            peer: exit,
            addrs: vec![primary_addr, backup_addr],
        }];
        t1.transit = vec![TransitRule {
            tag: 42,
            exit,
            next_hop: exit,
            next_hop_addr: Some(primary_addr),
            backup_next_hop: Some(exit),
            backup_next_hop_addr: Some(backup_addr),
        }];

        let mut store = TableStore::default();
        assert!(store.install(t1, 900).is_some());

        // Only backup address is healthy -> failover to backup on active table.
        let mut health = LinkHealthSnapshot::default();
        health.insert_healthy_for_test(exit, backup_addr.to_socket_addr());
        let (resolved_exit, step) = store
            .lookup_transit(42, 2, exit_wire, 900, &health)
            .expect("active backup failover");
        assert_eq!(resolved_exit, exit);
        assert!(step.is_backup);
        assert_eq!(step.next_hop_addr, Some(backup_addr));

        // Hop and destination rejections.
        assert_eq!(
            store.lookup_transit(42, 0, exit_wire, 900, &health),
            Err(ForwardReject::HopsExhausted)
        );
        assert_eq!(
            store.lookup_transit(42, 1, exit_wire, 900, &health),
            Err(ForwardReject::HopsExhausted)
        );
        assert_eq!(
            store.lookup_transit(42, 3, exit_wire, 900, &health),
            Err(ForwardReject::HopLimitExceeded)
        );
        assert_eq!(
            store.lookup_transit(0, 2, exit_wire, 900, &health),
            Err(ForwardReject::NoRoute)
        );
        assert_eq!(
            store.lookup_transit(42, 2, relay_wire_id(local), 900, &health),
            Err(ForwardReject::NoRoute)
        );
        assert_eq!(
            store.lookup_transit(999, 2, exit_wire, 900, &health),
            Err(ForwardReject::NoRoute)
        );

        // Superseding table removes tag 42 and removes `exit` from neighbors ->
        // grace entry must be rejected because `exit` is no longer an allowed neighbor.
        let t2 = RoutingTable::new(local, 2, 2000, vec![k(4)]);
        assert!(store.install(t2, 910).is_some());
        assert_eq!(
            store.lookup_transit(42, 2, exit_wire, 920, &health),
            Err(ForwardReject::NoRoute)
        );
    }

    #[test]
    fn handle_multihop_send_preserves_demand_and_reject_counters_single_pass() {
        use crate::config::RelayLimits;
        use crate::limit::{
            DemandTable, NetworkTable, PreAuthLimiter, RelayPairTable, TotalByteLimiter,
        };
        use crate::nat_probe::NatProbes;
        use crate::session::{Session, SessionTable};
        use latchet_proto::identity::NetworkId;

        let local = k(1);
        let wire_id = relay_wire_id(local);
        let mid = k(2);
        let exit_ok = k(3);
        let exit_ineligible = k(4);
        let exit_missing = k(5);

        let mut table = RoutingTable::new(local, 1, 10_000, vec![mid, exit_ok, exit_ineligible]);
        table.forward = vec![
            ForwardRule {
                exit: exit_ok,
                cp: 0,
                service_class: RelayServiceClass::Interactive,
                share: 1000,
                paths: vec![ForwardPath {
                    tag: 7,
                    next_hop: mid,
                    next_hop_addr: None,
                    hops: 2,
                    weight: 100,
                }],
                backup: None,
            },
            ForwardRule {
                exit: exit_ineligible,
                cp: 0,
                service_class: RelayServiceClass::Interactive,
                share: 0,
                paths: vec![ForwardPath {
                    tag: 8,
                    next_hop: mid,
                    next_hop_addr: None,
                    hops: 2,
                    weight: 100,
                }],
                backup: None,
            },
        ];
        let mut store = TableStore::default();
        let active = store.install(table, 100).unwrap();

        let limits = RelayLimits::default();
        let forward_limits = limits.to_forward_limits();
        let mut state = State {
            sessions: SessionTable::new(limits.max_sessions),
            preauth: PreAuthLimiter::new(forward_limits),
            networks: NetworkTable::new(forward_limits),
            total: TotalByteLimiter::new(forward_limits),
            probes: NatProbes::default(),
            pair_limits: RelayPairTable::new(limits),
            demand: DemandTable::default(),
        };
        let src_addr = SourceAddr::udp("127.0.0.1:41000".parse().unwrap());
        let src_node = k(10);
        let dst_node = k(11);
        let net = NetworkId::from_bytes([0x42; 16]);
        let mut session = Session::new(
            src_node,
            net,
            1_000,
            u64::MAX,
            Outbound::Udp,
            &forward_limits,
        );
        session.set_multihop(true, Some(0));
        state.sessions.insert(src_addr, session);
        let counters = MultihopCounters::default();

        let encode_send = |dest: RelayWireId| {
            (MultihopMessage::Send {
                destination: dest,
                dst: dst_node,
                payload: &[0xAB; 32],
            })
            .encode()
            .unwrap()
        };

        // 1. Self-destination -> NoRoute (not NotOffered).
        let empty_health = LinkHealthSnapshot::default();
        let action = handle_multihop_send(
            true,
            local,
            wire_id,
            60_000,
            Some(active.as_ref()),
            &empty_health,
            &counters,
            &mut state,
            src_addr,
            &encode_send(wire_id),
            1_000,
            100,
        );
        assert!(matches!(action, MultihopAction::Nothing));
        assert_eq!(counters.no_route.load(Ordering::Relaxed), 1);
        assert_eq!(counters.not_offered.load(Ordering::Relaxed), 0);

        // 2. Missing rule -> NotOffered, no demand recorded.
        let action = handle_multihop_send(
            true,
            local,
            wire_id,
            60_000,
            Some(active.as_ref()),
            &empty_health,
            &counters,
            &mut state,
            src_addr,
            &encode_send(relay_wire_id(exit_missing)),
            1_000,
            100,
        );
        assert!(matches!(action, MultihopAction::Nothing));
        assert_eq!(counters.not_offered.load(Ordering::Relaxed), 1);
        assert!(state.demand.stats().is_empty());

        // 3. Ineligible rule (share = 0) -> NotOffered, no demand recorded.
        let action = handle_multihop_send(
            true,
            local,
            wire_id,
            60_000,
            Some(active.as_ref()),
            &empty_health,
            &counters,
            &mut state,
            src_addr,
            &encode_send(relay_wire_id(exit_ineligible)),
            1_000,
            100,
        );
        assert!(matches!(action, MultihopAction::Nothing));
        assert_eq!(counters.not_offered.load(Ordering::Relaxed), 2);
        assert!(state.demand.stats().is_empty());

        // 4. Eligible rule with unhealthy links -> NoRoute, demand IS recorded.
        let action = handle_multihop_send(
            true,
            local,
            wire_id,
            60_000,
            Some(active.as_ref()),
            &empty_health,
            &counters,
            &mut state,
            src_addr,
            &encode_send(relay_wire_id(exit_ok)),
            1_000,
            100,
        );
        assert!(matches!(action, MultihopAction::Nothing));
        assert_eq!(counters.no_route.load(Ordering::Relaxed), 2);
        let demand_rows = state.demand.stats();
        assert_eq!(demand_rows.len(), 1);
        assert_eq!(demand_rows[0].peer, exit_ok);
        assert_eq!(demand_rows[0].bytes, 32);

        // 5. Eligible rule with healthy link -> ForwardOwned to `mid`.
        let mut health = LinkHealthSnapshot::default();
        let mid_addr: SocketAddr = "127.0.0.1:7304".parse().unwrap();
        health.insert_healthy_for_test(mid, mid_addr);
        let action = handle_multihop_send(
            true,
            local,
            wire_id,
            60_000,
            Some(active.as_ref()),
            &health,
            &counters,
            &mut state,
            src_addr,
            &encode_send(relay_wire_id(exit_ok)),
            1_000,
            100,
        );
        match action {
            MultihopAction::ForwardOwned {
                to,
                next_hop,
                payload_len,
                ..
            } => {
                assert_eq!(to, mid_addr);
                assert_eq!(next_hop, mid);
                assert_eq!(payload_len, 32);
            }
            _ => panic!("expected ForwardOwned"),
        }
        assert_eq!(counters.entry_packets.load(Ordering::Relaxed), 1);
        assert_eq!(counters.entry_bytes.load(Ordering::Relaxed), 32);
    }
}
