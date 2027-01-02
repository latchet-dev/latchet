//! Node-side multihop relay path selection and bounded failover.
//!
//! By default every relayed packet travels directly to the destination's home
//! relay via `0x26 SEND`. An eligible node enters `0x2B MULTIHOP_SEND` via its
//! own home relay only when a signed offer in the network map predicts a strict
//! RTT win, holds that choice across transient jitter, and falls back cleanly
//! within a bounded window if the path stalls or QUIC smoothed RTT degrades.

use std::collections::{HashMap, HashSet};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};
use std::time::{Duration, Instant};

use latchet_proto::netmap::{Netmap, RelayId};
use latchet_proto::relay::{multihop_eligible, relay_network_id, relay_wire_id, RelayWireId};

use crate::transport::udp::PeerKey;

fn short_peer_hex(peer: &PeerKey) -> String {
    let mut out = String::with_capacity(10);
    for byte in &peer[..5] {
        use std::fmt::Write as _;
        let _ = write!(&mut out, "{byte:02x}");
    }
    out
}

/// Minimum hold time before an entry-to-exit choice re-checks offer gain.
pub const HOLD_DURATION: Duration = Duration::from_secs(600);
/// Cooldown after a multihop path fails or degrades QUIC smoothed RTT.
pub const SUPPRESS_DURATION: Duration = Duration::from_secs(3600);
/// Silence or unacknowledged loss window before falling back to single-hop.
pub const STALL_TIMEOUT: Duration = Duration::from_millis(1500);
/// Minimum absolute latency advantage (`direct - via >= 10 ms`) to enter multihop.
pub const MIN_GAIN_US: u64 = 10_000;
/// Minimum post-transition QUIC ACKs before trusting QUIC smoothed RTT.
pub const MIN_ACKS_FOR_SRTT: u64 = 3;
/// Evaluation cadence in `home_relay_loop` while a multihop map is active.
pub const EVAL_INTERVAL: Duration = Duration::from_millis(250);
/// Maximum suppressed `(entry, exit)` entries retained to bound memory.
const MAX_SUPPRESSED_PAIRS: usize = 1024;
/// Ceiling for benchmarking true single-hop QUIC RTT when a path started worse
/// than direct-exit RTT without a prior ordinary baseline.
const PROBE_TIMEOUT: Duration = Duration::from_secs(3);

/// Shared atomic packet counters for one active multihop peer route.
#[derive(Debug, Default)]
pub(crate) struct MultihopFlowCounters {
    pub tx_packets: AtomicU64,
    pub relayed_rx: AtomicU64,
}

/// Active multihop forwarding target cached inside `PeerPath`.
#[derive(Debug, Clone)]
pub(crate) struct ActivePeerRoute {
    pub entry_relay: RelayId,
    pub exit_wire: RelayWireId,
    pub counters: Arc<MultihopFlowCounters>,
}

/// Per-relay liveness and RTT snapshot passed into [`MultihopRouter::evaluate`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct RelayMeasurement {
    /// Relay 8-byte wire identifier.
    pub wire_id: RelayWireId,
    /// True only when an authenticated UDP relay session is ready.
    pub udp_ready: bool,
    /// Measured handshake RTT in microseconds, if ready.
    pub rtt_us: Option<u64>,
}

/// Live QUIC path counters sampled from the session layer.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct PeerQuicStats {
    /// Smoothed RTT reported by QUIC, in microseconds; 0 until the route in use
    /// is measured.
    pub rtt_us: u64,
    /// Cumulative packets the peer acknowledged that went over the route in use
    /// at that time. ACK frames alone prove nothing: one is repeated with other
    /// data while nothing new arrives.
    pub delivered: u64,
    /// Cumulative frames with data sent, which the peer has to acknowledge.
    /// Probes do not count, as they may get lost on a path that works.
    pub data_frames: u64,
    /// Cumulative QUIC packets sent on this path.
    pub sent_packets: u64,
    /// Cumulative QUIC packets declared lost.
    pub lost_packets: u64,
    /// Cumulative ACK frames received from the peer.
    pub acks_rx: u64,
    /// Cumulative UDP datagrams received from the peer.
    pub received_packets: u64,
    /// Cumulative DATAGRAM frames sent.
    pub datagrams: u64,
}

/// Per-peer input snapshot passed into [`MultihopRouter::evaluate`].
#[derive(Debug, Clone)]
pub struct PeerInput {
    /// Peer key.
    pub peer: PeerKey,
    /// True while the peer uses a verified direct path.
    pub direct_active: bool,
    /// Peer's current home relay id, if published.
    pub home_relay: Option<RelayId>,
    /// Live QUIC statistics when an active session exists.
    pub quic: Option<PeerQuicStats>,
}

/// Diagnostic counters for multihop selection and failover.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct MultihopStats {
    /// Transitions into `0x2B MULTIHOP_SEND`.
    pub entries: u64,
    /// Exits caused by map revocation, missing offer, or direct-path upgrade.
    pub exits_revoked: u64,
    /// Exits caused by the entry relay leaving UDP ready state.
    pub exits_unhealthy: u64,
    /// Exits caused by stall or asymmetric packet loss detection.
    pub exits_stall: u64,
    /// Exits caused by QUIC smoothed RTT exceeding the ordinary path baseline.
    pub exits_srtt: u64,
    /// Exits after the hold window when the offer gain disappeared.
    pub exits_hysteresis: u64,
    /// Number of peers currently routed through multihop.
    pub active_peers: usize,
    /// Total packets sent via `0x2B MULTIHOP_SEND`.
    pub packets_sent: u64,
}

#[derive(Debug, Clone, Copy)]
struct ActiveFlow {
    entry_relay_wire: RelayWireId,
    exit_wire: RelayWireId,
    hold_until: Instant,
    via_us: u64,
    exit_direct_us: u64,
    enter_acks: u64,
    min_mh_rtt_us: Option<u64>,
    last_tx: u64,
    last_rx: u64,
    /// When sending went unanswered, and whether more was sent since.
    unanswered_tx: Option<(Instant, bool)>,
    last_acks: u64,
    lost_at_unacked: u64,
    unacked_since: Option<Instant>,
    checked_vs_direct: bool,
}

#[derive(Debug, Clone, Copy)]
struct PendingOrdinaryProbe {
    entry_wire: RelayWireId,
    exit_wire: RelayWireId,
    mh_rtt_us: u64,
    started_acks: u64,
    deadline: Instant,
}

#[derive(Debug, Default)]
struct PeerState {
    active: Option<(ActivePeerRoute, ActiveFlow)>,
    ordinary_quic_rtt_us: Option<u64>,
    pending_probe: Option<PendingOrdinaryProbe>,
}

#[derive(Debug, Default)]
struct RouterInner {
    entitled: bool,
    eligible_offers: HashMap<(RelayWireId, RelayWireId), u16>,
    peers: HashMap<PeerKey, PeerState>,
    suppressed: HashMap<(RelayWireId, RelayWireId), Instant>,
    stats: MultihopStats,
}

/// Thread-safe multihop decision engine owned by `PathLayer`.
#[derive(Debug, Default)]
pub(crate) struct MultihopRouter {
    inner: Mutex<RouterInner>,
    active_rx: RwLock<HashMap<PeerKey, Arc<MultihopFlowCounters>>>,
    packets_sent: AtomicU64,
}

impl MultihopRouter {
    /// Creates an idle router with multihop disabled.
    pub fn new() -> Self {
        Self::default()
    }

    /// Recomputes eligible offers from a newly applied network map.
    ///
    /// Returns `(map_has_eligible_offers, peers_with_active_routes)` and any
    /// peer routes that were immediately cleared by map revocation.
    pub fn on_netmap(&self, netmap: &Netmap) -> (bool, bool, Vec<PeerKey>) {
        let ticket_mh = netmap
            .relay_ticket
            .decoded_payload()
            .ok()
            .is_some_and(|payload| payload.mh == Some(true));

        let mut eligible = HashMap::new();
        if ticket_mh {
            if let Some(offers) = netmap.multihop_offers.as_deref() {
                let net_wire = relay_network_id(netmap.network.id);
                let map_relays: HashSet<RelayWireId> = netmap
                    .relays
                    .iter()
                    .filter(|relay| !relay.shared)
                    .map(|relay| relay_wire_id(relay.key))
                    .collect();
                for offer in offers {
                    if offer.entry != offer.exit
                        && map_relays.contains(&offer.entry)
                        && map_relays.contains(&offer.exit)
                        && multihop_eligible(net_wire, offer.entry, offer.exit, offer.share)
                    {
                        eligible.insert((offer.entry, offer.exit), offer.predicted_ms);
                    }
                }
            }
        }

        // A peer of another network never has a multihop route.
        let visible: HashSet<PeerKey> = netmap
            .peers
            .iter()
            .filter(|peer| !peer.shared)
            .map(|peer| *peer.key.as_bytes())
            .collect();
        let mut inner = self.inner.lock().expect("multihop state");
        let RouterInner {
            entitled,
            eligible_offers,
            peers,
            suppressed: _,
            stats,
        } = &mut *inner;
        *entitled = ticket_mh;
        *eligible_offers = eligible;

        let mut cleared = Vec::new();
        let disappeared: Vec<PeerKey> = peers
            .keys()
            .copied()
            .filter(|peer| !visible.contains(peer))
            .collect();
        for peer in disappeared {
            if let Some(state) = peers.remove(&peer) {
                if state.active.is_some() {
                    stats.exits_revoked += 1;
                    cleared.push(peer);
                }
            }
        }
        for (&peer, state) in &mut *peers {
            let keep = state.active.as_ref().is_some_and(|(route, flow)| {
                *entitled
                    && eligible_offers.contains_key(&(flow.entry_relay_wire, flow.exit_wire))
                    && netmap.relays.iter().any(|r| {
                        r.id == route.entry_relay && relay_wire_id(r.key) == flow.entry_relay_wire
                    })
            });
            if state.active.is_some() && !keep {
                state.active = None;
                stats.exits_revoked += 1;
                cleared.push(peer);
                tracing::debug!(
                    peer = %short_peer_hex(&peer),
                    reason = "Revoked",
                    "cleared multihop route on netmap update"
                );
            }
        }
        stats.active_peers = peers.values().filter(|p| p.active.is_some()).count();
        let map_active = *entitled && !eligible_offers.is_empty();
        let has_flows = stats.active_peers > 0;
        tracing::debug!(
            ticket_mh,
            offers = netmap.multihop_offers.as_ref().map_or(0, Vec::len),
            eligible = eligible_offers.len(),
            map_active,
            "multihop on_netmap"
        );
        drop(inner);

        if !cleared.is_empty() {
            let mut rx = self.active_rx.write().expect("multihop active rx");
            for peer in &cleared {
                rx.remove(peer);
            }
        }
        (map_active, has_flows, cleared)
    }

    /// Evaluates active multihop flows and candidate upgrades against current
    /// relay measurements, direct path status, and QUIC stats.
    ///
    /// Returns `(has_active_flows, route_updates_for_peer_table)`.
    pub fn evaluate(
        &self,
        now: Instant,
        self_home: Option<&RelayId>,
        relays: &HashMap<RelayId, RelayMeasurement>,
        peer_inputs: &[PeerInput],
    ) -> (bool, Vec<(PeerKey, Option<ActivePeerRoute>)>) {
        let mut inner = self.inner.lock().expect("multihop state");
        let RouterInner {
            entitled,
            eligible_offers,
            peers,
            suppressed,
            stats,
        } = &mut *inner;
        suppressed.retain(|_, until| *until > now);

        let mut updates: Vec<(PeerKey, Option<ActivePeerRoute>)> = Vec::new();
        let mut rx_insert: Vec<(PeerKey, Arc<MultihopFlowCounters>)> = Vec::new();
        let mut rx_remove: Vec<PeerKey> = Vec::new();

        for input in peer_inputs {
            let peer = input.peer;
            if input.quic.is_none() {
                if let Some(entry) = peers.get_mut(&peer) {
                    entry.ordinary_quic_rtt_us = None;
                    entry.pending_probe = None;
                }
            }

            let entry = peers.entry(peer).or_default();
            if entry.active.is_some() {
                if let Some(exit_kind) = evaluate_active_peer(
                    now,
                    self_home,
                    relays,
                    eligible_offers,
                    *entitled,
                    input,
                    entry,
                ) {
                    let cleared_pair = entry
                        .active
                        .as_ref()
                        .map(|(_, flow)| (flow.entry_relay_wire, flow.exit_wire));
                    entry.active = None;
                    rx_remove.push(peer);
                    updates.push((peer, None));
                    tracing::debug!(
                        peer = %short_peer_hex(&peer),
                        reason = ?exit_kind,
                        "exited multihop route"
                    );
                    match exit_kind {
                        ExitKind::Revoked => stats.exits_revoked += 1,
                        ExitKind::Unhealthy => stats.exits_unhealthy += 1,
                        ExitKind::Hysteresis => stats.exits_hysteresis += 1,
                        ExitKind::Stall => {
                            stats.exits_stall += 1;
                            if let Some(pair) = cleared_pair {
                                suppress_pair(suppressed, pair, now);
                            }
                        }
                        ExitKind::Srtt => {
                            stats.exits_srtt += 1;
                            if let Some(pair) = cleared_pair {
                                suppress_pair(suppressed, pair, now);
                            }
                        }
                        ExitKind::BenchmarkOrdinary(probe) => {
                            entry.pending_probe = Some(probe);
                        }
                    }
                }
            }

            // Track ordinary path QUIC SRTT and finish any pending ordinary benchmark.
            if entry.active.is_none() {
                if let Some(quic) = input.quic {
                    if !input.direct_active && quic.acks_rx >= MIN_ACKS_FOR_SRTT && quic.rtt_us > 0
                    {
                        entry.ordinary_quic_rtt_us = Some(quic.rtt_us);
                    }
                    if let Some(probe) = entry.pending_probe {
                        if quic.acks_rx >= probe.started_acks.saturating_add(MIN_ACKS_FOR_SRTT) {
                            entry.pending_probe = None;
                            if probe.mh_rtt_us > quic.rtt_us {
                                stats.exits_srtt += 1;
                                suppress_pair(suppressed, (probe.entry_wire, probe.exit_wire), now);
                            }
                        } else if now >= probe.deadline {
                            entry.pending_probe = None;
                        }
                    }
                }

                if entry.pending_probe.is_none() {
                    if let Some((route, flow)) = maybe_enter_multihop(
                        now,
                        self_home,
                        relays,
                        eligible_offers,
                        *entitled,
                        suppressed,
                        input,
                    ) {
                        rx_insert.push((peer, Arc::clone(&route.counters)));
                        updates.push((peer, Some(route.clone())));
                        tracing::debug!(
                            peer = %short_peer_hex(&peer),
                            entry = %route.entry_relay.as_str(),
                            via_ms = flow.via_us / 1_000,
                            direct_ms = flow.exit_direct_us / 1_000,
                            "entered multihop route"
                        );
                        entry.active = Some((route, flow));
                        stats.entries += 1;
                    } else if *entitled && !eligible_offers.is_empty() {
                        tracing::trace!(
                            peer = %short_peer_hex(&peer),
                            self_home = ?self_home.map(|r| r.as_str()),
                            peer_home = ?input.home_relay.as_ref().map(|r| r.as_str()),
                            direct_active = input.direct_active,
                            entry_rtt = ?self_home.and_then(|r| relays.get(r)).map(|m| (m.udp_ready, m.rtt_us)),
                            exit_rtt = ?input.home_relay.as_ref().and_then(|r| relays.get(r)).map(|m| (m.udp_ready, m.rtt_us)),
                            "skipped multihop entry"
                        );
                    }
                }
            }
        }

        stats.active_peers = peers.values().filter(|p| p.active.is_some()).count();
        let has_flows = stats.active_peers > 0;
        drop(inner);

        if !rx_insert.is_empty() || !rx_remove.is_empty() {
            let mut rx = self.active_rx.write().expect("multihop active rx");
            for peer in rx_remove {
                rx.remove(&peer);
            }
            for (peer, counters) in rx_insert {
                rx.insert(peer, counters);
            }
        }

        (has_flows, updates)
    }

    /// Notes one relayed `RECV` packet delivered from `peer`.
    pub fn note_relayed_rx(&self, peer: &PeerKey) {
        if let Some(counters) = self.active_rx.read().expect("multihop active rx").get(peer) {
            counters.relayed_rx.fetch_add(1, Ordering::Relaxed);
        }
    }

    /// Increments the global `0x2B MULTIHOP_SEND` counter.
    pub fn note_packet_sent(&self) {
        self.packets_sent.fetch_add(1, Ordering::Relaxed);
    }

    /// Snapshot of multihop selection and failover counters.
    pub fn stats(&self) -> MultihopStats {
        let mut stats = self.inner.lock().expect("multihop state").stats;
        stats.packets_sent = self.packets_sent.load(Ordering::Relaxed);
        stats
    }

    /// True if multihop is enabled and offered by the current network map.
    pub fn has_eligible_offers(&self) -> bool {
        let inner = self.inner.lock().expect("multihop state");
        inner.entitled && !inner.eligible_offers.is_empty()
    }
}

#[derive(Debug, Clone, Copy)]
enum ExitKind {
    Revoked,
    Unhealthy,
    Hysteresis,
    Stall,
    Srtt,
    BenchmarkOrdinary(PendingOrdinaryProbe),
}

fn offers_latency_gain(via_us: u64, direct_us: u64) -> bool {
    // Enter multihop strictly when `via < 0.85 * direct` and `direct - via >= 10 ms`.
    direct_us >= via_us.saturating_add(MIN_GAIN_US)
        && via_us.saturating_mul(20) < direct_us.saturating_mul(17)
}

fn suppress_pair(
    suppressed: &mut HashMap<(RelayWireId, RelayWireId), Instant>,
    pair: (RelayWireId, RelayWireId),
    now: Instant,
) {
    if suppressed.len() >= MAX_SUPPRESSED_PAIRS {
        if let Some(oldest) = suppressed
            .iter()
            .min_by_key(|(_, until)| *until)
            .map(|(key, _)| *key)
        {
            suppressed.remove(&oldest);
        }
    }
    suppressed.insert(pair, now + SUPPRESS_DURATION);
}

fn evaluate_active_peer(
    now: Instant,
    self_home: Option<&RelayId>,
    relays: &HashMap<RelayId, RelayMeasurement>,
    eligible_offers: &HashMap<(RelayWireId, RelayWireId), u16>,
    entitled: bool,
    input: &PeerInput,
    entry: &mut PeerState,
) -> Option<ExitKind> {
    let (ref route, ref mut flow) = entry.active.as_mut()?;
    if !entitled || input.direct_active {
        return Some(ExitKind::Revoked);
    }
    if self_home != Some(&route.entry_relay) {
        return Some(ExitKind::Revoked);
    }
    let Some(peer_home) = input.home_relay.as_ref() else {
        return Some(ExitKind::Revoked);
    };
    if *peer_home == route.entry_relay {
        return Some(ExitKind::Revoked);
    }
    let Some(exit_measure) = relays.get(peer_home) else {
        return Some(ExitKind::Revoked);
    };
    if exit_measure.wire_id != flow.exit_wire {
        return Some(ExitKind::Revoked);
    }
    let Some(&predicted_ms) = eligible_offers.get(&(flow.entry_relay_wire, flow.exit_wire)) else {
        return Some(ExitKind::Revoked);
    };
    let Some(entry_measure) = relays.get(&route.entry_relay) else {
        return Some(ExitKind::Unhealthy);
    };
    if !entry_measure.udp_ready || entry_measure.wire_id != flow.entry_relay_wire {
        return Some(ExitKind::Unhealthy);
    }
    if let (Some(entry_rtt_us), Some(exit_rtt_us)) = (entry_measure.rtt_us, exit_measure.rtt_us) {
        flow.via_us = entry_rtt_us.saturating_add(u64::from(predicted_ms).saturating_mul(1_000));
        flow.exit_direct_us = exit_rtt_us;
    }

    // Signal 1: outbound multihop traffic advancing without inbound relayed RX.
    let tx = route.counters.tx_packets.load(Ordering::Relaxed);
    let rx = route.counters.relayed_rx.load(Ordering::Relaxed);
    let stall_window = STALL_TIMEOUT.max(Duration::from_micros(flow.via_us.saturating_mul(3)));
    if rx > flow.last_rx {
        flow.last_rx = rx;
        flow.unanswered_tx = None;
    } else if tx > flow.last_tx {
        // A lone trailing ACK is never answered, and must not pair with what is
        // sent after an idle period.
        flow.unanswered_tx = Some(match flow.unanswered_tx {
            Some((since, more)) if more || now.saturating_duration_since(since) <= stall_window => {
                (since, true)
            }
            _ => (now, false),
        });
    }
    if let Some((since, true)) = flow.unanswered_tx {
        if now.saturating_duration_since(since) >= stall_window {
            return Some(ExitKind::Stall);
        }
    }

    // Signal 2: asymmetric QUIC packet loss without peer ACKs (protects when the
    // peer already failed over and keeps delivering packets over single-hop).
    if let Some(quic) = input.quic {
        if quic.acks_rx > flow.last_acks {
            flow.last_acks = quic.acks_rx;
            flow.unacked_since = None;
            flow.lost_at_unacked = quic.lost_packets;
        } else if tx > flow.last_tx || flow.unacked_since.is_some() {
            if flow.unacked_since.is_none() {
                flow.unacked_since = Some(now);
                flow.lost_at_unacked = quic.lost_packets;
            } else if let Some(since) = flow.unacked_since {
                if quic.lost_packets > flow.lost_at_unacked
                    && now.saturating_duration_since(since) >= stall_window
                {
                    return Some(ExitKind::Stall);
                }
            }
        }

        // Signal 3: QUIC smoothed RTT degrades worse than ordinary path.
        if quic.acks_rx >= flow.enter_acks.saturating_add(MIN_ACKS_FOR_SRTT) && quic.rtt_us > 0 {
            let min_mh = flow
                .min_mh_rtt_us
                .map_or(quic.rtt_us, |prev| prev.min(quic.rtt_us));
            flow.min_mh_rtt_us = Some(min_mh);
            if let Some(ordinary_us) = entry.ordinary_quic_rtt_us {
                if quic.rtt_us > ordinary_us {
                    return Some(ExitKind::Srtt);
                }
            } else {
                let estimated_ordinary =
                    min_mh.saturating_add(flow.exit_direct_us.saturating_sub(flow.via_us));
                if quic.rtt_us > estimated_ordinary {
                    return Some(ExitKind::Srtt);
                }
                if !flow.checked_vs_direct {
                    flow.checked_vs_direct = true;
                    if quic.rtt_us > flow.exit_direct_us {
                        return Some(ExitKind::BenchmarkOrdinary(PendingOrdinaryProbe {
                            entry_wire: flow.entry_relay_wire,
                            exit_wire: flow.exit_wire,
                            mh_rtt_us: quic.rtt_us,
                            started_acks: quic.acks_rx,
                            deadline: now + PROBE_TIMEOUT,
                        }));
                    }
                }
            }
        }
    }
    flow.last_tx = tx;

    // After the 10-minute hold expires, re-check whether the offer still wins.
    if now >= flow.hold_until && !offers_latency_gain(flow.via_us, flow.exit_direct_us) {
        return Some(ExitKind::Hysteresis);
    }
    None
}

fn maybe_enter_multihop(
    now: Instant,
    self_home: Option<&RelayId>,
    relays: &HashMap<RelayId, RelayMeasurement>,
    eligible_offers: &HashMap<(RelayWireId, RelayWireId), u16>,
    entitled: bool,
    suppressed: &HashMap<(RelayWireId, RelayWireId), Instant>,
    input: &PeerInput,
) -> Option<(ActivePeerRoute, ActiveFlow)> {
    if !entitled || input.direct_active || eligible_offers.is_empty() {
        return None;
    }
    let entry_id = self_home?;
    let exit_id = input.home_relay.as_ref()?;
    if entry_id == exit_id {
        return None;
    }
    let entry_measure = relays.get(entry_id)?;
    let exit_measure = relays.get(exit_id)?;
    if !entry_measure.udp_ready {
        return None;
    }
    let entry_rtt_us = entry_measure.rtt_us?;
    let exit_rtt_us = exit_measure.rtt_us?;
    let pair = (entry_measure.wire_id, exit_measure.wire_id);
    if pair.0 == pair.1 || suppressed.get(&pair).is_some_and(|until| *until > now) {
        return None;
    }
    let &predicted_ms = eligible_offers.get(&pair)?;
    let via_us = entry_rtt_us.saturating_add(u64::from(predicted_ms).saturating_mul(1_000));
    let direct_us = exit_rtt_us;
    if !offers_latency_gain(via_us, direct_us) {
        return None;
    }
    let counters = Arc::new(MultihopFlowCounters::default());
    let (enter_acks, last_acks, lost_at_unacked) = match input.quic {
        Some(q) => (q.acks_rx, q.acks_rx, q.lost_packets),
        None => (0, 0, 0),
    };
    let route = ActivePeerRoute {
        entry_relay: entry_id.clone(),
        exit_wire: exit_measure.wire_id,
        counters,
    };
    let flow = ActiveFlow {
        entry_relay_wire: entry_measure.wire_id,
        exit_wire: exit_measure.wire_id,
        hold_until: now + HOLD_DURATION,
        via_us,
        exit_direct_us: direct_us,
        enter_acks,
        min_mh_rtt_us: None,
        last_tx: 0,
        last_rx: 0,
        unanswered_tx: None,
        last_acks,
        lost_at_unacked,
        unacked_since: None,
        checked_vs_direct: false,
    };
    Some((route, flow))
}

#[cfg(test)]
mod tests {
    use super::*;
    use latchet_proto::identity::{NetworkId, NodeId, NodeName, Tag};
    use latchet_proto::ip::EndpointAddr;
    use latchet_proto::netmap::{
        MultihopOffer, Network, Peer, Relay, RelayTicket, RelayTicketPayload, SelfNode,
    };
    use latchet_proto::policy::AllowList;
    use std::net::Ipv4Addr;

    fn relay(id: &str, key_byte: u8) -> Relay {
        Relay {
            id: RelayId::parse(id).unwrap(),
            key: NodeId::from_bytes([key_byte; 32]),
            udp: vec![EndpointAddr::new(
                Ipv4Addr::new(198, 51, 100, key_byte),
                7301,
            )],
            tcp: Vec::new(),
            region: "region".to_owned(),
            shared: false,
        }
    }

    fn peer_entry(key_byte: u8, name: &str, home: &str) -> Peer {
        Peer {
            key: NodeId::from_bytes([key_byte; 32]),
            name: NodeName::parse(name).unwrap(),
            ip6: latchet_proto::names::node_ip6(
                &NetworkId::from_bytes([0x11; 16]),
                &NodeId::from_bytes([key_byte; 32]),
            ),
            tags: vec![Tag::parse("app").unwrap()],
            online: true,
            paused: false,
            endpoints: Vec::new(),
            home_relay: Some(RelayId::parse(home).unwrap()),
            services: Vec::new(),
            allow_in: AllowList::empty(),
            allow_out: AllowList::empty(),
            lock: None,
            offers: Default::default(),
            shared: false,
        }
    }

    fn sample_multihop_map(share: u16, predicted_ms: u16, mh_claim: bool) -> Netmap {
        let net_id = NetworkId::from_bytes([0x11; 16]);
        let self_id = NodeId::from_bytes([0x01; 32]);
        let ra = relay("r1", 0x10);
        let rc = relay("r3", 0x30);
        let offer = MultihopOffer {
            entry: relay_wire_id(ra.key),
            exit: relay_wire_id(rc.key),
            predicted_ms,
            share,
        };
        let mut ticket = RelayTicketPayload::new(self_id, net_id, 4_000_000_000);
        if mh_claim {
            ticket.mh = Some(true);
        }
        Netmap {
            version: 1,
            network: Network {
                id: net_id,
                suffix: "latchet.internal".to_owned(),
            },
            self_node: SelfNode {
                key: self_id,
                name: NodeName::parse("self").unwrap(),
                ip6: latchet_proto::names::node_ip6(&NetworkId::from_bytes([0x11; 16]), &self_id),
                tags: Vec::new(),
                expires_at: None,
                routes_out: None,
                routes_in: None,
            },
            peers: vec![peer_entry(0x02, "peer-e", "r3")],
            relays: vec![ra, rc],
            relay_ticket: RelayTicket::from_raw(&serde_json::to_vec(&ticket).unwrap(), &[0u8; 64]),
            endpoints: Vec::new(),
            server_time: 1_760_000_000,
            server_key_next: None,
            lock_policy: None,
            names: None,
            multihop_offers: Some(vec![offer]),
        }
    }

    fn relay_map(entry_rtt_ms: u64, exit_rtt_ms: u64) -> HashMap<RelayId, RelayMeasurement> {
        let mut out = HashMap::new();
        out.insert(
            RelayId::parse("r1").unwrap(),
            RelayMeasurement {
                wire_id: relay_wire_id(NodeId::from_bytes([0x10; 32])),
                udp_ready: true,
                rtt_us: Some(entry_rtt_ms * 1_000),
            },
        );
        out.insert(
            RelayId::parse("r3").unwrap(),
            RelayMeasurement {
                wire_id: relay_wire_id(NodeId::from_bytes([0x30; 32])),
                udp_ready: true,
                rtt_us: Some(exit_rtt_ms * 1_000),
            },
        );
        out
    }

    fn peer_in(home: &str, direct: bool, quic: Option<PeerQuicStats>) -> PeerInput {
        PeerInput {
            peer: [0x02; 32],
            direct_active: direct,
            home_relay: Some(RelayId::parse(home).unwrap()),
            quic,
        }
    }

    #[test]
    fn gating_checks_mh_claim_and_share_hash() {
        let router = MultihopRouter::new();
        let no_mh = sample_multihop_map(1000, 5, false);
        assert!(!router.on_netmap(&no_mh).0);

        let zero_share = sample_multihop_map(0, 5, true);
        assert!(!router.on_netmap(&zero_share).0);

        let full_share = sample_multihop_map(1000, 5, true);
        assert!(router.on_netmap(&full_share).0);
    }

    #[test]
    fn enters_only_when_rtt_gain_meets_threshold_and_holds_hysteresis() {
        assert!(!offers_latency_gain(85_000, 100_000));
        assert!(!offers_latency_gain(80_000, 89_000));
        assert!(offers_latency_gain(79_000, 100_000));
        assert!(offers_latency_gain(10_000, 20_000));

        let router = MultihopRouter::new();
        let map = sample_multihop_map(1000, 10, true);
        assert!(router.on_netmap(&map).0);

        let r1 = RelayId::parse("r1").unwrap();
        let now = Instant::now();
        // entry=2ms, predicted=10ms => via=12ms; direct=21ms (gain=9ms < 10ms) -> stays single-hop.
        let (_, upd) = router.evaluate(
            now,
            Some(&r1),
            &relay_map(2, 21),
            &[peer_in("r3", false, None)],
        );
        assert!(upd.is_empty());

        // direct=150ms => via=12ms < 127.5ms & gain=138ms -> enters multihop.
        let (has_flows, upd) = router.evaluate(
            now,
            Some(&r1),
            &relay_map(2, 150),
            &[peer_in("r3", false, None)],
        );
        assert!(has_flows);
        assert_eq!(upd.len(), 1);
        assert!(upd[0].1.is_some());

        // Inside 600s hold, even if direct relay RTT tightens to 21ms, choice is held.
        let t_hold = now + Duration::from_secs(300);
        let (has_flows, upd) = router.evaluate(
            t_hold,
            Some(&r1),
            &relay_map(2, 21),
            &[peer_in("r3", false, None)],
        );
        assert!(has_flows);
        assert!(upd.is_empty());

        // After 600s hold, reduced gain triggers clean hysteresis exit without suppression.
        let t_expired = now + HOLD_DURATION;
        let (has_flows, upd) = router.evaluate(
            t_expired,
            Some(&r1),
            &relay_map(2, 21),
            &[peer_in("r3", false, None)],
        );
        assert!(!has_flows);
        assert!(matches!(upd.as_slice(), [(peer, None)] if *peer == [0x02; 32]));
        assert_eq!(router.stats().exits_hysteresis, 1);

        // Not suppressed: if direct degrades back to 150ms right away, re-enters cleanly.
        let (has_flows, _) = router.evaluate(
            t_expired,
            Some(&r1),
            &relay_map(2, 150),
            &[peer_in("r3", false, None)],
        );
        assert!(has_flows);
    }

    #[test]
    fn stalls_and_asymmetric_loss_trigger_bounded_failover_and_cooldown() {
        let router = MultihopRouter::new();
        let map = sample_multihop_map(1000, 10, true);
        router.on_netmap(&map);
        let r1 = RelayId::parse("r1").unwrap();
        let relays = relay_map(2, 150);
        let t0 = Instant::now();

        let (_, upd) = router.evaluate(t0, Some(&r1), &relays, &[peer_in("r3", false, None)]);
        let route = upd[0].1.clone().unwrap();

        // Purely idle flow never false-triggers stall even after several seconds.
        let (has_flows, _) = router.evaluate(
            t0 + Duration::from_secs(10),
            Some(&r1),
            &relays,
            &[peer_in("r3", false, None)],
        );
        assert!(has_flows);

        // Outbound packets advance while inbound RX stays silent for >= 1.5s -> fails over!
        route.counters.tx_packets.fetch_add(5, Ordering::Relaxed);
        let t_tx = t0 + Duration::from_secs(10);
        let (has_flows, _) =
            router.evaluate(t_tx, Some(&r1), &relays, &[peer_in("r3", false, None)]);
        assert!(has_flows);
        route.counters.tx_packets.fetch_add(2, Ordering::Relaxed);
        let (has_flows, upd) = router.evaluate(
            t_tx + STALL_TIMEOUT,
            Some(&r1),
            &relays,
            &[peer_in("r3", false, None)],
        );
        assert!(!has_flows);
        assert!(matches!(upd.as_slice(), [(peer, None)] if *peer == [0x02; 32]));
        assert_eq!(router.stats().exits_stall, 1);

        // Cooldown prevents re-entry before 3600s, then lifts after 3600s.
        let (has_flows, _) = router.evaluate(
            t_tx + STALL_TIMEOUT + Duration::from_secs(100),
            Some(&r1),
            &relays,
            &[peer_in("r3", false, None)],
        );
        assert!(!has_flows);
        let (has_flows, mut upd2) = router.evaluate(
            t_tx + STALL_TIMEOUT + SUPPRESS_DURATION,
            Some(&r1),
            &relays,
            &[peer_in("r3", false, None)],
        );
        assert!(has_flows);
        let route2 = upd2.pop().unwrap().1.unwrap();

        // Asymmetric stall: peer sends us packets (relayed_rx advances), but our outbound
        // packets lose QUIC ACKs and trigger packet loss detection.
        let t_asym = t_tx + STALL_TIMEOUT + SUPPRESS_DURATION;
        let q0 = PeerQuicStats {
            rtt_us: 15_000,
            sent_packets: 10,
            lost_packets: 0,
            acks_rx: 5,
            ..Default::default()
        };
        router.evaluate(
            t_asym,
            Some(&r1),
            &relays,
            &[peer_in("r3", false, Some(q0))],
        );
        route2.counters.tx_packets.fetch_add(3, Ordering::Relaxed);
        route2.counters.relayed_rx.fetch_add(3, Ordering::Relaxed);
        router.evaluate(
            t_asym + Duration::from_millis(250),
            Some(&r1),
            &relays,
            &[peer_in("r3", false, Some(q0))],
        );

        route2.counters.tx_packets.fetch_add(3, Ordering::Relaxed);
        route2.counters.relayed_rx.fetch_add(3, Ordering::Relaxed);
        let q_lost = PeerQuicStats {
            rtt_us: 15_000,
            sent_packets: 12,
            lost_packets: 2,
            acks_rx: 5,
            ..Default::default()
        };
        let (has_flows, _) = router.evaluate(
            t_asym + Duration::from_millis(250) + STALL_TIMEOUT,
            Some(&r1),
            &relays,
            &[peer_in("r3", false, Some(q_lost))],
        );
        assert!(!has_flows);
        assert_eq!(router.stats().exits_stall, 2);
    }

    #[test]
    fn a_lone_acknowledgement_before_a_quiet_period_is_no_stall() {
        let router = MultihopRouter::new();
        router.on_netmap(&sample_multihop_map(1000, 10, true));
        let r1 = RelayId::parse("r1").unwrap();
        let relays = relay_map(2, 150);
        let peers = [peer_in("r3", false, None)];
        let t0 = Instant::now();
        let (_, upd) = router.evaluate(t0, Some(&r1), &relays, &peers);
        let route = upd[0].1.clone().unwrap();

        route.counters.tx_packets.fetch_add(1, Ordering::Relaxed);
        router.evaluate(t0, Some(&r1), &relays, &peers);
        let quiet = t0 + Duration::from_secs(10);
        assert!(router.evaluate(quiet, Some(&r1), &relays, &peers).0);
        // The next request, whose answer is not there yet.
        route.counters.tx_packets.fetch_add(1, Ordering::Relaxed);
        assert!(router.evaluate(quiet, Some(&r1), &relays, &peers).0);
        assert_eq!(router.stats().exits_stall, 0);
    }

    #[test]
    fn quic_srtt_degradation_exits_and_suppresses_pair() {
        let router = MultihopRouter::new();
        let r1 = RelayId::parse("r1").unwrap();
        let relays = relay_map(2, 150);
        let t0 = Instant::now();

        // Run single-hop first with 4 ACKs establishing ordinary baseline = 140 ms.
        router.evaluate(
            t0,
            Some(&r1),
            &relays,
            &[peer_in(
                "r3",
                false,
                Some(PeerQuicStats {
                    rtt_us: 140_000,
                    sent_packets: 10,
                    lost_packets: 0,
                    acks_rx: 4,
                    ..Default::default()
                }),
            )],
        );

        let map = sample_multihop_map(1000, 10, true);
        router.on_netmap(&map);
        let (has_flows, _) = router.evaluate(
            t0,
            Some(&r1),
            &relays,
            &[peer_in(
                "r3",
                false,
                Some(PeerQuicStats {
                    rtt_us: 140_000,
                    sent_packets: 10,
                    lost_packets: 0,
                    acks_rx: 4,
                    ..Default::default()
                }),
            )],
        );
        assert!(has_flows);

        // First 2 ACKs stay tolerated; at 7 ACKs (4 + 3) if QUIC SRTT is 160ms > 140ms, revert!
        let (has_flows, _) = router.evaluate(
            t0 + Duration::from_secs(1),
            Some(&r1),
            &relays,
            &[peer_in(
                "r3",
                false,
                Some(PeerQuicStats {
                    rtt_us: 160_000,
                    sent_packets: 12,
                    lost_packets: 0,
                    acks_rx: 6,
                    ..Default::default()
                }),
            )],
        );
        assert!(has_flows);

        let (has_flows, _) = router.evaluate(
            t0 + Duration::from_secs(2),
            Some(&r1),
            &relays,
            &[peer_in(
                "r3",
                false,
                Some(PeerQuicStats {
                    rtt_us: 160_000,
                    sent_packets: 14,
                    lost_packets: 0,
                    acks_rx: 7,
                    ..Default::default()
                }),
            )],
        );
        assert!(!has_flows);
        assert_eq!(router.stats().exits_srtt, 1);

        // Suppressed for 1 hour.
        let (has_flows, _) = router.evaluate(
            t0 + Duration::from_secs(120),
            Some(&r1),
            &relays,
            &[peer_in("r3", false, None)],
        );
        assert!(!has_flows);
    }

    #[test]
    fn direct_path_and_map_withdrawal_clear_multihop_without_cooldown() {
        let router = MultihopRouter::new();
        let map = sample_multihop_map(1000, 10, true);
        router.on_netmap(&map);
        let r1 = RelayId::parse("r1").unwrap();
        let relays = relay_map(2, 150);
        let t0 = Instant::now();

        assert!(
            router
                .evaluate(t0, Some(&r1), &relays, &[peer_in("r3", false, None)])
                .0
        );
        // Direct path verified -> exits multihop immediately.
        assert!(
            !router
                .evaluate(
                    t0 + Duration::from_secs(1),
                    Some(&r1),
                    &relays,
                    &[peer_in("r3", true, None)]
                )
                .0
        );
        assert_eq!(router.stats().exits_revoked, 1);
        // Direct path lost -> re-enters immediately (not suppressed).
        assert!(
            router
                .evaluate(
                    t0 + Duration::from_secs(2),
                    Some(&r1),
                    &relays,
                    &[peer_in("r3", false, None)]
                )
                .0
        );
    }
}
