//! Node-side peer-relay client, daemon host hook trait, relayed end-to-end
//! `PING`/`PONG` probing, composite cost path selection, anti-flapping, stall
//! failover, and exponential cooldown (`docs/spec/peer-relay.md` §3–§12).
//!
//! This module lives in Apache-2.0 `latchet-core` and NEVER depends on
//! `latchet-relay-core`. Daemon host forwarding is injected by `latchet-cli` via
//! [`PeerRelayHost`], keeping SDK binaries (`latchet`, `latchet-ffi`) free of
//! relay-host code.

use std::collections::{HashMap, HashSet, VecDeque};
use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use latchet_proto::control::{PeerRelayCandidate, PeerRelaysEvent};
use latchet_proto::identity::{NetworkId, NodeId};
use latchet_proto::ip::EndpointAddr;
use latchet_proto::limits::MAX_PEER_RELAY_PAYLOAD;
use latchet_proto::netmap::{peer_relay_id, Netmap, PathInfo, PathKind, RelayId, RelayTicket};
use latchet_proto::path::{Ping, Pong, PATH_CALLME, PATH_PING, PATH_PONG, TX_ID_LEN};
use latchet_proto::relay::{
    auth_ok_signing_input, auth_signing_input, Auth, Hello, Nonce, RelayMessage, Send as RelaySend,
    COOKIE_LEN, NONCE_LEN, RELAY_AUTH_ERR, RELAY_AUTH_OK, RELAY_CHALLENGE, RELAY_KEEPALIVE_ACK,
    RELAY_PEER_GONE, RELAY_RECV,
};
use latchet_proto::sign::peer_relay_ticket_signing_input;
use ring::rand::{SecureRandom, SystemRandom};
use ring::signature::{self, Ed25519KeyPair, UnparsedPublicKey};

use crate::path::multihop::{PeerQuicStats, MIN_ACKS_FOR_SRTT};
use crate::server_key::ServerKeyTrust;
use crate::transport::udp::PeerKey;

/// Delay before sending `peer_relay_wake` if direct UDP `HELLO` goes unanswered (§3.3).
pub const DIRECT_PUNCH_DELAY: Duration = Duration::from_millis(300);
/// Delay before falling back from direct UDP `HELLO` to chained `ViaPlatformRelay` (§6.1).
pub const CHAINED_FALLBACK_DELAY: Duration = Duration::from_secs(1);
/// Wake grace window after sending `peer_relay_wake`: `PEER_GONE` does not trigger cooldown (§7.1).
pub const WAKE_GRACE_WINDOW: Duration = Duration::from_secs(3);
/// Probe retry spacing while waiting for the peer to attach during wake grace (§7.1).
pub const WAKE_PROBE_INTERVAL: Duration = Duration::from_millis(500);
/// Steady-state probe interval on active/competing relayed paths.
pub const RELAY_PROBE_INTERVAL: Duration = Duration::from_secs(2);
/// Idle session expiry when no active QUIC connection uses a peer relay (§7.1).
pub const IDLE_SESSION_TIMEOUT: Duration = Duration::from_secs(60);
/// Minimum hold window after a performance-based switch to a healthy path (§7.3).
pub const PEER_RELAY_HOLD: Duration = Duration::from_secs(30);
/// Hysteresis relative improvement threshold (at least 20% better, §7.3).
pub const HYSTERESIS_RATIO: f64 = 0.80;
/// Hysteresis minimum absolute improvement in milliseconds (§7.3).
pub const HYSTERESIS_MIN_GAIN_MS: f64 = 10.0;
/// Loss percentage at or above which a path is marked degraded (§7.2).
pub const DEGRADED_LOSS_PCT: f64 = 20.0;
/// Minimum completed probe samples before a competing path can trigger a performance switch (§7.3).
pub const MIN_CONFIRM_SAMPLES: u32 = 3;
/// Minimum sent-packet delta in one QUIC window before updating loss_pct (§7.2).
pub const MIN_QUIC_SENT_DELTA: u64 = 20;
/// Duration of dual-send transition on failover from a suspect peer relay (§7.4).
pub const FAILOVER_DUAL_SEND: Duration = Duration::from_secs(2);
/// Initial cooldown after peer-relay failover (§7.4).
pub const COOLDOWN_INITIAL: Duration = Duration::from_secs(30);
/// Maximum exponential cooldown (§7.4).
pub const COOLDOWN_MAX: Duration = Duration::from_secs(600);
/// Maximum tracked cooldown entries per node (§7.4).
pub const MAX_COOLDOWN_ENTRIES: usize = 64;
/// Ticket remaining-lifetime threshold below which clients re-authenticate (§4.3).
pub const TICKET_REAUTH_MARGIN_SECS: u64 = 600;
/// Maximum outstanding relayed PINGs tracked per node.
const MAX_PENDING_PINGS: usize = 256;
/// Window size for relayed probe sliding loss percentage (§7.2).
const PROBE_LOSS_WINDOW: usize = 8;
/// Re-transmit interval during HELLO/AUTH handshake.
const HANDSHAKE_RETRY: Duration = Duration::from_millis(250);
/// Maximum timestamp skew accepted on relayed `PING` (§7.2).
const PING_MAX_SKEW_SECS: u64 = 60;
/// Number of missed `KEEPALIVE_ACK`s before declaring a peer-relay session lost (§7.4).
const MAX_MISSED_KEEPALIVES: u8 = 3;

/// Class bias added to composite path cost (`docs/spec/peer-relay.md` §7.2).
pub const BIAS_DIRECT_MS: f64 = 0.0;
/// Direct UDP peer relay class bias.
pub const BIAS_PEER_RELAY_DIRECT_MS: f64 = 5.0;
/// Chained peer relay + platform relay class bias.
pub const BIAS_PEER_RELAY_CHAINED_MS: f64 = 10.0;
/// Platform relay UDP class bias.
pub const BIAS_PLATFORM_UDP_MS: f64 = 15.0;
/// Platform relay TCP/TLS fallback class bias.
pub const BIAS_PLATFORM_TCP_MS: f64 = 50.0;

/// Host-side aggregate statistics snapshot reported in `latchet status` (§9.2).
/// Never carries client `NodeId`s, IP addresses, or tickets.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct PeerRelayHostStats {
    /// Active authenticated hosted sessions.
    pub active_sessions: usize,
    /// Configured session cap (`64` by default).
    pub max_sessions: usize,
    /// Total forwarded payload bytes received.
    pub forwarded_bytes_in: u64,
    /// Total forwarded payload bytes transmitted.
    pub forwarded_bytes_out: u64,
    /// Total forwarded payload packets.
    pub forwarded_packets: u64,
    /// Recent aggregate forwarding rate in bytes per second.
    pub rate_bps: u64,
    /// Configured aggregate byte-rate cap in bytes per second (`10 MiB/s` default).
    pub cap_bps: u64,
    /// Packets dropped due to rate limits.
    pub dropped_rate_limit: u64,
}

/// Minimal daemon-only host hook installed by `latchet-cli` on `PathLayer` (§12.2).
///
/// SDKs (`latchet`, `latchet-ffi`) never install a host and never link `latchet-relay-core`.
pub trait PeerRelayHost: Send + Sync + 'static {
    /// Updates whether the control plane permits hosting (`host_allowed`) along
    /// with the node's current network ID and trusted server keys. When `allowed`
    /// is `false`, clears all hosted sessions immediately.
    fn set_host_state(&self, allowed: bool, local_net: Option<NetworkId>, server_keys: &[NodeId]);

    /// Handles a direct UDP node-to-relay datagram (`0x20`, `0x23`, `0x26`, `0x29`).
    /// Emits direct UDP replies/forwards via `emit_udp` (non-blocking `try_send_to`)
    /// or chained platform-relay frames via `emit_platform`.
    fn on_udp_datagram(
        &self,
        source: SocketAddr,
        datagram: &[u8],
        emit_udp: &mut dyn FnMut(SocketAddr, &[u8]),
        emit_platform: &mut dyn FnMut(NodeId, NodeId, &[u8]),
    );

    /// Handles a chained node-to-relay frame arriving inside an authenticated
    /// platform relay `0x27 RECV(src = peer, payload)`.
    fn on_platform_recv(
        &self,
        platform_relay: NodeId,
        peer: NodeId,
        payload: &[u8],
        emit_udp: &mut dyn FnMut(SocketAddr, &[u8]),
        emit_platform: &mut dyn FnMut(NodeId, NodeId, &[u8]),
    );

    /// Handles a control-plane `peer_relay_punch` (`kind: "punch"`) event,
    /// emitting stateless `CHALLENGE` datagrams subject to host rate limits and
    /// destination address filtering.
    fn on_punch(
        &self,
        node: NodeId,
        nonce: Nonce,
        addrs: &[EndpointAddr],
        own_addrs: &[EndpointAddr],
        emit_udp: &mut dyn FnMut(SocketAddr, &[u8]),
    );

    /// Evicts a chained client session when the platform relay reports `PEER_GONE(dst = peer)`.
    fn on_platform_peer_gone(&self, platform_relay: NodeId, peer: NodeId);

    /// Periodic housekeeping (expires idle/ticket-expired hosted sessions and rolls rate window).
    fn tick(&self);

    /// Read-only aggregate host statistics (zero client metadata).
    fn stats(&self) -> PeerRelayHostStats;
}

/// Computes the composite path cost (`docs/spec/peer-relay.md` §7.2).
pub fn composite_cost_ms(srtt_ms: f64, loss_pct: f64, class_bias_ms: f64) -> f64 {
    srtt_ms + (loss_pct * 50.0) + class_bias_ms
}

/// Computes the adaptive stall window: `clamp(max(2000 ms, 3 * srtt_ms), 2000 ms, 5000 ms)` (§7.4).
pub fn stall_window(srtt_ms: Option<f64>) -> Duration {
    let base = srtt_ms.map(|s| (s * 3.0).round() as u64).unwrap_or(2_000);
    Duration::from_millis(base.clamp(2_000, 5_000))
}

/// Returns whether a competing healthy path beats the active healthy path under
/// the 20% relative and 10 ms absolute hysteresis margin (§7.3).
pub fn beats_with_hysteresis(new_cost_ms: f64, active_cost_ms: f64) -> bool {
    new_cost_ms <= active_cost_ms * HYSTERESIS_RATIO
        && (active_cost_ms - new_cost_ms) >= HYSTERESIS_MIN_GAIN_MS
}

/// Returns whether a newly verified direct path should upgrade over the active
/// relayed path (no hold window, no hysteresis margin: `direct_cost_ms <= active_cost_ms`, §7.3).
pub fn direct_recovery_upgrades(
    direct_cost_ms: f64,
    direct_loss_pct: f64,
    active_cost_ms: f64,
    active_loss_pct: f64,
) -> bool {
    if direct_loss_pct >= DEGRADED_LOSS_PCT && active_loss_pct < DEGRADED_LOSS_PCT {
        return false;
    }
    direct_cost_ms <= active_cost_ms
}

/// Side effects returned by [`PeerRelayManager`] for `PathLayer` to execute on sockets/control.
#[derive(Debug)]
pub enum ClientAction {
    /// Send raw bytes directly over the node's data-plane UDP socket.
    SendUdp { to: SocketAddr, bytes: Vec<u8> },
    /// Send inner peer-relay bytes encapsulated over platform relay `relay_id` to `dst = peer_relay_key`.
    SendViaPlatformRelay {
        platform_relay: RelayId,
        peer_relay: NodeId,
        bytes: Vec<u8>,
    },
    /// Send a `peer_relay_wake` request on the control channel.
    ControlWake {
        relay: NodeId,
        peer: NodeId,
        nonce: Nonce,
    },
    /// Deliver an authenticated inner QUIC packet to `PeerSocket`.
    DeliverQuic { from: PeerKey, payload: Vec<u8> },
    /// Forward a signed `CALLME` arriving inside a peer-relay `RECV` to `DirectPath`.
    DeliverCallme {
        from: NodeId,
        source_hint: EndpointAddr,
        payload: Vec<u8>,
    },
}

/// Validated peer-relay candidate stored after layered verification (§5.4).
#[derive(Debug, Clone)]
pub struct ValidatedCandidate {
    /// Stable display/path identifier (`pr-<16 hex>`).
    pub id: RelayId,
    /// Peer-relay host public key.
    pub key: NodeId,
    /// Validated unicast UDP endpoints (`1..=4`).
    pub udp: Vec<EndpointAddr>,
    /// Advertised platform home relay for chaining (raw, before netmap reconciliation).
    pub raw_home_relay: Option<RelayId>,
    /// Reconciled platform home relay present in current `netmap.relays[]`.
    pub home_relay: Option<RelayId>,
    /// Raw scoped capable peers from `peer_relays`.
    pub raw_peers: Vec<NodeId>,
    /// Reconciled scoped peers present in current `netmap.peers[]`.
    pub peers: Vec<NodeId>,
    /// Signed `peer-relay-ticket/1` ticket.
    pub ticket: RelayTicket,
    /// Decoded ticket network ID.
    pub ticket_net: NetworkId,
    /// Decoded ticket expiry (UNIX seconds).
    pub ticket_exp: u64,
}

impl ValidatedCandidate {
    /// True when this peer relay may be used for `peer`.
    pub fn allows_peer(&self, peer: NodeId) -> bool {
        self.raw_peers.is_empty() || self.peers.contains(&peer)
    }
}

/// Session transport state of one peer relay client `R`.
#[derive(Debug, Clone)]
enum RelayLinkState {
    Idle,
    DirectHello {
        nonce: Nonce,
        started_at: Instant,
        last_sent_at: Instant,
        wake_sent: bool,
    },
    DirectAuth {
        addr: SocketAddr,
        cookie: [u8; COOKIE_LEN],
        nonce: Nonce,
        started_at: Instant,
        last_sent_at: Instant,
    },
    ChainedHello {
        platform_relay: RelayId,
        nonce: Nonce,
        started_at: Instant,
        last_sent_at: Instant,
    },
    ChainedAuth {
        platform_relay: RelayId,
        cookie: [u8; COOKIE_LEN],
        nonce: Nonce,
        started_at: Instant,
        last_sent_at: Instant,
    },
    ReadyDirect {
        addr: SocketAddr,
        keepalive: Duration,
        last_rx: Instant,
        last_keepalive_sent: Option<Instant>,
        keepalive_nonce: Option<Nonce>,
        missed_keepalives: u8,
        session_ticket_exp: u64,
        last_used: Instant,
    },
    ReadyChained {
        platform_relay: RelayId,
        keepalive: Duration,
        last_rx: Instant,
        last_keepalive_sent: Option<Instant>,
        keepalive_nonce: Option<Nonce>,
        missed_keepalives: u8,
        session_ticket_exp: u64,
        last_used: Instant,
    },
}

/// Active peer-relay session entry for one candidate host `R`.
#[derive(Debug)]
struct RelayEntry {
    candidate: ValidatedCandidate,
    state: RelayLinkState,
    /// Pending `SEND` nonces (`(nonce, dst, sent_at)`) so `PEER_GONE` is only
    /// accepted when it matches an outstanding `SEND` nonce (§7.4).
    pending_sends: VecDeque<(Nonce, NodeId, Instant)>,
    /// Peers currently waking on this relay (`peer -> wake_grace_until`).
    wake_grace: HashMap<NodeId, Instant>,
    /// Last wake request sent per peer so we respect wake grace & rate limits.
    last_wake_sent: HashMap<NodeId, Instant>,
    /// Re-authentication in flight on an already-ready session.
    reauth_cookie: Option<([u8; COOKIE_LEN], Nonce, Instant)>,
    reauth_hello: Option<(Nonce, Instant)>,
}

impl RelayEntry {
    fn new(candidate: ValidatedCandidate) -> Self {
        Self {
            candidate,
            state: RelayLinkState::Idle,
            pending_sends: VecDeque::new(),
            wake_grace: HashMap::new(),
            last_wake_sent: HashMap::new(),
            reauth_cookie: None,
            reauth_hello: None,
        }
    }

    fn is_ready(&self) -> bool {
        matches!(
            self.state,
            RelayLinkState::ReadyDirect { .. } | RelayLinkState::ReadyChained { .. }
        )
    }

    fn is_chained(&self) -> bool {
        matches!(self.state, RelayLinkState::ReadyChained { .. })
    }

    fn direct_addr(&self) -> Option<SocketAddr> {
        match self.state {
            RelayLinkState::ReadyDirect { addr, .. } | RelayLinkState::DirectAuth { addr, .. } => {
                Some(addr)
            }
            _ => None,
        }
    }

    fn record_send_nonce(&mut self, nonce: Nonce, dst: NodeId, now: Instant) {
        if self.pending_sends.len() >= 64 {
            self.pending_sends.pop_front();
        }
        self.pending_sends.push_back((nonce, dst, now));
    }

    fn matches_send_nonce(&mut self, nonce: Nonce, dst: NodeId) -> bool {
        if let Some(pos) = self
            .pending_sends
            .iter()
            .position(|(n, d, _)| *n == nonce && *d == dst)
        {
            self.pending_sends.remove(pos);
            true
        } else {
            false
        }
    }

    fn in_wake_grace(&self, peer: NodeId, now: Instant) -> bool {
        self.wake_grace.get(&peer).is_some_and(|&until| now < until)
    }
}

/// End-to-end probe and QUIC measurement for one `(relay_key, peer)` path.
#[derive(Debug, Clone, Default)]
pub struct PathMetrics {
    /// Smoothed RTT in milliseconds (EWMA α = 1/4).
    pub srtt_ms: Option<f64>,
    /// Sliding 8-probe loss percentage (`0.0..=100.0`), or active QUIC loss %.
    pub loss_pct: f64,
    /// Number of completed RTT samples.
    pub samples: u32,
    /// Recent 8 probe outcomes (`true` = answered, `false` = timed out).
    probe_window: VecDeque<bool>,
    /// Last time a probe `PING` was sent on this path.
    last_probe_sent: Option<Instant>,
    /// Last observed QUIC stats baseline when this path is active.
    quic_baseline: Option<PeerQuicStats>,
}

impl PathMetrics {
    /// Records one completed probe RTT sample and updates EWMA (`α = 1/4`) and loss window.
    pub fn record_probe_rtt(&mut self, rtt_ms: f64) {
        self.srtt_ms = Some(match self.srtt_ms {
            Some(prev) => prev * 0.75 + rtt_ms * 0.25,
            None => rtt_ms,
        });
        self.samples = self.samples.saturating_add(1);
        self.push_probe_outcome(true);
    }

    /// Records one timed-out probe and updates the 8-probe sliding loss percentage.
    pub fn record_probe_timeout(&mut self) {
        self.push_probe_outcome(false);
    }

    /// Updates `srtt_ms` and `loss_pct` from live QUIC stats (§7.2).
    /// `loss_pct` is updated only when `delta_sent >= 20`; `acks_rx` is never used as loss denominator.
    pub fn update_from_quic(&mut self, stats: PeerQuicStats) {
        if stats.acks_rx >= MIN_ACKS_FOR_SRTT && stats.rtt_us > 0 {
            let rtt_ms = stats.rtt_us as f64 / 1000.0;
            self.srtt_ms = Some(match self.srtt_ms {
                Some(prev) => prev * 0.75 + rtt_ms * 0.25,
                None => rtt_ms,
            });
            self.samples = self.samples.max(MIN_CONFIRM_SAMPLES);
        }
        if let Some(prev) = self.quic_baseline {
            let delta_sent = stats.sent_packets.saturating_sub(prev.sent_packets);
            let delta_lost = stats.lost_packets.saturating_sub(prev.lost_packets);
            if delta_sent >= MIN_QUIC_SENT_DELTA {
                self.loss_pct = ((delta_lost as f64 / delta_sent as f64) * 100.0).clamp(0.0, 100.0);
                self.quic_baseline = Some(stats);
            }
        } else {
            self.quic_baseline = Some(stats);
        }
    }

    fn push_probe_outcome(&mut self, answered: bool) {
        if self.probe_window.len() >= PROBE_LOSS_WINDOW {
            self.probe_window.pop_front();
        }
        self.probe_window.push_back(answered);
        let lost = self.probe_window.iter().filter(|&&ok| !ok).count();
        self.loss_pct = (lost as f64 / self.probe_window.len() as f64) * 100.0;
    }

    /// True when the path has enough samples to trigger a performance-based switch.
    pub fn is_confirmed(&self) -> bool {
        self.samples >= MIN_CONFIRM_SAMPLES && self.srtt_ms.is_some()
    }

    /// True when packet loss is at or above 20%.
    pub fn is_degraded(&self) -> bool {
        self.loss_pct >= DEGRADED_LOSS_PCT
    }
}

/// Active peer-relay selection and stall tracking for one peer `P`.
#[derive(Debug, Clone)]
pub struct ActivePeerRelay {
    /// Selected peer-relay host key.
    pub relay_key: NodeId,
    /// Stable display identifier (`pr-<16 hex>`).
    pub relay_id: RelayId,
    /// True if using `ViaPlatformRelay` chaining.
    pub chained: bool,
    /// When this selection became active (for 30s hold window).
    pub selected_at: Instant,
    /// First outbound QUIC send timestamp without an inbound packet from `P` on `relay_key`.
    pub tx_without_rx_since: Option<Instant>,
    /// Last QUIC stats seen while monitoring for unacknowledged loss stalls.
    pub stall_quic_base: Option<(u64, u64, Instant)>,
    /// Whether this path has carried established bidirectional traffic.
    pub established: bool,
    /// Grace window while Quinn steps MTU down from a higher prior-path MTU (e.g. 1350/1400)
    /// to <= 1280 bytes so locally dropped oversized packets are not blamed on the peer relay.
    pub oversized_drop_until: Option<Instant>,
}

/// Cooldown entry for a peer relay that failed or stalled (§7.4).
#[derive(Debug, Clone, Copy)]
struct Cooldown {
    until: Instant,
    next_duration: Duration,
}

/// Outstanding end-to-end relayed `PING` awaiting a matching `PONG`.
#[derive(Debug, Clone, Copy)]
struct PendingRelayedPing {
    relay_key: NodeId,
    peer: NodeId,
    sent_at: Instant,
}

/// Pure, synchronous state machine managing peer-relay client sessions,
/// relayed probing, composite-cost path selection, and failover.
pub struct PeerRelayManager {
    local: NodeId,
    signer: Ed25519KeyPair,
    server_keys: std::sync::Arc<ServerKeyTrust>,
    local_net: Option<NetworkId>,
    known_peers: HashSet<NodeId>,
    known_platform_relays: HashSet<RelayId>,
    last_applied_version: u64,
    host_allowed: bool,
    server_supported: bool,
    unsupported_peers: HashSet<NodeId>,
    relays: HashMap<NodeId, RelayEntry>,
    /// Per-peer metrics on each peer relay: `(relay_key, peer) -> PathMetrics`.
    metrics: HashMap<(NodeId, NodeId), PathMetrics>,
    /// Per-peer selected active peer relay (when a peer relay beats direct/platform).
    active: HashMap<NodeId, ActivePeerRelay>,
    /// Dual-send fallback window per peer after a peer-relay failover (§7.4 #4).
    failover_dual_until: HashMap<NodeId, Instant>,
    /// Whether peer previously had a verified direct path (for newly-verified direct recovery §7.3).
    had_direct: HashMap<NodeId, bool>,
    /// Exponential cooldown per failed peer relay (`30s..600s`, capped at 64 entries).
    cooldowns: HashMap<NodeId, Cooldown>,
    /// Single-use `tx_id` map for outstanding relayed `PING`s.
    pending_pings: HashMap<[u8; TX_ID_LEN], PendingRelayedPing>,
}

impl PeerRelayManager {
    /// Creates an empty peer-relay client manager for `local`.
    pub fn new(
        local: NodeId,
        seed: &[u8; 32],
        server_keys: std::sync::Arc<ServerKeyTrust>,
    ) -> Self {
        let signer = Ed25519KeyPair::from_seed_unchecked(seed).expect("valid node seed");
        Self {
            local,
            signer,
            server_keys,
            local_net: None,
            known_peers: HashSet::new(),
            known_platform_relays: HashSet::new(),
            last_applied_version: 0,
            host_allowed: false,
            server_supported: true,
            unsupported_peers: HashSet::new(),
            relays: HashMap::new(),
            metrics: HashMap::new(),
            active: HashMap::new(),
            failover_dual_until: HashMap::new(),
            had_direct: HashMap::new(),
            cooldowns: HashMap::new(),
            pending_pings: HashMap::new(),
        }
    }

    /// Resets per-connection control state on reconnect (version counter, server/peer support).
    pub fn on_control_reconnected(&mut self) {
        self.last_applied_version = 0;
        self.server_supported = true;
        self.unsupported_peers.clear();
    }

    /// Marks the server as 0.2.x (returned `unknown_method` on `set_peer_relay`, §11).
    pub fn on_server_unsupported(&mut self) {
        self.server_supported = false;
        self.host_allowed = false;
        self.relays.clear();
        self.active.clear();
    }

    /// True if the control server supports peer relays on the current connection.
    pub fn server_supported(&self) -> bool {
        self.server_supported
    }

    /// Latest `host_allowed` value received from the control plane.
    pub fn host_allowed(&self) -> bool {
        self.host_allowed
    }

    /// Current network ID from the last applied netmap.
    pub fn local_net(&self) -> Option<NetworkId> {
        self.local_net
    }

    /// True if any candidate peer relay is assigned.
    pub fn has_candidates(&self) -> bool {
        !self.relays.is_empty()
    }

    /// True if any peer currently routes through a peer relay or is in failover dual-send.
    pub fn has_active_or_dual(&self) -> bool {
        !self.active.is_empty() || !self.failover_dual_until.is_empty()
    }

    /// True if any peer-relay session or peer route currently needs 250 ms polling
    /// (false at idle so `home_relay_loop` keeps its 5 s idle cadence).
    pub fn has_live_work(&self) -> bool {
        !self.active.is_empty()
            || !self.failover_dual_until.is_empty()
            || self
                .relays
                .values()
                .any(|e| !matches!(e.state, RelayLinkState::Idle))
    }

    /// Marks a peer as non-peer-relay-capable (`peer_relay_wake` returned `unsupported`, §7.1).
    pub fn mark_peer_unsupported(&mut self, peer: NodeId) {
        self.unsupported_peers.insert(peer);
        self.active.remove(&peer);
    }

    /// Resets all cooldowns on a host network change (§7.4).
    pub fn on_network_change(&mut self) {
        self.cooldowns.clear();
        for entry in self.relays.values_mut() {
            if !matches!(entry.state, RelayLinkState::Idle) {
                entry.state = RelayLinkState::Idle;
                entry.reauth_cookie = None;
                entry.reauth_hello = None;
            }
        }
    }

    /// Updates reconciled `netmap` membership (`local_net`, `peers[]`, `relays[]`) per §5.4 step 4.
    pub fn on_netmap(&mut self, netmap: &Netmap) {
        self.local_net = Some(netmap.network.id);
        self.known_peers = netmap.peers.iter().map(|p| p.key).collect();
        self.known_platform_relays = netmap.relays.iter().map(|r| r.id.clone()).collect();
        self.relays
            .retain(|_, entry| entry.candidate.ticket_net == netmap.network.id);
        for entry in self.relays.values_mut() {
            entry.candidate.home_relay = entry
                .candidate
                .raw_home_relay
                .as_ref()
                .filter(|id| self.known_platform_relays.contains(*id))
                .cloned();
            entry.candidate.peers = entry
                .candidate
                .raw_peers
                .iter()
                .copied()
                .filter(|p| self.known_peers.contains(p))
                .collect();
        }
        self.active
            .retain(|peer, _| self.known_peers.contains(peer));
    }

    /// Applies a `peer_relays` push event using layered validation (§5.4).
    ///
    /// Returns `Some(host_allowed)` when `version` advanced so the caller can
    /// immediately update `PeerRelayHost::set_host_state`.
    pub fn apply_peer_relays(&mut self, event: PeerRelaysEvent) -> Option<bool> {
        if event.version <= self.last_applied_version {
            return None;
        }
        self.last_applied_version = event.version;
        self.host_allowed = event.host_allowed;

        let trusted_keys = self.server_keys.ticket_keys(unix_secs());
        let mut next_keys = HashSet::new();
        for raw in event.relays {
            if let Some(validated) = self.validate_candidate(raw, &trusted_keys) {
                let key = validated.key;
                next_keys.insert(key);
                if let Some(existing) = self.relays.get_mut(&key) {
                    // Reset cooldown if the server published updated UDP endpoints for R (§7.4).
                    if existing.candidate.udp != validated.udp {
                        self.cooldowns.remove(&key);
                    }
                    existing.candidate = validated;
                } else {
                    self.relays.insert(key, RelayEntry::new(validated));
                }
            }
        }

        // Remove peer relays dropped from the list and fail over any peer using them.
        self.relays.retain(|k, _| next_keys.contains(k));
        self.active
            .retain(|_, active| next_keys.contains(&active.relay_key));
        self.metrics
            .retain(|(relay_key, _), _| next_keys.contains(relay_key));

        Some(self.host_allowed)
    }

    fn validate_candidate(
        &self,
        raw: PeerRelayCandidate,
        trusted_keys: &[NodeId],
    ) -> Option<ValidatedCandidate> {
        if raw.key == self.local || raw.id != peer_relay_id(raw.key) {
            return None;
        }
        if raw.validate().is_err() {
            return None;
        }
        let payload_bytes = raw.ticket.payload_bytes().ok()?;
        let sig = raw.ticket.signature().ok()?;
        let signing_input = peer_relay_ticket_signing_input(&payload_bytes);
        let sig_ok = trusted_keys.iter().any(|server_key| {
            UnparsedPublicKey::new(&signature::ED25519, server_key.as_bytes())
                .verify(&signing_input, &sig)
                .is_ok()
        });
        if !sig_ok {
            return None;
        }
        let claims = raw.ticket.decoded_peer_relay_payload().ok()?;
        if claims.node != self.local || claims.relay != raw.key {
            return None;
        }
        if let Some(net) = self.local_net {
            if claims.net != net {
                return None;
            }
        }
        let home_relay = raw
            .home_relay
            .as_ref()
            .filter(|id| self.known_platform_relays.contains(*id))
            .cloned();
        let peers = raw
            .peers
            .iter()
            .copied()
            .filter(|p| self.known_peers.contains(p))
            .collect();
        Some(ValidatedCandidate {
            id: raw.id,
            key: raw.key,
            udp: raw.udp,
            raw_home_relay: raw.home_relay,
            home_relay,
            raw_peers: raw.peers,
            peers,
            ticket: raw.ticket,
            ticket_net: claims.net,
            ticket_exp: claims.exp,
        })
    }

    /// True if `relay_key` is currently an assigned peer relay candidate.
    pub fn has_candidate(&self, relay_key: NodeId) -> bool {
        self.relays.contains_key(&relay_key)
    }

    /// Finds the assigned peer-relay key matching a direct UDP source address,
    /// or matching an in-flight `DirectHello` nonce on a punched `0x21 CHALLENGE`.
    pub fn candidate_for_udp_or_challenge(
        &self,
        source: SocketAddr,
        datagram: &[u8],
    ) -> Option<NodeId> {
        if let Some(key) = self.candidate_for_udp(source) {
            return Some(key);
        }
        // When a NAT-behind peer relay answers a control-coordinated punch
        // from a different mapped port than its listed endpoint, match the
        // 16-byte nonce from our in-flight DirectHello.
        if datagram.first().copied() == Some(RELAY_CHALLENGE) && datagram.len() > NONCE_LEN {
            let mut nonce = [0u8; NONCE_LEN];
            nonce.copy_from_slice(&datagram[1..1 + NONCE_LEN]);
            return self
                .relays
                .iter()
                .find_map(|(&key, entry)| match &entry.state {
                    RelayLinkState::DirectHello {
                        nonce: expected, ..
                    } if *expected == nonce => Some(key),
                    _ => None,
                });
        }
        None
    }

    /// Finds the assigned peer-relay key matching a direct UDP source address.
    pub fn candidate_for_udp(&self, source: SocketAddr) -> Option<NodeId> {
        let ep = EndpointAddr::from_socket_addr(source)?;
        self.relays.iter().find_map(|(&key, entry)| {
            if entry.direct_addr() == Some(source) || entry.candidate.udp.contains(&ep) {
                Some(key)
            } else {
                None
            }
        })
    }

    /// Handles an authorized `peer_relay_punch` (`kind: "wake"`) event (§5.5 & §7.1).
    pub fn on_wake_event(
        &mut self,
        requesting_peer: NodeId,
        relay_key: NodeId,
        now: Instant,
    ) -> Vec<ClientAction> {
        if !self.known_peers.contains(&requesting_peer) {
            return Vec::new();
        }
        if !self.relays.contains_key(&relay_key) {
            return Vec::new();
        }
        self.activate_relay(relay_key, requesting_peer, false, now)
    }

    /// Lazily activates `relay_key` for `peer`, sending initial `HELLO`s and
    /// optionally triggering `peer_relay_wake` + the 3s wake grace window (§7.1).
    pub fn activate_relay(
        &mut self,
        relay_key: NodeId,
        peer: NodeId,
        send_wake: bool,
        now: Instant,
    ) -> Vec<ClientAction> {
        let mut actions = Vec::new();
        let Some(entry) = self.relays.get_mut(&relay_key) else {
            return actions;
        };
        if !entry.candidate.allows_peer(peer) {
            return actions;
        }
        let hello_nonce = match &entry.state {
            RelayLinkState::DirectHello { nonce, .. } => *nonce,
            _ => random_nonce(),
        };
        if send_wake {
            let can_wake = entry
                .last_wake_sent
                .get(&peer)
                .is_none_or(|&at| now.saturating_duration_since(at) >= Duration::from_secs(15));
            if can_wake {
                entry.wake_grace.insert(peer, now + WAKE_GRACE_WINDOW);
                entry.last_wake_sent.insert(peer, now);
                actions.push(ClientAction::ControlWake {
                    relay: relay_key,
                    peer,
                    nonce: hello_nonce,
                });
            }
        }
        match &mut entry.state {
            RelayLinkState::Idle => {
                let hello = encode_hello(hello_nonce, self.local);
                for ep in &entry.candidate.udp {
                    actions.push(ClientAction::SendUdp {
                        to: ep.to_socket_addr(),
                        bytes: hello.clone(),
                    });
                }
                entry.state = RelayLinkState::DirectHello {
                    nonce: hello_nonce,
                    started_at: now,
                    last_sent_at: now,
                    wake_sent: send_wake,
                };
            }
            RelayLinkState::ReadyDirect { last_used, .. }
            | RelayLinkState::ReadyChained { last_used, .. } => {
                *last_used = now;
            }
            _ => {}
        }
        actions
    }

    /// Handles a relay-to-node datagram arriving directly over UDP from `source`
    /// matching peer relay `relay_key`.
    pub fn on_udp_message(
        &mut self,
        relay_key: NodeId,
        source: SocketAddr,
        bytes: &[u8],
        now: Instant,
    ) -> Vec<ClientAction> {
        self.on_relay_message(relay_key, Some(source), None, bytes, now)
    }

    /// Handles a relay-to-node frame arriving encapsulated inside a platform relay
    /// `0x27 RECV(src = relay_key, bytes)`.
    pub fn on_chained_message(
        &mut self,
        relay_key: NodeId,
        platform_relay: RelayId,
        bytes: &[u8],
        now: Instant,
    ) -> Vec<ClientAction> {
        self.on_relay_message(relay_key, None, Some(platform_relay), bytes, now)
    }

    fn on_relay_message(
        &mut self,
        relay_key: NodeId,
        udp_source: Option<SocketAddr>,
        chained_platform: Option<RelayId>,
        bytes: &[u8],
        now: Instant,
    ) -> Vec<ClientAction> {
        let first = bytes.first().copied().unwrap_or(0);
        if !matches!(
            first,
            RELAY_CHALLENGE
                | RELAY_AUTH_OK
                | RELAY_AUTH_ERR
                | RELAY_RECV
                | RELAY_PEER_GONE
                | RELAY_KEEPALIVE_ACK
        ) {
            return Vec::new();
        }
        let Ok(msg) = RelayMessage::decode(bytes) else {
            return Vec::new();
        };
        if !self.relays.contains_key(&relay_key) {
            return Vec::new();
        }

        let mut actions = Vec::new();
        match msg {
            RelayMessage::Challenge(ch) => {
                // NOTE: observed_addr from a peer relay is deliberately IGNORED (§3.3 & §10.1).
                let Some(entry) = self.relays.get_mut(&relay_key) else {
                    return actions;
                };
                let auth_nonce = random_nonce();
                // Check re-auth on an already-ready session first.
                if let Some((expected, _)) = entry.reauth_hello {
                    if expected == ch.nonce {
                        if let Some(auth_bytes) = build_auth_bytes(
                            &self.signer,
                            self.local,
                            relay_key,
                            ch.cookie,
                            auth_nonce,
                            &entry.candidate.ticket,
                        ) {
                            entry.reauth_hello = None;
                            entry.reauth_cookie = Some((ch.cookie, auth_nonce, now));
                            emit_to_entry(&entry.state, relay_key, auth_bytes, &mut actions);
                        }
                        return actions;
                    }
                }
                match (&entry.state, udp_source, chained_platform) {
                    (RelayLinkState::DirectHello { nonce, .. }, Some(addr), None)
                        if *nonce == ch.nonce =>
                    {
                        if let Some(auth_bytes) = build_auth_bytes(
                            &self.signer,
                            self.local,
                            relay_key,
                            ch.cookie,
                            auth_nonce,
                            &entry.candidate.ticket,
                        ) {
                            entry.state = RelayLinkState::DirectAuth {
                                addr,
                                cookie: ch.cookie,
                                nonce: auth_nonce,
                                started_at: now,
                                last_sent_at: now,
                            };
                            actions.push(ClientAction::SendUdp {
                                to: addr,
                                bytes: auth_bytes,
                            });
                        }
                    }
                    (
                        RelayLinkState::ChainedHello {
                            platform_relay,
                            nonce,
                            ..
                        },
                        None,
                        Some(from_plat),
                    ) if *nonce == ch.nonce && *platform_relay == from_plat => {
                        let plat = platform_relay.clone();
                        if let Some(auth_bytes) = build_auth_bytes(
                            &self.signer,
                            self.local,
                            relay_key,
                            ch.cookie,
                            auth_nonce,
                            &entry.candidate.ticket,
                        ) {
                            entry.state = RelayLinkState::ChainedAuth {
                                platform_relay: plat.clone(),
                                cookie: ch.cookie,
                                nonce: auth_nonce,
                                started_at: now,
                                last_sent_at: now,
                            };
                            actions.push(ClientAction::SendViaPlatformRelay {
                                platform_relay: plat,
                                peer_relay: relay_key,
                                bytes: auth_bytes,
                            });
                        }
                    }
                    _ => {}
                }
            }
            RelayMessage::AuthOk(ok) => {
                // Verify peer relay R's signature over auth_ok_signing_input (§4.1).
                let signing_input = auth_ok_signing_input(
                    ok.nonce,
                    self.local,
                    relay_key,
                    ok.observed_addr,
                    ok.keepalive_secs,
                );
                if UnparsedPublicKey::new(&signature::ED25519, relay_key.as_bytes())
                    .verify(&signing_input, &ok.signature)
                    .is_err()
                {
                    return actions;
                }
                let keepalive = Duration::from_secs(u64::from(ok.keepalive_secs.clamp(1, 60)));
                let Some(entry) = self.relays.get_mut(&relay_key) else {
                    return actions;
                };
                let ticket_exp = entry.candidate.ticket_exp;
                // Re-auth completion on an active session.
                if let Some((_, expected_nonce, _)) = entry.reauth_cookie {
                    if expected_nonce == ok.nonce {
                        entry.reauth_cookie = None;
                        match &mut entry.state {
                            RelayLinkState::ReadyDirect {
                                session_ticket_exp,
                                last_rx,
                                missed_keepalives,
                                ..
                            }
                            | RelayLinkState::ReadyChained {
                                session_ticket_exp,
                                last_rx,
                                missed_keepalives,
                                ..
                            } => {
                                *session_ticket_exp = ticket_exp;
                                *last_rx = now;
                                *missed_keepalives = 0;
                            }
                            _ => {}
                        }
                        return actions;
                    }
                }
                match (&entry.state, udp_source, chained_platform) {
                    (RelayLinkState::DirectAuth { addr, nonce, .. }, Some(src), None)
                        if *nonce == ok.nonce && *addr == src =>
                    {
                        entry.state = RelayLinkState::ReadyDirect {
                            addr: *addr,
                            keepalive,
                            last_rx: now,
                            last_keepalive_sent: None,
                            keepalive_nonce: None,
                            missed_keepalives: 0,
                            session_ticket_exp: ticket_exp,
                            last_used: now,
                        };
                    }
                    (
                        RelayLinkState::ChainedAuth {
                            platform_relay,
                            nonce,
                            ..
                        },
                        None,
                        Some(from_plat),
                    ) if *nonce == ok.nonce && *platform_relay == from_plat => {
                        entry.state = RelayLinkState::ReadyChained {
                            platform_relay: platform_relay.clone(),
                            keepalive,
                            last_rx: now,
                            last_keepalive_sent: None,
                            keepalive_nonce: None,
                            missed_keepalives: 0,
                            session_ticket_exp: ticket_exp,
                            last_used: now,
                        };
                    }
                    _ => {}
                }
            }
            RelayMessage::AuthErr(err) => {
                let fail = self.relays.get(&relay_key).is_some_and(|e| match &e.state {
                    RelayLinkState::DirectAuth { nonce, .. }
                    | RelayLinkState::ChainedAuth { nonce, .. } => *nonce == err.nonce,
                    _ => e
                        .reauth_cookie
                        .is_some_and(|(_, nonce, _)| nonce == err.nonce),
                });
                if fail {
                    self.fail_relay(relay_key, now);
                }
            }
            RelayMessage::KeepaliveAck(ack) => {
                // observed_addr ignored (§3.3).
                if let Some(entry) = self.relays.get_mut(&relay_key) {
                    match &mut entry.state {
                        RelayLinkState::ReadyDirect {
                            last_rx,
                            keepalive_nonce,
                            missed_keepalives,
                            ..
                        }
                        | RelayLinkState::ReadyChained {
                            last_rx,
                            keepalive_nonce,
                            missed_keepalives,
                            ..
                        } if *keepalive_nonce == Some(ack.nonce) => {
                            *last_rx = now;
                            *keepalive_nonce = None;
                            *missed_keepalives = 0;
                        }
                        _ => {}
                    }
                }
            }
            RelayMessage::PeerGone(gone) => {
                let Some(entry) = self.relays.get_mut(&relay_key) else {
                    return actions;
                };
                if !entry.matches_send_nonce(gone.nonce, gone.dst) {
                    return actions;
                }
                // During 3s wake grace window, ignore PEER_GONE (peer may still be attaching, §7.1).
                let established = self
                    .active
                    .get(&gone.dst)
                    .is_some_and(|a| a.relay_key == relay_key && a.established);
                if !established && entry.in_wake_grace(gone.dst, now) {
                    return actions;
                }
                // Outside wake grace or after established flow: fail over and enter cooldown (§7.4).
                if self
                    .active
                    .get(&gone.dst)
                    .is_some_and(|a| a.relay_key == relay_key)
                {
                    self.active.remove(&gone.dst);
                    self.failover_dual_until
                        .insert(gone.dst, now + FAILOVER_DUAL_SEND);
                    self.penalize_relay(relay_key, now);
                }
            }
            RelayMessage::Recv(recv) => {
                // Verify inner sender is in our visible peers[] and != self (§6.1).
                if recv.src == self.local || !self.known_peers.contains(&recv.src) {
                    return actions;
                }
                let Some(&inner_first) = recv.payload.first() else {
                    return actions;
                };
                // Strict loop prevention: nested relay frames 0x20..0x2F inside RECV MUST drop (§6.2).
                if (0x20..=0x2f).contains(&inner_first) {
                    return actions;
                }
                if let Some(entry) = self.relays.get_mut(&relay_key) {
                    match &mut entry.state {
                        RelayLinkState::ReadyDirect {
                            last_rx, last_used, ..
                        }
                        | RelayLinkState::ReadyChained {
                            last_rx, last_used, ..
                        } => {
                            *last_rx = now;
                            *last_used = now;
                        }
                        _ => return actions,
                    }
                }
                match inner_first {
                    PATH_PING => {
                        if let Some(pong_bytes) = self.handle_relayed_ping(recv.src, &recv.payload)
                        {
                            if let Some(send_action) =
                                self.encode_peer_relay_send(relay_key, recv.src, &pong_bytes, now)
                            {
                                actions.push(send_action);
                            }
                        }
                    }
                    PATH_PONG => {
                        self.handle_relayed_pong(relay_key, recv.src, &recv.payload, now);
                    }
                    PATH_CALLME => {
                        let hint = self
                            .relays
                            .get(&relay_key)
                            .and_then(|e| e.candidate.udp.first().copied())
                            .unwrap_or_else(EndpointAddr::unspecified);
                        actions.push(ClientAction::DeliverCallme {
                            from: recv.src,
                            source_hint: hint,
                            payload: recv.payload,
                        });
                    }
                    0x40..=0xff => {
                        if let Some(active) = self.active.get_mut(&recv.src) {
                            if active.relay_key == relay_key {
                                active.tx_without_rx_since = None;
                                active.established = true;
                            }
                        }
                        actions.push(ClientAction::DeliverQuic {
                            from: *recv.src.as_bytes(),
                            payload: recv.payload,
                        });
                    }
                    _ => {}
                }
            }
            _ => {}
        }
        actions
    }

    /// Notifies the manager that a platform relay reported `PEER_GONE(dst = peer_relay_key)`.
    pub fn on_platform_peer_gone(&mut self, platform_relay: &RelayId, dst: NodeId, now: Instant) {
        let should_fail = self.relays.get(&dst).is_some_and(|e| {
            matches!(
                &e.state,
                RelayLinkState::ReadyChained { platform_relay: p, .. }
                    | RelayLinkState::ChainedAuth { platform_relay: p, .. }
                    | RelayLinkState::ChainedHello { platform_relay: p, .. }
                if p == platform_relay
            )
        });
        if should_fail {
            self.fail_relay(dst, now);
        }
    }

    /// Builds a send action for a QUIC datagram if `peer` is currently routed via
    /// an active peer relay. Enforces the uniform 1280-byte payload ceiling (§3.2).
    pub fn send_quic(
        &mut self,
        peer: PeerKey,
        datagram: &[u8],
        now: Instant,
    ) -> Option<(ClientAction, bool)> {
        let peer_id = NodeId::from_bytes(peer);
        let relay_key = self.active.get(&peer_id)?.relay_key;
        if datagram.len() > MAX_PEER_RELAY_PAYLOAD {
            if let Some(active) = self.active.get_mut(&peer_id) {
                active.oversized_drop_until = Some(now + Duration::from_secs(3));
            }
            return None;
        }
        let action = self.encode_peer_relay_send(relay_key, peer_id, datagram, now)?;
        if let Some(active) = self.active.get_mut(&peer_id) {
            if active.tx_without_rx_since.is_none() {
                active.tx_without_rx_since = Some(now);
            }
        }
        let dual_fallback = self
            .failover_dual_until
            .get(&peer_id)
            .is_some_and(|&until| now < until);
        Some((action, dual_fallback))
    }

    /// True when `peer` is currently routed through a peer relay (so QUIC must cap MTU to 1280).
    pub fn active_path_info(&self, peer: PeerKey) -> Option<PathInfo> {
        let peer_id = NodeId::from_bytes(peer);
        let active = self.active.get(&peer_id)?;
        let kind = if active.chained {
            PathKind::PeerRelayChained(active.relay_id.clone())
        } else {
            PathKind::PeerRelay(active.relay_id.clone())
        };
        let rtt_ms = self
            .metrics
            .get(&(active.relay_key, peer_id))
            .and_then(|m| m.srtt_ms)
            .map(|ms| ms.round() as u32);
        Some(PathInfo { kind, rtt_ms })
    }

    /// True when `peer` is currently inside a 2s failover dual-send window (§7.4 #4).
    pub fn in_failover_dual_send(&self, peer: PeerKey, now: Instant) -> bool {
        let peer_id = NodeId::from_bytes(peer);
        self.failover_dual_until
            .get(&peer_id)
            .is_some_and(|&until| now < until)
    }

    /// Drives handshakes (300ms punch, 1s chained fallback), keepalives, ticket
    /// re-authentication, end-to-end relayed `PING` probes, stall detection, and
    /// composite-cost path selection across active/dialing peers (§7).
    #[allow(clippy::too_many_arguments)]
    pub fn tick(
        &mut self,
        now: Instant,
        active_peers: &[PeerEvalInput],
        ready_platform_relays: &HashSet<RelayId>,
    ) -> Vec<ClientAction> {
        let mut actions = Vec::new();
        let unix_now = unix_secs();

        // Expire old pending PINGs (> 3s timeout -> record probe loss) and > 60s cleanup.
        let mut timed_out = Vec::new();
        self.pending_pings.retain(|_, p| {
            let age = now.saturating_duration_since(p.sent_at);
            if age >= Duration::from_secs(3) {
                timed_out.push((p.relay_key, p.peer));
                false
            } else {
                true
            }
        });
        for (relay_key, peer) in timed_out {
            if let Some(m) = self.metrics.get_mut(&(relay_key, peer)) {
                m.record_probe_timeout();
            }
        }
        self.failover_dual_until.retain(|_, &mut until| now < until);

        // 1. Advance relay session handshakes, keepalives, re-auth, and idle expiry.
        let relay_keys: Vec<NodeId> = self.relays.keys().copied().collect();
        let mut failed_relays = Vec::new();
        for relay_key in relay_keys {
            let Some(entry) = self.relays.get_mut(&relay_key) else {
                continue;
            };
            entry.wake_grace.retain(|_, &mut until| now < until);
            match &mut entry.state {
                RelayLinkState::Idle => {}
                RelayLinkState::DirectHello {
                    nonce,
                    started_at,
                    last_sent_at,
                    wake_sent,
                } => {
                    let elapsed = now.saturating_duration_since(*started_at);
                    // At 300ms unanswered: trigger control-coordinated NAT punch if not sent yet (§3.3).
                    if !*wake_sent && elapsed >= DIRECT_PUNCH_DELAY {
                        if let Some(target_peer) = active_peers
                            .iter()
                            .map(|p| p.peer)
                            .find(|&p| entry.candidate.allows_peer(p))
                        {
                            *wake_sent = true;
                            entry
                                .wake_grace
                                .insert(target_peer, now + WAKE_GRACE_WINDOW);
                            entry.last_wake_sent.insert(target_peer, now);
                            actions.push(ClientAction::ControlWake {
                                relay: relay_key,
                                peer: target_peer,
                                nonce: *nonce,
                            });
                        }
                    }
                    // At 1s unanswered: fall back to ViaPlatformRelay chaining if home_relay is ready (§6.1).
                    if elapsed >= CHAINED_FALLBACK_DELAY {
                        if let Some(plat) = entry
                            .candidate
                            .home_relay
                            .as_ref()
                            .filter(|id| ready_platform_relays.contains(*id))
                            .cloned()
                        {
                            let new_nonce = random_nonce();
                            let hello = encode_hello(new_nonce, self.local);
                            entry.state = RelayLinkState::ChainedHello {
                                platform_relay: plat.clone(),
                                nonce: new_nonce,
                                started_at: now,
                                last_sent_at: now,
                            };
                            actions.push(ClientAction::SendViaPlatformRelay {
                                platform_relay: plat,
                                peer_relay: relay_key,
                                bytes: hello,
                            });
                            continue;
                        }
                        if elapsed >= Duration::from_secs(4) {
                            failed_relays.push(relay_key);
                            continue;
                        }
                    }
                    if now.saturating_duration_since(*last_sent_at) >= HANDSHAKE_RETRY {
                        *last_sent_at = now;
                        let hello = encode_hello(*nonce, self.local);
                        for ep in &entry.candidate.udp {
                            actions.push(ClientAction::SendUdp {
                                to: ep.to_socket_addr(),
                                bytes: hello.clone(),
                            });
                        }
                    }
                }
                RelayLinkState::DirectAuth {
                    addr,
                    cookie,
                    nonce,
                    started_at,
                    last_sent_at,
                } => {
                    if now.saturating_duration_since(*started_at) >= Duration::from_secs(3) {
                        failed_relays.push(relay_key);
                    } else if now.saturating_duration_since(*last_sent_at) >= HANDSHAKE_RETRY {
                        *last_sent_at = now;
                        if let Some(auth_bytes) = build_auth_bytes(
                            &self.signer,
                            self.local,
                            relay_key,
                            *cookie,
                            *nonce,
                            &entry.candidate.ticket,
                        ) {
                            actions.push(ClientAction::SendUdp {
                                to: *addr,
                                bytes: auth_bytes,
                            });
                        }
                    }
                }
                RelayLinkState::ChainedHello {
                    platform_relay,
                    nonce,
                    started_at,
                    last_sent_at,
                } => {
                    if now.saturating_duration_since(*started_at) >= Duration::from_secs(4) {
                        failed_relays.push(relay_key);
                    } else if now.saturating_duration_since(*last_sent_at) >= HANDSHAKE_RETRY {
                        *last_sent_at = now;
                        actions.push(ClientAction::SendViaPlatformRelay {
                            platform_relay: platform_relay.clone(),
                            peer_relay: relay_key,
                            bytes: encode_hello(*nonce, self.local),
                        });
                    }
                }
                RelayLinkState::ChainedAuth {
                    platform_relay,
                    cookie,
                    nonce,
                    started_at,
                    last_sent_at,
                } => {
                    if now.saturating_duration_since(*started_at) >= Duration::from_secs(3) {
                        failed_relays.push(relay_key);
                    } else if now.saturating_duration_since(*last_sent_at) >= HANDSHAKE_RETRY {
                        *last_sent_at = now;
                        if let Some(auth_bytes) = build_auth_bytes(
                            &self.signer,
                            self.local,
                            relay_key,
                            *cookie,
                            *nonce,
                            &entry.candidate.ticket,
                        ) {
                            actions.push(ClientAction::SendViaPlatformRelay {
                                platform_relay: platform_relay.clone(),
                                peer_relay: relay_key,
                                bytes: auth_bytes,
                            });
                        }
                    }
                }
                RelayLinkState::ReadyDirect {
                    addr,
                    keepalive,
                    last_rx,
                    last_keepalive_sent,
                    keepalive_nonce,
                    missed_keepalives,
                    session_ticket_exp,
                    last_used,
                } => {
                    // Idle timeout (§7.1): stop keepalives when unused for 60s.
                    let in_use = self.active.values().any(|a| a.relay_key == relay_key);
                    if !in_use && now.saturating_duration_since(*last_used) >= IDLE_SESSION_TIMEOUT
                    {
                        entry.state = RelayLinkState::Idle;
                        continue;
                    }
                    // Liveness check: 3 missed keepalives -> session lost (§7.4 #2).
                    let due = last_keepalive_sent
                        .is_none_or(|at| now.saturating_duration_since(at) >= *keepalive);
                    if due && now.saturating_duration_since(*last_rx) >= *keepalive {
                        if keepalive_nonce.is_some() {
                            *missed_keepalives = missed_keepalives.saturating_add(1);
                            if *missed_keepalives >= MAX_MISSED_KEEPALIVES {
                                failed_relays.push(relay_key);
                                continue;
                            }
                        }
                        let ka_nonce = random_nonce();
                        *keepalive_nonce = Some(ka_nonce);
                        *last_keepalive_sent = Some(now);
                        if let Ok(bytes) = RelayMessage::Keepalive(ka_nonce).encode() {
                            actions.push(ClientAction::SendUdp { to: *addr, bytes });
                        }
                    }
                    // Re-auth when remaining ticket lifetime drops below 600s and a newer ticket exists (§4.3).
                    if session_ticket_exp.saturating_sub(unix_now) < TICKET_REAUTH_MARGIN_SECS
                        && entry.candidate.ticket_exp > *session_ticket_exp
                        && entry.reauth_hello.is_none()
                        && entry.reauth_cookie.is_none()
                    {
                        let nonce = random_nonce();
                        entry.reauth_hello = Some((nonce, now));
                        actions.push(ClientAction::SendUdp {
                            to: *addr,
                            bytes: encode_hello(nonce, self.local),
                        });
                    }
                }
                RelayLinkState::ReadyChained {
                    platform_relay,
                    keepalive,
                    last_rx,
                    last_keepalive_sent,
                    keepalive_nonce,
                    missed_keepalives,
                    session_ticket_exp,
                    last_used,
                } => {
                    let in_use = self.active.values().any(|a| a.relay_key == relay_key);
                    if !in_use && now.saturating_duration_since(*last_used) >= IDLE_SESSION_TIMEOUT
                    {
                        entry.state = RelayLinkState::Idle;
                        continue;
                    }
                    let due = last_keepalive_sent
                        .is_none_or(|at| now.saturating_duration_since(at) >= *keepalive);
                    if due && now.saturating_duration_since(*last_rx) >= *keepalive {
                        if keepalive_nonce.is_some() {
                            *missed_keepalives = missed_keepalives.saturating_add(1);
                            if *missed_keepalives >= MAX_MISSED_KEEPALIVES {
                                failed_relays.push(relay_key);
                                continue;
                            }
                        }
                        let ka_nonce = random_nonce();
                        *keepalive_nonce = Some(ka_nonce);
                        *last_keepalive_sent = Some(now);
                        if let Ok(bytes) = RelayMessage::Keepalive(ka_nonce).encode() {
                            actions.push(ClientAction::SendViaPlatformRelay {
                                platform_relay: platform_relay.clone(),
                                peer_relay: relay_key,
                                bytes,
                            });
                        }
                    }
                    if session_ticket_exp.saturating_sub(unix_now) < TICKET_REAUTH_MARGIN_SECS
                        && entry.candidate.ticket_exp > *session_ticket_exp
                        && entry.reauth_hello.is_none()
                        && entry.reauth_cookie.is_none()
                    {
                        let nonce = random_nonce();
                        entry.reauth_hello = Some((nonce, now));
                        actions.push(ClientAction::SendViaPlatformRelay {
                            platform_relay: platform_relay.clone(),
                            peer_relay: relay_key,
                            bytes: encode_hello(nonce, self.local),
                        });
                    }
                }
            }
        }
        for failed in failed_relays {
            self.fail_relay(failed, now);
        }

        // 2. Evaluate active/dialing peers: stall detection, lazy activation, probing, and selection.
        for input in active_peers {
            let peer = input.peer;
            if self.unsupported_peers.contains(&peer) {
                self.active.remove(&peer);
                continue;
            }
            let prev_direct = self
                .had_direct
                .insert(peer, input.direct_ready)
                .unwrap_or(false);
            let direct_newly_verified = input.direct_ready && !prev_direct;

            // Update active peer-relay metrics from live QUIC stats & check stall/blackhole (§7.4 #3).
            if let Some(active) = self.active.get_mut(&peer) {
                let relay_key = active.relay_key;
                let srtt = self.metrics.get(&(relay_key, peer)).and_then(|m| m.srtt_ms);
                let limit = stall_window(srtt);
                let mut stalled = active
                    .tx_without_rx_since
                    .is_some_and(|since| now.saturating_duration_since(since) >= limit);
                if let Some(q) = input.quic {
                    let mtu_stepping_down =
                        active.oversized_drop_until.is_some_and(|until| now < until);
                    let m = self.metrics.entry((relay_key, peer)).or_default();
                    if mtu_stepping_down {
                        // Do not charge locally dropped >1280B MTU-transition packets as peer-relay loss.
                        m.quic_baseline = Some(q);
                    } else {
                        m.update_from_quic(q);
                    }
                    match active.stall_quic_base {
                        Some((base_acks, base_lost, since)) => {
                            if q.acks_rx > base_acks || mtu_stepping_down {
                                active.stall_quic_base = Some((q.acks_rx, q.lost_packets, now));
                            } else if q.lost_packets > base_lost
                                && now.saturating_duration_since(since) >= limit
                            {
                                stalled = true;
                            }
                        }
                        None => {
                            active.stall_quic_base = Some((q.acks_rx, q.lost_packets, now));
                        }
                    }
                }
                if stalled {
                    self.active.remove(&peer);
                    self.failover_dual_until
                        .insert(peer, now + FAILOVER_DUAL_SEND);
                    self.penalize_relay(relay_key, now);
                }
            }

            // Determine eligible non-cooled-down peer relays for this peer.
            let eligible_relays: Vec<NodeId> = self
                .relays
                .iter()
                .filter(|(&k, e)| {
                    e.candidate.allows_peer(peer) && !self.is_in_cooldown(k, now) && k != peer
                })
                .map(|(&k, _)| k)
                .collect();

            // Lazy activation (§7.1): activate candidates when no direct path exists
            // or the active direct/platform path is degraded.
            let active_degraded = input
                .direct_loss_pct
                .is_some_and(|l| l >= DEGRADED_LOSS_PCT)
                || input
                    .platform_loss_pct
                    .is_some_and(|l| l >= DEGRADED_LOSS_PCT)
                || input.platform_rtt_ms.is_some_and(|r| r >= 150.0);
            if (!input.direct_ready || active_degraded) && !eligible_relays.is_empty() {
                for &r in &eligible_relays {
                    let need_activate = self
                        .relays
                        .get(&r)
                        .is_some_and(|e| matches!(e.state, RelayLinkState::Idle));
                    if need_activate {
                        actions.extend(self.activate_relay(r, peer, true, now));
                    }
                }
            }

            // Send end-to-end relayed PING probes through ready peer relays (§7.2).
            for &r in &eligible_relays {
                let is_ready = self.relays.get(&r).is_some_and(RelayEntry::is_ready);
                if !is_ready {
                    continue;
                }
                let in_wake = self
                    .relays
                    .get(&r)
                    .is_some_and(|e| e.in_wake_grace(peer, now));
                let interval = if in_wake {
                    WAKE_PROBE_INTERVAL
                } else {
                    RELAY_PROBE_INTERVAL
                };
                let due = self
                    .metrics
                    .get(&(r, peer))
                    .and_then(|m| m.last_probe_sent)
                    .is_none_or(|at| now.saturating_duration_since(at) >= interval);
                if due {
                    if let Some(action) = self.send_relayed_ping(r, peer, now) {
                        actions.push(action);
                    }
                }
            }

            // Composite-cost path selection (§7.2 & §7.3).
            self.evaluate_selection(peer, input, &eligible_relays, direct_newly_verified, now);
        }

        actions
    }

    fn evaluate_selection(
        &mut self,
        peer: NodeId,
        input: &PeerEvalInput,
        eligible_relays: &[NodeId],
        direct_newly_verified: bool,
        now: Instant,
    ) {
        // Compute direct path cost if verified.
        let direct_cost = if input.direct_ready {
            let srtt = input.direct_rtt_ms.unwrap_or(5.0);
            let loss = input.direct_loss_pct.unwrap_or(0.0);
            Some((composite_cost_ms(srtt, loss, BIAS_DIRECT_MS), loss))
        } else {
            None
        };

        // Compute platform relay path cost if ready.
        let platform_cost = if input.platform_ready {
            let srtt = input.platform_rtt_ms.unwrap_or(100.0);
            let loss = input.platform_loss_pct.unwrap_or(0.0);
            let bias = if input.platform_tcp {
                BIAS_PLATFORM_TCP_MS
            } else {
                BIAS_PLATFORM_UDP_MS
            };
            Some((composite_cost_ms(srtt, loss, bias), loss))
        } else {
            None
        };

        // Check newly verified direct recovery (§7.3: bypasses hold window & hysteresis).
        if direct_newly_verified {
            if let (Some((d_cost, d_loss)), Some(active)) = (direct_cost, self.active.get(&peer)) {
                let a_m = self.metrics.get(&(active.relay_key, peer));
                let a_bias = if active.chained {
                    BIAS_PEER_RELAY_CHAINED_MS
                } else {
                    BIAS_PEER_RELAY_DIRECT_MS
                };
                let a_loss = a_m.map(|m| m.loss_pct).unwrap_or(0.0);
                let a_cost = a_m
                    .and_then(|m| m.srtt_ms)
                    .map(|s| composite_cost_ms(s, a_loss, a_bias))
                    .unwrap_or(f64::INFINITY);
                if direct_recovery_upgrades(d_cost, d_loss, a_cost, a_loss) {
                    self.active.remove(&peer);
                    return;
                }
            }
        }

        // Find best ready peer relay for this peer.
        let mut best_pr: Option<(NodeId, RelayId, bool, f64, f64, bool)> = None;
        for &r in eligible_relays {
            let Some(entry) = self.relays.get(&r) else {
                continue;
            };
            if !entry.is_ready() {
                continue;
            }
            let chained = entry.is_chained();
            let bias = if chained {
                BIAS_PEER_RELAY_CHAINED_MS
            } else {
                BIAS_PEER_RELAY_DIRECT_MS
            };
            let m = self.metrics.get(&(r, peer));
            let confirmed = m.is_some_and(PathMetrics::is_confirmed);
            let loss = m.map(|m| m.loss_pct).unwrap_or(0.0);
            let srtt = m.and_then(|m| m.srtt_ms);
            let cost = srtt.map(|s| composite_cost_ms(s, loss, bias));
            // When neither direct nor platform relay is ready, allow an authenticated peer relay
            // immediately (cold dial over peer relay, e.g. blocked platform relay scenario!).
            let effective_cost = match cost {
                Some(c) => c,
                None if !input.direct_ready && !input.platform_ready => 50.0 + bias,
                None => continue,
            };
            let replace = match &best_pr {
                None => true,
                Some((_, _, _, cur_cost, cur_loss, _)) => {
                    let new_deg = loss >= DEGRADED_LOSS_PCT;
                    let cur_deg = *cur_loss >= DEGRADED_LOSS_PCT;
                    (!new_deg && cur_deg) || (new_deg == cur_deg && effective_cost < *cur_cost)
                }
            };
            if replace {
                best_pr = Some((
                    r,
                    entry.candidate.id.clone(),
                    chained,
                    effective_cost,
                    loss,
                    confirmed,
                ));
            }
        }

        // Compare against current active path (peer relay, direct, or platform).
        if let Some(active) = self.active.get(&peer).cloned() {
            let hold_active = now.saturating_duration_since(active.selected_at) < PEER_RELAY_HOLD;
            let active_m = self.metrics.get(&(active.relay_key, peer));
            let active_loss = active_m.map(|m| m.loss_pct).unwrap_or(0.0);
            let active_degraded = active_loss >= DEGRADED_LOSS_PCT;
            let active_bias = if active.chained {
                BIAS_PEER_RELAY_CHAINED_MS
            } else {
                BIAS_PEER_RELAY_DIRECT_MS
            };
            let active_cost = active_m
                .and_then(|m| m.srtt_ms)
                .map(|s| composite_cost_ms(s, active_loss, active_bias))
                .unwrap_or(100.0 + active_bias);

            // Check if direct beats active peer relay (respecting hold/hysteresis unless degraded).
            if let Some((d_cost, d_loss)) = direct_cost {
                let d_healthy = d_loss < DEGRADED_LOSS_PCT;
                if (active_degraded && d_healthy)
                    || (!hold_active && d_healthy && beats_with_hysteresis(d_cost, active_cost))
                {
                    self.active.remove(&peer);
                    return;
                }
            }
            // Check if platform beats active peer relay.
            if let Some((p_cost, p_loss)) = platform_cost {
                let p_healthy = p_loss < DEGRADED_LOSS_PCT;
                if (active_degraded && p_healthy)
                    || (!hold_active && p_healthy && beats_with_hysteresis(p_cost, active_cost))
                {
                    self.active.remove(&peer);
                    return;
                }
            }
            // Check if another peer relay beats active peer relay.
            if let Some((r, id, chained, r_cost, r_loss, confirmed)) = best_pr {
                if r != active.relay_key {
                    let r_healthy = r_loss < DEGRADED_LOSS_PCT;
                    if (active_degraded && r_healthy)
                        || (!hold_active
                            && confirmed
                            && r_healthy
                            && beats_with_hysteresis(r_cost, active_cost))
                    {
                        self.active.insert(
                            peer,
                            ActivePeerRelay {
                                relay_key: r,
                                relay_id: id,
                                chained,
                                selected_at: now,
                                tx_without_rx_since: None,
                                stall_quic_base: None,
                                established: false,
                                oversized_drop_until: None,
                            },
                        );
                    }
                }
            }
            return;
        }

        // Currently NOT using a peer relay (either direct, platform, or cold dial).
        let Some((r, id, chained, r_cost, r_loss, confirmed)) = best_pr else {
            return;
        };
        let r_healthy = r_loss < DEGRADED_LOSS_PCT;

        // Cold dial when neither direct nor platform relay is ready: adopt ready peer relay immediately!
        if !input.direct_ready && !input.platform_ready {
            self.active.insert(
                peer,
                ActivePeerRelay {
                    relay_key: r,
                    relay_id: id,
                    chained,
                    selected_at: now,
                    tx_without_rx_since: None,
                    stall_quic_base: None,
                    established: false,
                    oversized_drop_until: None,
                },
            );
            return;
        }

        let Some((cur_cost, cur_loss)) = direct_cost.or(platform_cost) else {
            return;
        };
        let cur_degraded = cur_loss >= DEGRADED_LOSS_PCT;
        if (cur_degraded && r_healthy)
            || (confirmed && r_healthy && beats_with_hysteresis(r_cost, cur_cost))
        {
            self.active.insert(
                peer,
                ActivePeerRelay {
                    relay_key: r,
                    relay_id: id,
                    chained,
                    selected_at: now,
                    tx_without_rx_since: None,
                    stall_quic_base: None,
                    established: false,
                    oversized_drop_until: None,
                },
            );
        }
    }

    fn send_relayed_ping(
        &mut self,
        relay_key: NodeId,
        peer: NodeId,
        now: Instant,
    ) -> Option<ClientAction> {
        let entry = self.relays.get(&relay_key)?;
        // Set PING.target_addr to the peer relay's active UDP endpoint so it passes Ping::decode (§7.2).
        let target_addr = entry
            .direct_addr()
            .and_then(EndpointAddr::from_socket_addr)
            .or_else(|| entry.candidate.udp.first().copied())?;
        let tx_id = random_tx_id();
        let mut ping = Ping::new(tx_id, self.local, peer, unix_secs(), target_addr);
        let sig = self.signer.sign(&ping.signing_bytes());
        ping.sig.copy_from_slice(sig.as_ref());
        let ping_bytes = ping.encode();
        let action = self.encode_peer_relay_send(relay_key, peer, &ping_bytes, now)?;
        if self.pending_pings.len() >= MAX_PENDING_PINGS {
            if let Some(oldest) = self
                .pending_pings
                .iter()
                .min_by_key(|(_, p)| p.sent_at)
                .map(|(&id, _)| id)
            {
                self.pending_pings.remove(&oldest);
            }
        }
        self.pending_pings.insert(
            tx_id,
            PendingRelayedPing {
                relay_key,
                peer,
                sent_at: now,
            },
        );
        self.metrics
            .entry((relay_key, peer))
            .or_default()
            .last_probe_sent = Some(now);
        Some(action)
    }

    fn handle_relayed_ping(&self, src: NodeId, bytes: &[u8]) -> Option<Vec<u8>> {
        let ping = Ping::decode(bytes).ok()?;
        if ping.from != src || ping.to != self.local {
            return None;
        }
        let now = unix_secs();
        if now.abs_diff(ping.ts) > PING_MAX_SKEW_SECS {
            return None;
        }
        if UnparsedPublicKey::new(&signature::ED25519, ping.from.as_bytes())
            .verify(&ping.signing_bytes(), &ping.sig)
            .is_err()
        {
            return None;
        }
        // Echo `ping.target_addr` (already validated by `Ping::decode` as a valid non-zero
        // EndpointAddr) so `Pong::decode` accepts the frame; receivers ignore `observed_addr`
        // on relayed PONGs (§3.3, §7.2).
        let mut pong = Pong::new(ping.tx_id, self.local, src, ping.target_addr);
        let sig = self.signer.sign(&pong.signing_bytes());
        pong.sig.copy_from_slice(sig.as_ref());
        Some(pong.encode())
    }

    fn handle_relayed_pong(&mut self, relay_key: NodeId, src: NodeId, bytes: &[u8], now: Instant) {
        let Ok(pong) = Pong::decode(bytes) else {
            return;
        };
        if pong.from != src || pong.to != self.local {
            return;
        }
        let Some(pending) = self.pending_pings.get(&pong.tx_id).copied() else {
            return;
        };
        if pending.relay_key != relay_key || pending.peer != src {
            return;
        }
        if now.saturating_duration_since(pending.sent_at) > Duration::from_secs(PING_MAX_SKEW_SECS)
        {
            self.pending_pings.remove(&pong.tx_id);
            return;
        }
        if UnparsedPublicKey::new(&signature::ED25519, pong.from.as_bytes())
            .verify(&pong.signing_bytes(), &pong.sig)
            .is_err()
        {
            return;
        }
        // Single-use tx_id consumed only after signature verifies (§7.2).
        self.pending_pings.remove(&pong.tx_id);
        let rtt_ms = now.saturating_duration_since(pending.sent_at).as_secs_f64() * 1000.0;
        self.metrics
            .entry((relay_key, src))
            .or_default()
            .record_probe_rtt(rtt_ms);
    }

    fn encode_peer_relay_send(
        &mut self,
        relay_key: NodeId,
        dst: NodeId,
        payload: &[u8],
        now: Instant,
    ) -> Option<ClientAction> {
        if payload.is_empty() || payload.len() > MAX_PEER_RELAY_PAYLOAD {
            return None;
        }
        let nonce = random_nonce();
        let bytes = RelaySend::encode_parts(nonce, &dst, payload).ok()?;
        let entry = self.relays.get_mut(&relay_key)?;
        entry.record_send_nonce(nonce, dst, now);
        match &mut entry.state {
            RelayLinkState::ReadyDirect {
                addr, last_used, ..
            } => {
                *last_used = now;
                Some(ClientAction::SendUdp { to: *addr, bytes })
            }
            RelayLinkState::ReadyChained {
                platform_relay,
                last_used,
                ..
            } => {
                *last_used = now;
                Some(ClientAction::SendViaPlatformRelay {
                    platform_relay: platform_relay.clone(),
                    peer_relay: relay_key,
                    bytes,
                })
            }
            _ => None,
        }
    }

    fn fail_relay(&mut self, relay_key: NodeId, now: Instant) {
        if let Some(entry) = self.relays.get_mut(&relay_key) {
            entry.state = RelayLinkState::Idle;
            entry.reauth_cookie = None;
            entry.reauth_hello = None;
        }
        let affected: Vec<NodeId> = self
            .active
            .iter()
            .filter(|(_, a)| a.relay_key == relay_key)
            .map(|(&p, _)| p)
            .collect();
        for peer in affected {
            self.active.remove(&peer);
            self.failover_dual_until
                .insert(peer, now + FAILOVER_DUAL_SEND);
        }
        self.penalize_relay(relay_key, now);
    }

    fn penalize_relay(&mut self, relay_key: NodeId, now: Instant) {
        if !self.cooldowns.contains_key(&relay_key) && self.cooldowns.len() >= MAX_COOLDOWN_ENTRIES
        {
            if let Some(oldest) = self
                .cooldowns
                .iter()
                .min_by_key(|(_, c)| c.until)
                .map(|(&k, _)| k)
            {
                self.cooldowns.remove(&oldest);
            }
        }
        let dur = match self.cooldowns.get(&relay_key) {
            Some(prev) => prev.next_duration,
            None => COOLDOWN_INITIAL,
        };
        let next = (dur * 2).min(COOLDOWN_MAX);
        self.cooldowns.insert(
            relay_key,
            Cooldown {
                until: now + dur,
                next_duration: next,
            },
        );
    }

    fn is_in_cooldown(&self, relay_key: NodeId, now: Instant) -> bool {
        self.cooldowns
            .get(&relay_key)
            .is_some_and(|c| now < c.until)
    }
}

/// Snapshot of one active/dialing peer passed to [`PeerRelayManager::tick`].
#[derive(Debug, Clone)]
pub struct PeerEvalInput {
    /// Peer node identity.
    pub peer: NodeId,
    /// True if a verified direct UDP path exists to `peer`.
    pub direct_ready: bool,
    /// Measured direct UDP RTT in milliseconds.
    pub direct_rtt_ms: Option<f64>,
    /// Measured direct UDP loss percentage (`0..100`).
    pub direct_loss_pct: Option<f64>,
    /// True if the peer's platform home relay is currently ready.
    pub platform_ready: bool,
    /// True if the platform home relay is using TCP/TLS fallback.
    pub platform_tcp: bool,
    /// Measured platform relay RTT in milliseconds.
    pub platform_rtt_ms: Option<f64>,
    /// Measured platform relay loss percentage (`0..100`).
    pub platform_loss_pct: Option<f64>,
    /// Live QUIC statistics for this peer when an active connection exists.
    pub quic: Option<PeerQuicStats>,
}

fn emit_to_entry(
    state: &RelayLinkState,
    relay_key: NodeId,
    bytes: Vec<u8>,
    actions: &mut Vec<ClientAction>,
) {
    match state {
        RelayLinkState::ReadyDirect { addr, .. } => {
            actions.push(ClientAction::SendUdp { to: *addr, bytes });
        }
        RelayLinkState::ReadyChained { platform_relay, .. } => {
            actions.push(ClientAction::SendViaPlatformRelay {
                platform_relay: platform_relay.clone(),
                peer_relay: relay_key,
                bytes,
            });
        }
        _ => {}
    }
}

fn encode_hello(nonce: Nonce, local: NodeId) -> Vec<u8> {
    RelayMessage::Hello(Hello { nonce, node: local })
        .encode()
        .expect("HELLO always encodes")
}

fn build_auth_bytes(
    signer: &Ed25519KeyPair,
    local: NodeId,
    relay_key: NodeId,
    cookie: [u8; COOKIE_LEN],
    nonce: Nonce,
    ticket: &RelayTicket,
) -> Option<Vec<u8>> {
    let ticket_payload = ticket.payload_bytes().ok()?;
    let ticket_sig = ticket.signature().ok()?;
    let sig_bytes = signer.sign(&auth_signing_input(&cookie, relay_key, nonce));
    let mut node_sig = [0u8; 64];
    node_sig.copy_from_slice(sig_bytes.as_ref());
    RelayMessage::Auth(Auth {
        nonce,
        node: local,
        cookie,
        ticket_payload,
        ticket_sig,
        node_sig,
    })
    .encode()
    .ok()
}

fn random_nonce() -> Nonce {
    let mut out = [0u8; NONCE_LEN];
    let _ = SystemRandom::new().fill(&mut out);
    out
}

fn random_tx_id() -> [u8; TX_ID_LEN] {
    let mut out = [0u8; TX_ID_LEN];
    let _ = SystemRandom::new().fill(&mut out);
    out
}

fn unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

#[cfg(test)]
mod tests {
    use super::*;
    use latchet_proto::netmap::PeerRelayTicketPayload;
    use ring::signature::KeyPair;

    fn kp(seed: u8) -> Ed25519KeyPair {
        Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
    }

    fn nid(kp: &Ed25519KeyPair) -> NodeId {
        NodeId::from_bytes(kp.public_key().as_ref().try_into().unwrap())
    }

    fn sign_ticket(
        server: &Ed25519KeyPair,
        node: NodeId,
        net: NetworkId,
        relay: NodeId,
        exp: u64,
    ) -> RelayTicket {
        let payload = PeerRelayTicketPayload::new(node, net, relay, exp)
            .encode()
            .unwrap();
        let sig = server.sign(&peer_relay_ticket_signing_input(&payload));
        let mut raw = [0u8; 64];
        raw.copy_from_slice(sig.as_ref());
        RelayTicket::from_raw(&payload, &raw)
    }

    #[test]
    fn composite_cost_hysteresis_and_direct_recovery_rules() {
        // Direct (0 bias) at 20ms beats peer relay (5 bias) at 20ms.
        assert!(
            composite_cost_ms(20.0, 0.0, BIAS_DIRECT_MS)
                < composite_cost_ms(20.0, 0.0, BIAS_PEER_RELAY_DIRECT_MS)
        );
        // Hysteresis requires >= 20% AND >= 10ms gain.
        assert!(!beats_with_hysteresis(85.0, 100.0)); // 15% < 20%
        assert!(!beats_with_hysteresis(15.0, 20.0)); // 25% but only 5ms < 10ms
        assert!(beats_with_hysteresis(79.0, 100.0)); // 21% and 21ms

        // Newly verified direct upgrades without hysteresis when cost <= active.
        assert!(direct_recovery_upgrades(24.0, 0.0, 25.0, 0.0));
        // Degraded direct (>= 20% loss) does NOT displace clean peer relay.
        assert!(!direct_recovery_upgrades(20.0, 25.0, 25.0, 0.0));

        // Adaptive stall window scales from 2s to 5s.
        assert_eq!(stall_window(Some(50.0)), Duration::from_secs(2));
        assert_eq!(stall_window(Some(1000.0)), Duration::from_secs(3));
        assert_eq!(stall_window(Some(3000.0)), Duration::from_secs(5));
    }

    #[test]
    fn quic_loss_requires_delta_sent_at_least_20_and_never_uses_acks() {
        let mut m = PathMetrics::default();
        m.update_from_quic(PeerQuicStats {
            rtt_us: 20_000,
            sent_packets: 10,
            lost_packets: 0,
            acks_rx: 5,
        });
        // Small window (delta_sent = 10 < 20) does not update loss_pct.
        m.update_from_quic(PeerQuicStats {
            rtt_us: 20_000,
            sent_packets: 20,
            lost_packets: 5,
            acks_rx: 5,
        });
        assert_eq!(m.loss_pct, 0.0);
        // Window with delta_sent = 20 updates loss_pct to 25%.
        m.update_from_quic(PeerQuicStats {
            rtt_us: 20_000,
            sent_packets: 30,
            lost_packets: 5,
            acks_rx: 5,
        });
        assert!((m.loss_pct - 25.0).abs() < 0.01);
        assert!(m.is_degraded());
    }

    #[test]
    fn wake_grace_ignores_peer_gone_and_stall_triggers_exponential_cooldown() {
        let server = kp(0x51);
        let client = kp(0x61);
        let relay = kp(0x52);
        let peer = kp(0x62);
        let net = NetworkId::from_bytes([0x31; 16]);
        let trust = ServerKeyTrust::new(nid(&server), None);
        let mut mgr = PeerRelayManager::new(nid(&client), &[0x61; 32], trust);
        mgr.local_net = Some(net);
        mgr.known_peers.insert(nid(&peer));

        let ticket = sign_ticket(&server, nid(&client), net, nid(&relay), unix_secs() + 1800);
        let ev = PeerRelaysEvent {
            version: 1,
            host_allowed: false,
            relays: vec![PeerRelayCandidate {
                id: peer_relay_id(nid(&relay)),
                key: nid(&relay),
                udp: vec![EndpointAddr::parse("203.0.113.10:41234").unwrap()],
                home_relay: None,
                peers: Vec::new(),
                ticket,
            }],
        };
        assert_eq!(mgr.apply_peer_relays(ev), Some(false));

        let t0 = Instant::now();
        let actions = mgr.activate_relay(nid(&relay), nid(&peer), true, t0);
        assert!(actions
            .iter()
            .any(|a| matches!(a, ClientAction::ControlWake { .. })));

        // Force relay into ReadyDirect and active for peer to test wake grace & stall.
        let addr: SocketAddr = "203.0.113.10:41234".parse().unwrap();
        let entry = mgr.relays.get_mut(&nid(&relay)).unwrap();
        entry.state = RelayLinkState::ReadyDirect {
            addr,
            keepalive: Duration::from_secs(5),
            last_rx: t0,
            last_keepalive_sent: None,
            keepalive_nonce: None,
            missed_keepalives: 0,
            session_ticket_exp: unix_secs() + 1800,
            last_used: t0,
        };
        mgr.active.insert(
            nid(&peer),
            ActivePeerRelay {
                relay_key: nid(&relay),
                relay_id: peer_relay_id(nid(&relay)),
                chained: false,
                selected_at: t0,
                tx_without_rx_since: None,
                stall_quic_base: None,
                established: false,
                oversized_drop_until: None,
            },
        );
        // Send a packet so its nonce is tracked.
        let (action, _) = mgr
            .send_quic(*nid(&peer).as_bytes(), &[0x40; 64], t0)
            .unwrap();
        let ClientAction::SendUdp { bytes, .. } = action else {
            panic!("expected SendUdp");
        };
        let (nonce, _, _) = RelaySend::decode_parts(&bytes).unwrap();
        // PEER_GONE during 3s wake grace does NOT drop active or trigger cooldown.
        let pg = RelayMessage::PeerGone(latchet_proto::relay::PeerGone {
            nonce,
            dst: nid(&peer),
        })
        .encode()
        .unwrap();
        mgr.on_udp_message(nid(&relay), addr, &pg, t0 + Duration::from_secs(1));
        assert!(mgr.active.contains_key(&nid(&peer)));
        assert!(!mgr.is_in_cooldown(nid(&relay), t0 + Duration::from_secs(1)));

        // Stall after 2s with zero inbound QUIC fails over and enters 30s cooldown.
        let inputs = vec![PeerEvalInput {
            peer: nid(&peer),
            direct_ready: false,
            direct_rtt_ms: None,
            direct_loss_pct: None,
            platform_ready: true,
            platform_tcp: false,
            platform_rtt_ms: Some(40.0),
            platform_loss_pct: Some(0.0),
            quic: None,
        }];
        mgr.tick(t0 + Duration::from_millis(2100), &inputs, &HashSet::new());
        assert!(!mgr.active.contains_key(&nid(&peer)));
        assert!(mgr.is_in_cooldown(nid(&relay), t0 + Duration::from_millis(2100)));
        assert!(mgr.in_failover_dual_send(*nid(&peer).as_bytes(), t0 + Duration::from_millis(2500)));
    }

    #[test]
    fn relayed_ping_pong_round_trip_decodes_and_confirms_selection() {
        let server = kp(31);
        let node_a = kp(32);
        let node_b = kp(33);
        let relay = kp(34);
        let net = NetworkId::from_bytes([0xCC; 16]);
        let trust = ServerKeyTrust::new(nid(&server), None);
        let mut mgr_a = PeerRelayManager::new(nid(&node_a), &[32u8; 32], trust.clone());
        let mut mgr_b = PeerRelayManager::new(nid(&node_b), &[33u8; 32], trust);
        mgr_a.local_net = Some(net);
        mgr_b.local_net = Some(net);
        mgr_a.known_peers.insert(nid(&node_b));
        mgr_b.known_peers.insert(nid(&node_a));

        let addr: SocketAddr = "203.0.113.19:50000".parse().unwrap();
        let make_ev = |client: NodeId| PeerRelaysEvent {
            version: 1,
            host_allowed: false,
            relays: vec![PeerRelayCandidate {
                id: peer_relay_id(nid(&relay)),
                key: nid(&relay),
                udp: vec![EndpointAddr::from_socket_addr(addr).unwrap()],
                home_relay: None,
                peers: vec![],
                ticket: sign_ticket(&server, client, net, nid(&relay), unix_secs() + 1800),
            }],
        };
        mgr_a.apply_peer_relays(make_ev(nid(&node_a)));
        mgr_b.apply_peer_relays(make_ev(nid(&node_b)));

        let t0 = Instant::now();
        for mgr in [&mut mgr_a, &mut mgr_b] {
            mgr.relays.get_mut(&nid(&relay)).unwrap().state = RelayLinkState::ReadyDirect {
                addr,
                keepalive: Duration::from_secs(10),
                last_rx: t0,
                last_keepalive_sent: None,
                keepalive_nonce: None,
                missed_keepalives: 0,
                session_ticket_exp: unix_secs() + 1800,
                last_used: t0,
            };
        }

        // Complete 3 relayed PING/PONG round trips (1 ms each) vs 120 ms platform relay.
        for i in 0..3u64 {
            let t_send = t0 + Duration::from_secs(i * 3);
            let ping_action = mgr_a
                .send_relayed_ping(nid(&relay), nid(&node_b), t_send)
                .expect("relayed ping");
            let ClientAction::SendUdp { bytes: send_a, .. } = ping_action else {
                panic!("expected SendUdp");
            };
            let (_, _, ping_payload) = RelaySend::decode_parts(&send_a).unwrap();
            let recv_at_b = RelayMessage::Recv(latchet_proto::relay::Recv {
                src: nid(&node_a),
                payload: ping_payload.to_vec(),
            })
            .encode()
            .unwrap();
            let b_actions = mgr_b.on_udp_message(nid(&relay), addr, &recv_at_b, t_send);
            assert_eq!(b_actions.len(), 1, "B must reply with a valid PONG");
            let ClientAction::SendUdp { bytes: send_b, .. } = &b_actions[0] else {
                panic!("expected SendUdp PONG");
            };
            let (_, _, pong_payload) = RelaySend::decode_parts(send_b).unwrap();
            let recv_at_a = RelayMessage::Recv(latchet_proto::relay::Recv {
                src: nid(&node_b),
                payload: pong_payload.to_vec(),
            })
            .encode()
            .unwrap();
            mgr_a.on_udp_message(
                nid(&relay),
                addr,
                &recv_at_a,
                t_send + Duration::from_millis(1),
            );
        }

        let m = mgr_a
            .metrics
            .get(&(nid(&relay), nid(&node_b)))
            .expect("metrics recorded");
        assert!(m.is_confirmed(), "3 valid PONGs must confirm the path");
        assert!(m.srtt_ms.unwrap() < 5.0);

        let inputs = vec![PeerEvalInput {
            peer: nid(&node_b),
            direct_ready: false,
            direct_rtt_ms: None,
            direct_loss_pct: None,
            platform_ready: true,
            platform_tcp: false,
            platform_rtt_ms: Some(120.0),
            platform_loss_pct: Some(0.0),
            quic: None,
        }];
        mgr_a.tick(t0 + Duration::from_secs(10), &inputs, &HashSet::new());
        let active = mgr_a
            .active_path_info(*nid(&node_b).as_bytes())
            .expect("peer relay must be selected over 120ms platform relay");
        assert_eq!(active.kind, PathKind::PeerRelay(peer_relay_id(nid(&relay))));
    }
}
