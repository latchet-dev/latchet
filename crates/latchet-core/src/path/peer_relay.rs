//! Node-side peer-relay client, daemon host hook trait, relayed end-to-end
//! `PING`/`PONG` probing, composite cost path selection, anti-flapping, stall
//! failover, and exponential cooldown (`docs/spec/peer-relay.md` §3–§12).
//!
//! This module lives in Apache-2.0 `latchet-core` and NEVER depends on
//! `latchet-relay-core`. Daemon host forwarding is injected by `latchet-cli` via
//! [`PeerRelayHost`] (compiled only with the `daemon` feature), keeping SDK
//! binaries (`latchet`, `latchet-ffi`) free of relay-host code.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use latchet_proto::control::{PeerRelayCandidate, PeerRelaysEvent};
use latchet_proto::identity::{NetworkId, NodeId};
use latchet_proto::ip::EndpointAddr;
use latchet_proto::limits::MAX_PEER_RELAY_PAYLOAD;
use latchet_proto::netmap::{peer_relay_id, Netmap, PathInfo, PathKind, RelayId};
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

macro_rules! swap_retain {
    ($vec:expr, |$item:pat_param| $keep:expr) => {{
        let v = &mut *$vec;
        let mut i = 0;
        while i < v.len() {
            let $item = &v[i];
            if $keep {
                i += 1;
            } else {
                v.swap_remove(i);
            }
        }
    }};
}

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
/// Relayed `PING`s of one peer answered per second, over all peer relays. Two
/// a second on each of eight relays is the most a peer sends.
const PING_ANSWER_RATE: f64 = 20.0;
/// Burst of the relayed `PING` answers.
const PING_ANSWER_BURST: f64 = 20.0;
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
#[cfg(feature = "daemon")]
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
    /// Forwarding drops due to queue pressure or host congestion.
    pub dropped_congestion: u64,
}

/// Optional daemon-only peer-relay forwarding host hook injected into `PathLayer`
/// by `latchet-cli` (which links Apache-2.0 `latchet-relay-core`).
#[cfg(feature = "daemon")]
pub trait PeerRelayHost: Send + Sync + 'static {
    /// Updates hosting authorization (`host_allowed`) and trusted server keys.
    /// When `allowed` becomes `false`, all hosted sessions MUST be cleared immediately.
    fn set_host_state(&self, allowed: bool, local_net: Option<NetworkId>, server_keys: &[NodeId]);

    /// Handles a node-to-relay UDP datagram (`0x20`, `0x23`, `0x26`, `0x29`) arriving on
    /// the daemon's data-plane UDP socket.
    fn on_udp_datagram(
        &self,
        source: SocketAddr,
        datagram: &[u8],
        emit_udp: &mut dyn FnMut(SocketAddr, &[u8]),
        emit_platform: &mut dyn FnMut(NodeId, NodeId, &[u8]),
    );

    /// Handles a chained node-to-relay frame arriving inside an authenticated platform relay
    /// `0x27 RECV(src = peer, payload)` from `platform_relay`.
    fn on_platform_recv(
        &self,
        platform_relay: NodeId,
        peer: NodeId,
        payload: &[u8],
        emit_udp: &mut dyn FnMut(SocketAddr, &[u8]),
        emit_platform: &mut dyn FnMut(NodeId, NodeId, &[u8]),
    );

    /// Handles a control-coordinated `peer_relay_punch` (`kind: "punch"`) event.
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

    /// Notifies the host that the daemon's own traffic experienced socket or link
    /// congestion so queued/incoming relay forwarding yields immediately.
    fn on_own_congestion(&self) {}

    /// Drains bounded fair-share queued relay frames onto the UDP socket or platform
    /// relays. Callbacks return `true` if accepted or `false` on `WouldBlock`/congestion.
    /// Returns `true` when queued packets remain (socket congested; wait for writable).
    fn drain_queued(
        &self,
        _emit_udp: &mut dyn FnMut(SocketAddr, &[u8]) -> bool,
        _emit_platform: &mut dyn FnMut(NodeId, NodeId, &[u8]) -> bool,
    ) -> bool {
        false
    }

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
    /// Peer-relay host public key.
    pub key: NodeId,
    /// Validated unicast UDP endpoints (`1..=4`).
    pub udp: Vec<EndpointAddr>,
    /// Platform `home_relay` received from control (checked against `netmap.relays[]` on use).
    pub home_relay: Option<RelayId>,
    /// Optional scoping hint from control (`[]` = wildcard; otherwise peer must also be in `netmap.peers[]`).
    pub peers: Vec<NodeId>,
    /// Pre-decoded server-signed `peer-relay-ticket/1` payload bytes.
    ticket_payload: Vec<u8>,
    /// Pre-decoded 64-byte Ed25519 ticket signature.
    ticket_sig: [u8; 64],
    /// Network ID from the verified ticket payload.
    pub ticket_net: NetworkId,
    /// Ticket expiry (UNIX seconds) from the verified ticket payload.
    pub ticket_exp: u64,
}

impl ValidatedCandidate {
    /// Returns true if `peer` is permitted to use this peer relay candidate.
    pub fn allows_peer(&self, peer: NodeId) -> bool {
        self.peers.is_empty() || self.peers.contains(&peer)
    }
}

/// How an authenticated (or authenticating) peer-relay client session reaches `R`.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum LinkTransport {
    Direct(SocketAddr),
    /// Index into `PeerRelayManager::known_platform_relays`.
    Chained(u16),
}

impl LinkTransport {
    fn is_chained(self) -> bool {
        matches!(self, LinkTransport::Chained(_))
    }

    fn direct_addr(self) -> Option<SocketAddr> {
        match self {
            LinkTransport::Direct(addr) => Some(addr),
            LinkTransport::Chained(_) => None,
        }
    }
}

/// Active handshake stage for an initial connection or in-place ticket re-auth.
#[derive(Debug, Clone, Copy)]
enum HsStage {
    DirectHello {
        wake_sent: bool,
        wake_peer: Option<NodeId>,
    },
    ChainedHello(u16),
    ReauthHello,
    Auth {
        transport: LinkTransport,
        cookie: [u8; COOKIE_LEN],
    },
}

/// In-flight handshake (initial or re-auth) on a peer relay (plain `Copy`, zero drop glue).
#[derive(Debug, Clone, Copy)]
struct Handshake {
    stage: HsStage,
    nonce: Nonce,
    started_at: Instant,
    last_sent_at: Instant,
}

/// Authenticated peer-relay session state (plain `Copy`, zero drop glue).
#[derive(Debug, Clone, Copy)]
struct ReadySession {
    transport: LinkTransport,
    keepalive: Duration,
    last_rx: Instant,
    last_keepalive_sent: Option<Instant>,
    keepalive_nonce: Option<Nonce>,
    missed_keepalives: u8,
    session_ticket_exp: u64,
    last_used: Instant,
}

/// Active peer-relay session entry for one candidate host `R`.
#[derive(Debug)]
struct RelayEntry {
    candidate: ValidatedCandidate,
    ready: Option<ReadySession>,
    hs: Option<Handshake>,
    /// Recent outbound `SEND` nonces `(nonce, dst)` for validating `PEER_GONE`.
    pending_sends: Vec<(Nonce, NodeId)>,
    /// Timestamp of last `peer_relay_wake` per peer (drives both 3s wake grace and 15s throttle).
    wake_sent: Vec<(NodeId, Instant)>,
}

impl RelayEntry {
    fn new(candidate: ValidatedCandidate) -> Self {
        Self {
            candidate,
            ready: None,
            hs: None,
            pending_sends: Vec::new(),
            wake_sent: Vec::new(),
        }
    }

    fn key(&self) -> NodeId {
        self.candidate.key
    }

    fn is_ready(&self) -> bool {
        self.ready.is_some()
    }

    fn is_idle(&self) -> bool {
        self.ready.is_none() && self.hs.is_none()
    }

    fn is_chained(&self) -> bool {
        self.ready.is_some_and(|r| r.transport.is_chained())
    }

    fn direct_addr(&self) -> Option<SocketAddr> {
        self.ready
            .and_then(|r| r.transport.direct_addr())
            .or_else(|| match self.hs {
                Some(Handshake {
                    stage: HsStage::Auth { transport, .. },
                    ..
                }) => transport.direct_addr(),
                _ => None,
            })
    }

    fn record_send_nonce(&mut self, nonce: Nonce, dst: NodeId) {
        if self.pending_sends.len() >= 64 {
            self.pending_sends.remove(0);
        }
        self.pending_sends.push((nonce, dst));
    }

    fn matches_send_nonce(&mut self, nonce: Nonce, dst: NodeId) -> bool {
        if let Some(pos) = self
            .pending_sends
            .iter()
            .position(|&(n, d)| n == nonce && d == dst)
        {
            self.pending_sends.swap_remove(pos);
            true
        } else {
            false
        }
    }

    fn in_wake_grace(&self, peer: NodeId, now: Instant) -> bool {
        self.wake_sent
            .iter()
            .any(|&(p, at)| p == peer && !elapsed_ge(now, at, WAKE_GRACE_WINDOW))
    }

    fn can_wake(&self, peer: NodeId, now: Instant) -> bool {
        !self
            .wake_sent
            .iter()
            .any(|&(p, at)| p == peer && !elapsed_ge(now, at, Duration::from_secs(15)))
    }

    fn set_wake(&mut self, peer: NodeId, now: Instant) {
        if let Some((_, existing)) = self.wake_sent.iter_mut().find(|(p, _)| *p == peer) {
            *existing = now;
        } else {
            self.wake_sent.push((peer, now));
        }
    }
}

/// End-to-end probe and QUIC measurement for one `(relay_key, peer)` path.
#[derive(Debug, Clone, Copy, Default)]
pub struct PathMetrics {
    /// Smoothed RTT in milliseconds (EWMA α = 1/4).
    pub srtt_ms: Option<f64>,
    /// Sliding 8-probe loss percentage (`0.0..=100.0`), or active QUIC loss %.
    pub loss_pct: f64,
    /// Number of completed RTT samples.
    pub samples: u32,
    /// Bitmask of recent 8 probe outcomes (1 = answered, 0 = timed out).
    probe_bits: u8,
    /// Number of valid bits in `probe_bits` (`0..=8`).
    probe_count: u8,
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
        self.probe_bits = (self.probe_bits << 1) | u8::from(answered);
        self.probe_count = (self.probe_count + 1).min(PROBE_LOSS_WINDOW as u8);
        let mask = if self.probe_count >= 8 {
            u8::MAX
        } else {
            (1u8 << self.probe_count) - 1
        };
        let ok = (self.probe_bits & mask).count_ones();
        let lost = u32::from(self.probe_count) - ok;
        self.loss_pct = (f64::from(lost) / f64::from(self.probe_count)) * 100.0;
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
#[derive(Debug, Clone, Copy)]
pub struct ActivePeerRelay {
    /// Selected peer-relay host key.
    pub relay_key: NodeId,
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

impl ActivePeerRelay {
    fn new(relay_key: NodeId, chained: bool, now: Instant) -> Self {
        Self {
            relay_key,
            chained,
            selected_at: now,
            tx_without_rx_since: None,
            stall_quic_base: None,
            established: false,
            oversized_drop_until: None,
        }
    }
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
    send_nonce: Nonce,
    tx_id: [u8; TX_ID_LEN],
    relay_key: NodeId,
    peer: NodeId,
    sent_at: Instant,
}

/// Non-peer-relay path class tracked for baseline QUIC loss measurement (§7.2).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum NonPrPathKind {
    Direct,
    Platform,
}

/// Consolidated per-peer routing, failover, direct-history, and baseline QUIC state.
#[derive(Debug, Clone, Copy)]
struct PeerState {
    unsupported: bool,
    had_direct: bool,
    failover_dual_until: Option<Instant>,
    active: Option<ActivePeerRelay>,
    base_kind: Option<NonPrPathKind>,
    base_quic: PathMetrics,
    /// Answers this peer's relayed `PING`s may still cost, and since when.
    ping_answers: (f64, Option<Instant>),
}

impl PeerState {
    fn new() -> Self {
        Self {
            unsupported: false,
            had_direct: false,
            failover_dual_until: None,
            active: None,
            base_kind: None,
            base_quic: PathMetrics::default(),
            ping_answers: (PING_ANSWER_BURST, None),
        }
    }

    /// Takes one `PING` answer, if the peer has any left.
    fn take_ping_answer(&mut self, now: Instant) -> bool {
        let (left, since) = self.ping_answers;
        let earned = since.map_or(0.0, |at| {
            now.saturating_duration_since(at).as_secs_f64() * PING_ANSWER_RATE
        });
        let left = (left + earned).min(PING_ANSWER_BURST);
        let allowed = left >= 1.0;
        self.ping_answers = (if allowed { left - 1.0 } else { left }, Some(now));
        allowed
    }
}

/// Outcome of attempting to route an outbound QUIC datagram through a peer relay.
pub(super) enum PeerRelaySend {
    /// Peer is not currently routed through a peer relay.
    NotActive,
    /// Peer is routed through a peer relay, but the datagram was dropped locally
    /// (for example, payload exceeded `MAX_PEER_RELAY_PAYLOAD`).
    Dropped,
    /// Peer is routed through a peer relay; emit `action` and optionally dual-send.
    Send {
        action: ClientAction,
        dual_fallback: bool,
    },
}

/// Pure, synchronous state machine managing peer-relay client sessions,
/// relayed probing, composite-cost path selection, and failover.
///
/// Uses `HashMap` tables for per-peer state and `(relay, peer)` metrics so
/// datagram forwarding and periodic evaluation scale cleanly with netmap size,
/// while keeping small bounded tables (`<= 8` relays, `<= 64` cooldowns,
/// `<= 256` pending pings) as compact `Vec`s.
pub struct PeerRelayManager {
    local: NodeId,
    signer: Ed25519KeyPair,
    server_keys: std::sync::Arc<ServerKeyTrust>,
    local_net: Option<NetworkId>,
    known_peers: Vec<NodeId>,
    known_platform_relays: Vec<RelayId>,
    last_applied_version: u64,
    host_allowed: bool,
    server_supported: bool,
    relays: Vec<RelayEntry>,
    /// Per-peer metrics on each peer relay: `(relay_key, peer) -> PathMetrics`.
    metrics: HashMap<(NodeId, NodeId), PathMetrics>,
    /// Consolidated per-peer routing, failover, direct-history, and baseline QUIC state.
    peers: HashMap<NodeId, PeerState>,
    /// Exponential cooldown per failed peer relay (`30s..600s`, capped at 64 entries).
    cooldowns: Vec<(NodeId, Cooldown)>,
    /// Single-use `tx_id` queue for outstanding relayed `PING`s.
    pending_pings: Vec<PendingRelayedPing>,
}

fn sort_node_ids(ids: &mut [NodeId]) {
    for i in 1..ids.len() {
        let mut j = i;
        while j > 0 && ids[j - 1].as_bytes() > ids[j].as_bytes() {
            ids.swap(j - 1, j);
            j -= 1;
        }
    }
}

fn metrics_entry(
    m: &mut HashMap<(NodeId, NodeId), PathMetrics>,
    k: (NodeId, NodeId),
) -> &mut PathMetrics {
    m.entry(k).or_default()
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
            known_peers: Vec::new(),
            known_platform_relays: Vec::new(),
            last_applied_version: 0,
            host_allowed: false,
            server_supported: true,
            relays: Vec::new(),
            metrics: HashMap::new(),
            peers: HashMap::new(),
            cooldowns: Vec::new(),
            pending_pings: Vec::new(),
        }
    }

    fn relay(&self, key: &NodeId) -> Option<&RelayEntry> {
        self.relays.iter().find(|e| e.key() == *key)
    }

    fn relay_mut(&mut self, key: &NodeId) -> Option<&mut RelayEntry> {
        self.relays.iter_mut().find(|e| e.key() == *key)
    }

    fn peer_state(&self, peer: NodeId) -> Option<&PeerState> {
        self.peers.get(&peer)
    }

    fn peer_state_mut(&mut self, peer: NodeId) -> &mut PeerState {
        self.peers.entry(peer).or_insert_with(PeerState::new)
    }

    fn metric(&self, relay_key: NodeId, peer: NodeId) -> Option<&PathMetrics> {
        self.metrics.get(&(relay_key, peer))
    }

    /// Resets per-connection control state on reconnect (version counter, server/peer support).
    pub fn on_control_reconnected(&mut self) {
        self.last_applied_version = 0;
        self.server_supported = true;
        for p in self.peers.values_mut() {
            p.unsupported = false;
        }
    }

    /// Marks the server as 0.2.x (returned `unknown_method` on `set_peer_relay`, §11).
    pub fn on_server_unsupported(&mut self) {
        self.server_supported = false;
        self.host_allowed = false;
        self.relays.clear();
        for p in self.peers.values_mut() {
            p.active = None;
        }
    }

    /// True if the control server supports peer relays on the current connection.
    pub fn server_supported(&self) -> bool {
        self.server_supported
    }

    /// Latest `host_allowed` value received from the control plane.
    pub fn host_allowed(&self) -> bool {
        self.host_allowed
    }

    /// True once at least one `peer_relays` event has been applied on the current connection.
    pub fn event_received(&self) -> bool {
        self.last_applied_version > 0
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
        self.peers
            .values()
            .any(|p| p.active.is_some() || p.failover_dual_until.is_some())
    }

    /// True if any peer-relay session or peer route currently needs 250 ms polling
    /// (false at idle so `home_relay_loop` keeps its 5 s idle cadence).
    pub fn has_live_work(&self) -> bool {
        self.has_active_or_dual() || self.relays.iter().any(|e| !e.is_idle())
    }

    /// Marks a peer as non-peer-relay-capable (`peer_relay_wake` returned `unsupported`, §7.1).
    pub fn mark_peer_unsupported(&mut self, peer: NodeId) {
        let p = self.peer_state_mut(peer);
        p.unsupported = true;
        p.active = None;
    }

    /// Resets all cooldowns, relay sessions, and active peer-relay routes on a host network change (§7.4).
    pub fn on_network_change(&mut self) {
        self.cooldowns.clear();
        for entry in &mut self.relays {
            entry.ready = None;
            entry.hs = None;
        }
        for p in self.peers.values_mut() {
            p.active = None;
        }
    }

    fn platform_idx(&self, id: &RelayId) -> Option<u16> {
        self.known_platform_relays
            .iter()
            .position(|r| r == id)
            .and_then(|i| u16::try_from(i).ok())
    }

    /// Updates reconciled `netmap` membership (`local_net`, `peers[]`, `relays[]`) per §5.4 step 4.
    pub fn on_netmap(&mut self, netmap: &Netmap) {
        self.local_net = Some(netmap.network.id);
        self.known_peers.clear();
        // Peer relays never serve another network, so its nodes stay unknown.
        for p in netmap.peers.iter().filter(|peer| !peer.shared) {
            self.known_peers.push(p.key);
        }
        sort_node_ids(&mut self.known_peers);
        let own_relays = || netmap.relays.iter().filter(|relay| !relay.shared);
        let plats_same = self
            .known_platform_relays
            .iter()
            .eq(own_relays().map(|relay| &relay.id));
        if !plats_same {
            let old_plats = std::mem::take(&mut self.known_platform_relays);
            for r in own_relays() {
                self.known_platform_relays.push(r.id.clone());
            }
            let remap = |slot: &mut u16| -> bool {
                if let Some(ni) = old_plats
                    .get(usize::from(*slot))
                    .and_then(|old_id| self.known_platform_relays.iter().position(|r| r == old_id))
                    .and_then(|i| u16::try_from(i).ok())
                {
                    *slot = ni;
                    true
                } else {
                    false
                }
            };
            for entry in &mut self.relays {
                if let Some(ReadySession {
                    transport: LinkTransport::Chained(slot),
                    ..
                }) = &mut entry.ready
                {
                    if !remap(slot) {
                        entry.ready = None;
                        entry.hs = None;
                    }
                }
                if let Some(Handshake {
                    stage:
                        HsStage::ChainedHello(slot)
                        | HsStage::Auth {
                            transport: LinkTransport::Chained(slot),
                            ..
                        },
                    ..
                }) = &mut entry.hs
                {
                    if !remap(slot) {
                        entry.hs = None;
                    }
                }
            }
        }
        let net_id = netmap.network.id;
        swap_retain!(&mut self.relays, |entry| entry.candidate.ticket_net
            == net_id);
        let relays = &self.relays;
        let known = &self.known_peers;
        self.peers.retain(|&peer, ps| {
            if contains_sorted_node(known, peer) {
                if let Some(active) = ps.active {
                    if !relays
                        .iter()
                        .any(|e| e.key() == active.relay_key && e.is_ready())
                    {
                        ps.active = None;
                    }
                }
                true
            } else {
                false
            }
        });
        self.metrics.retain(|&(relay_key, peer), _| {
            contains_sorted_node(known, peer) && relays.iter().any(|e| e.key() == relay_key)
        });
        crate::shrink_map_if_sparse(&mut self.peers, 16);
        crate::shrink_map_if_sparse(&mut self.metrics, 16);
    }

    fn is_known_peer(&self, peer: &NodeId) -> bool {
        contains_sorted_node(&self.known_peers, *peer)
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
        let mut next_keys = [NodeId::from_bytes([0u8; 32]); 8];
        let mut n_next = 0usize;
        for raw in event.relays {
            if let Some((payload_bytes, sig, ticket_net, ticket_exp)) =
                self.verify_candidate(&raw, &trusted_keys)
            {
                let key = raw.key;
                let validated = ValidatedCandidate {
                    key,
                    udp: raw.udp,
                    home_relay: raw.home_relay,
                    peers: raw.peers,
                    ticket_payload: payload_bytes,
                    ticket_sig: sig,
                    ticket_net,
                    ticket_exp,
                };
                if !next_keys[..n_next].contains(&key) && n_next < next_keys.len() {
                    next_keys[n_next] = key;
                    n_next += 1;
                }
                if let Some(existing) = self.relays.iter_mut().find(|e| e.key() == key) {
                    // Reset cooldown if the server published updated UDP endpoints for R (§7.4).
                    if existing.candidate.udp != validated.udp {
                        swap_retain!(&mut self.cooldowns, |(ck, _)| *ck != key);
                    }
                    existing.candidate = validated;
                } else {
                    self.relays.push(RelayEntry::new(validated));
                }
            }
        }

        let valid_slice = &next_keys[..n_next];
        // Remove peer relays dropped from the list and fail over any peer using them.
        swap_retain!(&mut self.relays, |e| valid_slice.contains(&e.key()));
        for p in self.peers.values_mut() {
            if let Some(active) = p.active {
                if !valid_slice.contains(&active.relay_key) {
                    p.active = None;
                }
            }
        }
        self.metrics
            .retain(|&(relay_key, _), _| valid_slice.contains(&relay_key));
        crate::shrink_map_if_sparse(&mut self.peers, 16);
        crate::shrink_map_if_sparse(&mut self.metrics, 16);

        Some(self.host_allowed)
    }

    fn verify_candidate(
        &self,
        raw: &PeerRelayCandidate,
        trusted_keys: &[NodeId],
    ) -> Option<(Vec<u8>, [u8; 64], NetworkId, u64)> {
        if raw.key == self.local || raw.validate_fields().is_err() {
            return None;
        }
        let payload_bytes = raw.ticket.payload_bytes().ok()?;
        let sig = raw.ticket.signature().ok()?;
        let signing_input = peer_relay_ticket_signing_input(&payload_bytes);
        if !trusted_keys
            .iter()
            .any(|&server_key| verify_ed25519(server_key, &signing_input, &sig))
        {
            return None;
        }
        let claims = latchet_proto::netmap::PeerRelayTicketPayload::decode(&payload_bytes).ok()?;
        if claims.node != self.local || claims.relay != raw.key {
            return None;
        }
        if let Some(net) = self.local_net {
            if claims.net != net {
                return None;
            }
        }
        Some((payload_bytes, sig, claims.net, claims.exp))
    }

    /// True if `relay_key` is currently an assigned peer relay candidate.
    pub fn has_candidate(&self, relay_key: NodeId) -> bool {
        self.relay(&relay_key).is_some()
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
        if datagram.first().copied() == Some(RELAY_CHALLENGE) && datagram.len() > NONCE_LEN {
            let mut nonce = [0u8; NONCE_LEN];
            nonce.copy_from_slice(&datagram[1..1 + NONCE_LEN]);
            return self.relays.iter().find_map(|entry| {
                matches!(
                    entry.hs,
                    Some(Handshake {
                        stage: HsStage::DirectHello { .. },
                        nonce: expected,
                        ..
                    }) if expected == nonce
                )
                .then_some(entry.key())
            });
        }
        None
    }

    /// Finds the assigned peer-relay key matching a direct UDP source address.
    pub fn candidate_for_udp(&self, source: SocketAddr) -> Option<NodeId> {
        let ep = EndpointAddr::from_socket_addr(source)?;
        self.relays.iter().find_map(|entry| {
            (entry.direct_addr() == Some(source) || entry.candidate.udp.contains(&ep))
                .then_some(entry.key())
        })
    }

    /// Handles an authorized `peer_relay_punch` (`kind: "wake"`) event (§5.5 & §7.1).
    pub fn on_wake_event(
        &mut self,
        requesting_peer: NodeId,
        relay_key: NodeId,
        now: Instant,
    ) -> Vec<ClientAction> {
        if !self.is_known_peer(&requesting_peer) || !self.has_candidate(relay_key) {
            return Vec::new();
        }
        self.activate_relay(relay_key, requesting_peer, false, now)
    }

    fn candidate_allows_peer(&self, candidate: &ValidatedCandidate, peer: NodeId) -> bool {
        candidate.peers.is_empty() || (self.is_known_peer(&peer) && candidate.peers.contains(&peer))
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
        self.activate_relay_into(relay_key, peer, send_wake, now, &mut actions);
        actions
    }

    #[inline(never)]
    fn activate_relay_into(
        &mut self,
        relay_key: NodeId,
        peer: NodeId,
        send_wake: bool,
        now: Instant,
        actions: &mut Vec<ClientAction>,
    ) {
        let known = self.is_known_peer(&peer);
        let local = self.local;
        let Some(entry) = self.relay_mut(&relay_key) else {
            return;
        };
        if !entry.candidate.peers.is_empty() && (!known || !entry.candidate.peers.contains(&peer)) {
            return;
        }
        let hello_nonce = match entry.hs {
            Some(Handshake {
                stage: HsStage::DirectHello { .. },
                nonce,
                ..
            }) => nonce,
            _ => random_nonce(),
        };
        if send_wake && entry.can_wake(peer, now) {
            entry.set_wake(peer, now);
            push_action(
                actions,
                ClientAction::ControlWake {
                    relay: relay_key,
                    peer,
                    nonce: hello_nonce,
                },
            );
        }
        if entry.is_idle() {
            send_hello_udp(&entry.candidate.udp, hello_nonce, local, actions);
            entry.hs = Some(Handshake {
                stage: HsStage::DirectHello {
                    wake_sent: send_wake,
                    wake_peer: Some(peer),
                },
                nonce: hello_nonce,
                started_at: now,
                last_sent_at: now,
            });
        } else if let Some(r) = &mut entry.ready {
            r.last_used = now;
        }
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
        self.on_relay_message(relay_key, LinkTransport::Direct(source), bytes, now)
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
        let Some(pidx) = self.platform_idx(&platform_relay) else {
            return Vec::new();
        };
        self.on_relay_message(relay_key, LinkTransport::Chained(pidx), bytes, now)
    }

    fn on_relay_message(
        &mut self,
        relay_key: NodeId,
        from_transport: LinkTransport,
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
        let Some(ridx) = self.relays.iter().position(|e| e.key() == relay_key) else {
            return Vec::new();
        };
        let ready_matches = self.relays[ridx]
            .ready
            .is_some_and(|r| r.transport == from_transport);
        let mut actions = Vec::new();
        match msg {
            RelayMessage::Challenge(ch) => {
                // NOTE: observed_addr from a peer relay is deliberately IGNORED (§3.3 & §10.1).
                let entry = &mut self.relays[ridx];
                let expected = entry.hs.is_some_and(|h| {
                    h.nonce == ch.nonce
                        && match (h.stage, from_transport) {
                            (HsStage::DirectHello { .. }, LinkTransport::Direct(_)) => true,
                            (HsStage::ChainedHello(pidx), LinkTransport::Chained(fidx)) => {
                                pidx == fidx
                            }
                            (HsStage::ReauthHello, _) => ready_matches,
                            _ => false,
                        }
                });
                if expected {
                    let auth_nonce = random_nonce();
                    let auth_bytes = build_auth_bytes(
                        &self.signer,
                        self.local,
                        relay_key,
                        ch.cookie,
                        auth_nonce,
                        &entry.candidate,
                    );
                    entry.hs = Some(Handshake {
                        stage: HsStage::Auth {
                            transport: from_transport,
                            cookie: ch.cookie,
                        },
                        nonce: auth_nonce,
                        started_at: now,
                        last_sent_at: now,
                    });
                    emit_to_transport(
                        &self.known_platform_relays,
                        from_transport,
                        relay_key,
                        auth_bytes,
                        &mut actions,
                    );
                }
            }
            RelayMessage::AuthOk(ok) => {
                // An answer to nothing is dropped before its signature costs
                // anything.
                if !matches!(
                    self.relays[ridx].hs,
                    Some(Handshake {
                        stage: HsStage::Auth { transport, .. },
                        nonce,
                        ..
                    }) if nonce == ok.nonce && transport == from_transport
                ) {
                    return actions;
                }
                let signing_input = auth_ok_signing_input(
                    ok.nonce,
                    self.local,
                    relay_key,
                    ok.observed_addr,
                    ok.keepalive_secs,
                );
                if !verify_ed25519(relay_key, &signing_input, &ok.signature) {
                    return actions;
                }
                let keepalive = Duration::from_secs(u64::from(ok.keepalive_secs.clamp(1, 60)));
                let entry = &mut self.relays[ridx];
                let ticket_exp = entry.candidate.ticket_exp;
                entry.hs = None;
                if let Some(r) = &mut entry.ready {
                    if r.transport == from_transport {
                        r.session_ticket_exp = ticket_exp;
                        r.last_rx = now;
                        r.missed_keepalives = 0;
                    }
                } else {
                    entry.ready = Some(ReadySession {
                        transport: from_transport,
                        keepalive,
                        last_rx: now,
                        last_keepalive_sent: None,
                        keepalive_nonce: None,
                        missed_keepalives: 0,
                        session_ticket_exp: ticket_exp,
                        last_used: now,
                    });
                }
            }
            RelayMessage::AuthErr(err) => {
                if matches!(
                    self.relays[ridx].hs,
                    Some(Handshake {
                        stage: HsStage::Auth { transport, .. },
                        nonce,
                        ..
                    }) if nonce == err.nonce && transport == from_transport
                ) {
                    self.fail_relay(relay_key, now);
                }
            }
            RelayMessage::KeepaliveAck(ack) => {
                // observed_addr ignored (§3.3).
                if ready_matches {
                    if let Some(r) = &mut self.relays[ridx].ready {
                        if r.keepalive_nonce == Some(ack.nonce) {
                            r.last_rx = now;
                            r.keepalive_nonce = None;
                            r.missed_keepalives = 0;
                        }
                    }
                }
            }
            RelayMessage::PeerGone(gone) => {
                if !ready_matches {
                    return actions;
                }
                let entry = &mut self.relays[ridx];
                if !entry.matches_send_nonce(gone.nonce, gone.dst) {
                    return actions;
                }
                let in_grace = entry.in_wake_grace(gone.dst, now);
                if in_grace {
                    // The relay answered this probe before the destination joined.
                    // Do not count the same SEND again as loss after wake-up.
                    if let Some(i) = self.pending_pings.iter().position(|p| {
                        p.relay_key == relay_key && p.peer == gone.dst && p.send_nonce == gone.nonce
                    }) {
                        self.pending_pings.swap_remove(i);
                    }
                }
                let active_for_relay = self
                    .peer_state(gone.dst)
                    .and_then(|p| p.active)
                    .filter(|a| a.relay_key == relay_key);
                if let Some(active) = active_for_relay {
                    if active.established || !in_grace {
                        self.fail_peer_path(gone.dst, relay_key, now);
                    }
                }
            }
            RelayMessage::Recv(recv) => {
                if !ready_matches || recv.src == self.local || !self.is_known_peer(&recv.src) {
                    return actions;
                }
                let Some(&inner_first) = recv.payload.first() else {
                    return actions;
                };
                // Strict loop prevention: nested relay frames 0x20..0x2F inside RECV MUST drop (§6.2).
                if (0x20..=0x2f).contains(&inner_first) {
                    return actions;
                }
                if let Some(r) = &mut self.relays[ridx].ready {
                    r.last_rx = now;
                    r.last_used = now;
                }
                match inner_first {
                    PATH_PING => {
                        if let Some(pong_bytes) =
                            self.handle_relayed_ping(recv.src, &recv.payload, now)
                        {
                            if let Some((send_action, _)) =
                                self.encode_peer_relay_send(relay_key, recv.src, &pong_bytes, now)
                            {
                                push_action(&mut actions, send_action);
                            }
                        }
                    }
                    PATH_PONG => {
                        self.handle_relayed_pong(relay_key, recv.src, &recv.payload, now);
                    }
                    PATH_CALLME => {
                        let hint = self.relays[ridx]
                            .candidate
                            .udp
                            .first()
                            .copied()
                            .unwrap_or_else(EndpointAddr::unspecified);
                        push_action(
                            &mut actions,
                            ClientAction::DeliverCallme {
                                from: recv.src,
                                source_hint: hint,
                                payload: recv.payload,
                            },
                        );
                    }
                    0x40..=0xff => {
                        if let Some(ps) = self.peers.get_mut(&recv.src) {
                            if let Some(active) = &mut ps.active {
                                if active.relay_key == relay_key {
                                    active.tx_without_rx_since = None;
                                    active.established = true;
                                }
                            }
                        }
                        push_action(
                            &mut actions,
                            ClientAction::DeliverQuic {
                                from: *recv.src.as_bytes(),
                                payload: recv.payload,
                            },
                        );
                    }
                    _ => {}
                }
            }
            _ => {}
        }
        actions
    }

    /// Handles a validated platform relay `PEER_GONE(dst)` indicating chained peer relay `dst`
    /// is not connected to `platform_relay`.
    pub fn on_platform_peer_gone(&mut self, platform_relay: &RelayId, dst: NodeId, now: Instant) {
        let Some(pidx) = self.platform_idx(platform_relay) else {
            return;
        };
        let should_fail = self.relay(&dst).is_some_and(|e| {
            e.ready
                .is_some_and(|r| r.transport == LinkTransport::Chained(pidx))
                || matches!(
                    e.hs,
                    Some(Handshake {
                        stage: HsStage::ChainedHello(p)
                            | HsStage::Auth {
                                transport: LinkTransport::Chained(p),
                                ..
                            },
                        ..
                    }) if p == pidx
                )
        });
        if should_fail {
            self.fail_relay(dst, now);
        }
    }

    /// Attempts to build a send action for a QUIC datagram in a single `peers`
    /// lookup, distinguishing inactive peers from locally dropped oversized packets.
    pub(super) fn try_send_quic(
        &mut self,
        peer: PeerKey,
        datagram: &[u8],
        now: Instant,
    ) -> PeerRelaySend {
        let peer_id = NodeId::from_bytes(peer);
        let Some(ps) = self.peers.get_mut(&peer_id) else {
            return PeerRelaySend::NotActive;
        };
        let Some(active) = ps.active.as_mut() else {
            return PeerRelaySend::NotActive;
        };
        if datagram.len() > MAX_PEER_RELAY_PAYLOAD {
            active.oversized_drop_until = Some(now + Duration::from_secs(3));
            return PeerRelaySend::Dropped;
        }
        let Some((action, _)) = encode_peer_relay_send_inner(
            &mut self.relays,
            &self.known_platform_relays,
            active.relay_key,
            peer_id,
            datagram,
            now,
        ) else {
            return PeerRelaySend::Dropped;
        };
        if active.tx_without_rx_since.is_none() {
            active.tx_without_rx_since = Some(now);
        }
        let dual_fallback = ps.failover_dual_until.is_some_and(|until| now < until);
        PeerRelaySend::Send {
            action,
            dual_fallback,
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
        match self.try_send_quic(peer, datagram, now) {
            PeerRelaySend::Send {
                action,
                dual_fallback,
            } => Some((action, dual_fallback)),
            PeerRelaySend::NotActive | PeerRelaySend::Dropped => None,
        }
    }

    /// True when `peer` is currently routed through a peer relay.
    pub fn has_active_peer_relay(&self, peer: PeerKey) -> bool {
        self.peer_state(NodeId::from_bytes(peer))
            .is_some_and(|p| p.active.is_some())
    }

    /// True when `peer` is currently routed through a peer relay (so QUIC must cap MTU to 1280).
    pub fn active_path_info(&self, peer: PeerKey) -> Option<PathInfo> {
        let peer_id = NodeId::from_bytes(peer);
        let active = self.peer_state(peer_id)?.active?;
        let id = peer_relay_id(active.relay_key);
        let kind = if active.chained {
            PathKind::PeerRelayChained(id)
        } else {
            PathKind::PeerRelay(id)
        };
        let rtt_ms = self
            .metric(active.relay_key, peer_id)
            .and_then(|m| m.srtt_ms)
            .map(|ms| ms.round() as u32);
        Some(PathInfo {
            kind,
            rtt_ms,
            fallback_reason: None,
        })
    }

    /// True when `peer` is currently inside a 2s failover dual-send window (§7.4 #4).
    pub fn in_failover_dual_send(&self, peer: PeerKey, now: Instant) -> bool {
        let peer_id = NodeId::from_bytes(peer);
        self.peer_state(peer_id)
            .and_then(|p| p.failover_dual_until)
            .is_some_and(|until| now < until)
    }

    // A final QUIC ACK need not elicit a reply. Time spent between flows
    // must not count towards the next flow's blackhole window.
    pub(super) fn on_flow_idle(&mut self, peer: NodeId) {
        if let Some(active) = self.peers.get_mut(&peer).and_then(|p| p.active.as_mut()) {
            active.tx_without_rx_since = None;
            active.stall_quic_base = None;
        }
    }

    /// Drives handshakes (300ms punch, 1s chained fallback), keepalives, ticket
    /// re-authentication, end-to-end relayed `PING` probes, stall detection, and
    /// composite-cost path selection across active/dialing peers (§7).
    pub fn tick(
        &mut self,
        now: Instant,
        active_peers: &[PeerEvalInput],
        ready_platform_relays: &[RelayId],
    ) -> Vec<ClientAction> {
        let mut actions = Vec::new();
        let unix_now = unix_secs();

        // Expire old pending PINGs (> 3s timeout -> record probe loss).
        let mut i = 0;
        while i < self.pending_pings.len() {
            let p = self.pending_pings[i];
            if elapsed_ge(now, p.sent_at, Duration::from_secs(3)) {
                self.pending_pings.swap_remove(i);
                if let Some(m) = self.metrics.get_mut(&(p.relay_key, p.peer)) {
                    m.record_probe_timeout();
                }
            } else {
                i += 1;
            }
        }
        let active_set: HashSet<NodeId> = if self.peers.is_empty() || active_peers.is_empty() {
            HashSet::new()
        } else {
            active_peers.iter().map(|input| input.peer).collect()
        };
        let mut in_use_mask = 0u64;
        for (&peer, ps) in &mut self.peers {
            // Visibility in the map outlives the last QUIC connection.
            if ps.active.is_some() && !active_set.contains(&peer) {
                ps.active = None;
            }
            if let Some(active) = ps.active {
                if let Some(ridx) = self.relays.iter().position(|e| e.key() == active.relay_key) {
                    if ridx < 64 {
                        in_use_mask |= 1u64 << ridx;
                    }
                }
            }
            if ps.failover_dual_until.is_some_and(|until| now >= until) {
                ps.failover_dual_until = None;
            }
        }

        // 1. Advance relay session handshakes, keepalives, re-auth, and idle expiry.
        self.tick_relays(
            now,
            unix_now,
            active_peers,
            ready_platform_relays,
            in_use_mask,
            &mut actions,
        );

        // 2. Evaluate active/dialing peers: stall detection, lazy activation, probing, and selection.
        for &input in active_peers {
            let peer = input.peer;
            let (direct_newly_verified, cur_active) = {
                let ps = self.peer_state_mut(peer);
                if ps.unsupported {
                    ps.active = None;
                    continue;
                }
                let direct_newly_verified = input.direct_ready && !ps.had_direct;
                ps.had_direct = input.direct_ready;
                (direct_newly_verified, ps.active)
            };

            if let Some(mut active) = cur_active {
                let relay_key = active.relay_key;
                let srtt = self.metric(relay_key, peer).and_then(|m| m.srtt_ms);
                let limit = stall_window(srtt);
                let mut stalled = active
                    .tx_without_rx_since
                    .is_some_and(|since| elapsed_ge(now, since, limit));
                if let Some(q) = input.quic {
                    let mtu_step = active.oversized_drop_until.is_some_and(|until| now < until);
                    let m = metrics_entry(&mut self.metrics, (relay_key, peer));
                    if mtu_step {
                        m.quic_baseline = Some(q);
                    } else {
                        m.update_from_quic(q);
                    }
                    match active.stall_quic_base {
                        Some((base_acks, base_lost, since))
                            if q.acks_rx <= base_acks && !mtu_step =>
                        {
                            if q.lost_packets > base_lost && elapsed_ge(now, since, limit) {
                                stalled = true;
                            }
                        }
                        _ => active.stall_quic_base = Some((q.acks_rx, q.lost_packets, now)),
                    }
                }
                if stalled {
                    self.fail_peer_path(peer, relay_key, now);
                } else if let Some(ps) = self.peers.get_mut(&peer) {
                    ps.active = Some(active);
                }
            }

            let mut eligible_buf = [NodeId::from_bytes([0u8; 32]); 8];
            let mut n_elig = 0usize;
            for e in &self.relays {
                let k = e.key();
                if k != peer
                    && self.candidate_allows_peer(&e.candidate, peer)
                    && !self.is_in_cooldown(k, now)
                    && n_elig < eligible_buf.len()
                {
                    eligible_buf[n_elig] = k;
                    n_elig += 1;
                }
            }
            let eligible_relays = &eligible_buf[..n_elig];

            // Track QUIC packet loss on the active direct or platform-relay path (§7.2)
            // when not currently routed through a peer relay.
            let mut eff_input = input;
            let ps = self.peer_state_mut(peer);
            let cur_kind = if ps.active.is_some() {
                None
            } else if input.direct_ready {
                Some(NonPrPathKind::Direct)
            } else if input.platform_ready {
                Some(NonPrPathKind::Platform)
            } else {
                None
            };
            if let (Some(kind), Some(q)) = (cur_kind, input.quic) {
                if ps.base_kind != Some(kind) {
                    ps.base_kind = Some(kind);
                    ps.base_quic = PathMetrics::default();
                }
                ps.base_quic.update_from_quic(q);
                if ps.base_quic.quic_baseline.is_some() && ps.base_quic.loss_pct > 0.0 {
                    let slot = match kind {
                        NonPrPathKind::Direct => &mut eff_input.direct_loss_pct,
                        NonPrPathKind::Platform => &mut eff_input.platform_loss_pct,
                    };
                    if slot.is_none() {
                        *slot = Some(ps.base_quic.loss_pct);
                    }
                }
            } else if cur_kind.is_none() {
                ps.base_kind = None;
                ps.base_quic = PathMetrics::default();
            }

            let active_degraded = eff_input
                .direct_loss_pct
                .is_some_and(|l| l >= DEGRADED_LOSS_PCT)
                || eff_input.direct_rtt_ms.is_some_and(|r| r >= 150.0);
            // Probing an unused relay keeps its session alive after direct recovery.
            if eff_input.direct_ready && !active_degraded && ps.active.is_none() {
                continue;
            }
            if !eff_input.direct_ready || active_degraded {
                for &r in eligible_relays {
                    // A shared session can already be ready before this peer joins it.
                    if self.relay(&r).is_some_and(RelayEntry::is_idle)
                        || self
                            .metric(r, peer)
                            .and_then(|m| m.last_probe_sent)
                            .is_none_or(|at| elapsed_ge(now, at, IDLE_SESSION_TIMEOUT))
                    {
                        self.activate_relay_into(r, peer, true, now, &mut actions);
                    }
                }
            }

            for &r in eligible_relays {
                let Some(entry) = self.relay(&r) else {
                    continue;
                };
                if !entry.is_ready() {
                    continue;
                }
                let interval = if entry.in_wake_grace(peer, now) {
                    WAKE_PROBE_INTERVAL
                } else {
                    RELAY_PROBE_INTERVAL
                };
                if self
                    .metric(r, peer)
                    .and_then(|m| m.last_probe_sent)
                    .is_none_or(|at| elapsed_ge(now, at, interval))
                {
                    if let Some(action) = self.send_relayed_ping(r, peer, now) {
                        push_action(&mut actions, action);
                    }
                }
            }

            self.evaluate_selection(
                peer,
                &eff_input,
                eligible_relays,
                direct_newly_verified,
                now,
            );
        }

        actions
    }

    fn tick_relays(
        &mut self,
        now: Instant,
        unix_now: u64,
        active_peers: &[PeerEvalInput],
        ready_platform_relays: &[RelayId],
        in_use_mask: u64,
        actions: &mut Vec<ClientAction>,
    ) {
        let mut failed_buf = [NodeId::from_bytes([0u8; 32]); 8];
        let mut n_failed = 0usize;
        let known_peers = &self.known_peers;
        let known_plat = &self.known_platform_relays;
        let local = self.local;
        let signer = &self.signer;
        for (ridx, entry) in self.relays.iter_mut().enumerate() {
            let relay_key = entry.key();
            swap_retain!(&mut entry.wake_sent, |(_, at)| {
                !elapsed_ge(now, *at, Duration::from_secs(15))
            });
            let mut failed = false;
            if let Some(r) = &mut entry.ready {
                let transport = r.transport;
                let in_use = ridx < 64 && (in_use_mask & (1u64 << ridx)) != 0;
                if !in_use && elapsed_ge(now, r.last_used, IDLE_SESSION_TIMEOUT) {
                    entry.ready = None;
                    entry.hs = None;
                    continue;
                }
                if r.last_keepalive_sent
                    .is_none_or(|at| elapsed_ge(now, at, r.keepalive))
                    && elapsed_ge(now, r.last_rx, r.keepalive)
                {
                    if r.keepalive_nonce.is_some() {
                        r.missed_keepalives = r.missed_keepalives.saturating_add(1);
                        if r.missed_keepalives >= MAX_MISSED_KEEPALIVES {
                            failed = true;
                        }
                    }
                    if !failed {
                        let ka_nonce = random_nonce();
                        r.keepalive_nonce = Some(ka_nonce);
                        r.last_keepalive_sent = Some(now);
                        if let Ok(bytes) = RelayMessage::Keepalive(ka_nonce).encode() {
                            emit_to_transport(known_plat, transport, relay_key, bytes, actions);
                        }
                    }
                }
            }
            if !failed {
                if let Some(mut hs) = entry.hs {
                    let is_reauth = entry.ready.is_some();
                    let mut clear_hs = false;
                    match &mut hs.stage {
                        HsStage::DirectHello {
                            wake_sent,
                            wake_peer,
                        } => {
                            let cand_allows = |p: NodeId| {
                                entry.candidate.peers.is_empty()
                                    || (contains_sorted_node(known_peers, p)
                                        && entry.candidate.peers.contains(&p))
                            };
                            let mut punch_sent = false;
                            if !*wake_sent && elapsed_ge(now, hs.started_at, DIRECT_PUNCH_DELAY) {
                                let target_peer = active_peers
                                    .iter()
                                    .map(|p| p.peer)
                                    .find(|&p| cand_allows(p))
                                    .or_else(|| wake_peer.filter(|&p| cand_allows(p)));
                                if let Some(target_peer) = target_peer {
                                    *wake_sent = true;
                                    entry.set_wake(target_peer, now);
                                    push_action(
                                        actions,
                                        ClientAction::ControlWake {
                                            relay: relay_key,
                                            peer: target_peer,
                                            nonce: hs.nonce,
                                        },
                                    );
                                    punch_sent = true;
                                }
                            }
                            if !punch_sent && elapsed_ge(now, hs.started_at, CHAINED_FALLBACK_DELAY)
                            {
                                let plat_idx = entry.candidate.home_relay.as_ref().and_then(|id| {
                                    ready_platform_relays
                                        .contains(id)
                                        .then(|| known_plat.iter().position(|r| r == id))
                                        .flatten()
                                        .and_then(|i| u16::try_from(i).ok())
                                });
                                if let Some(pidx) = plat_idx {
                                    let new_nonce = random_nonce();
                                    hs = Handshake {
                                        stage: HsStage::ChainedHello(pidx),
                                        nonce: new_nonce,
                                        started_at: now,
                                        last_sent_at: now,
                                    };
                                    emit_to_transport(
                                        known_plat,
                                        LinkTransport::Chained(pidx),
                                        relay_key,
                                        encode_hello(new_nonce, local),
                                        actions,
                                    );
                                    punch_sent = true;
                                } else if elapsed_ge(now, hs.started_at, Duration::from_secs(4)) {
                                    failed = true;
                                }
                            }
                            if !failed
                                && !punch_sent
                                && elapsed_ge(now, hs.last_sent_at, HANDSHAKE_RETRY)
                            {
                                hs.last_sent_at = now;
                                send_hello_udp(&entry.candidate.udp, hs.nonce, local, actions);
                            }
                        }
                        HsStage::ChainedHello(pidx) => {
                            if elapsed_ge(now, hs.started_at, Duration::from_secs(4)) {
                                failed = true;
                            } else if elapsed_ge(now, hs.last_sent_at, HANDSHAKE_RETRY) {
                                hs.last_sent_at = now;
                                emit_to_transport(
                                    known_plat,
                                    LinkTransport::Chained(*pidx),
                                    relay_key,
                                    encode_hello(hs.nonce, local),
                                    actions,
                                );
                            }
                        }
                        HsStage::ReauthHello => {
                            if elapsed_ge(now, hs.started_at, Duration::from_secs(3)) {
                                clear_hs = true;
                            } else if elapsed_ge(now, hs.last_sent_at, HANDSHAKE_RETRY) {
                                hs.last_sent_at = now;
                                if let Some(r) = entry.ready {
                                    emit_to_transport(
                                        known_plat,
                                        r.transport,
                                        relay_key,
                                        encode_hello(hs.nonce, local),
                                        actions,
                                    );
                                }
                            }
                        }
                        HsStage::Auth { transport, cookie } => {
                            if elapsed_ge(now, hs.started_at, Duration::from_secs(3)) {
                                if is_reauth {
                                    clear_hs = true;
                                } else {
                                    failed = true;
                                }
                            } else if elapsed_ge(now, hs.last_sent_at, HANDSHAKE_RETRY) {
                                hs.last_sent_at = now;
                                let bytes = build_auth_bytes(
                                    signer,
                                    local,
                                    relay_key,
                                    *cookie,
                                    hs.nonce,
                                    &entry.candidate,
                                );
                                emit_to_transport(
                                    known_plat, *transport, relay_key, bytes, actions,
                                );
                            }
                        }
                    }
                    entry.hs = if clear_hs { None } else { Some(hs) };
                }
                if !failed {
                    if let Some(r) = entry.ready {
                        if r.session_ticket_exp.saturating_sub(unix_now) < TICKET_REAUTH_MARGIN_SECS
                            && entry.candidate.ticket_exp > r.session_ticket_exp
                            && entry.hs.is_none()
                        {
                            let nonce = random_nonce();
                            entry.hs = Some(Handshake {
                                stage: HsStage::ReauthHello,
                                nonce,
                                started_at: now,
                                last_sent_at: now,
                            });
                            emit_to_transport(
                                known_plat,
                                r.transport,
                                relay_key,
                                encode_hello(nonce, local),
                                actions,
                            );
                        }
                    }
                }
            }
            if failed && n_failed < failed_buf.len() {
                failed_buf[n_failed] = relay_key;
                n_failed += 1;
            }
        }
        for &failed in &failed_buf[..n_failed] {
            self.fail_relay(failed, now);
        }
    }

    fn evaluate_selection(
        &mut self,
        peer: NodeId,
        input: &PeerEvalInput,
        eligible_relays: &[NodeId],
        direct_newly_verified: bool,
        now: Instant,
    ) {
        let direct_cost = input.direct_ready.then(|| {
            let loss = input.direct_loss_pct.unwrap_or(0.0);
            (
                composite_cost_ms(input.direct_rtt_ms.unwrap_or(5.0), loss, BIAS_DIRECT_MS),
                loss,
            )
        });
        let platform_cost = input.platform_ready.then(|| {
            let loss = input.platform_loss_pct.unwrap_or(0.0);
            let bias = if input.platform_tcp {
                BIAS_PLATFORM_TCP_MS
            } else {
                BIAS_PLATFORM_UDP_MS
            };
            (
                composite_cost_ms(input.platform_rtt_ms.unwrap_or(100.0), loss, bias),
                loss,
            )
        });
        // Without a peer relay, the sender always takes verified direct UDP first.
        let baseline = direct_cost.or(platform_cost);
        let cur_active = self.peer_state(peer).and_then(|p| p.active);

        if direct_newly_verified {
            if let (Some((d_cost, d_loss)), Some(active)) = (direct_cost, cur_active) {
                let (a_cost, a_loss) =
                    self.peer_relay_cost(active.relay_key, peer, active.chained, f64::INFINITY);
                if direct_recovery_upgrades(d_cost, d_loss, a_cost, a_loss) {
                    if let Some(ps) = self.peers.get_mut(&peer) {
                        ps.active = None;
                    }
                    return;
                }
            }
        }

        let mut best_pr: Option<(NodeId, bool, f64, f64, bool)> = None;
        for &r in eligible_relays {
            let Some(entry) = self.relay(&r) else {
                continue;
            };
            if !entry.is_ready() {
                continue;
            }
            let chained = entry.is_chained();
            let bias = pr_bias(chained);
            let m = self.metric(r, peer);
            let confirmed = m.is_some_and(PathMetrics::is_confirmed);
            let loss = m.map(|m| m.loss_pct).unwrap_or(0.0);
            let effective_cost = match m.and_then(|m| m.srtt_ms) {
                Some(s) => composite_cost_ms(s, loss, bias),
                // A ready session to R says nothing about P's attachment. During
                // wake-up, let a signed PONG confirm P before starting QUIC's stall clock.
                None if !input.direct_ready
                    && !input.platform_ready
                    && !entry.in_wake_grace(peer, now) =>
                {
                    50.0 + bias
                }
                None => continue,
            };
            let replace = best_pr.is_none_or(|(_, _, cur_cost, cur_loss, _)| {
                let (new_deg, cur_deg) = (loss >= DEGRADED_LOSS_PCT, cur_loss >= DEGRADED_LOSS_PCT);
                (!new_deg && cur_deg) || (new_deg == cur_deg && effective_cost < cur_cost)
            });
            if replace {
                best_pr = Some((r, chained, effective_cost, loss, confirmed));
            }
        }

        if let Some(active) = cur_active {
            let hold_active = !elapsed_ge(now, active.selected_at, PEER_RELAY_HOLD);
            let (active_cost, active_loss) = self.peer_relay_cost(
                active.relay_key,
                peer,
                active.chained,
                100.0 + pr_bias(active.chained),
            );
            if let Some((c_cost, c_loss)) = baseline {
                if should_switch_path(active_cost, active_loss, c_cost, c_loss, hold_active, true) {
                    if let Some(ps) = self.peers.get_mut(&peer) {
                        ps.active = None;
                    }
                    return;
                }
            }
            if let Some((r, chained, r_cost, r_loss, confirmed)) = best_pr {
                if r != active.relay_key
                    && should_switch_path(
                        active_cost,
                        active_loss,
                        r_cost,
                        r_loss,
                        hold_active,
                        confirmed,
                    )
                {
                    self.peer_state_mut(peer).active = Some(ActivePeerRelay::new(r, chained, now));
                }
            }
            return;
        }

        let Some((r, chained, r_cost, r_loss, confirmed)) = best_pr else {
            return;
        };
        let take_over = if !input.direct_ready && !input.platform_ready {
            true
        } else if let Some((cur_cost, cur_loss)) = baseline {
            should_switch_path(cur_cost, cur_loss, r_cost, r_loss, false, confirmed)
        } else {
            false
        };
        if take_over {
            self.peer_state_mut(peer).active = Some(ActivePeerRelay::new(r, chained, now));
        }
    }

    fn peer_relay_cost(
        &self,
        relay_key: NodeId,
        peer: NodeId,
        chained: bool,
        fallback_cost: f64,
    ) -> (f64, f64) {
        let m = self.metric(relay_key, peer);
        let loss = m.map(|m| m.loss_pct).unwrap_or(0.0);
        let cost = m
            .and_then(|m| m.srtt_ms)
            .map(|s| composite_cost_ms(s, loss, pr_bias(chained)))
            .unwrap_or(fallback_cost);
        (cost, loss)
    }

    fn send_relayed_ping(
        &mut self,
        relay_key: NodeId,
        peer: NodeId,
        now: Instant,
    ) -> Option<ClientAction> {
        let entry = self.relay(&relay_key)?;
        let target_addr = entry
            .direct_addr()
            .and_then(EndpointAddr::from_socket_addr)
            .or_else(|| entry.candidate.udp.first().copied())?;
        let tx_id = random_tx_id();
        let mut ping = Ping::new(tx_id, self.local, peer, unix_secs(), target_addr);
        let sig = self.signer.sign(&ping.signing_bytes());
        ping.sig.copy_from_slice(sig.as_ref());
        let ping_bytes = ping.encode();
        let (action, send_nonce) =
            self.encode_peer_relay_send(relay_key, peer, &ping_bytes, now)?;
        if self.pending_pings.len() >= MAX_PENDING_PINGS {
            self.pending_pings.remove(0);
        }
        self.pending_pings.push(PendingRelayedPing {
            send_nonce,
            tx_id,
            relay_key,
            peer,
            sent_at: now,
        });
        metrics_entry(&mut self.metrics, (relay_key, peer)).last_probe_sent = Some(now);
        Some(action)
    }

    fn handle_relayed_ping(&mut self, src: NodeId, bytes: &[u8], now: Instant) -> Option<Vec<u8>> {
        let ping = Ping::decode(bytes).ok()?;
        if ping.from != src || ping.to != self.local {
            return None;
        }
        if unix_secs().abs_diff(ping.ts) > PING_MAX_SKEW_SECS {
            return None;
        }
        // Before the signature: checking one costs far more than sending it.
        if !self.peer_state_mut(src).take_ping_answer(now) {
            return None;
        }
        if !verify_ed25519(ping.from, &ping.signing_bytes(), &ping.sig) {
            return None;
        }
        let mut pong = Pong::new(ping.tx_id, self.local, src, EndpointAddr::unspecified());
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
        let Some(pos) = self
            .pending_pings
            .iter()
            .position(|p| p.tx_id == pong.tx_id)
        else {
            return;
        };
        let pending = self.pending_pings[pos];
        if pending.relay_key != relay_key || pending.peer != src {
            return;
        }
        if elapsed_ge(
            now,
            pending.sent_at,
            Duration::from_secs(PING_MAX_SKEW_SECS + 1),
        ) {
            self.pending_pings.swap_remove(pos);
            return;
        }
        if !verify_ed25519(pong.from, &pong.signing_bytes(), &pong.sig) {
            return;
        }
        self.pending_pings.swap_remove(pos);
        let rtt_ms = now.saturating_duration_since(pending.sent_at).as_secs_f64() * 1000.0;
        metrics_entry(&mut self.metrics, (relay_key, src)).record_probe_rtt(rtt_ms);
    }

    #[inline(never)]
    fn encode_peer_relay_send(
        &mut self,
        relay_key: NodeId,
        dst: NodeId,
        payload: &[u8],
        now: Instant,
    ) -> Option<(ClientAction, Nonce)> {
        encode_peer_relay_send_inner(
            &mut self.relays,
            &self.known_platform_relays,
            relay_key,
            dst,
            payload,
            now,
        )
    }

    fn fail_peer_path(&mut self, peer: NodeId, relay_key: NodeId, now: Instant) {
        let ps = self.peer_state_mut(peer);
        ps.active = None;
        ps.failover_dual_until = Some(now + FAILOVER_DUAL_SEND);
        // A probe on the failed path must not suppress a wake after cooldown.
        self.metrics.remove(&(relay_key, peer));
        self.penalize_relay(relay_key, now);
    }

    #[inline(never)]
    fn fail_relay(&mut self, relay_key: NodeId, now: Instant) {
        if let Some(entry) = self.relay_mut(&relay_key) {
            entry.ready = None;
            entry.hs = None;
        }
        for ps in self.peers.values_mut() {
            if ps.active.is_some_and(|a| a.relay_key == relay_key) {
                ps.active = None;
                ps.failover_dual_until = Some(now + FAILOVER_DUAL_SEND);
            }
        }
        self.penalize_relay(relay_key, now);
    }

    #[inline(never)]
    fn penalize_relay(&mut self, relay_key: NodeId, now: Instant) {
        let existing_pos = self.cooldowns.iter().position(|(k, _)| *k == relay_key);
        if existing_pos.is_none() && self.cooldowns.len() >= MAX_COOLDOWN_ENTRIES {
            if let Some((pos, _)) = self
                .cooldowns
                .iter()
                .enumerate()
                .min_by_key(|(_, (_, c))| c.until)
            {
                self.cooldowns.swap_remove(pos);
            }
        }
        let dur = existing_pos
            .map(|pos| self.cooldowns[pos].1.next_duration)
            .unwrap_or(COOLDOWN_INITIAL);
        let next = (dur * 2).min(COOLDOWN_MAX);
        let cd = Cooldown {
            until: now + dur,
            next_duration: next,
        };
        if let Some(pos) = existing_pos {
            self.cooldowns[pos].1 = cd;
        } else {
            self.cooldowns.push((relay_key, cd));
        }
    }

    fn is_in_cooldown(&self, relay_key: NodeId, now: Instant) -> bool {
        self.cooldowns
            .iter()
            .any(|&(k, c)| k == relay_key && now < c.until)
    }
}

/// Snapshot of one active/dialing peer passed to [`PeerRelayManager::tick`].
#[derive(Debug, Clone, Copy)]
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

impl PeerEvalInput {
    /// Creates a blank evaluation input for `peer` with no verified paths yet.
    pub const fn new(peer: NodeId) -> Self {
        Self {
            peer,
            direct_ready: false,
            direct_rtt_ms: None,
            direct_loss_pct: None,
            platform_ready: false,
            platform_tcp: false,
            platform_rtt_ms: None,
            platform_loss_pct: None,
            quic: None,
        }
    }
}

#[inline(never)]
fn encode_peer_relay_send_inner(
    relays: &mut [RelayEntry],
    known_platform_relays: &[RelayId],
    relay_key: NodeId,
    dst: NodeId,
    payload: &[u8],
    now: Instant,
) -> Option<(ClientAction, Nonce)> {
    if payload.is_empty() || payload.len() > MAX_PEER_RELAY_PAYLOAD {
        return None;
    }
    let nonce = random_nonce();
    let bytes = RelaySend::encode_parts(nonce, &dst, payload).ok()?;
    let transport = {
        let entry = relays.iter_mut().find(|e| e.key() == relay_key)?;
        let r = entry.ready.as_mut()?;
        r.last_used = now;
        let transport = r.transport;
        entry.record_send_nonce(nonce, dst);
        transport
    };
    let action = match transport {
        LinkTransport::Direct(to) => ClientAction::SendUdp { to, bytes },
        LinkTransport::Chained(idx) => {
            let plat = known_platform_relays.get(usize::from(idx))?;
            ClientAction::SendViaPlatformRelay {
                platform_relay: plat.clone(),
                peer_relay: relay_key,
                bytes,
            }
        }
    };
    Some((action, nonce))
}

#[inline(never)]
fn contains_sorted_node(list: &[NodeId], key: NodeId) -> bool {
    list.binary_search_by_key(&key.as_bytes(), |k| k.as_bytes())
        .is_ok()
}

fn pr_bias(chained: bool) -> f64 {
    if chained {
        BIAS_PEER_RELAY_CHAINED_MS
    } else {
        BIAS_PEER_RELAY_DIRECT_MS
    }
}

#[inline(never)]
fn should_switch_path(
    cur_cost: f64,
    cur_loss: f64,
    new_cost: f64,
    new_loss: f64,
    hold_active: bool,
    confirmed: bool,
) -> bool {
    let new_healthy = new_loss < DEGRADED_LOSS_PCT;
    (cur_loss >= DEGRADED_LOSS_PCT && new_healthy)
        || (!hold_active && confirmed && new_healthy && beats_with_hysteresis(new_cost, cur_cost))
}

#[inline(never)]
fn emit_to_transport(
    known_plat: &[RelayId],
    transport: LinkTransport,
    relay_key: NodeId,
    bytes: Vec<u8>,
    actions: &mut Vec<ClientAction>,
) {
    let action = match transport {
        LinkTransport::Direct(to) => ClientAction::SendUdp { to, bytes },
        LinkTransport::Chained(idx) => {
            let Some(plat) = known_plat.get(usize::from(idx)) else {
                return;
            };
            ClientAction::SendViaPlatformRelay {
                platform_relay: plat.clone(),
                peer_relay: relay_key,
                bytes,
            }
        }
    };
    push_action(actions, action);
}

#[inline(never)]
fn send_hello_udp(
    udp: &[EndpointAddr],
    nonce: Nonce,
    local: NodeId,
    actions: &mut Vec<ClientAction>,
) {
    let hello = encode_hello(nonce, local);
    for ep in udp {
        push_action(
            actions,
            ClientAction::SendUdp {
                to: ep.to_socket_addr(),
                bytes: hello.clone(),
            },
        );
    }
}

#[inline(never)]
fn push_action(actions: &mut Vec<ClientAction>, action: ClientAction) {
    actions.push(action);
}

#[inline(never)]
fn elapsed_ge(now: Instant, since: Instant, limit: Duration) -> bool {
    now.saturating_duration_since(since) >= limit
}

#[inline(never)]
fn verify_ed25519(key: NodeId, msg: &[u8], sig: &[u8]) -> bool {
    UnparsedPublicKey::new(&signature::ED25519, key.as_bytes())
        .verify(msg, sig)
        .is_ok()
}

#[inline(never)]
fn fill_random(buf: &mut [u8]) {
    let _ = SystemRandom::new().fill(buf);
}

#[inline(never)]
fn encode_hello(nonce: Nonce, local: NodeId) -> Vec<u8> {
    RelayMessage::Hello(Hello { nonce, node: local })
        .encode()
        .unwrap_or_default()
}

#[inline(never)]
fn build_auth_bytes(
    signer: &Ed25519KeyPair,
    local: NodeId,
    relay_key: NodeId,
    cookie: [u8; COOKIE_LEN],
    nonce: Nonce,
    candidate: &ValidatedCandidate,
) -> Vec<u8> {
    let sig_bytes = signer.sign(&auth_signing_input(&cookie, relay_key, nonce));
    let mut node_sig = [0u8; 64];
    node_sig.copy_from_slice(sig_bytes.as_ref());
    RelayMessage::Auth(Auth {
        nonce,
        node: local,
        cookie,
        ticket_payload: candidate.ticket_payload.clone(),
        ticket_sig: candidate.ticket_sig,
        node_sig,
    })
    .encode()
    .unwrap_or_default()
}

fn random_nonce() -> Nonce {
    let mut out = [0u8; NONCE_LEN];
    fill_random(&mut out);
    out
}

fn random_tx_id() -> [u8; TX_ID_LEN] {
    let mut out = [0u8; TX_ID_LEN];
    fill_random(&mut out);
    out
}

fn unix_secs() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

#[cfg(test)]
mod tests {
    use super::*;
    use latchet_proto::netmap::{PeerRelayTicketPayload, RelayTicket};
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
        assert!(
            composite_cost_ms(20.0, 0.0, BIAS_DIRECT_MS)
                < composite_cost_ms(20.0, 0.0, BIAS_PEER_RELAY_DIRECT_MS)
        );
        assert!(!beats_with_hysteresis(85.0, 100.0));
        assert!(!beats_with_hysteresis(15.0, 20.0));
        assert!(beats_with_hysteresis(79.0, 100.0));
        assert!(direct_recovery_upgrades(24.0, 0.0, 25.0, 0.0));
        assert!(!direct_recovery_upgrades(20.0, 25.0, 25.0, 0.0));
        assert_eq!(stall_window(Some(50.0)), Duration::from_secs(2));
        assert_eq!(stall_window(Some(1000.0)), Duration::from_secs(3));
        assert_eq!(stall_window(Some(2500.0)), Duration::from_secs(5));
    }

    #[test]
    fn quic_loss_requires_delta_sent_at_least_20_and_never_uses_acks() {
        let mut m = PathMetrics::default();
        m.update_from_quic(PeerQuicStats {
            rtt_us: 20_000,
            sent_packets: 100,
            lost_packets: 0,
            acks_rx: 50,
        });
        assert_eq!(m.loss_pct, 0.0);
        m.update_from_quic(PeerQuicStats {
            rtt_us: 20_000,
            sent_packets: 110,
            lost_packets: 5,
            acks_rx: 52,
        });
        assert_eq!(m.loss_pct, 0.0);
        m.update_from_quic(PeerQuicStats {
            rtt_us: 20_000,
            sent_packets: 120,
            lost_packets: 5,
            acks_rx: 55,
        });
        assert!((m.loss_pct - 25.0).abs() < 0.01);
        assert!(m.is_degraded());
    }

    #[test]
    fn wake_grace_ignores_peer_gone_and_stall_triggers_exponential_cooldown() {
        let server = kp(1);
        let local = kp(2);
        let peer = kp(3);
        let relay = kp(4);
        let net = NetworkId::from_bytes([0xAA; 16]);
        let trust = ServerKeyTrust::new(nid(&server), None);
        let mut mgr = PeerRelayManager::new(nid(&local), &[2u8; 32], trust);
        mgr.local_net = Some(net);
        mgr.known_peers.push(nid(&peer));
        mgr.known_peers.sort_unstable_by_key(|k| *k.as_bytes());

        let addr: SocketAddr = "203.0.113.10:50000".parse().unwrap();
        let ev = PeerRelaysEvent {
            version: 1,
            host_allowed: false,
            relays: vec![PeerRelayCandidate {
                id: peer_relay_id(nid(&relay)),
                key: nid(&relay),
                udp: vec![EndpointAddr::from_socket_addr(addr).unwrap()],
                home_relay: None,
                peers: vec![],
                ticket: sign_ticket(&server, nid(&local), net, nid(&relay), unix_secs() + 1800),
            }],
        };
        assert_eq!(mgr.apply_peer_relays(ev), Some(false));

        let t0 = Instant::now();
        let acts = mgr.activate_relay(nid(&relay), nid(&peer), true, t0);
        assert!(acts
            .iter()
            .any(|a| matches!(a, ClientAction::ControlWake { .. })));

        let entry = mgr.relay_mut(&nid(&relay)).unwrap();
        entry.hs = None;
        entry.ready = Some(ReadySession {
            transport: LinkTransport::Direct(addr),
            keepalive: Duration::from_secs(10),
            last_rx: t0,
            last_keepalive_sent: None,
            keepalive_nonce: None,
            missed_keepalives: 0,
            session_ticket_exp: unix_secs() + 1800,
            last_used: t0,
        });
        mgr.peer_state_mut(nid(&peer)).active = Some(ActivePeerRelay::new(nid(&relay), false, t0));
        let (action, _) = mgr
            .send_quic(*nid(&peer).as_bytes(), &[0x40; 64], t0)
            .unwrap();
        let ClientAction::SendUdp { bytes, .. } = action else {
            panic!("expected SendUdp");
        };
        let (nonce, _, _) = RelaySend::decode_parts(&bytes).unwrap();
        let pg = RelayMessage::PeerGone(latchet_proto::relay::PeerGone {
            nonce,
            dst: nid(&peer),
        })
        .encode()
        .unwrap();
        mgr.on_udp_message(nid(&relay), addr, &pg, t0 + Duration::from_secs(1));
        assert!(mgr.peer_state(nid(&peer)).and_then(|p| p.active).is_some());
        assert!(!mgr.is_in_cooldown(nid(&relay), t0 + Duration::from_secs(1)));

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
        mgr.tick(t0 + Duration::from_millis(2100), &inputs, &[]);
        assert!(mgr.peer_state(nid(&peer)).and_then(|p| p.active).is_none());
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
        mgr_a.known_peers.push(nid(&node_b));
        mgr_b.known_peers.push(nid(&node_a));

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
            mgr.relay_mut(&nid(&relay)).unwrap().ready = Some(ReadySession {
                transport: LinkTransport::Direct(addr),
                keepalive: Duration::from_secs(10),
                last_rx: t0,
                last_keepalive_sent: None,
                keepalive_nonce: None,
                missed_keepalives: 0,
                session_ticket_exp: unix_secs() + 1800,
                last_used: t0,
            });
        }

        // The first probe reaches the relay before B has authenticated.
        mgr_a
            .relay_mut(&nid(&relay))
            .unwrap()
            .set_wake(nid(&node_b), t0);
        let ClientAction::SendUdp { bytes, .. } = mgr_a
            .send_relayed_ping(nid(&relay), nid(&node_b), t0)
            .unwrap()
        else {
            panic!("expected UDP probe");
        };
        let (nonce, _, _) = RelaySend::decode_parts(&bytes).unwrap();
        let gone = RelayMessage::PeerGone(latchet_proto::relay::PeerGone {
            nonce,
            dst: nid(&node_b),
        })
        .encode()
        .unwrap();
        mgr_a.on_udp_message(nid(&relay), addr, &gone, t0 + Duration::from_millis(1));

        for i in 1..=3u64 {
            let t_send = t0 + Duration::from_millis(i * 500);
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
            let decoded_pong = Pong::decode(pong_payload).expect("valid relayed PONG");
            assert_eq!(
                decoded_pong.observed_addr,
                EndpointAddr::unspecified(),
                "spec §7.2: relayed PONG MUST set observed_addr to 0.0.0.0:0"
            );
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
            .metric(nid(&relay), nid(&node_b))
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
        mgr_a.tick(t0 + Duration::from_millis(1600), &inputs, &[]);
        assert!(mgr_a.has_active_peer_relay(*nid(&node_b).as_bytes()));
        // A wake response must not turn into a probe timeout after selection.
        mgr_a.tick(t0 + Duration::from_secs(3), &inputs, &[]);
        let active = mgr_a
            .active_path_info(*nid(&node_b).as_bytes())
            .expect("peer relay must be selected over 120ms platform relay");
        assert_eq!(active.kind, PathKind::PeerRelay(peer_relay_id(nid(&relay))));

        let second = nid(&kp(35));
        mgr_a.known_peers.push(second);
        sort_node_ids(&mut mgr_a.known_peers);
        let actions = mgr_a.tick(
            t0 + Duration::from_secs(3),
            &[inputs[0], PeerEvalInput::new(second)],
            &[],
        );
        assert!(actions.iter().any(|a| matches!(a, ClientAction::ControlWake { relay: r, peer, .. } if *r == nid(&relay) && *peer == second)));

        let peer = *nid(&node_b).as_bytes();
        let last_ack = t0 + Duration::from_millis(3100);
        mgr_a.send_quic(peer, &[0x40; 64], last_ack).unwrap();
        mgr_a.on_flow_idle(nid(&node_b));
        let resumed = last_ack + Duration::from_secs(3);
        mgr_a.tick(resumed, &inputs, &[]);
        assert!(mgr_a.has_active_peer_relay(peer));
        mgr_a.send_quic(peer, &[0x40; 64], resumed).unwrap();
        mgr_a.tick(resumed + Duration::from_secs(2), &inputs, &[]);
        assert!(mgr_a.in_failover_dual_send(peer, resumed + Duration::from_secs(2)));

        // The relay, or the peer, repeats one probe: only the burst is answered.
        let t_flood = t0 + Duration::from_secs(60);
        let Some(ClientAction::SendUdp { bytes, .. }) =
            mgr_a.send_relayed_ping(nid(&relay), nid(&node_b), t_flood)
        else {
            panic!("expected UDP probe");
        };
        let (_, _, payload) = RelaySend::decode_parts(&bytes).unwrap();
        let repeated = RelayMessage::Recv(latchet_proto::relay::Recv {
            src: nid(&node_a),
            payload: payload.to_vec(),
        })
        .encode()
        .unwrap();
        let answered: usize = (0..200)
            .map(|_| {
                mgr_b
                    .on_udp_message(nid(&relay), addr, &repeated, t_flood)
                    .len()
            })
            .sum();
        assert_eq!(answered, 20);
    }

    #[test]
    fn reauth_retries_and_recovers_after_dropped_packet() {
        let server = kp(41);
        let node_a = kp(42);
        let relay = kp(43);
        let net = NetworkId::from_bytes([0xDD; 16]);
        let trust = ServerKeyTrust::new(nid(&server), None);
        let mut mgr = PeerRelayManager::new(nid(&node_a), &[42u8; 32], trust);
        mgr.local_net = Some(net);
        let addr: SocketAddr = "203.0.113.41:50000".parse().unwrap();
        let now_unix = unix_secs();
        let new_exp = now_unix + 1800;
        mgr.apply_peer_relays(PeerRelaysEvent {
            version: 1,
            host_allowed: false,
            relays: vec![PeerRelayCandidate {
                id: peer_relay_id(nid(&relay)),
                key: nid(&relay),
                udp: vec![EndpointAddr::from_socket_addr(addr).unwrap()],
                home_relay: None,
                peers: vec![],
                ticket: sign_ticket(&server, nid(&node_a), net, nid(&relay), new_exp),
            }],
        });

        let t0 = Instant::now();
        mgr.relay_mut(&nid(&relay)).unwrap().ready = Some(ReadySession {
            transport: LinkTransport::Direct(addr),
            keepalive: Duration::from_secs(30),
            last_rx: t0,
            last_keepalive_sent: None,
            keepalive_nonce: None,
            missed_keepalives: 0,
            session_ticket_exp: now_unix + 300,
            last_used: t0,
        });

        // Initial re-auth HELLO emitted.
        let a0 = mgr.tick(t0, &[], &[]);
        assert_eq!(a0.len(), 1);
        let Some(Handshake {
            stage: HsStage::ReauthHello,
            nonce: first_nonce,
            ..
        }) = mgr.relay(&nid(&relay)).unwrap().hs
        else {
            panic!("reauth_hello set");
        };

        // Dropped HELLO must be retried after HANDSHAKE_RETRY (250 ms).
        let a1 = mgr.tick(t0 + Duration::from_millis(300), &[], &[]);
        assert_eq!(a1.len(), 1, "reauth HELLO must retry on packet loss");

        // After 3s timeout, stale reauth_hello is cleared and a fresh HELLO starts.
        let a2 = mgr.tick(t0 + Duration::from_secs(4), &[], &[]);
        assert_eq!(a2.len(), 1, "timed-out reauth must start a fresh HELLO");
        let Some(Handshake {
            stage: HsStage::ReauthHello,
            nonce: second_nonce,
            ..
        }) = mgr.relay(&nid(&relay)).unwrap().hs
        else {
            panic!("fresh reauth_hello set");
        };
        assert_ne!(first_nonce, second_nonce);

        // Deliver CHALLENGE -> moves to reauth_cookie and emits AUTH.
        let ch = RelayMessage::Challenge(latchet_proto::relay::Challenge {
            nonce: second_nonce,
            cookie: [0x55; COOKIE_LEN],
            observed_addr: EndpointAddr::from_socket_addr(addr).unwrap(),
        })
        .encode()
        .unwrap();
        let a3 = mgr.on_udp_message(nid(&relay), addr, &ch, t0 + Duration::from_secs(4));
        assert_eq!(a3.len(), 1);
        assert!(matches!(
            mgr.relay(&nid(&relay)).unwrap().hs,
            Some(Handshake {
                stage: HsStage::Auth { .. },
                ..
            })
        ));

        // Dropped AUTH must also retry after HANDSHAKE_RETRY.
        let a4 = mgr.tick(t0 + Duration::from_millis(4300), &[], &[]);
        assert_eq!(a4.len(), 1, "reauth AUTH must retry on packet loss");

        // Timeout clears stuck reauth_cookie so renewal never wedges permanently.
        let a5 = mgr.tick(t0 + Duration::from_secs(8), &[], &[]);
        assert_eq!(
            a5.len(),
            1,
            "timed-out reauth AUTH must recover with new HELLO"
        );
        assert!(matches!(
            mgr.relay(&nid(&relay)).unwrap().hs,
            Some(Handshake {
                stage: HsStage::ReauthHello,
                ..
            })
        ));
    }

    #[test]
    fn high_loss_direct_or_platform_triggers_peer_relay_activation_and_switch() {
        let server = kp(51);
        let node_a = kp(52);
        let peer_b = kp(53);
        let relay = kp(54);
        let net = NetworkId::from_bytes([0xEE; 16]);
        let trust = ServerKeyTrust::new(nid(&server), None);
        let mut mgr = PeerRelayManager::new(nid(&node_a), &[52u8; 32], trust);
        mgr.local_net = Some(net);
        mgr.known_peers.push(nid(&peer_b));
        let addr: SocketAddr = "203.0.113.51:50000".parse().unwrap();
        mgr.apply_peer_relays(PeerRelaysEvent {
            version: 1,
            host_allowed: false,
            relays: vec![PeerRelayCandidate {
                id: peer_relay_id(nid(&relay)),
                key: nid(&relay),
                udp: vec![EndpointAddr::from_socket_addr(addr).unwrap()],
                home_relay: None,
                peers: vec![],
                ticket: sign_ticket(&server, nid(&node_a), net, nid(&relay), unix_secs() + 1800),
            }],
        });

        let t0 = Instant::now();
        // Baseline direct QUIC stats: healthy direct path does NOT activate idle peer relay.
        let base_in = vec![PeerEvalInput {
            peer: nid(&peer_b),
            direct_ready: true,
            direct_rtt_ms: Some(15.0),
            direct_loss_pct: None,
            platform_ready: true,
            platform_tcp: false,
            platform_rtt_ms: Some(200.0),
            platform_loss_pct: None,
            quic: Some(PeerQuicStats {
                rtt_us: 15_000,
                sent_packets: 100,
                lost_packets: 0,
                acks_rx: 50,
            }),
        }];
        let a0 = mgr.tick(t0, &base_in, &[]);
        assert!(a0.is_empty(), "healthy direct path must stay lazy");
        assert!(mgr.relay(&nid(&relay)).unwrap().is_idle());

        // Now direct path suffers 30% QUIC loss over 40 sent packets (>= 20 threshold).
        let lossy_in = vec![PeerEvalInput {
            quic: Some(PeerQuicStats {
                rtt_us: 15_000,
                sent_packets: 140,
                lost_packets: 12,
                acks_rx: 60,
            }),
            ..base_in[0]
        }];
        let a1 = mgr.tick(t0 + Duration::from_secs(1), &lossy_in, &[]);
        assert!(
            !a1.is_empty(),
            "degraded (>=20% loss) direct path must activate peer relay"
        );
        assert!(matches!(
            mgr.relay(&nid(&relay)).unwrap().hs,
            Some(Handshake {
                stage: HsStage::DirectHello { .. },
                ..
            })
        ));

        // Once the peer relay is Ready and measured clean, degraded direct switches to peer relay.
        let entry = mgr.relay_mut(&nid(&relay)).unwrap();
        entry.hs = None;
        entry.ready = Some(ReadySession {
            transport: LinkTransport::Direct(addr),
            keepalive: Duration::from_secs(10),
            last_rx: t0 + Duration::from_secs(2),
            last_keepalive_sent: None,
            keepalive_nonce: None,
            missed_keepalives: 0,
            session_ticket_exp: unix_secs() + 1800,
            last_used: t0 + Duration::from_secs(2),
        });
        let m = metrics_entry(&mut mgr.metrics, (nid(&relay), nid(&peer_b)));
        m.record_probe_rtt(20.0);
        m.record_probe_rtt(20.0);
        m.record_probe_rtt(20.0);
        mgr.tick(t0 + Duration::from_secs(2), &lossy_in, &[]);
        assert!(
            mgr.active_path_info(*nid(&peer_b).as_bytes()).is_some(),
            "clean peer relay must take over from >=20% loss direct path"
        );

        // The peer is still visible, but the last QUIC connection has closed.
        let idle = t0 + Duration::from_secs(62);
        assert!(mgr.tick(idle, &[], &[]).is_empty());
        assert!(!mgr.has_live_work());
    }

    #[test]
    fn chained_session_clears_active_peer_on_platform_removal_and_network_change() {
        use latchet_proto::identity::NodeName;
        use latchet_proto::netmap::{Network, Peer, Relay, SelfNode};
        use latchet_proto::policy::AllowList;
        let server = kp(61);
        let node_a = kp(62);
        let peer_b = kp(63);
        let relay = kp(64);
        let plat_key = kp(65);
        let net = NetworkId::from_bytes([0xEF; 16]);
        let trust = ServerKeyTrust::new(nid(&server), None);
        let mut mgr = PeerRelayManager::new(nid(&node_a), &[62u8; 32], trust);

        let r1 = RelayId::parse("r1").unwrap();
        let make_netmap = |with_r1: bool| Netmap {
            version: 1,
            network: Network {
                id: net,
                suffix: "example.internal".to_owned(),
            },
            self_node: SelfNode {
                key: nid(&node_a),
                name: NodeName::parse("a").unwrap(),
                tags: vec![],
                ip6: latchet_proto::names::node_ip6(&net, &nid(&node_a)),
                expires_at: None,
                routes_out: None,
                routes_in: None,
            },
            peers: vec![Peer {
                key: nid(&peer_b),
                name: NodeName::parse("b").unwrap(),
                tags: vec![],
                ip6: latchet_proto::names::node_ip6(&net, &nid(&peer_b)),
                endpoints: vec![],
                home_relay: None,
                services: vec![],
                offers: Default::default(),
                online: true,
                paused: false,
                allow_in: AllowList::default(),
                allow_out: AllowList::default(),
                lock: None,
                shared: false,
            }],
            relays: if with_r1 {
                vec![Relay {
                    id: r1.clone(),
                    key: nid(&plat_key),
                    udp: vec![],
                    tcp: vec![],
                    region: "default".to_owned(),
                    shared: false,
                }]
            } else {
                vec![]
            },
            relay_ticket: RelayTicket {
                payload: "e30".to_owned(),
                sig: "AA".to_owned(),
            },
            endpoints: vec![],
            server_time: 1,
            server_key_next: None,
            lock_policy: None,
            names: None,
            multihop_offers: None,
        };

        mgr.on_netmap(&make_netmap(true));
        let addr: SocketAddr = "203.0.113.61:50000".parse().unwrap();
        mgr.apply_peer_relays(PeerRelaysEvent {
            version: 1,
            host_allowed: false,
            relays: vec![PeerRelayCandidate {
                id: peer_relay_id(nid(&relay)),
                key: nid(&relay),
                udp: vec![EndpointAddr::from_socket_addr(addr).unwrap()],
                home_relay: Some(r1.clone()),
                peers: vec![],
                ticket: sign_ticket(&server, nid(&node_a), net, nid(&relay), unix_secs() + 1800),
            }],
        });

        let t0 = Instant::now();
        let pidx = mgr.platform_idx(&r1).unwrap();
        mgr.relay_mut(&nid(&relay)).unwrap().ready = Some(ReadySession {
            transport: LinkTransport::Chained(pidx),
            keepalive: Duration::from_secs(10),
            last_rx: t0,
            last_keepalive_sent: None,
            keepalive_nonce: None,
            missed_keepalives: 0,
            session_ticket_exp: unix_secs() + 1800,
            last_used: t0,
        });
        mgr.peer_state_mut(nid(&peer_b)).active = Some(ActivePeerRelay::new(nid(&relay), true, t0));
        assert!(mgr.has_active_peer_relay(*nid(&peer_b).as_bytes()));

        // Removing r1 invalidates the chained session and MUST clear active peer routing.
        mgr.on_netmap(&make_netmap(false));
        assert!(!mgr.has_active_peer_relay(*nid(&peer_b).as_bytes()));
        assert!(!mgr.relay(&nid(&relay)).unwrap().is_ready());

        // Host network change resets ready sessions and MUST also clear active peer routing.
        mgr.relay_mut(&nid(&relay)).unwrap().ready = Some(ReadySession {
            transport: LinkTransport::Direct(addr),
            keepalive: Duration::from_secs(10),
            last_rx: t0,
            last_keepalive_sent: None,
            keepalive_nonce: None,
            missed_keepalives: 0,
            session_ticket_exp: unix_secs() + 1800,
            last_used: t0,
        });
        mgr.peer_state_mut(nid(&peer_b)).active =
            Some(ActivePeerRelay::new(nid(&relay), false, t0));
        assert!(mgr.has_active_peer_relay(*nid(&peer_b).as_bytes()));
        mgr.on_network_change();
        assert!(!mgr.has_active_peer_relay(*nid(&peer_b).as_bytes()));
        assert!(!mgr.relay(&nid(&relay)).unwrap().is_ready());
    }

    /// Linux release microbenchmark. Run in separate processes with PROBE_COUNT=0 and 8.
    #[test]
    #[ignore]
    fn measure_candidate_probes() {
        let count: u8 = std::env::var("PROBE_COUNT").unwrap().parse().unwrap();
        let server = kp(31);
        let node_a = kp(32);
        let node_b = kp(33);
        let net = NetworkId::from_bytes([0xCC; 16]);
        let trust = ServerKeyTrust::new(nid(&server), None);
        let mut mgr_a = PeerRelayManager::new(nid(&node_a), &[32u8; 32], trust.clone());
        let mut mgr_b = PeerRelayManager::new(nid(&node_b), &[33u8; 32], trust);
        mgr_a.local_net = Some(net);
        mgr_b.local_net = Some(net);
        mgr_a.known_peers.push(nid(&node_b));
        mgr_b.known_peers.push(nid(&node_a));

        let keys: Vec<_> = (0..count).map(|i| nid(&kp(40 + i))).collect();
        let make_ev = |client| PeerRelaysEvent {
            version: 1,
            host_allowed: false,
            relays: keys
                .iter()
                .enumerate()
                .map(|(i, &key)| PeerRelayCandidate {
                    id: peer_relay_id(key),
                    key,
                    udp: vec![EndpointAddr::from_socket_addr(SocketAddr::from((
                        [203, 0, 113, 19],
                        50000 + i as u16,
                    )))
                    .unwrap()],
                    home_relay: None,
                    peers: vec![],
                    ticket: sign_ticket(&server, client, net, key, unix_secs() + 1800),
                })
                .collect(),
        };
        let t0 = Instant::now();
        for (mgr, client) in [(&mut mgr_a, nid(&node_a)), (&mut mgr_b, nid(&node_b))] {
            let mut event = make_ev(client);
            event.relays.sort_by_key(|r| r.key);
            assert_eq!(mgr.apply_peer_relays(event), Some(false));
            for (i, key) in keys.iter().enumerate() {
                let addr = SocketAddr::from(([203, 0, 113, 19], 50000 + i as u16));
                mgr.relay_mut(key).unwrap().ready = Some(ReadySession {
                    transport: LinkTransport::Direct(addr),
                    keepalive: Duration::from_secs(10),
                    last_rx: t0,
                    last_keepalive_sent: None,
                    keepalive_nonce: None,
                    missed_keepalives: 0,
                    session_ticket_exp: unix_secs() + 1800,
                    last_used: t0,
                });
            }
        }
        let cpu = || {
            let stat = std::fs::read_to_string("/proc/thread-self/stat").unwrap();
            stat.rsplit_once(')')
                .unwrap()
                .1
                .split_whitespace()
                .skip(11)
                .take(2)
                .map(|x| x.parse::<u64>().unwrap())
                .sum::<u64>()
        };
        let rss = || {
            std::fs::read_to_string("/proc/self/status")
                .unwrap()
                .lines()
                .find(|l| l.starts_with("VmRSS:"))
                .unwrap()
                .to_owned()
        };
        let before = cpu();
        let rounds = 2000;
        for round in 0..rounds {
            let t_send = t0 + Duration::from_secs(round * 2);
            for (i, &key) in keys.iter().enumerate() {
                let addr = SocketAddr::from(([203, 0, 113, 19], 50000 + i as u16));
                let ping_action = mgr_a
                    .send_relayed_ping(key, nid(&node_b), t_send)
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
                let b_actions = mgr_b.on_udp_message(key, addr, &recv_at_b, t_send);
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
                mgr_a.on_udp_message(key, addr, &recv_at_a, t_send + Duration::from_millis(1));
            }
        }
        println!(
            "probe pair: candidates={count} simulated_seconds={} thread_ticks={} {}",
            rounds * 2,
            cpu() - before,
            rss()
        );
    }

    fn synth_node_id(index: usize) -> NodeId {
        let mut bytes = [0u8; 32];
        bytes[..8].copy_from_slice(&(index as u64 + 1).to_le_bytes());
        bytes[31] = 0x5A;
        NodeId::from_bytes(bytes)
    }

    fn setup_scaled_manager(
        peer_count: usize,
        relay_count: usize,
        t0: Instant,
    ) -> (PeerRelayManager, Vec<NodeId>, Vec<(NodeId, SocketAddr)>) {
        let server = kp(71);
        let local = kp(72);
        let net = NetworkId::from_bytes([0xAB; 16]);
        let trust = ServerKeyTrust::new(nid(&server), None);
        let mut mgr = PeerRelayManager::new(nid(&local), &[72u8; 32], trust);
        mgr.local_net = Some(net);

        let peers: Vec<NodeId> = (0..peer_count).map(synth_node_id).collect();
        mgr.known_peers = peers.clone();
        mgr.known_peers.sort_unstable_by_key(|k| *k.as_bytes());

        let relays: Vec<(NodeId, SocketAddr)> = (0..relay_count)
            .map(|i| {
                let key = nid(&kp(80 + i as u8));
                let addr = SocketAddr::from(([203, 0, 113, 90], 51000 + i as u16));
                (key, addr)
            })
            .collect();

        let ev = PeerRelaysEvent {
            version: 1,
            host_allowed: false,
            relays: relays
                .iter()
                .map(|&(key, addr)| PeerRelayCandidate {
                    id: peer_relay_id(key),
                    key,
                    udp: vec![EndpointAddr::from_socket_addr(addr).unwrap()],
                    home_relay: None,
                    peers: vec![],
                    ticket: sign_ticket(&server, nid(&local), net, key, unix_secs() + 1800),
                })
                .collect(),
        };
        assert_eq!(mgr.apply_peer_relays(ev), Some(false));

        for &(relay_key, addr) in &relays {
            mgr.relay_mut(&relay_key).unwrap().ready = Some(ReadySession {
                transport: LinkTransport::Direct(addr),
                keepalive: Duration::from_secs(30),
                last_rx: t0,
                last_keepalive_sent: None,
                keepalive_nonce: None,
                missed_keepalives: 0,
                session_ticket_exp: unix_secs() + 1800,
                last_used: t0,
            });
        }

        for (pi, &peer) in peers.iter().enumerate() {
            let best_relay_idx = pi % relay_count;
            for (ri, &(relay_key, _)) in relays.iter().enumerate() {
                let m = metrics_entry(&mut mgr.metrics, (relay_key, peer));
                let rtt = if ri == best_relay_idx {
                    15.0
                } else {
                    40.0 + ri as f64 * 5.0
                };
                m.record_probe_rtt(rtt);
                m.record_probe_rtt(rtt);
                m.record_probe_rtt(rtt);
                m.last_probe_sent = Some(t0);
            }
            let best_relay = relays[best_relay_idx].0;
            mgr.peer_state_mut(peer).active = Some(ActivePeerRelay::new(best_relay, false, t0));
        }

        (mgr, peers, relays)
    }

    #[test]
    fn try_send_quic_distinguishes_inactive_oversized_and_valid() {
        let t0 = Instant::now();
        let (mut mgr, peers, _relays) = setup_scaled_manager(2, 1, t0);
        let active_peer = peers[0];
        let inactive_peer = peers[1];
        mgr.peer_state_mut(inactive_peer).active = None;

        assert!(matches!(
            mgr.try_send_quic(*inactive_peer.as_bytes(), &[0x40; 64], t0),
            PeerRelaySend::NotActive
        ));

        let oversized = vec![0x40u8; MAX_PEER_RELAY_PAYLOAD + 1];
        assert!(matches!(
            mgr.try_send_quic(*active_peer.as_bytes(), &oversized, t0),
            PeerRelaySend::Dropped
        ));
        assert!(mgr
            .peer_state(active_peer)
            .and_then(|p| p.active)
            .and_then(|a| a.oversized_drop_until)
            .is_some());

        assert!(matches!(
            mgr.try_send_quic(*active_peer.as_bytes(), &[0x40; 64], t0),
            PeerRelaySend::Send { .. }
        ));
        assert_eq!(
            mgr.peer_state(active_peer)
                .and_then(|p| p.active)
                .and_then(|a| a.tx_without_rx_since),
            Some(t0)
        );
    }

    #[test]
    fn sparse_maps_shrink_after_netmap_and_relay_pruning() {
        use latchet_proto::identity::NodeName;
        use latchet_proto::netmap::{Network, Peer, RelayTicket, SelfNode};
        use latchet_proto::policy::AllowList;

        let t0 = Instant::now();
        let (mut mgr, peers, _relays) = setup_scaled_manager(256, 4, t0);
        let net = mgr.local_net.unwrap();
        let kept = peers[0];
        let peers_cap_before = mgr.peers.capacity();
        let metrics_cap_before = mgr.metrics.capacity();
        assert!(peers_cap_before >= 256);
        assert!(metrics_cap_before >= 1024);

        let netmap = Netmap {
            version: 2,
            network: Network {
                id: net,
                suffix: "example.internal".to_owned(),
            },
            self_node: SelfNode {
                key: mgr.local,
                name: NodeName::parse("self").unwrap(),
                tags: vec![],
                ip6: latchet_proto::names::node_ip6(&net, &mgr.local),
                expires_at: None,
                routes_out: None,
                routes_in: None,
            },
            peers: vec![Peer {
                key: kept,
                name: NodeName::parse("kept").unwrap(),
                tags: vec![],
                ip6: latchet_proto::names::node_ip6(&net, &kept),
                endpoints: vec![],
                home_relay: None,
                services: vec![],
                offers: Default::default(),
                online: true,
                paused: false,
                allow_in: AllowList::default(),
                allow_out: AllowList::default(),
                lock: None,
                shared: false,
            }],
            relays: vec![],
            relay_ticket: RelayTicket {
                payload: "e30".to_owned(),
                sig: "AA".to_owned(),
            },
            endpoints: vec![],
            server_time: 2,
            server_key_next: None,
            lock_policy: None,
            names: None,
            multihop_offers: None,
        };

        mgr.on_netmap(&netmap);
        assert_eq!(mgr.peers.len(), 1);
        assert_eq!(mgr.metrics.len(), 4);
        assert!(mgr.peers.capacity() < peers_cap_before);
        assert!(mgr.metrics.capacity() < metrics_cap_before);

        assert_eq!(
            mgr.apply_peer_relays(PeerRelaysEvent {
                version: 2,
                host_allowed: false,
                relays: vec![],
            }),
            Some(false)
        );
        assert!(mgr.metrics.is_empty());
        assert_eq!(mgr.metrics.capacity(), 0);
    }

    #[test]
    fn scaling_1000_peers_8_relays_stays_bounded() {
        let t0 = Instant::now();
        let (mut mgr, peers, relays) = setup_scaled_manager(1_000, 8, t0);
        let inputs: Vec<PeerEvalInput> = peers
            .iter()
            .map(|&peer| PeerEvalInput {
                peer,
                direct_ready: false,
                direct_rtt_ms: None,
                direct_loss_pct: None,
                platform_ready: true,
                platform_tcp: false,
                platform_rtt_ms: Some(120.0),
                platform_loss_pct: Some(0.0),
                quic: Some(PeerQuicStats {
                    rtt_us: 15_000,
                    sent_packets: 100,
                    lost_packets: 0,
                    acks_rx: 50,
                }),
            })
            .collect();

        let t1 = t0 + Duration::from_millis(250);
        let start = Instant::now();
        let _actions = mgr.tick(t1, &inputs, &[]);
        let tick_elapsed = start.elapsed();

        assert!(
            tick_elapsed < crate::path::multihop::EVAL_INTERVAL,
            "1000-peer/8-relay tick took {tick_elapsed:?}, exceeding EVAL_INTERVAL"
        );
        for &peer in &peers {
            assert!(mgr.has_active_peer_relay(*peer.as_bytes()));
        }

        // Verify outbound send_quic and inbound Recv on the last peer.
        let last_peer = *peers.last().unwrap();
        let (relay_key, relay_addr) = relays[(peers.len() - 1) % relays.len()];
        assert!(mgr
            .send_quic(*last_peer.as_bytes(), &[0x40; 64], t1)
            .is_some());
        let recv_frame = RelayMessage::Recv(latchet_proto::relay::Recv {
            src: last_peer,
            payload: vec![0x40; 64],
        })
        .encode()
        .unwrap();
        let rx_actions = mgr.on_udp_message(relay_key, relay_addr, &recv_frame, t1);
        assert_eq!(rx_actions.len(), 1);
        assert!(mgr
            .peer_state(last_peer)
            .and_then(|p| p.active)
            .is_some_and(|a| a.established && a.tx_without_rx_since.is_none()));

        // Dropping active_peers clears all active routes and expires idle relays after timeout.
        mgr.tick(t1 + IDLE_SESSION_TIMEOUT, &[], &[]);
        assert!(!mgr.has_active_or_dual());
        assert!(!mgr.has_live_work());
    }

    /// Release scaling benchmark across 50, 200, 500, and 1,000 peers with 8 relays.
    #[test]
    #[ignore]
    fn measure_peer_relay_scaling() {
        for peer_count in [50usize, 200, 500, 1_000] {
            let t0 = Instant::now();
            let (mut mgr, peers, relays) = setup_scaled_manager(peer_count, 8, t0);
            let inputs: Vec<PeerEvalInput> = peers
                .iter()
                .map(|&peer| PeerEvalInput {
                    peer,
                    direct_ready: false,
                    direct_rtt_ms: None,
                    direct_loss_pct: None,
                    platform_ready: true,
                    platform_tcp: false,
                    platform_rtt_ms: Some(120.0),
                    platform_loss_pct: Some(0.0),
                    quic: Some(PeerQuicStats {
                        rtt_us: 15_000,
                        sent_packets: 100,
                        lost_packets: 0,
                        acks_rx: 50,
                    }),
                })
                .collect();

            // Warm up once, then average 20 ticks.
            let t_tick = t0 + Duration::from_millis(250);
            let _ = mgr.tick(t_tick, &inputs, &[]);
            let tick_iters = 20u32;
            let tick_start = Instant::now();
            for _ in 0..tick_iters {
                let _ = mgr.tick(t_tick, &inputs, &[]);
            }
            let tick_ms = tick_start.elapsed().as_secs_f64() * 1000.0 / f64::from(tick_iters);

            // Measure outbound try_send_quic / send_quic on the last peer.
            let target_peer = *peers.last().unwrap();
            let target_key = *target_peer.as_bytes();
            let payload = [0x40u8; 64];
            let send_iters = 10_000u32;
            let send_start = Instant::now();
            for _ in 0..send_iters {
                let res = mgr.try_send_quic(target_key, &payload, t_tick);
                assert!(matches!(res, PeerRelaySend::Send { .. }));
            }
            let send_ns = send_start.elapsed().as_nanos() as f64 / f64::from(send_iters);

            // Measure inbound Recv on the last peer.
            let (relay_key, relay_addr) = relays[(peer_count - 1) % relays.len()];
            let recv_frame = RelayMessage::Recv(latchet_proto::relay::Recv {
                src: target_peer,
                payload: payload.to_vec(),
            })
            .encode()
            .unwrap();
            let recv_iters = 10_000u32;
            let recv_start = Instant::now();
            for _ in 0..recv_iters {
                let actions = mgr.on_udp_message(relay_key, relay_addr, &recv_frame, t_tick);
                assert_eq!(actions.len(), 1);
            }
            let recv_ns = recv_start.elapsed().as_nanos() as f64 / f64::from(recv_iters);

            println!(
                "peers={peer_count:4} relays=8 tick={tick_ms:6.3} ms send_quic={send_ns:7.1} ns inbound_recv={recv_ns:7.1} ns"
            );
        }
    }
}
