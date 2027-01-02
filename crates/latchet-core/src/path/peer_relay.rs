//! Node-side peer-relay client, daemon host hook trait, relayed end-to-end
//! `PING`/`PONG` probing, composite cost path selection, anti-flapping, stall
//! failover, and exponential cooldown (`docs/spec/peer-relay.md` §3–§12).
//!
//! This module lives in Apache-2.0 `latchet-core` and NEVER depends on
//! `latchet-relay-core`. Daemon host forwarding is injected by `latchet-cli` via
//! [`PeerRelayHost`] (compiled only with the `daemon` feature), keeping SDK
//! binaries (`latchet`, `latchet-ffi`) free of relay-host code and avoiding
//! unnecessary `HashMap`/`HashSet` monomorphizations on small bounded tables.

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

use crate::path::choice::{score, Answers, Choice, Probed, Rtts, Turns};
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
/// How often the server is asked to keep the peer on a relay, beside a direct path
/// and without one. It keeps it there for longer, and allows few requests a minute
/// for all peers together.
const KEEP_INTERVAL: Duration = Duration::from_secs(240);
const KEEP_ALONE_INTERVAL: Duration = Duration::from_secs(1200);
/// How long a request that was turned down waits while another way to the peer
/// works. Doubles each time.
const REFUSED_INTERVAL: Duration = Duration::from_secs(60);
const MAX_REFUSALS: u8 = 4;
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
/// Relays woken at a time for the comparison with a direct path that works.
const RELAYS_MEASURED: usize = 2;
/// Probes older than this say nothing about a path that is measured again.
const PROBES_STALE: Duration = Duration::from_secs(30);
/// Re-transmit interval during HELLO/AUTH handshake.
const HANDSHAKE_RETRY: Duration = Duration::from_millis(250);
/// Maximum timestamp skew accepted on relayed `PING` (§7.2).
const PING_MAX_SKEW_SECS: u64 = 60;
/// `PING`s of one peer answered per second and relay. Two a second is the most
/// a peer sends.
const PING_ANSWER_RATE: f64 = 4.0;
/// Burst of these answers.
const PING_ANSWER_BURST: f64 = 8.0;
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
pub fn composite_cost_ms(srtt_ms: f64, loss_pct: f64, datagrams: bool, class_bias_ms: f64) -> f64 {
    score(srtt_ms, loss_pct / 100.0, datagrams, class_bias_ms)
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
        in_use: bool,
    },
    /// Deliver an authenticated inner QUIC packet to `PeerSocket`.
    DeliverQuic { from: PeerKey, payload: Vec<u8> },
    /// The peer acknowledges what the direct path carries while its own packets
    /// take a peer relay, so silence on the direct path does not mean it is dead.
    /// Without `heard` it has nothing to acknowledge, as only acknowledgements
    /// were sent, and silence is no news at all.
    DirectDelivers { peer: NodeId, heard: bool },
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
    /// Loss percentage (`0.0..=100.0`) of the last probes, or of active QUIC.
    pub loss_pct: f64,
    /// Number of completed RTT samples.
    pub samples: u32,
    /// Round trips of the last probes.
    rtts: Rtts,
    /// Outcomes of the last probes.
    answers: Answers,
    /// Last time a probe `PING` was sent on this path.
    last_probe_sent: Option<Instant>,
    /// Last observed QUIC stats baseline when this path is active.
    quic_baseline: Option<PeerQuicStats>,
    /// Relayed `PING`s that may still be answered, and when one last was.
    ping_answers: (f64, Option<Instant>),
    /// When the server was last asked to wake the peer for this relay, and how
    /// long until it is asked again.
    woken: Option<(Instant, Duration)>,
    /// Whether it did not do it, and how often in a row.
    wake_refused: bool,
    refusals: u8,
}

impl PathMetrics {
    /// Forgets what was measured, but not what was asked of the server and
    /// answered to the peer.
    fn start_over(&mut self) {
        *self = Self {
            last_probe_sent: self.last_probe_sent,
            ping_answers: self.ping_answers,
            woken: self.woken,
            wake_refused: self.wake_refused,
            refusals: self.refusals,
            ..Self::default()
        };
    }

    /// The server is asked to wake the peer. Beside a `direct` path it keeps
    /// the peer on the relay for a shorter time.
    fn asked(&mut self, direct: bool, now: Instant) {
        let wait = if direct {
            KEEP_INTERVAL
        } else {
            KEEP_ALONE_INTERVAL
        };
        let early = self
            .woken
            .is_some_and(|(at, wait)| !elapsed_ge(now, at, wait));
        self.woken = Some((now, wait));
        if !std::mem::take(&mut self.wake_refused) {
            self.refusals = 0;
        } else if early {
            // What is asked before its time does not prolong the time.
            self.refusals = self.refusals.saturating_sub(1);
        }
    }

    /// Records one completed probe RTT sample and updates EWMA (`α = 1/4`) and loss window.
    pub fn record_probe_rtt(&mut self, rtt_ms: f64) {
        self.srtt_ms = Some(match self.srtt_ms {
            Some(prev) => prev * 0.75 + rtt_ms * 0.25,
            None => rtt_ms,
        });
        self.samples = self.samples.saturating_add(1);
        self.rtts.push(rtt_ms);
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
        self.answers.push(answered);
        self.loss_pct = self.answers.loss() * 100.0;
    }

    /// Takes one `PING` answer, if the peer has any left.
    fn take_ping_answer(&mut self, now: Instant) -> bool {
        let (left, since) = self.ping_answers;
        let earned = since.map_or(PING_ANSWER_BURST, |at| {
            now.saturating_duration_since(at).as_secs_f64() * PING_ANSWER_RATE
        });
        let left = (left + earned).min(PING_ANSWER_BURST);
        let allowed = left >= 1.0;
        self.ping_answers = (if allowed { left - 1.0 } else { left }, Some(now));
        allowed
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
    /// Only counts until there is a connection that can tell.
    pub tx_without_rx_since: Option<Instant>,
    /// The packets delivered and the data sent when the peer last acknowledged
    /// something, and since when more data is without an answer.
    acked: Option<(u64, u64, Option<Instant>)>,
    /// Whether this path has carried established bidirectional traffic.
    pub established: bool,
    /// Grace window while Quinn steps MTU down from a higher prior-path MTU (e.g. 1350/1400)
    /// to <= 1280 bytes so locally dropped oversized packets are not blamed on the peer relay.
    pub oversized_drop_until: Option<Instant>,
    /// Whether the server was asked to keep the peer on this relay.
    kept: bool,
}

impl ActivePeerRelay {
    fn new(relay_key: NodeId, chained: bool, now: Instant) -> Self {
        Self {
            relay_key,
            chained,
            selected_at: now,
            tx_without_rx_since: None,
            acked: None,
            established: false,
            oversized_drop_until: None,
            kept: false,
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

/// Consolidated per-peer state (avoids 5 separate `Vec` monomorphizations).
#[derive(Debug)]
struct PeerState {
    peer: NodeId,
    unsupported: bool,
    had_direct: bool,
    failover_dual_until: Option<Instant>,
    active: Option<ActivePeerRelay>,
    /// Live traffic over the platform relay.
    platform_quic: PathMetrics,
    /// Compares a direct path that works with the peer relays.
    choice: Choice,
    /// The packets the peer has acknowledged, and the data sent by then.
    acked: (u64, u64),
}

impl PeerState {
    fn new(peer: NodeId) -> Self {
        Self {
            peer,
            unsupported: false,
            had_direct: false,
            failover_dual_until: None,
            active: None,
            platform_quic: PathMetrics::default(),
            choice: Choice::default(),
            acked: (0, 0),
        }
    }
}

/// Pure, synchronous state machine managing peer-relay client sessions,
/// relayed probing, composite-cost path selection, and failover.
///
/// Uses compact `Vec`-backed associative tables rather than `HashMap`/`HashSet`
/// because every table is tiny (`<= 8` relays, bounded active peers/cooldowns)
/// and avoiding `hashbrown` / `Vec::retain_mut` monomorphizations keeps SDK binaries slim.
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
    /// Whether the server keeps a peer on a relay that is in use. Version 0.2.8
    /// refuses to, and a relay may leave such a peer after five minutes.
    server_keeps: bool,
    relays: Vec<RelayEntry>,
    /// Per-peer metrics on each peer relay: `((relay_key, peer), PathMetrics)`.
    metrics: Vec<((NodeId, NodeId), PathMetrics)>,
    /// Consolidated per-peer routing, failover, direct-history, and baseline QUIC state.
    peers: Vec<PeerState>,
    /// Exponential cooldown per failed peer relay (`30s..600s`, capped at 64 entries).
    cooldowns: Vec<(NodeId, Cooldown)>,
    /// When relays may next be measured for a peer with a direct path.
    turns: Turns,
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
    v: &mut Vec<((NodeId, NodeId), PathMetrics)>,
    k: (NodeId, NodeId),
) -> &mut PathMetrics {
    if let Some(pos) = v.iter().position(|(ek, _)| *ek == k) {
        return &mut v[pos].1;
    }
    v.push((k, PathMetrics::default()));
    &mut v.last_mut().expect("pushed").1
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
            server_keeps: true,
            relays: Vec::new(),
            metrics: Vec::new(),
            peers: Vec::new(),
            cooldowns: Vec::new(),
            turns: Turns::default(),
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
        self.peers.iter().find(|p| p.peer == peer)
    }

    fn peer_idx_mut(&mut self, peer: NodeId) -> usize {
        if let Some(pos) = self.peers.iter().position(|p| p.peer == peer) {
            return pos;
        }
        self.peers.push(PeerState::new(peer));
        self.peers.len() - 1
    }

    fn peer_state_mut(&mut self, peer: NodeId) -> &mut PeerState {
        let idx = self.peer_idx_mut(peer);
        &mut self.peers[idx]
    }

    fn metric(&self, relay_key: NodeId, peer: NodeId) -> Option<&PathMetrics> {
        self.metrics
            .iter()
            .find(|(k, _)| *k == (relay_key, peer))
            .map(|(_, m)| m)
    }

    /// Resets per-connection control state on reconnect (version counter, server/peer support).
    pub fn on_control_reconnected(&mut self) {
        self.last_applied_version = 0;
        self.server_supported = true;
        self.server_keeps = true;
        for p in &mut self.peers {
            p.unsupported = false;
        }
    }

    /// Marks the server as 0.2.x (returned `unknown_method` on `set_peer_relay`, §11).
    pub fn on_server_unsupported(&mut self) {
        self.server_supported = false;
        self.host_allowed = false;
        self.relays.clear();
        for p in &mut self.peers {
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
            .iter()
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

    /// The server does not know how to keep a peer on a relay that is in use.
    pub fn on_server_cannot_keep(&mut self) {
        self.server_keeps = false;
        for p in self.peers.iter_mut().filter(|p| p.had_direct) {
            p.active = None;
            p.choice.restart();
        }
    }

    /// The server did not wake `peer` for `relay_key` because of a limit.
    pub fn on_wake_refused(&mut self, relay_key: NodeId, peer: NodeId) {
        if let Some((_, m)) = self
            .metrics
            .iter_mut()
            .find(|(k, _)| *k == (relay_key, peer))
        {
            m.wake_refused = true;
            if let Some((_, wait)) = &mut m.woken {
                let least = REFUSED_INTERVAL * (1 << m.refusals);
                // Many peers refused at once must not all ask again at once.
                let at = usize::from(m.refusals);
                let spread = relay_key.as_bytes()[at] ^ peer.as_bytes()[at];
                *wait = least + least * u32::from(spread) / 256;
            }
            m.refusals = (m.refusals + 1).min(MAX_REFUSALS);
        }
    }

    /// Resets all cooldowns, relay sessions, and active peer-relay routes on a host network change (§7.4).
    pub fn on_network_change(&mut self) {
        self.cooldowns.clear();
        for entry in &mut self.relays {
            entry.ready = None;
            entry.hs = None;
        }
        for p in &mut self.peers {
            p.active = None;
            p.choice = Choice::default();
        }
        for (_, metrics) in &mut self.metrics {
            metrics.rtts = Rtts::default();
            metrics.answers = Answers::default();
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
        let mut i = 0;
        while i < self.peers.len() {
            if contains_sorted_node(known, self.peers[i].peer) {
                if let Some(active) = self.peers[i].active {
                    if !relays
                        .iter()
                        .any(|e| e.key() == active.relay_key && e.is_ready())
                    {
                        self.peers[i].active = None;
                    }
                }
                i += 1;
            } else {
                self.peers.swap_remove(i);
            }
        }
        swap_retain!(&mut self.metrics, |((relay_key, peer), _)| {
            contains_sorted_node(known, *peer) && relays.iter().any(|e| e.key() == *relay_key)
        });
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
        for p in &mut self.peers {
            if let Some(active) = p.active {
                if !valid_slice.contains(&active.relay_key) {
                    p.active = None;
                }
            }
        }
        swap_retain!(&mut self.metrics, |((relay_key, _), _)| valid_slice
            .contains(relay_key));
        // A peer that was only offline looks like one without support to the
        // server; a newer list that covers it is worth another try.
        for index in 0..self.peers.len() {
            let peer = self.peers[index].peer;
            if self.peers[index].unsupported
                && self
                    .relays
                    .iter()
                    .any(|e| self.candidate_allows_peer(&e.candidate, peer))
            {
                self.peers[index].unsupported = false;
            }
        }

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
        let mut woken = false;
        if send_wake && entry.can_wake(peer, now) {
            entry.set_wake(peer, now);
            push_action(
                actions,
                ClientAction::ControlWake {
                    relay: relay_key,
                    peer,
                    nonce: hello_nonce,
                    in_use: false,
                },
            );
            woken = true;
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
        if woken {
            let direct = self.peer_state(peer).is_some_and(|ps| ps.had_direct);
            metrics_entry(&mut self.metrics, (relay_key, peer)).asked(direct, now);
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
                            self.handle_relayed_ping(relay_key, recv.src, &recv.payload, now)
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
                        if let Some(ps) = self.peers.iter_mut().find(|p| p.peer == recv.src) {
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

    /// Builds a send action for a QUIC datagram if `peer` is currently routed via
    /// an active peer relay. Enforces the uniform 1280-byte payload ceiling (§3.2).
    pub fn send_quic(
        &mut self,
        peer: PeerKey,
        datagram: &[u8],
        now: Instant,
    ) -> Option<(ClientAction, bool)> {
        let peer_id = NodeId::from_bytes(peer);
        let relay_key = self.peer_state(peer_id)?.active?.relay_key;
        if datagram.len() > MAX_PEER_RELAY_PAYLOAD {
            if let Some(active) = self.peer_state_mut(peer_id).active.as_mut() {
                active.oversized_drop_until = Some(now + Duration::from_secs(3));
            }
            return None;
        }
        let (action, _) = self.encode_peer_relay_send(relay_key, peer_id, datagram, now)?;
        let ps = self.peer_state_mut(peer_id);
        if let Some(active) = ps.active.as_mut() {
            if active.tx_without_rx_since.is_none() {
                active.tx_without_rx_since = Some(now);
            }
        }
        let dual_fallback = ps.failover_dual_until.is_some_and(|until| now < until);
        Some((action, dual_fallback))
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
        if let Some(active) = self
            .peers
            .iter_mut()
            .find(|p| p.peer == peer)
            .and_then(|p| p.active.as_mut())
        {
            active.tx_without_rx_since = None;
            active.acked = None;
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
                if let Some((_, m)) = self
                    .metrics
                    .iter_mut()
                    .find(|(k, _)| *k == (p.relay_key, p.peer))
                {
                    m.record_probe_timeout();
                }
            } else {
                i += 1;
            }
        }
        for ps in &mut self.peers {
            // Visibility in the map outlives the last QUIC connection.
            if (ps.active.is_some() || ps.choice.due.is_some())
                && !active_peers.iter().any(|input| input.peer == ps.peer)
            {
                ps.active = None;
                ps.choice.due = None;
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
            &mut actions,
        );

        self.turns
            .look(self.peers.iter().map(|ps| (ps.peer, &ps.choice)));

        // 2. Evaluate active/dialing peers: stall detection, lazy activation, probing, and selection.
        for &input in active_peers {
            let mut input = input;
            // A peer that is being dialed has no connection that could be idle.
            input.idle &= input.quic.is_some();
            let peer = input.peer;
            let pidx = self.peer_idx_mut(peer);
            if self.peers[pidx].unsupported {
                self.peers[pidx].active = None;
                self.peers[pidx].choice.due = None;
                continue;
            }
            let direct_newly_verified = input.direct_ready && !self.peers[pidx].had_direct;
            self.peers[pidx].had_direct |= input.direct_ready;
            if direct_newly_verified {
                // What was counted meanwhile belongs to other paths.
                self.peers[pidx].choice.restart();
            }

            if let Some(mut active) = self.peers[pidx].active {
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
                    // Only acknowledgements prove that packets get through. What
                    // arrives does not: the peer may send over another path, and
                    // a relay can make packets up.
                    stalled = false;
                    active.acked = match active.acked {
                        Some((delivered, data, since)) if q.delivered == delivered => {
                            let waits = q.data_frames > data && !mtu_step;
                            let since = waits.then(|| since.unwrap_or(now));
                            stalled = since.is_some_and(|since| elapsed_ge(now, since, limit));
                            Some((delivered, data, since))
                        }
                        _ => Some((q.delivered, q.data_frames, None)),
                    };
                }
                if stalled {
                    self.peers[pidx].choice.failed(relay_key, now);
                    self.fail_peer_path(peer, relay_key, now);
                } else {
                    self.peers[pidx].active = Some(active);
                }
                // The peer leaves a relay that carries nothing for some time, not
                // even probes, and may not be there when the connection is used.
                // One that is used again after a trial was not probed meanwhile.
                let probed = self.metric(relay_key, peer).and_then(|m| m.last_probe_sent);
                let stale = probed.is_some_and(|at| elapsed_ge(now, at, PROBES_STALE));
                if input.direct_ready && input.idle && stale {
                    self.peers[pidx].active = None;
                    self.peers[pidx].choice.measure_again();
                }
            }

            let ps = &mut self.peers[pidx];
            let quic = input.quic.unwrap_or_default();
            let heard = ps.acked.0 < quic.delivered;
            if ps.acked.0 != quic.delivered {
                ps.acked = (quic.delivered, quic.data_frames);
            }
            // While the last packets sent took both ways, `heard` tells nothing.
            let heard = heard && ps.failover_dual_until.is_none();
            let waits = quic.data_frames > ps.acked.1;
            if input.quic.is_some()
                && input.direct_ready
                && ps.active.is_none()
                && (heard || !waits)
            {
                push_action(&mut actions, ClientAction::DirectDelivers { peer, heard });
            }

            // A cooldown for another peer does not end the use of a relay, and
            // what is used has to be probed.
            let works = ps.active.is_some_and(|active| active.established);
            let active = ps.active.map(|active| active.relay_key);
            let mut eligible_buf = [NodeId::from_bytes([0u8; 32]); 8];
            let mut n_elig = 0usize;
            for e in &self.relays {
                let k = e.key();
                if k != peer
                    && self.candidate_allows_peer(&e.candidate, peer)
                    && (!self.is_in_cooldown(k, now) || input.direct_ready && active == Some(k))
                    && n_elig < eligible_buf.len()
                {
                    eligible_buf[n_elig] = k;
                    n_elig += 1;
                }
            }
            let eligible_relays = &eligible_buf[..n_elig];

            let mut eff_input = input;
            let ps = &mut self.peers[pidx];
            if ps.active.is_none() && !input.direct_ready && input.platform_ready {
                if let Some(q) = input.quic {
                    ps.platform_quic.update_from_quic(q);
                }
                if ps.platform_quic.loss_pct > 0.0 && input.platform_loss_pct.is_none() {
                    eff_input.platform_loss_pct = Some(ps.platform_quic.loss_pct);
                }
            } else {
                ps.platform_quic = PathMetrics::default();
            }

            let direct = Probed {
                relay: None,
                rtts: &input.direct_rtts,
                loss: input.direct_loss,
                bias_ms: BIAS_DIRECT_MS,
            };
            let groups = eligible_relays.len().div_ceil(RELAYS_MEASURED);
            let worth = self.server_keeps || ps.choice.loses_much(input.direct_loss);
            let measure = if input.direct_ready && ps.active.is_none() && !input.idle && worth {
                ps.choice
                    .measure(&direct, groups, &mut self.turns, peer, now)
            } else {
                ps.choice.due = None;
                None
            };
            // Probing an unused relay keeps its session alive, so beside a path
            // that works only those measured last are probed.
            let probe = !input.direct_ready || measure.is_some() || active.is_some() && !input.idle;
            let group = match active {
                _ if !input.direct_ready => None,
                Some(_) => ps.choice.last_group(groups),
                None => measure,
            };
            let begins = measure.is_some() && ps.choice.measure_begins(now);
            if !input.direct_ready || measure.is_some() {
                for (i, &r) in eligible_relays.iter().enumerate() {
                    if measure.is_some_and(|group| i / RELAYS_MEASURED != group) {
                        continue;
                    }
                    if begins {
                        // The peer may have left since the last time.
                        metrics_entry(&mut self.metrics, (r, peer)).start_over();
                    }
                    // A shared session can already be ready before this peer joins it.
                    // Without a direct path the peer is asked for again. One that
                    // is only measured gets its next turn.
                    let urgent = !input.platform_ready && !works;
                    let again = |m: &PathMetrics| {
                        m.wake_refused && urgent
                            || active != Some(r)
                                && m.woken.is_some_and(|(at, wait)| elapsed_ge(now, at, wait))
                    };
                    if begins
                        || self.relay(&r).is_some_and(RelayEntry::is_idle)
                        || self.metric(r, peer).is_none_or(|m| {
                            !input.direct_ready && !input.idle && again(m)
                                || m.last_probe_sent
                                    .is_none_or(|at| elapsed_ge(now, at, IDLE_SESSION_TIMEOUT))
                        })
                    {
                        self.activate_relay_into(r, peer, true, now, &mut actions);
                    }
                }
            }

            // Until now: the server may not know yet that the direct path is gone.
            self.peers[pidx].had_direct = input.direct_ready;

            let used = self.peers[pidx].active.as_mut();
            if let Some(active) = used.filter(|_| !input.idle) {
                let relay = active.relay_key;
                let m = metrics_entry(&mut self.metrics, (relay, peer));
                // A measurement keeps the peer there for a short time only.
                let due = match m.woken {
                    Some((at, wait)) if active.kept => elapsed_ge(now, at, wait),
                    Some((at, wait)) if !input.direct_ready => {
                        elapsed_ge(now, at, wait.min(KEEP_INTERVAL))
                    }
                    _ => true,
                };
                if due {
                    active.kept = true;
                    m.asked(input.direct_ready, now);
                    push_action(
                        &mut actions,
                        ClientAction::ControlWake {
                            relay,
                            peer,
                            nonce: random_nonce(),
                            in_use: self.server_keeps,
                        },
                    );
                }
            }

            for (i, &r) in eligible_relays.iter().enumerate() {
                let Some(entry) = self.relay(&r) else {
                    continue;
                };
                let chosen =
                    active == Some(r) || group.is_none_or(|group| i / RELAYS_MEASURED == group);
                if !entry.is_ready() || !probe || !chosen {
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

            if input.direct_ready && !direct_newly_verified {
                if let Some(quic) = input.quic.filter(|_| !input.idle) {
                    self.compare(pidx, direct, eligible_relays, quic, now);
                }
            } else {
                self.evaluate_selection(pidx, peer, &eff_input, eligible_relays, now);
            }
        }

        actions
    }

    fn tick_relays(
        &mut self,
        now: Instant,
        unix_now: u64,
        active_peers: &[PeerEvalInput],
        ready_platform_relays: &[RelayId],
        actions: &mut Vec<ClientAction>,
    ) {
        let mut failed_buf = [NodeId::from_bytes([0u8; 32]); 8];
        let mut n_failed = 0usize;
        let known_peers = &self.known_peers;
        let known_plat = &self.known_platform_relays;
        let peers_ref = &self.peers;
        let local = self.local;
        let signer = &self.signer;
        for entry in &mut self.relays {
            let relay_key = entry.key();
            swap_retain!(&mut entry.wake_sent, |(_, at)| {
                !elapsed_ge(now, *at, Duration::from_secs(15))
            });
            let mut failed = false;
            if let Some(r) = &mut entry.ready {
                let transport = r.transport;
                let in_use = peers_ref
                    .iter()
                    .any(|p| p.active.is_some_and(|a| a.relay_key == relay_key));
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
                                            in_use: false,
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

    /// Changes between a direct path that works and the peer relays when the
    /// other one is clearly better (§7.3).
    fn compare(
        &mut self,
        pidx: usize,
        direct: Probed,
        eligible_relays: &[NodeId],
        quic: PeerQuicStats,
        now: Instant,
    ) {
        let peer = self.peers[pidx].peer;
        // A cooldown says that the relay failed for some peer, maybe one that
        // went to sleep. It keeps others from moving there, no more.
        let usable = |key: NodeId| {
            self.relay(&key).is_some_and(|entry| {
                entry.is_ready() && self.candidate_allows_peer(&entry.candidate, peer)
            })
        };
        let active = self.peers[pidx].active.map(|active| active.relay_key);
        let gone = active.is_some_and(|key| !usable(key));
        let active = active.filter(|_| !gone);
        if gone {
            self.peers[pidx].active = None;
        } else if !self.peers[pidx].choice.step_due(now) {
            return;
        }
        // A relay that may leave again is only better than a bad path.
        let choice = &self.peers[pidx].choice;
        if active.is_none() && !self.server_keeps && !choice.loses_much(direct.loss) {
            return;
        }
        let mut current = direct;
        let mut others = Vec::new();
        if active.is_some() {
            others.push(direct);
        }
        for entry in self.relays.iter().filter(|entry| entry.is_ready()) {
            let key = entry.key();
            let Some((_, m)) = self.metrics.iter().find(|(k, _)| *k == (key, peer)) else {
                continue;
            };
            let probed = Probed {
                relay: Some(key),
                rtts: &m.rtts,
                loss: m.answers.loss(),
                bias_ms: pr_bias(entry.is_chained()),
            };
            if active == Some(key) {
                current = probed;
            } else if eligible_relays.contains(&key) {
                others.push(probed);
            }
        }
        if let Some(to) = self.peers[pidx].choice.step(now, &current, &others, quic) {
            // A trial can end by going back to a relay that left meanwhile.
            let to = to.filter(|relay| others.iter().any(|other| other.relay == Some(*relay)));
            self.peers[pidx].active = to.map(|relay| {
                let chained = self
                    .relays
                    .iter()
                    .any(|entry| entry.key() == relay && entry.is_chained());
                ActivePeerRelay::new(relay, chained, now)
            });
        }
    }

    fn evaluate_selection(
        &mut self,
        pidx: usize,
        peer: NodeId,
        input: &PeerEvalInput,
        eligible_relays: &[NodeId],
        now: Instant,
    ) {
        let choice = &mut self.peers[pidx].choice;
        let datagrams = input
            .quic
            .is_some_and(|quic| choice.datagrams(quic.datagrams, now));
        let waits = choice.direct_waits(now);
        let cur_active = self.peers[pidx].active;
        if input.direct_ready {
            // A direct path that comes back takes the traffic if it is no worse,
            // and from then on `compare` decides.
            let Some(active) = cur_active.filter(|_| !waits) else {
                return;
            };
            let d_loss = input.direct_loss * 100.0;
            let d_rtt = input.direct_rtt_ms.unwrap_or(5.0);
            let d_cost = composite_cost_ms(d_rtt, d_loss, datagrams, BIAS_DIRECT_MS);
            let (a_cost, a_loss) = self.peer_relay_cost(&active, peer, datagrams, f64::INFINITY);
            if direct_recovery_upgrades(d_cost, d_loss, a_cost, a_loss) {
                self.peers[pidx].active = None;
            }
            return;
        }
        let platform_cost = input.platform_ready.then(|| {
            let loss = input.platform_loss_pct.unwrap_or(0.0);
            let bias = if input.platform_tcp {
                BIAS_PLATFORM_TCP_MS
            } else {
                BIAS_PLATFORM_UDP_MS
            };
            let rtt = input.platform_rtt_ms.unwrap_or(100.0);
            (composite_cost_ms(rtt, loss, datagrams, bias), loss)
        });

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
                Some(s) => composite_cost_ms(s, loss, datagrams, bias),
                // A ready session to R says nothing about P's attachment. During
                // wake-up, let a signed PONG confirm P before starting QUIC's stall clock.
                None if !input.platform_ready && !entry.in_wake_grace(peer, now) => 50.0 + bias,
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
            let fallback = 100.0 + pr_bias(active.chained);
            let (active_cost, active_loss) =
                self.peer_relay_cost(&active, peer, datagrams, fallback);
            if let Some((c_cost, c_loss)) = platform_cost {
                if should_switch_path(active_cost, active_loss, c_cost, c_loss, hold_active, true) {
                    self.peers[pidx].active = None;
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
                    self.peers[pidx].active = Some(ActivePeerRelay::new(r, chained, now));
                }
            }
            return;
        }

        let Some((r, chained, r_cost, r_loss, confirmed)) = best_pr else {
            return;
        };
        if platform_cost.is_none_or(|(cur_cost, cur_loss)| {
            should_switch_path(cur_cost, cur_loss, r_cost, r_loss, false, confirmed)
        }) {
            self.peers[pidx].active = Some(ActivePeerRelay::new(r, chained, now));
        }
    }

    fn peer_relay_cost(
        &self,
        active: &ActivePeerRelay,
        peer: NodeId,
        datagrams: bool,
        fallback_cost: f64,
    ) -> (f64, f64) {
        let m = self.metric(active.relay_key, peer);
        let loss = m.map(|m| m.loss_pct).unwrap_or(0.0);
        let cost = m
            .and_then(|m| m.srtt_ms)
            .map(|s| composite_cost_ms(s, loss, datagrams, pr_bias(active.chained)))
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
        let m = metrics_entry(&mut self.metrics, (relay_key, peer));
        if m.last_probe_sent
            .is_some_and(|at| elapsed_ge(now, at, PROBES_STALE))
        {
            m.start_over();
        }
        m.last_probe_sent = Some(now);
        Some(action)
    }

    fn handle_relayed_ping(
        &mut self,
        relay: NodeId,
        src: NodeId,
        bytes: &[u8],
        now: Instant,
    ) -> Option<Vec<u8>> {
        let ping = Ping::decode(bytes).ok()?;
        if ping.from != src || ping.to != self.local {
            return None;
        }
        if unix_secs().abs_diff(ping.ts) > PING_MAX_SKEW_SECS {
            return None;
        }
        // Before the signature: checking one costs far more than sending it.
        // Each relay has its own share, so that one cannot use up another's.
        if !metrics_entry(&mut self.metrics, (relay, src)).take_ping_answer(now) {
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
        if payload.is_empty() || payload.len() > MAX_PEER_RELAY_PAYLOAD {
            return None;
        }
        let nonce = random_nonce();
        let bytes = RelaySend::encode_parts(nonce, &dst, payload).ok()?;
        let transport = {
            let entry = self.relay_mut(&relay_key)?;
            let r = entry.ready.as_mut()?;
            r.last_used = now;
            let transport = r.transport;
            entry.record_send_nonce(nonce, dst);
            transport
        };
        let action = match transport {
            LinkTransport::Direct(to) => ClientAction::SendUdp { to, bytes },
            LinkTransport::Chained(idx) => {
                let plat = self.known_platform_relays.get(usize::from(idx))?;
                ClientAction::SendViaPlatformRelay {
                    platform_relay: plat.clone(),
                    peer_relay: relay_key,
                    bytes,
                }
            }
        };
        Some((action, nonce))
    }

    fn fail_peer_path(&mut self, peer: NodeId, relay_key: NodeId, now: Instant) {
        let ps = self.peer_state_mut(peer);
        ps.active = None;
        ps.failover_dual_until = Some(now + FAILOVER_DUAL_SEND);
        // A probe on the failed path must not suppress a wake after cooldown.
        swap_retain!(&mut self.metrics, |(key, _)| *key != (relay_key, peer));
        self.penalize_relay(relay_key, now);
    }

    #[inline(never)]
    fn fail_relay(&mut self, relay_key: NodeId, now: Instant) {
        if let Some(entry) = self.relay_mut(&relay_key) {
            entry.ready = None;
            entry.hs = None;
        }
        for ps in &mut self.peers {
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
        let previous = existing_pos.map(|pos| self.cooldowns[pos].1);
        // One outage stalls every peer on the relay and counts once.
        if previous.is_some_and(|c| now < c.until) {
            return;
        }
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
        // Failures far apart are not consecutive ones.
        let dur = previous
            .filter(|c| now.saturating_duration_since(c.until) <= COOLDOWN_MAX)
            .map_or(COOLDOWN_INITIAL, |c| c.next_duration);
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
    /// The last probes of the direct path, and the share of them lost one way.
    pub direct_rtts: Rtts,
    /// See `direct_rtts`.
    pub direct_loss: f64,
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
    /// True while nothing uses that connection.
    pub idle: bool,
}

impl PeerEvalInput {
    /// Creates a blank evaluation input for `peer` with no verified paths yet.
    pub fn new(peer: NodeId) -> Self {
        Self {
            peer,
            direct_ready: false,
            direct_rtt_ms: None,
            direct_rtts: Rtts::default(),
            direct_loss: 0.0,
            platform_ready: false,
            platform_tcp: false,
            platform_rtt_ms: None,
            platform_loss_pct: None,
            quic: None,
            idle: false,
        }
    }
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
            composite_cost_ms(20.0, 0.0, false, BIAS_DIRECT_MS)
                < composite_cost_ms(20.0, 0.0, false, BIAS_PEER_RELAY_DIRECT_MS)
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
            ..Default::default()
        });
        assert_eq!(m.loss_pct, 0.0);
        m.update_from_quic(PeerQuicStats {
            rtt_us: 20_000,
            sent_packets: 110,
            lost_packets: 5,
            acks_rx: 52,
            ..Default::default()
        });
        assert_eq!(m.loss_pct, 0.0);
        m.update_from_quic(PeerQuicStats {
            rtt_us: 20_000,
            sent_packets: 120,
            lost_packets: 5,
            acks_rx: 55,
            ..Default::default()
        });
        assert!((m.loss_pct - 25.0).abs() < 0.01);
        assert!(m.is_degraded());
    }

    #[test]
    fn one_outage_counts_once_and_a_later_failure_starts_over() {
        let trust = ServerKeyTrust::new(nid(&kp(1)), None);
        let mut mgr = PeerRelayManager::new(nid(&kp(2)), &[2u8; 32], trust);
        let relay = nid(&kp(3));
        let t0 = Instant::now();
        for _ in 0..6 {
            mgr.penalize_relay(relay, t0);
        }
        assert!(!mgr.is_in_cooldown(relay, t0 + COOLDOWN_INITIAL));
        // Again right after it: twice as long.
        let t1 = t0 + COOLDOWN_INITIAL;
        mgr.penalize_relay(relay, t1);
        assert!(mgr.is_in_cooldown(relay, t1 + COOLDOWN_INITIAL));
        let t2 = t1 + COOLDOWN_INITIAL * 2 + COOLDOWN_MAX + Duration::from_secs(1);
        mgr.penalize_relay(relay, t2);
        assert!(!mgr.is_in_cooldown(relay, t2 + COOLDOWN_INITIAL));
    }

    #[test]
    fn a_new_relay_list_gives_a_peer_marked_unsupported_another_try() {
        let mut world = Relayed::new(1, 1);
        let peer = nid(&world.peers[0]);
        world.mgr.mark_peer_unsupported(peer);
        assert!(world.mgr.peer_state(peer).unwrap().unsupported);
        let (relay, addr) = world.relays[0];
        let net = NetworkId::from_bytes([0xEE; 16]);
        world.mgr.apply_peer_relays(PeerRelaysEvent {
            version: 2,
            host_allowed: false,
            relays: vec![PeerRelayCandidate {
                id: peer_relay_id(relay),
                key: relay,
                udp: vec![EndpointAddr::from_socket_addr(addr).unwrap()],
                home_relay: None,
                peers: vec![],
                ticket: sign_ticket(&kp(1), nid(&kp(2)), net, relay, unix_secs() + 1800),
            }],
        });
        assert!(!world.mgr.peer_state(peer).unwrap().unsupported);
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
            platform_ready: true,
            platform_tcp: false,
            platform_rtt_ms: Some(40.0),
            platform_loss_pct: Some(0.0),
            quic: None,
            ..PeerEvalInput::new(nid(&peer))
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
            platform_ready: true,
            platform_tcp: false,
            platform_rtt_ms: Some(120.0),
            platform_loss_pct: Some(0.0),
            quic: None,
            ..PeerEvalInput::new(nid(&node_b))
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
        assert_eq!(answered, 8);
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
            platform_ready: true,
            platform_tcp: false,
            platform_rtt_ms: Some(200.0),
            platform_loss_pct: None,
            quic: Some(PeerQuicStats {
                rtt_us: 15_000,
                sent_packets: 100,
                lost_packets: 0,
                acks_rx: 50,
                ..Default::default()
            }),
            ..PeerEvalInput::new(nid(&peer_b))
        }];
        let a0 = mgr.tick(t0, &base_in, &[]);
        let lazy = |actions: &[ClientAction]| {
            actions
                .iter()
                .all(|action| matches!(action, ClientAction::DirectDelivers { .. }))
        };
        assert!(lazy(&a0), "healthy direct path must stay lazy");
        assert!(mgr.relay(&nid(&relay)).unwrap().is_idle());

        // The first counters may still be those of another path.
        mgr.tick(t0 + Duration::from_secs(2), &base_in, &[]);
        let t0 = t0 + Duration::from_secs(4);
        mgr.tick(t0, &base_in, &[]);

        // Now direct path suffers 30% QUIC loss over 40 sent packets.
        let mut lossy_in = vec![PeerEvalInput {
            quic: Some(PeerQuicStats {
                rtt_us: 15_000,
                sent_packets: 140,
                lost_packets: 12,
                acks_rx: 60,
                ..Default::default()
            }),
            ..base_in[0]
        }];
        for _ in 0..3 {
            lossy_in[0].direct_rtts.push(15.0);
        }
        mgr.tick(t0 + Duration::from_millis(250), &base_in, &[]);
        mgr.tick(t0 + Duration::from_millis(2_250), &lossy_in, &[]);
        let a1 = mgr.tick(t0 + Duration::from_millis(2_500), &lossy_in, &[]);
        assert!(
            !lazy(&a1),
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
        m.last_probe_sent = Some(t0 + Duration::from_secs(3));
        for at in [5, 7] {
            mgr.tick(t0 + Duration::from_secs(at), &lossy_in, &[]);
        }
        assert!(
            mgr.active_path_info(*nid(&peer_b).as_bytes()).is_some(),
            "clean peer relay must take over from >=20% loss direct path"
        );

        // The peer still answers over the direct path. Its acknowledgements show
        // that the relay works, and their absence that it does not.
        let peer = *nid(&peer_b).as_bytes();
        let mut one_sided = lossy_in;
        for second in 8..15 {
            let now = t0 + Duration::from_secs(second);
            mgr.send_quic(peer, &[0x40; 100], now).unwrap();
            let quic = one_sided[0].quic.as_mut().unwrap();
            quic.sent_packets += 1;
            quic.data_frames += 1;
            quic.delivered += 1;
            mgr.tick(now, &one_sided, &[]);
            assert!(mgr.active_path_info(peer).is_some(), "left at {second} s");
        }
        // A probe of QUIC itself may get lost on a path that works.
        for second in 15..20 {
            let now = t0 + Duration::from_secs(second);
            mgr.send_quic(peer, &[0x40; 100], now);
            mgr.tick(now, &one_sided, &[]);
            assert!(mgr.active_path_info(peer).is_some(), "left at {second} s");
        }
        for second in 20..23 {
            let now = t0 + Duration::from_secs(second);
            mgr.send_quic(peer, &[0x40; 100], now);
            one_sided[0].quic.as_mut().unwrap().data_frames += 1;
            mgr.tick(now, &one_sided, &[]);
        }
        assert!(mgr.active_path_info(peer).is_none());

        // Now the direct path is used, and the peer's packets take the relay.
        // At first small packets take both, so what arrives tells nothing.
        let now = t0 + Duration::from_secs(26);
        one_sided[0].quic.as_mut().unwrap().delivered += 1;
        let delivers = |actions: Vec<ClientAction>| {
            actions.iter().find_map(|action| match action {
                ClientAction::DirectDelivers { heard, .. } => Some(*heard),
                _ => None,
            })
        };
        assert_eq!(delivers(mgr.tick(now, &one_sided, &[])), Some(true));
        // Only acknowledgements are sent, and then data that is not answered.
        assert_eq!(delivers(mgr.tick(now, &one_sided, &[])), Some(false));
        one_sided[0].quic.as_mut().unwrap().data_frames += 1;
        assert_eq!(delivers(mgr.tick(now, &one_sided, &[])), None);

        // The peer is still visible, but the last QUIC connection has closed.
        let idle = t0 + Duration::from_secs(90);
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

    /// A node with relays that let everybody in and carry probes, and peers it
    /// also reaches directly.
    struct Relayed {
        mgr: PeerRelayManager,
        relays: Vec<(NodeId, SocketAddr)>,
        peers: Vec<Ed25519KeyPair>,
        air: Vec<(Instant, SocketAddr, NodeId, Vec<u8>)>,
        probed: Vec<NodeId>,
    }

    impl Relayed {
        fn new(relays: u8, peers: u8) -> Self {
            let server = kp(1);
            let local = nid(&kp(2));
            let net = NetworkId::from_bytes([0xEE; 16]);
            let trust = ServerKeyTrust::new(nid(&server), None);
            let mut mgr = PeerRelayManager::new(local, &[2u8; 32], trust);
            mgr.local_net = Some(net);
            let peers: Vec<_> = (0..peers).map(|i| kp(10 + i)).collect();
            mgr.known_peers = peers.iter().map(nid).collect();
            sort_node_ids(&mut mgr.known_peers);
            let mut relays: Vec<(NodeId, SocketAddr)> = (0..relays)
                .map(|i| {
                    (
                        nid(&kp(100 + i)),
                        SocketAddr::from(([203, 0, 113, i + 1], 5000)),
                    )
                })
                .collect();
            relays.sort_by_key(|(key, _)| *key.as_bytes());
            mgr.apply_peer_relays(PeerRelaysEvent {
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
                        ticket: sign_ticket(&server, local, net, key, unix_secs() + 1800),
                    })
                    .collect(),
            });
            Self {
                mgr,
                relays,
                peers,
                air: Vec::new(),
                probed: Vec::new(),
            }
        }

        fn recv(src: NodeId, payload: Vec<u8>) -> Vec<u8> {
            RelayMessage::Recv(latchet_proto::relay::Recv { src, payload })
                .encode()
                .unwrap()
        }

        fn let_in(&mut self, now: Instant) {
            for entry in &mut self.mgr.relays {
                entry.hs = None;
                entry.ready.get_or_insert(ReadySession {
                    transport: LinkTransport::Direct(entry.candidate.udp[0].to_socket_addr()),
                    keepalive: Duration::from_secs(3600),
                    last_rx: now,
                    last_keepalive_sent: None,
                    keepalive_nonce: None,
                    missed_keepalives: 0,
                    session_ticket_exp: unix_secs() + 1800,
                    last_used: now,
                });
            }
        }

        /// One tick; probes through a relay take 40 ms.
        /// Returns how often the server is asked to wake a peer.
        fn tick(&mut self, now: Instant, inputs: &[PeerEvalInput]) -> usize {
            self.let_in(now);
            let (due, later): (Vec<_>, Vec<_>) = std::mem::take(&mut self.air)
                .into_iter()
                .partition(|message| message.0 <= now);
            self.air = later;
            for (at, addr, relay, bytes) in due {
                self.mgr.on_udp_message(relay, addr, &bytes, at);
            }
            let mut wakes = 0;
            for action in self.mgr.tick(now, inputs, &[]) {
                wakes += usize::from(matches!(action, ClientAction::ControlWake { .. }));
                let ClientAction::SendUdp { to, bytes } = action else {
                    continue;
                };
                let Ok((_, dst, inner)) = RelaySend::decode_parts(&bytes) else {
                    continue;
                };
                if inner[0] != PATH_PING {
                    continue;
                }
                let ping = Ping::decode(inner).unwrap();
                let peer = self.peers.iter().find(|peer| nid(peer) == dst).unwrap();
                let mut pong = Pong::new(ping.tx_id, dst, ping.from, EndpointAddr::unspecified());
                let sig = peer.sign(&pong.signing_bytes());
                pong.sig.copy_from_slice(sig.as_ref());
                let relay = self.relays.iter().find(|relay| relay.1 == to).unwrap().0;
                if !self.probed.contains(&relay) {
                    self.probed.push(relay);
                }
                let at = now + Duration::from_millis(40);
                self.air
                    .push((at, to, relay, Self::recv(dst, pong.encode())));
            }
            wakes
        }

        fn input(&self, peer: usize, rtt: f64) -> PeerEvalInput {
            let mut input = PeerEvalInput::new(nid(&self.peers[peer]));
            input.direct_ready = true;
            input.direct_rtt_ms = Some(rtt);
            (0..9).for_each(|_| input.direct_rtts.push(rtt));
            input.quic = Some(PeerQuicStats {
                rtt_us: (rtt * 1000.0) as u64,
                ..Default::default()
            });
            input
        }
    }

    const QUARTER: Duration = Duration::from_millis(250);

    /// The relay carries probes, drops everything else, and makes up packets in
    /// the name of the peer.
    #[test]
    fn made_up_packets_do_not_keep_a_relay_that_drops_traffic() {
        let mut world = Relayed::new(1, 1);
        let peer = nid(&world.peers[0]);
        let (relay, addr) = world.relays[0];
        let mut input = world.input(0, 120.0);
        let mut now = Instant::now();
        let (mut dark, mut longest, mut total) = (0, 0, 0);
        for i in 0..4 * 600 {
            now += QUARTER;
            let quic = input.quic.as_mut().unwrap();
            if world.mgr.has_active_peer_relay(*peer.as_bytes()) {
                dark += 1;
                total += 1;
                longest = longest.max(dark);
                if i % 4 == 0 {
                    quic.sent_packets += 2;
                    quic.data_frames += 1;
                    world.mgr.send_quic(*peer.as_bytes(), &[0x40; 200], now);
                }
                if i % 4 == 2 {
                    let bytes = Relayed::recv(peer, vec![0x40; 60]);
                    world.mgr.on_udp_message(relay, addr, &bytes, now);
                }
            } else {
                dark = 0;
                quic.sent_packets += 8;
                quic.received_packets += 8;
                quic.data_frames += 8;
                quic.delivered += 8;
            }
            world.tick(now, &[input]);
        }
        assert!(longest > 0 && longest <= 4 * 4, "{longest}");
        assert!(total <= 4 * 15, "{total}");
    }

    #[test]
    fn one_relay_cannot_use_up_the_answers_due_through_another() {
        let mut world = Relayed::new(2, 1);
        let start = Instant::now();
        world.let_in(start);
        let (evil, good) = (world.relays[0], world.relays[1]);
        let ping = |world: &Relayed, signed: bool| {
            let to = EndpointAddr::from_socket_addr(good.1).unwrap();
            let peer = &world.peers[0];
            let mut ping = Ping::new(random_tx_id(), nid(peer), world.mgr.local, unix_secs(), to);
            if signed {
                let sig = peer.sign(&ping.signing_bytes());
                ping.sig.copy_from_slice(sig.as_ref());
            }
            Relayed::recv(nid(peer), ping.encode())
        };
        let junk = ping(&world, false);
        for second in 0..60 {
            let now = start + Duration::from_secs(second);
            for _ in 0..200 {
                world.mgr.on_udp_message(evil.0, evil.1, &junk, now);
            }
            for half in 0..2 {
                let now = now + Duration::from_millis(500 * half);
                let bytes = ping(&world, true);
                let answers = world.mgr.on_udp_message(good.0, good.1, &bytes, now);
                assert_eq!(answers.len(), 1, "{second}");
            }
        }
    }

    #[test]
    fn a_peer_that_goes_silent_does_not_take_the_relay_from_others() {
        let mut world = Relayed::new(1, 2);
        let keys = [0, 1].map(|i| *nid(&world.peers[i]).as_bytes());
        let mut inputs = [world.input(0, 120.0), world.input(1, 120.0)];
        let mut now = Instant::now();
        for i in 0..4 * 400 {
            now += QUARTER;
            let silent = i > 4 * 200;
            for (at, input) in inputs.iter_mut().enumerate() {
                let relayed = world.mgr.has_active_peer_relay(keys[at]);
                let quic = input.quic.as_mut().unwrap();
                quic.sent_packets += 8;
                quic.data_frames += 8;
                quic.rtt_us = if relayed { 40_000 } else { 120_000 };
                if at == 1 || !silent {
                    quic.delivered += 8;
                }
            }
            world.tick(now, &inputs);
            assert!(!silent || world.mgr.has_active_peer_relay(keys[1]), "{i}");
        }
        assert!(!world.mgr.has_active_peer_relay(keys[0]));
    }

    /// Runs for `seconds` and returns when the server was asked to wake the peer.
    fn wakes(
        world: &mut Relayed,
        input: &mut PeerEvalInput,
        start: Instant,
        seconds: u64,
    ) -> Vec<u64> {
        let peer = *input.peer.as_bytes();
        let mut wakes = Vec::new();
        for second in 0..seconds {
            let now = start + Duration::from_secs(second);
            let quic = input.quic.as_mut().unwrap();
            quic.sent_packets += 8;
            quic.data_frames += 8;
            quic.delivered += 8;
            let relayed = world.mgr.has_active_peer_relay(peer);
            quic.rtt_us = if relayed { 40_000 } else { 120_000 };
            let asked = world.tick(now, &[*input]);
            wakes.extend((0..asked).map(|_| second));
        }
        wakes
    }

    #[test]
    fn a_peer_without_a_direct_path_is_asked_for_until_the_server_wakes_it() {
        for (platform, expected) in [(false, 9), (true, 2)] {
            let mut world = Relayed::new(1, 1);
            let peer = nid(&world.peers[0]);
            let relay = world.relays[0].0;
            let mut input = world.input(0, 120.0);
            input.direct_ready = false;
            input.platform_ready = platform;
            input.platform_rtt_ms = platform.then_some(30.0);
            let start = Instant::now();
            // Nothing answers, so the relay is never taken.
            input.quic.as_mut().unwrap().rtt_us = 0;
            let mut asked = 0;
            for second in 0..240 {
                let now = start + Duration::from_secs(second);
                world.air.clear();
                let count = world.tick(now, &[input]);
                asked += count;
                if count > 0 && second < 120 {
                    world.mgr.on_wake_refused(relay, peer);
                }
            }
            assert_eq!(asked, expected, "{platform}");
        }
    }

    /// The peer stays on a relay that may be needed at any time.
    #[test]
    fn a_relay_that_waits_for_its_turn_is_asked_for_now_and_then() {
        let mut world = Relayed::new(1, 1);
        let mut input = world.input(0, 120.0);
        input.direct_ready = false;
        input.platform_ready = true;
        input.platform_rtt_ms = Some(30.0);
        let start = Instant::now();
        let asked = wakes(&mut world, &mut input, start, 3500);
        assert_eq!(asked, [0, 1200, 2400]);
        // It is taken a long time after the last request.
        input.platform_rtt_ms = Some(400.0);
        let later = start + Duration::from_secs(3500);
        let asked = wakes(&mut world, &mut input, later, 90);
        assert!(world.mgr.has_active_peer_relay(*input.peer.as_bytes()));
        assert_eq!(asked.len(), 1, "{asked:?}");
    }

    #[test]
    fn a_relay_in_use_is_asked_for_again_and_again() {
        let mut world = Relayed::new(1, 1);
        let peer = *nid(&world.peers[0]).as_bytes();
        let mut input = world.input(0, 120.0);
        let start = Instant::now();
        let asked = wakes(&mut world, &mut input, start, 1000);
        assert!(world.mgr.has_active_peer_relay(peer));
        // Once to measure, once when it is taken, and then every four minutes.
        assert_eq!(asked.len(), 6, "{asked:?}");
        assert!(asked[1] - asked[0] < 60, "{asked:?}");
        assert!(
            asked[1..].windows(2).all(|w| w[1] - w[0] == 240),
            "{asked:?}"
        );
        input.idle = true;
        let later = start + Duration::from_secs(1000);
        assert!(wakes(&mut world, &mut input, later, 1000).is_empty());
    }

    #[test]
    fn a_server_that_cannot_keep_relays_leaves_a_working_direct_path_alone() {
        let mut world = Relayed::new(1, 1);
        let peer = *nid(&world.peers[0]).as_bytes();
        let mut input = world.input(0, 120.0);
        let start = Instant::now();
        wakes(&mut world, &mut input, start, 120);
        assert!(world.mgr.has_active_peer_relay(peer));
        world.mgr.on_server_cannot_keep();
        assert!(!world.mgr.has_active_peer_relay(peer));
        let later = start + Duration::from_secs(120);
        assert!(wakes(&mut world, &mut input, later, 2000).is_empty());
        // One that loses a fifth of its packets is still worth leaving.
        input.direct_loss = 0.3;
        let later = later + Duration::from_secs(2000);
        assert!(!wakes(&mut world, &mut input, later, 1000).is_empty());
        world.mgr.on_control_reconnected();
        input.direct_loss = 0.0;
        let later = later + Duration::from_secs(1000);
        wakes(&mut world, &mut input, later, 2000);
        assert!(world.mgr.has_active_peer_relay(peer));
    }

    #[test]
    fn a_relay_in_use_is_probed_while_others_avoid_it() {
        let mut world = Relayed::new(1, 1);
        let peer = nid(&world.peers[0]);
        let relay = world.relays[0].0;
        let mut input = world.input(0, 120.0);
        let start = Instant::now();
        wakes(&mut world, &mut input, start, 120);
        assert!(world.mgr.has_active_peer_relay(*peer.as_bytes()));
        let now = start + Duration::from_secs(120);
        world.mgr.penalize_relay(relay, now);
        assert!(world.mgr.is_in_cooldown(relay, now));
        wakes(&mut world, &mut input, now, 20);
        let probed = world.mgr.metric(relay, peer).unwrap().last_probe_sent;
        assert!(probed.unwrap() > now + Duration::from_secs(10));
    }

    #[test]
    fn beside_a_direct_path_only_some_relays_are_probed() {
        let mut world = Relayed::new(8, 1);
        let peer = *nid(&world.peers[0]).as_bytes();
        let mut input = world.input(0, 120.0);
        let mut now = Instant::now();
        let mut step = |world: &mut Relayed| {
            now += QUARTER;
            let quic = input.quic.as_mut().unwrap();
            quic.sent_packets += 8;
            quic.data_frames += 8;
            quic.delivered += 8;
            let relayed = world.mgr.has_active_peer_relay(peer);
            quic.rtt_us = if relayed { 40_000 } else { 120_000 };
            world.tick(now, &[input]);
        };
        for _ in 0..4 * 120 {
            step(&mut world);
        }
        assert!(world.mgr.has_active_peer_relay(peer));
        world.probed.clear();
        for _ in 0..4 * 300 {
            step(&mut world);
        }
        assert!(world.mgr.has_active_peer_relay(peer));
        assert_eq!(world.probed.len(), RELAYS_MEASURED);
    }

    impl Relayed {
        /// Runs for `seconds`, once a second, with eight packets a second that
        /// the peer acknowledges and a relay that takes 40 ms. Returns when the
        /// server was asked to wake the peer, and turns that down if `refuse`.
        fn run(
            &mut self,
            now: &mut Instant,
            input: &mut PeerEvalInput,
            seconds: u64,
            refuse: bool,
        ) -> Vec<u64> {
            let mut asked = Vec::new();
            for second in 0..seconds {
                *now += Duration::from_secs(1);
                let relayed = self.mgr.has_active_peer_relay(*input.peer.as_bytes());
                if let Some(quic) = &mut input.quic {
                    quic.sent_packets += 8;
                    quic.data_frames += 8;
                    quic.delivered += 8;
                    quic.rtt_us = if relayed { 40_000 } else { 120_000 };
                }
                let count = self.tick(*now, &[*input]);
                asked.extend((0..count).map(|_| second));
                for (relay, _) in self.relays.clone().iter().filter(|_| refuse && count > 0) {
                    self.mgr.on_wake_refused(*relay, input.peer);
                }
            }
            asked
        }
    }

    /// The relay was measured a while ago, so its probes start over.
    #[test]
    fn a_request_after_the_direct_path_broke_is_repeated() {
        for (refuse, seconds) in [(true, 100), (false, 1300)] {
            let mut world = Relayed::new(1, 1);
            let mut now = Instant::now();
            let mut input = world.input(0, 10.0);
            input.platform_ready = true;
            input.platform_rtt_ms = Some(30.0);
            input.direct_ready = false;
            world.run(&mut now, &mut input, 10, false);
            input.direct_ready = true;
            world.run(&mut now, &mut input, 120, false);
            input.direct_ready = false;
            let asked = world.run(&mut now, &mut input, seconds, refuse);
            assert_eq!(asked.len(), 2, "{refuse} {asked:?}");
        }
    }

    /// The server may have dropped the peer from a relay that is still probed.
    #[test]
    fn the_peer_is_asked_for_when_a_measurement_begins() {
        let mut world = Relayed::new(2, 1);
        let peer = nid(&world.peers[0]);
        let mut now = Instant::now();
        let mut input = world.input(0, 120.0);
        world.run(&mut now, &mut input, 600, false);
        let active = world.mgr.peer_state(peer).unwrap().active.unwrap();
        world.mgr.fail_peer_path(peer, active.relay_key, now);
        let asked = world.run(&mut now, &mut input, 3, false);
        assert_eq!(asked.len(), 1, "{asked:?}");
    }

    /// A trial of the direct path can take longer than probes stay fresh.
    #[test]
    fn a_relay_that_was_not_probed_during_a_trial_is_used_again() {
        let mut world = Relayed::new(1, 1);
        let peer = *nid(&world.peers[0]).as_bytes();
        let mut now = Instant::now();
        let mut input = world.input(0, 120.0);
        world.run(&mut now, &mut input, 120, false);
        assert!(world.mgr.has_active_peer_relay(peer));
        now += PROBES_STALE + Duration::from_secs(10);
        world.run(&mut now, &mut input, 20, false);
        assert!(world.mgr.has_active_peer_relay(peer));
    }

    #[test]
    fn a_connection_that_paused_gets_its_relay_back_soon() {
        let mut world = Relayed::new(8, 1);
        let peer = *nid(&world.peers[0]).as_bytes();
        let mut now = Instant::now();
        let mut input = world.input(0, 120.0);
        world.run(&mut now, &mut input, 120, false);
        assert!(world.mgr.has_active_peer_relay(peer));
        let used = world.mgr.peer_state(input.peer).unwrap().active.unwrap();
        input.idle = true;
        world.run(&mut now, &mut input, 60, false);
        assert!(!world.mgr.has_active_peer_relay(peer));
        input.idle = false;
        world.run(&mut now, &mut input, 60, false);
        let active = world.mgr.peer_state(input.peer).unwrap().active.unwrap();
        assert_eq!(active.relay_key, used.relay_key);
    }

    /// Only the platform relay comes back, so the next request may wait. What
    /// was asked for every 15 seconds before does not make that longer.
    #[test]
    fn urgent_requests_do_not_prolong_the_wait_after_them() {
        let mut world = Relayed::new(1, 1);
        let mut now = Instant::now();
        let mut input = world.input(0, 120.0);
        input.direct_ready = false;
        let asked = world.run(&mut now, &mut input, 120, true);
        assert!(asked.len() >= 6, "{asked:?}");
        input.platform_ready = true;
        input.platform_rtt_ms = Some(30.0);
        let asked = world.run(&mut now, &mut input, 130, true);
        assert!(!asked.is_empty());
    }

    #[test]
    fn peers_that_were_refused_together_ask_again_at_different_times() {
        let mut world = Relayed::new(1, 40);
        let relay = world.relays[0].0;
        let now = Instant::now();
        let mut waits = std::collections::BTreeSet::new();
        for peer in world.peers.iter().map(nid) {
            metrics_entry(&mut world.mgr.metrics, (relay, peer)).asked(false, now);
            world.mgr.on_wake_refused(relay, peer);
            let (_, wait) = world.mgr.metric(relay, peer).unwrap().woken.unwrap();
            assert!(wait >= REFUSED_INTERVAL && wait < REFUSED_INTERVAL * 2);
            waits.insert(wait.as_secs() / 10);
        }
        assert_eq!(waits.len(), 6);
    }

    /// The server allows ten requests a minute for all peers together.
    #[test]
    fn relays_without_a_direct_path_take_few_requests() {
        let mut world = Relayed::new(4, 1);
        let mut now = Instant::now();
        let mut input = world.input(0, 120.0);
        input.direct_ready = false;
        let asked = world.run(&mut now, &mut input, 3600, false);
        assert!((9..=14).contains(&asked.len()), "{asked:?}");

        // The more are refused, the fewer there are.
        let mut world = Relayed::new(1, 1);
        let mut input = world.input(0, 120.0);
        input.direct_ready = false;
        input.platform_ready = true;
        input.platform_rtt_ms = Some(30.0);
        let asked = world.run(&mut now, &mut input, 3600, true);
        assert!((5..=10).contains(&asked.len()), "{asked:?}");
    }

    #[test]
    fn a_peer_that_is_dialed_is_asked_for_again() {
        let mut world = Relayed::new(1, 1);
        let mut now = Instant::now();
        let mut input = world.input(0, 120.0);
        input.direct_ready = false;
        input.quic = None;
        input.idle = true;
        let asked = world.run(&mut now, &mut input, 40, true);
        assert_eq!(asked, [0, 15, 30]);
    }

    /// Without a direct path, a lost datagram weighs as much as with one.
    #[test]
    fn datagrams_leave_a_relay_that_loses_a_tenth_of_them() {
        for datagrams in [false, true] {
            let mut world = Relayed::new(1, 1);
            let peer = *nid(&world.peers[0]).as_bytes();
            let mut now = Instant::now();
            let mut input = world.input(0, 120.0);
            input.direct_ready = false;
            world.run(&mut now, &mut input, 60, false);
            input.platform_ready = true;
            input.platform_rtt_ms = Some(100.0);
            let mut left = false;
            for _ in 0..20 {
                let quic = input.quic.as_mut().unwrap();
                quic.sent_packets += 42;
                quic.lost_packets += 5;
                quic.datagrams += u64::from(datagrams);
                world.run(&mut now, &mut input, 1, false);
                left |= !world.mgr.has_active_peer_relay(peer);
            }
            assert_eq!(left, datagrams);
        }
    }

    #[test]
    fn a_quiet_connection_leaves_a_relay_that_stops_answering() {
        let mut world = Relayed::new(1, 1);
        let peer = *nid(&world.peers[0]).as_bytes();
        let mut now = Instant::now();
        let mut input = world.input(0, 120.0);
        input.direct_ready = false;
        input.platform_ready = true;
        input.platform_rtt_ms = Some(100.0);
        world.run(&mut now, &mut input, 300, false);
        assert!(world.mgr.has_active_peer_relay(peer));
        let left = (0..60).find(|_| {
            now += Duration::from_secs(1);
            world.air.clear();
            world.tick(now, &[input]);
            !world.mgr.has_active_peer_relay(peer)
        });
        assert!(left.is_some_and(|second| second <= 10), "{left:?}");
    }

    /// It answers probes well but drops traffic.
    #[test]
    fn a_direct_path_that_failed_still_waits_after_an_interruption() {
        let mut world = Relayed::new(1, 1);
        let peer = *nid(&world.peers[0]).as_bytes();
        let mut now = Instant::now();
        let mut input = world.input(0, 120.0);
        world.run(&mut now, &mut input, 200, false);
        assert!(world.mgr.has_active_peer_relay(peer));
        let quic = input.quic;
        input = world.input(0, 15.0);
        input.quic = quic;
        let (mut tried, mut back) = (false, 0);
        for _ in 0..120 {
            let direct = !world.mgr.has_active_peer_relay(peer);
            tried |= direct;
            if direct {
                input.quic.as_mut().unwrap().lost_packets += 4;
            }
            world.run(&mut now, &mut input, 1, false);
            back = if tried && !direct { back + 1 } else { 0 };
            if back > 40 {
                break;
            }
        }
        assert!(back > 40, "{tried} {back}");
        input.direct_ready = false;
        world.run(&mut now, &mut input, 5, false);
        input.direct_ready = true;
        for _ in 0..5 {
            world.run(&mut now, &mut input, 1, false);
            assert!(world.mgr.has_active_peer_relay(peer));
        }
    }

    #[test]
    fn losses_of_the_platform_relay_do_not_count_for_the_direct_path() {
        let mut world = Relayed::new(1, 1);
        let peer = *nid(&world.peers[0]).as_bytes();
        let mut now = Instant::now();
        let mut input = world.input(0, 50.0);
        input.platform_ready = true;
        input.platform_rtt_ms = Some(20.0);
        world.run(&mut now, &mut input, 60, false);
        input.direct_ready = false;
        for _ in 0..60 {
            let quic = input.quic.as_mut().unwrap();
            quic.sent_packets += 72;
            quic.lost_packets += 5;
            world.run(&mut now, &mut input, 1, false);
        }
        assert!(!world.mgr.has_active_peer_relay(peer));
        input.direct_ready = true;
        for second in 0..60 {
            world.run(&mut now, &mut input, 1, false);
            assert!(!world.mgr.has_active_peer_relay(peer), "{second}");
        }
    }

    /// The peer may have left the relay, which it uses only while it is probed.
    #[test]
    fn a_connection_that_was_idle_starts_on_the_direct_path() {
        let mut world = Relayed::new(1, 1);
        let peer = *nid(&world.peers[0]).as_bytes();
        let mut now = Instant::now();
        let mut input = world.input(0, 120.0);
        world.run(&mut now, &mut input, 120, false);
        assert!(world.mgr.has_active_peer_relay(peer));
        input.idle = true;
        world.run(&mut now, &mut input, 20, false);
        assert!(world.mgr.has_active_peer_relay(peer));
        world.run(&mut now, &mut input, 35, false);
        assert!(!world.mgr.has_active_peer_relay(peer));
    }
}
