//! Node-side peer-relay client, daemon host hook trait, relayed end-to-end
//! `PING`/`PONG` probing, composite cost path selection, anti-flapping, stall
//! failover, and exponential cooldown (`docs/spec/peer-relay.md` §3–§12).
//!
//! This module lives in Apache-2.0 `latchet-core` and NEVER depends on
//! `latchet-relay-core`. Daemon host forwarding is injected by `latchet-cli` via
//! [`PeerRelayHost`] (compiled only with the `daemon` feature), keeping SDK
//! binaries (`latchet`, `latchet-ffi`) free of relay-host code and avoiding
//! unnecessary `HashMap`/`HashSet` monomorphizations on small bounded tables.

use std::collections::VecDeque;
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
    /// Configured aggregate byte-rate cap in bytes per second (`10 MiB/s` default).
    pub cap_bps: u64,
    /// Packets dropped due to rate limits.
    pub dropped_rate_limit: u64,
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
    /// Raw platform `home_relay` received from control (re-checked against `netmap.relays[]`).
    pub raw_home_relay: Option<RelayId>,
    /// Reconciled platform `home_relay` present in current `netmap.relays[]`.
    pub home_relay: Option<RelayId>,
    /// Raw `peers` received from control (re-checked against `netmap.peers[]`).
    pub raw_peers: Vec<NodeId>,
    /// Reconciled allowed peer keys (`[]` if raw was empty wildcard; else intersection with `netmap.peers[]`).
    pub peers: Vec<NodeId>,
    /// Verified server-signed `peer-relay-ticket/1`.
    pub ticket: RelayTicket,
    /// Network ID from the verified ticket payload.
    pub ticket_net: NetworkId,
    /// Ticket expiry (UNIX seconds) from the verified ticket payload.
    pub ticket_exp: u64,
}

impl ValidatedCandidate {
    /// Returns true if `peer` is permitted to use this peer relay candidate.
    pub fn allows_peer(&self, peer: NodeId) -> bool {
        self.raw_peers.is_empty() || self.peers.contains(&peer)
    }
}

/// How an authenticated (or authenticating) peer-relay client session reaches `R`.
#[derive(Debug, Clone, PartialEq, Eq)]
enum LinkTransport {
    Direct(SocketAddr),
    Chained(RelayId),
}

impl LinkTransport {
    fn emit(&self, relay_key: NodeId, bytes: Vec<u8>) -> ClientAction {
        match self {
            LinkTransport::Direct(addr) => ClientAction::SendUdp { to: *addr, bytes },
            LinkTransport::Chained(plat) => ClientAction::SendViaPlatformRelay {
                platform_relay: plat.clone(),
                peer_relay: relay_key,
                bytes,
            },
        }
    }

    fn is_chained(&self) -> bool {
        matches!(self, LinkTransport::Chained(_))
    }

    fn direct_addr(&self) -> Option<SocketAddr> {
        match self {
            LinkTransport::Direct(addr) => Some(*addr),
            LinkTransport::Chained(_) => None,
        }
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
        wake_peer: Option<NodeId>,
    },
    ChainedHello {
        platform_relay: RelayId,
        nonce: Nonce,
        started_at: Instant,
        last_sent_at: Instant,
    },
    Auth {
        transport: LinkTransport,
        cookie: [u8; COOKIE_LEN],
        nonce: Nonce,
        started_at: Instant,
        last_sent_at: Instant,
    },
    Ready {
        transport: LinkTransport,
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
    /// Recent outbound `SEND` nonces `(nonce, dst, sent_at)` for validating `PEER_GONE`.
    pending_sends: VecDeque<(Nonce, NodeId, Instant)>,
    /// Per-peer 3s wake grace expiry (`PEER_GONE` ignored while peer is still attaching).
    wake_grace: Vec<(NodeId, Instant)>,
    /// Last `peer_relay_wake` sent per peer (local throttle).
    last_wake_sent: Vec<(NodeId, Instant)>,
    /// Pending ticket re-authentication cookie `(cookie, nonce, started_at, last_sent_at)`.
    reauth_cookie: Option<([u8; COOKIE_LEN], Nonce, Instant, Instant)>,
    /// Pending ticket re-authentication `HELLO` `(nonce, started_at, last_sent_at)`.
    reauth_hello: Option<(Nonce, Instant, Instant)>,
}

impl RelayEntry {
    fn new(candidate: ValidatedCandidate) -> Self {
        Self {
            candidate,
            state: RelayLinkState::Idle,
            pending_sends: VecDeque::new(),
            wake_grace: Vec::new(),
            last_wake_sent: Vec::new(),
            reauth_cookie: None,
            reauth_hello: None,
        }
    }

    fn is_ready(&self) -> bool {
        matches!(self.state, RelayLinkState::Ready { .. })
    }

    fn is_chained(&self) -> bool {
        matches!(&self.state, RelayLinkState::Ready { transport, .. } if transport.is_chained())
    }

    fn direct_addr(&self) -> Option<SocketAddr> {
        match &self.state {
            RelayLinkState::Ready { transport, .. } | RelayLinkState::Auth { transport, .. } => {
                transport.direct_addr()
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
        self.wake_grace
            .iter()
            .any(|(p, until)| *p == peer && now < *until)
    }

    fn set_wake(&mut self, peer: NodeId, now: Instant) {
        vec_upsert(&mut self.wake_grace, peer, now + WAKE_GRACE_WINDOW);
        vec_upsert(&mut self.last_wake_sent, peer, now);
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

impl ActivePeerRelay {
    fn new(relay_key: NodeId, relay_id: RelayId, chained: bool, now: Instant) -> Self {
        Self {
            relay_key,
            relay_id,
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

/// Pure, synchronous state machine managing peer-relay client sessions,
/// relayed probing, composite-cost path selection, and failover.
///
/// Uses compact `Vec`-backed associative tables rather than `HashMap`/`HashSet`
/// because every table is tiny (`<= 8` relays, bounded active peers/cooldowns)
/// and avoiding 10+ `hashbrown` monomorphizations keeps SDK binaries slim.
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
    unsupported_peers: Vec<NodeId>,
    relays: Vec<(NodeId, RelayEntry)>,
    /// Per-peer metrics on each peer relay: `((relay_key, peer), PathMetrics)`.
    metrics: Vec<((NodeId, NodeId), PathMetrics)>,
    /// Per-peer baseline QUIC loss tracking for currently active direct/platform paths.
    base_quic: Vec<(NodeId, NonPrPathKind, PathMetrics)>,
    /// Per-peer selected active peer relay (when a peer relay beats direct/platform).
    active: Vec<(NodeId, ActivePeerRelay)>,
    /// Dual-send fallback window per peer after a peer-relay failover (§7.4 #4).
    failover_dual_until: Vec<(NodeId, Instant)>,
    /// Whether peer previously had a verified direct path (for newly-verified direct recovery §7.3).
    had_direct: Vec<(NodeId, bool)>,
    /// Exponential cooldown per failed peer relay (`30s..600s`, capped at 64 entries).
    cooldowns: Vec<(NodeId, Cooldown)>,
    /// Single-use `tx_id` queue for outstanding relayed `PING`s.
    pending_pings: Vec<PendingRelayedPing>,
}

fn vec_get<'a, K: PartialEq, V>(v: &'a [(K, V)], k: &K) -> Option<&'a V> {
    v.iter().find(|(ek, _)| ek == k).map(|(_, ev)| ev)
}

fn vec_get_mut<'a, K: PartialEq, V>(v: &'a mut [(K, V)], k: &K) -> Option<&'a mut V> {
    v.iter_mut().find(|(ek, _)| ek == k).map(|(_, ev)| ev)
}

fn vec_upsert<K: PartialEq, V>(v: &mut Vec<(K, V)>, k: K, val: V) -> Option<V> {
    if let Some((_, existing)) = v.iter_mut().find(|(ek, _)| ek == &k) {
        return Some(std::mem::replace(existing, val));
    }
    v.push((k, val));
    None
}

fn vec_remove<K: PartialEq, V>(v: &mut Vec<(K, V)>, k: &K) -> Option<V> {
    let pos = v.iter().position(|(ek, _)| ek == k)?;
    Some(v.swap_remove(pos).1)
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
            unsupported_peers: Vec::new(),
            relays: Vec::new(),
            metrics: Vec::new(),
            base_quic: Vec::new(),
            active: Vec::new(),
            failover_dual_until: Vec::new(),
            had_direct: Vec::new(),
            cooldowns: Vec::new(),
            pending_pings: Vec::new(),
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
        !self.active.is_empty() || !self.failover_dual_until.is_empty()
    }

    /// True if any peer-relay session or peer route currently needs 250 ms polling
    /// (false at idle so `home_relay_loop` keeps its 5 s idle cadence).
    pub fn has_live_work(&self) -> bool {
        !self.active.is_empty()
            || !self.failover_dual_until.is_empty()
            || self
                .relays
                .iter()
                .any(|(_, e)| !matches!(e.state, RelayLinkState::Idle))
    }

    /// Marks a peer as non-peer-relay-capable (`peer_relay_wake` returned `unsupported`, §7.1).
    pub fn mark_peer_unsupported(&mut self, peer: NodeId) {
        if !self.unsupported_peers.contains(&peer) {
            self.unsupported_peers.push(peer);
        }
        vec_remove(&mut self.active, &peer);
    }

    /// Resets all cooldowns on a host network change (§7.4).
    pub fn on_network_change(&mut self) {
        self.cooldowns.clear();
        for (_, entry) in &mut self.relays {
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
        self.known_peers.sort_unstable_by_key(|k| *k.as_bytes());
        self.known_peers.dedup();
        self.known_platform_relays = netmap.relays.iter().map(|r| r.id.clone()).collect();
        self.relays
            .retain(|(_, entry)| entry.candidate.ticket_net == netmap.network.id);
        for (_, entry) in &mut self.relays {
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
                .filter(|p| {
                    self.known_peers
                        .binary_search_by_key(&p.as_bytes(), |k| k.as_bytes())
                        .is_ok()
                })
                .collect();
        }
        let known = &self.known_peers;
        let is_known = |p: &NodeId| {
            known
                .binary_search_by_key(&p.as_bytes(), |k| k.as_bytes())
                .is_ok()
        };
        self.active.retain(|(peer, active)| {
            is_known(peer) && self.relays.iter().any(|(k, _)| *k == active.relay_key)
        });
        self.metrics.retain(|((relay_key, peer), _)| {
            is_known(peer) && self.relays.iter().any(|(k, _)| *k == *relay_key)
        });
        self.had_direct.retain(|(peer, _)| is_known(peer));
        self.failover_dual_until.retain(|(peer, _)| is_known(peer));
        self.base_quic.retain(|(peer, _, _)| is_known(peer));
    }

    fn is_known_peer(&self, peer: &NodeId) -> bool {
        self.known_peers
            .binary_search_by_key(&peer.as_bytes(), |k| k.as_bytes())
            .is_ok()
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
        let mut next_keys: Vec<NodeId> = Vec::with_capacity(event.relays.len());
        for raw in event.relays {
            if let Some(validated) = self.validate_candidate(raw, &trusted_keys) {
                let key = validated.key;
                if !next_keys.contains(&key) {
                    next_keys.push(key);
                }
                if let Some(existing) = vec_get_mut(&mut self.relays, &key) {
                    // Reset cooldown if the server published updated UDP endpoints for R (§7.4).
                    if existing.candidate.udp != validated.udp {
                        vec_remove(&mut self.cooldowns, &key);
                    }
                    existing.candidate = validated;
                } else {
                    self.relays.push((key, RelayEntry::new(validated)));
                }
            }
        }

        // Remove peer relays dropped from the list and fail over any peer using them.
        self.relays.retain(|(k, _)| next_keys.contains(k));
        self.active
            .retain(|(_, active)| next_keys.contains(&active.relay_key));
        self.metrics
            .retain(|((relay_key, _), _)| next_keys.contains(relay_key));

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
            .filter(|p| self.is_known_peer(p))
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
        vec_get(&self.relays, &relay_key).is_some()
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
            return self
                .relays
                .iter()
                .find_map(|(key, entry)| match &entry.state {
                    RelayLinkState::DirectHello {
                        nonce: expected, ..
                    } if *expected == nonce => Some(*key),
                    _ => None,
                });
        }
        None
    }

    /// Finds the assigned peer-relay key matching a direct UDP source address.
    pub fn candidate_for_udp(&self, source: SocketAddr) -> Option<NodeId> {
        let ep = EndpointAddr::from_socket_addr(source)?;
        self.relays.iter().find_map(|(key, entry)| {
            if entry.direct_addr() == Some(source) || entry.candidate.udp.contains(&ep) {
                Some(*key)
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
        if !self.is_known_peer(&requesting_peer) || !self.has_candidate(relay_key) {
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
        let Some(entry) = vec_get_mut(&mut self.relays, &relay_key) else {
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
            let can_wake = vec_get(&entry.last_wake_sent, &peer)
                .is_none_or(|&at| now.saturating_duration_since(at) >= Duration::from_secs(15));
            if can_wake {
                entry.set_wake(peer, now);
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
                    wake_peer: Some(peer),
                };
            }
            RelayLinkState::Ready { last_used, .. } => {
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
        self.on_relay_message(
            relay_key,
            LinkTransport::Chained(platform_relay),
            bytes,
            now,
        )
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
        if !self.has_candidate(relay_key) {
            return Vec::new();
        }

        let mut actions = Vec::new();
        match msg {
            RelayMessage::Challenge(ch) => {
                // NOTE: observed_addr from a peer relay is deliberately IGNORED (§3.3 & §10.1).
                let Some(entry) = vec_get_mut(&mut self.relays, &relay_key) else {
                    return actions;
                };
                let auth_nonce = random_nonce();
                if let Some((expected, _, _)) = entry.reauth_hello {
                    if expected == ch.nonce {
                        if let RelayLinkState::Ready { transport, .. } = &entry.state {
                            if *transport == from_transport {
                                if let Some(auth_bytes) = build_auth_bytes(
                                    &self.signer,
                                    self.local,
                                    relay_key,
                                    ch.cookie,
                                    auth_nonce,
                                    &entry.candidate.ticket,
                                ) {
                                    entry.reauth_hello = None;
                                    entry.reauth_cookie = Some((ch.cookie, auth_nonce, now, now));
                                    actions.push(transport.emit(relay_key, auth_bytes));
                                }
                            }
                        }
                        return actions;
                    }
                }
                let matched_hello = match (&entry.state, &from_transport) {
                    (RelayLinkState::DirectHello { nonce, .. }, LinkTransport::Direct(_)) => {
                        *nonce == ch.nonce
                    }
                    (
                        RelayLinkState::ChainedHello {
                            platform_relay,
                            nonce,
                            ..
                        },
                        LinkTransport::Chained(from_plat),
                    ) => *nonce == ch.nonce && platform_relay == from_plat,
                    _ => false,
                };
                if matched_hello {
                    if let Some(auth_bytes) = build_auth_bytes(
                        &self.signer,
                        self.local,
                        relay_key,
                        ch.cookie,
                        auth_nonce,
                        &entry.candidate.ticket,
                    ) {
                        actions.push(from_transport.emit(relay_key, auth_bytes));
                        entry.state = RelayLinkState::Auth {
                            transport: from_transport,
                            cookie: ch.cookie,
                            nonce: auth_nonce,
                            started_at: now,
                            last_sent_at: now,
                        };
                    }
                }
            }
            RelayMessage::AuthOk(ok) => {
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
                let Some(entry) = vec_get_mut(&mut self.relays, &relay_key) else {
                    return actions;
                };
                let ticket_exp = entry.candidate.ticket_exp;
                if let Some((_, expected_nonce, _, _)) = entry.reauth_cookie {
                    if expected_nonce == ok.nonce {
                        if let RelayLinkState::Ready {
                            transport,
                            session_ticket_exp,
                            last_rx,
                            missed_keepalives,
                            ..
                        } = &mut entry.state
                        {
                            if *transport == from_transport {
                                entry.reauth_cookie = None;
                                *session_ticket_exp = ticket_exp;
                                *last_rx = now;
                                *missed_keepalives = 0;
                            }
                        }
                        return actions;
                    }
                }
                if let RelayLinkState::Auth {
                    transport, nonce, ..
                } = &entry.state
                {
                    if *nonce == ok.nonce && *transport == from_transport {
                        entry.state = RelayLinkState::Ready {
                            transport: from_transport,
                            keepalive,
                            last_rx: now,
                            last_keepalive_sent: None,
                            keepalive_nonce: None,
                            missed_keepalives: 0,
                            session_ticket_exp: ticket_exp,
                            last_used: now,
                        };
                    }
                }
            }
            RelayMessage::AuthErr(err) => {
                let fail = vec_get(&self.relays, &relay_key).is_some_and(|e| match &e.state {
                    RelayLinkState::Auth {
                        transport, nonce, ..
                    } => *nonce == err.nonce && *transport == from_transport,
                    RelayLinkState::Ready { transport, .. } => {
                        *transport == from_transport
                            && e.reauth_cookie
                                .is_some_and(|(_, nonce, _, _)| nonce == err.nonce)
                    }
                    _ => false,
                });
                if fail {
                    self.fail_relay(relay_key, now);
                }
            }
            RelayMessage::KeepaliveAck(ack) => {
                // observed_addr ignored (§3.3).
                if let Some(entry) = vec_get_mut(&mut self.relays, &relay_key) {
                    if let RelayLinkState::Ready {
                        transport,
                        last_rx,
                        keepalive_nonce,
                        missed_keepalives,
                        ..
                    } = &mut entry.state
                    {
                        if *transport == from_transport && *keepalive_nonce == Some(ack.nonce) {
                            *last_rx = now;
                            *keepalive_nonce = None;
                            *missed_keepalives = 0;
                        }
                    }
                }
            }
            RelayMessage::PeerGone(gone) => {
                let Some(entry) = vec_get_mut(&mut self.relays, &relay_key) else {
                    return actions;
                };
                if !matches!(&entry.state, RelayLinkState::Ready { transport, .. } if *transport == from_transport)
                {
                    return actions;
                }
                if !entry.matches_send_nonce(gone.nonce, gone.dst) {
                    return actions;
                }
                let established = vec_get(&self.active, &gone.dst)
                    .is_some_and(|a| a.relay_key == relay_key && a.established);
                if !established && entry.in_wake_grace(gone.dst, now) {
                    return actions;
                }
                if vec_get(&self.active, &gone.dst).is_some_and(|a| a.relay_key == relay_key) {
                    vec_remove(&mut self.active, &gone.dst);
                    vec_upsert(
                        &mut self.failover_dual_until,
                        gone.dst,
                        now + FAILOVER_DUAL_SEND,
                    );
                    self.penalize_relay(relay_key, now);
                }
            }
            RelayMessage::Recv(recv) => {
                if recv.src == self.local || !self.is_known_peer(&recv.src) {
                    return actions;
                }
                let Some(&inner_first) = recv.payload.first() else {
                    return actions;
                };
                // Strict loop prevention: nested relay frames 0x20..0x2F inside RECV MUST drop (§6.2).
                if (0x20..=0x2f).contains(&inner_first) {
                    return actions;
                }
                if let Some(entry) = vec_get_mut(&mut self.relays, &relay_key) {
                    if let RelayLinkState::Ready {
                        transport,
                        last_rx,
                        last_used,
                        ..
                    } = &mut entry.state
                    {
                        if *transport != from_transport {
                            return actions;
                        }
                        *last_rx = now;
                        *last_used = now;
                    } else {
                        return actions;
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
                        let hint = vec_get(&self.relays, &relay_key)
                            .and_then(|e| e.candidate.udp.first().copied())
                            .unwrap_or_else(EndpointAddr::unspecified);
                        actions.push(ClientAction::DeliverCallme {
                            from: recv.src,
                            source_hint: hint,
                            payload: recv.payload,
                        });
                    }
                    0x40..=0xff => {
                        if let Some(active) = vec_get_mut(&mut self.active, &recv.src) {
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

    /// Handles a validated platform relay `PEER_GONE(dst)` indicating chained peer relay `dst`
    /// is not connected to `platform_relay`.
    pub fn on_platform_peer_gone(&mut self, platform_relay: &RelayId, dst: NodeId, now: Instant) {
        let should_fail = vec_get(&self.relays, &dst).is_some_and(|e| match &e.state {
            RelayLinkState::ChainedHello {
                platform_relay: p, ..
            } => p == platform_relay,
            RelayLinkState::Auth {
                transport: LinkTransport::Chained(p),
                ..
            }
            | RelayLinkState::Ready {
                transport: LinkTransport::Chained(p),
                ..
            } => p == platform_relay,
            _ => false,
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
        let relay_key = vec_get(&self.active, &peer_id)?.relay_key;
        if datagram.len() > MAX_PEER_RELAY_PAYLOAD {
            if let Some(active) = vec_get_mut(&mut self.active, &peer_id) {
                active.oversized_drop_until = Some(now + Duration::from_secs(3));
            }
            return None;
        }
        let action = self.encode_peer_relay_send(relay_key, peer_id, datagram, now)?;
        if let Some(active) = vec_get_mut(&mut self.active, &peer_id) {
            if active.tx_without_rx_since.is_none() {
                active.tx_without_rx_since = Some(now);
            }
        }
        let dual_fallback =
            vec_get(&self.failover_dual_until, &peer_id).is_some_and(|&until| now < until);
        Some((action, dual_fallback))
    }

    /// True when `peer` is currently routed through a peer relay (so QUIC must cap MTU to 1280).
    pub fn active_path_info(&self, peer: PeerKey) -> Option<PathInfo> {
        let peer_id = NodeId::from_bytes(peer);
        let active = vec_get(&self.active, &peer_id)?;
        let kind = if active.chained {
            PathKind::PeerRelayChained(active.relay_id.clone())
        } else {
            PathKind::PeerRelay(active.relay_id.clone())
        };
        let rtt_ms = vec_get(&self.metrics, &(active.relay_key, peer_id))
            .and_then(|m| m.srtt_ms)
            .map(|ms| ms.round() as u32);
        Some(PathInfo { kind, rtt_ms })
    }

    /// True when `peer` is currently inside a 2s failover dual-send window (§7.4 #4).
    pub fn in_failover_dual_send(&self, peer: PeerKey, now: Instant) -> bool {
        let peer_id = NodeId::from_bytes(peer);
        vec_get(&self.failover_dual_until, &peer_id).is_some_and(|&until| now < until)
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
        let mut timed_out = Vec::new();
        self.pending_pings.retain(|p| {
            if now.saturating_duration_since(p.sent_at) >= Duration::from_secs(3) {
                timed_out.push((p.relay_key, p.peer));
                false
            } else {
                true
            }
        });
        for (relay_key, peer) in timed_out {
            if let Some(m) = vec_get_mut(&mut self.metrics, &(relay_key, peer)) {
                m.record_probe_timeout();
            }
        }
        self.failover_dual_until.retain(|(_, until)| now < *until);

        // 1. Advance relay session handshakes, keepalives, re-auth, and idle expiry.
        let mut failed_relays = Vec::new();
        let active_keys: Vec<NodeId> = self.active.iter().map(|(_, a)| a.relay_key).collect();
        for (relay_key, entry) in &mut self.relays {
            let relay_key = *relay_key;
            entry.wake_grace.retain(|(_, until)| now < *until);
            match &mut entry.state {
                RelayLinkState::Idle => {}
                RelayLinkState::DirectHello {
                    nonce,
                    started_at,
                    last_sent_at,
                    wake_sent,
                    wake_peer,
                } => {
                    let elapsed = now.saturating_duration_since(*started_at);
                    if !*wake_sent && elapsed >= DIRECT_PUNCH_DELAY {
                        let target_peer = active_peers
                            .iter()
                            .map(|p| p.peer)
                            .find(|&p| entry.candidate.allows_peer(p))
                            .or_else(|| wake_peer.filter(|&p| entry.candidate.allows_peer(p)));
                        if let Some(target_peer) = target_peer {
                            *wake_sent = true;
                            let n = *nonce;
                            entry.set_wake(target_peer, now);
                            actions.push(ClientAction::ControlWake {
                                relay: relay_key,
                                peer: target_peer,
                                nonce: n,
                            });
                            continue;
                        }
                    }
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
                RelayLinkState::Auth {
                    transport,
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
                            actions.push(transport.emit(relay_key, auth_bytes));
                        }
                    }
                }
                RelayLinkState::Ready {
                    transport,
                    keepalive,
                    last_rx,
                    last_keepalive_sent,
                    keepalive_nonce,
                    missed_keepalives,
                    session_ticket_exp,
                    last_used,
                } => {
                    let in_use = active_keys.contains(&relay_key);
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
                            actions.push(transport.emit(relay_key, bytes));
                        }
                    }
                    // Drive ticket re-authentication with retry and 3s timeout recovery.
                    if let Some((nonce, started_at, last_sent_at)) = entry.reauth_hello {
                        if now.saturating_duration_since(started_at) >= Duration::from_secs(3) {
                            entry.reauth_hello = None;
                        } else if now.saturating_duration_since(last_sent_at) >= HANDSHAKE_RETRY {
                            entry.reauth_hello = Some((nonce, started_at, now));
                            actions
                                .push(transport.emit(relay_key, encode_hello(nonce, self.local)));
                        }
                    } else if let Some((cookie, nonce, started_at, last_sent_at)) =
                        entry.reauth_cookie
                    {
                        if now.saturating_duration_since(started_at) >= Duration::from_secs(3) {
                            entry.reauth_cookie = None;
                        } else if now.saturating_duration_since(last_sent_at) >= HANDSHAKE_RETRY {
                            entry.reauth_cookie = Some((cookie, nonce, started_at, now));
                            if let Some(auth_bytes) = build_auth_bytes(
                                &self.signer,
                                self.local,
                                relay_key,
                                cookie,
                                nonce,
                                &entry.candidate.ticket,
                            ) {
                                actions.push(transport.emit(relay_key, auth_bytes));
                            }
                        }
                    }
                    if session_ticket_exp.saturating_sub(unix_now) < TICKET_REAUTH_MARGIN_SECS
                        && entry.candidate.ticket_exp > *session_ticket_exp
                        && entry.reauth_hello.is_none()
                        && entry.reauth_cookie.is_none()
                    {
                        let nonce = random_nonce();
                        entry.reauth_hello = Some((nonce, now, now));
                        actions.push(transport.emit(relay_key, encode_hello(nonce, self.local)));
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
                vec_remove(&mut self.active, &peer);
                continue;
            }
            let prev_direct =
                vec_upsert(&mut self.had_direct, peer, input.direct_ready).unwrap_or(false);
            let direct_newly_verified = input.direct_ready && !prev_direct;

            if let Some(active) = vec_get_mut(&mut self.active, &peer) {
                let relay_key = active.relay_key;
                let srtt = vec_get(&self.metrics, &(relay_key, peer)).and_then(|m| m.srtt_ms);
                let limit = stall_window(srtt);
                let mut stalled = active
                    .tx_without_rx_since
                    .is_some_and(|since| now.saturating_duration_since(since) >= limit);
                if let Some(q) = input.quic {
                    let mtu_stepping_down =
                        active.oversized_drop_until.is_some_and(|until| now < until);
                    let m = metrics_entry(&mut self.metrics, (relay_key, peer));
                    if mtu_stepping_down {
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
                    vec_remove(&mut self.active, &peer);
                    vec_upsert(
                        &mut self.failover_dual_until,
                        peer,
                        now + FAILOVER_DUAL_SEND,
                    );
                    self.penalize_relay(relay_key, now);
                }
            }

            let eligible_relays: Vec<NodeId> = self
                .relays
                .iter()
                .filter(|(k, e)| {
                    e.candidate.allows_peer(peer) && !self.is_in_cooldown(*k, now) && *k != peer
                })
                .map(|(k, _)| *k)
                .collect();

            // Track QUIC packet loss on the active direct or platform-relay path (§7.2)
            // when not currently routed through a peer relay.
            let mut eff_input = input.clone();
            if vec_get(&self.active, &peer).is_some() {
                self.base_quic.retain(|(p, _, _)| *p != peer);
            } else {
                let cur_kind = if input.direct_ready {
                    Some(NonPrPathKind::Direct)
                } else if input.platform_ready {
                    Some(NonPrPathKind::Platform)
                } else {
                    None
                };
                match (cur_kind, input.quic) {
                    (Some(kind), Some(q)) => {
                        let m = if let Some((_, prev_kind, m)) =
                            self.base_quic.iter_mut().find(|(p, _, _)| *p == peer)
                        {
                            if *prev_kind != kind {
                                *prev_kind = kind;
                                *m = PathMetrics::default();
                            }
                            m
                        } else {
                            self.base_quic.push((peer, kind, PathMetrics::default()));
                            &mut self.base_quic.last_mut().expect("pushed").2
                        };
                        m.update_from_quic(q);
                        if m.quic_baseline.is_some() && m.loss_pct > 0.0 {
                            match kind {
                                NonPrPathKind::Direct if eff_input.direct_loss_pct.is_none() => {
                                    eff_input.direct_loss_pct = Some(m.loss_pct);
                                }
                                NonPrPathKind::Platform
                                    if eff_input.platform_loss_pct.is_none() =>
                                {
                                    eff_input.platform_loss_pct = Some(m.loss_pct);
                                }
                                _ => {}
                            }
                        }
                    }
                    (None, _) => {
                        self.base_quic.retain(|(p, _, _)| *p != peer);
                    }
                    _ => {}
                }
            }

            let active_degraded = eff_input
                .direct_loss_pct
                .is_some_and(|l| l >= DEGRADED_LOSS_PCT)
                || eff_input
                    .platform_loss_pct
                    .is_some_and(|l| l >= DEGRADED_LOSS_PCT)
                || eff_input.platform_rtt_ms.is_some_and(|r| r >= 150.0);
            if (!eff_input.direct_ready || active_degraded) && !eligible_relays.is_empty() {
                for &r in &eligible_relays {
                    let need_activate = vec_get(&self.relays, &r)
                        .is_some_and(|e| matches!(e.state, RelayLinkState::Idle));
                    if need_activate {
                        actions.extend(self.activate_relay(r, peer, true, now));
                    }
                }
            }

            for &r in &eligible_relays {
                let Some(entry) = vec_get(&self.relays, &r) else {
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
                let due = vec_get(&self.metrics, &(r, peer))
                    .and_then(|m| m.last_probe_sent)
                    .is_none_or(|at| now.saturating_duration_since(at) >= interval);
                if due {
                    if let Some(action) = self.send_relayed_ping(r, peer, now) {
                        actions.push(action);
                    }
                }
            }

            self.evaluate_selection(
                peer,
                &eff_input,
                &eligible_relays,
                direct_newly_verified,
                now,
            );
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
        let direct_cost = if input.direct_ready {
            let srtt = input.direct_rtt_ms.unwrap_or(5.0);
            let loss = input.direct_loss_pct.unwrap_or(0.0);
            Some((composite_cost_ms(srtt, loss, BIAS_DIRECT_MS), loss))
        } else {
            None
        };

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

        if direct_newly_verified {
            if let (Some((d_cost, d_loss)), Some(active)) =
                (direct_cost, vec_get(&self.active, &peer))
            {
                let a_m = vec_get(&self.metrics, &(active.relay_key, peer));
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
                    vec_remove(&mut self.active, &peer);
                    return;
                }
            }
        }

        let mut best_pr: Option<(NodeId, RelayId, bool, f64, f64, bool)> = None;
        for &r in eligible_relays {
            let Some(entry) = vec_get(&self.relays, &r) else {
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
            let m = vec_get(&self.metrics, &(r, peer));
            let confirmed = m.is_some_and(PathMetrics::is_confirmed);
            let loss = m.map(|m| m.loss_pct).unwrap_or(0.0);
            let srtt = m.and_then(|m| m.srtt_ms);
            let cost = srtt.map(|s| composite_cost_ms(s, loss, bias));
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

        if let Some(active) = vec_get(&self.active, &peer).cloned() {
            let hold_active = now.saturating_duration_since(active.selected_at) < PEER_RELAY_HOLD;
            let active_m = vec_get(&self.metrics, &(active.relay_key, peer));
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

            for candidate in [direct_cost, platform_cost].into_iter().flatten() {
                let (c_cost, c_loss) = candidate;
                let c_healthy = c_loss < DEGRADED_LOSS_PCT;
                if (active_degraded && c_healthy)
                    || (!hold_active && c_healthy && beats_with_hysteresis(c_cost, active_cost))
                {
                    vec_remove(&mut self.active, &peer);
                    return;
                }
            }
            if let Some((r, id, chained, r_cost, r_loss, confirmed)) = best_pr {
                if r != active.relay_key {
                    let r_healthy = r_loss < DEGRADED_LOSS_PCT;
                    if (active_degraded && r_healthy)
                        || (!hold_active
                            && confirmed
                            && r_healthy
                            && beats_with_hysteresis(r_cost, active_cost))
                    {
                        vec_upsert(
                            &mut self.active,
                            peer,
                            ActivePeerRelay::new(r, id, chained, now),
                        );
                    }
                }
            }
            return;
        }

        let Some((r, id, chained, r_cost, r_loss, confirmed)) = best_pr else {
            return;
        };
        let r_healthy = r_loss < DEGRADED_LOSS_PCT;

        if !input.direct_ready && !input.platform_ready {
            vec_upsert(
                &mut self.active,
                peer,
                ActivePeerRelay::new(r, id, chained, now),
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
            vec_upsert(
                &mut self.active,
                peer,
                ActivePeerRelay::new(r, id, chained, now),
            );
        }
    }

    fn send_relayed_ping(
        &mut self,
        relay_key: NodeId,
        peer: NodeId,
        now: Instant,
    ) -> Option<ClientAction> {
        let entry = vec_get(&self.relays, &relay_key)?;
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
            if let Some((pos, _)) = self
                .pending_pings
                .iter()
                .enumerate()
                .min_by_key(|(_, p)| p.sent_at)
            {
                self.pending_pings.swap_remove(pos);
            }
        }
        self.pending_pings.push(PendingRelayedPing {
            tx_id,
            relay_key,
            peer,
            sent_at: now,
        });
        metrics_entry(&mut self.metrics, (relay_key, peer)).last_probe_sent = Some(now);
        Some(action)
    }

    fn handle_relayed_ping(&self, src: NodeId, bytes: &[u8]) -> Option<Vec<u8>> {
        let ping = Ping::decode(bytes).ok()?;
        if ping.from != src || ping.to != self.local {
            return None;
        }
        if unix_secs().abs_diff(ping.ts) > PING_MAX_SKEW_SECS {
            return None;
        }
        if UnparsedPublicKey::new(&signature::ED25519, ping.from.as_bytes())
            .verify(&ping.signing_bytes(), &ping.sig)
            .is_err()
        {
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
        if now.saturating_duration_since(pending.sent_at) > Duration::from_secs(PING_MAX_SKEW_SECS)
        {
            self.pending_pings.swap_remove(pos);
            return;
        }
        if UnparsedPublicKey::new(&signature::ED25519, pong.from.as_bytes())
            .verify(&pong.signing_bytes(), &pong.sig)
            .is_err()
        {
            return;
        }
        self.pending_pings.swap_remove(pos);
        let rtt_ms = now.saturating_duration_since(pending.sent_at).as_secs_f64() * 1000.0;
        metrics_entry(&mut self.metrics, (relay_key, src)).record_probe_rtt(rtt_ms);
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
        let entry = vec_get_mut(&mut self.relays, &relay_key)?;
        let action = match &mut entry.state {
            RelayLinkState::Ready {
                transport,
                last_used,
                ..
            } => {
                *last_used = now;
                transport.emit(relay_key, bytes)
            }
            _ => return None,
        };
        entry.record_send_nonce(nonce, dst, now);
        Some(action)
    }

    fn fail_relay(&mut self, relay_key: NodeId, now: Instant) {
        if let Some(entry) = vec_get_mut(&mut self.relays, &relay_key) {
            entry.state = RelayLinkState::Idle;
            entry.reauth_cookie = None;
            entry.reauth_hello = None;
        }
        let affected: Vec<NodeId> = self
            .active
            .iter()
            .filter(|(_, a)| a.relay_key == relay_key)
            .map(|(p, _)| *p)
            .collect();
        for peer in affected {
            vec_remove(&mut self.active, &peer);
            vec_upsert(
                &mut self.failover_dual_until,
                peer,
                now + FAILOVER_DUAL_SEND,
            );
        }
        self.penalize_relay(relay_key, now);
    }

    fn penalize_relay(&mut self, relay_key: NodeId, now: Instant) {
        if vec_get(&self.cooldowns, &relay_key).is_none()
            && self.cooldowns.len() >= MAX_COOLDOWN_ENTRIES
        {
            if let Some((pos, _)) = self
                .cooldowns
                .iter()
                .enumerate()
                .min_by_key(|(_, (_, c))| c.until)
            {
                self.cooldowns.swap_remove(pos);
            }
        }
        let dur = vec_get(&self.cooldowns, &relay_key)
            .map(|prev| prev.next_duration)
            .unwrap_or(COOLDOWN_INITIAL);
        let next = (dur * 2).min(COOLDOWN_MAX);
        vec_upsert(
            &mut self.cooldowns,
            relay_key,
            Cooldown {
                until: now + dur,
                next_duration: next,
            },
        );
    }

    fn is_in_cooldown(&self, relay_key: NodeId, now: Instant) -> bool {
        vec_get(&self.cooldowns, &relay_key).is_some_and(|c| now < c.until)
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
        .unwrap_or_default()
        .as_secs()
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

        vec_get_mut(&mut mgr.relays, &nid(&relay)).unwrap().state = RelayLinkState::Ready {
            transport: LinkTransport::Direct(addr),
            keepalive: Duration::from_secs(10),
            last_rx: t0,
            last_keepalive_sent: None,
            keepalive_nonce: None,
            missed_keepalives: 0,
            session_ticket_exp: unix_secs() + 1800,
            last_used: t0,
        };
        vec_upsert(
            &mut mgr.active,
            nid(&peer),
            ActivePeerRelay::new(nid(&relay), peer_relay_id(nid(&relay)), false, t0),
        );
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
        assert!(vec_get(&mgr.active, &nid(&peer)).is_some());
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
        assert!(vec_get(&mgr.active, &nid(&peer)).is_none());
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
            vec_get_mut(&mut mgr.relays, &nid(&relay)).unwrap().state = RelayLinkState::Ready {
                transport: LinkTransport::Direct(addr),
                keepalive: Duration::from_secs(10),
                last_rx: t0,
                last_keepalive_sent: None,
                keepalive_nonce: None,
                missed_keepalives: 0,
                session_ticket_exp: unix_secs() + 1800,
                last_used: t0,
            };
        }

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

        let m = vec_get(&mgr_a.metrics, &(nid(&relay), nid(&node_b))).expect("metrics recorded");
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
        mgr_a.tick(t0 + Duration::from_secs(10), &inputs, &[]);
        let active = mgr_a
            .active_path_info(*nid(&node_b).as_bytes())
            .expect("peer relay must be selected over 120ms platform relay");
        assert_eq!(active.kind, PathKind::PeerRelay(peer_relay_id(nid(&relay))));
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
        vec_get_mut(&mut mgr.relays, &nid(&relay)).unwrap().state = RelayLinkState::Ready {
            transport: LinkTransport::Direct(addr),
            keepalive: Duration::from_secs(30),
            last_rx: t0,
            last_keepalive_sent: None,
            keepalive_nonce: None,
            missed_keepalives: 0,
            session_ticket_exp: now_unix + 300,
            last_used: t0,
        };

        // Initial re-auth HELLO emitted.
        let a0 = mgr.tick(t0, &[], &[]);
        assert_eq!(a0.len(), 1);
        let first_nonce = vec_get(&mgr.relays, &nid(&relay))
            .unwrap()
            .reauth_hello
            .expect("reauth_hello set")
            .0;

        // Dropped HELLO must be retried after HANDSHAKE_RETRY (250 ms).
        let a1 = mgr.tick(t0 + Duration::from_millis(300), &[], &[]);
        assert_eq!(a1.len(), 1, "reauth HELLO must retry on packet loss");

        // After 3s timeout, stale reauth_hello is cleared and a fresh HELLO starts.
        let a2 = mgr.tick(t0 + Duration::from_secs(4), &[], &[]);
        assert_eq!(a2.len(), 1, "timed-out reauth must start a fresh HELLO");
        let second_nonce = vec_get(&mgr.relays, &nid(&relay))
            .unwrap()
            .reauth_hello
            .expect("fresh reauth_hello set")
            .0;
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
        assert!(vec_get(&mgr.relays, &nid(&relay))
            .unwrap()
            .reauth_cookie
            .is_some());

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
        assert!(vec_get(&mgr.relays, &nid(&relay))
            .unwrap()
            .reauth_cookie
            .is_none());
        assert!(vec_get(&mgr.relays, &nid(&relay))
            .unwrap()
            .reauth_hello
            .is_some());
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
            platform_ready: false,
            platform_tcp: false,
            platform_rtt_ms: None,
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
        assert!(matches!(
            vec_get(&mgr.relays, &nid(&relay)).unwrap().state,
            RelayLinkState::Idle
        ));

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
            vec_get(&mgr.relays, &nid(&relay)).unwrap().state,
            RelayLinkState::DirectHello { .. }
        ));

        // Once the peer relay is Ready and measured clean, degraded direct switches to peer relay.
        vec_get_mut(&mut mgr.relays, &nid(&relay)).unwrap().state = RelayLinkState::Ready {
            transport: LinkTransport::Direct(addr),
            keepalive: Duration::from_secs(10),
            last_rx: t0 + Duration::from_secs(2),
            last_keepalive_sent: None,
            keepalive_nonce: None,
            missed_keepalives: 0,
            session_ticket_exp: unix_secs() + 1800,
            last_used: t0 + Duration::from_secs(2),
        };
        let m = metrics_entry(&mut mgr.metrics, (nid(&relay), nid(&peer_b)));
        m.record_probe_rtt(20.0);
        m.record_probe_rtt(20.0);
        m.record_probe_rtt(20.0);
        mgr.tick(t0 + Duration::from_secs(2), &lossy_in, &[]);
        assert!(
            mgr.active_path_info(*nid(&peer_b).as_bytes()).is_some(),
            "clean peer relay must take over from >=20% loss direct path"
        );
    }
}
