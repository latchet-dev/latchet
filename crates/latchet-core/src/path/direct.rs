//! The direct path state machine: candidate probing, verification and selection.
//!
//! The path layer owns the one UDP socket and decides which datagrams are path
//! control messages; this module holds the state that turns those messages into
//! a selected path per peer. It never performs I/O: every datagram it wants to
//! send is returned to the caller as an Outbound value. That keeps the whole
//! handshake drivable by a deterministic loopback link in tests and by the real
//! socket in the runtime, with the same code.
//!
//! Per peer the state machine keeps a candidate list (from the network map and
//! from CALLME messages), a per-candidate status and smoothed RTT, and the
//! currently selected direct path. A candidate becomes verified when a matching
//! PONG arrives; only verified candidates that also received traffic recently
//! are selectable. A selected path that goes silent falls back to the relay
//! while probing continues, which is what makes a connection survive a NAT
//! rebinding or a temporary outage.
//!
//! All decisions use the monotonic Instant passed in by the caller so that time
//! is explicit and testable. The only wall clock read is the UNIX timestamp
//! that PING and CALLME messages carry on the wire.
//!
//! Wire formats, validation order and the normative intervals are defined in
//! the path layer specification; this module implements exactly that ordering
//! so that a message from an unknown or unauthenticated source is dropped
//! before any signature work happens.

use std::cmp::Reverse;
use std::collections::{BTreeSet, BinaryHeap, HashMap, HashSet, VecDeque};
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

use latchet_proto::identity::NodeId;
use latchet_proto::ip::{source_prefix, EndpointAddr};
use latchet_proto::limits::MAX_PATH_CANDIDATES;
use latchet_proto::netmap::{Endpoint, EndpointKind, FallbackReason, Netmap, PathKind, RelayId};
use latchet_proto::path::{classify, Callme, Candidate, DatagramClass, Ping, Pong, TX_ID_LEN};
use ring::signature::{Ed25519KeyPair, UnparsedPublicKey, ED25519};
use tracing::debug;

use super::choice::{Answers, Rtts};

/// Largest number of candidate addresses tracked for one node.
///
/// The protocol bounds this for our own published set and for a peer's set in
/// the network map; the same bound is enforced for candidates learned from
/// CALLME messages.
pub const MAX_CANDIDATES: usize = MAX_PATH_CANDIDATES;

/// How often a candidate is probed while the peer has an active connection.
pub const PROBE_INTERVAL: Duration = Duration::from_secs(5);

/// How long a freshly opened connection counts as carrying a flow in the
/// economy mode, before the first stream had a chance to open.
pub const FLOW_GRACE: Duration = Duration::from_secs(5);

/// How long a selected direct path may stay silent before the relay is used.
pub const DIRECT_DEAD_AFTER: Duration = Duration::from_secs(6);

/// How long QUIC traffic may keep leaving on a selected direct path without
/// any QUIC datagram arriving on it before the path is treated as stalled.
///
/// Small PING/PONG probes can keep answering across an MTU black hole or a
/// one-way NAT mapping where larger QUIC packets or unverified reverse flows
/// are dropped; waiting only on PONG liveness would pin the peer to the
/// broken path forever.
pub const DIRECT_QUIC_BLACKHOLE_AFTER: Duration = Duration::from_secs(3);

/// How long a candidate that answered PING/PONG while dropping QUIC traffic is
/// skipped by path selection. Cleared early on a network change or if a QUIC
/// datagram actually arrives from that candidate.
pub const DIRECT_BLACKHOLE_COOLDOWN: Duration = Duration::from_secs(30);

/// Shortest gap between two reads of a peer's authenticated QUIC progress.
///
/// Direct QUIC traffic only counts as liveness once the QUIC engine has
/// decrypted something from the peer, and the engine runs on its own tasks,
/// so the path layer compares its counters over windows. A window must be
/// longer than the engine's processing lag, and short enough that a few
/// windows fit in [`DIRECT_QUIC_BLACKHOLE_AFTER`].
pub const AUTH_SAMPLE_INTERVAL: Duration = Duration::from_millis(250);

/// Largest accepted difference between a message timestamp and the local clock.
pub const TIMESTAMP_WINDOW_SECS: u64 = 60;

/// How long a PING may be answered by its PONG, in seconds.
pub const PONG_WINDOW_SECS: u64 = 60;

/// Answered PINGs remembered to refuse replays. A PING over either limit gets
/// no answer, so both leave room for honest peers: one that probes all of
/// [`MAX_CANDIDATES`] addresses every [`PROBE_INTERVAL`] fills about 200
/// entries, twice that when its clock is a minute ahead.
const PING_REPLAY_GLOBAL: usize = 16_384;
const PING_REPLAY_PER_PEER: usize = 512;

/// A competing direct path must be faster than this percentage of the current
/// one before it is selected. This is the anti-flapping hysteresis.
pub const SWITCH_HYSTERESIS_PERCENT: u64 = 80;

/// CALLME cadence while a connection has just been established or has just
/// fallen back to the relay.
pub const CALLME_FAST_INTERVAL: Duration = Duration::from_secs(5);

/// How long the fast CALLME cadence lasts after probing starts or restarts.
pub const CALLME_FAST_PERIOD: Duration = Duration::from_secs(60);

/// CALLME cadence after the fast period, while the connection is idle.
pub const CALLME_SLOW_INTERVAL: Duration = Duration::from_secs(30);

/// A CALLME only re-probes candidates whose last probe is older than this.
pub const CALLME_REPROBE_AFTER: Duration = Duration::from_secs(1);

/// How long after a network change small packets to a peer also travel
/// through the relay.
///
/// Right after a change neither the old direct path nor a new one is known to
/// work, and the relay session may be re-authenticating. Sending small packets
/// both ways for this long means whichever path works first carries them; QUIC
/// discards the duplicate by packet number.
pub const DUAL_SEND_WINDOW: Duration = Duration::from_secs(2);

/// How long a selected direct path may stay silent once there is a reason to
/// doubt it (a network change, or the peer reaching us from somewhere new).
///
/// The doubt comes with a PING on that path, so a working path answers well
/// inside this window; one that does not is abandoned without waiting for the
/// full dead-path window.
pub const SUSPECT_WINDOW: Duration = Duration::from_secs(1);

/// Probes in a row without an answer after which a path that carries traffic
/// counts as dead. Less is common where a fifth of the packets gets lost.
const PROBES_BEFORE_DEAD: u8 = 3;

/// A path left for that reason that answers within this time was not dead, but
/// the peer or the way takes seconds to answer.
const HASTY_WINDOW: Duration = Duration::from_secs(10);

/// How long only the full dead-path window then ends a path of that peer, so it
/// does not go back and forth.
const PATIENCE: Duration = Duration::from_secs(600);

/// How long after the last QUIC packet the peer still counts as using a way.
const ARRIVAL_WINDOW: Duration = Duration::from_secs(1);

/// Probes to one address that may be answered. Until one is, both nodes answer
/// each probe with another one, so several are on a long way at a time.
const MAX_PENDING_PER_ADDRESS: usize = 8;

/// Consecutive unanswered probes before a candidate is backed off.
const PROBE_FAILURES_BEFORE_BACKOFF: u32 = 4;

/// First probe backoff; it doubles for every further failure.
const PROBE_BACKOFF_BASE: Duration = Duration::from_secs(5);

/// Largest probe backoff. A CALLME from the peer still probes immediately.
const PROBE_BACKOFF_MAX: Duration = Duration::from_secs(30);

/// Number of doublings before the backoff is capped.
const PROBE_BACKOFF_STEPS: u32 = 3;

/// Inbound path messages accepted per source address, per second.
const INBOUND_PER_SOURCE_RATE: f64 = 100.0;
/// Burst of the per source address bucket.
const INBOUND_PER_SOURCE_BURST: f64 = 200.0;
/// Largest number of source addresses whose bucket is remembered.
///
/// A per-source limiter that can grow without bound is itself a resource an
/// attacker controls, so the table has a fixed capacity and forgets the oldest
/// source when it is full. A forgotten source starts again at full burst, which
/// only ever lets one source send more, never fewer.
const MAX_RATE_SOURCES: usize = 256;
/// PING answers sent to one peer, per second.
const PING_REPLY_RATE: f64 = 50.0;
/// Burst of the PING answer bucket.
const PING_REPLY_BURST: f64 = 50.0;
/// PONGs accepted per peer and candidate address, per second.
const PONG_ACCEPT_RATE: f64 = 10.0;
/// Burst of the PONG acceptance bucket.
const PONG_ACCEPT_BURST: f64 = 20.0;
/// CALLMEs accepted per peer, per second.
const CALLME_ACCEPT_RATE: f64 = 1.0;
/// Burst of the CALLME acceptance bucket.
const CALLME_ACCEPT_BURST: f64 = 2.0;
/// Outbound PINGs per peer and candidate address, per second.
const PING_OUT_RATE: f64 = 1.0;
/// Burst of the per candidate outbound PING bucket.
const PING_OUT_BURST: f64 = 2.0;
/// Outbound PINGs to all peers, per second.
const PING_OUT_GLOBAL_RATE: f64 = 20.0;
/// Burst of the global outbound PING bucket.
const PING_OUT_GLOBAL_BURST: f64 = 40.0;
/// Outbound CALLMEs to one peer: one every five seconds.
const CALLME_OUT_RATE: f64 = 0.2;
/// Burst of the outbound CALLME bucket.
const CALLME_OUT_BURST: f64 = 2.0;

/// How many reflexive addresses learned from PONGs are remembered.
///
/// Reflexive addresses are the fastest to go stale when a NAT rebinds, so only
/// a small, recent set is kept instead of letting old observations crowd out
/// the addresses the path layer reports.
const MAX_LEARNED_REFLEXIVE: usize = 8;

/// How long an address no peer reports any more keeps its place.
const LEARNED_REFLEXIVE_AGE: Duration = Duration::from_secs(60);

/// Where an outbound path control message must be sent.
///
/// The path layer turns these into socket writes. A path message never carries
/// application data, so this type stays small and cloneable.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Outbound {
    /// Send straight to one UDP address (a PING, or the answer to a direct PING).
    Direct {
        /// Destination address.
        to: EndpointAddr,
        /// Encoded path message.
        datagram: Vec<u8>,
    },
    /// Send through the relay session for one peer (a CALLME, or the answer to
    /// a relayed PING).
    Relay {
        /// Destination node.
        to: NodeId,
        /// Encoded path message.
        datagram: Vec<u8>,
    },
}

/// How an outbound QUIC datagram should leave for one peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DatagramTarget {
    /// Send straight to the peer's verified address.
    Direct(EndpointAddr),
    /// Send through the named relay; the path layer picks UDP or its TCP
    /// fallback for that relay.
    Relay(RelayId),
}

/// Counters for diagnostics and tests.
///
/// They are cumulative for the lifetime of the state machine and deliberately
/// count drops by reason instead of logging payloads: a path message must never
/// end up in a log.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct Stats {
    /// PINGs sent.
    pub pings_sent: u64,
    /// PONGs sent in answer to a PING.
    pub pongs_sent: u64,
    /// PONGs accepted, which verified a candidate.
    pub pongs_accepted: u64,
    /// CALLMEs sent.
    pub callmes_sent: u64,
    /// CALLMEs accepted.
    pub callmes_accepted: u64,
    /// Direct QUIC datagrams attributed to a verified address.
    pub direct_packets: u64,
    /// Candidate addresses learned from the source of a valid PING.
    pub learned_candidates: u64,
    /// Messages dropped because their framing was invalid.
    pub dropped_framing: u64,
    /// Messages dropped by a rate limit.
    pub dropped_rate_limited: u64,
    /// Messages dropped because the sender is not in the network map.
    pub dropped_not_in_map: u64,
    /// Messages dropped because they were not addressed to this node.
    pub dropped_not_for_us: u64,
    /// Messages dropped because their timestamp was outside the window.
    pub dropped_stale_timestamp: u64,
    /// Messages dropped because their signature did not verify.
    pub dropped_bad_signature: u64,
    /// Messages dropped for any other reason (unknown transaction, unexpected
    /// path, and so on).
    pub dropped_unexpected: u64,
    /// PINGs dropped because the transaction was already answered or the replay quota was full.
    pub dropped_replayed_ping: u64,
    /// PONG observations dropped because no relay had observed this node from
    /// an address of the same family.
    pub dropped_unconfirmed_reflexive: u64,
    /// Peers the periodic step visited, summed over every step.
    pub tick_visits: u64,
}

/// Fixed rate for one token bucket with continuous refill.
#[derive(Debug, Clone, Copy)]
struct Bucket {
    capacity: f64,
    refill_per_sec: f64,
    tokens: f64,
    last: Instant,
}

impl Bucket {
    fn new(capacity: f64, refill_per_sec: f64, now: Instant) -> Self {
        Self {
            capacity,
            refill_per_sec,
            tokens: capacity,
            last: now,
        }
    }

    /// Takes one token even when the bucket is empty.
    ///
    /// Only a probe that answers a message the peer just sent uses this: the
    /// peer's own inbound limits and the global outbound bucket already bound
    /// how many such answers can leave, and a lost first probe would otherwise
    /// delay verification by a whole refill interval.
    fn take_reactive(&mut self, now: Instant) {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        if elapsed > 0.0 {
            self.tokens = (self.tokens + elapsed * self.refill_per_sec).min(self.capacity);
            self.last = now;
        }
        self.tokens = (self.tokens - 1.0).max(0.0);
    }

    /// Puts one token back.
    fn refund(&mut self) {
        self.tokens = (self.tokens + 1.0).min(self.capacity);
    }

    /// Takes one token if one is available.
    fn allow(&mut self, now: Instant) -> bool {
        let elapsed = now.saturating_duration_since(self.last).as_secs_f64();
        if elapsed > 0.0 {
            self.tokens = (self.tokens + elapsed * self.refill_per_sec).min(self.capacity);
            self.last = now;
        }
        if self.tokens >= 1.0 {
            self.tokens -= 1.0;
            true
        } else {
            false
        }
    }
}

/// One source address in the bounded inbound limiter.
#[derive(Debug, Clone, Copy)]
struct SourceEntry {
    bucket: Bucket,
    generation: u64,
}

/// Whose messages one bucket counts.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
enum RateSource {
    /// A sender on the network. Its port is left out: a sender picks that
    /// freely, and each new one would start with a full burst.
    Addr(IpAddr),
    /// A sender the relay named. The relay's own address stands for everyone
    /// behind it, so one of them could use up the allowance of the others.
    Relayed(NodeId),
}

impl RateSource {
    fn of(source: EndpointAddr, relayed_from: Option<NodeId>) -> Self {
        match relayed_from {
            Some(peer) => Self::Relayed(peer),
            None => Self::Addr(source_prefix(source.ip())),
        }
    }
}

/// Bounded token-bucket table of message sources.
#[derive(Debug)]
struct SourceLimiter {
    entries: HashMap<RateSource, SourceEntry>,
    order: VecDeque<(u64, RateSource)>,
    next_generation: u64,
}

impl SourceLimiter {
    fn new() -> Self {
        Self {
            entries: HashMap::new(),
            order: VecDeque::new(),
            next_generation: 0,
        }
    }

    fn allow(&mut self, now: Instant, source: RateSource) -> bool {
        if !self.entries.contains_key(&source) {
            while self.entries.len() >= MAX_RATE_SOURCES {
                let Some((generation, oldest)) = self.order.pop_front() else {
                    break;
                };
                if self
                    .entries
                    .get(&oldest)
                    .is_some_and(|entry| entry.generation == generation)
                {
                    self.entries.remove(&oldest);
                }
            }
            self.next_generation += 1;
            self.entries.insert(
                source,
                SourceEntry {
                    bucket: Bucket::new(INBOUND_PER_SOURCE_BURST, INBOUND_PER_SOURCE_RATE, now),
                    generation: self.next_generation,
                },
            );
            self.order.push_back((self.next_generation, source));
        }
        self.entries
            .get_mut(&source)
            .is_some_and(|entry| entry.bucket.allow(now))
    }

    /// Gives back the token of a message that proved to be genuine. What the
    /// bucket bounds is the work spent on forged ones; the peers behind one
    /// address would otherwise use up each other's allowance.
    fn refund(&mut self, source: RateSource) {
        if let Some(entry) = self.entries.get_mut(&source) {
            entry.bucket.refund();
        }
    }
}

/// State of one candidate address.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum CandidateStatus {
    /// Never probed.
    Unknown,
    /// A probe is outstanding and no answer has ever arrived.
    Probing,
    /// A PONG verified the address.
    Verified,
    /// Verified once, but nothing arrived on it for the dead-path window.
    Stale,
    /// Repeated probes went unanswered; probing backs off.
    Failed,
}

/// One PING that may still be answered.
#[derive(Debug, Clone, Copy)]
struct PendingProbe {
    tx_id: [u8; TX_ID_LEN],
    addr: EndpointAddr,
    sent_at: Instant,
}

/// One candidate address of one peer.
#[derive(Debug)]
struct CandidateState {
    addr: EndpointAddr,
    status: CandidateStatus,
    /// Smoothed round trip time in milliseconds, once measured.
    srtt_ms: Option<u32>,
    rtts: Rtts,
    /// Probes since the address was verified, without those of an outage.
    answers: Answers,
    /// Probes sent since something last arrived.
    unheard: u8,
    last_probe: Option<Instant>,
    last_rx: Option<Instant>,
    /// When a PONG last arrived on this candidate.
    last_pong_rx: Option<Instant>,
    /// When QUIC traffic from this candidate last counted as liveness: on
    /// arrival while the address is trusted, otherwise once a later window
    /// showed the QUIC engine authenticated it.
    last_quic_rx: Option<Instant>,
    /// When a QUIC datagram last arrived from this address, before decryption.
    quic_seen_at: Option<Instant>,
    /// The last arrival from this address in a window whose progress the QUIC
    /// engine confirmed.
    quic_confirmed_at: Option<Instant>,
    /// Set when a window showed arrivals from this address but no
    /// authenticated progress they could explain: someone may be forging the
    /// peer's address. Until a window confirms the address again, its
    /// arrivals are only marks, never liveness.
    quic_unproven: bool,
    /// A QUIC datagram arrived from this address since the last progress read.
    quic_seen_window: bool,
    /// A QUIC datagram arrived from this address in the window before that.
    quic_seen_prev: bool,
    /// When a full-MTU QUIC datagram last arrived from this address, before
    /// decryption.
    full_quic_seen_at: Option<Instant>,
    /// When a PONG last verified the address.
    verified_at: Option<Instant>,
    /// The source address this peer reported seeing us from in a verified PONG.
    ///
    /// Kept per peer so a reverse direct PING from this peer can be accepted
    /// even when no relay observed us on this address family or NAT layer,
    /// without publishing an unconfirmed reflexive address to other peers.
    observed_by_peer: Option<EndpointAddr>,
    /// Until then, selection skips this candidate because PING/PONG answered
    /// while QUIC traffic made no progress on it.
    blackholed_until: Option<Instant>,
    /// True once the peer has directly proved it can reach and recognize our
    /// path on this candidate with a signed direct PING. Unauthenticated
    /// traffic from the address never sets it.
    peer_confirmed: bool,
    failures: u32,
    backoff_until: Option<Instant>,
    probe_bucket: Bucket,
    pong_bucket: Bucket,
}

impl CandidateState {
    /// Nothing has arrived for too long. One answer can get lost, so a second
    /// probe decides, unless the limits for probes hold it back.
    fn is_silent(&self, now: Instant) -> bool {
        self.last_rx.is_none_or(|last| {
            let silent = now.saturating_duration_since(last);
            let answered = |at| now.saturating_duration_since(at) >= self.answer_wait();
            silent >= DIRECT_DEAD_AFTER
                && (self.unheard >= 2 && self.last_probe.is_some_and(answered)
                    || silent >= DIRECT_DEAD_AFTER + SUSPECT_WINDOW * 2)
        })
    }

    /// How long an answer to a probe can take. The next probe replaces it.
    fn answer_wait(&self) -> Duration {
        self.two_round_trips().clamp(SUSPECT_WINDOW, PROBE_INTERVAL)
    }

    fn two_round_trips(&self) -> Duration {
        Duration::from_millis(u64::from(self.rtts.longest())) * 2
    }

    /// Enough probes were lost since something last arrived.
    fn lost_probes(&self) -> bool {
        self.unheard >= PROBES_BEFORE_DEAD && self.last_rx < self.last_probe
    }

    fn new(addr: EndpointAddr, now: Instant) -> Self {
        Self {
            addr,
            status: CandidateStatus::Unknown,
            srtt_ms: None,
            rtts: Rtts::default(),
            answers: Answers::default(),
            unheard: 0,
            last_probe: None,
            last_rx: None,
            last_pong_rx: None,
            last_quic_rx: None,
            quic_seen_at: None,
            quic_confirmed_at: None,
            quic_unproven: false,
            quic_seen_window: false,
            quic_seen_prev: false,
            full_quic_seen_at: None,
            verified_at: None,
            observed_by_peer: None,
            blackholed_until: None,
            peer_confirmed: false,
            failures: 0,
            backoff_until: None,
            probe_bucket: Bucket::new(PING_OUT_BURST, PING_OUT_RATE, now),
            pong_bucket: Bucket::new(PONG_ACCEPT_BURST, PONG_ACCEPT_RATE, now),
        }
    }
}

/// What the network map says about one peer.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(super) struct MapPeer {
    endpoints: Vec<Endpoint>,
    home_relay: Option<RelayId>,
}

/// Parses a network map into per-peer candidates and home relays.
///
/// Called outside the `DirectPath` mutex by [`super::PathLayer::update_netmap`]
/// so endpoint sanitization does not hold the lock shared with direct packet
/// forwarding.
pub(super) fn map_peers(local: NodeId, netmap: &Netmap) -> HashMap<NodeId, MapPeer> {
    let mut map: HashMap<NodeId, MapPeer> = HashMap::with_capacity(netmap.peers.len());
    for peer in &netmap.peers {
        if peer.key == local {
            continue;
        }
        map.insert(
            peer.key,
            MapPeer {
                endpoints: sanitize_endpoints(&peer.endpoints),
                home_relay: super::home_relay_of(netmap, peer).cloned(),
            },
        );
    }
    map
}

/// Rate limiters for messages a peer sends to us.
#[derive(Debug, Clone, Copy)]
struct ReplyBuckets {
    ping_reply: Bucket,
    callme_accept: Bucket,
}

impl ReplyBuckets {
    fn new(now: Instant) -> Self {
        Self {
            ping_reply: Bucket::new(PING_REPLY_BURST, PING_REPLY_RATE, now),
            callme_accept: Bucket::new(CALLME_ACCEPT_BURST, CALLME_ACCEPT_RATE, now),
        }
    }
}

/// Per peer direct path state.
#[derive(Debug)]
struct PeerState {
    key: NodeId,
    home_relay: Option<RelayId>,
    candidates: Vec<CandidateState>,
    pending: Vec<PendingProbe>,
    selected: Option<EndpointAddr>,
    active: bool,
    /// The connection carries open streams or recent datagrams. Only read in
    /// the economy mode.
    flowing: bool,
    /// When the connection opened, for the flow grace period.
    active_since: Option<Instant>,
    probing_since: Option<Instant>,
    next_callme: Option<Instant>,
    callme_bucket: Bucket,
    /// Set when the selected path is in doubt; it is abandoned unless
    /// something arrives on it within the suspect window.
    suspect_since: Option<Instant>,
    /// Until then, small packets to this peer also go through the relay.
    dual_until: Option<Instant>,
    /// Direct QUIC datagrams sent to the selected path; checked on the 1s tick
    /// so the send hot path does not need to read the clock.
    direct_quic_tx: u64,
    /// Value of `direct_quic_tx` observed on the last tick.
    direct_quic_tx_seen: u64,
    /// First tick that saw direct QUIC sends with no inbound QUIC packet since.
    direct_quic_first_tx: Option<Instant>,
    /// True when that tick saw several of them.
    direct_quic_burst: bool,
    /// The path left before the full dead-path window was over, and when.
    hasty: Option<(EndpointAddr, Instant)>,
    /// See [PATIENCE].
    patient_until: Option<Instant>,
    /// Second tick that saw further direct QUIC sends without inbound QUIC;
    /// requiring a second send tick avoids treating a lone trailing delayed
    /// ACK before an idle period as a black hole.
    direct_quic_second_tx: Option<Instant>,
    /// The last two reads of the peer's authenticated QUIC progress.
    auth: Option<AuthWindow>,
    /// When a read of the progress was last decided on, with or without a
    /// live connection.
    auth_read_at: Option<Instant>,
    /// Last explicit reason this peer fell back from a direct path to a relay.
    fallback_reason: Option<FallbackReason>,
    /// True when the local host refused a direct UDP send to this peer.
    direct_send_error: bool,
    /// When QUIC from the peer last came through a platform and a peer relay.
    relayed_rx: [Option<Instant>; 2],
    /// The way QUIC from the peer arrives.
    arrival: Option<Arrival>,
    /// The addresses in the peer's last CALLME, and how often all of them were
    /// new: the peer is in another network then.
    called_from: Vec<EndpointAddr>,
    moves: u32,
}

/// The ways QUIC from a peer can arrive.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(super) enum Arrival {
    Direct,
    Relay,
    PeerRelay,
}

/// Two consecutive reads of a peer's authenticated QUIC progress.
///
/// The QUIC engine counts frames only after a packet decrypted, so a rising
/// frame count proves the peer sent something. It cannot say which way the
/// packet came. Every counted frame takes at least one byte of its datagram,
/// so the datagrams that reached the engine for this peer by another way
/// during a window, or during the window before (the engine may still have
/// been working through those), explain at most as many frames as they had
/// bytes. A window confirms a direct address when the frames rose by more
/// than that, and contradicts the arrivals of the window before when the
/// frames of both windows together did not.
#[derive(Debug, Clone, Copy)]
struct AuthWindow {
    /// Frames the QUIC engine has authenticated from the peer so far.
    frames: u64,
    /// Bytes handed to the engine for this peer not from a verified direct
    /// address (the relay, mostly).
    indirect: u64,
    /// When this read was taken.
    at: Instant,
    /// `frames`, `indirect` and the time of the read before it.
    prev: Option<(u64, u64, Instant)>,
}

impl PeerState {
    fn new(key: NodeId, now: Instant) -> Self {
        Self {
            key,
            home_relay: None,
            candidates: Vec::new(),
            pending: Vec::new(),
            selected: None,
            active: false,
            flowing: false,
            active_since: None,
            probing_since: None,
            next_callme: None,
            callme_bucket: Bucket::new(CALLME_OUT_BURST, CALLME_OUT_RATE, now),
            suspect_since: None,
            dual_until: None,
            direct_quic_tx: 0,
            direct_quic_tx_seen: 0,
            direct_quic_first_tx: None,
            direct_quic_burst: false,
            hasty: None,
            patient_until: None,
            direct_quic_second_tx: None,
            auth: None,
            auth_read_at: None,
            fallback_reason: None,
            direct_send_error: false,
            relayed_rx: [None; 2],
            arrival: None,
            called_from: Vec::new(),
            moves: 0,
        }
    }

    /// Takes note of the addresses in a CALLME of the peer.
    fn called(&mut self, from: Vec<EndpointAddr>) {
        if from.is_empty() {
            return;
        }
        let before = std::mem::replace(&mut self.called_from, from);
        if !before.is_empty() && !before.iter().any(|addr| self.called_from.contains(addr)) {
            self.moves = self.moves.wrapping_add(1);
        }
    }
}

/// Remembers answered PING transactions so a replay is not answered twice.
struct PingReplay {
    seen: HashMap<NodeId, HashSet<[u8; TX_ID_LEN]>>,
    expirations: BinaryHeap<Reverse<(Instant, NodeId, [u8; TX_ID_LEN])>>,
}

impl PingReplay {
    fn new() -> Self {
        Self {
            seen: HashMap::new(),
            expirations: BinaryHeap::new(),
        }
    }

    fn accept(
        &mut self,
        now: Instant,
        expires_at: Instant,
        from: NodeId,
        tx_id: [u8; TX_ID_LEN],
    ) -> bool {
        while let Some(&Reverse((expiry, peer, tx))) = self.expirations.peek() {
            if expiry > now {
                break;
            }
            self.expirations.pop();
            let transactions = self.seen.get_mut(&peer).expect("expiry has a replay entry");
            transactions.remove(&tx);
            if transactions.is_empty() {
                self.seen.remove(&peer);
            }
        }
        // Evicting a live entry would let that transaction be replayed.
        if self.expirations.len() >= PING_REPLAY_GLOBAL {
            return false;
        }
        let peer = self.seen.entry(from).or_default();
        if peer.len() >= PING_REPLAY_PER_PEER || !peer.insert(tx_id) {
            return false;
        }
        self.expirations.push(Reverse((expires_at, from, tx_id)));
        true
    }
}

/// The direct path state machine of one node.
pub struct DirectPath {
    local: NodeId,
    key_pair: Ed25519KeyPair,
    /// Peers of the currently applied network map.
    map: HashMap<NodeId, MapPeer>,
    /// Peers whose candidates or verified paths are tracked.
    peers: HashMap<NodeId, PeerState>,
    /// The tracked peers the periodic step has work for: connected, waiting
    /// for a probe answer, or holding a direct path that has to be watched.
    /// Every other peer only keeps its candidates, so the step and the send
    /// lock it holds cost nothing for the peers a node once talked to.
    busy: HashSet<NodeId>,
    /// Rate limiters for peers that sent us path messages.
    reply: HashMap<NodeId, ReplyBuckets>,
    /// Candidate addresses reported by the path layer (interfaces, relays,
    /// configured addresses).
    local_base: Vec<Endpoint>,
    /// Temporary/privacy global IPv6 interface addresses reported by the OS.
    hints: AddrHints,
    /// Reflexive addresses learned from PONGs, most recent first.
    learned_reflexive: Vec<(EndpointAddr, Instant)>,
    /// The published candidate set, deduplicated and capped.
    local_candidates: Vec<Endpoint>,
    local_changed: bool,
    source_limiter: SourceLimiter,
    outbound_pings: Bucket,
    /// Outbound PINGs sent in answer to a peer, separate from background probes.
    reactive_pings: Bucket,
    /// Verified address to peer, for attributing inbound direct datagrams.
    addr_index: HashMap<EndpointAddr, NodeId>,
    /// Answered PING transactions, for replay protection.
    ping_replay: PingReplay,
    /// Address families relays observed for this node. A PONG may only publish
    /// a reflexive candidate whose IP matches one of them.
    observed_ips: BTreeSet<IpAddr>,
    /// When the host's network last changed. Probes and verifications from
    /// before it belong to the previous network.
    network_epoch: Option<Instant>,
    /// Economy mode: connected peers without a flow are not probed and get no
    /// CALLME, so an idle node sends nothing on their behalf.
    economy: bool,
    /// QUIC datagrams sent over direct paths, and how many of them the last
    /// periodic step knew.
    sent: (u64, u64),
    restless: bool,
    #[cfg(feature = "transport-probe")]
    disabled: bool,
    stats: Stats,
}

impl std::fmt::Debug for DirectPath {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("DirectPath")
            .field("local", &self.local.short())
            .field("known_peers", &self.map.len())
            .field("tracked_peers", &self.peers.len())
            .field("local_candidates", &self.local_candidates.len())
            .field("stats", &self.stats)
            .finish()
    }
}

impl DirectPath {
    /// Creates the state machine for one node.
    ///
    /// The seed is the node's ed25519 seed; it is only ever used to sign path
    /// messages and is never logged or included in an error.
    pub fn new(local: NodeId, seed: [u8; 32]) -> Self {
        let key_pair = Ed25519KeyPair::from_seed_unchecked(seed.as_slice())
            .expect("a 32 byte seed is always a valid ed25519 key");
        let now = Instant::now();
        Self {
            local,
            key_pair,
            map: HashMap::new(),
            peers: HashMap::new(),
            busy: HashSet::new(),
            reply: HashMap::new(),
            local_base: Vec::new(),
            hints: AddrHints::default(),
            learned_reflexive: Vec::new(),
            local_candidates: Vec::new(),
            local_changed: false,
            source_limiter: SourceLimiter::new(),
            outbound_pings: Bucket::new(PING_OUT_GLOBAL_BURST, PING_OUT_GLOBAL_RATE, now),
            reactive_pings: Bucket::new(PING_OUT_GLOBAL_BURST, PING_OUT_GLOBAL_RATE, now),
            addr_index: HashMap::new(),
            ping_replay: PingReplay::new(),
            observed_ips: BTreeSet::new(),
            network_epoch: None,
            economy: false,
            sent: (0, 0),
            restless: false,
            #[cfg(feature = "transport-probe")]
            disabled: false,
            stats: Stats::default(),
        }
    }

    /// Disables direct path probing and selection for relay-only probe measurements.
    #[cfg(feature = "transport-probe")]
    pub fn set_disabled(&mut self, disabled: bool) {
        self.disabled = disabled;
        if disabled {
            self.pause();
        }
    }

    /// Turns the economy mode on or off.
    ///
    /// In the economy mode a connected peer is probed only while its
    /// connection carries a flow (see [`DirectPath::set_flowing`]). Turning it
    /// off restores the default at the next tick.
    pub fn set_economy(&mut self, economy: bool) {
        self.economy = economy;
    }

    /// True when the economy mode is on.
    pub fn economy(&self) -> bool {
        self.economy
    }

    /// Records whether a connected peer's connection carries a flow.
    ///
    /// A peer whose flow starts is probed at once, so the direct path is back
    /// within one round trip. A connection keeps counting as flowing for the
    /// grace period after it opened.
    pub fn set_flowing(&mut self, now: Instant, peer: NodeId, flowing: bool) -> Vec<Outbound> {
        #[cfg(feature = "transport-probe")]
        if self.disabled {
            return Vec::new();
        }
        let mut out = Vec::new();
        let Some(mut state) = self.peers.remove(&peer) else {
            return out;
        };
        let in_grace = state
            .active_since
            .is_some_and(|since| now.saturating_duration_since(since) < FLOW_GRACE);
        let flowing = flowing || in_grace;
        let started = flowing && !state.flowing;
        state.flowing = flowing;
        if started && self.economy && state.active {
            if state.selected.is_none() {
                state.probing_since = Some(now);
            }
            state.next_callme = Some(now);
            self.service_peer(&mut state, now, &mut out);
        }
        self.store_peer(state);
        out
    }

    /// True when the state machine probes this peer and sends it CALLMEs.
    fn probes(&self, state: &PeerState) -> bool {
        #[cfg(feature = "transport-probe")]
        if self.disabled {
            return false;
        }
        state.active && (!self.economy || state.flowing)
    }

    /// The node this state machine belongs to.
    pub fn node_key(&self) -> NodeId {
        self.local
    }

    /// Cumulative counters.
    pub fn stats(&self) -> Stats {
        self.stats
    }

    // ------------------------------------------------------------------
    // Network map and local candidates
    // ------------------------------------------------------------------

    /// Applies a new network map: peer candidates, home relays and peers that
    /// disappeared.
    pub fn on_netmap(&mut self, now: Instant, netmap: &Netmap) {
        let map = map_peers(self.local, netmap);
        self.apply_map(now, map);
    }

    /// Applies a parsed network map: peer candidates, home relays and peers
    /// that disappeared.
    pub(super) fn apply_map(&mut self, now: Instant, map: HashMap<NodeId, MapPeer>) {
        let gone: Vec<NodeId> = self
            .peers
            .keys()
            .copied()
            .filter(|key| !map.contains_key(key))
            .collect();
        for key in gone {
            self.remove_peer(&key);
        }
        self.reply.retain(|key, _| map.contains_key(key));

        // Every peer in the map is tracked, connected or not: a peer without a
        // connection is never probed, but its PING must still be answered
        // with a probe back, and that needs somewhere to keep the candidate.
        for (&key, map_peer) in &map {
            if self.map.get(&key) == Some(map_peer) {
                continue;
            }
            let home_relay = map_peer.home_relay.clone();
            let endpoints = map_peer.endpoints.clone();
            let previous_map: HashSet<EndpointAddr> = self
                .map
                .get(&key)
                .map(|old| old.endpoints.iter().map(|e| e.addr).collect())
                .unwrap_or_default();
            let next_map: HashSet<EndpointAddr> = endpoints.iter().map(|e| e.addr).collect();
            let mut state = self
                .peers
                .remove(&key)
                .unwrap_or_else(|| PeerState::new(key, now));
            let relay_changed = state.home_relay != home_relay;
            state.home_relay = home_relay;
            // Prune dead map endpoints that the peer stopped publishing (e.g.
            // old ephemeral ports after restart) while keeping live paths and
            // direct PING-learned reflexive NAT mappings intact.
            let mut pruned = Vec::new();
            state.candidates.retain(|candidate| {
                let stale_map_entry =
                    previous_map.contains(&candidate.addr) && !next_map.contains(&candidate.addr);
                if stale_map_entry
                    && state.selected != Some(candidate.addr)
                    && !is_working(candidate, now)
                {
                    pruned.push(candidate.addr);
                    false
                } else {
                    true
                }
            });
            for addr in pruned {
                state.pending.retain(|probe| probe.addr != addr);
                self.unindex_candidate(key, addr);
            }
            for endpoint in &endpoints {
                self.ensure_candidate(&mut state, endpoint.addr, now);
            }
            if relay_changed && self.probes(&state) {
                // A new home relay means the old relay path is gone; asking the
                // peer to probe us again is what restores a direct path.
                state.next_callme = Some(now);
            }
            self.store_peer(state);
        }

        self.map = map;
    }

    /// Updates what the OS reported about the local addresses.
    pub(crate) fn set_addr_hints(&mut self, hints: AddrHints) {
        self.hints = hints;
    }

    /// Replaces the candidate set the path layer collected locally.
    ///
    /// These are the addresses of local interfaces, addresses relays reported
    /// for this node, and operator configured addresses. Addresses the peer
    /// reported in a PONG are kept on top of this set.
    pub fn set_local_candidates(&mut self, now: Instant, candidates: Vec<Endpoint>) {
        if self.apply_local_base(candidates) {
            self.on_local_change(now);
        }
    }

    /// Stores the locally collected candidates and reports whether the
    /// published set changed.
    fn apply_local_base(&mut self, candidates: Vec<Endpoint>) -> bool {
        let base = select_bounded_candidates(&candidates, &self.hints);
        let mut changed = base != self.local_base;
        self.local_base = base;
        if self.rebuild_local_candidates() {
            changed = true;
        }
        changed
    }

    /// Handles a change of the host's network: an address or a route the node
    /// used is gone, or a new one appeared.
    ///
    /// `keep` lists the selected direct paths whose local address still exists
    /// and is still the one the host routes them from; every other selected
    /// path is marked stale at once instead of waiting for it to go silent.
    /// Kept paths are put in doubt and probed. Every candidate of a connected
    /// peer is probed again from the new address, verified ones first, and
    /// small packets go both ways for the dual-send window.
    ///
    /// CALLMEs are not sent here: the relay session is usually being
    /// re-established at this moment, so the caller asks for them with
    /// [`DirectPath::announce_change`] once the relay is ready.
    pub fn network_changed(
        &mut self,
        now: Instant,
        candidates: Vec<Endpoint>,
        keep: &[EndpointAddr],
    ) -> Vec<Outbound> {
        let _ = self.apply_local_base(candidates);
        self.network_epoch = Some(now);
        // Published even when the set looks the same: the server's view of
        // this node may be what the change made stale.
        self.local_changed = true;
        #[cfg(feature = "transport-probe")]
        if self.disabled {
            return Vec::new();
        }
        let mut out = Vec::new();
        let keys: Vec<NodeId> = self.peers.keys().copied().collect();
        for key in keys {
            let Some(mut state) = self.peers.remove(&key) else {
                continue;
            };
            // Probes sent from the previous network can no longer be answered.
            state.pending.clear();
            state.fallback_reason = None;
            state.direct_send_error = false;
            // How slowly the peer answered says nothing about the new network.
            state.hasty = None;
            state.patient_until = None;
            for candidate in &mut state.candidates {
                candidate.last_probe = None;
                // Reflexive mappings and prior black-hole flags belong to the
                // old network and must not carry over to the new one.
                candidate.observed_by_peer = None;
                candidate.blackholed_until = None;
                candidate.peer_confirmed = false;
                candidate.rtts = Rtts::default();
                candidate.answers = Answers::default();
                // A candidate that failed from the old network may work from
                // the new one.
                if candidate.status == CandidateStatus::Failed {
                    candidate.status = CandidateStatus::Unknown;
                    candidate.failures = 0;
                    candidate.backoff_until = None;
                }
            }
            if let Some(selected) = state.selected {
                if keep.contains(&selected) {
                    // An earlier doubt goes on: where container networks come
                    // and go every second, a dead path would never end.
                    state.suspect_since.get_or_insert(now);
                } else {
                    if let Some(candidate) =
                        state.candidates.iter_mut().find(|c| c.addr == selected)
                    {
                        candidate.status = CandidateStatus::Stale;
                    }
                    debug!(
                        peer = %state.key.short(),
                        addr = %selected,
                        "the local address of the direct path is gone; using the relay"
                    );
                    state.selected = None;
                    state.suspect_since = None;
                    Self::reset_quic_progress(&mut state);
                }
            }
            if self.probes(&state) {
                state.dual_until = Some(now + DUAL_SEND_WINDOW);
                if state.selected.is_none() {
                    state.probing_since = Some(now);
                }
                // Held back until the relay is ready again; see above.
                state.next_callme = Some(now + CALLME_FAST_INTERVAL);
                // Addresses that worked before are the likeliest to work again,
                // so they are probed first and outside the steady probe rate.
                for index in 0..state.candidates.len() {
                    if matches!(
                        state.candidates[index].status,
                        CandidateStatus::Verified | CandidateStatus::Stale
                    ) {
                        self.send_ping(&mut state, index, now, true, true, &mut out);
                    }
                }
                self.service_peer(&mut state, now, &mut out);
            }
            self.store_peer(state);
        }
        out
    }

    /// Sends a CALLME to every peer with an active connection, after a
    /// network change, so each of them probes this node's new addresses.
    pub fn announce_change(&mut self, now: Instant) -> Vec<Outbound> {
        #[cfg(feature = "transport-probe")]
        if self.disabled {
            return Vec::new();
        }
        let mut out = Vec::new();
        let keys: Vec<NodeId> = self.peers.keys().copied().collect();
        for key in keys {
            let Some(mut state) = self.peers.remove(&key) else {
                continue;
            };
            if self.probes(&state) && self.send_callme(&mut state, now, &mut out) {
                state.next_callme = Some(now + CALLME_FAST_INTERVAL);
            }
            self.store_peer(state);
        }
        out
    }

    /// The direct paths currently selected, one per peer that has one.
    pub fn selected_paths(&self) -> Vec<EndpointAddr> {
        let mut paths: Vec<EndpointAddr> = self
            .peers
            .values()
            .filter_map(|state| state.selected)
            .collect();
        latchet_proto::sort::sort(&mut paths);
        paths.dedup();
        paths
    }

    /// The candidate set to publish with the endpoint update.
    ///
    /// Reflexive addresses come first, then manual ones, then host ones, with
    /// ties broken by address bytes, so a set that has to be truncated keeps
    /// the addresses a peer can most likely reach.
    pub fn local_candidates(&self) -> Vec<Endpoint> {
        self.local_candidates.clone()
    }

    /// Returns the new candidate set once and clears the pending update.
    ///
    /// The path layer forwards this to the control channel after a roaming
    /// change or a newly learned reflexive address.
    pub fn take_local_change(&mut self) -> Option<Vec<Endpoint>> {
        if self.local_changed {
            self.local_changed = false;
            Some(self.local_candidates.clone())
        } else {
            None
        }
    }

    // ------------------------------------------------------------------
    // Peer lifecycle and the periodic tick
    // ------------------------------------------------------------------

    /// Marks a peer as having an active QUIC connection and starts probing.
    pub fn on_peer_active(&mut self, now: Instant, peer: NodeId) -> Vec<Outbound> {
        #[cfg(feature = "transport-probe")]
        if self.disabled {
            return Vec::new();
        }
        let mut out = Vec::new();
        let Some(map_peer) = self.map.get(&peer) else {
            return out;
        };
        let endpoints = map_peer.endpoints.clone();
        let home_relay = map_peer.home_relay.clone();
        let mut state = self
            .peers
            .remove(&peer)
            .unwrap_or_else(|| PeerState::new(peer, now));
        state.home_relay = home_relay;
        for endpoint in &endpoints {
            self.ensure_candidate(&mut state, endpoint.addr, now);
        }
        if !state.active {
            state.active = true;
            state.flowing = true;
            state.active_since = Some(now);
            state.probing_since = Some(now);
            state.next_callme = Some(now);
        }
        self.service_peer(&mut state, now, &mut out);
        self.store_peer(state);
        out
    }

    /// Marks a peer as no longer having a connection.
    ///
    /// Candidate state is kept so that reopening the connection can reuse a
    /// still valid direct path, but probing and CALLMEs stop.
    pub fn on_peer_inactive(&mut self, peer: NodeId) {
        if let Some(mut state) = self.peers.remove(&peer) {
            state.active = false;
            state.flowing = false;
            state.active_since = None;
            state.pending.clear();
            state.next_callme = None;
            Self::reset_quic_progress(&mut state);
            self.store_peer(state);
        }
    }

    /// Stops all active probing, CALLMEs and direct path selection for silent mode.
    ///
    /// Existing verified candidates become stale so leaving silent mode must
    /// re-verify direct reachability instead of trusting aged NAT mappings.
    pub fn pause(&mut self) {
        self.busy.clear();
        self.addr_index.clear();
        self.observed_ips.clear();
        self.local_changed = false;
        for state in self.peers.values_mut() {
            state.active = false;
            state.flowing = false;
            state.active_since = None;
            state.probing_since = None;
            state.next_callme = None;
            state.pending.clear();
            state.selected = None;
            state.suspect_since = None;
            state.dual_until = None;
            state.fallback_reason = None;
            state.direct_send_error = false;
            Self::reset_quic_progress(state);
            for candidate in &mut state.candidates {
                if candidate.status == CandidateStatus::Verified {
                    candidate.status = CandidateStatus::Stale;
                }
                candidate.last_probe = None;
                candidate.peer_confirmed = false;
            }
        }
    }

    /// One periodic step: fallback, selection, probes and CALLME cadence.
    ///
    /// Call this at least once per second so that a silent direct path is
    /// abandoned within the protocol's window.
    pub fn tick(&mut self, now: Instant) -> Vec<Outbound> {
        #[cfg(feature = "transport-probe")]
        if self.disabled {
            return Vec::new();
        }
        let mut out = Vec::new();
        self.restless = self.sent.0 != self.sent.1;
        self.sent.1 = self.sent.0;
        let keys: Vec<NodeId> = self.busy.iter().copied().collect();
        self.stats.tick_visits += keys.len() as u64;
        for key in keys {
            let Some(mut state) = self.peers.remove(&key) else {
                continue;
            };
            self.expire_pending(&mut state, now);
            if self.probes(&state) {
                self.service_peer(&mut state, now, &mut out);
            } else if state.selected.is_some() {
                // Sends nothing, but a direct path that went silent while the
                // peer had no connection (or, in the economy mode, no flow)
                // must not carry the next handshake.
                self.check_selected_alive(&mut state, now);
                state.next_callme = None;
            }
            // By then every round trip counts as too long.
            let later = now + SUSPECT_WINDOW;
            self.restless |= Self::unanswered_since(&state, later).is_some();
            self.store_peer(state);
        }
        out
    }

    /// True when the next [`DirectPath::tick`] should come soon: direct paths
    /// carry traffic, or one in use does not answer.
    pub fn restless(&self) -> bool {
        self.restless
    }

    // ------------------------------------------------------------------
    // Inbound datagrams
    // ------------------------------------------------------------------

    /// Handles a path control message that arrived directly on our UDP socket.
    ///
    /// A CALLME is dropped here on purpose: it only has meaning when it arrives
    /// through the relay, because it exists to bootstrap paths that do not work
    /// yet.
    pub fn on_path_datagram(
        &mut self,
        now: Instant,
        source: EndpointAddr,
        datagram: &[u8],
    ) -> Vec<Outbound> {
        #[cfg(feature = "transport-probe")]
        if self.disabled {
            return Vec::new();
        }
        let mut out = Vec::new();
        match classify(datagram.first().copied().unwrap_or(0)) {
            DatagramClass::Ping => self.handle_ping(now, source, datagram, None, &mut out),
            DatagramClass::Pong => self.handle_pong(now, source, datagram),
            _ => {}
        }
        out
    }

    /// Handles a path control message that arrived inside a relay RECV.
    ///
    /// The relay has already authenticated the source node, so a message whose
    /// own sender differs from that node is rejected instead of being answered.
    pub fn on_relay_datagram(
        &mut self,
        now: Instant,
        relay: EndpointAddr,
        peer: NodeId,
        payload: &[u8],
    ) -> Vec<Outbound> {
        #[cfg(feature = "transport-probe")]
        if self.disabled {
            return Vec::new();
        }
        let mut out = Vec::new();
        match classify(payload.first().copied().unwrap_or(0)) {
            DatagramClass::Ping => self.handle_ping(now, relay, payload, Some(peer), &mut out),
            DatagramClass::Callme => self.handle_callme(now, peer, payload, &mut out),
            // A PONG that travelled through a relay cannot verify a candidate:
            // its source address is the relay, not the candidate it names.
            _ => {}
        }
        out
    }

    /// The peer a direct address belongs to.
    ///
    /// Only a PONG that answers our probe can bind an address.
    pub fn peer_for_direct_addr(&self, source: EndpointAddr) -> Option<NodeId> {
        #[cfg(feature = "transport-probe")]
        if self.disabled {
            return None;
        }
        self.addr_index.get(&source).copied()
    }

    /// Records that a QUIC datagram was sent on the peer's selected direct path.
    ///
    /// Called on the send hot path without reading the clock; the periodic tick
    /// compares the counter against inbound QUIC traffic to detect a path where
    /// small PING/PONG probes answer while QUIC packets are dropped.
    pub fn on_direct_send(&mut self, peer: NodeId) {
        if let Some(state) = self.peers.get_mut(&peer) {
            if state.selected.is_some() {
                state.direct_quic_tx = state.direct_quic_tx.wrapping_add(1);
                self.sent.0 = self.sent.0.wrapping_add(1);
            }
        }
    }

    /// Records that a QUIC datagram arrived on a verified direct address, before
    /// the QUIC engine has decrypted it.
    ///
    /// On the selected path the arrival keeps the path alive at once, the way
    /// any packet does: waiting for the engine would leave the last packets
    /// before an idle period uncounted. Anyone who can forge the source address
    /// could produce such a datagram, so [`DirectPath::on_quic_authenticated`]
    /// checks each window against the engine's authenticated progress and
    /// takes the liveness back, and stops trusting the address, when the
    /// engine saw nothing the arrivals could account for. Arrivals never
    /// verify a stale candidate or end a black-hole cooldown; only an
    /// authenticated window does. Returns the peer when its authenticated
    /// progress is due to be read again.
    pub fn on_direct_quic(
        &mut self,
        now: Instant,
        source: EndpointAddr,
        len: usize,
    ) -> Option<NodeId> {
        let peer = self.addr_index.get(&source).copied()?;
        self.stats.direct_packets += 1;
        let state = self.peers.get_mut(&peer)?;
        let selected = state.selected == Some(source);
        let candidate = state.candidates.iter_mut().find(|c| c.addr == source)?;
        candidate.quic_seen_at = Some(now);
        candidate.quic_seen_window = true;
        // The size only tells a full-MTU datagram from a small one.
        if len >= usize::from(crate::transport::MIN_QUIC_UDP_PAYLOAD) {
            candidate.full_quic_seen_at = Some(now);
        }
        if selected && !candidate.quic_unproven {
            candidate.last_rx = Some(now);
            candidate.last_quic_rx = Some(now);
            Self::reset_quic_progress(state);
        }
        Self::reserve_auth_read(state, now).then_some(peer)
    }

    /// True, and the slot taken, when the peer's progress may be read again.
    ///
    /// Taken when the read is decided rather than when it lands, so the
    /// receive path and the periodic step never read twice within one window:
    /// a window shorter than the engine's lag could credit relayed traffic.
    fn reserve_auth_read(state: &mut PeerState, now: Instant) -> bool {
        let due = state
            .auth_read_at
            .is_none_or(|at| now.saturating_duration_since(at) >= AUTH_SAMPLE_INTERVAL);
        if due {
            state.auth_read_at = Some(now);
        }
        due
    }

    /// The connected peers whose authenticated QUIC progress the periodic step
    /// should read: those with a direct path in use or direct QUIC arriving.
    pub fn peers_to_authenticate(&mut self, now: Instant) -> Vec<NodeId> {
        let mut due = Vec::new();
        for key in &self.busy {
            let Some(state) = self.peers.get_mut(key) else {
                continue;
            };
            let watched = state.active
                && (state.selected.is_some()
                    || state.candidates.iter().any(|c| c.quic_seen_at.is_some()));
            if watched && Self::reserve_auth_read(state, now) {
                due.push(*key);
            }
        }
        due
    }

    /// Takes one read of a peer's authenticated QUIC progress: the frames the
    /// QUIC engine has authenticated from it so far and the bytes handed to
    /// the engine for it not from a verified direct address. `None` means the
    /// peer has no live QUIC connection.
    ///
    /// A window confirms the direct address that delivered in it when the
    /// frame count rose by more than the other datagrams could account for;
    /// only one direct address may have delivered, since the engine cannot
    /// say which one the authenticated packets came from. A window in which
    /// the frames did not rise beyond that contradicts the arrivals of the
    /// window before it.
    pub fn on_quic_authenticated(
        &mut self,
        now: Instant,
        peer: NodeId,
        reading: Option<(u64, u64)>,
    ) {
        let Some(mut state) = self.peers.remove(&peer) else {
            return;
        };
        let Some((frames, indirect)) = reading else {
            state.auth = None;
            self.store_peer(state);
            return;
        };
        let previous = state.auth;
        state.auth = Some(AuthWindow {
            frames,
            indirect,
            at: now,
            prev: previous.map(|prev| (prev.frames, prev.indirect, prev.at)),
        });
        // Frames the engine counted since the last read came from datagrams
        // that arrived since the read before it. Those that came another way
        // explain at most their byte count.
        let span = previous.and_then(|prev| {
            let (frames_before, indirect_before, window_start) = prev.prev?;
            let relayed = indirect.wrapping_sub(indirect_before);
            let gained = frames.checked_sub(prev.frames)?;
            let gained_both = frames.checked_sub(frames_before)?;
            Some((gained > relayed, gained_both <= relayed, window_start))
        });
        // Arrivals of the window before this one had both windows to show up
        // in the engine. When the frames of both windows are not more than
        // the other datagrams explain, those arrivals were not the peer's
        // traffic: their liveness is taken back and the address is no longer
        // trusted until a window confirms it.
        if let Some((_, true, _)) = span {
            for candidate in &mut state.candidates {
                if !candidate.quic_seen_prev {
                    continue;
                }
                if !candidate.quic_unproven {
                    debug!(
                        peer = %state.key.short(),
                        addr = %candidate.addr,
                        "direct QUIC arrivals were not authenticated; no longer counting them as liveness"
                    );
                }
                candidate.quic_unproven = true;
                candidate.last_quic_rx = candidate.quic_confirmed_at;
                candidate.last_rx = candidate.last_pong_rx.max(candidate.quic_confirmed_at);
            }
        }
        for candidate in &mut state.candidates {
            candidate.quic_seen_prev = std::mem::take(&mut candidate.quic_seen_window);
        }
        let since = match span {
            Some((true, _, window_start)) => Some(window_start),
            _ => None,
        };
        if let Some(since) = since {
            let mut delivering = state
                .candidates
                .iter()
                .enumerate()
                .filter(|(_, c)| c.quic_seen_at.is_some_and(|seen| seen > since));
            if let (Some((index, _)), None) = (delivering.next(), delivering.next()) {
                self.credit_direct_quic(&mut state, index, since, now);
            }
        }
        self.store_peer(state);
    }

    /// Credits authenticated direct QUIC traffic to one candidate.
    fn credit_direct_quic(
        &mut self,
        state: &mut PeerState,
        index: usize,
        since: Instant,
        now: Instant,
    ) {
        let candidate = &mut state.candidates[index];
        let Some(seen) = candidate.quic_seen_at else {
            return;
        };
        let source = candidate.addr;
        let blackholed = candidate.blackholed_until.is_some_and(|until| now < until);
        let full_mtu = candidate.full_quic_seen_at.is_some_and(|at| at > since);
        candidate.quic_unproven = false;
        candidate.quic_confirmed_at = Some(seen);
        candidate.last_rx = Some(candidate.last_rx.map_or(seen, |last| last.max(seen)));
        candidate.last_quic_rx = Some(candidate.last_quic_rx.map_or(seen, |last| last.max(seen)));
        if !blackholed || full_mtu {
            // Only full-MTU QUIC traffic arriving on a cooled-down path proves
            // it can carry normal QUIC datagrams again.
            // Deliberately not `peer_confirmed`: the engine authenticated the
            // peer's traffic but cannot say it came on this address, so a
            // one-way address family switch still needs a signed PING from the
            // peer on this address.
            candidate.blackholed_until = None;
            candidate.failures = 0;
            candidate.backoff_until = None;
            if candidate.status == CandidateStatus::Stale {
                candidate.status = CandidateStatus::Verified;
            }
            if state.selected == Some(source) {
                state.fallback_reason = None;
                state.direct_send_error = false;
                // The engine may confirm a packet after others were sent in vain.
                if state.direct_quic_first_tx <= Some(seen) {
                    Self::reset_quic_progress(state);
                }
            }
            self.reselect(state, now);
        }
    }

    /// Falls back to the relay when a peer sends a bulk QUIC datagram through
    /// the relay while our selected direct path has seen no recent direct QUIC.
    ///
    /// A peer on a working direct path only dual-sends small packets through the
    /// relay, so a larger relayed QUIC packet means the peer has no direct path
    /// or already fell back from a QUIC black hole.
    pub fn on_relay_quic(&mut self, now: Instant, peer: NodeId) -> Vec<Outbound> {
        let mut out = Vec::new();
        let Some(mut state) = self.peers.remove(&peer) else {
            return out;
        };
        let Some(selected) = state.selected else {
            self.store_peer(state);
            return out;
        };
        let patient = state.patient_until > Some(now);
        let should_fallback = state
            .candidates
            .iter()
            .find(|c| c.addr == selected)
            .is_some_and(|candidate| {
                // What a slow peer sent before it came back is still on its way.
                let quiet = if patient {
                    candidate
                        .two_round_trips()
                        .clamp(SUSPECT_WINDOW, DIRECT_DEAD_AFTER)
                } else {
                    SUSPECT_WINDOW
                };
                let settled = candidate
                    .verified_at
                    .is_some_and(|verified| now.saturating_duration_since(verified) >= quiet);
                let no_recent_quic = candidate
                    .last_quic_rx
                    .is_none_or(|quic| now.saturating_duration_since(quic) >= quiet);
                settled && no_recent_quic
            });
        if should_fallback {
            debug!(
                peer = %state.key.short(),
                addr = %selected,
                "peer sent bulk QUIC over the relay while direct path had no QUIC traffic; falling back"
            );
            Self::fall_back_to_relay(
                &mut state,
                selected,
                now,
                false,
                FallbackReason::DirectBlackhole,
            );
            state.hasty = Some((selected, now));
            if self.probes(&state) && self.send_callme(&mut state, now, &mut out) {
                state.next_callme = Some(now + CALLME_FAST_INTERVAL);
            }
        }
        self.store_peer(state);
        out
    }

    /// QUIC from a peer arrived through a relay.
    pub(super) fn note_relayed(&mut self, now: Instant, peer: NodeId, by: Arrival) {
        if let Some(state) = self.peers.get_mut(&peer) {
            state.relayed_rx[usize::from(by == Arrival::PeerRelay)] = Some(now);
        }
    }

    /// The way QUIC from a peer arrives, and how often the peer moved to
    /// another network. Small packets can come over two ways for a while, so a
    /// new way counts once nothing comes over the old one.
    pub(super) fn arrival(&mut self, now: Instant, peer: NodeId) -> (Option<Arrival>, u32) {
        let Some(state) = self.peers.get_mut(&peer) else {
            return (None, 0);
        };
        let direct = state.candidates.iter().filter_map(|c| c.last_quic_rx).max();
        let ways = [
            (direct, Arrival::Direct),
            (state.relayed_rx[0], Arrival::Relay),
            (state.relayed_rx[1], Arrival::PeerRelay),
        ];
        let recent = ways
            .into_iter()
            .filter_map(|(at, way)| Some((at?, way)))
            .filter(|(at, _)| now.saturating_duration_since(*at) < ARRIVAL_WINDOW);
        if !recent.clone().any(|(_, way)| Some(way) == state.arrival) {
            if let Some((_, way)) = recent.max_by_key(|(at, _)| *at) {
                state.arrival = Some(way);
            }
        }
        (state.arrival, state.moves)
    }

    // ------------------------------------------------------------------
    // Queries
    // ------------------------------------------------------------------

    pub(super) fn direct_datagram_target(&self, peer: NodeId) -> Option<EndpointAddr> {
        #[cfg(feature = "transport-probe")]
        if self.disabled {
            return None;
        }
        self.peers.get(&peer)?.selected
    }

    /// The selected direct path and, while one is open, the end of the window
    /// in which small packets also go through the relay.
    ///
    /// The deadline is returned rather than compared here so that the send
    /// path reads the clock only while a window exists.
    pub fn direct_send_target(&self, peer: NodeId) -> Option<(EndpointAddr, Option<Instant>)> {
        #[cfg(feature = "transport-probe")]
        if self.disabled {
            return None;
        }
        let state = self.peers.get(&peer)?;
        Some((state.selected?, state.dual_until))
    }

    /// Where an outbound QUIC datagram for one peer should go.
    ///
    /// The relay target is only returned when the peer is in the map; a peer
    /// that disappeared has no path at all.
    pub fn datagram_target(&self, peer: NodeId) -> Option<DatagramTarget> {
        if let Some(addr) = self.direct_datagram_target(peer) {
            return Some(DatagramTarget::Direct(addr));
        }
        let relay = self.map.get(&peer)?.home_relay.clone()?;
        Some(DatagramTarget::Relay(relay))
    }

    /// The path currently used for one peer, as reported by status output.
    ///
    /// The TCP fallback of a relay is chosen by the relay session layer, so a
    /// relay answer here is the peer's home relay, not a transport.
    pub fn path_to(&self, peer: NodeId) -> Option<PathKind> {
        #[cfg(feature = "transport-probe")]
        if self.disabled {
            let relay = self.map.get(&peer)?.home_relay.clone()?;
            return Some(PathKind::Relay(relay));
        }
        if let Some(state) = self.peers.get(&peer) {
            if state.selected.is_some() {
                return Some(PathKind::Direct);
            }
        }
        let relay = self.map.get(&peer)?.home_relay.clone()?;
        Some(PathKind::Relay(relay))
    }

    /// Records a local kernel error when sending a direct UDP datagram to `peer`.
    pub fn note_direct_send_error(&mut self, peer: NodeId) {
        if let Some(state) = self.peers.get_mut(&peer) {
            state.direct_send_error = true;
        }
    }

    /// Why traffic to `peer` is currently not using a direct UDP path, or
    /// `None` when a direct path is active.
    pub fn fallback_reason(&self, peer: NodeId, now: Instant) -> Option<FallbackReason> {
        #[cfg(feature = "transport-probe")]
        if self.disabled {
            return Some(FallbackReason::InitialProbing);
        }
        if let Some(state) = self.peers.get(&peer) {
            if state.selected.is_some() {
                return None;
            }
            if state.fallback_reason == Some(FallbackReason::DirectBlackhole)
                || state
                    .candidates
                    .iter()
                    .any(|c| c.blackholed_until.is_some_and(|until| now < until))
            {
                return Some(FallbackReason::DirectBlackhole);
            }
            if state.direct_send_error {
                return Some(FallbackReason::DirectSendError);
            }
            if state.candidates.is_empty() {
                return Some(FallbackReason::NoDirectCandidates);
            }
            let all_failed = state
                .candidates
                .iter()
                .all(|c| c.status == CandidateStatus::Failed);
            let probe_timed_out = state
                .probing_since
                .is_some_and(|since| now.saturating_duration_since(since) >= CALLME_FAST_PERIOD);
            if all_failed || probe_timed_out {
                return Some(FallbackReason::HolePunchTimeout);
            }
            return Some(FallbackReason::InitialProbing);
        }
        let map_peer = self.map.get(&peer)?;
        if map_peer.endpoints.is_empty() {
            Some(FallbackReason::NoDirectCandidates)
        } else {
            Some(FallbackReason::InitialProbing)
        }
    }

    /// Smoothed round trip time of the selected direct path, in milliseconds.
    pub fn rtt_ms(&self, peer: NodeId) -> Option<u32> {
        self.selected(peer)?.srtt_ms
    }

    /// The last probes of the selected direct path.
    pub(super) fn last_probes(&self, peer: NodeId) -> Option<(Rtts, Answers)> {
        let candidate = self.selected(peer)?;
        Some((candidate.rtts, candidate.answers))
    }

    fn selected(&self, peer: NodeId) -> Option<&CandidateState> {
        let state = self.peers.get(&peer)?;
        let addr = state.selected?;
        state
            .candidates
            .iter()
            .find(|candidate| candidate.addr == addr)
    }

    /// Verified direct peer paths sorted deterministically by peer key,
    /// capped at `MAX_DIRECT_PATHS_REPORT` for `report_paths`.
    pub fn verified_direct_paths(&self) -> Vec<latchet_proto::control::DirectPeerPath> {
        let mut out: Vec<latchet_proto::control::DirectPeerPath> = Vec::new();
        for state in self.peers.values() {
            if state.selected.is_none() {
                continue;
            }
            let rtt_ms = self.rtt_ms(state.key).unwrap_or(0);
            out.push(latchet_proto::control::DirectPeerPath {
                peer: state.key,
                rtt_ms: rtt_ms.min(u32::from(u16::MAX)) as u16,
            });
        }
        // Compact insertion sort avoids instantiating std's stable driftsort for DirectPeerPath.
        for i in 1..out.len() {
            let mut j = i;
            while j > 0 && out[j - 1].peer.as_bytes() > out[j].peer.as_bytes() {
                out.swap(j - 1, j);
                j -= 1;
            }
        }
        out.truncate(latchet_proto::limits::MAX_DIRECT_PATH_PEERS);
        out
    }

    // ------------------------------------------------------------------
    // Internals
    // ------------------------------------------------------------------

    /// One periodic step for a single peer.
    fn service_peer(&mut self, state: &mut PeerState, now: Instant, out: &mut Vec<Outbound>) {
        self.check_selected_alive(state, now);
        self.reselect(state, now);

        let doubt = Self::unanswered_since(state, now);
        for index in 0..state.candidates.len() {
            // The other addresses are often gone together with the one in use.
            let quick = {
                let candidate = &state.candidates[index];
                candidate.status == CandidateStatus::Verified
                    && doubt.is_some_and(|since| candidate.last_rx < Some(since))
                    && !candidate.lost_probes()
            };
            let due = quick || {
                let candidate = &state.candidates[index];
                let unanswered = state.selected == Some(candidate.addr)
                    && candidate.last_rx < candidate.last_probe;
                let interval = if unanswered {
                    candidate.answer_wait()
                } else {
                    PROBE_INTERVAL
                };
                let interval_due = candidate
                    .last_probe
                    .is_none_or(|last| now.saturating_duration_since(last) >= interval);
                let backoff_due = candidate.backoff_until.is_none_or(|until| now >= until);
                interval_due && backoff_due
            };
            if due {
                self.send_ping(state, index, now, quick, quick, out);
            }
        }

        if state.selected.is_none() {
            let interval = match state.probing_since {
                Some(start) if now.saturating_duration_since(start) < CALLME_FAST_PERIOD => {
                    CALLME_FAST_INTERVAL
                }
                _ => CALLME_SLOW_INTERVAL,
            };
            let due = state.next_callme.is_none_or(|next| now >= next);
            if due && self.send_callme(state, now, out) {
                state.next_callme = Some(now + interval);
            }
        }
    }

    /// Since when neither QUIC nor a PONG arrived on the selected path although
    /// QUIC keeps being sent, once that is longer than an answer takes. Probes
    /// then tell a dead path from one that only drops large packets and from a
    /// peer that has nothing to say.
    fn unanswered_since(state: &PeerState, now: Instant) -> Option<Instant> {
        let first = state.direct_quic_first_tx?;
        // Nobody answers a last acknowledgement.
        if !state.direct_quic_burst && state.direct_quic_second_tx.is_none() {
            return None;
        }
        let selected = state.selected?;
        let candidate = state.candidates.iter().find(|c| c.addr == selected)?;
        let wait = candidate.two_round_trips().min(SUSPECT_WINDOW);
        (candidate.last_rx < Some(first) && now.saturating_duration_since(first) >= wait)
            .then_some(first)
    }

    /// Resets the direct QUIC progress tracker whenever the selected path changes
    /// or receives a QUIC datagram.
    fn reset_quic_progress(state: &mut PeerState) {
        state.direct_quic_tx_seen = state.direct_quic_tx;
        state.direct_quic_first_tx = None;
        state.direct_quic_second_tx = None;
    }

    /// The peer acknowledged QUIC that went over the selected path, although its
    /// own packets take another one. Without `heard` it had nothing to
    /// acknowledge: that hides no black hole, but it is no sign of life either.
    pub(super) fn on_delivered(&mut self, now: Instant, peer: NodeId, heard: bool) {
        if let Some(state) = self.peers.get_mut(&peer) {
            // While the peer does send over it, its packets tell sooner.
            let arrives = |c: &CandidateState| {
                Some(c.addr) == state.selected
                    && !c.quic_unproven
                    && c.last_quic_rx
                        .is_some_and(|at| now.saturating_duration_since(at) < ARRIVAL_WINDOW)
            };
            if state.candidates.iter().any(arrives) {
                return;
            }
            if !heard {
                Self::reset_quic_progress(state);
                return;
            }
            // Small packets also take the relay while the path is in doubt, and
            // their acknowledgements arrive a little later.
            let copied = state
                .dual_until
                .is_some_and(|until| now < until + SUSPECT_WINDOW);
            if copied || state.suspect_since.is_some() {
                return;
            }
            Self::reset_quic_progress(state);
            let selected = state.selected;
            if let Some(candidate) = state
                .candidates
                .iter_mut()
                .find(|c| Some(c.addr) == selected)
            {
                candidate.last_rx = Some(now);
            }
        }
    }

    /// Falls back to the relay when the selected direct path has gone silent
    /// or drops QUIC packets while still answering small probes.
    fn check_selected_alive(&mut self, state: &mut PeerState, now: Instant) {
        let Some(selected) = state.selected else {
            return;
        };
        let sent = state.direct_quic_tx.wrapping_sub(state.direct_quic_tx_seen);
        if sent > 0 {
            state.direct_quic_tx_seen = state.direct_quic_tx;
            match (state.direct_quic_first_tx, state.direct_quic_second_tx) {
                (None, _) => {
                    state.direct_quic_first_tx = Some(now);
                    state.direct_quic_burst = sent > 2;
                }
                (Some(first), None)
                    if now.saturating_duration_since(first) >= DIRECT_DEAD_AFTER =>
                {
                    // A lone trailing packet (such as a delayed ACK) before an
                    // idle period must not pair with the first packet of a much
                    // later burst to trigger an immediate stall.
                    state.direct_quic_first_tx = Some(now);
                    state.direct_quic_burst = sent > 2;
                }
                (Some(_), None) => state.direct_quic_second_tx = Some(now),
                (Some(_), Some(_)) => {}
            }
        }
        let quic_stalled = match (state.direct_quic_first_tx, state.direct_quic_second_tx) {
            (Some(first), Some(second)) => {
                now.saturating_duration_since(first) >= DIRECT_QUIC_BLACKHOLE_AFTER
                    && now.saturating_duration_since(second) >= Duration::from_secs(1)
            }
            _ => false,
        };
        let patient = state.patient_until > Some(now);
        let mut unanswered = !patient && Self::unanswered_since(state, now).is_some();
        let mut doubted = false;
        let silent = match state.candidates.iter().find(|c| c.addr == selected) {
            Some(candidate) => {
                let dead = candidate.is_silent(now);
                // A path in doubt that answered since is fine again; one that
                // stayed quiet for the suspect window is treated as dead.
                let heard_since_doubt = state
                    .suspect_since
                    .is_some_and(|since| candidate.last_rx.is_some_and(|last| last > since));
                if heard_since_doubt {
                    state.suspect_since = None;
                }
                doubted = !patient
                    && state.suspect_since.is_some_and(|since| {
                        now.saturating_duration_since(since) >= SUSPECT_WINDOW
                    });
                unanswered &= candidate.lost_probes()
                    && candidate.last_probe.is_some_and(|at| {
                        now.saturating_duration_since(at) >= candidate.answer_wait()
                    });
                dead || doubted || unanswered
            }
            None => true,
        };
        if !silent && !quic_stalled {
            return;
        }
        let pong_alive_without_quic = quic_stalled
            && state
                .candidates
                .iter()
                .find(|c| c.addr == selected)
                .is_some_and(|candidate| {
                    let never_received_quic_since_verify =
                        match (candidate.verified_at, candidate.last_quic_rx) {
                            (Some(verified), Some(quic)) => quic < verified,
                            (Some(_), None) => true,
                            _ => false,
                        };
                    let pong_during_stall = state.direct_quic_first_tx.is_some_and(|first| {
                        candidate.last_pong_rx.is_some_and(|pong| pong >= first)
                    });
                    never_received_quic_since_verify || pong_during_stall
                });
        if quic_stalled && !silent {
            debug!(
                peer = %state.key.short(),
                addr = %selected,
                cooldown = pong_alive_without_quic,
                "direct path made no QUIC progress; falling back"
            );
        } else {
            debug!(
                peer = %state.key.short(),
                addr = %selected,
                "direct path went silent; using the relay again"
            );
        }
        state.hasty = (doubted || unanswered).then_some((selected, now));
        for candidate in &mut state.candidates {
            if candidate.status == CandidateStatus::Verified && candidate.lost_probes() {
                candidate.status = CandidateStatus::Stale;
            }
        }
        let reason = if quic_stalled || unanswered {
            FallbackReason::DirectBlackhole
        } else if state.direct_send_error {
            FallbackReason::DirectSendError
        } else {
            FallbackReason::InitialProbing
        };
        Self::fall_back_to_relay(state, selected, now, pong_alive_without_quic, reason);
    }

    /// Marks `selected` stale (with optional black-hole cooldown) and drops back
    /// to the peer's home relay while resuming CALLME probing.
    fn fall_back_to_relay(
        state: &mut PeerState,
        selected: EndpointAddr,
        now: Instant,
        cooldown: bool,
        reason: FallbackReason,
    ) {
        if let Some(candidate) = state.candidates.iter_mut().find(|c| c.addr == selected) {
            if candidate.status == CandidateStatus::Verified {
                candidate.status = CandidateStatus::Stale;
            }
            candidate.peer_confirmed = false;
            // Only apply the cooldown when probes answered without QUIC
            // progress; a link that went completely silent recovers as soon as
            // the peer answers again.
            if cooldown {
                candidate.blackholed_until = Some(now + DIRECT_BLACKHOLE_COOLDOWN);
            }
        }
        state.selected = None;
        state.suspect_since = None;
        state.fallback_reason = Some(reason);
        Self::reset_quic_progress(state);
        state.probing_since = Some(now);
        state.next_callme = Some(now);
    }

    /// Puts the selected direct path in doubt and probes it.
    ///
    /// Called when the peer shows signs of having moved: it reached us from an
    /// address we had not verified, or it asked us to probe it again. If the
    /// old path still works the PING's answer clears the doubt; if not, the
    /// path is abandoned after the suspect window. Small packets go both ways
    /// meanwhile.
    fn suspect_selected(&mut self, state: &mut PeerState, now: Instant, out: &mut Vec<Outbound>) {
        let Some(selected) = state.selected else {
            return;
        };
        state.dual_until = Some(now + DUAL_SEND_WINDOW);
        if state.suspect_since.is_some() {
            return;
        }
        state.suspect_since = Some(now);
        if let Some(index) = state.candidates.iter().position(|c| c.addr == selected) {
            self.send_ping(state, index, now, true, true, out);
        }
    }

    /// Picks the direct path with the lowest smoothed RTT, with hysteresis.
    fn reselect(&mut self, state: &mut PeerState, now: Instant) {
        let current = state.selected;
        let current_state = current
            .and_then(|addr| state.candidates.iter().find(|c| c.addr == addr))
            .filter(|candidate| is_working(candidate, now))
            .and_then(|candidate| {
                // Authenticated direct QUIC still arriving on the current path
                // keeps us where we are. It never makes another candidate win:
                // the engine cannot say which address the packets came on, and
                // a one-way switch needs a signed PING from the new one.
                let delivering = candidate
                    .last_quic_rx
                    .is_some_and(|last| now.saturating_duration_since(last) < DIRECT_DEAD_AFTER);
                candidate
                    .srtt_ms
                    .map(|rtt| (rtt, candidate.peer_confirmed || delivering))
            });

        if let (Some(current_addr), Some((current_rtt, current_confirmed))) =
            (current, current_state)
        {
            let mut best: Option<(EndpointAddr, u32, bool)> = None;
            for candidate in &state.candidates {
                if candidate.addr == current_addr || !is_working(candidate, now) {
                    continue;
                }
                let rtt = candidate.srtt_ms.unwrap_or(u32::MAX);
                let confirmed = candidate.peer_confirmed;
                let same_family = candidate.addr.ip().is_ipv6() == current_addr.ip().is_ipv6();
                let confirmed_upgrade = confirmed && !current_confirmed;
                let ipv6_upgrade =
                    candidate.addr.ip().is_ipv6() && current_addr.ip().is_ipv4() && confirmed;
                let faster = same_family
                    && u64::from(rtt) * 100 < u64::from(current_rtt) * SWITCH_HYSTERESIS_PERCENT;
                if !(confirmed_upgrade || ipv6_upgrade || faster) {
                    continue;
                }
                let rank = |confirmed: bool, addr: EndpointAddr, rtt: u32| {
                    (!confirmed, addr.ip().is_ipv4(), rtt, addr)
                };
                if best.is_none_or(|(best_addr, best_rtt, best_confirmed)| {
                    rank(confirmed, candidate.addr, rtt) < rank(best_confirmed, best_addr, best_rtt)
                }) {
                    best = Some((candidate.addr, rtt, confirmed));
                }
            }
            if let Some((addr, _, _)) = best {
                debug!(
                    peer = %state.key.short(),
                    from = %current_addr,
                    to = %addr,
                    "switching to a faster direct path"
                );
                state.selected = Some(addr);
                state.fallback_reason = None;
                state.direct_send_error = false;
                Self::reset_quic_progress(state);
            }
            return;
        }

        let next = best_candidate(&state.candidates, now, None).map(|(addr, _)| addr);
        if state.selected != next {
            state.selected = next;
            state.suspect_since = None;
            Self::reset_quic_progress(state);
            if let Some(addr) = next {
                let hasty = state.hasty.take().is_some_and(|(left, at)| {
                    left == addr && now.saturating_duration_since(at) < HASTY_WINDOW
                });
                if hasty {
                    state.patient_until = Some(now + PATIENCE);
                }
                state.fallback_reason = None;
                state.direct_send_error = false;
                debug!(peer = %state.key.short(), addr = %addr, "using a direct path");
            }
        }
    }

    /// Drops probes that can no longer be answered and counts them as failures.
    fn expire_pending(&mut self, state: &mut PeerState, now: Instant) {
        let window = Duration::from_secs(PONG_WINDOW_SECS);
        let mut expired: Vec<EndpointAddr> = Vec::new();
        state.pending.retain(|probe| {
            if now.saturating_duration_since(probe.sent_at) > window {
                expired.push(probe.addr);
                false
            } else {
                true
            }
        });
        for addr in expired {
            if let Some(index) = state
                .candidates
                .iter()
                .position(|candidate| candidate.addr == addr)
            {
                let peer = state.key;
                let candidate = &mut state.candidates[index];
                self.note_probe_failure(peer, candidate, now);
            }
        }
    }

    /// Sends a PING for one candidate.
    ///
    /// The force flag bypasses the probe backoff; a CALLME from the peer is
    /// fresh information and must not wait for an old backoff to expire.
    ///
    /// The reactive flag marks a probe sent because the peer just proved the
    /// path is worth confirming. It may exceed the candidate's steady probe
    /// rate once; the global outbound bucket still applies.
    fn send_ping(
        &mut self,
        state: &mut PeerState,
        index: usize,
        now: Instant,
        force: bool,
        reactive: bool,
        out: &mut Vec<Outbound>,
    ) -> bool {
        if !force {
            let backoff = state.candidates[index].backoff_until;
            if backoff.is_some_and(|until| now < until) {
                return false;
            }
        }
        // Probes that answer a peer (its PING or CALLME) draw from their own
        // budget: background probing of a large map would otherwise use the
        // shared one up and leave a newly arrived peer's path one-sided.
        // The path in use needs its probes to stay in use, and its own limit
        // below is enough for it.
        let in_use = state.selected == Some(state.candidates[index].addr);
        let budget = if reactive {
            &mut self.reactive_pings
        } else {
            &mut self.outbound_pings
        };
        if !in_use && !budget.allow(now) {
            self.stats.dropped_rate_limited += 1;
            return false;
        }

        let peer = state.key;
        let candidate = &mut state.candidates[index];
        if reactive {
            candidate.probe_bucket.take_reactive(now);
        } else if !candidate.probe_bucket.allow(now) {
            self.stats.dropped_rate_limited += 1;
            return false;
        }
        // Retransmitting after an unanswered RTT window retires the aged probe;
        // keeping younger probes alive prevents concurrent reactive probes
        // (e.g. from an inbound PING) from invalidating an in-flight PONG.
        let answer_wait = candidate.answer_wait();
        if let Some(position) = state.pending.iter().position(|probe| {
            probe.addr == candidate.addr
                && now.saturating_duration_since(probe.sent_at) >= answer_wait
        }) {
            state.pending.remove(position);
            self.note_probe_failure(peer, candidate, now);
        }
        let for_addr = state
            .pending
            .iter()
            .filter(|probe| probe.addr == candidate.addr)
            .count();
        if for_addr >= MAX_PENDING_PER_ADDRESS {
            if let Some(position) = state
                .pending
                .iter()
                .position(|probe| probe.addr == candidate.addr)
            {
                state.pending.remove(position);
            }
        }

        let mut tx_id = [0u8; TX_ID_LEN];
        if getrandom::getrandom(&mut tx_id).is_err() {
            self.stats.dropped_unexpected += 1;
            return false;
        }
        let mut ping = Ping::new(tx_id, self.local, peer, unix_seconds(), candidate.addr);
        let signature = self.key_pair.sign(&ping.signing_bytes());
        ping.sig.copy_from_slice(signature.as_ref());
        let datagram = ping.encode();

        if candidate.status == CandidateStatus::Unknown {
            candidate.status = CandidateStatus::Probing;
        }
        if let (Some(last), Some(_)) = (candidate.last_probe, candidate.verified_at) {
            // One that was sent just now may still be answered.
            if now.saturating_duration_since(last) >= answer_wait {
                let answered = candidate.last_pong_rx.is_some_and(|pong| pong >= last);
                candidate.answers.push(answered);
            }
        }
        let heard = candidate.last_rx.is_some() && candidate.last_rx >= candidate.last_probe;
        candidate.unheard = if heard {
            1
        } else {
            candidate.unheard.saturating_add(1)
        };
        candidate.last_probe = Some(now);
        state.pending.push(PendingProbe {
            tx_id,
            addr: candidate.addr,
            sent_at: now,
        });
        if state.pending.len() > MAX_CANDIDATES * 2 {
            state.pending.remove(0);
        }
        self.stats.pings_sent += 1;
        out.push(Outbound::Direct {
            to: candidate.addr,
            datagram,
        });
        true
    }

    /// Sends a CALLME with our candidates to one peer through the relay.
    fn send_callme(
        &mut self,
        state: &mut PeerState,
        now: Instant,
        out: &mut Vec<Outbound>,
    ) -> bool {
        if self.local_candidates.is_empty() {
            return false;
        }
        if !state.callme_bucket.allow(now) {
            self.stats.dropped_rate_limited += 1;
            return false;
        }
        let candidates: Vec<Candidate> = self
            .local_candidates
            .iter()
            .take(MAX_CANDIDATES)
            .map(|endpoint| Candidate {
                kind: endpoint.kind,
                addr: endpoint.addr,
            })
            .collect();
        let mut callme = Callme::new(self.local, state.key, unix_seconds(), candidates);
        let Ok(signing) = callme.signing_bytes() else {
            self.stats.dropped_unexpected += 1;
            return false;
        };
        let signature = self.key_pair.sign(&signing);
        callme.sig.copy_from_slice(signature.as_ref());
        let Ok(datagram) = callme.encode() else {
            self.stats.dropped_unexpected += 1;
            return false;
        };
        self.stats.callmes_sent += 1;
        out.push(Outbound::Relay {
            to: state.key,
            datagram,
        });
        true
    }

    /// Validates and answers a PING.
    fn handle_ping(
        &mut self,
        now: Instant,
        source: EndpointAddr,
        datagram: &[u8],
        relayed_from: Option<NodeId>,
        out: &mut Vec<Outbound>,
    ) {
        let Ok(ping) = Ping::decode(datagram) else {
            self.stats.dropped_framing += 1;
            return;
        };
        if ping.from == self.local || !self.map.contains_key(&ping.from) {
            self.stats.dropped_not_in_map += 1;
            return;
        }
        if relayed_from.is_some_and(|peer| peer != ping.from) {
            self.stats.dropped_unexpected += 1;
            return;
        }
        let rate_source = RateSource::of(source, relayed_from);
        if !self.source_limiter.allow(now, rate_source) {
            self.stats.dropped_rate_limited += 1;
            return;
        }
        if ping.to != self.local {
            self.stats.dropped_not_for_us += 1;
            return;
        }
        // A direct reverse PING may also name the source address that this
        // same peer reported seeing us from in a verified PONG. That covers
        // NAT layers or address families that no relay observed, without
        // accepting arbitrary targets from other peers or publishing them.
        let peer_observed = relayed_from.is_none()
            && self.peers.get(&ping.from).is_some_and(|state| {
                state
                    .candidates
                    .iter()
                    .any(|candidate| candidate.observed_by_peer == Some(ping.target_addr))
            });
        if !peer_observed
            && !self.local_base.iter().any(|candidate| {
                candidate.kind != EndpointKind::Manual
                    && (candidate.addr == ping.target_addr
                        || (candidate.kind == EndpointKind::Reflexive
                            && candidate.addr.ip() == ping.target_addr.ip()))
            })
            && !self
                .learned_reflexive
                .iter()
                .any(|(addr, _)| *addr == ping.target_addr)
        {
            self.stats.dropped_not_for_us += 1;
            return;
        }
        let wall_now = unix_seconds();
        if ping.ts.abs_diff(wall_now) > TIMESTAMP_WINDOW_SECS {
            self.stats.dropped_stale_timestamp += 1;
            return;
        }
        if !verify(ping.from, &ping.signing_bytes(), &ping.sig) {
            self.stats.dropped_bad_signature += 1;
            return;
        }
        // The reply bucket is charged before the replay table is consulted, so
        // a flood that is already over the per-peer answer rate costs one bucket
        // lookup and no scan of the replay table.
        let reply = self
            .reply
            .entry(ping.from)
            .or_insert_with(|| ReplyBuckets::new(now));
        if !reply.ping_reply.allow(now) {
            self.stats.dropped_rate_limited += 1;
            return;
        }
        // A replayed PING must not produce a second PONG (or a second probe
        // back and its side effects) while it is inside the timestamp window.
        // The timestamp is valid through the end of its last accepted second.
        let remaining = ping.ts.saturating_add(TIMESTAMP_WINDOW_SECS) - wall_now;
        let expires_at = now + Duration::from_secs(remaining + 1);
        if !self
            .ping_replay
            .accept(now, expires_at, ping.from, ping.tx_id)
        {
            self.stats.dropped_replayed_ping += 1;
            return;
        }
        self.source_limiter.refund(rate_source);

        // The answer goes back the way the question came, so a relayed PING is
        // answered through the relay and a direct one straight to its source.
        let mut pong = Pong::new(ping.tx_id, self.local, ping.from, source);
        let signature = self.key_pair.sign(&pong.signing_bytes());
        pong.sig.copy_from_slice(signature.as_ref());
        let datagram = pong.encode();
        self.stats.pongs_sent += 1;
        out.push(match relayed_from {
            Some(peer) => Outbound::Relay { to: peer, datagram },
            None => Outbound::Direct {
                to: source,
                datagram,
            },
        });

        // Send the PONG first so the peer can learn its reflexive address
        // before the reverse probe names it. A relay address is not a candidate.
        if relayed_from.is_none() {
            self.learn_candidate_from_source(now, ping.from, source, out);
        }
    }

    /// Validates and applies a PONG, which verifies one candidate address.
    fn handle_pong(&mut self, now: Instant, source: EndpointAddr, datagram: &[u8]) {
        let Ok(pong) = Pong::decode(datagram) else {
            self.stats.dropped_framing += 1;
            return;
        };
        if pong.from == self.local || !self.map.contains_key(&pong.from) {
            self.stats.dropped_not_in_map += 1;
            return;
        }
        if pong.to != self.local {
            self.stats.dropped_not_for_us += 1;
            return;
        }
        // A PONG answers exactly one PING, sent to exactly this address. Only
        // that one is worth a signature check, which costs far more than the
        // datagram did.
        let Some(position) = self.peers.get(&pong.from).and_then(|state| {
            state
                .pending
                .iter()
                .position(|probe| probe.tx_id == pong.tx_id && probe.addr == source)
        }) else {
            self.stats.dropped_unexpected += 1;
            return;
        };
        let rate_source = RateSource::of(source, None);
        if !self.source_limiter.allow(now, rate_source) {
            self.stats.dropped_rate_limited += 1;
            return;
        }
        if !verify(pong.from, &pong.signing_bytes(), &pong.sig) {
            self.stats.dropped_bad_signature += 1;
            return;
        }
        self.source_limiter.refund(rate_source);
        let Some(mut state) = self.peers.remove(&pong.from) else {
            return;
        };
        // Single use: the matching probe is removed here.
        let probe = state.pending.remove(position);
        if now.saturating_duration_since(probe.sent_at) > Duration::from_secs(PONG_WINDOW_SECS) {
            self.store_peer(state);
            self.stats.dropped_unexpected += 1;
            return;
        }
        let Some(index) = state
            .candidates
            .iter()
            .position(|candidate| candidate.addr == probe.addr)
        else {
            self.store_peer(state);
            self.stats.dropped_unexpected += 1;
            return;
        };
        if !state.candidates[index].pong_bucket.allow(now) {
            self.store_peer(state);
            self.stats.dropped_rate_limited += 1;
            return;
        }

        let sample = rtt_millis(now.saturating_duration_since(probe.sent_at));
        let newly_verified = state.candidates[index].status != CandidateStatus::Verified;
        let blackholed = state.candidates[index]
            .blackholed_until
            .is_some_and(|until| now < until);
        {
            let candidate = &mut state.candidates[index];
            candidate.srtt_ms = Some(match candidate.srtt_ms {
                None => sample,
                Some(previous) => {
                    let smoothed = (u64::from(previous) * 7 + u64::from(sample)) / 8;
                    u32::try_from(smoothed).unwrap_or(u32::MAX)
                }
            });
            candidate.rtts.push(f64::from(sample));
            if newly_verified {
                candidate.answers.skip_outage();
            }
            candidate.status = CandidateStatus::Verified;
            candidate.last_rx = Some(now);
            candidate.last_pong_rx = Some(now);
            if !blackholed {
                candidate.verified_at = Some(now);
            }
            if usable(pong.observed_addr) {
                candidate.observed_by_peer = Some(pong.observed_addr);
            }
            candidate.failures = 0;
            candidate.backoff_until = None;
        }
        self.stats.pongs_accepted += 1;
        self.index_candidate(pong.from, probe.addr);
        // An endpoint reported by a peer may only become a reflexive candidate
        // when a relay independently observed this node from an address of the
        // same family; otherwise a peer could publish an arbitrary address in
        // our name.
        if self.observed_ips.contains(&pong.observed_addr.ip()) {
            // Only to publish: the address is not new, just unknown so far.
            if self.learn_reflexive(pong.observed_addr, now) {
                self.local_changed = true;
            }
        } else if !pong.observed_addr.is_unspecified() {
            self.stats.dropped_unconfirmed_reflexive += 1;
            debug!(
                addr = %pong.observed_addr,
                "ignored a reflexive address that no relay confirmed"
            );
        }
        if newly_verified && !blackholed {
            self.prefer_fresh_path(&mut state, probe.addr, probe.sent_at);
        }
        self.reselect(&mut state, now);
        debug!(peer = %pong.from.short(), addr = %probe.addr, "direct path verified");
        self.store_peer(state);
    }

    /// Moves to a path that just got verified when the selected one has gone
    /// quiet in the meantime.
    ///
    /// The usual reason is that the peer changed networks: the new address
    /// answered, while nothing has arrived on the old one since the probe was
    /// sent. Waiting for the old path's dead-path window would black-hole
    /// traffic for seconds. The old path is marked stale so the hysteresis
    /// does not switch back to it; a packet arriving on it revives it.
    fn prefer_fresh_path(
        &mut self,
        state: &mut PeerState,
        fresh: EndpointAddr,
        probed_at: Instant,
    ) {
        let Some(current) = state.selected else {
            return;
        };
        if current == fresh {
            return;
        }
        // Cross-family upgrades wait for symmetric confirmation in `reselect`
        // so an unconfirmed IPv6 PONG from a concurrent CALLME reprobe cannot
        // mark a working IPv4 path stale within milliseconds.
        if current.ip().is_ipv6() != fresh.ip().is_ipv6() {
            return;
        }
        let fresh_confirmed = state
            .candidates
            .iter()
            .find(|c| c.addr == fresh)
            .is_some_and(|c| c.peer_confirmed);
        if !fresh_confirmed {
            return;
        }
        let Some(old) = state.candidates.iter_mut().find(|c| c.addr == current) else {
            return;
        };
        if old.last_rx.is_some_and(|last| last >= probed_at) {
            return;
        }
        old.status = CandidateStatus::Stale;
        old.peer_confirmed = false;
        debug!(
            peer = %state.key.short(),
            from = %current,
            to = %fresh,
            "the direct path went quiet while a new one answered; switching"
        );
        state.selected = Some(fresh);
        state.suspect_since = None;
        state.fallback_reason = None;
        state.direct_send_error = false;
        Self::reset_quic_progress(state);
    }

    /// Validates and acts on a CALLME that arrived through the relay.
    fn handle_callme(
        &mut self,
        now: Instant,
        peer: NodeId,
        payload: &[u8],
        out: &mut Vec<Outbound>,
    ) {
        let Ok(callme) = Callme::decode(payload) else {
            self.stats.dropped_framing += 1;
            return;
        };
        if callme.from == self.local || !self.map.contains_key(&callme.from) {
            self.stats.dropped_not_in_map += 1;
            return;
        }
        if callme.from != peer {
            self.stats.dropped_unexpected += 1;
            return;
        }
        if !self.source_limiter.allow(now, RateSource::Relayed(peer)) {
            self.stats.dropped_rate_limited += 1;
            return;
        }
        if callme.to != self.local {
            self.stats.dropped_not_for_us += 1;
            return;
        }
        if timestamp_off(callme.ts) > TIMESTAMP_WINDOW_SECS {
            self.stats.dropped_stale_timestamp += 1;
            return;
        }
        let Ok(signing) = callme.signing_bytes() else {
            self.stats.dropped_framing += 1;
            return;
        };
        if !verify(callme.from, &signing, &callme.sig) {
            self.stats.dropped_bad_signature += 1;
            return;
        }
        let accepted = self
            .reply
            .entry(peer)
            .or_insert_with(|| ReplyBuckets::new(now));
        if !accepted.callme_accept.allow(now) {
            self.stats.dropped_rate_limited += 1;
            return;
        }
        self.stats.callmes_accepted += 1;

        let mut state = self
            .peers
            .remove(&peer)
            .unwrap_or_else(|| PeerState::new(peer, now));
        state.called(callme.candidates.iter().map(|c| c.addr).collect());
        // In the economy mode a connection without a flow stays on the relay:
        // a peer that wants a direct path for a new flow opens a stream, and
        // that makes this side flow too. A peer without a connection to us is
        // still answered, because it is about to dial.
        if self.economy && state.active && !state.flowing {
            self.store_peer(state);
            return;
        }
        if let Some(map_peer) = self.map.get(&peer) {
            let endpoints = map_peer.endpoints.clone();
            state.home_relay = map_peer.home_relay.clone();
            for endpoint in &endpoints {
                self.ensure_candidate(&mut state, endpoint.addr, now);
            }
        }
        // A CALLME means the peer has no direct path to us, so ours to it may
        // be one-sided or gone too.
        self.suspect_selected(&mut state, now, out);
        for offered in &callme.candidates {
            let Some(index) = self.ensure_candidate(&mut state, offered.addr, now) else {
                continue;
            };
            let due = {
                let candidate = &state.candidates[index];
                let probed_now = candidate.last_probe == Some(now);
                !probed_now
                    && (candidate.status != CandidateStatus::Verified
                        || candidate.last_probe.is_none_or(|last| {
                            now.saturating_duration_since(last) >= CALLME_REPROBE_AFTER
                        }))
            };
            if due {
                // An answer to the peer's CALLME: the punch only works while
                // both sides probe at the same moment.
                self.send_ping(&mut state, index, now, true, true, out);
            }
        }
        self.store_peer(state);
    }

    /// Records the source of a valid PING as a candidate and probes it back.
    ///
    /// The candidate list is bounded and the probe goes through the normal
    /// outbound buckets, so a peer cannot use this to make the node allocate or
    /// send without bound.
    fn learn_candidate_from_source(
        &mut self,
        now: Instant,
        peer: NodeId,
        source: EndpointAddr,
        out: &mut Vec<Outbound>,
    ) {
        if !usable(source) {
            return;
        }
        let Some(mut state) = self.peers.remove(&peer) else {
            return;
        };
        let known = state
            .candidates
            .iter()
            .any(|candidate| candidate.addr == source);
        if let Some(index) = self.ensure_candidate(&mut state, source, now) {
            if !known {
                self.stats.learned_candidates += 1;
            }
            state.candidates[index].peer_confirmed = true;
            // A PING is fresh evidence that the path is worth confirming, and it
            // proves the peer reaches us from there. A probe back is what
            // verifies the reverse direction; a lost first probe must not cost a
            // whole refill interval, so this one is reactive.
            if state.candidates[index].status == CandidateStatus::Verified {
                self.reselect(&mut state, now);
            } else {
                self.send_ping(&mut state, index, now, true, true, out);
                // The peer reaches us from an address we never verified while
                // we use another one: it has probably moved.
                if state.selected.is_some_and(|selected| selected != source) {
                    self.suspect_selected(&mut state, now, out);
                }
            }
        }
        self.store_peer(state);
    }

    /// Adds a candidate if there is room, dropping a useless one to make room.
    fn ensure_candidate(
        &mut self,
        state: &mut PeerState,
        addr: EndpointAddr,
        now: Instant,
    ) -> Option<usize> {
        if !usable(addr) {
            return None;
        }
        if let Some(index) = state
            .candidates
            .iter()
            .position(|candidate| candidate.addr == addr)
        {
            return Some(index);
        }
        if state.candidates.len() < MAX_CANDIDATES {
            state.candidates.push(CandidateState::new(addr, now));
            return Some(state.candidates.len() - 1);
        }
        let selected = state.selected;
        let replacement = state
            .candidates
            .iter()
            .position(|candidate| candidate.status == CandidateStatus::Failed)
            .or_else(|| {
                state
                    .candidates
                    .iter()
                    .position(|candidate| candidate.status == CandidateStatus::Unknown)
            })
            .or_else(|| {
                state.candidates.iter().position(|candidate| {
                    candidate.status == CandidateStatus::Stale && selected != Some(candidate.addr)
                })
            })
            .or_else(|| {
                // Evict an unconfirmed, lower-priority, or oldest Probing entry
                // rather than silently dropping a live inbound PING source or
                // rotated endpoint when all 16 slots are still probing.
                state
                    .candidates
                    .iter()
                    .enumerate()
                    .filter(|(_, candidate)| {
                        candidate.status == CandidateStatus::Probing
                            && selected != Some(candidate.addr)
                    })
                    .max_by_key(|(_, candidate)| {
                        (
                            Reverse(candidate.peer_confirmed),
                            candidate.failures,
                            addr_scope_rank(candidate.addr.ip()),
                            Reverse(candidate.last_probe),
                        )
                    })
                    .map(|(index, _)| index)
            })?;
        let dropped = state.candidates[replacement].addr;
        state.candidates[replacement] = CandidateState::new(addr, now);
        state.pending.retain(|probe| probe.addr != dropped);
        self.unindex_candidate(state.key, dropped);
        Some(replacement)
    }

    /// Remembers that a probe went unanswered and backs the candidate off.
    fn note_probe_failure(&mut self, peer: NodeId, candidate: &mut CandidateState, now: Instant) {
        // A path that is still delivering traffic is not dead just because one
        // answer was lost.
        if candidate
            .last_rx
            .is_some_and(|last| now.saturating_duration_since(last) < DIRECT_DEAD_AFTER)
        {
            return;
        }
        candidate.failures = candidate.failures.saturating_add(1);
        if candidate.failures < PROBE_FAILURES_BEFORE_BACKOFF {
            return;
        }
        candidate.status = CandidateStatus::Failed;
        candidate.peer_confirmed = false;
        let steps = (candidate.failures - PROBE_FAILURES_BEFORE_BACKOFF).min(PROBE_BACKOFF_STEPS);
        let backoff = PROBE_BACKOFF_BASE
            .saturating_mul(1u32 << steps)
            .min(PROBE_BACKOFF_MAX);
        candidate.backoff_until = Some(now + backoff);
        self.unindex_candidate(peer, candidate.addr);
    }

    /// Binds a verified address to its peer for inbound attribution.
    fn index_candidate(&mut self, peer: NodeId, addr: EndpointAddr) {
        // Two peers claiming one address is a map anomaly; the first binding
        // wins so that a later peer cannot redirect another peer's datagrams.
        self.addr_index.entry(addr).or_insert(peer);
    }

    fn unindex_candidate(&mut self, peer: NodeId, addr: EndpointAddr) {
        if self.addr_index.get(&addr) == Some(&peer) {
            self.addr_index.remove(&addr);
        }
    }

    /// Puts a peer's state back and records whether the periodic step has
    /// work for it.
    fn store_peer(&mut self, state: PeerState) {
        let busy = state.active || state.selected.is_some() || !state.pending.is_empty();
        if busy {
            self.busy.insert(state.key);
        } else {
            self.busy.remove(&state.key);
        }
        self.peers.insert(state.key, state);
    }

    fn remove_peer(&mut self, key: &NodeId) {
        self.busy.remove(key);
        if let Some(state) = self.peers.remove(key) {
            for candidate in &state.candidates {
                self.unindex_candidate(*key, candidate.addr);
            }
        }
        self.reply.remove(key);
    }

    /// Sets the local addresses relays observed for this node.
    ///
    /// A PONG-observed address whose IP is not in this set is not published:
    /// the relay's observation is the independent confirmation that the address
    /// belongs to us. Reports whether the published candidate set changed.
    pub fn set_observed_ips(
        &mut self,
        now: Instant,
        ips: impl IntoIterator<Item = IpAddr>,
    ) -> bool {
        // Extended, not collected: collecting a set compiles in a stable sort.
        let mut next = BTreeSet::new();
        next.extend(ips);
        if next == self.observed_ips {
            return false;
        }
        self.observed_ips = next;
        self.learned_reflexive
            .retain(|(addr, _)| self.observed_ips.contains(&addr.ip()));
        let changed = self.rebuild_local_candidates();
        if changed {
            self.on_local_change(now);
        }
        changed
    }

    /// Adds a reflexive address learned from a PONG and reports a change.
    fn learn_reflexive(&mut self, addr: EndpointAddr, now: Instant) -> bool {
        let learned = &mut self.learned_reflexive;
        if let Some(known) = learned.iter_mut().find(|(known, _)| *known == addr) {
            known.1 = now;
            return false;
        }
        if !usable(addr) || self.local_candidates.iter().any(|known| known.addr == addr) {
            return false;
        }
        if learned.len() >= MAX_LEARNED_REFLEXIVE {
            // A NAT with a port for each destination has more than fit; they
            // must not take turns.
            let oldest = (0..learned.len()).min_by_key(|index| learned[*index].1);
            match oldest.filter(|index| {
                now.saturating_duration_since(learned[*index].1) >= LEARNED_REFLEXIVE_AGE
            }) {
                Some(index) => learned.remove(index),
                None => return false,
            };
        }
        learned.insert(0, (addr, now));
        self.rebuild_local_candidates()
    }

    /// Recomputes the published candidate set and reports whether it changed.
    fn rebuild_local_candidates(&mut self) -> bool {
        let mut merged: Vec<Endpoint> = self.local_base.clone();
        for (addr, _) in &self.learned_reflexive {
            if usable(*addr) {
                merged.push(Endpoint {
                    addr: *addr,
                    kind: EndpointKind::Reflexive,
                });
            }
        }
        let merged = select_bounded_candidates(&merged, &self.hints);
        let changed = merged != self.local_candidates;
        self.local_candidates = merged;
        changed
    }

    /// Handles a local candidate change: probes restart from the new address.
    fn on_local_change(&mut self, now: Instant) {
        self.local_changed = true;
        let keys: Vec<NodeId> = self.peers.keys().copied().collect();
        for key in keys {
            let Some(mut state) = self.peers.remove(&key) else {
                continue;
            };
            // Probes sent from the previous address can no longer be answered,
            // and every candidate has to be probed again from the new one.
            // Only a network change starts a new address: what was sent or
            // verified since the last one already used the current address,
            // and the candidate change that follows it (the relay reporting
            // the new reflexive address) must not undo that work.
            let epoch = self.network_epoch;
            let current = |at: Instant| epoch.is_none_or(|epoch| at >= epoch);
            state.pending.retain(|probe| current(probe.sent_at));
            let keep_selected = state
                .selected
                .and_then(|addr| state.candidates.iter().find(|c| c.addr == addr))
                .and_then(|candidate| candidate.verified_at)
                .is_some_and(current);
            for candidate in &mut state.candidates {
                candidate.last_probe = None;
                // A selected path was verified from the old address; the peer's
                // mapping back to us is gone with it, so use the relay until a
                // PONG verifies a path again.
                if !keep_selected && state.selected == Some(candidate.addr) {
                    candidate.status = CandidateStatus::Stale;
                }
            }
            if !keep_selected {
                state.selected = None;
                state.suspect_since = None;
                Self::reset_quic_progress(&mut state);
            }
            if self.probes(&state) {
                state.next_callme = Some(now);
            }
            self.store_peer(state);
        }
    }
}

/// True when an address can be a usable candidate.
///
/// Loopback, link-local, unspecified, broadcast and multicast addresses never
/// name a peer reachable across a network, so probing them would only waste
/// packets and advertise addresses nobody can use.
fn usable(addr: EndpointAddr) -> bool {
    if addr.is_unspecified() {
        return false;
    }
    match addr.ip() {
        IpAddr::V4(ip) => {
            !(ip.is_loopback()
                || ip.is_link_local()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.octets() == [255, 255, 255, 255]
                || ip.octets()[0] == 0)
        }
        // Only link-local IPv6 addresses are unusable; a global or unique-local
        // address names a peer the same way an IPv4 one does.
        IpAddr::V6(ip) => {
            !(ip.is_loopback()
                || ip.is_unspecified()
                || ip.is_multicast()
                || ip.is_unicast_link_local())
        }
    }
}

/// Publish order of candidate kinds: reflexive, manual, host.
fn publish_rank(kind: EndpointKind) -> u8 {
    match kind {
        EndpointKind::Reflexive => 0,
        EndpointKind::Manual => 1,
        EndpointKind::Host => 2,
    }
}

/// Returns true for IPv6 Unique Local Addresses (`fc00::/7`).
fn is_ula_v6(ip: Ipv6Addr) -> bool {
    (ip.segments()[0] & 0xfe00) == 0xfc00
}

/// Returns true for IPv4 shared CGNAT addresses (`100.64.0.0/10`).
fn is_cgnat_v4(ip: Ipv4Addr) -> bool {
    let octets = ip.octets();
    octets[0] == 100 && (octets[1] & 0xc0) == 64
}

/// Slots reserved for each IP address family (IPv4 and IPv6) before filling
/// the remaining capacity under [`MAX_CANDIDATES`] in global priority order.
///
/// Guarantees neither family can crowd the other out when a host accumulates
/// many addresses of one family.
const RESERVED_PER_FAMILY: usize = 4;

/// Scope preference for ordering candidates before truncating to 16 entries.
///
/// Stable public/global addresses sort ahead of temporary IPv6 and private LAN
/// IPv4 addresses, which sort ahead of shared CGNAT (`100.64.0.0/10`) and IPv6
/// ULA (`fc00::/7`).
pub(crate) fn addr_scope_rank(ip: IpAddr) -> u8 {
    match ip {
        IpAddr::V4(v4) if is_cgnat_v4(v4) => 2,
        IpAddr::V4(v4) if v4.is_private() => 1,
        IpAddr::V6(v6) if is_ula_v6(v6) => 3,
        _ => 0,
    }
}

pub(crate) fn addr_scope_rank_with(ip: IpAddr, temporary_v6: &HashSet<Ipv6Addr>) -> u8 {
    match ip {
        IpAddr::V6(v6) if !is_ula_v6(v6) && temporary_v6.contains(&v6) => 1,
        _ => addr_scope_rank(ip),
    }
}

/// What the OS says about the local addresses, to choose which ones to publish.
#[derive(Debug, Clone, Default)]
pub(crate) struct AddrHints {
    /// Temporary (privacy) IPv6 addresses.
    pub(crate) temporary_v6: HashSet<Ipv6Addr>,
    /// The addresses the host sends from by default. They come first among
    /// addresses of the same scope: on a host with many container networks the
    /// bridge addresses would otherwise push out the one its LAN can reach.
    pub(crate) outgoing: Vec<IpAddr>,
}

/// Sort key shared by local candidate collection and outbound candidate pruning.
pub(crate) fn publish_sort_key_with(
    endpoint: &Endpoint,
    hints: &AddrHints,
) -> (u8, u8, bool, EndpointAddr) {
    let ip = endpoint.addr.ip();
    (
        publish_rank(endpoint.kind),
        addr_scope_rank_with(ip, &hints.temporary_v6),
        !hints.outgoing.contains(&ip),
        endpoint.addr,
    )
}

/// Deduplicates usable endpoints (keeping the highest-priority `EndpointKind`
/// per socket address), sorts by priority/scope, and caps at [`MAX_CANDIDATES`]
/// while reserving up to [`RESERVED_PER_FAMILY`] slots per address family.
pub(crate) fn select_bounded_candidates(
    endpoints: &[Endpoint],
    hints: &AddrHints,
) -> Vec<Endpoint> {
    let mut unique: Vec<Endpoint> = Vec::new();
    for endpoint in endpoints {
        if !usable(endpoint.addr) {
            continue;
        }
        if let Some(existing) = unique.iter_mut().find(|known| known.addr == endpoint.addr) {
            if publish_rank(endpoint.kind) < publish_rank(existing.kind) {
                existing.kind = endpoint.kind;
            }
        } else {
            unique.push(endpoint.clone());
        }
    }
    latchet_proto::sort::sort_by(&mut unique, |left, right| {
        publish_sort_key_with(left, hints).cmp(&publish_sort_key_with(right, hints))
    });
    if unique.len() <= MAX_CANDIDATES {
        return unique;
    }

    let mut keep = vec![false; unique.len()];
    let mut kept = 0usize;
    let mut v4_reserved = 0usize;
    let mut v6_reserved = 0usize;
    for (idx, endpoint) in unique.iter().enumerate() {
        match endpoint.addr.ip() {
            IpAddr::V4(_) if v4_reserved < RESERVED_PER_FAMILY => {
                keep[idx] = true;
                v4_reserved += 1;
                kept += 1;
            }
            IpAddr::V6(_) if v6_reserved < RESERVED_PER_FAMILY => {
                keep[idx] = true;
                v6_reserved += 1;
                kept += 1;
            }
            _ => {}
        }
    }
    for (idx, _) in unique.iter().enumerate() {
        if kept >= MAX_CANDIDATES {
            break;
        }
        if !keep[idx] {
            keep[idx] = true;
            kept += 1;
        }
    }
    unique
        .into_iter()
        .enumerate()
        .filter_map(|(idx, endpoint)| keep[idx].then_some(endpoint))
        .collect()
}

/// Filters and deduplicates a peer's published candidate list.
fn sanitize_endpoints(endpoints: &[Endpoint]) -> Vec<Endpoint> {
    select_bounded_candidates(endpoints, &AddrHints::default())
}

/// True when a candidate is verified, not cooling down from a QUIC black hole,
/// and recently alive.
fn is_working(candidate: &CandidateState, now: Instant) -> bool {
    candidate.status == CandidateStatus::Verified
        && candidate.blackholed_until.is_none_or(|until| now >= until)
        && !candidate.is_silent(now)
}

/// Picks the working candidate to use: peer-confirmed before unconfirmed, then
/// IPv6 before IPv4, then the lowest smoothed RTT, ties by address.
///
/// Peer-confirmed candidates rank first so an asymmetric one-way PONG cannot
/// displace a working confirmed path; IPv6 comes before IPv4 within each tier
/// because it usually needs no NAT mapping.
fn best_candidate(
    candidates: &[CandidateState],
    now: Instant,
    skip: Option<EndpointAddr>,
) -> Option<(EndpointAddr, u32)> {
    best_candidate_ranked(candidates, now, skip).map(|(addr, rtt, _)| (addr, rtt))
}

fn best_candidate_ranked(
    candidates: &[CandidateState],
    now: Instant,
    skip: Option<EndpointAddr>,
) -> Option<(EndpointAddr, u32, bool)> {
    let mut best: Option<(EndpointAddr, u32, bool)> = None;
    for candidate in candidates {
        if skip == Some(candidate.addr) || !is_working(candidate, now) {
            continue;
        }
        let rtt = candidate.srtt_ms.unwrap_or(u32::MAX);
        let confirmed = candidate.peer_confirmed;
        let rank = |confirmed: bool, addr: EndpointAddr, rtt: u32| {
            (!confirmed, addr.ip().is_ipv4(), rtt, addr)
        };
        let better = best.is_none_or(|(best_addr, best_rtt, best_confirmed)| {
            rank(confirmed, candidate.addr, rtt) < rank(best_confirmed, best_addr, best_rtt)
        });
        if better {
            best = Some((candidate.addr, rtt, confirmed));
        }
    }
    best
}

/// Round trip time in whole milliseconds, rounded and never zero.
fn rtt_millis(sample: Duration) -> u32 {
    let micros = sample.as_micros();
    let millis = (micros + 500) / 1000;
    u32::try_from(millis).unwrap_or(u32::MAX).max(1)
}

/// Current UNIX time in seconds, as path messages carry it.
fn unix_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|elapsed| elapsed.as_secs())
        .unwrap_or(0)
}

/// Distance between a message timestamp and the local clock, in seconds.
fn timestamp_off(ts: u64) -> u64 {
    ts.abs_diff(unix_seconds())
}

/// Verifies an ed25519 signature made by a node key.
fn verify(from: NodeId, bytes: &[u8], signature: &[u8; 64]) -> bool {
    UnparsedPublicKey::new(&ED25519, from.as_bytes())
        .verify(bytes, signature)
        .is_ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    fn endpoint(text: &str) -> EndpointAddr {
        EndpointAddr::parse(text).expect("address")
    }

    #[test]
    fn unusable_addresses_are_rejected() {
        assert!(!usable(endpoint("127.0.0.1:1000")));
        assert!(!usable(endpoint("169.254.1.1:1000")));
        assert!(!usable(endpoint("0.0.0.0:1000")));
        assert!(!usable(endpoint("224.0.0.1:1000")));
        assert!(!usable(endpoint("255.255.255.255:1000")));
        assert!(usable(endpoint("203.0.113.7:1000")));
    }

    #[test]
    fn a_new_way_of_arrival_counts_once_the_old_one_is_quiet() {
        let local = NodeId::from_bytes([10; 32]);
        let mut machine = DirectPath::new(local, [20; 32]);
        let start = Instant::now();
        let at = |ms| start + Duration::from_millis(ms);
        let map = make_test_netmap(local, 1, 1);
        let peer = map.peers[0].key;
        machine.on_netmap(start, &map);
        let _ = machine.on_peer_active(start, peer);
        assert_eq!(machine.arrival(at(0), peer).0, None);
        machine.peers.get_mut(&peer).expect("peer").candidates[0].last_quic_rx = Some(at(100));
        assert_eq!(machine.arrival(at(200), peer).0, Some(Arrival::Direct));
        // Small packets come over both for a while.
        machine.note_relayed(at(600), peer, Arrival::Relay);
        assert_eq!(machine.arrival(at(700), peer).0, Some(Arrival::Direct));
        assert_eq!(machine.arrival(at(1200), peer).0, Some(Arrival::Relay));
        machine.note_relayed(at(1900), peer, Arrival::PeerRelay);
        assert_eq!(machine.arrival(at(2000), peer).0, Some(Arrival::PeerRelay));
        // Nothing at all says nothing.
        assert_eq!(machine.arrival(at(9000), peer).0, Some(Arrival::PeerRelay));
    }

    #[test]
    fn a_peer_moved_when_it_calls_from_none_of_its_addresses() {
        let mut state = PeerState::new(NodeId::from_bytes([1; 32]), Instant::now());
        let (wifi, relayed) = (endpoint("192.0.2.1:1000"), endpoint("203.0.113.7:1000"));
        for (from, moves) in [
            (vec![wifi, relayed], 0),
            (vec![wifi, endpoint("203.0.113.7:2000")], 0),
            (Vec::new(), 0),
            (vec![endpoint("198.51.100.9:1000")], 1),
            (vec![endpoint("198.51.100.9:1000"), relayed], 1),
        ] {
            state.called(from);
            assert_eq!(state.moves, moves);
        }
    }

    #[test]
    fn local_candidates_prefer_reflexive_then_manual_then_host() {
        assert_eq!(publish_rank(EndpointKind::Reflexive), 0);
        assert_eq!(publish_rank(EndpointKind::Manual), 1);
        assert_eq!(publish_rank(EndpointKind::Host), 2);
    }

    fn transaction(index: u16) -> [u8; TX_ID_LEN] {
        let mut tx = [0; TX_ID_LEN];
        tx[..2].copy_from_slice(&index.to_be_bytes());
        tx
    }

    #[test]
    fn ping_replay_quota_is_per_peer_and_recovers_when_an_entry_expires() {
        let mut replay = PingReplay::new();
        let now = Instant::now();
        let soon = now + Duration::from_secs(1);
        let later = now + Duration::from_secs(121);
        let peer = NodeId::from_bytes([7; 32]);
        let other = NodeId::from_bytes([8; 32]);
        assert!(replay.accept(now, soon, peer, transaction(0)));
        let full = PING_REPLAY_PER_PEER as u16;
        for index in 1..full {
            assert!(replay.accept(now, later, peer, transaction(index)));
        }
        assert!(!replay.accept(now, later, peer, transaction(full)));
        assert!(replay.accept(now, later, other, transaction(0)));
        assert!(replay.accept(soon, later, peer, transaction(full)));
        assert!(!replay.accept(soon, later, peer, transaction(1)));
        assert!(replay.accept(later, later + Duration::from_secs(1), peer, transaction(1)));
    }

    #[test]
    fn ping_replay_global_cap_fails_closed_and_recovers_after_expiry() {
        let mut replay = PingReplay::new();
        let now = Instant::now();
        let soon = now + Duration::from_secs(1);
        let later = now + Duration::from_secs(61);
        let first = NodeId::from_bytes([0; 32]);
        let peers = (PING_REPLAY_GLOBAL / PING_REPLAY_PER_PEER) as u8;
        for peer in 0..peers {
            let key = NodeId::from_bytes([peer; 32]);
            for index in 0..PING_REPLAY_PER_PEER as u16 {
                let expires_at = if peer == 0 && index == 0 { soon } else { later };
                assert!(replay.accept(now, expires_at, key, transaction(index)));
            }
        }
        let extra = NodeId::from_bytes([peers; 32]);
        assert!(!replay.accept(now, later, extra, transaction(0)));
        assert!(replay.accept(soon, later, extra, transaction(0)));
        assert!(!replay.accept(soon, later, first, transaction(1)));
        assert!(!replay.accept(soon, later, extra, transaction(1)));
    }

    #[test]
    fn pause_stops_all_tick_probes_and_clears_selected_paths() {
        let mut machine = DirectPath::new(NodeId::from_bytes([1; 32]), [2; 32]);
        let peer = NodeId::from_bytes([3; 32]);
        let now = Instant::now();
        let netmap = Netmap {
            version: 1,
            network: latchet_proto::netmap::Network {
                id: latchet_proto::identity::NetworkId::from_bytes([4; 16]),
                suffix: "latchet.internal".to_owned(),
            },
            self_node: latchet_proto::netmap::SelfNode {
                key: NodeId::from_bytes([1; 32]),
                name: latchet_proto::identity::NodeName::parse("self").unwrap(),
                tags: Vec::new(),
                expires_at: None,
                routes_out: None,
                routes_in: None,
                ip6: latchet_proto::names::node_ip6(
                    &latchet_proto::identity::NetworkId::from_bytes([4; 16]),
                    &NodeId::from_bytes([1; 32]),
                ),
            },
            peers: vec![latchet_proto::netmap::Peer {
                key: peer,
                name: latchet_proto::identity::NodeName::parse("peer").unwrap(),
                ip6: latchet_proto::names::node_ip6(
                    &latchet_proto::identity::NetworkId::from_bytes([4; 16]),
                    &peer,
                ),
                tags: Vec::new(),
                online: true,
                paused: false,
                endpoints: vec![Endpoint {
                    addr: endpoint("192.0.2.20:4000"),
                    kind: EndpointKind::Host,
                }],
                home_relay: Some(RelayId::parse("r1").unwrap()),
                services: Vec::new(),
                allow_in: Default::default(),
                allow_out: Default::default(),
                lock: None,
                offers: Default::default(),
                shared: false,
            }],
            relays: Vec::new(),
            relay_ticket: latchet_proto::netmap::RelayTicket {
                payload: "AA".to_owned(),
                sig: "AA".to_owned(),
            },
            endpoints: Vec::new(),
            server_time: 1,
            server_key_next: None,
            lock_policy: None,
            names: None,
            multihop_offers: None,
        };
        machine.on_netmap(now, &netmap);
        machine.set_local_candidates(
            now,
            vec![Endpoint {
                addr: endpoint("192.0.2.10:4000"),
                kind: EndpointKind::Host,
            }],
        );
        let initial = machine.on_peer_active(now, peer);
        assert!(!initial.is_empty());

        machine.pause();
        assert!(machine.selected_paths().is_empty());
        assert!(machine.tick(now + PROBE_INTERVAL).is_empty());
        assert!(machine.tick(now + CALLME_SLOW_INTERVAL).is_empty());

        let resumed = machine.on_peer_active(now + CALLME_SLOW_INTERVAL, peer);
        assert!(!resumed.is_empty());
    }

    #[cfg(feature = "transport-probe")]
    #[test]
    fn disabled_direct_path_suppresses_probes_and_stays_on_relay() {
        let mut machine = DirectPath::new(NodeId::from_bytes([1; 32]), [2; 32]);
        let peer = NodeId::from_bytes([3; 32]);
        let now = Instant::now();
        let netmap = Netmap {
            version: 1,
            network: latchet_proto::netmap::Network {
                id: latchet_proto::identity::NetworkId::from_bytes([4; 16]),
                suffix: "latchet.internal".to_owned(),
            },
            self_node: latchet_proto::netmap::SelfNode {
                key: NodeId::from_bytes([1; 32]),
                name: latchet_proto::identity::NodeName::parse("self").unwrap(),
                tags: Vec::new(),
                expires_at: None,
                routes_out: None,
                routes_in: None,
                ip6: latchet_proto::names::node_ip6(
                    &latchet_proto::identity::NetworkId::from_bytes([4; 16]),
                    &NodeId::from_bytes([1; 32]),
                ),
            },
            peers: vec![latchet_proto::netmap::Peer {
                key: peer,
                name: latchet_proto::identity::NodeName::parse("peer").unwrap(),
                ip6: latchet_proto::names::node_ip6(
                    &latchet_proto::identity::NetworkId::from_bytes([4; 16]),
                    &peer,
                ),
                tags: Vec::new(),
                online: true,
                paused: false,
                endpoints: vec![Endpoint {
                    addr: endpoint("192.0.2.20:4000"),
                    kind: EndpointKind::Host,
                }],
                home_relay: Some(RelayId::parse("r1").unwrap()),
                services: Vec::new(),
                allow_in: Default::default(),
                allow_out: Default::default(),
                lock: None,
                offers: Default::default(),
                shared: false,
            }],
            relays: Vec::new(),
            relay_ticket: latchet_proto::netmap::RelayTicket {
                payload: "AA".to_owned(),
                sig: "AA".to_owned(),
            },
            endpoints: Vec::new(),
            server_time: 1,
            server_key_next: None,
            lock_policy: None,
            names: None,
            multihop_offers: None,
        };
        machine.on_netmap(now, &netmap);
        machine.set_local_candidates(
            now,
            vec![Endpoint {
                addr: endpoint("192.0.2.10:4000"),
                kind: EndpointKind::Host,
            }],
        );
        machine.set_disabled(true);

        assert!(machine.on_peer_active(now, peer).is_empty());
        assert!(machine.tick(now + PROBE_INTERVAL).is_empty());
        assert!(machine.set_flowing(now, peer, true).is_empty());
        assert!(machine.direct_datagram_target(peer).is_none());
        assert!(machine.direct_send_target(peer).is_none());
        assert!(matches!(
            machine.path_to(peer),
            Some(PathKind::Relay(id)) if id.as_str() == "r1"
        ));
    }

    #[test]
    fn fallback_reason_tracks_all_direct_path_transitions_and_clears_on_direct() {
        let local = NodeId::from_bytes([10; 32]);
        let peer_no_cand = NodeId::from_bytes([11; 32]);
        let peer_with_cand = NodeId::from_bytes([12; 32]);
        let mut machine = DirectPath::new(local, [20; 32]);
        let now = Instant::now();
        let net_id = latchet_proto::identity::NetworkId::from_bytes([4; 16]);
        let netmap = Netmap {
            version: 1,
            network: latchet_proto::netmap::Network {
                id: net_id,
                suffix: "latchet.internal".to_owned(),
            },
            self_node: latchet_proto::netmap::SelfNode {
                key: local,
                name: latchet_proto::identity::NodeName::parse("self").unwrap(),
                tags: Vec::new(),
                expires_at: None,
                routes_out: None,
                routes_in: None,
                ip6: latchet_proto::names::node_ip6(&net_id, &local),
            },
            peers: vec![
                latchet_proto::netmap::Peer {
                    key: peer_no_cand,
                    name: latchet_proto::identity::NodeName::parse("nocand").unwrap(),
                    ip6: latchet_proto::names::node_ip6(&net_id, &peer_no_cand),
                    tags: Vec::new(),
                    online: true,
                    paused: false,
                    endpoints: Vec::new(),
                    home_relay: Some(RelayId::parse("r1").unwrap()),
                    services: Vec::new(),
                    allow_in: Default::default(),
                    allow_out: Default::default(),
                    lock: None,
                    offers: Default::default(),
                    shared: false,
                },
                latchet_proto::netmap::Peer {
                    key: peer_with_cand,
                    name: latchet_proto::identity::NodeName::parse("cand").unwrap(),
                    ip6: latchet_proto::names::node_ip6(&net_id, &peer_with_cand),
                    tags: Vec::new(),
                    online: true,
                    paused: false,
                    endpoints: vec![Endpoint {
                        addr: endpoint("192.0.2.30:4000"),
                        kind: EndpointKind::Host,
                    }],
                    home_relay: Some(RelayId::parse("r1").unwrap()),
                    services: Vec::new(),
                    allow_in: Default::default(),
                    allow_out: Default::default(),
                    lock: None,
                    offers: Default::default(),
                    shared: false,
                },
            ],
            relays: Vec::new(),
            relay_ticket: latchet_proto::netmap::RelayTicket {
                payload: "AA".to_owned(),
                sig: "AA".to_owned(),
            },
            endpoints: Vec::new(),
            server_time: 1,
            server_key_next: None,
            lock_policy: None,
            names: None,
            multihop_offers: None,
        };
        machine.on_netmap(now, &netmap);

        assert_eq!(
            machine.fallback_reason(peer_no_cand, now),
            Some(FallbackReason::NoDirectCandidates)
        );
        assert_eq!(
            machine.fallback_reason(peer_with_cand, now),
            Some(FallbackReason::InitialProbing)
        );

        // Starting probing stays in InitialProbing until timeout or all candidates fail.
        let _ = machine.on_peer_active(now, peer_with_cand);
        assert_eq!(
            machine.fallback_reason(peer_with_cand, now + Duration::from_secs(1)),
            Some(FallbackReason::InitialProbing)
        );

        // Exceeding CALLME_FAST_PERIOD without verifying reports HolePunchTimeout.
        assert_eq!(
            machine.fallback_reason(peer_with_cand, now + CALLME_FAST_PERIOD),
            Some(FallbackReason::HolePunchTimeout)
        );

        // Recording a local direct send error reports DirectSendError.
        machine.note_direct_send_error(peer_with_cand);
        assert_eq!(
            machine.fallback_reason(peer_with_cand, now + Duration::from_secs(1)),
            Some(FallbackReason::DirectSendError)
        );

        // Selecting a direct path clears fallback_reason.
        {
            let state = machine.peers.get_mut(&peer_with_cand).expect("peer state");
            state.candidates[0].status = CandidateStatus::Verified;
            state.candidates[0].last_rx = Some(now + Duration::from_secs(2));
            state.candidates[0].verified_at = Some(now + Duration::from_secs(2));
            state.candidates[0].srtt_ms = Some(5);
        }
        let _ = machine.tick(now + Duration::from_secs(2));
        assert_eq!(machine.path_to(peer_with_cand), Some(PathKind::Direct));
        assert_eq!(
            machine.fallback_reason(peer_with_cand, now + Duration::from_secs(2)),
            None
        );

        // Bulk QUIC over relay while direct path had no QUIC traffic triggers DirectBlackhole.
        let after_suspect = now + Duration::from_secs(2) + SUSPECT_WINDOW;
        let _ = machine.on_relay_quic(after_suspect, peer_with_cand);
        assert_eq!(
            machine.fallback_reason(peer_with_cand, after_suspect),
            Some(FallbackReason::DirectBlackhole)
        );
    }

    #[test]
    fn acknowledged_quic_keeps_a_direct_path_the_peer_does_not_answer_on() {
        let local = NodeId::from_bytes([10; 32]);
        let mut machine = DirectPath::new(local, [20; 32]);
        let mut now = Instant::now();
        let map = make_test_netmap(local, 1, 1);
        let peer = map.peers[0].key;
        machine.on_netmap(now, &map);
        let _ = machine.on_peer_active(now, peer);
        {
            let state = machine.peers.get_mut(&peer).expect("peer state");
            state.candidates[0].status = CandidateStatus::Verified;
            state.candidates[0].verified_at = Some(now);
            state.candidates[0].last_rx = Some(now);
        }
        let _ = machine.tick(now);
        for second in 0..12 {
            now += Duration::from_secs(1);
            machine.on_direct_send(peer);
            if second < 6 {
                machine.on_delivered(now, peer, true);
            } else {
                let state = machine.peers.get_mut(&peer).expect("peer state");
                state.candidates[0].last_rx = Some(now);
            }
            let _ = machine.tick(now);
            let direct = machine.path_to(peer) == Some(PathKind::Direct);
            assert_eq!(direct, second < 9, "after {second} s");
        }
    }

    #[test]
    fn a_direct_path_survives_one_lost_probe_but_not_two() {
        for lost in [3..4, 3..30] {
            let local = NodeId::from_bytes([10; 32]);
            let mut machine = DirectPath::new(local, [20; 32]);
            let start = Instant::now();
            let map = make_test_netmap(local, 1, 1);
            let peer = map.peers[0].key;
            machine.on_netmap(start, &map);
            let _ = machine.on_peer_active(start, peer);
            {
                let state = machine.peers.get_mut(&peer).expect("peer state");
                state.candidates[0].status = CandidateStatus::Verified;
                state.candidates[0].verified_at = Some(start);
                state.candidates[0].last_rx = Some(start);
            }
            let (mut pings, mut left) = (0, None);
            for second in 1..40 {
                // A tick is never early.
                let now = start + Duration::from_millis(1002 * second);
                let sent = machine.tick(now);
                if machine.path_to(peer) != Some(PathKind::Direct) {
                    left = Some((second, pings));
                    break;
                }
                for _ in sent.iter().filter(|o| matches!(o, Outbound::Direct { .. })) {
                    pings += 1;
                    if !lost.contains(&pings) {
                        let state = machine.peers.get_mut(&peer).expect("peer state");
                        state.candidates[0].last_rx = Some(now);
                        state.candidates[0].last_pong_rx = Some(now);
                    }
                }
            }
            assert_eq!(left.is_none(), lost.len() == 1, "{lost:?}: {left:?}");
            if let Some((_, pings)) = left {
                assert_eq!(pings, 4);
            }
        }
    }

    /// Only acknowledgements are sent over the direct path while the peer's
    /// packets take a relay. They are never acknowledged themselves.
    #[test]
    fn a_direct_path_that_carries_only_acknowledgements_stays() {
        for answered in [true, false] {
            let local = NodeId::from_bytes([10; 32]);
            let mut machine = DirectPath::new(local, [20; 32]);
            let start = Instant::now();
            let map = make_test_netmap(local, 1, 1);
            let peer = map.peers[0].key;
            machine.on_netmap(start, &map);
            let _ = machine.on_peer_active(start, peer);
            {
                let state = machine.peers.get_mut(&peer).expect("peer state");
                state.candidates[0].status = CandidateStatus::Verified;
                state.candidates[0].verified_at = Some(start);
                state.candidates[0].last_rx = Some(start);
            }
            let left = (1..240).find(|quarter| {
                let now = start + Duration::from_millis(250 * quarter);
                machine.on_direct_send(peer);
                machine.on_delivered(now, peer, false);
                let sent = machine.tick(now);
                if answered && sent.iter().any(|o| matches!(o, Outbound::Direct { .. })) {
                    let state = machine.peers.get_mut(&peer).expect("peer state");
                    state.candidates[0].last_rx = Some(now);
                    state.candidates[0].last_pong_rx = Some(now);
                }
                machine.path_to(peer) != Some(PathKind::Direct)
            });
            // Probes still find a path that is dead.
            assert_eq!(left.is_none(), answered, "{left:?}");
            assert!(left.is_none_or(|quarter| quarter <= 36), "{left:?}");
        }
    }

    /// The peer moved to a network without a direct way and asks for probes
    /// every five seconds. Small packets that also take the relay are
    /// acknowledged, which says nothing about the direct path.
    #[test]
    fn acknowledged_copies_do_not_keep_a_dead_direct_path() {
        let local = NodeId::from_bytes([10; 32]);
        let mut machine = DirectPath::new(local, [20; 32]);
        let start = Instant::now();
        let map = make_test_netmap(local, 1, 1);
        let peer = map.peers[0].key;
        machine.on_netmap(start, &map);
        let _ = machine.on_peer_active(start, peer);
        {
            let state = machine.peers.get_mut(&peer).expect("peer state");
            state.candidates[0].status = CandidateStatus::Verified;
            state.candidates[0].verified_at = Some(start);
            state.candidates[0].last_rx = Some(start);
        }
        let _ = machine.tick(start);
        let left = (1..240).find(|quarter| {
            let now = start + Duration::from_millis(250 * quarter);
            if quarter % 20 == 1 {
                let mut state = machine.peers.remove(&peer).unwrap();
                machine.suspect_selected(&mut state, now, &mut Vec::new());
                machine.store_peer(state);
            }
            machine.on_direct_send(peer);
            let copied = |until| now < until;
            if machine
                .direct_send_target(peer)
                .and_then(|target| target.1)
                .is_some_and(copied)
            {
                machine.on_delivered(now, peer, true);
            }
            let _ = machine.tick(now);
            machine.path_to(peer) != Some(PathKind::Direct)
        });
        assert!(left.is_some_and(|quarter| quarter <= 8), "{left:?}");
    }

    /// One peer whose PONGs arrive `rtt` after the PING while `up`.
    struct Answering {
        machine: DirectPath,
        peer: NodeId,
        key: Ed25519KeyPair,
        now: Instant,
        rtt: Duration,
        air: Vec<(Instant, EndpointAddr, Vec<u8>)>,
    }

    impl Answering {
        fn new(rtt: Duration) -> Self {
            use ring::signature::KeyPair;
            let key = Ed25519KeyPair::from_seed_unchecked(&[30; 32]).unwrap();
            let peer = NodeId::from_slice(key.public_key().as_ref()).unwrap();
            let local = NodeId::from_bytes([10; 32]);
            let mut map = make_test_netmap(local, 1, 1);
            map.peers[0].key = peer;
            let now = Instant::now();
            let mut machine = DirectPath::new(local, [20; 32]);
            machine.on_netmap(now, &map);
            let mut world = Self {
                machine,
                peer,
                key,
                now,
                rtt,
                air: Vec::new(),
            };
            let sent = world.machine.on_peer_active(now, peer);
            world.answer(sent, true);
            world
        }

        fn answer(&mut self, sent: Vec<Outbound>, up: bool) {
            for out in sent {
                let Outbound::Direct { to, datagram } = out else {
                    continue;
                };
                if let (true, Ok(ping)) = (up, Ping::decode(&datagram)) {
                    let mut pong =
                        Pong::new(ping.tx_id, self.peer, ping.from, endpoint("192.0.2.9:9"));
                    let sig = self.key.sign(&pong.signing_bytes());
                    pong.sig.copy_from_slice(sig.as_ref());
                    self.air.push((self.now + self.rtt, to, pong.encode()));
                }
            }
        }

        /// Runs for `seconds` and returns for how many quarters of a second the
        /// direct path was in use.
        fn run(&mut self, seconds: u64, up: bool) -> u64 {
            let mut direct = 0;
            for _ in 0..seconds * 4 {
                self.now += Duration::from_millis(250);
                let (due, later): (Vec<_>, Vec<_>) = std::mem::take(&mut self.air)
                    .into_iter()
                    .partition(|message| message.0 <= self.now);
                self.air = later;
                for (at, from, bytes) in due {
                    self.machine.on_path_datagram(at, from, &bytes);
                }
                let sent = self.machine.tick(self.now);
                self.answer(sent, up);
                direct += u64::from(self.machine.path_to(self.peer) == Some(PathKind::Direct));
            }
            direct
        }

        fn loss(&self) -> f64 {
            self.machine.last_probes(self.peer).unwrap().1.loss()
        }
    }

    #[test]
    fn an_outage_is_no_loss_of_the_direct_path_that_comes_back() {
        let mut world = Answering::new(Duration::from_millis(60));
        world.run(200, true);
        world.run(120, false);
        assert!(world.run(40, true) > 0);
        assert_eq!(world.loss(), 0.0);
        // What it lost while it worked still counts.
        for _ in 0..12 {
            world.run(3, false);
            world.run(11, true);
        }
        world.run(120, false);
        assert!(world.run(40, true) > 0);
        assert!(world.loss() > 0.02, "{}", world.loss());
    }

    #[test]
    fn a_direct_path_with_a_long_round_trip_stays() {
        let mut world = Answering::new(Duration::from_millis(1200));
        world.run(10, true);
        assert_eq!(world.run(120, true), 480);
        assert_eq!(world.loss(), 0.0);
    }

    #[test]
    fn one_lost_answer_does_not_end_a_direct_path_with_a_long_round_trip() {
        let mut world = Answering::new(Duration::from_millis(600));
        world.run(10, true);
        let mut direct = 0;
        for _ in 0..40 {
            direct += world.run(1, false) + world.run(16, true);
        }
        assert_eq!(direct, 40 * 17 * 4);
        assert!(world.loss() > 0.0);
    }

    /// A packet of a transfer in [`World`].
    #[derive(Clone)]
    enum Wire {
        Path(Vec<u8>),
        /// Number, and whether the peer has to acknowledge it.
        Quic(u64, usize),
        Ack(u64),
    }

    /// What a node of [`World`] sends over QUIC.
    #[derive(Clone, Copy, PartialEq)]
    enum Load {
        Nothing,
        /// As much as a window of packets allows.
        Bulk,
        /// One packet every so many milliseconds.
        Every(u64),
    }

    /// One direction of a way between the nodes.
    #[derive(Clone, Copy)]
    struct Way {
        up: bool,
        loss: f64,
        delay: u64,
        /// Packets a second a policer lets through.
        limit: f64,
        tokens: f64,
    }

    /// A node with a small model of QUIC: numbered packets, acknowledgements,
    /// and probes after a timeout that doubles.
    struct End {
        machine: DirectPath,
        id: NodeId,
        addrs: Vec<EndpointAddr>,
        load: Load,
        next: u64,
        /// Sent and not acknowledged: number, time, size.
        flight: Vec<(u64, u64, usize)>,
        timeouts: u32,
        srtt: u64,
        last_sent: u64,
        /// Packets of the peer, without copies.
        got: HashSet<u64>,
        got_at: Vec<u64>,
        frames: u64,
        indirect: u64,
        /// As the peer relay manager keeps them.
        delivered: u64,
        data: u64,
        seen: (u64, u64),
        tick_at: u64,
        full_at: u64,
        ticks: u64,
        pings: u64,
        left: Vec<u64>,
        was_direct: bool,
        /// This node sends its QUIC packets through a relay.
        relayed: bool,
        /// Everything it does takes so much longer.
        slow: u64,
    }

    /// The receiving end, the addresses on a direct way, and the packet.
    type Cargo = (usize, Option<(EndpointAddr, EndpointAddr)>, Wire);

    /// Two nodes with direct ways and a relay between them, in steps of a
    /// millisecond.
    struct World {
        start: Instant,
        now: u64,
        ends: [End; 2],
        direct: [Way; 2],
        relay: Way,
        air: BTreeSet<(u64, u64)>,
        count: u64,
        cargo: HashMap<u64, Cargo>,
        random: u64,
    }

    impl World {
        fn new(rtt: u64, loss: f64, loads: [Load; 2], addresses: usize, seed: u64) -> Self {
            use ring::signature::KeyPair;
            let start = Instant::now();
            let addrs = [1, 2].map(|net| {
                (0..addresses)
                    .map(|i| endpoint(&format!("203.0.{net}.{}:5000", i + 1)))
                    .collect::<Vec<_>>()
            });
            let ids = [1, 2].map(|seed: u8| {
                let key = Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap();
                NodeId::from_slice(key.public_key().as_ref()).unwrap()
            });
            let ends = [0usize, 1].map(|me| {
                let mut machine = DirectPath::new(ids[me], [me as u8 + 1; 32]);
                let mut map = make_test_netmap(ids[me], 1, 1);
                map.peers[0].key = ids[1 - me];
                let own = |addr: &EndpointAddr| Endpoint {
                    addr: *addr,
                    kind: EndpointKind::Host,
                };
                map.peers[0].endpoints = addrs[1 - me].iter().map(own).collect();
                machine.on_netmap(start, &map);
                machine.set_local_candidates(start, addrs[me].iter().map(own).collect());
                End {
                    machine,
                    id: ids[me],
                    addrs: addrs[me].clone(),
                    load: loads[me],
                    next: 0,
                    flight: Vec::new(),
                    timeouts: 0,
                    srtt: rtt,
                    last_sent: 0,
                    got: HashSet::new(),
                    got_at: Vec::new(),
                    frames: 0,
                    indirect: 0,
                    delivered: 0,
                    data: 0,
                    seen: (0, 0),
                    tick_at: 100 + 377 * me as u64,
                    full_at: 0,
                    ticks: 0,
                    pings: 0,
                    left: Vec::new(),
                    was_direct: false,
                    relayed: false,
                    slow: 0,
                }
            });
            let way = Way {
                up: true,
                loss,
                delay: rtt / 2,
                limit: 0.0,
                tokens: 0.0,
            };
            let mut world = Self {
                start,
                now: 0,
                ends,
                direct: [way; 2],
                relay: Way {
                    loss: 0.0,
                    delay: 40,
                    ..way
                },
                air: BTreeSet::new(),
                count: 0,
                cargo: HashMap::new(),
                random: seed.wrapping_mul(0x9E37_79B9_7F4A_7C15) | 1,
            };
            for me in 0..2 {
                let peer = world.ends[1 - me].id;
                let out = world.ends[me].machine.on_peer_active(start, peer);
                world.dispatch(me, out);
            }
            world
        }

        fn chance(&mut self) -> f64 {
            self.random ^= self.random << 13;
            self.random ^= self.random >> 7;
            self.random ^= self.random << 17;
            (self.random >> 11) as f64 / (1u64 << 53) as f64
        }

        fn at(&self) -> Instant {
            self.start + Duration::from_millis(self.now)
        }

        /// Puts a packet on the way; `route` is its source and destination on a
        /// direct one.
        fn put(&mut self, from: usize, route: Option<(EndpointAddr, EndpointAddr)>, wire: Wire) {
            let lost = self.chance();
            let way = match route {
                Some(_) => &mut self.direct[from],
                None => &mut self.relay,
            };
            if way.limit > 0.0 {
                way.tokens -= 1.0;
            }
            if !way.up || lost < way.loss || way.tokens < 0.0 {
                way.tokens = way.tokens.max(0.0);
                return;
            }
            let at = self.now + way.delay + self.ends[from].slow;
            self.count += 1;
            let id = self.count;
            self.air.insert((at, id));
            self.cargo.insert(id, (1 - from, route, wire));
        }

        fn dispatch(&mut self, from: usize, out: Vec<Outbound>) {
            for message in out {
                match message {
                    Outbound::Direct { to, datagram } => {
                        self.ends[from].pings += u64::from(Ping::decode(&datagram).is_ok());
                        let source = self.ends[from].addrs[0];
                        self.put(from, Some((source, to)), Wire::Path(datagram));
                    }
                    Outbound::Relay { datagram, .. } => {
                        self.put(from, None, Wire::Path(datagram));
                    }
                }
            }
        }

        fn is_direct(&self, me: usize) -> bool {
            let end = &self.ends[me];
            end.machine.path_to(self.ends[1 - me].id) == Some(PathKind::Direct)
        }

        fn send(&mut self, from: usize, wire: Wire, size: usize) {
            let (peer, now) = (self.ends[1 - from].id, self.at());
            let end = &mut self.ends[from];
            if !end.relayed {
                if let Some((to, both)) = end.machine.direct_send_target(peer) {
                    end.machine.on_direct_send(peer);
                    let source = end.addrs[0];
                    self.put(from, Some((source, to)), wire.clone());
                    if size > 300 || both.is_none_or(|until| now >= until) {
                        return;
                    }
                }
            }
            self.put(from, None, wire);
        }

        fn send_data(&mut self, from: usize, size: usize) {
            let now = self.now;
            let end = &mut self.ends[from];
            let number = end.next;
            end.next += 1;
            end.data += 1;
            end.last_sent = now;
            end.flight.push((number, now, size));
            self.send(from, Wire::Quic(number, size), size);
        }

        fn arrive(&mut self, me: usize, route: Option<(EndpointAddr, EndpointAddr)>, wire: Wire) {
            let (now, peer) = (self.at(), self.ends[1 - me].id);
            let end = &mut self.ends[me];
            let size = match &wire {
                Wire::Path(bytes) => {
                    let relay = endpoint("192.0.2.200:7000");
                    let mut out = match route {
                        Some((from, _)) => end.machine.on_path_datagram(now, from, bytes),
                        None => end.machine.on_relay_datagram(now, relay, peer, bytes),
                    };
                    // An answer leaves from the address that was asked.
                    if let (Some((from, to)), Ok(_)) = (route, Ping::decode(bytes)) {
                        let pong = out.iter().position(|o| {
                            matches!(o, Outbound::Direct { to, datagram }
                                if *to == from && Pong::decode(datagram).is_ok())
                        });
                        if let Some(Outbound::Direct { datagram, .. }) =
                            pong.map(|index| out.remove(index))
                        {
                            self.put(me, Some((to, from)), Wire::Path(datagram));
                        }
                    }
                    self.dispatch(me, out);
                    return;
                }
                Wire::Quic(_, size) => *size,
                Wire::Ack(_) => 60,
            };
            match route {
                Some((from, _)) => {
                    if end.machine.on_direct_quic(now, from, size).is_some() {
                        let read = Some((end.frames, end.indirect));
                        end.machine.on_quic_authenticated(now, peer, read);
                    }
                }
                None => {
                    end.indirect += size as u64;
                    if size > 300 {
                        let out = end.machine.on_relay_quic(now, peer);
                        self.dispatch(me, out);
                    }
                }
            }
            let end = &mut self.ends[me];
            end.frames += 1;
            match wire {
                Wire::Quic(number, _) => {
                    if end.got.insert(number) {
                        end.got_at.push(self.now);
                    }
                    self.send(me, Wire::Ack(number), 60);
                }
                Wire::Ack(number) => {
                    let Some(index) = end.flight.iter().position(|sent| sent.0 == number) else {
                        return;
                    };
                    let sample = self.now - end.flight.remove(index).1;
                    end.srtt = (end.srtt * 7 + sample) / 8;
                    end.delivered += 1;
                    end.timeouts = 0;
                    let lost: Vec<_> = end
                        .flight
                        .iter()
                        .filter(|p| p.0 + 3 < number)
                        .copied()
                        .collect();
                    end.flight.retain(|packet| packet.0 + 3 >= number);
                    for packet in lost {
                        self.send_data(me, packet.2);
                    }
                }
                Wire::Path(_) => {}
            }
        }

        /// What the loop of the path layer does, and the peer relay manager
        /// with it.
        fn tick(&mut self, me: usize) {
            let (at, now, peer) = (self.at(), self.now, self.ends[1 - me].id);
            let end = &mut self.ends[me];
            end.ticks += 1;
            if now >= end.full_at {
                end.full_at = now + 1000;
                for key in end.machine.peers_to_authenticate(at) {
                    let read = Some((end.frames, end.indirect));
                    end.machine.on_quic_authenticated(at, key, read);
                }
            }
            let out = end.machine.tick(at);
            let soon = end.machine.restless();
            end.tick_at = now + if soon { 251 } else { 1002 };
            let heard = end.seen.0 < end.delivered;
            if heard {
                end.seen = (end.delivered, end.data);
            }
            if heard || end.data == end.seen.1 {
                end.machine.on_delivered(at, peer, heard);
            }
            self.dispatch(me, out);
        }

        fn run(&mut self, seconds: u64) {
            self.run_ms(seconds * 1000);
        }

        fn run_ms(&mut self, steps: u64) {
            for _ in 0..steps {
                self.now += 1;
                let now = self.now;
                for way in &mut self.direct {
                    way.tokens = (way.tokens + way.limit / 1000.0).min(way.limit / 20.0);
                }
                while let Some(&(at, id)) = self.air.first().filter(|next| next.0 <= now) {
                    self.air.remove(&(at, id));
                    let (to, route, wire) = self.cargo.remove(&id).unwrap();
                    self.arrive(to, route, wire);
                }
                for me in 0..2 {
                    if now >= self.ends[me].tick_at {
                        self.tick(me);
                    }
                    let direct = self.is_direct(me);
                    let end = &mut self.ends[me];
                    if direct != end.was_direct {
                        end.was_direct = direct;
                        // QUIC is told about the new route and probes it.
                        end.timeouts = 0;
                        end.last_sent = now - (end.srtt * 2 + 30).min(now);
                        if !direct {
                            end.left.push(now);
                        }
                    }
                    let wait = (end.srtt * 2 + 30) << end.timeouts.min(10);
                    if !end.flight.is_empty() && now >= end.last_sent + wait {
                        end.timeouts += 1;
                        let size = end.flight[0].2;
                        for _ in 0..2 {
                            self.send_data(me, size);
                        }
                    }
                    let end = &self.ends[me];
                    match end.load {
                        Load::Bulk if end.flight.len() < 20 => self.send_data(me, 1200),
                        Load::Every(pause)
                            if now.is_multiple_of(pause) && end.flight.len() < 20 =>
                        {
                            self.send_data(me, 200);
                        }
                        _ => {}
                    }
                }
            }
        }

        /// Breaks the direct ways and returns how long each node gets nothing
        /// new from the other one.
        fn interruption(&mut self, broken: [bool; 2]) -> [u64; 2] {
            let cut = self.now;
            for (way, broken) in self.direct.iter_mut().zip(broken) {
                way.up &= !broken;
            }
            self.run(20);
            [0, 1].map(|me| {
                let got = &self.ends[me].got_at;
                let after = got.partition_point(|at| *at <= cut);
                got[after.saturating_sub(1)..]
                    .windows(2)
                    .map(|pair| pair[1] - pair[0])
                    .max()
                    .unwrap_or(0)
            })
        }

        fn left(&self) -> [usize; 2] {
            [0, 1].map(|me| self.ends[me].left.len())
        }
    }

    const TRANSFERS: [[Load; 2]; 4] = [
        [Load::Bulk, Load::Nothing],
        [Load::Bulk, Load::Bulk],
        [Load::Every(300), Load::Nothing],
        [Load::Every(300), Load::Every(300)],
    ];

    /// A world whose nodes use the direct way. `lap` moves the events to other
    /// points between two ticks.
    fn settled(rtt: u64, loss: f64, loads: [Load; 2], lap: u64) -> World {
        let mut world = World::new(rtt, loss, loads, 1, lap + 1);
        world.run_ms(20_000 + lap * 53);
        assert!(world.is_direct(0) && world.is_direct(1));
        world.ends.iter_mut().for_each(|end| end.left.clear());
        world
    }

    #[test]
    fn traffic_moves_to_the_relay_soon_after_the_direct_way_breaks() {
        // Only a few packets one way: the other node notices last.
        for (loads, more) in TRANSFERS.into_iter().zip([0, 0, 1_000, 0]) {
            for (rtt, most) in [(20, 2_700), (100, 2_700), (300, 3_600)] {
                let gaps = (0..5).map(|lap| {
                    let gap = settled(rtt, 0.0, loads, lap * 4).interruption([true; 2]);
                    gap[0].max(gap[1])
                });
                let mean = gaps.sum::<u64>() / 5;
                assert!(mean <= most + more, "{mean} ms at {rtt} ms");
            }
        }
    }

    #[test]
    fn a_direct_way_that_still_works_is_kept() {
        for loads in TRANSFERS {
            for (rtt, loss) in [(20, 0.2), (300, 0.1)] {
                let mut world = settled(rtt, loss, loads, 0);
                world.run(300);
                assert_eq!(world.left(), [0, 0], "{loss} lost at {rtt} ms");
            }
            let mut world = settled(100, 0.0, loads, 0);
            for way in &mut world.direct {
                way.up = false;
            }
            world.run_ms(1000);
            for way in &mut world.direct {
                way.up = true;
            }
            world.run(10);
            world.ends[1].slow = 1000;
            world.run(60);
            assert_eq!(world.left(), [0, 0], "a pause or a slow peer");
            world.ends[1].slow = 0;
            for way in &mut world.direct {
                way.limit = 20.0;
            }
            world.run(60);
            assert_eq!(world.left(), [0, 0], "a limited way");
        }
    }

    /// A world in which both nodes left a working direct way too early once.
    fn settled_with_patience(loads: [Load; 2]) -> World {
        let mut world = settled(50, 0.0, loads, 0);
        let until = Some(world.at() + PATIENCE);
        for end in &mut world.ends {
            let state = end.machine.peers.values_mut().next().unwrap();
            state.patient_until = until;
        }
        world
    }

    /// The host's network changes, and its selected path is kept.
    fn change_network(world: &mut World) {
        let now = world.at();
        let keep = world.ends[0].machine.selected_paths();
        let own = world.ends[0]
            .addrs
            .iter()
            .map(|addr| Endpoint {
                addr: *addr,
                kind: EndpointKind::Host,
            })
            .collect();
        let out = world.ends[0].machine.network_changed(now, own, &keep);
        world.dispatch(0, out);
    }

    #[test]
    fn patience_ends_with_the_network_it_was_learned_on() {
        let mut world = settled_with_patience([Load::Every(300), Load::Nothing]);
        for way in &mut world.direct {
            way.up = false;
        }
        change_network(&mut world);
        world.run_ms(2500);
        assert!(!world.is_direct(0), "the kept path is dead");
    }

    #[test]
    fn addresses_that_keep_changing_do_not_hide_a_dead_path() {
        let mut world = settled(50, 0.0, [Load::Every(20), Load::Nothing], 0);
        for way in &mut world.direct {
            way.up = false;
        }
        for _ in 0..10 {
            change_network(&mut world);
            world.run_ms(300);
        }
        assert!(!world.is_direct(0));
    }

    #[test]
    fn addresses_that_keep_changing_leave_a_slow_path_alone() {
        let mut world = settled(200, 0.0, [Load::Every(20), Load::Nothing], 0);
        for _ in 0..60 {
            change_network(&mut world);
            world.run_ms(300);
        }
        assert_eq!(world.left(), [0, 0]);
    }

    #[test]
    fn a_patient_receiver_follows_the_sender_to_the_relay() {
        let mut world = settled_with_patience([Load::Bulk, Load::Nothing]);
        for way in &mut world.direct {
            way.up = false;
        }
        world.run_ms(4500);
        assert!(!world.is_direct(0) && !world.is_direct(1));
    }

    #[test]
    fn a_peer_that_takes_seconds_to_answer_does_not_move_back_and_forth() {
        for loads in TRANSFERS {
            let mut world = settled(20, 0.0, loads, 0);
            world.ends[1].slow = 2500;
            world.run(300);
            assert!(
                world.left().iter().all(|left| *left <= 2),
                "{:?}",
                world.left()
            );
        }
    }

    fn make_test_netmap(local: NodeId, peer_count: usize, endpoints_per_peer: usize) -> Netmap {
        let net_id = latchet_proto::identity::NetworkId::from_bytes([4; 16]);
        let relay_id = RelayId::parse("r1").unwrap();
        let mut peers = Vec::with_capacity(peer_count);
        for i in 0..peer_count {
            let mut bytes = [0u8; 32];
            bytes[0..8].copy_from_slice(&((i as u64) + 100).to_le_bytes());
            let key = NodeId::from_bytes(bytes);
            let mut endpoints = Vec::with_capacity(endpoints_per_peer);
            for e in 0..endpoints_per_peer {
                let b2 = ((i / 250) % 250) as u8;
                let b3 = ((i % 250) + 1) as u8;
                let port = 4000 + e as u16;
                endpoints.push(Endpoint {
                    addr: EndpointAddr::parse(&format!("198.51.{b2}.{b3}:{port}")).unwrap(),
                    kind: if e % 2 == 0 {
                        EndpointKind::Host
                    } else {
                        EndpointKind::Reflexive
                    },
                });
            }
            peers.push(latchet_proto::netmap::Peer {
                key,
                name: latchet_proto::identity::NodeName::parse(&format!("peer-{i:04}")).unwrap(),
                ip6: latchet_proto::names::node_ip6(&net_id, &key),
                tags: Vec::new(),
                online: true,
                paused: false,
                endpoints,
                home_relay: Some(relay_id.clone()),
                services: Vec::new(),
                allow_in: Default::default(),
                allow_out: Default::default(),
                lock: None,
                offers: Default::default(),
                shared: false,
            });
        }
        Netmap {
            version: 1,
            network: latchet_proto::netmap::Network {
                id: net_id,
                suffix: "latchet.internal".to_owned(),
            },
            self_node: latchet_proto::netmap::SelfNode {
                key: local,
                name: latchet_proto::identity::NodeName::parse("self").unwrap(),
                tags: Vec::new(),
                expires_at: None,
                routes_out: None,
                routes_in: None,
                ip6: latchet_proto::names::node_ip6(&net_id, &local),
            },
            peers,
            relays: vec![latchet_proto::netmap::Relay {
                id: relay_id,
                key: NodeId::from_bytes([0xaa; 32]),
                udp: vec![EndpointAddr::parse("192.0.2.1:7300").unwrap()],
                tcp: Vec::new(),
                region: "test".to_owned(),
                shared: false,
            }],
            relay_ticket: latchet_proto::netmap::RelayTicket {
                payload: "AA".to_owned(),
                sig: "AA".to_owned(),
            },
            endpoints: Vec::new(),
            server_time: 1,
            server_key_next: None,
            lock_policy: None,
            names: None,
            multihop_offers: None,
        }
    }

    #[test]
    fn unchanged_peer_keeps_path_state_while_changed_peer_updates_endpoints() {
        let local = NodeId::from_bytes([1; 32]);
        let mut machine = DirectPath::new(local, [2; 32]);
        let now = Instant::now();
        let base_map = make_test_netmap(local, 3, 2);
        let changed = base_map.peers[0].key;
        let unchanged = base_map.peers[1].key;
        let old_changed_addr = base_map.peers[0].endpoints[0].addr;

        machine.on_netmap(now, &base_map);
        let _ = machine.on_peer_active(now, unchanged);

        let selected_addr = base_map.peers[1].endpoints[0].addr;
        let learned_addr = endpoint("203.0.113.77:6000");
        let pending_before: Vec<([u8; TX_ID_LEN], EndpointAddr)>;
        {
            let state = machine.peers.get_mut(&unchanged).expect("unchanged peer");
            let selected_cand = state
                .candidates
                .iter_mut()
                .find(|c| c.addr == selected_addr)
                .expect("selected candidate");
            selected_cand.status = CandidateStatus::Verified;
            selected_cand.srtt_ms = Some(17);
            selected_cand.last_rx = Some(now);
            selected_cand.verified_at = Some(now);
            state.selected = Some(selected_addr);
            state
                .candidates
                .push(CandidateState::new(learned_addr, now));
            state.pending.push(PendingProbe {
                tx_id: [9; TX_ID_LEN],
                addr: learned_addr,
                sent_at: now,
            });
            state.next_callme = None;
            pending_before = state.pending.iter().map(|p| (p.tx_id, p.addr)).collect();
        }
        machine.busy.insert(unchanged);

        let new_changed_addr = endpoint("203.0.113.99:5555");
        let mut next_map = base_map.clone();
        next_map.version = 2;
        next_map.peers[0].endpoints[0].addr = new_changed_addr;

        machine.on_netmap(now + Duration::from_secs(5), &next_map);

        let unchanged_state = machine.peers.get(&unchanged).expect("unchanged peer");
        assert_eq!(unchanged_state.selected, Some(selected_addr));
        assert_eq!(unchanged_state.candidates.len(), 3);
        let selected_cand = unchanged_state
            .candidates
            .iter()
            .find(|c| c.addr == selected_addr)
            .expect("selected candidate");
        assert_eq!(selected_cand.srtt_ms, Some(17));
        assert_eq!(selected_cand.status, CandidateStatus::Verified);
        assert!(unchanged_state
            .candidates
            .iter()
            .any(|c| c.addr == learned_addr));
        let pending_after: Vec<_> = unchanged_state
            .pending
            .iter()
            .map(|p| (p.tx_id, p.addr))
            .collect();
        assert_eq!(pending_after, pending_before);
        assert_eq!(unchanged_state.next_callme, None);
        assert!(machine.busy.contains(&unchanged));

        let changed_state = machine.peers.get(&changed).expect("changed peer");
        assert!(changed_state
            .candidates
            .iter()
            .any(|c| c.addr == new_changed_addr));
        assert!(!changed_state
            .candidates
            .iter()
            .any(|c| c.addr == old_changed_addr));
        assert!(machine.map[&changed]
            .endpoints
            .iter()
            .any(|e| e.addr == new_changed_addr));
    }
}
