//! Decides when a direct path that works is worth leaving for a peer relay, and
//! when to come back (`docs/spec/peer-relay.md` §7.3).
//!
//! Round trips are compared between probes of both paths, so both ends of a
//! connection see the same numbers and decide alike. What the probes promise is
//! then tried with real traffic: a change that does not deliver is undone, and
//! the path waits longer before the next try.

use std::time::{Duration, Instant};

use latchet_proto::identity::NodeId;

use super::multihop::PeerQuicStats;

/// How often the paths are compared.
const STEP: Duration = Duration::from_secs(2);
/// Round trips kept of each path.
const RTTS: usize = 9;
/// Round trips needed before a path is compared.
const MIN_RTTS: usize = 3;
/// Smallest gain worth a change, in milliseconds and as a share of the score.
const MIN_GAIN_MS: f64 = 10.0;
const MIN_GAIN_SHARE: f64 = 0.2;
/// Steps in half of the time over which loss is counted.
const LOSS_STEPS: u8 = 15;
/// Steps in a row the other path has to be better.
const WINS: u8 = 10;
/// The same when the current path loses [`HEAVY_LOSS`] or more.
const WINS_HEAVY_LOSS: u8 = 2;
/// Loss of a path that is barely usable.
pub(super) const HEAVY_LOSS: f64 = 0.2;
/// Packets that tell a loss of one percent from none.
const LOSS_PACKETS: u64 = 300;
/// The same for a loss of [`HEAVY_LOSS`].
const HEAVY_LOSS_PACKETS: u64 = 40;
/// Packets a second above which the traffic's own queue hides the path's
/// round trip.
const BUSY_RATE: f64 = 200.0;
/// Steps of sending that much before the throughput of the direct path is tried.
const BUSY_STEPS: u8 = 5;
/// A trial lasts at least this long, and at most [`TRIAL_MAX`].
const TRIAL_MIN: Duration = Duration::from_secs(10);
const TRIAL_MAX: Duration = Duration::from_secs(60);
/// Acknowledgements that let QUIC's smoothed round trip follow a change.
const TRIAL_ACKS: u64 = 16;
/// How long a path waits after a failed trial; doubles up to [`WAIT_MAX`].
const WAIT: Duration = Duration::from_secs(120);
const WAIT_MAX: Duration = Duration::from_secs(1800);
/// Relays are measured this long, and then again after [`MEASURE_PAUSE`].
const MEASURE: Duration = Duration::from_secs(40);
const MEASURE_PAUSE: Duration = Duration::from_secs(300);
/// Between the starts of two measurements, over all peers. Each wakes its peer
/// through the server, which allows few of those a minute, and a peer without
/// any direct path needs them more.
const MEASURE_SPACING: Duration = Duration::from_secs(20);
/// Below this round trip no relay can gain enough.
const MEASURE_MIN_MS: f64 = 20.0;

/// The last round trips of one path, in milliseconds.
#[derive(Debug, Clone, Copy, Default)]
pub struct Rtts {
    ms: [u16; RTTS],
    len: u8,
    next: u8,
}

impl Rtts {
    /// Adds one round trip.
    pub fn push(&mut self, ms: f64) {
        self.ms[usize::from(self.next)] = ms.clamp(0.0, 60_000.0) as u16;
        self.next = (self.next + 1) % RTTS as u8;
        self.len = (self.len + 1).min(RTTS as u8);
    }

    /// The median and the distance between the quartiles, once there are
    /// enough round trips for them.
    fn middle(&self) -> Option<(f64, f64)> {
        let len = usize::from(self.len);
        if len < MIN_RTTS {
            return None;
        }
        let mut sorted = self.ms;
        let sorted = &mut sorted[..len];
        for i in 1..len {
            let mut j = i;
            while j > 0 && sorted[j - 1] > sorted[j] {
                sorted.swap(j - 1, j);
                j -= 1;
            }
        }
        Some((
            f64::from(sorted[len / 2]),
            f64::from(sorted[3 * len / 4] - sorted[len / 4]),
        ))
    }
}

/// Which of the last probes of a path were answered.
#[derive(Debug, Clone, Copy, Default)]
pub struct Answers {
    bits: u64,
    len: u8,
}

impl Answers {
    /// Adds one probe.
    pub fn push(&mut self, answered: bool) {
        self.bits = self.bits << 1 | u64::from(!answered);
        self.len = (self.len + 1).min(64);
    }

    /// The share of packets lost one way. One missing answer says nothing, and
    /// neither do a few probes.
    pub fn loss(&self) -> f64 {
        let lost = self.bits.count_ones();
        if lost < 2 || self.len < 8 {
            return 0.0;
        }
        1.0 - (1.0 - f64::from(lost) / f64::from(self.len)).sqrt()
    }
}

/// The cost of a path in milliseconds; lower is better. A lost packet costs a
/// stream several round trips, and a datagram is not sent again at all. QUIC
/// doubles its wait each time the same data is lost, and the small packets that
/// get through hide how often that happens, so the cost rises steeply towards
/// one packet in six.
pub fn score(rtt_ms: f64, loss: f64, datagrams: bool, bias_ms: f64) -> f64 {
    let repair = rtt_ms * 8.0 * loss / (1.0 - 6.0 * loss).max(0.1);
    let gone = if datagrams { 2500.0 * loss } else { 0.0 };
    rtt_ms + repair + gone + bias_ms
}

/// One path as its probes see it. `relay` is `None` for the direct path.
#[derive(Debug, Clone, Copy)]
pub struct Probed<'a> {
    pub relay: Option<NodeId>,
    pub rtts: &'a Rtts,
    pub loss: f64,
    pub bias_ms: f64,
}

impl Probed<'_> {
    fn score(&self, datagrams: bool) -> Option<f64> {
        let (rtt, _) = self.rtts.middle()?;
        Some(score(rtt, self.loss, datagrams, self.bias_ms))
    }
}

/// A change that real traffic has not confirmed yet.
#[derive(Debug, Clone, Copy)]
struct Trial {
    from: Option<NodeId>,
    since: Instant,
    /// The counters once the change had settled.
    base: PeerQuicStats,
    /// Loss and QUIC's round trip on the path before.
    loss: f64,
    rtt_ms: f64,
    /// The gain the probes promised, or `None` when the throughput is tried.
    gain_ms: Option<f64>,
    /// Packets sent a second on the path before.
    rate: f64,
}

/// A path that is not tried again before `until`, unless its score falls to
/// `better`.
#[derive(Debug, Clone, Copy)]
struct Wait {
    path: Option<NodeId>,
    until: Instant,
    length: Duration,
    better: f64,
}

/// What has been seen of the paths to one peer.
#[derive(Debug, Default)]
pub struct Choice {
    last: Option<(Instant, PeerQuicStats)>,
    /// Packets sent and lost on the current path in this half minute and the
    /// one before.
    halves: [(u64, u64); 2],
    steps: u8,
    wins: u8,
    busy: u8,
    trial: Option<Trial>,
    /// The path in use, and whether packets of the one before may still be on
    /// their way.
    on: Option<NodeId>,
    settling: bool,
    waits: Vec<Wait>,
    /// When measuring the relays began, and the score of the direct path then.
    measured: Option<(Instant, f64)>,
    /// How often measuring began.
    rounds: usize,
}

impl Choice {
    /// Starts over on another path. The times other paths have to wait stay.
    fn moved(&mut self, to: Option<NodeId>) {
        self.on = to;
        self.settling = true;
        self.last = None;
        self.halves = Default::default();
        self.steps = 0;
        self.wins = 0;
        self.busy = 0;
        self.trial = None;
    }

    /// The share of packets lost on the current path.
    fn loss(&self) -> f64 {
        let sent = self.halves[0].0 + self.halves[1].0;
        let lost = self.halves[0].1 + self.halves[1].1;
        let share = lost as f64 / sent.max(1) as f64;
        if lost >= 3 && (sent >= LOSS_PACKETS || sent >= HEAVY_LOSS_PACKETS && share >= HEAVY_LOSS)
        {
            share
        } else {
            0.0
        }
    }

    /// Which of `groups` groups of relays should be measured while the direct
    /// path is used. Each is measured for a while, and then there is a pause: a
    /// session costs the relay one of its places. `next` is when a measurement
    /// may begin, for all peers together.
    pub fn measure(
        &mut self,
        direct: &Probed,
        groups: usize,
        next: &mut Option<Instant>,
        now: Instant,
    ) -> Option<usize> {
        let rtt = direct.rtts.middle().map_or(0.0, |(rtt, _)| rtt);
        let loss = self.loss().max(direct.loss);
        if rtt < MEASURE_MIN_MS && loss == 0.0 {
            return None;
        }
        let cost = score(rtt, loss, false, 0.0);
        let groups = groups.max(1);
        if let Some((since, before)) = self.measured {
            let past = now.saturating_duration_since(since);
            if past < MEASURE || self.wins > 0 {
                return Some((self.rounds - 1) % groups);
            }
            if self.rounds.is_multiple_of(groups)
                && past < MEASURE + MEASURE_PAUSE
                && cost < before * 1.5
            {
                return None;
            }
        }
        if next.is_some_and(|next| now < next) {
            return None;
        }
        *next = Some(now + MEASURE_SPACING);
        self.measured = Some((now, cost));
        self.rounds += 1;
        Some((self.rounds - 1) % groups)
    }

    /// Keeps a path from being tried for a while. `score` is that of a path
    /// which was left for a better one, and `None` means that it failed: then
    /// its probes are no reason to trust it again.
    fn wait(&mut self, path: Option<NodeId>, score: Option<f64>, now: Instant) {
        // A path that has been usable for a while starts from the beginning.
        self.waits.retain(|wait| now < wait.until + WAIT * 5);
        let length = match self.waits.iter().position(|wait| wait.path == path) {
            Some(at) => {
                let before = self.waits.swap_remove(at).length;
                if score.is_none() {
                    (before * 2).min(WAIT_MAX)
                } else {
                    before
                }
            }
            None => WAIT,
        };
        self.waits.push(Wait {
            path,
            until: now + length,
            length,
            better: score.map_or(0.0, |score| score / 2.0),
        });
    }

    /// A relay stopped carrying traffic.
    pub fn failed(&mut self, relay: NodeId, now: Instant) {
        self.wait(Some(relay), None, now);
    }

    /// Compares the paths and returns the one to change to. `current` is the
    /// path in use and `others` are the ones that could take over.
    pub fn step(
        &mut self,
        now: Instant,
        current: &Probed,
        others: &[Probed],
        quic: PeerQuicStats,
    ) -> Option<Option<NodeId>> {
        if self.on != current.relay {
            self.moved(current.relay);
        }
        let Some((at, before)) = self.last else {
            self.last = Some((now, quic));
            return None;
        };
        let past = now.saturating_duration_since(at);
        if past < STEP {
            return None;
        }
        self.last = Some((now, quic));
        if quic.sent_packets < before.sent_packets {
            // Another connection to the peer took over.
            self.moved(current.relay);
            return None;
        }
        if std::mem::take(&mut self.settling) {
            // Packets that the new path overtook count as lost.
            if let Some(trial) = &mut self.trial {
                trial.since = now;
                trial.base = quic;
            }
            return None;
        }
        let sent = quic.sent_packets - before.sent_packets;
        let received = quic
            .received_packets
            .saturating_sub(before.received_packets);
        let seconds = past.as_secs_f64();
        let rate = sent as f64 / seconds;
        let busy = rate + received as f64 / seconds > BUSY_RATE;
        let datagrams = quic.datagrams > before.datagrams;
        self.halves[0].0 += sent;
        self.halves[0].1 += quic.lost_packets.saturating_sub(before.lost_packets);
        self.steps += 1;
        if self.steps >= LOSS_STEPS {
            self.steps = 0;
            self.halves = [(0, 0), self.halves[0]];
        }

        if let Some(trial) = self.trial {
            let keep = trial.verdict(now, &quic, datagrams, busy)?;
            self.trial = None;
            if keep {
                let left = others.iter().find(|other| other.relay == trial.from);
                let score = left.and_then(|left| left.score(datagrams));
                self.wait(trial.from, Some(score.unwrap_or(0.0)), now);
                return None;
            }
            self.wait(current.relay, None, now);
            self.moved(trial.from);
            return Some(trial.from);
        }

        let loss = self.loss();
        let trial = Trial {
            from: current.relay,
            since: now,
            base: quic,
            loss,
            rtt_ms: quic.rtt_us as f64 / 1000.0,
            gain_ms: None,
            rate,
        };
        if busy && loss < HEAVY_LOSS {
            // The queue of this much traffic is not the path's, so only the
            // throughput can be compared. The relay's link may be the narrower.
            self.wins = 0;
            self.busy = (self.busy + 1).min(BUSY_STEPS);
            let direct = others.iter().find(|other| other.relay.is_none());
            if self.busy >= BUSY_STEPS
                && rate > BUSY_RATE
                && direct.is_some_and(|direct| {
                    direct.loss < HEAVY_LOSS && !self.waiting(direct.relay, f64::MAX, now)
                })
            {
                self.moved(None);
                self.trial = Some(trial);
                return Some(None);
            }
            return None;
        }
        self.busy = 0;

        let (rtt, spread) = current.rtts.middle()?;
        let cost = score(rtt, loss.max(current.loss), datagrams, current.bias_ms);
        let mut best: Option<(Option<NodeId>, f64, f64)> = None;
        for other in others {
            let (Some((_, spread)), Some(score)) = (other.rtts.middle(), other.score(datagrams))
            else {
                continue;
            };
            if self.waiting(other.relay, score, now) {
                continue;
            }
            let gain = cost - score;
            if best.is_none_or(|(_, most, _)| gain > most) {
                best = Some((other.relay, gain, spread));
            }
        }
        let worth = MIN_GAIN_MS.max(cost * MIN_GAIN_SHARE).max(spread);
        let Some((relay, gain, _)) = best.filter(|(_, gain, other)| *gain >= worth.max(*other))
        else {
            self.wins = 0;
            return None;
        };
        self.wins += 1;
        let wins = if loss >= HEAVY_LOSS {
            WINS_HEAVY_LOSS
        } else {
            WINS
        };
        if self.wins < wins {
            return None;
        }
        self.moved(relay);
        self.trial = Some(Trial {
            gain_ms: Some(gain),
            ..trial
        });
        Some(relay)
    }

    fn waiting(&self, path: Option<NodeId>, score: f64, now: Instant) -> bool {
        self.waits
            .iter()
            .any(|wait| wait.path == path && now < wait.until && score > wait.better)
    }
}

impl Trial {
    /// Whether to keep the new path, or `None` while that is open.
    fn verdict(
        &self,
        now: Instant,
        quic: &PeerQuicStats,
        datagrams: bool,
        busy: bool,
    ) -> Option<bool> {
        let past = now.saturating_duration_since(self.since);
        let sent = quic.sent_packets.saturating_sub(self.base.sent_packets);
        let lost = quic.lost_packets.saturating_sub(self.base.lost_packets);
        let loss = lost as f64 / sent.max(1) as f64;
        if sent >= 20 && lost >= 3 && loss >= (self.loss * 2.0).max(0.15) {
            return Some(false);
        }
        if past < TRIAL_MIN {
            return None;
        }
        let Some(gain) = self.gain_ms else {
            return Some(sent as f64 / past.as_secs_f64() > self.rate * 1.1);
        };
        let acks = quic.acks_rx.saturating_sub(self.base.acks_rx);
        let enough = acks >= TRIAL_ACKS && (self.loss == 0.0 || sent >= LOSS_PACKETS);
        if !enough && past < TRIAL_MAX {
            return None;
        }
        // The peer may still answer over the other path, and then only half of
        // the gain shows. Without traffic there is nothing to judge.
        let loss = if lost >= 2 { loss } else { 0.0 };
        let before = score(self.rtt_ms, self.loss, datagrams, 0.0);
        let after = score(quic.rtt_us as f64 / 1000.0, loss, datagrams, 0.0);
        Some(busy || acks < TRIAL_ACKS || after <= before - gain / 4.0)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// One path of the model: round trip, loss one way, the loss only traffic
    /// sees, and the packets a second it carries.
    #[derive(Clone, Copy)]
    struct Path {
        rtt: f64,
        loss: f64,
        hidden: f64,
        rate: f64,
    }

    const fn path(rtt: f64, loss: f64) -> Path {
        Path {
            rtt,
            loss,
            hidden: 0.0,
            rate: 10_000.0,
        }
    }

    struct World {
        now: Instant,
        seed: u64,
        choice: Choice,
        direct: (Rtts, Answers),
        relay: (Rtts, Answers),
        on: Option<NodeId>,
        quic: PeerQuicStats,
        moves: Vec<(u64, bool)>,
        at: u64,
        measured: u64,
        next: Option<Instant>,
    }

    fn relay() -> NodeId {
        NodeId::from_bytes([7; 32])
    }

    impl World {
        fn new() -> Self {
            Self {
                now: Instant::now(),
                seed: 42,
                choice: Choice::default(),
                direct: Default::default(),
                relay: Default::default(),
                on: None,
                quic: PeerQuicStats::default(),
                moves: Vec::new(),
                at: 0,
                measured: 0,
                next: None,
            }
        }

        fn random(&mut self) -> f64 {
            self.seed = self
                .seed
                .wrapping_mul(6_364_136_223_846_793_005)
                .wrapping_add(1_442_695_040_888_963);
            (self.seed >> 33) as f64 / (1u64 << 31) as f64
        }

        fn probe(&mut self, path: Path) -> Option<f64> {
            let lost = self.random() < path.loss || self.random() < path.loss;
            let jitter = 1.0 + 0.1 * (self.random() - 0.5);
            (!lost).then_some(path.rtt * jitter)
        }

        /// Runs for `seconds` with `wanted` packets to send a second.
        fn run(&mut self, seconds: u64, direct: Path, other: Path, wanted: f64) {
            for _ in 0..seconds {
                self.at += 1;
                self.now += Duration::from_secs(1);
                let on = if self.on.is_some() { other } else { direct };
                let rate = wanted.min(on.rate);
                for _ in 0..rate as u64 {
                    self.quic.sent_packets += 1;
                    let lost = self.random() < on.loss + on.hidden;
                    self.quic.lost_packets += u64::from(lost);
                }
                self.quic.acks_rx += rate as u64 / 2;
                let queue = if wanted > on.rate { on.rtt } else { 0.0 };
                self.quic.rtt_us = ((on.rtt + queue) * 1000.0) as u64;
                if self.at.is_multiple_of(5) {
                    let answer = self.probe(direct);
                    self.direct.1.push(answer.is_some());
                    answer.inspect(|ms| self.direct.0.push(*ms));
                }
                let (rtts, answers) = self.direct;
                let probed = Probed {
                    relay: None,
                    rtts: &rtts,
                    loss: answers.loss(),
                    bias_ms: 0.0,
                };
                let measure = self.on.is_some()
                    || self
                        .choice
                        .measure(&probed, 1, &mut self.next, self.now)
                        .is_some();
                self.measured += u64::from(measure);
                if measure && self.at.is_multiple_of(2) {
                    let answer = self.probe(other);
                    self.relay.1.push(answer.is_some());
                    answer.inspect(|ms| self.relay.0.push(*ms));
                }
                let through = Probed {
                    relay: Some(relay()),
                    rtts: &self.relay.0,
                    loss: self.relay.1.loss(),
                    bias_ms: 5.0,
                };
                let (current, others) = if self.on.is_some() {
                    (through, [probed])
                } else {
                    (probed, [through])
                };
                if let Some(to) = self.choice.step(self.now, &current, &others, self.quic) {
                    self.on = to;
                    self.moves.push((self.at, to.is_some()));
                }
            }
        }
    }

    const HOUR: u64 = 3600;

    #[test]
    fn one_lost_probe_is_not_a_loss() {
        let mut answers = Answers::default();
        for _ in 0..7 {
            answers.push(true);
        }
        answers.push(false);
        assert_eq!(answers.loss(), 0.0);
        for _ in 0..56 {
            answers.push(true);
        }
        answers.push(false);
        answers.push(false);
        assert!((0.01..0.03).contains(&answers.loss()), "{}", answers.loss());
    }

    #[test]
    fn a_much_shorter_relay_is_taken_and_kept() {
        let mut world = World::new();
        world.run(HOUR, path(120.0, 0.0), path(40.0, 0.0), 30.0);
        assert_eq!(world.moves.len(), 1, "{:?}", world.moves);
        assert!(world.moves[0].0 < 90, "{:?}", world.moves);
        assert!(world.on.is_some());
    }

    #[test]
    fn a_lossy_direct_path_is_left_once() {
        let mut world = World::new();
        world.run(HOUR, path(60.0, 0.08), path(65.0, 0.0), 50.0);
        assert!(world.on.is_some(), "{:?}", world.moves);
        // Its short round trip must not bring the traffic back.
        assert!(world.moves.len() <= 3, "{:?}", world.moves);
    }

    #[test]
    fn about_as_good_is_no_reason_to_move() {
        for (direct, other) in [(50.0, 45.0), (200.0, 180.0), (40.0, 30.0), (10.0, 1.0)] {
            let mut world = World::new();
            world.run(HOUR, path(direct, 0.001), path(other, 0.0), 30.0);
            assert!(world.moves.is_empty(), "{direct} {other} {:?}", world.moves);
        }
    }

    #[test]
    fn a_relay_that_only_answers_probes_well_is_left_for_longer_each_time() {
        let mut world = World::new();
        let other = Path {
            hidden: 0.3,
            ..path(40.0, 0.0)
        };
        world.run(HOUR * 2, path(120.0, 0.0), other, 30.0);
        assert!(world.on.is_none());
        let tries: Vec<u64> = world.moves.iter().step_by(2).map(|m| m.0).collect();
        assert!((3..=8).contains(&tries.len()), "{tries:?}");
        let gaps: Vec<u64> = tries.windows(2).map(|pair| pair[1] - pair[0]).collect();
        assert!(
            gaps[0] >= 120 && gaps.windows(2).all(|g| g[1] >= g[0]),
            "{gaps:?}"
        );
        for pair in world.moves.chunks(2) {
            assert!(pair[1].0 - pair[0].0 <= 20, "{:?}", world.moves);
        }
    }

    #[test]
    fn a_direct_path_that_is_good_again_takes_the_traffic_back() {
        let mut world = World::new();
        world.run(600, path(180.0, 0.05), path(90.0, 0.0), 30.0);
        assert!(world.on.is_some());
        world.run(600, path(60.0, 0.0), path(90.0, 0.0), 30.0);
        assert!(world.on.is_none(), "{:?}", world.moves);
    }

    #[test]
    fn a_direct_path_that_got_much_shorter_is_taken_at_once() {
        let mut world = World::new();
        world.run(60, path(120.0, 0.0), path(40.0, 0.0), 30.0);
        assert!(world.on.is_some());
        // Its probes are 5 s apart here, and the median follows half of them.
        world.run(75, path(5.0, 0.0), path(40.0, 0.0), 30.0);
        assert!(world.on.is_none(), "{:?}", world.moves);
    }

    #[test]
    fn a_path_that_hardly_works_is_left_soon() {
        let mut world = World::new();
        world.run(60, path(40.0, 0.0), path(50.0, 0.0), 30.0);
        world.run(60, path(40.0, 0.3), path(50.0, 0.0), 30.0);
        assert!(world.on.is_some(), "{:?}", world.moves);
    }

    #[test]
    fn a_transfer_moves_to_the_direct_path_only_if_that_is_faster() {
        let narrow = Path {
            rate: 800.0,
            ..path(40.0, 0.0)
        };
        let mut world = World::new();
        world.run(300, path(120.0, 0.0), narrow, 30.0);
        assert!(world.on.is_some());
        world.run(60, path(120.0, 0.0), narrow, 4000.0);
        assert!(world.on.is_none(), "{:?}", world.moves);

        let slow = Path {
            rate: 500.0,
            ..path(120.0, 0.0)
        };
        let mut world = World::new();
        world.run(300, slow, narrow, 30.0);
        world.run(600, slow, narrow, 4000.0);
        assert!(world.on.is_some(), "{:?}", world.moves);
        assert!(world.moves.len() <= 7, "{:?}", world.moves);
    }

    #[test]
    fn a_transfer_on_the_direct_path_stays_there() {
        let mut world = World::new();
        world.run(HOUR, path(120.0, 0.0), path(40.0, 0.0), 2000.0);
        assert!(world.moves.is_empty(), "{:?}", world.moves);
    }

    #[test]
    fn relays_are_measured_for_a_while_at_a_time() {
        let mut world = World::new();
        world.run(HOUR, path(50.0, 0.0), path(45.0, 0.0), 30.0);
        assert!((200..800).contains(&world.measured), "{}", world.measured);
        let mut world = World::new();
        world.run(HOUR, path(12.0, 0.0), path(1.0, 0.0), 30.0);
        assert_eq!(world.measured, 0);
    }

    #[test]
    fn measurements_of_several_peers_begin_one_after_another() {
        let start = Instant::now();
        let mut rtts = Rtts::default();
        (0..3).for_each(|_| rtts.push(80.0));
        let direct = Probed {
            relay: None,
            rtts: &rtts,
            loss: 0.0,
            bias_ms: 0.0,
        };
        let mut next = None;
        let mut peers: [Choice; 10] = Default::default();
        for second in 0..60 {
            let now = start + Duration::from_secs(second);
            for peer in &mut peers {
                peer.measure(&direct, 1, &mut next, now);
            }
        }
        assert_eq!(peers.iter().filter(|p| p.rounds == 1).count(), 3);
        assert!(peers.iter().all(|p| p.rounds < 2));
    }

    #[test]
    fn every_group_of_relays_is_measured_before_the_pause() {
        let start = Instant::now();
        let mut rtts = Rtts::default();
        (0..3).for_each(|_| rtts.push(80.0));
        let direct = Probed {
            relay: None,
            rtts: &rtts,
            loss: 0.0,
            bias_ms: 0.0,
        };
        let mut choice = Choice::default();
        let mut next = None;
        let seen: Vec<_> = (0..600)
            .step_by(20)
            .map(|s| choice.measure(&direct, 2, &mut next, start + Duration::from_secs(s)))
            .collect();
        assert_eq!(seen[..5], [Some(0), Some(0), Some(1), Some(1), None]);
        assert_eq!(seen[18..20], [None, Some(0)]);
    }
}
