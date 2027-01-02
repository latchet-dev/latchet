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

/// Probes lost in a row on a path that carries nothing any more.
const DEAD_PROBES: u32 = 3;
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
/// The same during a transfer: one that begins sends too much for some seconds,
/// until it knows what the path carries.
const WINS_BUSY: u8 = 4;
/// Loss of a path that is barely usable.
pub(super) const HEAVY_LOSS: f64 = 0.2;
/// Packets that tell a loss of one percent from none.
const LOSS_PACKETS: u64 = 300;
/// The same for a loss of [`HEAVY_LOSS`].
const HEAVY_LOSS_PACKETS: u64 = 40;
/// The same when half of them or more are lost.
const DEAD_LOSS_PACKETS: u64 = 8;
/// Packets a second above which the traffic's own queue hides the path's
/// round trip.
const BUSY_RATE: f64 = 200.0;
/// Steps of sending that much before the throughput of the direct path is tried.
const BUSY_STEPS: u8 = 5;
/// A trial lasts at least this long, and at most [`TRIAL_MAX`].
const TRIAL_MIN: Duration = Duration::from_secs(10);
const TRIAL_MAX: Duration = Duration::from_secs(60);
/// Acknowledged packets that let QUIC's smoothed round trip follow a change.
const TRIAL_ACKS: u64 = 16;
/// How long a path waits after a failed trial; doubles up to [`WAIT_MAX`].
const WAIT: Duration = Duration::from_secs(120);
const WAIT_MAX: Duration = Duration::from_secs(1800);
/// The same for the direct path while the relay in use is hardly usable.
const WAIT_BROKE: Duration = Duration::from_secs(30);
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

    pub(super) fn longest(&self) -> u16 {
        self.ms.into_iter().max().unwrap_or(0)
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

    /// Forgets the last probes if they were lost. They tell when the path was
    /// down, and not what it loses while it works.
    pub fn skip_outage(&mut self) {
        let lost = self.bits.trailing_ones();
        self.bits = self.bits.checked_shr(lost).unwrap_or(0);
        self.len = self.len.saturating_sub(lost as u8);
    }

    /// The share of packets lost one way. One missing answer says nothing, and
    /// neither do a few probes, but after several in a row nothing gets through.
    pub fn loss(&self) -> f64 {
        if self.bits.trailing_ones() >= DEAD_PROBES {
            return 1.0;
        }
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
    /// Packets delivered a second on the path before, when a transfer was sent
    /// there, and the most within one step since.
    rate: f64,
    most: f64,
    sending: bool,
    /// Steps in a row with a transfer that is sent.
    sent: u8,
    /// Traffic did much worse on the path before than its probes promised.
    broke: bool,
}

/// A path that is not tried again before `until`. One that was left for a
/// better one may be tried sooner when its score falls to `better`, or when the
/// path in use turns bad. One that failed may not: its probes promised too much.
#[derive(Debug, Clone, Copy)]
struct Wait {
    path: Option<NodeId>,
    until: Instant,
    length: Duration,
    better: Option<f64>,
}

/// Hands out measurements to all peers, one after another.
#[derive(Debug, Default)]
pub struct Turns {
    /// When the next one may begin.
    next: Option<Instant>,
    /// The peer that has waited longest for one.
    first: Option<NodeId>,
}

impl Turns {
    /// Looks who is waiting.
    pub fn look<'a>(&mut self, peers: impl Iterator<Item = (NodeId, &'a Choice)>) {
        self.first = peers
            .filter_map(|(peer, choice)| Some((choice.due?, peer)))
            .min_by_key(|(due, _)| *due)
            .map(|(_, peer)| peer);
    }

    fn take(&mut self, peer: NodeId, now: Instant) -> bool {
        let free = self.next.is_none_or(|next| now >= next)
            && self.first.is_none_or(|first| first == peer);
        if free {
            self.next = Some(now + MEASURE_SPACING);
        }
        free
    }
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
    /// Whether the last step was busy. What it lost may only be noticed now.
    was_busy: bool,
    /// The datagrams sent so far, and when that last changed.
    datagrams: (u64, Option<Instant>),
    waits: Vec<Wait>,
    /// When measuring the relays began, and the score of the direct path then.
    measured: Option<(Instant, f64)>,
    /// How often measuring began.
    rounds: usize,
    /// Since when a measurement is due that could not begin yet.
    pub(super) due: Option<Instant>,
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
        self.was_busy = false;
        self.trial = None;
    }

    /// Starts over after a time in which the paths were not compared.
    pub fn restart(&mut self) {
        self.moved(self.on);
    }

    /// Whether the connection carries datagrams. A trial must not see that
    /// change because of a pause between two of them.
    pub fn datagrams(&mut self, sent: u64, now: Instant) -> bool {
        // Another connection counts from the beginning.
        if sent > self.datagrams.0 {
            self.datagrams.1 = Some(now);
        }
        self.datagrams.0 = sent;
        self.datagrams
            .1
            .is_some_and(|at| now.saturating_duration_since(at) < TRIAL_MAX)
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

    /// Whether the current path, whose probes lose `probes`, is a bad one.
    pub fn loses_much(&self, probes: f64) -> bool {
        self.loss().max(probes) >= HEAVY_LOSS
    }

    /// Which of `groups` groups of relays should be measured while the direct
    /// path is used. Each is measured for a while, and then there is a pause: a
    /// session costs the relay one of its places.
    pub fn measure(
        &mut self,
        direct: &Probed,
        groups: usize,
        turns: &mut Turns,
        peer: NodeId,
        now: Instant,
    ) -> Option<usize> {
        let due = self.due.take();
        if groups == 0 {
            return None;
        }
        let rtt = direct.rtts.middle().map_or(0.0, |(rtt, _)| rtt);
        let loss = self.loss().max(direct.loss);
        if rtt < MEASURE_MIN_MS && loss == 0.0 {
            return None;
        }
        let cost = score(rtt, loss, false, 0.0);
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
        if !turns.take(peer, now) {
            self.due = due.or(Some(now));
            return None;
        }
        self.measured = Some((now, cost));
        self.rounds += 1;
        Some((self.rounds - 1) % groups)
    }

    /// Measures the relays measured last once more, as soon as it is its turn.
    pub fn measure_again(&mut self) {
        if self.measured.take().is_some() {
            self.rounds -= 1;
        }
    }

    /// Whether a measurement begins now.
    pub fn measure_begins(&self, now: Instant) -> bool {
        self.measured.is_some_and(|(since, _)| since == now)
    }

    /// The group of relays measured last.
    pub fn last_group(&self, groups: usize) -> Option<usize> {
        self.rounds.checked_sub(1)?.checked_rem(groups)
    }

    /// Whether `step` would compare the paths now.
    pub fn step_due(&self, now: Instant) -> bool {
        self.last
            .is_none_or(|(at, _)| now.saturating_duration_since(at) >= STEP)
    }

    /// Whether the direct path was left or failed a short time ago.
    pub fn direct_waits(&self, now: Instant) -> bool {
        self.waits
            .iter()
            .any(|wait| wait.path.is_none() && now < wait.until)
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
            better: score.map(|score| score / 2.0),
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
            // The counters may still be those of another path.
            self.last = Some((now, quic));
            self.settling = true;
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
        let data = quic.data_frames.saturating_sub(before.data_frames) as f64 / seconds;
        let datagrams = self.datagrams(quic.datagrams, now);
        let lost = quic.lost_packets.saturating_sub(before.lost_packets);
        let delivered = quic.delivered.saturating_sub(before.delivered) as f64 / seconds;
        let quiet = !std::mem::replace(&mut self.was_busy, busy) && !busy;
        if quiet {
            self.halves[0].0 += sent;
            self.halves[0].1 += lost;
        }
        self.steps = self.steps.saturating_add(1);
        // Sparse traffic needs longer until its loss can be told.
        if self.steps >= LOSS_STEPS && self.halves[0].0 >= HEAVY_LOSS_PACKETS / 2 {
            self.steps = 0;
            self.halves = [(0, 0), self.halves[0]];
        }

        if let Some(trial) = &mut self.trial {
            trial.most = trial.most.max(delivered);
            let sending = data > BUSY_RATE;
            trial.sent = u8::from(sending) * trial.sent.saturating_add(1);
            if !quiet && !trial.broke {
                // What a transfer loses by sending too much is not the path's.
                trial.base.sent_packets += sent;
                trial.base.lost_packets += lost;
            }
        }
        if let Some(trial) = self.trial {
            let verdict = trial.verdict(now, &before, &quic, datagrams, busy, data)?;
            self.trial = None;
            if verdict == Verdict::Keep {
                let left = others.iter().find(|other| other.relay == trial.from);
                let score = left.and_then(|left| left.score(datagrams));
                let score = (!trial.broke).then(|| score.unwrap_or(0.0));
                self.wait(trial.from, score, now);
                return None;
            }
            // Without a verdict it waits as long as before, whatever its score.
            self.wait(
                current.relay,
                (verdict == Verdict::Open).then_some(-1.0),
                now,
            );
            self.moved(trial.from);
            return Some(trial.from);
        }

        // A transfer may lose packets by sending too much, so its loss says
        // nothing about the time after it.
        let mut loss = if busy { 0.0 } else { self.loss() };
        let share = lost as f64 / sent.max(1) as f64;
        if (busy || current.relay.is_some())
            && (sent >= HEAVY_LOSS_PACKETS && share >= HEAVY_LOSS
                || sent >= DEAD_LOSS_PACKETS && share >= 0.5)
        {
            // What the relay carried before must not hide that it stopped.
            loss = loss.max(share);
        }
        let trial = Trial {
            from: current.relay,
            since: now,
            base: quic,
            // What the gain was computed with; little traffic shows no loss.
            loss: loss.max(current.loss),
            rtt_ms: quic.rtt_us as f64 / 1000.0,
            gain_ms: None,
            rate: delivered,
            most: 0.0,
            sending: data > BUSY_RATE,
            sent: 0,
            broke: false,
        };
        let middle = current.rtts.middle();
        let promised = middle.map_or(f64::MAX, |(rtt, _)| {
            score(rtt, current.loss, datagrams, current.bias_ms)
        });
        // A relay can tell probes from traffic and treat them differently.
        // Hardly anything can be worse than one that does.
        let relayed = current.relay.is_some();
        let rtt_quic = if relayed { trial.rtt_ms } else { 0.0 };
        let seen = loss.max(current.loss);
        let broke = relayed && score(rtt_quic, seen, datagrams, current.bias_ms) > promised * 3.0;
        if busy && loss < HEAVY_LOSS && !broke {
            // The queue of this much traffic is not the path's, so only the
            // throughput can be compared. The relay's link may be the narrower.
            self.wins = 0;
            self.busy = (self.busy + 1).min(BUSY_STEPS);
            let direct = others.iter().find(|other| other.relay.is_none());
            if self.busy >= BUSY_STEPS
                && data > BUSY_RATE
                && direct.is_some_and(|direct| {
                    direct.loss < HEAVY_LOSS && !self.waiting(direct.relay, 0.0, false, now)
                })
            {
                self.moved(None);
                self.trial = Some(trial);
                return Some(None);
            }
            return None;
        }
        self.busy = 0;

        let (rtt, spread) = middle?;
        let cost = score(rtt.max(rtt_quic), seen, datagrams, current.bias_ms);
        let losing = loss >= HEAVY_LOSS;
        let mut best: Option<(Option<NodeId>, f64, f64)> = None;
        for other in others {
            let (Some((_, spread)), Some(score)) = (other.rtts.middle(), other.score(datagrams))
            else {
                continue;
            };
            if self.waiting(other.relay, score, losing || broke, now) {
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
        self.wins = self.wins.saturating_add(1);
        let wins = match (losing, busy) {
            (true, true) => WINS_BUSY,
            (true, false) => WINS_HEAVY_LOSS,
            _ => WINS,
        };
        // Right after the route has changed there is nothing yet to compare the
        // other path with.
        if self.wins < wins || quic.rtt_us == 0 {
            return None;
        }
        self.moved(relay);
        self.trial = Some(Trial {
            gain_ms: Some(gain),
            broke,
            ..trial
        });
        Some(relay)
    }

    /// Whether a path is not to be tried now. `broke` tells that the one in use
    /// is hardly usable.
    fn waiting(&self, path: Option<NodeId>, score: f64, broke: bool, now: Instant) -> bool {
        self.waits.iter().any(|wait| {
            wait.path == path
                && now < wait.until
                && match wait.better {
                    Some(better) => !broke && score > better,
                    None if broke && path.is_none() => now + wait.length < wait.until + WAIT_BROKE,
                    None => true,
                }
        })
    }
}

/// How a trial ends.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Verdict {
    Keep,
    Failed,
    /// The transfer ended, so the throughput stays unknown.
    Open,
}

impl Trial {
    /// Whether to keep the new path, or `None` while the trial goes on.
    fn verdict(
        &self,
        now: Instant,
        before: &PeerQuicStats,
        quic: &PeerQuicStats,
        datagrams: bool,
        busy: bool,
        data: f64,
    ) -> Option<Verdict> {
        let keep = |keep| Some(if keep { Verdict::Keep } else { Verdict::Failed });
        let past = now.saturating_duration_since(self.since);
        let sent = quic.sent_packets.saturating_sub(self.base.sent_packets);
        let lost = quic.lost_packets.saturating_sub(self.base.lost_packets);
        let loss = lost as f64 / sent.max(1) as f64;
        if !busy && sent >= 20 && lost >= 3 && loss >= (self.loss * 2.0).max(0.15) {
            return keep(false);
        }
        if past < TRIAL_MIN {
            return None;
        }
        let acks = quic.delivered.saturating_sub(self.base.delivered);
        // Data of a step ago would have been acknowledged by now.
        if acks == 0 && before.data_frames > self.base.data_frames {
            return keep(false);
        }
        let Some(gain) = self.gain_ms else {
            let faster = acks as f64 / past.as_secs_f64() > self.rate * 1.1;
            if !faster && data < BUSY_RATE / 10.0 && loss < HEAVY_LOSS {
                return Some(Verdict::Open);
            }
            return keep(faster);
        };
        if busy && !self.broke {
            // The queue of a transfer hides the round trip of the path. Only one
            // that was sent before tells how much got through there.
            if !self.sending || self.most >= self.rate * 0.9 {
                return keep(true);
            }
            // It may have begun within the last step.
            if self.sent < 2 && past < TRIAL_MAX {
                return None;
            }
            return keep(self.sent < 2);
        }
        let enough = acks >= TRIAL_ACKS && (self.loss == 0.0 || sent >= LOSS_PACKETS);
        if !enough && past < TRIAL_MAX {
            return None;
        }
        // The peer may still answer over the other path, and then only half of
        // the gain shows. Without traffic there is nothing to judge.
        let loss = if lost >= 2 { loss } else { 0.0 };
        let before = score(self.rtt_ms, self.loss, datagrams, 0.0);
        let after = score(quic.rtt_us as f64 / 1000.0, loss, datagrams, 0.0);
        keep(acks < TRIAL_ACKS || after <= before - gain / 4.0)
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
        turns: Turns,
        /// Milliseconds the relay adds to traffic, but not to probes.
        delay: f64,
        /// Packets that come in a second, and the ones that only acknowledge them.
        received: u64,
        acks: u64,
        /// Seconds from one datagram to the next, or 0 without any.
        datagrams: u64,
    }

    #[test]
    fn a_new_connection_without_datagrams_carries_none() {
        let mut choice = Choice::default();
        let start = Instant::now();
        assert!(!choice.datagrams(0, start));
        assert!(choice.datagrams(7, start));
        assert!(choice.datagrams(0, start + Duration::from_secs(50)));
        assert!(!choice.datagrams(0, start + Duration::from_secs(70)));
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
                turns: Turns::default(),
                delay: 0.0,
                received: 0,
                acks: 0,
                datagrams: 0,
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
                self.quic.received_packets += self.received;
                self.quic.sent_packets += self.acks;
                self.at += 1;
                if self.datagrams > 0 && self.at.is_multiple_of(self.datagrams) {
                    self.quic.datagrams += 1;
                }
                self.now += Duration::from_secs(1);
                let on = if self.on.is_some() { other } else { direct };
                let rate = wanted.min(on.rate);
                for _ in 0..rate as u64 {
                    self.quic.sent_packets += 1;
                    self.quic.data_frames += 1;
                    let lost = self.random() < on.loss + on.hidden;
                    self.quic.lost_packets += u64::from(lost);
                    self.quic.delivered += u64::from(!lost);
                }
                let queue = if wanted > on.rate { on.rtt } else { 0.0 };
                let delay = if self.on.is_some() { self.delay } else { 0.0 };
                self.quic.rtt_us = ((on.rtt + queue + delay) * 1000.0) as u64;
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
                        .measure(&probed, 1, &mut self.turns, relay(), self.now)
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
    fn little_traffic_leaves_a_lossy_direct_path_for_good() {
        let mut world = World::new();
        world.run(HOUR, path(60.0, 0.08), path(65.0, 0.0), 4.0);
        assert!(world.on.is_some(), "{:?}", world.moves);
        assert!(world.moves.len() <= 3, "{:?}", world.moves);
        assert!(world.moves[0].0 < 600, "{:?}", world.moves);
    }

    /// Traffic that began on another path, whose losses come in late.
    #[test]
    fn losses_from_before_do_not_count_for_a_direct_path() {
        let mut world = World::new();
        world.run(1, path(150.0, 0.5), path(200.0, 0.0), 100.0);
        world.run(HOUR, path(150.0, 0.0), path(200.0, 0.0), 30.0);
        assert!(world.moves.is_empty(), "{:?}", world.moves);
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

    /// A transfer that begins sends too much until it knows what fits.
    #[test]
    fn the_first_seconds_of_a_transfer_do_not_end_the_use_of_a_path() {
        let slow = Path {
            rate: 300.0,
            ..path(120.0, 0.0)
        };
        let good = path(40.0, 0.0);
        let drops = Path {
            hidden: 0.4,
            ..good
        };
        for seconds in [2, 4, 6] {
            let mut world = World::new();
            world.run(300, slow, good, 30.0);
            assert_eq!(world.moves.len(), 1);
            for _ in 0..10 {
                world.run(seconds, slow, drops, 3000.0);
                // Also when the transfer ends with that.
                world.run(20, slow, good, 30.0);
            }
            assert_eq!(world.moves.len(), 1, "{seconds} {:?}", world.moves);
        }
    }

    /// Its requests are fewer than those before, which says nothing.
    #[test]
    fn a_download_does_not_undo_a_change() {
        for during in [30.0, 20.0, 3.0] {
            let (slow, good) = (path(120.0, 0.0), path(40.0, 0.0));
            let mut world = World::new();
            while world.on.is_none() {
                world.run(1, slow, good, 30.0);
            }
            world.run(3, slow, good, 30.0);
            world.received = 1500;
            world.run(60, slow, good, during);
            assert_eq!(world.moves.len(), 1, "{during} {:?}", world.moves);
        }
    }

    #[test]
    fn an_upload_with_pauses_does_not_return_to_a_path_that_drops_much() {
        let (bad, good) = (path(60.0, 0.0), path(70.0, 0.0));
        let dropping = Path { hidden: 0.3, ..bad };
        for pause in [4, 8] {
            let mut world = World::new();
            world.run(60, bad, good, 30.0);
            while world.on.is_none() {
                world.run(1, dropping, good, 1500.0);
            }
            for _ in 0..30 {
                world.run(4, dropping, good, 1500.0);
                world.run(pause, dropping, good, 2.0);
            }
            assert_eq!(world.moves.len(), 1, "{pause} {:?}", world.moves);
        }
    }

    #[test]
    fn a_transfer_leaves_a_direct_path_that_drops_much_of_it() {
        let bad = Path {
            hidden: 0.3,
            ..path(60.0, 0.0)
        };
        let mut world = World::new();
        world.run(60, path(60.0, 0.0), path(70.0, 0.0), 30.0);
        world.run(60, bad, path(70.0, 0.0), 2000.0);
        assert!(world.on.is_some(), "{:?}", world.moves);
        // A relay that carries much less is no way out.
        let narrow = Path {
            rate: 500.0,
            ..path(70.0, 0.0)
        };
        let mut world = World::new();
        world.run(60, path(60.0, 0.0), narrow, 30.0);
        world.run(60, bad, narrow, 2000.0);
        assert!(world.on.is_none(), "{:?}", world.moves);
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
    fn a_relay_that_turns_bad_is_left_although_the_direct_path_waits() {
        let good = path(40.0, 0.0);
        let mut world = World::new();
        world.run(75, path(120.0, 0.0), good, 30.0);
        assert_eq!(world.moves.len(), 1, "{:?}", world.moves);
        let bad = Path {
            hidden: 0.3,
            ..good
        };
        world.run(30, path(120.0, 0.0), bad, 30.0);
        assert_eq!(world.on, None, "{:?}", world.moves);

        // The same when a transfer starts on a narrow relay.
        let narrow = Path {
            rate: 800.0,
            ..good
        };
        let mut world = World::new();
        world.run(75, path(120.0, 0.0), narrow, 30.0);
        assert_eq!(world.moves.len(), 1, "{:?}", world.moves);
        world.run(30, path(120.0, 0.0), narrow, 4000.0);
        assert_eq!(world.on, None, "{:?}", world.moves);
    }

    #[test]
    fn a_relay_that_treats_traffic_badly_after_the_trial_is_rarely_used() {
        for (loss, delay) in [(0.0, 1500.0), (0.3, 0.0), (0.8, 0.0)] {
            let mut world = World::new();
            let (mut used, mut bad) = (0, 0);
            for _ in 0..HOUR {
                used = if world.on.is_some() { used + 1 } else { 0 };
                let evil = used > 20;
                world.delay = if evil { delay } else { 0.0 };
                let hidden = if evil { loss } else { 0.0 };
                let other = Path {
                    hidden,
                    ..path(40.0, 0.0)
                };
                world.run(1, path(120.0, 0.0), other, 30.0);
                bad += u64::from(evil);
            }
            assert!(bad < HOUR / 8, "{loss} {delay} {bad} {:?}", world.moves);
        }
    }

    #[test]
    fn a_relay_that_stops_carrying_larger_packets_is_left_within_seconds() {
        let mut world = World::new();
        world.run(300, path(120.0, 0.0), path(40.0, 0.0), 40.0);
        assert!(world.on.is_some());
        let stalled = Path {
            hidden: 0.6,
            ..path(40.0, 0.0)
        };
        world.run(7, path(120.0, 0.0), stalled, 10.0);
        assert!(world.on.is_none(), "{:?}", world.moves);
    }

    /// A node that downloads sends few packets itself, and packets a second
    /// say nothing about how long each takes.
    #[test]
    fn a_relay_that_delays_a_download_is_left() {
        let start = Instant::now();
        let (mut short, mut long) = (Rtts::default(), Rtts::default());
        for _ in 0..RTTS {
            short.push(30.0);
            long.push(100.0);
        }
        let probed = |relay, rtts, bias_ms| Probed {
            relay,
            rtts,
            loss: 0.0,
            bias_ms,
        };
        for (rtt, stays) in [(40_000, true), (1_900_000, false)] {
            let mut choice = Choice::default();
            let mut quic = PeerQuicStats::default();
            let left = (0..600u64).find(|second| {
                quic.sent_packets += 100;
                quic.data_frames += 1;
                quic.delivered += 100;
                quic.received_packets += 400;
                quic.rtt_us = rtt;
                let current = probed(Some(relay()), &short, 5.0);
                let others = [probed(None, &long, 0.0)];
                let now = start + Duration::from_secs(*second);
                choice.step(now, &current, &others, quic).is_some()
            });
            assert_eq!(left.is_none(), stays, "{rtt} {left:?}");
            assert!(left.is_none_or(|second| second <= 30), "{left:?}");
        }
    }

    #[test]
    fn a_direct_path_that_failed_often_still_replaces_a_relay_that_breaks() {
        let mut world = World::new();
        world.run(120, path(120.0, 0.0), path(40.0, 0.0), 30.0);
        assert!(world.on.is_some());
        for _ in 0..6 {
            let now = world.now;
            world.choice.wait(None, None, now);
        }
        world.run(60, path(60.0, 0.0), path(40.0, 0.0), 30.0);
        let from = world.at;
        while world.on.is_some() && world.at < from + 120 {
            world.run(1, path(60.0, 0.0), path(40.0, 0.35), 30.0);
        }
        assert!(world.at - from <= 60, "{}", world.at - from);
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
        let key = |i| NodeId::from_bytes([i; 32]);
        let mut turns = Turns::default();
        let mut peers: Vec<Choice> = (0..40).map(|_| Choice::default()).collect();
        for second in 0..1600 {
            let now = start + Duration::from_secs(second);
            turns.look((0..).map(key).zip(&peers));
            for (i, peer) in (0..).zip(&mut peers) {
                peer.measure(&direct, 1, &mut turns, key(i), now);
            }
            let began: usize = peers.iter().map(|peer| peer.rounds).sum();
            assert_eq!(began as u64, second / 20 + 1);
        }
        // Every peer gets its turn, however many there are.
        assert!(peers.iter().all(|peer| peer.rounds == 2));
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
        let mut turns = Turns::default();
        let seen: Vec<_> = (0..600)
            .step_by(20)
            .map(|s| {
                let now = start + Duration::from_secs(s);
                choice.measure(&direct, 2, &mut turns, relay(), now)
            })
            .collect();
        assert_eq!(seen[..5], [Some(0), Some(0), Some(1), Some(1), None]);
        assert_eq!(seen[18..20], [None, Some(0)]);
    }

    /// A change is tried, and a transfer that begins then drops a lot.
    #[test]
    fn a_short_transfer_does_not_end_the_trial_of_a_good_path() {
        let (slow, good) = (path(120.0, 0.0), path(40.0, 0.0));
        let drops = Path {
            hidden: 0.4,
            ..good
        };
        for seconds in 1..6 {
            let mut world = World::new();
            while world.on.is_none() {
                world.run(1, slow, good, 30.0);
            }
            world.run(3, slow, good, 30.0);
            world.run(seconds, slow, drops, 3000.0);
            world.run(60, slow, good, 30.0);
            assert_eq!(world.moves.len(), 1, "{seconds} {:?}", world.moves);
        }
    }

    #[test]
    fn losses_that_are_noticed_after_a_transfer_count_as_its_own() {
        for quiet in [1, 2] {
            let (direct, other) = (path(50.0, 0.0), path(45.0, 0.0));
            let mut world = World::new();
            world.run(60, direct, other, 30.0);
            world.run(4, direct, other, 1000.0);
            world.run(quiet, direct, other, 30.0);
            world.quic.lost_packets += 300;
            world.run(60, direct, other, 30.0);
            assert!(world.moves.is_empty(), "{quiet} {:?}", world.moves);
        }
    }

    #[test]
    fn an_upload_that_ends_during_the_trial_says_nothing_about_the_path() {
        let (slow, good) = (path(120.0, 0.0), path(40.0, 0.0));
        let mut world = World::new();
        world.run(300, slow, good, 30.0);
        assert_eq!(world.moves.len(), 1);
        for _ in 0..40 {
            world.run(14, slow, good, 2000.0);
            world.run(60, slow, good, 3.0);
        }
        let tries = world.moves.iter().filter(|(_, relayed)| !relayed).count();
        assert!((10..=21).contains(&tries), "{:?}", world.moves);
        assert!(world.on.is_some());
    }

    /// It sends many packets, but they only acknowledge what comes in.
    #[test]
    fn a_download_does_not_try_the_direct_path_for_its_throughput() {
        let (slow, good) = (path(120.0, 0.0), path(40.0, 0.0));
        let mut world = World::new();
        world.run(300, slow, good, 30.0);
        assert_eq!(world.moves.len(), 1);
        (world.received, world.acks) = (8000, 2000);
        world.run(300, slow, good, 3.0);
        assert_eq!(world.moves.len(), 1, "{:?}", world.moves);
    }

    #[test]
    fn a_pause_between_datagrams_does_not_undo_a_change() {
        let (lossy, good) = (path(60.0, 0.03), path(80.0, 0.0));
        let mut world = World::new();
        world.datagrams = 1;
        while world.on.is_none() {
            world.run(1, lossy, good, 30.0);
        }
        world.datagrams = 0;
        world.run(40, lossy, good, 30.0);
        assert_eq!(world.moves.len(), 1, "{:?}", world.moves);
    }

    #[test]
    fn several_probes_lost_in_a_row_mean_that_nothing_gets_through() {
        let mut answers = Answers::default();
        for _ in 0..64 {
            answers.push(true);
        }
        answers.push(false);
        answers.push(false);
        assert!(answers.loss() < 0.05);
        answers.push(false);
        assert_eq!(answers.loss(), 1.0);
        answers.push(true);
        assert!(answers.loss() < 0.05);
    }
}
