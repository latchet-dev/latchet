use std::cmp::Reverse;
use std::collections::BinaryHeap;

use super::*;

const MSS: u64 = 1200;
const RTT: Duration = Duration::from_millis(50);
/// 10 Mbit/s in bytes per second.
const FAST: u64 = 1_250_000;
/// Gain cycle seed for the simulated paths, so every run is the same.
const SEED: u64 = 0x9e37_79b9_7f4a_7c15;

/// A controller whose gain cycle starts from `seed`.
fn seeded(seed: u64) -> Bbr {
    let mut bbr = Bbr::new(MSS as u16);
    bbr.cycle_rng = seed;
    bbr
}

/// One seed for each offset the gain cycle can start at.
fn seeds_for_every_cycle_start() -> Vec<u64> {
    let mut seeds: Vec<(u8, u64)> = Vec::new();
    let mut seed = SEED;
    while seeds.len() < PACING_GAIN.len() - 1 {
        let mut probe = seed;
        let offset = next_cycle_offset(&mut probe);
        if seeds.iter().all(|&(o, _)| o != offset) {
            seeds.push((offset, seed));
        }
        seed = seed.wrapping_add(2);
    }
    seeds.into_iter().map(|(_, seed)| seed).collect()
}

/// An ACK-clocked bulk sender on a link that delivers one packet at a time.
///
/// Every packet is sent one RTT before its ACK arrives, the way a sender
/// that is limited by its window releases new data as ACKs come back.
struct Path {
    bbr: Bbr,
    base: Instant,
    /// Delivery time of the last packet, relative to `base`.
    clock: Duration,
    next_pn: u64,
    in_flight: u64,
}

impl Path {
    fn new() -> Self {
        Self {
            bbr: seeded(SEED),
            base: Instant::now(),
            clock: RTT,
            next_pn: 0,
            in_flight: 0,
        }
    }

    /// Delivers `count` packets at `rate` bytes per second. With `bunch`,
    /// ACKs are held back and released together at the next multiple of
    /// `bunch`, 10 µs apart, as aggregating links and receivers do.
    /// `check` runs after every ACK.
    fn deliver(
        &mut self,
        count: u64,
        rate: u64,
        bunch: Option<Duration>,
        mut check: impl FnMut(&Bbr),
    ) {
        let gap = Duration::from_nanos(MSS * 1_000_000_000 / rate);
        let mut acks = Vec::new();
        let mut last_ack = Duration::ZERO;
        for _ in 0..count {
            self.clock += gap;
            let mut at = self.clock;
            if let Some(bunch) = bunch {
                let n = at.as_nanos().div_ceil(bunch.as_nanos()) as u32;
                at = bunch * n;
            }
            // ACKs that land on the same instant leave the receiver back to
            // back.
            at = at.max(last_ack + Duration::from_micros(10));
            last_ack = at;
            acks.push(at);
        }
        let first_pn = self.next_pn;
        let mut sent = 0;
        for (i, &at) in acks.iter().enumerate() {
            while sent < acks.len() && acks[sent] <= at + RTT {
                self.bbr
                    .on_sent(self.base + acks[sent] - RTT, MSS, first_pn + sent as u64);
                self.in_flight += MSS;
                sent += 1;
            }
            let now = self.base + at;
            let pn = first_pn + i as u64;
            self.in_flight -= MSS;
            self.bbr.on_packet_acked(now, now - RTT, MSS, false, RTT);
            self.bbr.on_end_acks(now, self.in_flight, false, Some(pn));
            check(&self.bbr);
        }
        self.next_pn += acks.len() as u64;
    }
}

fn mbit(bytes_per_second: u64) -> f64 {
    bytes_per_second as f64 * 8.0 / 1e6
}

#[test]
fn bandwidth_estimate_falls_within_ten_rounds_after_the_link_slows() {
    let slow = FAST / 4;
    let mut path = Path::new();
    // Two seconds at 10 Mbit/s.
    path.deliver(2 * FAST / MSS, FAST, None, |_| {});
    let before = path.bbr.max_bandwidth.estimate();
    assert!(
        before > FAST * 9 / 10,
        "estimate {:.2} Mbit/s on a 10 Mbit/s link",
        mbit(before)
    );

    let changed_at = path.bbr.round_count;
    let mut estimate_after_12_rounds = None;
    path.deliver(2 * slow / MSS, slow, None, |bbr| {
        if bbr.round_count == changed_at + 12 && estimate_after_12_rounds.is_none() {
            estimate_after_12_rounds = Some(bbr.max_bandwidth.estimate());
        }
    });
    let estimate = estimate_after_12_rounds.expect("twelve rounds at the slow rate");
    assert!(
        estimate <= slow * 11 / 10,
        "estimate {:.2} Mbit/s twelve rounds after the link slowed to {:.2} Mbit/s",
        mbit(estimate),
        mbit(slow)
    );
}

#[test]
fn startup_window_stops_growing_at_the_target() {
    let mut bbr = Bbr::new(MSS as u16);
    bbr.min_rtt = RTT;
    bbr.max_bandwidth.max_filter.update_max(1, FAST);
    bbr.acked_bytes = bbr.init_cwnd;
    bbr.cwnd = bbr.min_cwnd;
    let target = bbr.target_cwnd(bbr.cwnd_gain);
    for _ in 0..1000 {
        bbr.calculate_cwnd(MSS, 0);
    }
    assert_eq!(bbr.mode, Mode::Startup);
    assert!(
        bbr.cwnd >= target && bbr.cwnd < target + MSS,
        "Startup window {} bytes, target {} bytes",
        bbr.cwnd,
        target
    );
}

#[test]
fn ack_bursts_do_not_raise_the_estimate_above_the_delivery_rate() {
    let mut path = Path::new();
    let mut highest = 0;
    path.deliver(
        3 * FAST / MSS,
        FAST,
        Some(Duration::from_millis(20)),
        |bbr| {
            highest = highest.max(bbr.max_bandwidth.estimate());
        },
    );
    assert!(
        highest <= FAST * 11 / 10,
        "estimate reached {:.2} Mbit/s on a 10 Mbit/s link",
        mbit(highest)
    );
    let estimate = path.bbr.max_bandwidth.estimate();
    assert!(
        estimate >= FAST * 8 / 10,
        "estimate {:.2} Mbit/s on a 10 Mbit/s link",
        mbit(estimate)
    );
}

#[test]
fn probe_rtt_waits_ten_seconds_after_first_ack_before_entering() {
    let mut bbr = Bbr::new(MSS as u16);
    let base = Instant::now();

    // Even when the very first ACK is application-limited, min_rtt must be
    // captured and the 10 s expiry window anchored without entering ProbeRtt.
    bbr.on_packet_acked(base, base - RTT, MSS, true, RTT);
    bbr.on_end_acks(base, MSS, true, Some(0));
    assert_eq!(bbr.min_rtt, RTT);
    assert_eq!(bbr.mode, Mode::Startup);
    assert_eq!(bbr.probe_rtt_last_started_at, Some(base));

    // A non-app-limited ACK shortly afterwards must not trigger ProbeRtt.
    let mut path = Path::new();
    let mut entered_early = false;
    // Run for 9 seconds at 10 Mbit/s (below MIN_RTT_EXPIRY = 10 s).
    path.deliver(9 * FAST / MSS, FAST, None, |state| {
        if state.mode == Mode::ProbeRtt {
            entered_early = true;
        }
    });
    assert!(!entered_early, "must not enter ProbeRtt within first 10s");
    assert_eq!(path.bbr.mode, Mode::ProbeBw);

    // Once more than 10 seconds pass after the anchor, ProbeRtt triggers and
    // refreshes probe_rtt_last_started_at upon exit.
    let mut entered_at = None;
    path.deliver(2 * FAST / MSS, FAST, None, |state| {
        if state.mode == Mode::ProbeRtt && entered_at.is_none() {
            entered_at = state.probe_rtt_last_started_at;
        }
    });
    assert!(
        entered_at.is_some(),
        "must enter ProbeRtt once MIN_RTT_EXPIRY elapses"
    );

    // Once in-flight drains below probe_rtt_cwnd and PROBE_RTT_TIME passes,
    // ProbeRtt exits and refreshes the next 10 s expiry window.
    let enter_anchor = entered_at.unwrap();
    let drain_now = path.base + path.clock + Duration::from_millis(50);
    path.bbr.on_sent(drain_now, MSS, path.next_pn);
    path.bbr
        .on_packet_acked(drain_now, drain_now - RTT, MSS, false, RTT);
    path.bbr
        .on_end_acks(drain_now, 0, false, Some(path.next_pn));
    assert!(path.bbr.exit_probe_rtt_at.is_some());

    let exit_now = drain_now + PROBE_RTT_TIME + Duration::from_millis(10);
    path.bbr.on_sent(exit_now, MSS, path.next_pn + 1);
    path.bbr
        .on_packet_acked(exit_now, exit_now - RTT, MSS, false, RTT);
    path.bbr
        .on_end_acks(exit_now, 0, false, Some(path.next_pn + 1));
    assert_eq!(path.bbr.mode, Mode::ProbeBw);
    assert!(path.bbr.probe_rtt_last_started_at.unwrap() > enter_anchor);
}

#[test]
fn probe_rtt_keeps_the_rate_of_a_local_network() {
    let window = |min_rtt| {
        let mut bbr = Bbr::new(MSS as u16);
        bbr.min_rtt = min_rtt;
        bbr.max_bandwidth.max_filter.update_max(1, 20 * FAST);
        bbr.mode = Mode::ProbeRtt;
        bbr.window()
    };
    // 200 Mbit/s with answers after 1 ms, although packets travel for 0.1 ms.
    assert!(window(Duration::from_micros(100)) >= 20 * FAST / 1000);
    // A longer path still gives up a quarter of its window.
    assert_eq!(window(RTT), 20 * FAST / 20 * 3 / 4);
}

#[test]
fn probe_bw_cruise_and_drain_trim_standing_queue_headroom() {
    let mut bbr = Bbr::new(MSS as u16);
    bbr.min_rtt = RTT;
    bbr.max_bandwidth.max_filter.update_max(1, FAST);
    bbr.probe_rtt_last_started_at = Some(Instant::now());
    bbr.is_at_full_bandwidth = true;

    let now = Instant::now() + RTT;
    // Drain shrinks cwnd_gain down to 1.0 instead of keeping 2.885x.
    bbr.mode = Mode::Startup;
    bbr.cwnd = bbr.target_cwnd(HIGH_GAIN);
    bbr.maybe_exit_startup_or_drain(now, bbr.target_cwnd(HIGH_GAIN));
    assert_eq!(bbr.mode, Mode::Drain);
    assert_eq!(bbr.cwnd_gain, DRAIN_CWND_GAIN);
    bbr.calculate_cwnd(MSS, 0);
    let bdp = bbr.target_cwnd(1.0);
    assert!(
        bbr.cwnd <= bdp + MSS,
        "Drain cwnd {} bytes did not narrow near 1 BDP {} bytes",
        bbr.cwnd,
        bdp
    );

    // Exiting Drain enters ProbeBw with phase-matched cruise/up/down cwnd_gain.
    bbr.maybe_exit_startup_or_drain(now + RTT, bdp);
    assert_eq!(bbr.mode, Mode::ProbeBw);

    // ProbeBw UP must allow in_flight to reach 1.25 * BDP so cycles advance.
    bbr.current_cycle_offset = 0;
    bbr.pacing_gain = PACING_GAIN[0];
    bbr.cwnd_gain = cwnd_gain_for_pacing_gain(bbr.pacing_gain);
    bbr.calculate_cwnd(bdp, 0);
    assert!(
        bbr.cwnd >= bbr.target_cwnd(1.25),
        "ProbeBw UP cwnd {} below 1.25 BDP target {}",
        bbr.cwnd,
        bbr.target_cwnd(1.25)
    );

    // ProbeBw DOWN narrows back to 1.0 BDP instead of leaving 2.0 * BDP.
    bbr.current_cycle_offset = 1;
    bbr.pacing_gain = PACING_GAIN[1];
    bbr.cwnd_gain = cwnd_gain_for_pacing_gain(bbr.pacing_gain);
    bbr.calculate_cwnd(MSS, 0);
    assert!(
        bbr.cwnd <= bdp + MSS,
        "ProbeBw DOWN cwnd {} did not pull back to 1 BDP {}",
        bbr.cwnd,
        bdp
    );

    // In steady Cruise phase with zero excess ACK aggregation, target window
    // stays near 1.20 * BDP rather than parking ~2 * BDP in the queue.
    bbr.current_cycle_offset = 2;
    bbr.pacing_gain = PACING_GAIN[2];
    bbr.cwnd_gain = cwnd_gain_for_pacing_gain(bbr.pacing_gain);
    assert_eq!(bbr.cwnd_gain, PROBE_BW_CRUISE_CWND_GAIN);
    bbr.calculate_cwnd(bdp, 0);
    assert!(
        bbr.cwnd <= bdp * 5 / 4,
        "Cruise cwnd {} bytes too far above 1 BDP {} bytes",
        bbr.cwnd,
        bdp
    );
}

#[cfg(feature = "transport-probe")]
#[test]
fn transport_probe_tracks_in_flight_delivery_and_jitter() {
    let mut bbr = Bbr::new(MSS as u16);
    let mut now = Instant::now();

    bbr.on_sent(now, 4 * MSS, 1);
    bbr.on_packet_acked(
        now,
        now - Duration::from_millis(20),
        2 * MSS,
        false,
        Duration::from_millis(20),
    );
    bbr.record_probe_rtt_values(20_000, 20_000, 20_000);
    bbr.on_end_acks(now, 2 * MSS, false, Some(1));

    now += Duration::from_millis(24);
    bbr.on_sent(now, 4 * MSS, 2);
    bbr.on_packet_acked(
        now,
        now - Duration::from_millis(20),
        4 * MSS,
        false,
        Duration::from_millis(20),
    );
    bbr.record_probe_rtt_values(21_500, 20_000, 32_000);
    bbr.on_end_acks(now, 4 * MSS, false, Some(2));

    let metrics = bbr.probe_metrics();
    assert_eq!(metrics.bytes_in_flight, 4 * MSS);
    assert_eq!(metrics.acked_bytes, 6 * MSS);
    assert_eq!(metrics.rtt_min_us, 20_000);
    assert_eq!(metrics.rtt_smoothed_us, 21_500);
    assert_eq!(metrics.rtt_latest_est_us, 32_000);
    assert!(metrics.rtt_jitter_us > 0);
}

/// What limits the simulated path's rate.
#[derive(Clone, Copy)]
enum Limit {
    /// A token bucket that drops above `rate` and never queues.
    Policer { rate: u64, burst: u64 },
    /// A FIFO drained at `rate` that drops once `queue` bytes wait.
    Shaper { rate: u64, queue: u64 },
}

/// One packet's fate: (time, packet number, delivered, sent at).
type Event = Reverse<(Duration, u64, bool, Duration)>;

/// A window-limited sender, paced the way quinn paces (1.25 x window /
/// smoothed RTT), on a path with a fixed propagation delay, a rate limit,
/// optional random loss and jitter, and optional blackouts.
struct Sim {
    bbr: Bbr,
    base: Instant,
    now: Duration,
    rtt: Duration,
    limit: Limit,
    /// Random loss in 1/1000.
    loss_per_mille: u64,
    /// Extra delay of each packet, uniform in `0..jitter`.
    jitter: Duration,
    /// Every packet sent in these windows is lost.
    blackouts: Vec<(Duration, Duration)>,
    app_limited: bool,
    /// A sender stopped by its window needs this long after the ACK that
    /// opens it before it sends again, as a host that sleeps and wakes does.
    wake: Duration,
    window_blocked: bool,
    tokens: u64,
    refilled_at: Duration,
    link_free_at: Duration,
    next_pn: u64,
    largest_acked: u64,
    in_flight: u64,
    next_send: Duration,
    srtt: Duration,
    events: BinaryHeap<Event>,
    rng: u64,
    sent: u64,
    lost: u64,
    delivered: u64,
}

impl Sim {
    fn new(rtt: Duration, limit: Limit) -> Self {
        let tokens = match limit {
            Limit::Policer { burst, .. } => burst,
            Limit::Shaper { .. } => 0,
        };
        Self {
            bbr: seeded(SEED),
            base: Instant::now(),
            now: Duration::ZERO,
            rtt,
            limit,
            loss_per_mille: 0,
            jitter: Duration::ZERO,
            blackouts: Vec::new(),
            app_limited: false,
            wake: Duration::ZERO,
            window_blocked: false,
            tokens,
            refilled_at: Duration::ZERO,
            link_free_at: Duration::ZERO,
            next_pn: 0,
            largest_acked: 0,
            in_flight: 0,
            next_send: Duration::ZERO,
            srtt: Duration::ZERO,
            events: BinaryHeap::new(),
            rng: 0x2545_f491_4f6c_dd1d,
            sent: 0,
            lost: 0,
            delivered: 0,
        }
    }

    /// xorshift64, so every run is the same.
    fn random(&mut self) -> u64 {
        self.rng ^= self.rng << 13;
        self.rng ^= self.rng >> 7;
        self.rng ^= self.rng << 17;
        self.rng
    }

    /// When the ACK for a packet sent at `at` arrives, or `None` if the packet
    /// is dropped.
    fn transmit(&mut self, at: Duration) -> Option<Duration> {
        if self
            .blackouts
            .iter()
            .any(|&(from, to)| at >= from && at < to)
        {
            return None;
        }
        if self.loss_per_mille > 0 && self.random() % 1000 < self.loss_per_mille {
            return None;
        }
        let jitter = if self.jitter.is_zero() {
            Duration::ZERO
        } else {
            Duration::from_nanos(self.random() % self.jitter.as_nanos() as u64)
        };
        match self.limit {
            Limit::Policer { rate, burst } => {
                let refill = (at - self.refilled_at).as_nanos() * u128::from(rate) / 1_000_000_000;
                self.tokens = (u128::from(self.tokens) + refill).min(u128::from(burst)) as u64;
                self.refilled_at = at;
                if self.tokens < MSS {
                    return None;
                }
                self.tokens -= MSS;
                Some(at + self.rtt + jitter)
            }
            Limit::Shaper { rate, queue } => {
                let waiting = self.link_free_at.saturating_sub(at);
                if waiting.as_nanos() * u128::from(rate) / 1_000_000_000 > u128::from(queue) {
                    return None;
                }
                let serialisation = Duration::from_nanos(MSS * 1_000_000_000 / rate);
                self.link_free_at = self.link_free_at.max(at) + serialisation;
                Some(self.link_free_at + self.rtt + jitter)
            }
        }
    }

    /// Runs until `until`, calling `check` after every ACK.
    fn run(&mut self, until: Duration, mut check: impl FnMut(&Bbr, Duration)) {
        while self.now < until {
            let next_event = self.events.peek().map(|e| e.0 .0);
            let can_send = self.in_flight + MSS <= self.bbr.window();
            let send_at = self.next_send.max(self.now);
            let sends = can_send.then_some(send_at);
            if next_event
                .into_iter()
                .chain(sends)
                .min()
                .is_none_or(|t| t >= until)
            {
                break;
            }
            if can_send && next_event.is_none_or(|t| send_at <= t) {
                self.now = send_at;
                let pn = self.next_pn;
                self.next_pn += 1;
                self.bbr.on_sent(self.base + send_at, MSS, pn);
                self.in_flight += MSS;
                self.sent += 1;
                let event = match self.transmit(send_at) {
                    Some(ack_at) => (ack_at, pn, true, send_at),
                    // Declared lost a little over a round trip later.
                    None => (
                        send_at + self.rtt + self.jitter + self.rtt / 8,
                        pn,
                        false,
                        send_at,
                    ),
                };
                self.events.push(Reverse(event));
                let srtt = if self.srtt.is_zero() {
                    self.rtt
                } else {
                    self.srtt
                };
                let rate = self.bbr.window() as f64 * 1.25 / srtt.as_secs_f64();
                self.next_send = send_at + Duration::from_secs_f64(MSS as f64 / rate);
                continue;
            }
            self.window_blocked |= !can_send;
            let Some(Reverse((at, pn, delivered, sent_at))) = self.events.pop() else {
                break;
            };
            self.now = at;
            self.in_flight -= MSS;
            let now = self.base + at;
            if !delivered {
                self.lost += 1;
                self.bbr
                    .on_congestion_event(now, self.base + sent_at, false, MSS);
                continue;
            }
            self.delivered += MSS;
            if std::mem::take(&mut self.window_blocked) {
                self.next_send = self.next_send.max(at + self.wake);
            }
            let sample = at - sent_at;
            self.srtt = if self.srtt.is_zero() {
                sample
            } else {
                (self.srtt * 7 + sample) / 8
            };
            self.largest_acked = self.largest_acked.max(pn);
            self.bbr
                .on_packet_acked(now, self.base + sent_at, MSS, self.app_limited, self.srtt);
            self.bbr.on_end_acks(
                now,
                self.in_flight,
                self.app_limited,
                Some(self.largest_acked),
            );
            check(&self.bbr, at);
        }
    }

    /// Sender loss and delivery rate over `from..until`.
    fn measure(&mut self, from: Duration, until: Duration) -> (f64, u64) {
        self.run(from, |_, _| {});
        let (sent, lost, delivered) = (self.sent, self.lost, self.delivered);
        self.run(until, |_, _| {});
        let loss = (self.lost - lost) as f64 / (self.sent - sent).max(1) as f64;
        let rate = bw_from_delta(self.delivered - delivered, until - from).unwrap_or(0);
        (loss, rate)
    }
}

fn secs(s: f64) -> Duration {
    Duration::from_secs_f64(s)
}

/// 50 Mbit/s in bytes per second.
const POLICED: u64 = 6_250_000;

#[test]
fn a_policer_is_found_and_the_sender_stays_at_its_rate() {
    for (rtt, burst) in [
        (Duration::from_millis(20), 4 << 20),
        (Duration::from_millis(100), 256 << 10),
    ] {
        let mut sim = Sim::new(
            rtt,
            Limit::Policer {
                rate: POLICED,
                burst,
            },
        );
        let mut found_at = None;
        sim.run(secs(4.0), |bbr, at| {
            if bbr.policer.in_use && found_at.is_none() {
                found_at = Some(at);
            }
        });
        let found_at = found_at.expect("policer found");
        assert!(found_at < secs(3.0), "found after {found_at:?} at {rtt:?}");
        let bw = sim.bbr.policer.bw;
        assert!(
            bw.abs_diff(POLICED) * 8 <= POLICED,
            "policed rate {:.1} Mbit/s, policer {:.1}",
            mbit(bw),
            mbit(POLICED)
        );
        let (loss, rate) = sim.measure(secs(4.0), secs(9.0));
        assert!(loss <= 0.05, "loss {:.1}% at {rtt:?}", loss * 100.0);
        assert!(
            rate * 10 >= POLICED * 9,
            "delivered {:.1} Mbit/s at {rtt:?}",
            mbit(rate)
        );
    }
}

#[test]
fn a_policer_on_a_one_millisecond_path_keeps_its_rate() {
    // 0.8 ms of propagation plus up to 1.4 ms of host and relay time: the
    // smoothed RTT sits well above the minimum, as on a short relay path.
    let rate = POLICED * 4;
    let mut sim = Sim::new(
        Duration::from_micros(800),
        Limit::Policer {
            rate,
            burst: 4 << 20,
        },
    );
    sim.jitter = Duration::from_micros(1400);
    sim.run(secs(2.0), |_, _| {});
    assert!(sim.bbr.policer.in_use, "policer not found");
    let (loss, delivered) = sim.measure(secs(2.0), secs(5.0));
    assert!(loss <= 0.05, "loss {:.1}%", loss * 100.0);
    assert!(
        delivered * 10 >= rate * 9,
        "delivered {:.1} Mbit/s behind a {:.1} Mbit/s policer",
        mbit(delivered),
        mbit(rate)
    );
}

#[test]
fn random_loss_and_a_shaper_queue_are_not_a_policer() {
    let mut cases = Vec::new();
    // 1% random loss, 100 ms, below a shaper with a two-BDP queue.
    let mut lossy = Sim::new(
        Duration::from_millis(100),
        Limit::Shaper {
            rate: POLICED * 2,
            queue: POLICED * 2 / 5,
        },
    );
    lossy.loss_per_mille = 10;
    cases.push(("1% loss", lossy));
    // Shapers: two BDP at 100 ms, half a BDP at 100 ms, one BDP at 20 ms.
    for (rtt, queue) in [(100, POLICED / 5), (100, POLICED / 20), (20, POLICED / 50)] {
        cases.push((
            "shaper",
            Sim::new(
                Duration::from_millis(rtt),
                Limit::Shaper {
                    rate: POLICED,
                    queue,
                },
            ),
        ));
    }
    for (name, mut sim) in cases {
        let mut found = false;
        sim.run(secs(10.0), |bbr, _| found |= bbr.policer.in_use);
        assert!(!found, "{name} at {:?} taken for a policer", sim.rtt);
        assert!(sim.delivered > 0);
    }
}

#[test]
fn a_flow_control_limited_sender_still_finds_the_policer() {
    let mut sim = Sim::new(
        Duration::from_millis(100),
        Limit::Policer {
            rate: POLICED,
            burst: 1 << 20,
        },
    );
    // quinn reports every ACK of a sender held by flow control as
    // application limited.
    sim.app_limited = true;
    sim.run(secs(5.0), |_, _| {});
    assert!(sim.bbr.policer.in_use, "policer not found");
}

#[test]
fn a_stall_is_not_taken_for_the_policed_rate() {
    // A 200 Mbit/s policer on a 2 ms path that goes silent for a second at a
    // time, with a few round trips of traffic in between: every interval
    // spans a stall, delivers almost nothing over its duration, and looks
    // like the one before.
    let rate = POLICED * 4;
    let mut sim = Sim::new(
        Duration::from_millis(2),
        Limit::Policer {
            rate,
            burst: 64 << 10,
        },
    );
    sim.blackouts = (0..15)
        .map(|i| {
            let start = 0.5 + 1.01 * f64::from(i);
            (secs(start), secs(start + 1.0))
        })
        .collect();
    let mut lowest = u64::MAX;
    sim.run(secs(16.0), |bbr, _| {
        if bbr.policer.in_use {
            lowest = lowest.min(bbr.policer.bw);
        }
    });
    assert!(
        lowest == u64::MAX || lowest * 2 >= rate,
        "policed rate {:.1} Mbit/s behind a {:.1} Mbit/s policer",
        mbit(lowest),
        mbit(rate)
    );
}

#[test]
fn the_policed_rate_is_held_then_probed_again() {
    let mut sim = Sim::new(
        Duration::from_millis(20),
        Limit::Policer {
            rate: POLICED,
            burst: 256 << 10,
        },
    );
    let mut found_at = None;
    let mut left_at = None;
    let mut found_again_at = None;
    sim.run(secs(16.0), |bbr, at| {
        match (found_at, left_at, bbr.policer.in_use) {
            (None, _, true) => found_at = Some(at),
            (Some(_), None, false) => left_at = Some(at),
            (Some(_), Some(_), true) if found_again_at.is_none() => found_again_at = Some(at),
            _ => {}
        }
    });
    let found_at = found_at.expect("policer found");
    let left_at = left_at.expect("probed again");
    let found_again_at = found_again_at.expect("policer found again");
    assert!(
        left_at - found_at >= POLICED_HOLD,
        "held {:?}",
        left_at - found_at
    );
    assert!(
        found_again_at - left_at < secs(1.0),
        "found again after {:?}",
        found_again_at - left_at
    );
}

/// Drives `rounds` round trips of `per_round` packets each, `lost` of which
/// are lost, with the given smoothed RTT. Every round ends with one ACK.
fn lossy_rounds(bbr: &mut Bbr, at: &mut Instant, rounds: u64, srtt: Duration) {
    const PER_ROUND: u64 = 10;
    const LOST: u64 = 3;
    for _ in 0..rounds {
        let first = bbr.max_sent_packet_number + 1;
        bbr.on_sent(*at, PER_ROUND * MSS, first + PER_ROUND - 1);
        *at += RTT;
        bbr.on_congestion_event(*at, *at - RTT, false, LOST * MSS);
        for _ in LOST..PER_ROUND {
            bbr.on_packet_acked(*at, *at - srtt, MSS, false, srtt);
        }
        bbr.on_end_acks(*at, 0, false, Some(first + PER_ROUND - 1));
    }
}

#[test]
fn a_lossy_interval_with_a_standing_queue_is_not_a_policer_sample() {
    // 30% loss at a steady rate: a policer when the round trip stays at the
    // minimum, a shaper's full queue when it is 30 ms above it.
    let mut policed = Bbr::new(MSS as u16);
    let mut at = Instant::now();
    lossy_rounds(&mut policed, &mut at, 12, RTT + Duration::from_millis(2));
    assert!(policed.policer.in_use, "policer not found");

    let mut shaped = Bbr::new(MSS as u16);
    let mut at = Instant::now();
    // The first packet finds the queue empty.
    shaped.on_packet_acked(at, at - RTT, MSS, false, RTT);
    for _ in 0..40 {
        lossy_rounds(&mut shaped, &mut at, 1, RTT + Duration::from_millis(30));
        assert!(!shaped.policer.in_use, "shaper taken for a policer");
    }
}

#[test]
fn after_the_hold_one_matching_interval_resumes_the_policed_rate() {
    let mut bbr = Bbr::new(MSS as u16);
    let mut at = Instant::now();
    lossy_rounds(&mut bbr, &mut at, 12, RTT);
    assert!(bbr.policer.in_use, "policer not found");
    // The hold is over: the sender probes again.
    bbr.policer.in_use_since = Some(at - POLICED_HOLD);
    bbr.policer.rounds = POLICED_MIN_ROUNDS;
    lossy_rounds(&mut bbr, &mut at, 1, RTT);
    assert!(!bbr.policer.in_use, "still at the policed rate");
    // One interval (four rounds) at the same rate is enough to resume.
    lossy_rounds(&mut bbr, &mut at, 5, RTT);
    assert!(bbr.policer.in_use, "policed rate not resumed");
}

#[test]
fn a_short_path_widens_the_policed_window_until_the_policer_drops() {
    let rate = POLICED * 4;
    // Where the gain cycle starts decides when the policer is found and how
    // far below its rate the policed rate lands, so every start is checked.
    for seed in seeds_for_every_cycle_start() {
        for (rtt, widens) in [
            (Duration::from_micros(800), true),
            (Duration::from_millis(20), false),
        ] {
            let mut sim = Sim::new(
                rtt,
                Limit::Policer {
                    rate,
                    burst: 4 << 20,
                },
            );
            sim.bbr.cycle_rng = seed;
            // 0.3 ms from the ACK that opens the window to the next send: on
            // a 0.8 ms path a third of the round, on a 20 ms path nothing.
            sim.wake = Duration::from_micros(300);
            sim.run(secs(2.0), |_, _| {});
            assert!(
                sim.bbr.policer.in_use,
                "policer not found at {rtt:?}, seed {seed:#x}"
            );
            let (loss, delivered) = sim.measure(secs(2.0), secs(5.0));
            let gain = sim.bbr.policer.gain;
            assert_eq!(gain > 1.0, widens, "gain {gain} at {rtt:?}, seed {seed:#x}");
            assert!(
                loss <= 0.05,
                "loss {:.1}% at {rtt:?}, seed {seed:#x}",
                loss * 100.0
            );
            assert!(
                delivered * 10 >= rate * 9,
                "delivered {:.1} Mbit/s behind a {:.1} Mbit/s policer at {rtt:?}, seed {seed:#x}",
                mbit(delivered),
                mbit(rate)
            );
        }
    }
}

#[test]
fn a_policed_rate_above_the_policer_is_dropped_before_the_hold_ends() {
    let mut sim = Sim::new(
        Duration::from_millis(20),
        Limit::Policer {
            rate: POLICED,
            burst: 256 << 10,
        },
    );
    sim.run(secs(2.0), |_, _| {});
    assert!(sim.bbr.policer.in_use, "policer not found");
    // As if two intervals the bucket's burst inflated alike had agreed.
    sim.bbr.policer.bw = POLICED * 2;
    let mut left = false;
    sim.run(secs(3.0), |bbr, _| left |= !bbr.policer.in_use);
    assert!(left, "kept a policed rate twice the policer's");
    assert!(sim.bbr.policer.in_use, "policer not found again");
    let bw = sim.bbr.policer.bw;
    assert!(
        bw.abs_diff(POLICED) * 8 <= POLICED,
        "policed rate {:.1} Mbit/s, policer {:.1}",
        mbit(bw),
        mbit(POLICED)
    );
}

#[test]
fn the_policed_window_covers_the_wait_for_acks() {
    let mut bbr = Bbr::new(MSS as u16);
    bbr.min_rtt = Duration::from_millis(1);
    bbr.policer.in_use = true;
    bbr.policer.bw = POLICED * 4;
    // Before the first full round: the smoothed RTT.
    bbr.smoothed_rtt = Duration::from_micros(1800);
    assert_eq!(bbr.policed_cwnd(), POLICED * 4 * 18 / 10_000);
    // Then how long bytes actually waited for their ACK, which on a short
    // path is mostly ACK delay and host time.
    let start = Instant::now();
    bbr.on_sent(start, MSS, 1);
    for i in 0..4u32 {
        let sent = start + Duration::from_micros(100) * i;
        bbr.on_packet_acked(
            sent + Duration::from_micros(2500),
            sent,
            MSS,
            false,
            bbr.smoothed_rtt,
        );
    }
    bbr.on_end_acks(start + Duration::from_millis(3), 0, false, Some(1));
    assert_eq!(bbr.ack_wait, Duration::from_micros(2500));
    assert_eq!(bbr.policed_cwnd(), POLICED * 4 * 25 / 10_000);
    // A queue deeper than a policed path shows does not widen it further.
    bbr.ack_wait = Duration::from_millis(50);
    assert_eq!(bbr.policed_cwnd(), POLICED * 4 * 6 / 1000);
    bbr.ack_wait = Duration::ZERO;
    // No allowance for ACK aggregation: the policer drops it.
    bbr.mode = Mode::ProbeBw;
    bbr.is_at_full_bandwidth = true;
    bbr.smoothed_rtt = Duration::from_millis(1);
    bbr.ack_aggregation.max_ack_height.update_max(1, 1 << 20);
    bbr.cwnd = 1 << 20;
    bbr.calculate_cwnd(MSS, 0);
    assert_eq!(bbr.cwnd, POLICED * 4 / 1000);
}

#[test]
fn a_longer_path_keeps_its_rate_after_a_short_one() {
    for (before, after) in [(2, 80), (20, 60), (20, 200)] {
        let (before, after) = (Duration::from_millis(before), Duration::from_millis(after));
        let mut sim = Sim::new(
            before,
            Limit::Shaper {
                rate: POLICED,
                queue: 512 << 10,
            },
        );
        let (_, rate) = sim.measure(secs(2.0), secs(5.0));
        assert!(rate * 10 >= POLICED * 8, "{before:?}: {:.1}", mbit(rate));
        // Later than every packet sent on the old route.
        sim.now = secs(5.0);
        sim.rtt = after;
        sim.bbr.rerouted.store(THERE, Ordering::Release);
        assert!(sim.bbr.restart_on_new_route(sim.base + sim.now));
        assert!(!sim.bbr.restart_on_new_route(sim.base + sim.now));
        // Packets of the old route are still being acknowledged, and the queue
        // in front of the link is the old one.
        let (_, rate) = sim.measure(secs(7.0), secs(20.0));
        assert!(
            rate * 10 >= POLICED * 8,
            "{:.1} Mbit/s of {:.1} after going from {before:?} to {after:?}, window {}",
            mbit(rate),
            mbit(POLICED),
            sim.bbr.window()
        );
    }
}

/// The peer's packets may move to another route before or after ours do.
#[test]
fn a_longer_way_back_keeps_the_rate() {
    for (first, second, third) in [(2, 41, 80), (20, 20, 80), (150, 95, 150)] {
        let ms = Duration::from_millis;
        let mut sim = Sim::new(
            ms(first),
            Limit::Shaper {
                rate: POLICED,
                queue: 512 << 10,
            },
        );
        sim.run(secs(5.0), |_, _| {});
        sim.now = secs(5.0);
        sim.rtt = ms(second);
        sim.bbr.rerouted.store(THERE, Ordering::Release);
        assert!(sim.bbr.restart_on_new_route(sim.base + sim.now));
        sim.run(secs(10.0), |_, _| {});
        sim.now = secs(10.0);
        sim.rtt = ms(third);
        sim.run(secs(11.0), |_, _| {});
        sim.bbr.rerouted.store(BACK, Ordering::Release);
        for (from, until) in [(13.0, 20.0), (60.0, 65.0)] {
            let (_, rate) = sim.measure(secs(from), secs(until));
            assert!(
                rate * 10 >= POLICED * 8,
                "{first}, {second}, {third} ms: {:.1} Mbit/s of {:.1}",
                mbit(rate),
                mbit(POLICED)
            );
        }
        assert!(sim.bbr.min_rtt < ms(third) * 5 / 4, "{:?}", sim.bbr.min_rtt);
    }
}

/// The patched quinn-proto asks for a change before it sends, and the stock one
/// never does.
#[test]
fn the_first_packet_on_a_new_route_counts_for_it() {
    let ms = Duration::from_millis;
    let (start, mut bbr) = (Instant::now(), Bbr::new(1200));
    bbr.rerouted.store(THERE, Ordering::Release);
    let sent = start + ms(10);
    #[cfg(patched_quinn_proto)]
    assert!(bbr.take_path_change(sent));
    bbr.on_sent(sent, 1200, 1);
    bbr.on_packet_acked(start + ms(50), start, 1200, false, ms(40));
    assert_eq!(bbr.delivered, 0);
    bbr.on_packet_acked(start + ms(50), sent, 1200, false, ms(40));
    assert_eq!(bbr.delivered, 1);
}
