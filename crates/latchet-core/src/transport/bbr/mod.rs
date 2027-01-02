// Copyright (c) 2018 The quinn Developers. Licensed under MIT OR Apache-2.0.
// Derived from quinn-proto 0.11.19 (src/congestion/bbr), which follows
// Chromium's QUIC BBR sender (net/third_party/quiche/src/quic/core/
// congestion_control/bbr_sender.cc) and draft-cardwell-iccrg-bbr-congestion-control.

//! BBR congestion control for the node's QUIC connections.
//!
//! quinn's bundled BBR keeps a bandwidth estimate that never falls and lets
//! the Startup window grow without bound, so a bulk transfer builds a standing
//! queue that delays every small request sharing the connection. This copy
//! fixes both: bandwidth is sampled once per round trip (bytes delivered over
//! the round divided by its duration) into a ten-round max filter, and Startup
//! stops growing the window at its target.
//!
//! quinn paces at window / smoothed RTT and ignores a controller's own pacing
//! rate, so this controller only computes the window.
//!
//! A token-bucket policer (our own relay is one) drops what exceeds its rate
//! without queueing, so the round trip never grows and the window keeps a
//! surplus that is dropped every round; the bucket's burst also inflates the
//! max filter. The controller recognises such a path the way Linux BBRv1
//! does, from two consecutive lossy intervals that delivered at the same rate
//! ([`Policer`]), and then sizes the window from that rate for at least
//! [`POLICED_HOLD`] before probing again.

#![forbid(unsafe_code)]

mod min_max;

use std::any::Any;
use std::sync::atomic::{AtomicU8, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use quinn::congestion::{Controller, ControllerFactory};
use quinn_proto::RttEstimator;

use min_max::MinMax;

use crate::path::RouteChange;

/// Builds a [`Bbr`] controller for every new connection.
#[derive(Debug, Default)]
pub(crate) struct BbrFactory;

impl ControllerFactory for BbrFactory {
    fn build(self: Arc<Self>, _now: Instant, current_mtu: u16) -> Box<dyn Controller> {
        Box::new(Bbr::new(current_mtu))
    }
}

#[cfg(feature = "transport-probe")]
#[derive(Debug, Clone, Copy, Default)]
pub(crate) struct ProbeMetrics {
    pub bytes_in_flight: u64,
    pub acked_bytes: u64,
    pub delivery_rate_bps: u64,
    pub rtt_min_us: u64,
    pub rtt_smoothed_us: u64,
    pub rtt_latest_est_us: u64,
    pub rtt_jitter_us: u64,
    pub mode: u8,
    pub policed_bw_bps: u64,
    prev_srtt_us: u64,
    prev_sample_us: u64,
}

#[derive(Debug, Clone)]
pub(crate) struct Bbr {
    current_mtu: u64,
    max_bandwidth: BandwidthEstimation,
    acked_bytes: u64,
    mode: Mode,
    lost_bytes: u64,
    recovery_state: RecoveryState,
    recovery_window: u64,
    is_at_full_bandwidth: bool,
    pacing_gain: f32,
    cwnd_gain: f32,
    last_cycle_start: Option<Instant>,
    current_cycle_offset: u8,
    init_cwnd: u64,
    min_cwnd: u64,
    prev_in_flight_count: u64,
    exit_probe_rtt_at: Option<Instant>,
    probe_rtt_last_started_at: Option<Instant>,
    min_rtt: Duration,
    max_acked_packet_number: u64,
    max_sent_packet_number: u64,
    end_recovery_at_packet_number: u64,
    cwnd: u64,
    current_round_trip_end_packet_number: u64,
    round_count: u64,
    bw_at_last_round: u64,
    round_wo_bw_gain: u64,
    ack_aggregation: AckAggregationState,
    /// Smoothed RTT of the latest ACK; zero before the first one.
    smoothed_rtt: Duration,
    /// How long acknowledged bytes waited for their ACK, averaged per round
    /// and smoothed over rounds; zero before the first round.
    ack_wait: Duration,
    /// Sum of (wait x bytes) and the bytes acknowledged in the current round.
    round_wait_ns: u128,
    round_wait_bytes: u64,
    /// Bytes declared lost over the connection's life.
    total_lost: u64,
    policer: Policer,
    /// xorshift64 state for the gain cycle's start, seeded once per
    /// connection; never zero.
    cycle_rng: u64,
    /// [`THERE`] and [`BACK`], set by [`route_changed`]. Shared by the copies
    /// of one controller.
    rerouted: Arc<AtomicU8>,
    /// When the controller last started over. Packets sent before took another
    /// route.
    restarted_at: Option<Instant>,
    /// Packets acknowledged so far that went over the route in use then.
    delivered: u64,
    #[cfg(feature = "transport-probe")]
    probe: ProbeMetrics,
}

/// The packets sent take another route: start over.
const THERE: u8 = 1;
/// Only the acknowledgements do: the minimum round trip no longer holds.
const BACK: u8 = 2;

/// Tells a connection that its route changed, so that it measures the new one.
///
/// When the packets it sends take another route, it starts from the beginning.
/// The patched quinn-proto asks the controller for it (see `build.rs`), starts
/// its own estimates over as well and probes the new route at once. With the
/// stock one only the controller starts over, with the next packet it sends.
pub(crate) fn route_changed(connection: &quinn::Connection, change: RouteChange) {
    if let Ok(bbr) = connection.congestion_state().into_any().downcast::<Bbr>() {
        if change == RouteChange::Back {
            bbr.rerouted.fetch_or(BACK, Ordering::AcqRel);
            return;
        }
        bbr.rerouted.fetch_or(THERE, Ordering::AcqRel);
        // The same limit as before; the call wakes the connection.
        connection.set_max_concurrent_uni_streams(0u32.into());
    }
}

impl Bbr {
    /// See `delivered`; and whether the round trip of this route is known.
    pub(crate) fn progress(&self) -> (u64, bool) {
        (self.delivered, !self.min_rtt.is_zero())
    }

    fn take_change(&self, change: u8) -> bool {
        self.rerouted.load(Ordering::Acquire) & change != 0
            && self.rerouted.fetch_and(!change, Ordering::AcqRel) & change != 0
    }

    /// Starts over if the packets sent take another route.
    fn restart_on_new_route(&mut self, now: Instant) -> bool {
        let changed = self.take_change(THERE);
        if changed {
            *self = Self {
                rerouted: Arc::clone(&self.rerouted),
                restarted_at: Some(now),
                delivered: self.delivered,
                max_sent_packet_number: self.max_sent_packet_number,
                current_round_trip_end_packet_number: self.max_sent_packet_number,
                ..Self::new(self.current_mtu as u16)
            };
        }
        changed
    }

    fn new(current_mtu: u16) -> Self {
        let current_mtu = u64::from(current_mtu);
        let mut seed = [0u8; 8];
        let _ = getrandom::getrandom(&mut seed);
        Self {
            current_mtu,
            max_bandwidth: BandwidthEstimation::default(),
            acked_bytes: 0,
            mode: Mode::Startup,
            lost_bytes: 0,
            recovery_state: RecoveryState::NotInRecovery,
            recovery_window: 0,
            is_at_full_bandwidth: false,
            pacing_gain: HIGH_GAIN,
            cwnd_gain: HIGH_GAIN,
            last_cycle_start: None,
            current_cycle_offset: 0,
            init_cwnd: INITIAL_WINDOW,
            min_cwnd: min_window(current_mtu),
            prev_in_flight_count: 0,
            exit_probe_rtt_at: None,
            probe_rtt_last_started_at: None,
            min_rtt: Duration::ZERO,
            max_acked_packet_number: 0,
            max_sent_packet_number: 0,
            end_recovery_at_packet_number: 0,
            cwnd: INITIAL_WINDOW,
            current_round_trip_end_packet_number: 0,
            round_count: 0,
            bw_at_last_round: 0,
            round_wo_bw_gain: 0,
            ack_aggregation: AckAggregationState::default(),
            smoothed_rtt: Duration::ZERO,
            ack_wait: Duration::ZERO,
            round_wait_ns: 0,
            round_wait_bytes: 0,
            total_lost: 0,
            policer: Policer::default(),
            cycle_rng: u64::from_le_bytes(seed) | 1,
            rerouted: Arc::default(),
            restarted_at: None,
            delivered: 0,
            #[cfg(feature = "transport-probe")]
            probe: ProbeMetrics::default(),
        }
    }

    #[cfg(feature = "transport-probe")]
    pub(crate) fn probe_metrics(&self) -> ProbeMetrics {
        self.probe
    }

    #[cfg(feature = "transport-probe")]
    fn record_probe_rtt(&mut self, rtt: &RttEstimator) {
        let srtt_us = rtt.get().as_micros().min(u128::from(u64::MAX)) as u64;
        let min_us = rtt.min().as_micros().min(u128::from(u64::MAX)) as u64;
        let cons_us = rtt.conservative().as_micros().min(u128::from(u64::MAX)) as u64;
        self.record_probe_rtt_values(srtt_us, min_us, cons_us);
    }

    #[cfg(feature = "transport-probe")]
    pub(crate) fn record_probe_rtt_values(&mut self, srtt_us: u64, min_us: u64, cons_us: u64) {
        self.probe.rtt_min_us = min_us;
        self.probe.rtt_smoothed_us = srtt_us;
        let updated =
            self.probe.prev_srtt_us == 0 || srtt_us != self.probe.prev_srtt_us || cons_us > srtt_us;
        if !updated {
            return;
        }
        let sample_us = if self.probe.prev_srtt_us == 0 {
            srtt_us
        } else if cons_us > srtt_us {
            cons_us
        } else {
            // Reconstruct the latest RFC 6298 sample from the smoothed EWMA step.
            (8 * srtt_us)
                .saturating_sub(7 * self.probe.prev_srtt_us)
                .clamp(min_us, srtt_us.saturating_mul(2).max(min_us))
        };
        if self.probe.prev_sample_us != 0 {
            let delta = sample_us.abs_diff(self.probe.prev_sample_us);
            self.probe.rtt_jitter_us = (15 * self.probe.rtt_jitter_us + delta) / 16;
        }
        self.probe.rtt_latest_est_us = sample_us;
        self.probe.prev_srtt_us = srtt_us;
        self.probe.prev_sample_us = sample_us;
    }

    /// The bandwidth the window is sized from: the policed rate while one is
    /// in use, the max filter otherwise.
    fn bw(&self) -> u64 {
        if self.policer.in_use {
            self.policer.bw
        } else {
            self.max_bandwidth.estimate()
        }
    }

    /// Queueing above the minimum RTT that a policed path may show. A policer
    /// drops instead of queueing, so a lossy interval with more queue than this
    /// is a shaper's full buffer, where the round trip already limits the
    /// rate. Half the minimum RTT; at least 5 ms, which hosts and relays add
    /// under load; at most 30 ms, because shaper buffers are rarely shallower.
    fn policed_queue_limit(&self) -> Duration {
        (self.min_rtt / 2).clamp(POLICED_QUEUE_MIN, POLICED_QUEUE_MAX)
    }

    /// Window at the policed rate: the rate times the time a byte stays in
    /// flight until its ACK is processed, so the window holds exactly the
    /// rate (Little's law). On a 1-2 ms path that time is mostly the
    /// receiver's ACK delay and host time, which the minimum and the smoothed
    /// RTT leave out, and a window of rate x RTT runs well below the rate.
    fn policed_cwnd(&self) -> u64 {
        let wait = if self.ack_wait.is_zero() {
            self.smoothed_rtt
        } else {
            self.ack_wait
        };
        let rtt = wait.clamp(self.min_rtt, self.min_rtt + self.policed_queue_limit());
        let cwnd = (rtt.as_nanos() * u128::from(self.policer.bw) / 1_000_000_000) as f64;
        ((cwnd * f64::from(self.policer.gain.max(1.0))) as u64).max(self.min_cwnd)
    }

    /// Linux `bbr_lt_bw_sampling` in bytes, with these changes. A sender held
    /// by flow control, which quinn reports as application limited, does not
    /// restart sampling: long paths spend whole transfers at the stream window.
    /// An interval with an ACK stall or a standing queue is not a policer
    /// sample. The policed rate is kept at least [`POLICED_HOLD`], then the
    /// sender probes again with the old rate as the reference; a policed rate
    /// that still loses as much as a policer sample is dropped at once; on
    /// short paths the policed window carries a gain (see below).
    fn update_policer(&mut self, now: Instant, is_round_start: bool, bytes_acked: u64) {
        let losses = self.lost_bytes;
        let stall = (2 * self.smoothed_rtt).max(POLICED_STALL_MIN);
        let stalled = bytes_acked > 0
            && self
                .policer
                .last_ack_at
                .is_some_and(|last| now.saturating_duration_since(last) > stall);
        if bytes_acked > 0 {
            self.policer.last_ack_at = Some(now);
        }
        if self.policer.in_use {
            if self.mode == Mode::ProbeBw && is_round_start {
                self.policer.rounds += 1;
                // The first rounds still declare lost what was sent before
                // the policed rate, so checking starts after them.
                let rounds = self.policer.rounds;
                if rounds >= POLICED_CHECK_SKIP_ROUNDS
                    && (rounds - POLICED_CHECK_SKIP_ROUNDS).is_multiple_of(POLICED_CHECK_ROUNDS)
                {
                    let lost = self.total_lost - self.policer.lost_at_start;
                    let delivered = self.acked_bytes - self.policer.delivered_at_start;
                    self.policer.lost_at_start = self.total_lost;
                    self.policer.delivered_at_start = self.acked_bytes;
                    let window_limited = self.policer.window_limited;
                    self.policer.window_limited = false;
                    if rounds > POLICED_CHECK_SKIP_ROUNDS {
                        // Two intervals the bucket's burst inflated alike
                        // give a rate above the policer's, which would drop
                        // a fifth of what is sent for the whole hold.
                        if lost * 256 >= delivered * 50 {
                            self.policer.reset();
                            self.enter_probe_bandwidth_mode(now);
                            return;
                        }
                        // On a path of a few milliseconds, ACK batches and
                        // host wake-ups are a large part of the round and a
                        // sender at rate x ACK wait cannot keep its window
                        // full, so it runs below the rate. There the window
                        // grows while almost nothing is lost and shrinks once
                        // the policer drops again. Longer paths keep the
                        // window full and stay at gain 1, where any surplus
                        // would only be dropped.
                        if lost * 50 > delivered {
                            self.policer.gain = (self.policer.gain - POLICED_GAIN_DOWN).max(1.0);
                        } else if lost * 200 < delivered
                            && window_limited
                            && self.min_rtt < POLICED_GAIN_RTT
                        {
                            self.policer.gain =
                                (self.policer.gain + POLICED_GAIN_UP).min(POLICED_GAIN_MAX);
                        }
                    }
                }
                let held = self
                    .policer
                    .in_use_since
                    .is_none_or(|since| now.saturating_duration_since(since) >= POLICED_HOLD);
                if self.policer.rounds >= POLICED_MIN_ROUNDS && held {
                    // Probe again. The rate stays as the reference, so the
                    // first lossy interval that matches it resumes at once.
                    self.policer.in_use = false;
                    self.policer.sampling = false;
                    self.enter_probe_bandwidth_mode(now);
                }
            }
            return;
        }
        if stalled {
            self.policer.reset();
            return;
        }
        if !self.policer.sampling {
            if losses == 0 {
                return;
            }
            self.start_policer_interval(now);
            self.policer.sampling = true;
        }
        if is_round_start {
            self.policer.rounds += 1;
        }
        if self.policer.rounds < INTERVAL_MIN_ROUNDS {
            return;
        }
        if self.policer.rounds > 4 * INTERVAL_MIN_ROUNDS {
            self.policer.reset();
            return;
        }
        if losses == 0 {
            return;
        }
        let lost = self.total_lost - self.policer.lost_at_start;
        let delivered = self.acked_bytes - self.policer.delivered_at_start;
        // At least 50/256 (about 20%) of what was delivered was lost.
        if delivered == 0 || lost * 256 < delivered * 50 {
            return;
        }
        if self.smoothed_rtt.saturating_sub(self.min_rtt) > self.policed_queue_limit() {
            self.policer.reset();
            return;
        }
        let rate = self
            .policer
            .started_at
            .and_then(|start| bw_from_delta(delivered, now.saturating_duration_since(start)));
        if let Some(rate) = rate {
            self.policer_interval_done(now, rate);
        }
    }

    fn start_policer_interval(&mut self, now: Instant) {
        self.policer.started_at = Some(now);
        self.policer.delivered_at_start = self.acked_bytes;
        self.policer.lost_at_start = self.total_lost;
        self.policer.rounds = 0;
    }

    /// Linux `bbr_lt_bw_interval_done`: a rate within 1/8 (or 4 kbit/s) of
    /// the previous interval's means a token-bucket policer. Linux takes the
    /// mean of the two; the lower one is used here, because what the bucket
    /// had saved up before an interval only ever raises its rate, and here
    /// the window, not a pacing rate, enforces it.
    fn policer_interval_done(&mut self, now: Instant, rate: u64) {
        let previous = self.policer.bw;
        if previous != 0 {
            let diff = rate.abs_diff(previous);
            if diff * 8 <= previous || diff <= POLICED_BW_DIFF {
                self.policer.bw = rate.min(previous);
                self.policer.in_use = true;
                self.policer.in_use_since = Some(now);
                self.policer.gain = 1.0;
                self.start_policer_interval(now);
                // Startup's window never shrinks; behind a policer there is
                // no more bandwidth to find.
                self.is_at_full_bandwidth = true;
                if self.mode != Mode::ProbeRtt {
                    self.enter_probe_bandwidth_mode(now);
                }
                return;
            }
        }
        self.policer.bw = rate;
        self.start_policer_interval(now);
    }

    fn enter_startup_mode(&mut self) {
        self.mode = Mode::Startup;
        self.pacing_gain = HIGH_GAIN;
        self.cwnd_gain = HIGH_GAIN;
    }

    fn enter_probe_bandwidth_mode(&mut self, now: Instant) {
        self.mode = Mode::ProbeBw;
        self.last_cycle_start = Some(now);
        // A random start in the gain cycle keeps connections that share a
        // bottleneck from probing in lockstep.
        self.current_cycle_offset = next_cycle_offset(&mut self.cycle_rng);
        self.pacing_gain = PACING_GAIN[self.current_cycle_offset as usize];
        self.cwnd_gain = cwnd_gain_for_pacing_gain(self.pacing_gain);
    }

    fn update_recovery_state(&mut self, is_round_start: bool) {
        if self.lost_bytes != 0 {
            self.end_recovery_at_packet_number = self.max_sent_packet_number;
        }
        match self.recovery_state {
            RecoveryState::NotInRecovery if self.lost_bytes != 0 => {
                self.recovery_state = RecoveryState::Conservation;
                // calculate_recovery_window sets the real value on this ACK.
                self.recovery_window = 0;
                // Conservation lasts a whole round, counted from now.
                self.current_round_trip_end_packet_number = self.max_sent_packet_number;
            }
            RecoveryState::Growth | RecoveryState::Conservation => {
                if self.recovery_state == RecoveryState::Conservation && is_round_start {
                    self.recovery_state = RecoveryState::Growth;
                }
                if self.lost_bytes == 0
                    && self.max_acked_packet_number > self.end_recovery_at_packet_number
                {
                    self.recovery_state = RecoveryState::NotInRecovery;
                }
            }
            _ => {}
        }
    }

    fn update_gain_cycle_phase(&mut self, now: Instant, in_flight: u64) {
        if self.policer.in_use {
            self.pacing_gain = 1.0;
            return;
        }
        let mut advance = self
            .last_cycle_start
            .is_some_and(|start| now.saturating_duration_since(start) > self.min_rtt);
        // A probing phase lasts until in-flight data actually reaches the
        // probe target, unless losses say the buffer cannot hold it.
        if self.pacing_gain > 1.0
            && self.lost_bytes == 0
            && self.prev_in_flight_count < self.target_cwnd(self.pacing_gain)
        {
            advance = false;
        }
        // A draining phase ends as soon as the queue is gone.
        if self.pacing_gain < 1.0 && in_flight <= self.target_cwnd(1.0) {
            advance = true;
        }
        if advance {
            self.current_cycle_offset = (self.current_cycle_offset + 1) % PACING_GAIN.len() as u8;
            self.last_cycle_start = Some(now);
            // Stay in the low-gain phase until in-flight data is down to the
            // estimated BDP.
            if self.pacing_gain < 1.0
                && PACING_GAIN[self.current_cycle_offset as usize] == 1.0
                && in_flight > self.target_cwnd(1.0)
            {
                return;
            }
            self.pacing_gain = PACING_GAIN[self.current_cycle_offset as usize];
            self.cwnd_gain = cwnd_gain_for_pacing_gain(self.pacing_gain);
        }
    }

    fn maybe_exit_startup_or_drain(&mut self, now: Instant, in_flight: u64) {
        if self.mode == Mode::Startup && self.is_at_full_bandwidth {
            self.mode = Mode::Drain;
            self.pacing_gain = DRAIN_GAIN;
            // quinn paces from the congestion window rather than pacing_gain,
            // so Drain must narrow cwnd_gain to empty the Startup queue.
            self.cwnd_gain = DRAIN_CWND_GAIN;
        }
        if self.mode == Mode::Drain && in_flight <= self.target_cwnd(1.0) {
            self.enter_probe_bandwidth_mode(now);
        }
    }

    fn is_min_rtt_expired(&self, now: Instant, app_limited: bool) -> bool {
        !app_limited
            && self
                .probe_rtt_last_started_at
                .is_some_and(|last| now.saturating_duration_since(last) > MIN_RTT_EXPIRY)
    }

    fn maybe_enter_or_exit_probe_rtt(
        &mut self,
        now: Instant,
        is_round_start: bool,
        bytes_in_flight: u64,
        app_limited: bool,
    ) {
        if self.is_min_rtt_expired(now, app_limited) && self.mode != Mode::ProbeRtt {
            self.mode = Mode::ProbeRtt;
            self.pacing_gain = 1.0;
            // The exit time is set once in-flight data is down to the
            // ProbeRtt window.
            self.exit_probe_rtt_at = None;
            self.probe_rtt_last_started_at = Some(now);
        }
        if self.mode != Mode::ProbeRtt {
            return;
        }
        match self.exit_probe_rtt_at {
            // One extra packet is allowed because QUIC checks the window
            // before sending a packet.
            None if bytes_in_flight < self.probe_rtt_cwnd() + self.current_mtu => {
                self.exit_probe_rtt_at = Some(now + PROBE_RTT_TIME);
            }
            Some(exit_at) if is_round_start && now >= exit_at => {
                self.probe_rtt_last_started_at = Some(now);
                if self.is_at_full_bandwidth {
                    self.enter_probe_bandwidth_mode(now);
                } else {
                    self.enter_startup_mode();
                }
            }
            _ => {}
        }
    }

    fn target_cwnd(&self, gain: f32) -> u64 {
        let bdp = self.min_rtt.as_micros() as f64 * self.bw() as f64;
        let cwnd = (f64::from(gain) * bdp / 1_000_000.0) as u64;
        // No bandwidth sample yet.
        if cwnd == 0 {
            return self.init_cwnd;
        }
        cwnd.max(self.min_cwnd)
    }

    fn probe_rtt_cwnd(&self) -> u64 {
        let shortest = self.bw() as u128 * PROBE_RTT_MIN_WINDOW.as_micros() / 1_000_000;
        self.target_cwnd(PROBE_RTT_GAIN).max(shortest as u64)
    }

    fn calculate_cwnd(&mut self, bytes_acked: u64, excess_acked: u64) {
        if self.mode == Mode::ProbeRtt {
            return;
        }
        let mut target_window = self.target_cwnd(self.cwnd_gain);
        if self.mode == Mode::ProbeBw && self.policer.in_use {
            // Any allowance above the policed rate is dropped by the policer.
            target_window = self.policed_cwnd();
        } else if self.mode == Mode::ProbeBw {
            target_window += self.ack_aggregation.max_ack_height.get();
        } else if !self.is_at_full_bandwidth {
            // The window never shrinks in Startup, so the latest excess acts
            // as a short max filter on its own.
            target_window += excess_acked;
        }
        // Grow towards the target by at most the bytes just acknowledged.
        if self.is_at_full_bandwidth {
            self.cwnd = target_window.min(self.cwnd + bytes_acked);
        } else if self.cwnd < target_window || self.acked_bytes < self.init_cwnd {
            // Startup grows the window until it reaches the target and never
            // shrinks it.
            self.cwnd += bytes_acked;
        }
        self.cwnd = self.cwnd.max(self.min_cwnd);
    }

    fn calculate_recovery_window(&mut self, bytes_acked: u64, bytes_lost: u64, in_flight: u64) {
        if !self.recovery_state.in_recovery() {
            return;
        }
        if self.recovery_window == 0 {
            self.recovery_window = self.min_cwnd.max(in_flight + bytes_acked);
            return;
        }
        self.recovery_window = self
            .recovery_window
            .checked_sub(bytes_lost)
            .unwrap_or(self.current_mtu);
        // Conservation only subtracts losses; Growth also releases the
        // acknowledged bytes, like slow start.
        if self.recovery_state == RecoveryState::Growth {
            self.recovery_window += bytes_acked;
        }
        // Always allow at least the acknowledged bytes to be sent again.
        self.recovery_window = self
            .recovery_window
            .max(in_flight + bytes_acked)
            .max(self.min_cwnd);
    }

    fn check_if_full_bw_reached(&mut self, app_limited: bool) {
        if app_limited {
            return;
        }
        let target = (self.bw_at_last_round as f64 * f64::from(STARTUP_GROWTH_TARGET)) as u64;
        let bw = self.max_bandwidth.estimate();
        if bw >= target {
            self.bw_at_last_round = bw;
            self.round_wo_bw_gain = 0;
            self.ack_aggregation.max_ack_height.reset();
            return;
        }
        self.round_wo_bw_gain += 1;
        if self.round_wo_bw_gain >= STARTUP_ROUNDS_WITHOUT_GROWTH
            || self.recovery_state.in_recovery()
        {
            self.is_at_full_bandwidth = true;
        }
    }

    fn on_packet_acked(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        smoothed_rtt: Duration,
    ) {
        if self.restarted_at.is_some_and(|at| sent < at) {
            return;
        }
        self.delivered += 1;
        if self.take_change(BACK) {
            self.min_rtt = Duration::ZERO;
        }
        let wait = now.saturating_duration_since(sent);
        self.max_bandwidth.on_ack(bytes, app_limited);
        self.acked_bytes += bytes;
        self.smoothed_rtt = smoothed_rtt;
        self.round_wait_ns += wait.as_nanos() * u128::from(bytes);
        self.round_wait_bytes += bytes;
        // The minimum only rises when the route changes: other connections'
        // queues look just like a longer route from here. quinn's own minimum
        // begins at the configured initial round trip, too low for a long one.
        // The 10 seconds until ProbeRtt count from the first sample and from
        // every lower one.
        if self.min_rtt.is_zero() || wait < self.min_rtt {
            self.min_rtt = wait;
            self.probe_rtt_last_started_at = Some(now);
        } else if self.probe_rtt_last_started_at.is_none() {
            self.probe_rtt_last_started_at = Some(now);
        }
    }
}

impl Controller for Bbr {
    fn on_sent(&mut self, now: Instant, _bytes: u64, last_packet_number: u64) {
        // The first packet on the new route counts for it.
        if !cfg!(patched_quinn_proto) {
            self.restart_on_new_route(now);
        }
        self.max_sent_packet_number = last_packet_number;
    }

    fn on_ack(
        &mut self,
        now: Instant,
        sent: Instant,
        bytes: u64,
        app_limited: bool,
        rtt: &RttEstimator,
    ) {
        self.on_packet_acked(now, sent, bytes, app_limited, rtt.get());
        #[cfg(feature = "transport-probe")]
        self.record_probe_rtt(rtt);
    }

    fn on_end_acks(
        &mut self,
        now: Instant,
        in_flight: u64,
        app_limited: bool,
        largest_packet_num_acked: Option<u64>,
    ) {
        let bytes_acked = self.max_bandwidth.bytes_acked_this_window();
        let excess_acked = self.ack_aggregation.update(
            bytes_acked,
            now,
            self.round_count,
            self.max_bandwidth.estimate(),
        );
        if let Some(largest) = largest_packet_num_acked {
            self.max_acked_packet_number = largest;
        }

        let is_round_start = bytes_acked > 0
            && self.max_acked_packet_number > self.current_round_trip_end_packet_number;
        if is_round_start {
            self.current_round_trip_end_packet_number = self.max_sent_packet_number;
            self.round_count += 1;
            if self.round_wait_bytes > 0 {
                let wait = Duration::from_nanos(
                    (self.round_wait_ns / u128::from(self.round_wait_bytes))
                        .min(u128::from(u64::MAX)) as u64,
                );
                self.ack_wait = if self.ack_wait.is_zero() {
                    wait
                } else {
                    (self.ack_wait * 3 + wait) / 4
                };
                self.round_wait_ns = 0;
                self.round_wait_bytes = 0;
            }
        }
        self.max_bandwidth
            .end_acks(now, self.round_count, is_round_start, app_limited);

        if in_flight + bytes_acked + self.current_mtu >= self.window() {
            self.policer.window_limited = true;
        }
        self.update_policer(now, is_round_start, bytes_acked);
        self.update_recovery_state(is_round_start);
        if self.mode == Mode::ProbeBw {
            self.update_gain_cycle_phase(now, in_flight);
        }
        if is_round_start && !self.is_at_full_bandwidth {
            self.check_if_full_bw_reached(app_limited);
        }
        self.maybe_exit_startup_or_drain(now, in_flight);
        self.maybe_enter_or_exit_probe_rtt(now, is_round_start, in_flight, app_limited);

        self.calculate_cwnd(bytes_acked, excess_acked);
        self.calculate_recovery_window(bytes_acked, self.lost_bytes, in_flight);

        self.prev_in_flight_count = in_flight;
        self.lost_bytes = 0;
        #[cfg(feature = "transport-probe")]
        {
            self.probe.bytes_in_flight = in_flight;
            self.probe.acked_bytes = self.acked_bytes;
            self.probe.delivery_rate_bps = self.max_bandwidth.estimate().saturating_mul(8);
            self.probe.policed_bw_bps = if self.policer.in_use {
                self.policer.bw.saturating_mul(8)
            } else {
                0
            };
            self.probe.mode = match self.mode {
                Mode::Startup => 0,
                Mode::Drain => 1,
                Mode::ProbeBw if self.policer.in_use => 4,
                Mode::ProbeBw => 2,
                Mode::ProbeRtt => 3,
            };
        }
    }

    fn on_congestion_event(
        &mut self,
        _now: Instant,
        sent: Instant,
        is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        if self.restarted_at.is_some_and(|at| sent < at) {
            return;
        }
        self.lost_bytes += lost_bytes;
        self.total_lost += lost_bytes;
        // Nothing got through for several round trips: an outage, not a rate.
        if is_persistent_congestion && !self.policer.in_use {
            self.policer.reset();
        }
    }

    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.current_mtu = u64::from(new_mtu);
        self.min_cwnd = min_window(self.current_mtu);
        self.init_cwnd = INITIAL_WINDOW.max(self.min_cwnd);
        self.cwnd = self.cwnd.max(self.min_cwnd);
    }

    #[cfg(patched_quinn_proto)]
    fn take_path_change(&mut self, now: Instant) -> bool {
        self.restart_on_new_route(now)
    }

    fn window(&self) -> u64 {
        if self.mode == Mode::ProbeRtt {
            return self.probe_rtt_cwnd();
        }
        if self.recovery_state.in_recovery() && self.mode != Mode::Startup {
            return self.cwnd.min(self.recovery_window);
        }
        self.cwnd
    }

    fn clone_box(&self) -> Box<dyn Controller> {
        Box::new(self.clone())
    }

    fn initial_window(&self) -> u64 {
        INITIAL_WINDOW
    }

    fn into_any(self: Box<Self>) -> Box<dyn Any> {
        self
    }
}

/// Delivery-rate estimate: one sample per round trip, kept in a max filter
/// over the last ten rounds.
///
/// A sample is the bytes acknowledged during a round divided by the round's
/// duration. Per-ACK ratios spike whenever ACKs arrive bunched together, and a
/// maximum taken over such spikes never reflects the link. Every round that
/// was not application limited enters the filter, so an old maximum expires
/// once the link slows down. An application-limited round only shows a lower
/// bound on the link rate, so it counts only when it beats the estimate.
#[derive(Clone, Debug, Default)]
struct BandwidthEstimation {
    total_acked: u64,
    acked_at_last_window: u64,
    max_filter: MinMax,
    round_start: Option<Instant>,
    round_start_acked: u64,
    round_app_limited: bool,
}

impl BandwidthEstimation {
    fn on_ack(&mut self, bytes: u64, app_limited: bool) {
        self.total_acked += bytes;
        self.round_app_limited |= app_limited;
    }

    fn bytes_acked_this_window(&self) -> u64 {
        self.total_acked - self.acked_at_last_window
    }

    fn end_acks(&mut self, now: Instant, round: u64, is_round_start: bool, app_limited: bool) {
        self.acked_at_last_window = self.total_acked;
        self.round_app_limited |= app_limited;
        if !is_round_start {
            return;
        }
        if let Some(start) = self.round_start {
            let delivered = self.total_acked - self.round_start_acked;
            if let Some(rate) = bw_from_delta(delivered, now.saturating_duration_since(start)) {
                if !self.round_app_limited || rate > self.max_filter.get() {
                    self.max_filter.update_max(round, rate);
                }
            }
        }
        self.round_start = Some(now);
        self.round_start_acked = self.total_acked;
        self.round_app_limited = false;
    }

    fn estimate(&self) -> u64 {
        self.max_filter.get()
    }
}

/// Bytes per second, or `None` for an empty interval.
fn bw_from_delta(bytes: u64, delta: Duration) -> Option<u64> {
    let nanos = delta.as_nanos();
    if nanos == 0 {
        return None;
    }
    Some((u128::from(bytes) * 1_000_000_000 / nanos).min(u128::from(u64::MAX)) as u64)
}

/// Tracks how far ACKs run ahead of the estimated bandwidth, so the window
/// can absorb receivers and links that acknowledge in bursts.
#[derive(Debug, Default, Copy, Clone)]
struct AckAggregationState {
    max_ack_height: MinMax,
    epoch_start: Option<Instant>,
    epoch_bytes: u64,
}

impl AckAggregationState {
    fn update(&mut self, newly_acked: u64, now: Instant, round: u64, max_bandwidth: u64) -> u64 {
        let elapsed = now.saturating_duration_since(self.epoch_start.unwrap_or(now));
        let expected = max_bandwidth * elapsed.as_micros() as u64 / 1_000_000;
        // ACKs no faster than the estimate: start a new epoch.
        if self.epoch_bytes <= expected {
            self.epoch_bytes = newly_acked;
            self.epoch_start = Some(now);
            return 0;
        }
        // Count the latest ACK too, so stretch ACKs are covered.
        self.epoch_bytes += newly_acked;
        let excess = self.epoch_bytes - expected;
        self.max_ack_height.update_max(round, excess);
        excess
    }
}

/// Long-term bandwidth sampling (Linux BBRv1 `lt_*`), which finds a
/// token-bucket policer.
///
/// An interval starts at a loss and ends at a loss after 4 to 16 rounds. It
/// is a policer sample when at least about 20% of what it delivered was lost
/// while the queue stayed short. Two samples in a row at the same rate set the
/// policed rate.
#[derive(Debug, Clone, Copy, Default)]
struct Policer {
    /// An interval is open.
    sampling: bool,
    /// The window follows `bw`.
    in_use: bool,
    /// The policed rate in use, otherwise the previous interval's rate, in
    /// bytes per second; 0 for none.
    bw: u64,
    /// Rounds in the open interval, or ProbeBw rounds since `bw` came into
    /// use.
    rounds: u32,
    started_at: Option<Instant>,
    delivered_at_start: u64,
    lost_at_start: u64,
    in_use_since: Option<Instant>,
    /// Window gain over rate x ACK wait, from 1 up to [`POLICED_GAIN_MAX`].
    gain: f32,
    /// In-flight data reached the window during the current check period.
    window_limited: bool,
    last_ack_at: Option<Instant>,
}

impl Policer {
    /// Forgets the open interval and the reference rate.
    fn reset(&mut self) {
        *self = Self {
            last_ack_at: self.last_ack_at,
            ..Self::default()
        };
    }
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum Mode {
    /// Doubling the rate every round until bandwidth stops growing.
    Startup,
    /// Emptying the queue Startup built.
    Drain,
    /// Steady state, cycling the gain to probe for more bandwidth.
    ProbeBw,
    /// Briefly shrinking the window to measure the path's minimum RTT.
    ProbeRtt,
}

#[derive(Debug, Clone, Copy, Eq, PartialEq)]
enum RecoveryState {
    NotInRecovery,
    /// One more byte in flight per byte acknowledged.
    Conservation,
    /// Two more bytes in flight per byte acknowledged, like slow start.
    Growth,
}

impl RecoveryState {
    fn in_recovery(self) -> bool {
        self != Self::NotInRecovery
    }
}

/// A random start in the gain cycle, never offset 1, so the drain phase
/// always follows the probe phase.
fn next_cycle_offset(rng: &mut u64) -> u8 {
    *rng ^= *rng << 13;
    *rng ^= *rng >> 7;
    *rng ^= *rng << 17;
    let offset = (*rng % (PACING_GAIN.len() as u64 - 1)) as u8;
    if offset >= 1 {
        offset + 1
    } else {
        offset
    }
}

fn min_window(current_mtu: u64) -> u64 {
    4 * current_mtu
}

/// Maps each `ProbeBw` cycle phase to its `cwnd_gain`.
///
/// quinn paces at `window / srtt` and ignores `pacing_gain`, so keeping the
/// historical `2.0` `cwnd_gain` parked roughly a full extra BDP in the queue.
/// Probing up needs `>= 1.25` so `in_flight` reaches the probe target and the
/// cycle advances; draining pulls back to `1.0` BDP without starving the
/// pipe; and steady-state cruise keeps a 20% headroom above 1 BDP.
fn cwnd_gain_for_pacing_gain(pacing_gain: f32) -> f32 {
    if pacing_gain > 1.0 {
        PROBE_BW_UP_CWND_GAIN
    } else if pacing_gain < 1.0 {
        PROBE_BW_DOWN_CWND_GAIN
    } else {
        PROBE_BW_CRUISE_CWND_GAIN
    }
}

/// quinn's minimum datagram size times quinn BBR's 200-packet initial window,
/// so the start of a connection behaves as it did with quinn's controller.
const INITIAL_WINDOW: u64 = 200 * 1200;
/// Startup gain, 2/ln(2).
const HIGH_GAIN: f32 = 2.885;
const DRAIN_GAIN: f32 = 1.0 / HIGH_GAIN;
const DRAIN_CWND_GAIN: f32 = 1.0;
const PROBE_BW_UP_CWND_GAIN: f32 = 1.35;
const PROBE_BW_DOWN_CWND_GAIN: f32 = 1.0;
const PROBE_BW_CRUISE_CWND_GAIN: f32 = 1.20;
const PACING_GAIN: [f32; 8] = [1.25, 0.75, 1.0, 1.0, 1.0, 1.0, 1.0, 1.0];
const PROBE_RTT_GAIN: f32 = 0.75;
const STARTUP_GROWTH_TARGET: f32 = 1.25;
const STARTUP_ROUNDS_WITHOUT_GROWTH: u64 = 3;
const MIN_RTT_EXPIRY: Duration = Duration::from_secs(10);
const PROBE_RTT_TIME: Duration = Duration::from_millis(200);
/// What the path carries in this time stays in flight during ProbeRtt. In a
/// local network the hosts take longer to answer than the packets travel: a
/// window of 0.2 ms with answers after 1 ms sends at a fraction of the rate for
/// the whole probe, and datagrams in real time are lost. The queue this may
/// leave is as short.
const PROBE_RTT_MIN_WINDOW: Duration = Duration::from_millis(2);
/// Shortest policer sampling interval in rounds; the longest is four times
/// this.
const INTERVAL_MIN_ROUNDS: u32 = 4;
/// Two interval rates this close (4 kbit/s, in bytes per second) match even
/// when 1/8 of the rate is less.
const POLICED_BW_DIFF: u64 = 500;
/// A policed rate is kept at least this many ProbeBw rounds and at least
/// [`POLICED_HOLD`]. Linux keeps it 48 rounds, which on a 1-2 ms path is a
/// probe every 50-100 ms, each one dropping a round's surplus.
const POLICED_MIN_ROUNDS: u32 = 48;
const POLICED_HOLD: Duration = Duration::from_secs(10);
/// While the policed rate is in use, its loss is checked every this many
/// ProbeBw rounds.
const POLICED_CHECK_ROUNDS: u32 = 2 * INTERVAL_MIN_ROUNDS;
const POLICED_CHECK_SKIP_ROUNDS: u32 = 2;
/// Window gain steps per check period, its ceiling, and the round trips
/// below which it may rise. The ceiling only bounds how far the window may
/// overshoot before losses pull it back; the policer's drops, not the
/// ceiling, should stop it. A host that wakes 0.3 ms after the ACK that
/// opens its window on a 0.8 ms path already needs about 1.4.
const POLICED_GAIN_RTT: Duration = Duration::from_millis(5);
const POLICED_GAIN_UP: f32 = 0.02;
const POLICED_GAIN_DOWN: f32 = 0.05;
const POLICED_GAIN_MAX: f32 = 1.5;
/// An ACK gap longer than two smoothed RTTs, and at least this, is a stall.
/// A stall says nothing about the policed rate and voids the interval.
const POLICED_STALL_MIN: Duration = Duration::from_millis(20);
const POLICED_QUEUE_MIN: Duration = Duration::from_millis(5);
const POLICED_QUEUE_MAX: Duration = Duration::from_millis(30);

#[cfg(test)]
mod tests;
