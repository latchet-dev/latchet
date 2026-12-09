// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! The clock the relay uses for cookies, rate limits and session expiry.
//!
//! Every time dependent decision goes through this trait so that the protocol
//! rules can be tested without waiting: a test drives a clock forward and the
//! relay sees exactly the time the test says. The production clock reads the
//! operating system, so nothing else is affected.

use std::fmt;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// A source of time for the relay.
///
/// Two forms are needed: wall clock seconds for the cookie time slices and the
/// ticket expiry, and a monotonic millisecond counter for rate limiting and
/// session expiry. A monotonic counter never jumps when the wall clock is
/// adjusted, so a step in the system time cannot flush or freeze the limiters.
pub trait Clock: fmt::Debug + Send + Sync {
    /// Seconds since the UNIX epoch.
    fn unix_secs(&self) -> u64;
    /// Milliseconds from an arbitrary fixed start, never decreasing.
    fn now_millis(&self) -> u64;
}

/// The clock of a running relay: the operating system.
#[derive(Debug)]
pub struct SystemClock {
    start: Instant,
}

impl SystemClock {
    /// Starts a clock at the current instant.
    pub fn new() -> Self {
        Self {
            start: Instant::now(),
        }
    }
}

impl Default for SystemClock {
    fn default() -> Self {
        Self::new()
    }
}

impl Clock for SystemClock {
    fn unix_secs(&self) -> u64 {
        SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|elapsed| elapsed.as_secs())
            .unwrap_or_default()
    }

    fn now_millis(&self) -> u64 {
        millis(self.start.elapsed())
    }
}

/// Duration in whole milliseconds, saturating at the integer limit.
pub fn millis(duration: Duration) -> u64 {
    let millis = duration.as_millis();
    if millis > u128::from(u64::MAX) {
        u64::MAX
    } else {
        millis as u64
    }
}

/// The UNIX time in whole seconds.
pub fn unix_now() -> u64 {
    SystemClock::new().unix_secs()
}
