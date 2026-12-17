//! The clock the relay uses for cookies, rate limits and session expiry.
//!
//! Every time-dependent decision goes through this trait so that protocol rules
//! can be tested deterministically without sleeping.

use std::fmt;
use std::time::{Duration, Instant, SystemTime, UNIX_EPOCH};

/// A source of time for the relay forwarding core.
///
/// Wall-clock seconds drive cookie time slices and ticket expiry; a monotonic
/// millisecond counter drives rate limiting and idle session expiry so system
/// clock adjustments cannot flush or freeze limiters.
pub trait Clock: fmt::Debug + Send + Sync {
    /// Seconds since the UNIX epoch.
    fn unix_secs(&self) -> u64;
    /// Milliseconds from an arbitrary fixed start, never decreasing.
    fn now_millis(&self) -> u64;
}

/// The production clock backed by the operating system.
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

/// Duration in whole milliseconds, saturating at `u64::MAX`.
pub fn millis(duration: Duration) -> u64 {
    let millis = duration.as_millis();
    if millis > u128::from(u64::MAX) {
        u64::MAX
    } else {
        millis as u64
    }
}

/// The current UNIX time in whole seconds.
pub fn unix_now() -> u64 {
    SystemClock::new().unix_secs()
}
