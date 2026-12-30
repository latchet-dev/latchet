//! Keeps the work one network causes to a share of the time.

use std::time::Duration;

use tokio::time::Instant;

/// Taking in what a server sends costs time, and a server can send without end.
/// Each piece of work is followed by a wait nine times as long. So each of the few
/// steps a map goes through, with the programs it runs, takes a tenth of one
/// processor at most, and the other networks keep the rest.
#[derive(Debug)]
pub struct Pace {
    next: Instant,
}

impl Default for Pace {
    fn default() -> Self {
        let next = Instant::now();
        Self { next }
    }
}

impl Pace {
    /// Longest wait before the next piece of work. A map goes through two of these
    /// waits, and access that ended has to be gone within five seconds.
    const LONGEST: Duration = Duration::from_secs(2);
    /// Shorter waits add up instead, for a timer is not more exact than that.
    const SHORTEST: Duration = Duration::from_millis(2);

    /// Waits until more work may be done. Dropping the wait loses nothing.
    pub async fn wait(&self) {
        if self.next > Instant::now() + Self::SHORTEST {
            tokio::time::sleep_until(self.next).await;
        }
    }

    /// Runs one piece of work and counts its time.
    pub fn run<T>(&mut self, work: impl FnOnce() -> T) -> T {
        let start = Instant::now();
        let done = work();
        self.count(start);
        done
    }

    /// Counts the time since the start of a piece of work.
    pub fn count(&mut self, start: Instant) {
        let end = Instant::now();
        self.next = (self.next.max(end) + (end - start) * 9).min(end + Self::LONGEST);
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[tokio::test]
    async fn work_gets_a_tenth_of_the_time() {
        let mut pace = Pace::default();
        let start = Instant::now();
        // Small pieces that would each wait less than a timer can tell.
        for _ in 0..100 {
            pace.wait().await;
            pace.run(|| std::thread::sleep(Duration::from_micros(200)));
        }
        pace.wait().await;
        assert!(start.elapsed() >= Duration::from_millis(150));
    }

    #[tokio::test]
    async fn the_wait_has_an_end() {
        let next = Instant::now() + Duration::from_secs(60);
        let mut pace = Pace { next };
        pace.run(|| ());
        assert!(pace.next <= Instant::now() + Pace::LONGEST);
    }
}
