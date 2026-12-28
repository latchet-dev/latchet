//! Keeps the log from filling the disk.
//!
//! Much of what is logged is caused by servers and peers, which can cause it
//! again and again, and not every service manager limits the size of a log.

use std::collections::HashMap;
use std::io::Write as _;
use std::sync::Mutex;
use std::time::{Duration, Instant};

use tracing::callsite::Identifier;
use tracing::{Event, Level, Subscriber};
use tracing_subscriber::layer::{Context, Layer};

/// Warnings and errors that one place in the code can log at once.
const BURST: u32 = 60;
/// How often it can log one more after that.
const REFILL: Duration = Duration::from_secs(60);

/// Drops the warnings and errors a place in the code logs too often. Anything
/// less severe is only logged when the user asked for it, and then in full.
#[derive(Default)]
pub struct LogLimit(Mutex<HashMap<Identifier, Bucket>>);

struct Bucket {
    left: u32,
    refilled: Instant,
}

impl Bucket {
    fn new(now: Instant) -> Self {
        Self {
            left: BURST,
            refilled: now,
        }
    }

    fn take(&mut self, now: Instant) -> bool {
        let refills = now.duration_since(self.refilled).as_secs() / REFILL.as_secs();
        if refills > 0 {
            let left = u64::from(self.left) + refills;
            self.left = left.min(u64::from(BURST)) as u32;
            self.refilled = now;
        }
        if self.left == 0 {
            return false;
        }
        self.left -= 1;
        true
    }
}

impl<S: Subscriber> Layer<S> for LogLimit {
    fn event_enabled(&self, event: &Event<'_>, _: Context<'_, S>) -> bool {
        if *event.metadata().level() > Level::WARN {
            return true;
        }
        let now = Instant::now();
        let mut places = self.0.lock().unwrap_or_else(|error| error.into_inner());
        let bucket = places
            .entry(event.metadata().callsite())
            .or_insert_with(|| Bucket::new(now));
        let logged = bucket.take(now);
        if logged && bucket.left == 0 {
            // Not `eprintln!`, which panics when the disk under the log is full.
            let _ = writeln!(
                std::io::stderr(),
                "The next message comes very often; most that follow are left out."
            );
        }
        logged
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::Write;
    use std::sync::Arc;
    use tracing_subscriber::layer::SubscriberExt as _;

    #[derive(Clone, Default)]
    struct Lines(Arc<Mutex<Vec<u8>>>);

    impl Write for Lines {
        fn write(&mut self, bytes: &[u8]) -> std::io::Result<usize> {
            self.0.lock().unwrap().extend_from_slice(bytes);
            Ok(bytes.len())
        }
        fn flush(&mut self) -> std::io::Result<()> {
            Ok(())
        }
    }

    #[test]
    fn a_flood_of_one_warning_is_cut_and_leaves_the_others() {
        let lines = Lines::default();
        let writer = lines.clone();
        let subscriber = tracing_subscriber::registry()
            .with(tracing_subscriber::fmt::layer().with_writer(move || writer.clone()))
            .with(LogLimit::default());
        tracing::subscriber::with_default(subscriber, || {
            for _ in 0..10_000 {
                tracing::warn!("flood");
            }
            tracing::warn!("other");
            for _ in 0..100 {
                tracing::info!("asked for");
            }
        });
        let bytes = lines.0.lock().unwrap();
        let text = String::from_utf8_lossy(&bytes);
        assert_eq!(text.matches("flood").count(), BURST as usize);
        assert_eq!(text.matches("other").count(), 1);
        assert_eq!(text.matches("asked for").count(), 100);
    }

    #[test]
    fn one_more_a_minute() {
        let start = Instant::now();
        let mut bucket = Bucket::new(start);
        assert_eq!((0..100).filter(|_| bucket.take(start)).count(), 60);
        let later = start + REFILL * 3;
        assert_eq!((0..100).filter(|_| bucket.take(later)).count(), 3);
    }
}
