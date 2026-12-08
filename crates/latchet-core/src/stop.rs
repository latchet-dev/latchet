//! The node's own stop task.
//!
//! Stopping a node drains the data plane, logs out and tears the runtime
//! parts down, which takes up to the shutdown deadline. A caller may give up
//! waiting earlier: an FFI call has its own timeout, a Python or Node.js
//! caller can cancel its future. If the caller drove the stop itself, giving
//! up would leave the node half stopped, and a second call would find the
//! "stopped" flag set and report success while connections were still open.
//!
//! So the node owns the work: the first call starts one task, and every
//! caller, the first one included, only waits for that task's result. Dropping
//! a wait drops nothing but the wait.

use std::future::Future;
use std::sync::Mutex;

use tokio::sync::watch;

/// The stop task of one node: not started, running, or finished with a result.
#[derive(Debug)]
pub(crate) struct StopGate<T> {
    task: Mutex<Option<StopTask<T>>>,
}

/// One caller's view of the running or finished stop.
#[derive(Debug, Clone)]
pub(crate) struct StopTask<T> {
    /// Whether the stop that is running was asked to log out as well.
    pub(crate) logout: bool,
    done: watch::Receiver<Option<T>>,
}

impl<T> Default for StopGate<T> {
    fn default() -> Self {
        Self {
            task: Mutex::new(None),
        }
    }
}

impl<T: Clone + Send + Sync + 'static> StopGate<T> {
    /// Returns the stop task, starting it when this is the first call.
    ///
    /// `start` runs at most once per gate, under the gate's lock, so two
    /// concurrent callers cannot both start a stop. The future it returns is
    /// spawned on the current runtime and runs to completion whether or not
    /// anyone is still waiting for it.
    pub(crate) fn begin<F>(&self, logout: bool, start: impl FnOnce() -> F) -> StopTask<T>
    where
        F: Future<Output = T> + Send + 'static,
    {
        let mut slot = self
            .task
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        if let Some(task) = slot.as_ref() {
            return task.clone();
        }
        let (sender, done) = watch::channel(None);
        let work = start();
        tokio::spawn(async move {
            let outcome = work.await;
            sender.send_replace(Some(outcome));
        });
        let task = StopTask { logout, done };
        *slot = Some(task.clone());
        task
    }

    /// True once a stop has been started, whether or not it has finished.
    pub(crate) fn started(&self) -> bool {
        self.task
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .is_some()
    }

    /// True once the stop has finished.
    pub(crate) fn finished(&self) -> bool {
        self.task
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .as_ref()
            .is_some_and(|task| task.done.borrow().is_some())
    }
}

impl<T: Clone> StopTask<T> {
    /// Waits for the stop to finish and returns its result.
    ///
    /// `None` means the task ended without a result, which only happens when
    /// it panicked or its runtime went away.
    pub(crate) async fn wait(mut self) -> Option<T> {
        match self.done.wait_for(Option::is_some).await {
            Ok(outcome) => outcome.clone(),
            Err(_) => None,
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicU32, Ordering};
    use std::sync::Arc;
    use std::time::Duration;

    use super::StopGate;

    /// A stop that takes a while and counts how often it ran and finished.
    fn slow_stop(
        started: &Arc<AtomicU32>,
        finished: &Arc<AtomicU32>,
    ) -> impl std::future::Future<Output = u32> + Send + 'static {
        let started = Arc::clone(started);
        let finished = Arc::clone(finished);
        async move {
            started.fetch_add(1, Ordering::SeqCst);
            tokio::time::sleep(Duration::from_millis(300)).await;
            finished.fetch_add(1, Ordering::SeqCst);
            7
        }
    }

    /// A caller that gives up waiting cancels its wait, not the stop: the work
    /// still runs to its end.
    #[tokio::test]
    async fn a_cancelled_wait_does_not_cancel_the_stop() {
        let gate = StopGate::default();
        let started = Arc::new(AtomicU32::new(0));
        let finished = Arc::new(AtomicU32::new(0));

        let task = gate.begin(false, || slow_stop(&started, &finished));
        let gave_up = tokio::time::timeout(Duration::from_millis(50), task.wait()).await;
        assert!(gave_up.is_err(), "the first caller timed out");
        assert!(gate.started());
        assert!(!gate.finished(), "the node is closing, not closed");

        tokio::time::sleep(Duration::from_millis(400)).await;
        assert_eq!(finished.load(Ordering::SeqCst), 1);
        assert!(gate.finished());
    }

    /// A second call after a timed out first one waits for the same task. It
    /// must not start a second stop and must not report success before the
    /// first one is done.
    #[tokio::test]
    async fn a_second_call_waits_for_the_same_stop() {
        let gate = StopGate::default();
        let started = Arc::new(AtomicU32::new(0));
        let finished = Arc::new(AtomicU32::new(0));

        let first = gate.begin(false, || slow_stop(&started, &finished));
        let _ = tokio::time::timeout(Duration::from_millis(50), first.wait()).await;

        let second = gate.begin(true, || slow_stop(&started, &finished));
        assert!(!second.logout, "the running stop is the first caller's");
        let early = tokio::time::timeout(Duration::from_millis(100), second.clone().wait()).await;
        assert!(
            early.is_err(),
            "the second call returned while the stop was still running"
        );
        assert_eq!(second.wait().await, Some(7));
        assert_eq!(started.load(Ordering::SeqCst), 1, "the stop ran once");
        assert_eq!(finished.load(Ordering::SeqCst), 1);

        // A call after the end still reads the one result.
        let third = gate.begin(false, || slow_stop(&started, &finished));
        assert_eq!(third.wait().await, Some(7));
        assert_eq!(started.load(Ordering::SeqCst), 1);
    }

    /// A stop that dies reports no result instead of hanging its waiters.
    #[tokio::test]
    async fn a_stop_that_panics_reports_no_result() {
        let gate: StopGate<u32> = StopGate::default();
        let task = gate.begin(false, || async { panic!("the stop failed") });
        assert_eq!(task.wait().await, None);
    }
}
