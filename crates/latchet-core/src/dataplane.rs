//! The node's own data-plane thread.
//!
//! One connection's path receive, the QUIC endpoint driver, the connection
//! drivers and the session tasks all run on a dedicated, single-threaded tokio
//! runtime of this module instead of the caller's multi-threaded one. Every
//! per-packet transition then happens on one core without cross-thread wakes:
//! the path layer receives a run and queues it, the endpoint driver drains the
//! queue into the QUIC engine, the connection driver emits stream bytes and
//! the stream pumps hand the bytes to the local application, all while the
//! thread stays hot.
//!
//! The application keeps its own runtime: the stream handle it holds, the
//! listeners and the UDP associations are ordinary tokio primitives that work
//! across runtimes, and handing a batch over wakes the application's reactor
//! through the channel's waker. That is the bounded handoff this module exists
//! for, and the SDK user never changes anything about their own runtime
//! configuration.
//!
//! Two details keep the engine on the thread. First, tasks are spawned through
//! the runtime's handle, never through the ambient tokio context: the caller
//! of a dial runs on its own runtime, and an ambient spawn from there would
//! silently land the work on the wrong one. Second, quinn creates its timers
//! from inside the drivers that poll them, so a timer made by a driver on this
//! thread registers with this thread's clock; the quinn runtime trait below
//! only has to route its spawns through the same handle.

use std::fmt;
use std::future::Future;
use std::io;
use std::pin::Pin;
use std::sync::{Arc, Mutex};
use std::thread;
use std::time::Duration;

use quinn::AsyncTimer;
use tokio::runtime::Handle;
use tokio::sync::watch;
use tokio::task::JoinHandle;

/// How long stopping waits for the thread before giving up on the join.
///
/// The receive loop hands back within one poll when the path layer's queues
/// drain, and quinn's drivers return as soon as the endpoint is closed; a
/// driver stuck in a blocking call must not hold a node shutdown hostage, so
/// the join is bounded and the thread is left to finish on its own.
const STOP_GRACE: Duration = Duration::from_millis(500);

/// A future handed to the data plane.
type Spawned = Pin<Box<dyn Future<Output = ()> + Send>>;

/// One spawned data plane: a dedicated thread and the tasks running on it.
///
/// Dropping the last handle stops the thread, bounded: the node keeps its
/// handle until every loop and driver has been told to stop, so the drop is
/// the point where the thread actually goes away.
pub struct DataPlane {
    /// The data plane's own runtime handle. Everything the node or quinn
    /// spawns for the engine goes through it.
    runtime: Handle,
    shutdown: watch::Sender<bool>,
    thread: Mutex<Option<thread::JoinHandle<()>>>,
}

impl fmt::Debug for DataPlane {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("DataPlane").finish_non_exhaustive()
    }
}

impl Drop for DataPlane {
    fn drop(&mut self) {
        let _ = self.shutdown.send_replace(true);
        let handle = self.thread.lock().expect("thread handle").take();
        if let Some(handle) = handle {
            // Bounded: a stuck driver must not block the node's shutdown. The
            // detached thread finishes on its own and everything it owns is
            // dropped with it.
            wait_at_most(handle, STOP_GRACE);
        }
    }
}

/// Joins a thread, giving up after `limit`.
///
/// There is no timed join in the standard library, so the helper parks in
/// short slices and detaches the thread when the limit passes.
fn wait_at_most(handle: thread::JoinHandle<()>, limit: Duration) {
    let deadline = std::time::Instant::now() + limit;
    while !handle.is_finished() {
        if std::time::Instant::now() >= deadline {
            return;
        }
        thread::sleep(Duration::from_millis(5));
    }
    let _ = handle.join();
}

impl DataPlane {
    /// Spawns the data plane thread.
    ///
    /// The thread runs one single-threaded runtime whose main future parks on
    /// the shutdown watch, so the plane lives until the owner drops it and
    /// every task handed over is an equal citizen: the path receive loop, the
    /// QUIC drivers and the session tasks all run whenever the thread is
    /// free, which between packets it always is.
    pub fn spawn() -> Result<Arc<Self>, io::Error> {
        let (shutdown, mut shutdown_rx) = watch::channel(false);
        // The thread answers exactly once: with the runtime handle once it is
        // running, or with the build error when it is not.
        let (started_tx, started_rx) = std::sync::mpsc::channel();
        let builder = thread::Builder::new().name("latchet-dataplane".to_string());
        let handle = builder.spawn(move || {
            let runtime = match tokio::runtime::Builder::new_current_thread()
                .enable_all()
                .build()
            {
                Ok(runtime) => runtime,
                Err(error) => {
                    let _ = started_tx.send(Err(error));
                    return;
                }
            };
            let handle = runtime.handle().clone();
            runtime.block_on(async move {
                let _ = started_tx.send(Ok(handle));
                // Dropping the plane sets this and ends block_on, which ends
                // the runtime and everything on it.
                let _ = shutdown_rx.wait_for(|stopped| *stopped).await;
            });
        })?;

        // Tasks must only be handed over once the runtime exists, so the
        // thread announces itself first.
        let runtime = match started_rx.recv() {
            Ok(Ok(runtime)) => runtime,
            Ok(Err(error)) => {
                let _ = handle.join();
                return Err(error);
            }
            Err(_) => {
                let _ = handle.join();
                return Err(io::Error::other("the data plane thread exited"));
            }
        };

        Ok(Arc::new(Self {
            runtime,
            shutdown,
            thread: Mutex::new(Some(handle)),
        }))
    }

    /// Hands a future to the data plane.
    ///
    /// The call goes through the plane's runtime handle, so it is correct
    /// from any thread: the endpoint and connection drivers are spawned by
    /// quinn on whichever thread connects or accepts, and they must all end
    /// up here.
    pub fn spawn_task<F>(&self, future: F) -> JoinHandle<F::Output>
    where
        F: Future + Send + 'static,
        F::Output: Send + 'static,
    {
        self.runtime.spawn(future)
    }

    /// The quinn runtime that keeps the engine's drivers and timers here.
    pub fn quinn_runtime(self: &Arc<Self>) -> Arc<dyn quinn::Runtime> {
        Arc::new(PlaneQuinnRuntime {
            runtime: self.runtime.clone(),
        })
    }
}

/// The quinn runtime of one data plane.
///
/// Quinn creates timers only from inside its drivers, and every driver runs
/// on the plane, so a timer created through this type always registers with
/// the plane's own clock.
#[derive(Debug)]
struct PlaneQuinnRuntime {
    runtime: Handle,
}

impl quinn::Runtime for PlaneQuinnRuntime {
    fn new_timer(&self, deadline: std::time::Instant) -> Pin<Box<dyn AsyncTimer>> {
        Box::pin(tokio::time::sleep_until(deadline.into()))
    }

    fn spawn(&self, future: Spawned) {
        self.runtime.spawn(future);
    }

    fn wrap_udp_socket(
        &self,
        socket: std::net::UdpSocket,
    ) -> io::Result<Arc<dyn quinn::AsyncUdpSocket>> {
        // The node's engine talks to the path layer's own socket adapter,
        // handed to the endpoint directly; a raw socket never reaches here.
        let _ = socket;
        Err(io::Error::other(
            "the data plane wraps the path layer's socket, not raw ones",
        ))
    }

    fn now(&self) -> std::time::Instant {
        tokio::time::Instant::now().into_std()
    }
}
