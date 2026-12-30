//! Python bindings for Latchet.
//!
//! The extension is a thin bridge: every call forwards to the Rust SDK in the
//! `latchet` crate, which owns the protocol, the sessions and the local service
//! helpers. Keeping the bridge small means the Python, Rust and Node SDKs cannot
//! drift apart in behaviour.

mod conn;
mod error;
mod events;
mod node;
mod runtime;
#[cfg(feature = "track-alloc")]
#[path = "../../../crates/latchet-ffi/src/track_alloc.rs"]
mod track_alloc;
mod types;
mod udp;

#[cfg(feature = "track-alloc")]
#[global_allocator]
static TRACK_ALLOC: track_alloc::TrackAlloc = track_alloc::TrackAlloc;

pub use conn::{Conn, ConnReader, ConnWriter};
pub use error::LatchetError;
pub use events::EventStream;
pub use node::{up, ExposeHandle, ForwardHandle, Listener, Node};
pub use types::{ChildKey, NodeStats, PeerInfo, PeerService, PeerStatus, Status};
pub use udp::{UdpDatagram, UdpListener, UdpSocket};

use pyo3::prelude::*;
use pyo3::IntoPyObjectExt;

/// Runs a boxed Python-returning future on the shared Tokio runtime without
/// monomorphizing `future_into_py` and its Tokio task harness per method.
#[inline(never)]
pub(crate) fn spawn_py_future<'py>(
    py: Python<'py>,
    future: std::pin::Pin<Box<dyn std::future::Future<Output = PyResult<Py<PyAny>>> + Send>>,
) -> PyResult<Bound<'py, PyAny>> {
    runtime::ensure_running()?;
    pyo3_async_runtimes::generic::future_into_py::<runtime::Bridge, _, _>(py, future)
}

/// Converts a typed async method into a Python awaitable through one shared
/// boxed runtime bridge.
pub(crate) fn py_future<'py, F, T>(py: Python<'py>, future: F) -> PyResult<Bound<'py, PyAny>>
where
    F: std::future::Future<Output = PyResult<T>> + Send + 'static,
    T: for<'p> pyo3::IntoPyObject<'p> + Send + 'static,
{
    spawn_py_future(
        py,
        Box::pin(async move {
            let value = future.await?;
            Python::attach(|py| value.into_py_any(py))
        }),
    )
}

/// Default worker count for the shared tokio runtime, overridable with
/// `LATCHET_WORKER_THREADS`. The runtime is built on
/// first use, so reading the environment at import time is early enough. The
/// binding workspace deliberately carries no dependency on `latchet-core`, so
/// the same parsing lives as a tiny local function (see that helper's tests
/// for the accepted shapes). Two workers keep idle RSS and allocator arenas
/// small while the data-plane thread owns QUIC I/O.
const DEFAULT_WORKER_THREADS: usize = 2;

/// Reads LATCHET_WORKER_THREADS: a positive integer overrides, anything else
/// keeps `default`.
fn worker_threads_from_env(default: usize) -> usize {
    match std::env::var("LATCHET_WORKER_THREADS") {
        Ok(text) => text
            .trim()
            .parse::<usize>()
            .ok()
            .filter(|count| *count > 0)
            .unwrap_or(default),
        Err(_) => default,
    }
}

#[cfg(test)]
mod tests {
    use std::sync::Mutex;

    static ENV_LOCK: Mutex<()> = Mutex::new(());

    #[test]
    fn the_variable_overrides_and_bad_values_keep_the_default() {
        let _guard = ENV_LOCK
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        std::env::remove_var("LATCHET_WORKER_THREADS");
        assert_eq!(super::worker_threads_from_env(2), 2);
        std::env::set_var("LATCHET_WORKER_THREADS", "1");
        assert_eq!(super::worker_threads_from_env(2), 1);
        std::env::set_var("LATCHET_WORKER_THREADS", "bogus");
        assert_eq!(super::worker_threads_from_env(2), 2);
        std::env::set_var("LATCHET_WORKER_THREADS", "0");
        assert_eq!(super::worker_threads_from_env(2), 2);
        std::env::remove_var("LATCHET_WORKER_THREADS");
    }
}

#[pymodule]
fn _latchet(module: &Bound<'_, PyModule>) -> PyResult<()> {
    #[cfg(feature = "track-alloc")]
    track_alloc::init_from_env();
    let mut runtime = tokio::runtime::Builder::new_multi_thread();
    runtime
        .worker_threads(worker_threads_from_env(DEFAULT_WORKER_THREADS))
        .enable_all();
    pyo3_async_runtimes::tokio::init(runtime);
    runtime::register(module.py())?;
    if let Ok(filter) = std::env::var("LATCHET_LOG") {
        if let Ok(targets) = filter.parse::<tracing_subscriber::filter::Targets>() {
            use tracing_subscriber::layer::SubscriberExt;
            use tracing_subscriber::util::SubscriberInitExt;
            // A host program that installed its own subscriber keeps it.
            let _ = tracing_subscriber::registry()
                .with(
                    tracing_subscriber::fmt::layer()
                        .with_writer(std::io::stderr)
                        .with_ansi(false),
                )
                .with(targets)
                .try_init();
        }
    }
    module.add("__version__", latchet::version())?;
    module.add("__commit__", latchet::commit())?;
    module.add("LatchetError", module.py().get_type::<LatchetError>())?;
    module.add_class::<Node>()?;
    module.add_class::<Listener>()?;
    module.add_class::<Conn>()?;
    module.add_class::<ConnReader>()?;
    module.add_class::<ConnWriter>()?;
    module.add_class::<ExposeHandle>()?;
    module.add_class::<ForwardHandle>()?;
    module.add_class::<EventStream>()?;
    module.add_class::<ChildKey>()?;
    module.add_class::<PeerInfo>()?;
    module.add_class::<PeerService>()?;
    module.add_class::<PeerStatus>()?;
    module.add_class::<Status>()?;
    module.add_class::<NodeStats>()?;
    module.add_class::<UdpListener>()?;
    module.add_class::<UdpSocket>()?;
    module.add_class::<UdpDatagram>()?;
    module.add("UDP_MAX_PAYLOAD", udp::MAX_DATAGRAM)?;
    module.add_function(wrap_pyfunction!(up, module)?)?;
    Ok(())
}
