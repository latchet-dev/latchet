//! The local socket pair that carries one network stream.
//!
//! The data plane hands the caller a file descriptor because that lets the
//! caller's language runtime provide deadlines, half-close and non-blocking
//! mode. On platforms without descriptor passing the same verbs report that
//! they are unsupported instead of pretending.

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub(crate) use unix::{pair, RustEnd};

#[cfg(not(unix))]
mod stub;
#[cfg(not(unix))]
pub(crate) use stub::{pair, RustEnd};

#[cfg(all(feature = "packet", target_os = "android"))]
mod android_dns;
#[cfg(all(feature = "packet", target_os = "android"))]
pub(crate) use android_dns::serve_dns;

// Other packet hosts install split DNS and only use the UDP responder.
#[cfg(all(feature = "packet", not(target_os = "android")))]
pub(crate) async fn serve_dns(
    flow: latchet_tun::TcpFlow,
    _resolver: std::sync::Arc<std::sync::Mutex<latchet_tun::Responder>>,
    _node: std::sync::Arc<latchet::Node>,
    _exiting: std::sync::Arc<std::sync::atomic::AtomicBool>,
    _limit: std::sync::Arc<tokio::sync::Semaphore>,
) {
    flow.abort();
}
