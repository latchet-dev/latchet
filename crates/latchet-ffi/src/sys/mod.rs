//! The local socket pair that carries one network stream.
//!
//! The data plane hands the caller a file descriptor because that lets the
//! caller's language runtime provide deadlines, half-close and non-blocking
//! mode. On platforms without descriptor passing the same verbs report that
//! they are unsupported instead of pretending.

use std::sync::atomic::AtomicBool;

/// What the library's end of a pair knows about how the stream went.
#[derive(Debug, Default)]
pub(crate) struct Ending {
    /// The caller was not told the end of the answer. A socket pair cannot carry
    /// a reset: the caller only reads an end of file, so this says which kind.
    pub(crate) broken: AtomicBool,
    /// The caller takes no more of the answer.
    pub(crate) left: AtomicBool,
}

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
    _exit_names: std::sync::Arc<latchet_tun::exit_names::ExitNames>,
) {
    flow.abort();
}
