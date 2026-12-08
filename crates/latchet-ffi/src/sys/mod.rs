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
