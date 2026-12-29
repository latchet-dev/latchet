//! The daemon's local control socket.
//!
//! One endpoint per state directory: a Unix domain socket on Unix and a named
//! pipe on Windows. Both are owner-only local transports; the daemon never
//! listens on a network address. Everything that differs between the platforms
//! lives in the platform modules next to this file.

/// File in a state directory that names the one account, besides
/// administrators, that may control a daemon running as SYSTEM. The Windows
/// installer writes it; the daemon reads it when it creates its pipe.
pub const OPERATOR_SID_FILE: &str = "operator.sid";

/// Result of probing whether a daemon listens for a state directory.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum DaemonProbe {
    /// A live daemon answered on the local control endpoint.
    Running,
    /// An endpoint exists, but this user cannot access it.
    PermissionDenied,
    /// No live daemon is listening for this state directory.
    NotRunning,
}

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub use unix::{connect, path_over_limit, probe, Listener, ReadHalf, Stream, WriteHalf};

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::{connect, probe, Listener, ReadHalf, Stream, WriteHalf};

/// Named pipes have no path limit that a state directory can hit.
#[cfg(windows)]
pub fn path_over_limit(_state_dir: &std::path::Path) -> Option<usize> {
    None
}
