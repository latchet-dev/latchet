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

/// File in the Linux system state directory that names the one non-root numeric
/// UID allowed to connect to the read-only daemon socket. The installer writes
/// it; the daemon reads it when deciding whether to bind the read-only socket.
pub const OPERATOR_UID_FILE: &str = "operator.uid";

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
pub use unix::{
    connect, connect_readonly, path_over_limit, probe, probe_readonly, Listener, ReadOnlyListener,
    Stream,
};

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::{
    connect, connect_readonly, probe, probe_readonly, Listener, ReadOnlyListener, Stream,
};

/// Named pipes have no path limit that a state directory can hit.
#[cfg(windows)]
pub fn path_over_limit(_state_dir: &std::path::Path) -> Option<usize> {
    None
}
