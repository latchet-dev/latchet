//! Whether this platform can forward a local Unix stream socket.
//!
//! The forward itself lives in the core crate next to the node; this answers the
//! one question the command line has to decide before it asks the daemon, so the
//! user gets the unsupported error without a round trip.

/// True where the platform has Unix domain stream sockets.
#[cfg(unix)]
pub fn unix_forward_available() -> bool {
    true
}

/// Windows has no Unix domain stream sockets, so the option is not offered.
#[cfg(windows)]
pub fn unix_forward_available() -> bool {
    false
}
