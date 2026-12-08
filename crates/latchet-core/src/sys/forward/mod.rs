//! A local stream socket that forwards into the network.
//!
//! The forwarding itself is the same everywhere; only the listener and its file
//! permissions differ by platform. Both platform modules expose the same two
//! functions so the service helpers read the same on every platform.

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub use unix::{connect_local_forward, forward_unix, remove_socket};

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use windows::{connect_local_forward, forward_unix, remove_socket};
