//! Platform specific adapters.
//!
//! Everything that is inherently tied to one operating system lives here, so
//! the rest of the crate reads the same on every platform.

#[cfg(unix)]
pub mod host_net;
#[cfg(unix)]
pub mod resolver;
#[cfg(unix)]
pub mod tun;

pub mod browser;
pub mod docker;
pub mod local_dns;
pub mod local_forward;
pub mod private_file;
pub mod proxy_detect;
// The only unsafe code in the crate: glibc allocator ceiling and trim calls.
#[allow(unsafe_code)]
pub mod malloc;
pub mod signal;
pub mod socket;
pub mod state_dir;
pub mod tun_bridge;
