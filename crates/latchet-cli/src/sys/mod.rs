//! Platform specific adapters.
//!
//! Everything that is inherently tied to one operating system lives here, so
//! the rest of the crate reads the same on every platform.

pub mod browser;
pub mod docker;
#[cfg_attr(windows, allow(unsafe_code))]
pub mod host_net;
pub mod local_dns;
pub mod local_forward;
pub mod private_file;
pub mod proxy_detect;
pub mod resolver;
pub mod service;
// Unsafe code of the crate: the glibc allocator ceiling and trim calls here,
// the limit of open files in `open_files`,
// the wintun.dll calls of the Windows TUN device in `tun`, the Windows
// WinINet settings notification in `system_proxy`, and Windows console
// virtual terminal processing in `terminal`.
#[allow(unsafe_code)]
pub mod malloc;
pub mod node_kind;
pub mod nrpt;
#[allow(unsafe_code)]
pub mod open_files;
pub mod signal;
pub mod socket;
pub mod state_dir;
#[cfg_attr(windows, allow(unsafe_code))]
pub mod system_proxy;
#[cfg_attr(windows, allow(unsafe_code))]
pub mod terminal;
pub mod tool;
pub mod tun;
pub mod tun_bridge;
pub mod uninstall;
pub mod update;
