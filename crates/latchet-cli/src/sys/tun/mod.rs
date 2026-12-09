//! TUN device adapters for the device independent packet stack.
//!
//! Each platform module creates the device with this node's overlay address as
//! a host address and exposes it as a stream of whole IP packets. It also names
//! the route tool, the hosts file and the error hints of its platform, so the
//! bridge in `crate::tun` reads the same everywhere.

#[cfg(unix)]
mod unix;
#[cfg(unix)]
pub use unix::*;

#[cfg(windows)]
mod windows;
#[cfg(windows)]
pub use self::windows::*;
// The only unsafe code of the Windows device: the calls into wintun.dll.
#[cfg(windows)]
#[allow(unsafe_code)]
mod wintun;

use std::path::PathBuf;

/// The Windows directory, where the system tools and the hosts file live.
pub fn system_root() -> PathBuf {
    std::env::var_os("SystemRoot")
        .map(PathBuf::from)
        .unwrap_or_else(|| PathBuf::from(r"C:\Windows"))
}

/// `netsh` (Windows), by its full path: an elevated daemon must not pick a
/// program up from the current directory or `PATH`.
pub fn netsh() -> String {
    system_root()
        .join(r"System32\netsh.exe")
        .display()
        .to_string()
}

/// Windows PowerShell, by its full path.
pub fn powershell() -> String {
    system_root()
        .join(r"System32\WindowsPowerShell\v1.0\powershell.exe")
        .display()
        .to_string()
}
