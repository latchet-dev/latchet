//! TUN device adapters for the device independent packet stack.
//!
//! Each platform module creates the device with the adapter address of the
//! local address block as a host address and exposes it as a stream of whole IP packets. It also names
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
// The unsafe code of the Windows device: the calls into wintun.dll, and
// `sysdir` below, one call for the system directory.
#[cfg(windows)]
#[allow(unsafe_code)]
mod wintun;

pub mod pin;

use std::path::PathBuf;

/// The system directory (`System32`), where the system tools and the hosts
/// file live. It comes from the operating system, never from an environment
/// variable: this program usually runs as Administrator and the environment
/// belongs to the user who started it.
pub fn system_directory() -> PathBuf {
    #[cfg(windows)]
    {
        sysdir::get()
    }
    #[cfg(not(windows))]
    {
        PathBuf::from(r"C:\Windows\System32")
    }
}

#[cfg(windows)]
#[allow(unsafe_code)]
mod sysdir {
    use std::path::PathBuf;

    use windows_sys::Win32::System::SystemInformation::GetSystemDirectoryW;

    /// `GetSystemDirectoryW`, with the same fallback the system uses by default
    /// if the call fails.
    pub fn get() -> PathBuf {
        let mut buffer = [0u16; 260];
        // SAFETY: the buffer is writable and its length in characters is
        // passed; the call writes at most that many and returns the count
        // without the terminating NUL, or 0 on failure.
        let length = unsafe { GetSystemDirectoryW(buffer.as_mut_ptr(), buffer.len() as u32) };
        let length = length as usize;
        if length == 0 || length >= buffer.len() {
            return PathBuf::from(r"C:\Windows\System32");
        }
        PathBuf::from(String::from_utf16_lossy(&buffer[..length]))
    }
}

/// `netsh` (Windows), by its full path: an elevated daemon must not pick a
/// program up from the current directory or `PATH`.
pub fn netsh() -> String {
    system_directory().join("netsh.exe").display().to_string()
}

/// Windows PowerShell, by its full path.
pub fn powershell() -> String {
    system_directory()
        .join(r"WindowsPowerShell\v1.0\powershell.exe")
        .display()
        .to_string()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn system_tools_are_named_by_full_path_under_the_system_directory() {
        let root = system_directory();
        assert!(netsh().starts_with(&root.display().to_string()));
        assert!(netsh().ends_with("netsh.exe"));
        assert!(powershell().ends_with(r"v1.0\powershell.exe"));
    }
}
