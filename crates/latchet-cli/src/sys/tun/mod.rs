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

/// Creates a device whose fixed identity may still be held by a device a
/// killed run left behind: the first `AlreadyExists` is that leftover, and
/// the system lets it go on the failed create, so one more try is made. A
/// second `AlreadyExists` is reported as an ordinary failure, not as another
/// running daemon, which the instance lock already ruled out.
#[cfg_attr(not(windows), allow(dead_code))]
pub(crate) fn create_past_leftover<T>(
    mut create: impl FnMut() -> std::io::Result<T>,
) -> std::io::Result<T> {
    match create() {
        Err(error) if error.kind() == std::io::ErrorKind::AlreadyExists => {
            tracing::info!(%error, "a TUN adapter of an earlier run was still registered; creating it again");
            create().map_err(|error| {
                if error.kind() == std::io::ErrorKind::AlreadyExists {
                    std::io::Error::other(format!(
                        "an adapter of an earlier run is still registered ({error})"
                    ))
                } else {
                    error
                }
            })
        }
        other => other,
    }
}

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
    fn a_leftover_adapter_is_created_again_once() {
        use std::io::{Error, ErrorKind};
        let mut calls = 0;
        let created = create_past_leftover(|| {
            calls += 1;
            if calls == 1 {
                Err(Error::from(ErrorKind::AlreadyExists))
            } else {
                Ok(calls)
            }
        });
        assert_eq!(created.expect("the second try works"), 2);

        let mut calls = 0;
        let failed = create_past_leftover::<()>(|| {
            calls += 1;
            Err(Error::from(ErrorKind::AlreadyExists))
        })
        .expect_err("still there");
        assert_eq!(calls, 2);
        assert_ne!(
            failed.kind(),
            ErrorKind::AlreadyExists,
            "not reported as another running daemon"
        );

        let mut calls = 0;
        let denied = create_past_leftover::<()>(|| {
            calls += 1;
            Err(Error::from(ErrorKind::PermissionDenied))
        })
        .expect_err("denied");
        assert_eq!((calls, denied.kind()), (1, ErrorKind::PermissionDenied));
    }

    #[test]
    fn system_tools_are_named_by_full_path_under_the_system_directory() {
        let root = system_directory();
        assert!(netsh().starts_with(&root.display().to_string()));
        assert!(netsh().ends_with("netsh.exe"));
        assert!(powershell().ends_with(r"v1.0\powershell.exe"));
    }
}
