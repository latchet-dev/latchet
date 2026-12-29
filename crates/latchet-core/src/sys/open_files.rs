//! How many files and sockets this process may have open.
//!
//! macOS starts a service with room for 256 and most Linux systems with 1024,
//! while the administrator usually allows far more. Everything one process
//! serves, every network or device of it, shares the room.

/// The most this process asks for.
const WANTED: u64 = 65_536;

/// Raises the limit as far as this process may, and returns the one in force
/// where the system has one.
pub fn raise_limit() -> Option<u64> {
    imp::raise_limit()
}

#[cfg(any(target_os = "linux", target_os = "macos"))]
mod imp {
    use super::WANTED;
    use std::os::raw::c_int;

    /// `rlim_t`: a C `long` in glibc, 64 bits everywhere else.
    #[cfg(target_env = "gnu")]
    type Count = std::os::raw::c_ulong;
    #[cfg(not(target_env = "gnu"))]
    type Count = u64;

    /// `struct rlimit` from `<sys/resource.h>`.
    #[repr(C)]
    struct Limit {
        soft: Count,
        hard: Count,
    }

    // Symbols of the C library that std links; no dependency is needed.
    extern "C" {
        fn getrlimit(resource: c_int, limit: *mut Limit) -> c_int;
        fn setrlimit(resource: c_int, limit: *const Limit) -> c_int;
    }

    /// `RLIMIT_NOFILE`.
    const OPEN_FILES: c_int = if cfg!(target_os = "macos") { 8 } else { 7 };
    /// What macOS always accepts, whatever its hard limit says.
    const MACOS_MAX: u64 = 10_240;

    fn current() -> Option<Limit> {
        let mut limit = Limit { soft: 0, hard: 0 };
        // SAFETY: the pointer is to a `struct rlimit` that lives through the
        // call, which only writes to it.
        (unsafe { getrlimit(OPEN_FILES, &mut limit) } == 0).then_some(limit)
    }

    #[allow(clippy::unnecessary_cast, clippy::useless_conversion)]
    pub fn raise_limit() -> Option<u64> {
        for wanted in [WANTED, MACOS_MAX] {
            let mut limit = current()?;
            let wanted = Count::try_from(wanted).ok()?.min(limit.hard);
            if limit.soft >= wanted {
                break;
            }
            limit.soft = wanted;
            // SAFETY: the pointer is to a `struct rlimit` that lives through
            // the call, which only reads it. A refusal changes nothing.
            if unsafe { setrlimit(OPEN_FILES, &limit) } == 0 {
                break;
            }
        }
        Some(current()?.soft as u64)
    }
}

#[cfg(not(any(target_os = "linux", target_os = "macos")))]
mod imp {
    pub fn raise_limit() -> Option<u64> {
        let _ = super::WANTED;
        None
    }
}

#[cfg(all(test, any(target_os = "linux", target_os = "macos")))]
mod tests {
    #[test]
    fn the_limit_does_not_fall() {
        let first = super::raise_limit().unwrap();
        assert!(first >= 256);
        assert_eq!(super::raise_limit(), Some(first));
    }
}
