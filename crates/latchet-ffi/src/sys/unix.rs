//! The socket pair implementation for Unix platforms.

use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, RawFd};

use tokio::net::UnixStream;

/// The library's end of one bridged stream.
pub(crate) type RustEnd = UnixStream;

/// Marks one descriptor close-on-exec.
///
/// SOCK_CLOEXEC exists on Linux but not on every Unix, so the flag is set on the
/// descriptor afterwards; that works on Linux and on the BSD family, including
/// macOS.
fn set_cloexec(descriptor: RawFd) -> std::io::Result<()> {
    // SAFETY: the descriptor is live and owned by the caller for the duration of
    // the call; fcntl only reads or writes the descriptor's flags.
    let flags = unsafe { libc::fcntl(descriptor, libc::F_GETFD) };
    if flags < 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: same descriptor, now known to be open; the third argument is the
    // existing flag word with one bit added.
    if unsafe { libc::fcntl(descriptor, libc::F_SETFD, flags | libc::FD_CLOEXEC) } < 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

/// Creates a connected pair of local stream sockets.
///
/// Returns the descriptor for the caller and the library's end of the pair. The
/// caller's descriptor is close-on-exec so it is not inherited by a child
/// process by accident; the caller can clear the flag when it must.
pub(crate) fn pair() -> std::io::Result<(RawFd, RustEnd)> {
    let mut descriptors = [0 as libc::c_int; 2];
    // SAFETY: descriptors is a valid array of two integers, which is what
    // socketpair writes; the call owns no other memory.
    let status = unsafe {
        libc::socketpair(
            libc::AF_UNIX,
            libc::SOCK_STREAM,
            0,
            descriptors.as_mut_ptr(),
        )
    };
    if status != 0 {
        return Err(std::io::Error::last_os_error());
    }
    // SAFETY: both descriptors were just created and are owned by this call, so
    // wrapping them closes them exactly once even on the error paths below.
    let caller_stream = unsafe { std::os::unix::net::UnixStream::from_raw_fd(descriptors[0]) };
    // SAFETY: as above, the second descriptor of the same pair.
    let library_stream = unsafe { std::os::unix::net::UnixStream::from_raw_fd(descriptors[1]) };
    set_cloexec(caller_stream.as_raw_fd())?;
    set_cloexec(library_stream.as_raw_fd())?;
    library_stream.set_nonblocking(true)?;
    let caller = caller_stream.into_raw_fd();
    let library = UnixStream::from_std(library_stream)?;
    Ok((caller, library))
}

#[cfg(test)]
mod tests {
    use std::os::fd::{AsRawFd, FromRawFd};

    use super::pair;

    /// Both ends of a new pair are close-on-exec, the property the Linux-only
    /// socket type flags used to provide.
    ///
    /// The pair is built inside a Tokio runtime because the library end becomes a
    /// Tokio stream, which needs a reactor.
    #[tokio::test]
    async fn both_ends_are_close_on_exec() {
        let (caller, library) = pair().expect("a socket pair");
        // SAFETY: the caller end is owned by this test from here on.
        let caller = unsafe { std::os::unix::net::UnixStream::from_raw_fd(caller) };
        // SAFETY: fcntl only reads the flag word of live descriptors.
        let caller_flags = unsafe { libc::fcntl(caller.as_raw_fd(), libc::F_GETFD) };
        // SAFETY: the library end is a live descriptor owned by this test.
        let library_flags = unsafe { libc::fcntl(library.as_raw_fd(), libc::F_GETFD) };
        assert!(caller_flags >= 0 && caller_flags & libc::FD_CLOEXEC != 0);
        assert!(library_flags >= 0 && library_flags & libc::FD_CLOEXEC != 0);
    }
}
