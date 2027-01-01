//! The socket pair implementation for Unix platforms.

use std::os::fd::{AsRawFd, FromRawFd, IntoRawFd, RawFd};
use std::pin::Pin;
use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::task::{ready, Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, Interest, ReadBuf};
use tokio::net::UnixStream;

use super::Ending;

/// The library's end of one bridged stream.
///
/// The caller may close its end at any time. A plain write would then raise
/// SIGPIPE, which ends a host process that does not ignore the signal, so data
/// arriving from the network could stop the program.
pub(crate) struct RustEnd {
    stream: UnixStream,
    finished: bool,
    ending: Arc<Ending>,
}

impl RustEnd {
    pub(crate) fn ending(&self) -> Arc<Ending> {
        self.ending.clone()
    }
}

impl Drop for RustEnd {
    fn drop(&mut self) {
        // The descriptor closes after this, so a caller that reads the end of
        // file sees the mark.
        if !self.finished && !self.ending.left.load(Ordering::Relaxed) {
            self.ending.broken.store(true, Ordering::Release);
        }
    }
}

/// Apple platforms have no such flag; the socket option in [`pair`] covers them.
#[cfg(not(target_vendor = "apple"))]
const SEND_FLAGS: libc::c_int = libc::MSG_NOSIGNAL;
#[cfg(target_vendor = "apple")]
const SEND_FLAGS: libc::c_int = 0;

impl latchet_core::cut::Carried for RustEnd {}

impl AsyncRead for RustEnd {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        match ready!(Pin::new(&mut self.stream).poll_read(cx, buf)) {
            // The caller closed without reading the whole answer. Everything it
            // wrote was read before this error.
            Err(error) if error.kind() == std::io::ErrorKind::ConnectionReset => {
                Poll::Ready(Ok(()))
            }
            result => Poll::Ready(result),
        }
    }
}

impl AsyncWrite for RustEnd {
    /// When the caller takes no more, this notes it and discards the rest. An
    /// error would end the copy with bytes of the caller still on their way, and
    /// a peer that cannot finish its answer may never come to read them.
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        loop {
            ready!(self.stream.poll_write_ready(cx))?;
            let sent = self.stream.try_io(Interest::WRITABLE, || {
                // SAFETY: the descriptor is live while self is borrowed, and the
                // pointer and length describe buf, which send only reads.
                let sent = unsafe {
                    libc::send(
                        self.stream.as_raw_fd(),
                        buf.as_ptr().cast(),
                        buf.len(),
                        SEND_FLAGS,
                    )
                };
                usize::try_from(sent).map_err(|_| std::io::Error::last_os_error())
            });
            match sent {
                Err(error) if error.kind() == std::io::ErrorKind::WouldBlock => continue,
                Err(error) if error.kind() == std::io::ErrorKind::Interrupted => continue,
                Err(error)
                    if matches!(
                        error.kind(),
                        std::io::ErrorKind::BrokenPipe | std::io::ErrorKind::ConnectionReset
                    ) =>
                {
                    self.ending.left.store(true, Ordering::Relaxed);
                    return Poll::Ready(Ok(buf.len()));
                }
                result => return Poll::Ready(result),
            }
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<std::io::Result<()>> {
        let result = Pin::new(&mut self.stream).poll_shutdown(cx);
        if matches!(result, Poll::Ready(Ok(()))) {
            self.finished = true;
        }
        result
    }
}

/// Makes writes to a closed peer fail without raising SIGPIPE.
#[cfg(target_vendor = "apple")]
fn set_nosigpipe(descriptor: RawFd) -> std::io::Result<()> {
    let on: libc::c_int = 1;
    // SAFETY: the descriptor is live and owned by the caller for the duration of
    // the call; the pointer and length describe one integer on this stack.
    let status = unsafe {
        libc::setsockopt(
            descriptor,
            libc::SOL_SOCKET,
            libc::SO_NOSIGPIPE,
            std::ptr::from_ref(&on).cast(),
            std::mem::size_of_val(&on) as libc::socklen_t,
        )
    };
    if status != 0 {
        return Err(std::io::Error::last_os_error());
    }
    Ok(())
}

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
    #[cfg(target_vendor = "apple")]
    set_nosigpipe(library_stream.as_raw_fd())?;
    library_stream.set_nonblocking(true)?;
    let caller = caller_stream.into_raw_fd();
    let library = RustEnd {
        stream: UnixStream::from_std(library_stream)?,
        finished: false,
        ending: Arc::default(),
    };
    Ok((caller, library))
}

#[cfg(test)]
mod tests {
    use std::os::fd::{AsRawFd, FromRawFd};

    use super::{pair, Ordering};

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
        let library_flags = unsafe { libc::fcntl(library.stream.as_raw_fd(), libc::F_GETFD) };
        assert!(caller_flags >= 0 && caller_flags & libc::FD_CLOEXEC != 0);
        assert!(library_flags >= 0 && library_flags & libc::FD_CLOEXEC != 0);
    }

    /// Runs in a child process, because the default action of SIGPIPE would end
    /// this one and Rust programs start with the signal ignored.
    #[tokio::test]
    async fn writing_after_the_caller_closed_is_noted_and_not_a_signal() {
        use tokio::io::AsyncWriteExt;

        const CHILD: &str = "LATCHET_TEST_SIGPIPE_CHILD";
        const NAME: &str =
            "sys::unix::tests::writing_after_the_caller_closed_is_noted_and_not_a_signal";
        if std::env::var_os(CHILD).is_none() {
            let status = std::process::Command::new(std::env::current_exe().expect("test binary"))
                .args(["--exact", NAME])
                .env(CHILD, "1")
                .status()
                .expect("the child runs");
            assert!(status.success(), "the child ended with {status}");
            return;
        }
        // SAFETY: restores the default action in this child process, which runs
        // only this test.
        unsafe { libc::signal(libc::SIGPIPE, libc::SIG_DFL) };
        let (caller, mut library) = pair().expect("a socket pair");
        // SAFETY: the caller end is owned by this test from here on.
        drop(unsafe { std::os::unix::net::UnixStream::from_raw_fd(caller) });
        let ending = library.ending();
        library.write_all(b"late").await.expect("discarded");
        assert!(ending.left.load(Ordering::Relaxed));
    }
}
