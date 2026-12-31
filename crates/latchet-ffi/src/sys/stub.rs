//! The data plane on platforms without descriptor passing.
//!
//! A local socket pair is a Unix concept; on the other platforms the control
//! plane works and the data plane reports that it is unsupported instead of
//! handing out something the caller cannot use.

use std::io;
use std::pin::Pin;
use std::sync::atomic::AtomicBool;
use std::sync::Arc;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

/// The library's end of one bridged stream.
pub(crate) struct RustEnd(Arc<AtomicBool>);

impl RustEnd {
    /// Set when the stream broke off.
    pub(crate) fn broken(&self) -> Arc<AtomicBool> {
        self.0.clone()
    }
}

impl AsyncRead for RustEnd {
    fn poll_read(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Poll::Ready(Err(unsupported()))
    }
}

impl AsyncWrite for RustEnd {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        _buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Poll::Ready(Err(unsupported()))
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Err(unsupported()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Err(unsupported()))
    }
}

fn unsupported() -> io::Error {
    io::Error::new(
        io::ErrorKind::Unsupported,
        "descriptor based streams are not available on this platform",
    )
}

/// Always fails: there is no socket pair to create.
pub(crate) fn pair() -> std::io::Result<(i32, RustEnd)> {
    Err(unsupported())
}
