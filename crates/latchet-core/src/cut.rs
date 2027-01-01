//! Ending a stream that was cut off with an error.
//!
//! An ordinary end of stream says that everything was sent. When one side of a
//! relayed connection breaks off, the other side must not be told that: it would
//! take half a file for the whole. The streams of the network do this when asked
//! with [`crate::session::TcpStream::reset_unless_finished`].

use std::io;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::net::TcpStream;

/// Bytes of the copy buffer of each direction.
pub const COPY_BUFFER: usize = 8 * 1024;

/// How long a broken connection stays open for what was sent before the break.
const RESET_DELAY: Duration = Duration::from_secs(1);

/// A local connection that is reset when it is dropped before its write side was
/// shut down, so no exit path, a cancelled task included, can pass a cut-off
/// stream on as a finished one.
#[derive(Debug)]
pub struct LocalStream {
    stream: TcpStream,
    finished: bool,
}

impl LocalStream {
    /// Takes over a connection whose write side is open.
    pub fn new(stream: TcpStream) -> Self {
        Self {
            stream,
            finished: false,
        }
    }

    /// Makes the drop reset the connection although its write side is shut down.
    pub fn abandon(&mut self) {
        self.finished = false;
    }
}

impl Drop for LocalStream {
    fn drop(&mut self) {
        if !self.finished {
            let _ = self.stream.set_zero_linger();
        }
    }
}

impl AsyncRead for LocalStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(context, buffer)
    }
}

impl AsyncWrite for LocalStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        Pin::new(&mut self.stream).poll_write(context, buffer)
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(context)
    }

    /// The only place a connection counts as finished: a copy shuts it down
    /// after the other side ended its sending and every byte was written.
    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.stream).poll_shutdown(context);
        if matches!(result, Poll::Ready(Ok(()))) {
            self.finished = true;
        }
        result
    }
}

/// A stream that is copied to another one.
pub trait Carried: AsyncRead + AsyncWrite + Unpin + Send {}

impl<T: AsyncRead + AsyncWrite + Unpin + Send> Carried for T {}

/// Copies both ways, `first` to `second` ahead of the other way, and stops at
/// the first error.
///
/// It takes trait objects so that the copy is compiled once and not again for
/// every pair of stream types.
pub async fn copy(
    first: &mut dyn Carried,
    second: &mut dyn Carried,
    buffer: usize,
) -> io::Result<(u64, u64)> {
    tokio::io::copy_bidirectional_with_sizes(first, second, buffer, buffer).await
}

/// Copies both ways until both sides are done or one of them breaks off.
///
/// The copy stops at the first error, so `answering` goes first: an answer that
/// is already here still arrives when that side took no more of the request.
///
/// A program that sends its last bytes and closes with something unread breaks
/// the connection right behind them. A stream that is reset loses what the peer
/// has not read yet, so after an error this waits before the caller drops the
/// streams. Nothing can arrive any more when the stream to the peer itself is
/// gone.
pub async fn carry(
    answering: &mut dyn Carried,
    asking: &mut dyn Carried,
) -> io::Result<(u64, u64)> {
    use io::ErrorKind::{ConnectionAborted, NotConnected};
    let copied = copy(answering, asking, COPY_BUFFER).await;
    if let Err(error) = &copied {
        if !matches!(error.kind(), ConnectionAborted | NotConnected) {
            tokio::time::sleep(RESET_DELAY).await;
        }
    }
    copied
}
