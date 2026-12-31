//! Ending a stream that was cut off with an error.
//!
//! An ordinary end of stream says that everything was sent. When one side of a
//! relayed connection breaks off, the other side must not be told that: it would
//! take half a file for the whole.

use std::io;
use std::ops::{Deref, DerefMut};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::session;

/// A stream that can be ended with an error.
pub trait Reset {
    /// Makes the stream end with an error for the other side.
    fn reset(&self);
}

impl Reset for session::TcpStream {
    fn reset(&self) {
        session::TcpStream::reset(self);
    }
}

impl Reset for tokio::net::TcpStream {
    /// Takes effect when the stream is dropped.
    fn reset(&self) {
        let _ = socket2::SockRef::from(self).set_linger(Some(Duration::ZERO));
    }
}

/// A stream that is reset when it is dropped before its write side was shut
/// down, so no exit path, a cancelled task included, can pass a cut-off stream
/// on as a finished one.
#[derive(Debug)]
pub struct ResetOnDrop<S: Reset> {
    stream: S,
    complete: bool,
}

impl<S: Reset> ResetOnDrop<S> {
    /// Takes over a stream whose write side is open.
    pub fn new(stream: S) -> Self {
        Self {
            stream,
            complete: false,
        }
    }
}

impl<S: Reset> Deref for ResetOnDrop<S> {
    type Target = S;

    fn deref(&self) -> &S {
        &self.stream
    }
}

impl<S: Reset> DerefMut for ResetOnDrop<S> {
    fn deref_mut(&mut self) -> &mut S {
        &mut self.stream
    }
}

impl<S: Reset> Drop for ResetOnDrop<S> {
    fn drop(&mut self) {
        if !self.complete {
            self.stream.reset();
        }
    }
}

impl<S: Reset + AsyncRead + Unpin> AsyncRead for ResetOnDrop<S> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(context, buffer)
    }
}

impl<S: Reset + AsyncWrite + Unpin> AsyncWrite for ResetOnDrop<S> {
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

    /// The only place a stream counts as complete: a copy shuts it down after
    /// the other side ended its sending and every byte was written.
    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.stream).poll_shutdown(context);
        if matches!(result, Poll::Ready(Ok(()))) {
            self.complete = true;
        }
        result
    }
}

/// How long a broken connection stays open for what was sent before the break.
const RESET_DELAY: Duration = Duration::from_secs(1);

/// Waits after a copy that ended with an error, before its streams are dropped.
///
/// A program that sends its last bytes and closes with something unread breaks
/// the connection right behind them. A stream that is reset loses what the peer
/// has not read yet, so those bytes get time to arrive first. Nothing can arrive
/// any more when the stream to the peer itself is gone.
async fn settle(copied: &io::Result<(u64, u64)>) {
    use io::ErrorKind::{ConnectionAborted, NotConnected};
    if let Err(error) = copied {
        if !matches!(error.kind(), ConnectionAborted | NotConnected) {
            tokio::time::sleep(RESET_DELAY).await;
        }
    }
}

/// Copies both ways until both sides are done or one of them breaks off.
///
/// The copy stops at the first error, so `answering` goes first: an answer that
/// is already here still arrives when that side took no more of the request.
pub async fn carry<A, B>(answering: &mut A, asking: &mut B) -> io::Result<(u64, u64)>
where
    A: AsyncRead + AsyncWrite + Unpin + ?Sized,
    B: AsyncRead + AsyncWrite + Unpin + ?Sized,
{
    let copied = tokio::io::copy_bidirectional(answering, asking).await;
    settle(&copied).await;
    copied
}
