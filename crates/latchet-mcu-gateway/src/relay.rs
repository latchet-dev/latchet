//! Bytes between a device session and a child node's stream.
//!
//! `close_notify` is the half-close of the device link. A device connection
//! that ends without it has been cut off, and the peer is told so by a reset,
//! never by an ordinary end of stream.

use std::future::Future;
use std::io;
use std::ops::{Deref, DerefMut};
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::Duration;

use latchet_core::session;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::limits::{SOCKET_CHECK_INTERVAL, USER_TIMEOUT};

/// A stream that can be ended with an error.
pub(crate) trait Reset {
    fn reset(&self);
}

impl Reset for session::TcpStream {
    fn reset(&self) {
        session::TcpStream::reset(self);
    }
}

/// A child node's stream. Dropping it resets it unless the bytes toward the
/// peer were complete, so no exit path, a cancelled task included, can pass a
/// cut-off stream on as a finished one.
pub(crate) struct PeerStream<P: Reset> {
    stream: P,
    complete: bool,
}

impl<P: Reset> PeerStream<P> {
    pub fn new(stream: P) -> Self {
        Self {
            stream,
            complete: false,
        }
    }
}

impl<P: Reset> Deref for PeerStream<P> {
    type Target = P;

    fn deref(&self) -> &P {
        &self.stream
    }
}

impl<P: Reset> DerefMut for PeerStream<P> {
    fn deref_mut(&mut self) -> &mut P {
        &mut self.stream
    }
}

impl<P: Reset> Drop for PeerStream<P> {
    fn drop(&mut self) {
        if !self.complete {
            self.stream.reset();
        }
    }
}

/// Notes that the device ended its sending side properly and bounds stalled
/// outbound writes so hosts without `TCP_USER_TIMEOUT` still evict dead peers.
struct Ended<'a, D> {
    device: D,
    ended: &'a mut bool,
    write_timeout: Duration,
    write_deadline: Option<Pin<Box<tokio::time::Sleep>>>,
}

impl<D> Ended<'_, D> {
    fn poll_write_deadline(&mut self, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let deadline = self
            .write_deadline
            .get_or_insert_with(|| Box::pin(tokio::time::sleep(self.write_timeout)));
        match deadline.as_mut().poll(context) {
            Poll::Ready(()) => {
                self.write_deadline = None;
                Poll::Ready(Err(io::Error::new(
                    io::ErrorKind::TimedOut,
                    "device write timed out",
                )))
            }
            Poll::Pending => Poll::Pending,
        }
    }
}

impl<D: AsyncRead + Unpin> AsyncRead for Ended<'_, D> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let before = buffer.filled().len();
        let room = buffer.remaining() > 0;
        let result = Pin::new(&mut self.device).poll_read(context, buffer);
        if room && matches!(result, Poll::Ready(Ok(()))) && buffer.filled().len() == before {
            *self.ended = true;
        }
        result
    }
}

impl<D: AsyncWrite + Unpin> AsyncWrite for Ended<'_, D> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<io::Result<usize>> {
        match Pin::new(&mut self.device).poll_write(context, buffer) {
            Poll::Ready(result) => {
                self.write_deadline = None;
                Poll::Ready(result)
            }
            Poll::Pending => match self.poll_write_deadline(context) {
                Poll::Ready(Err(error)) => Poll::Ready(Err(error)),
                Poll::Ready(Ok(())) | Poll::Pending => Poll::Pending,
            },
        }
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        match Pin::new(&mut self.device).poll_flush(context) {
            Poll::Ready(result) => {
                self.write_deadline = None;
                Poll::Ready(result)
            }
            Poll::Pending => self.poll_write_deadline(context),
        }
    }

    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        match Pin::new(&mut self.device).poll_shutdown(context) {
            Poll::Ready(result) => {
                self.write_deadline = None;
                Poll::Ready(result)
            }
            Poll::Pending => self.poll_write_deadline(context),
        }
    }
}

/// Carries bytes both ways until both directions end or one fails. A socket
/// whose sending side the device closed is no longer read, so its failure, a
/// keepalive probe included, is asked for.
pub(crate) async fn relay<D, P>(device: D, peer: PeerStream<P>, socket: &socket2::Socket)
where
    D: AsyncRead + AsyncWrite + Unpin,
    P: Reset + AsyncRead + AsyncWrite + Unpin,
{
    relay_with_timeout(device, peer, socket, USER_TIMEOUT).await;
}

async fn relay_with_timeout<D, P>(
    device: D,
    mut peer: PeerStream<P>,
    socket: &socket2::Socket,
    write_timeout: Duration,
) where
    D: AsyncRead + AsyncWrite + Unpin,
    P: Reset + AsyncRead + AsyncWrite + Unpin,
{
    // Held by a guard, so that a cancelled relay sees it too.
    struct Outcome<P: Reset> {
        peer: PeerStream<P>,
        ended: bool,
    }
    impl<P: Reset> Drop for Outcome<P> {
        fn drop(&mut self) {
            self.peer.complete |= self.ended;
        }
    }
    peer.complete = false;
    let mut outcome = Outcome { peer, ended: false };
    let mut device = Ended {
        device,
        ended: &mut outcome.ended,
        write_timeout,
        write_deadline: None,
    };
    let copy = tokio::io::copy_bidirectional(&mut device, &mut outcome.peer.stream);
    tokio::pin!(copy);
    loop {
        tokio::select! {
            _ = &mut copy => break,
            () = tokio::time::sleep(SOCKET_CHECK_INTERVAL) => {
                if !matches!(socket.take_error(), Ok(None)) {
                    break;
                }
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::Arc;

    use tokio::io::{AsyncReadExt, AsyncWriteExt, DuplexStream};

    use super::*;

    struct Peer(DuplexStream, Arc<AtomicBool>);

    impl Reset for Peer {
        fn reset(&self) {
            self.1.store(true, Ordering::SeqCst);
        }
    }

    impl AsyncRead for Peer {
        fn poll_read(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_read(context, buffer)
        }
    }

    impl AsyncWrite for Peer {
        fn poll_write(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
            buffer: &[u8],
        ) -> Poll<io::Result<usize>> {
            Pin::new(&mut self.0).poll_write(context, buffer)
        }

        fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_flush(context)
        }

        fn poll_shutdown(
            mut self: Pin<&mut Self>,
            context: &mut Context<'_>,
        ) -> Poll<io::Result<()>> {
            Pin::new(&mut self.0).poll_shutdown(context)
        }
    }

    /// A device that sends `data` and then ends properly or is cut off.
    struct Device {
        data: &'static [u8],
        cut_off: bool,
    }

    impl AsyncRead for Device {
        fn poll_read(
            mut self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buffer: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            if self.data.is_empty() && self.cut_off {
                return Poll::Ready(Err(io::ErrorKind::UnexpectedEof.into()));
            }
            buffer.put_slice(self.data);
            self.data = b"";
            Poll::Ready(Ok(()))
        }
    }

    impl AsyncWrite for Device {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buffer: &[u8],
        ) -> Poll<io::Result<usize>> {
            Poll::Ready(Ok(buffer.len()))
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    fn socket() -> socket2::Socket {
        socket2::Socket::new(socket2::Domain::IPV4, socket2::Type::STREAM, None).unwrap()
    }

    fn peer() -> (PeerStream<Peer>, DuplexStream, Arc<AtomicBool>) {
        let (near, far) = tokio::io::duplex(64);
        let reset = Arc::new(AtomicBool::new(false));
        (PeerStream::new(Peer(near, reset.clone())), far, reset)
    }

    #[tokio::test]
    async fn only_a_properly_ended_device_stream_is_passed_on_as_finished() {
        for cut_off in [false, true] {
            let (stream, mut far, reset) = peer();
            far.shutdown().await.unwrap();
            let device = Device {
                data: b"hello",
                cut_off,
            };
            relay(device, stream, &socket()).await;
            assert_eq!(reset.load(Ordering::SeqCst), cut_off);
            let mut got = Vec::new();
            far.read_to_end(&mut got).await.unwrap();
            assert_eq!(got, b"hello");
        }
    }

    #[tokio::test]
    async fn a_cancelled_relay_or_an_unused_stream_resets_the_peer() {
        let (stream, _far, reset) = peer();
        drop(stream);
        assert!(reset.load(Ordering::SeqCst));

        let (stream, _far, reset) = peer();
        let (device, _other) = tokio::io::duplex(64);
        let task = tokio::spawn(async move { relay(device, stream, &socket()).await });
        tokio::task::yield_now().await;
        task.abort();
        let _ = task.await;
        assert!(reset.load(Ordering::SeqCst));
    }

    struct StalledDevice {
        stall_write: bool,
        stall_flush: bool,
    }

    impl AsyncRead for StalledDevice {
        fn poll_read(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            _: &mut ReadBuf<'_>,
        ) -> Poll<io::Result<()>> {
            Poll::Pending
        }
    }

    impl AsyncWrite for StalledDevice {
        fn poll_write(
            self: Pin<&mut Self>,
            _: &mut Context<'_>,
            buffer: &[u8],
        ) -> Poll<io::Result<usize>> {
            if self.stall_write {
                Poll::Pending
            } else {
                Poll::Ready(Ok(buffer.len()))
            }
        }

        fn poll_flush(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            if self.stall_flush {
                Poll::Pending
            } else {
                Poll::Ready(Ok(()))
            }
        }

        fn poll_shutdown(self: Pin<&mut Self>, _: &mut Context<'_>) -> Poll<io::Result<()>> {
            Poll::Ready(Ok(()))
        }
    }

    #[tokio::test]
    async fn stalled_outbound_write_and_flush_time_out_and_reset_peer() {
        for (stall_write, stall_flush) in [(true, false), (false, true)] {
            let (stream, mut far, reset) = peer();
            far.write_all(b"payload").await.unwrap();
            let device = StalledDevice {
                stall_write,
                stall_flush,
            };
            let started = std::time::Instant::now();
            tokio::time::timeout(
                Duration::from_secs(2),
                relay_with_timeout(device, stream, &socket(), Duration::from_millis(60)),
            )
            .await
            .expect("relay should time out on stalled write/flush");
            assert!(started.elapsed() >= Duration::from_millis(50));
            assert!(
                reset.load(Ordering::SeqCst),
                "peer should be reset on stalled write={stall_write} flush={stall_flush}"
            );
        }
    }

    #[tokio::test]
    async fn idle_relay_does_not_trip_write_timeout() {
        let (stream, _far, reset) = peer();
        let device = StalledDevice {
            stall_write: true,
            stall_flush: true,
        };
        let task = tokio::spawn(async move {
            relay_with_timeout(device, stream, &socket(), Duration::from_millis(50)).await;
        });
        tokio::time::sleep(Duration::from_millis(120)).await;
        assert!(!task.is_finished(), "idle relay must not time out");
        task.abort();
        let _ = task.await;
        assert!(reset.load(Ordering::SeqCst));
    }
}
