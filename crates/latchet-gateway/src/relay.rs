//! Bytes between a device session and a child node's stream.
//!
//! `close_notify` is the half-close of the device link. A device connection
//! that ends without it has been cut off, and the peer is told so by a reset,
//! never by an ordinary end of stream.

use std::io;
use std::ops::{Deref, DerefMut};
use std::pin::Pin;
use std::task::{Context, Poll};

use latchet_core::cut::{Carried, Undelivered};
use latchet_core::session;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::limits::SOCKET_CHECK_INTERVAL;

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

impl<P: Reset + AsyncRead + Unpin> AsyncRead for PeerStream<P> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_read(context, buffer)
    }
}

impl<P: Reset + AsyncWrite + Unpin> AsyncWrite for PeerStream<P> {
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

    /// The only place a stream counts as complete: the copy shuts it down
    /// after the device ended its sending side and every byte was written.
    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        let result = Pin::new(&mut self.stream).poll_shutdown(context);
        if matches!(result, Poll::Ready(Ok(()))) {
            self.complete = true;
        }
        result
    }
}

impl<P: Reset + Carried> Carried for PeerStream<P> {
    fn undelivered(&mut self) -> Undelivered {
        self.stream.undelivered()
    }
}

/// Carries bytes both ways until both directions end or one fails. A socket
/// whose sending side the device closed is no longer read, so its failure, a
/// keepalive probe included, is asked for. Returns whether both directions ended
/// in order.
pub(crate) async fn relay<D, P>(
    mut device: D,
    mut peer: PeerStream<P>,
    socket: &socket2::Socket,
) -> bool
where
    D: Carried,
    P: Reset + Carried,
{
    let copy = latchet_core::cut::carry(&mut device, &mut peer);
    tokio::pin!(copy);
    loop {
        tokio::select! {
            result = &mut copy => return result.is_ok(),
            () = tokio::time::sleep(SOCKET_CHECK_INTERVAL) => {
                if !matches!(socket.take_error(), Ok(None)) {
                    return false;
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

    impl Carried for Peer {}

    impl Carried for Device {}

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
    async fn a_relay_stopped_before_everything_was_written_resets_the_peer() {
        // The peer takes 64 of the bytes and never reads.
        let (stream, _far, reset) = peer();
        let device = Device {
            data: &[7; 1000],
            cut_off: false,
        };
        let task = tokio::spawn(async move { relay(device, stream, &socket()).await });
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
        task.abort();
        let _ = task.await;
        assert!(reset.load(Ordering::SeqCst));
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
}
