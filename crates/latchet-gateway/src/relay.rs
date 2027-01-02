//! Bytes between a device session and a child node's stream.
//!
//! `close_notify` is the half-close of the device link. A device connection
//! that ends without it has been cut off, and the peer is told so by a reset,
//! never by an ordinary end of stream.

use std::io;
use std::ops::{Deref, DerefMut};
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::Arc;
use std::task::{Context, Poll};

use latchet_core::cut::{Carried, Undelivered, DRAIN_TIME};
use latchet_core::session;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};
use tokio::time::Instant;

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
    shared: Arc<Progress>,
}

/// What [relay] watches while the copy holds the stream.
#[derive(Default)]
struct Progress {
    written: AtomicU64,
    /// The bytes toward the peer were complete and the stream was shut down.
    complete: AtomicBool,
    /// The device was cut off, so an end read from it is not a real one.
    cut: AtomicBool,
}

impl<P: Reset> PeerStream<P> {
    pub fn new(stream: P) -> Self {
        Self {
            stream,
            shared: Arc::default(),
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
        if !self.shared.complete.load(Ordering::Relaxed) {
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
        let result = Pin::new(&mut self.stream).poll_write(context, buffer);
        if let Poll::Ready(Ok(count)) = result {
            self.shared
                .written
                .fetch_add(count as u64, Ordering::Relaxed);
        }
        result
    }

    fn poll_flush(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.stream).poll_flush(context)
    }

    /// The only place a stream counts as complete: the copy shuts it down
    /// after the device ended its sending side and every byte was written.
    fn poll_shutdown(mut self: Pin<&mut Self>, context: &mut Context<'_>) -> Poll<io::Result<()>> {
        if self.shared.cut.load(Ordering::Relaxed) {
            return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
        }
        let result = Pin::new(&mut self.stream).poll_shutdown(context);
        if matches!(result, Poll::Ready(Ok(()))) {
            self.shared.complete.store(true, Ordering::Relaxed);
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
/// keepalive probe included, is asked for. What the device sent before it
/// failed is still handed over, for as long as that moves. Returns whether both
/// directions ended in order.
pub(crate) async fn relay<D, P>(
    mut device: D,
    mut peer: PeerStream<P>,
    socket: &socket2::Socket,
) -> bool
where
    D: Carried,
    P: Reset + Carried,
{
    let shared = peer.shared.clone();
    let copy = latchet_core::cut::carry(&mut device, &mut peer);
    tokio::pin!(copy);
    // When the socket failed, and what had been written by the last check.
    let mut failed: Option<(Instant, u64)> = None;
    loop {
        tokio::select! {
            result = &mut copy => return result.is_ok() && failed.is_none(),
            () = tokio::time::sleep(SOCKET_CHECK_INTERVAL) => {
                let error = socket.take_error().unwrap_or_else(Some);
                if failed.is_none() && error.is_none() {
                    continue;
                }
                // A broken pipe means the device had ended its sending before.
                if error.is_some_and(|e| e.kind() != io::ErrorKind::BrokenPipe) {
                    shared.cut.store(true, Ordering::Relaxed);
                }
                let written = shared.written.load(Ordering::Relaxed);
                let (since, before) = *failed.get_or_insert((Instant::now(), u64::MAX));
                if shared.complete.load(Ordering::Relaxed)
                    || written == before
                    || since.elapsed() >= DRAIN_TIME
                {
                    return false;
                }
                failed = Some((since, written));
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use std::time::Duration;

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

    #[tokio::test]
    async fn what_a_device_sent_before_its_socket_failed_still_arrives() {
        for reset_by_device in [false, true] {
            let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
            let address = listener.local_addr().unwrap();
            let mut client = tokio::net::TcpStream::connect(address).await.unwrap();
            let (device, _) = listener.accept().await.unwrap();
            let socket = socket2::SockRef::from(&device).try_clone().unwrap();
            let (stream, mut far, reset) = peer();
            let task = tokio::spawn(async move { relay(device, stream, &socket).await });

            client.write_all(&[7; 100_000]).await.unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
            if reset_by_device {
                socket2::SockRef::from(&client)
                    .set_linger(Some(Duration::ZERO))
                    .unwrap();
                drop(client);
            } else {
                // Closed in order; bytes that arrive afterwards are refused.
                drop(client);
                far.write_all(b"late").await.unwrap();
            }
            // The peer reads only after the failure has been noticed.
            tokio::time::sleep(SOCKET_CHECK_INTERVAL + Duration::from_secs(1)).await;
            let mut got = vec![0; 100_000];
            far.read_exact(&mut got).await.unwrap();
            assert!(!task.await.unwrap() || !reset_by_device);
            // Only a device that ended its sending is passed on as finished.
            assert_eq!(reset.load(Ordering::SeqCst), reset_by_device);
        }
    }
}
