//! Application-facing sides of terminated flows.

use std::collections::HashSet;
use std::io;
use std::net::SocketAddr;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex};
use std::task::{ready, Context, Poll};

use latchet_core::cut::{carry, Carried, Undelivered};
use smoltcp::iface::SocketHandle;
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, DuplexStream, ReadBuf};
use tokio::sync::{mpsc, Notify, OwnedSemaphorePermit};

/// A datagram and its share of the bytes all flows may have waiting.
pub(crate) type QueuedDatagram = (Vec<u8>, OwnedSemaphorePermit);

/// Shared wakeup queue recording which TCP sockets and UDP associations have
/// application-side work.
pub(crate) struct DirtyWake {
    wake: Notify,
    handles: Mutex<Vec<SocketHandle>>,
    udp_remotes: Mutex<Vec<SocketAddr>>,
}

impl DirtyWake {
    pub(crate) fn new() -> Self {
        Self {
            wake: Notify::new(),
            handles: Mutex::new(Vec::new()),
            udp_remotes: Mutex::new(Vec::new()),
        }
    }

    pub(crate) fn mark(&self, handle: SocketHandle) {
        self.handles
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(handle);
        self.wake.notify_one();
    }

    pub(crate) fn drain_into(&self, dst: &mut HashSet<SocketHandle>) {
        let mut guard = self
            .handles
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        dst.extend(guard.drain(..));
    }

    pub(crate) fn mark_udp(&self, remote: SocketAddr) {
        self.udp_remotes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner())
            .push(remote);
        self.wake.notify_one();
    }

    pub(crate) fn drain_udp_into(&self, dst: &mut HashSet<SocketAddr>) {
        let mut guard = self
            .udp_remotes
            .lock()
            .unwrap_or_else(|poisoned| poisoned.into_inner());
        dst.extend(guard.drain(..));
    }

    pub(crate) fn notified(&self) -> tokio::sync::futures::Notified<'_> {
        self.wake.notified()
    }
}

/// What the stack tells a flow about its socket.
#[derive(Default)]
pub(crate) struct SocketState {
    /// Set before the end of the stream when the application broke off.
    pub(crate) cut: AtomicBool,
    /// How many of the bytes written to the flow the application has.
    pub(crate) received: AtomicU64,
}

/// One TCP connection terminated by the stack.
///
/// The flow is an ordinary async byte stream: bytes written to it are sent to
/// the peer that the local application connected to, bytes read from it are
/// what that peer sent back. Addresses describe the application side (local)
/// and the peer the application originally dialed (remote).
pub struct TcpFlow {
    local: SocketAddr,
    remote: SocketAddr,
    stream: DuplexStream,
    abort: mpsc::Sender<()>,
    socket: Arc<SocketState>,
    written: u64,
    /// The application was told that everything was sent.
    finished: bool,
    handle: SocketHandle,
    wake: Arc<DirtyWake>,
}

impl TcpFlow {
    pub(crate) fn new(
        local: SocketAddr,
        remote: SocketAddr,
        stream: DuplexStream,
        abort: mpsc::Sender<()>,
        socket: Arc<SocketState>,
        handle: SocketHandle,
        wake: Arc<DirtyWake>,
    ) -> Self {
        Self {
            local,
            remote,
            stream,
            abort,
            socket,
            written: 0,
            finished: false,
            handle,
            wake,
        }
    }

    /// The application's address and port.
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// The peer address and port the application dialed.
    pub fn remote_addr(&self) -> SocketAddr {
        self.remote
    }

    /// Rejects the connection instead of closing it.
    ///
    /// The local application sees a reset, which is what a refused connection
    /// looks like, rather than the orderly end of a connection that was never
    /// established with the peer. The daemon calls this when it cannot open the
    /// network stream for a flow.
    pub fn abort(self) {
        let _ = self.abort.try_send(());
        self.wake.mark(self.handle);
        drop(self.stream);
    }

    /// Resets the connection as [abort](Self::abort) does, for a caller that
    /// gave the flow away. Drop the flow after the call.
    pub fn aborter(&self) -> impl FnOnce() + Send + 'static {
        let (abort, wake, handle) = (self.abort.clone(), self.wake.clone(), self.handle);
        move || {
            let _ = abort.try_send(());
            wake.mark(handle);
        }
    }

    /// Copies both ways between the application and `stream` until both ends
    /// are done. The application's connection is reset when `stream` broke off
    /// before its end, or was [lost](crate::is_lost). Drop the flow after the
    /// call.
    pub async fn bridge<S>(&mut self, stream: &mut S) -> io::Result<()>
    where
        S: Carried,
    {
        let reset = self.aborter();
        let copied = carry(stream, self).await;
        if copied
            .as_ref()
            .is_err_and(|error| !self.finished || crate::is_lost(error))
        {
            reset();
        }
        copied
    }
}

impl std::fmt::Debug for TcpFlow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("TcpFlow")
            .field("local", &self.local)
            .field("remote", &self.remote)
            .finish()
    }
}

impl Carried for TcpFlow {
    fn undelivered(&mut self) -> Undelivered {
        let received = self.socket.received.load(Ordering::Relaxed);
        Undelivered::Bytes(self.written.saturating_sub(received))
    }
}

impl AsyncRead for TcpFlow {
    fn poll_read(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        let before = buf.filled().len();
        let read = Pin::new(&mut this.stream).poll_read(cx, buf);
        let ended = matches!(read, Poll::Ready(Ok(())))
            && buf.filled().len() == before
            && buf.remaining() > 0;
        if ended && this.socket.cut.load(Ordering::Acquire) {
            return Poll::Ready(Err(io::ErrorKind::ConnectionReset.into()));
        }
        read
    }
}

impl AsyncWrite for TcpFlow {
    fn poll_write(
        self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        let this = self.get_mut();
        let written = ready!(Pin::new(&mut this.stream).poll_write(cx, buf))?;
        this.written += written as u64;
        Poll::Ready(Ok(written))
    }

    fn poll_flush(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Pin::new(&mut self.get_mut().stream).poll_flush(cx)
    }

    fn poll_shutdown(self: Pin<&mut Self>, cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        let this = self.get_mut();
        this.finished = true;
        Pin::new(&mut this.stream).poll_shutdown(cx)
    }
}

/// One UDP flow: a local application endpoint and one overlay endpoint.
///
/// Each flow corresponds to one network UDP association, so the daemon has
/// exactly one place to send the datagrams it receives here and exactly one
/// place to hand payloads back to. UDP is lossy: a queue that is full drops
/// datagrams in the direction of the network instead of stalling the stack, and
/// a write back to the application waits for room so that the stack's own
/// bounded queue is never exceeded.
pub struct UdpFlow {
    local: SocketAddr,
    remote: SocketAddr,
    from_app: mpsc::Receiver<QueuedDatagram>,
    to_app: mpsc::Sender<Vec<u8>>,
    wake: Arc<DirtyWake>,
}

impl UdpFlow {
    pub(crate) fn new(
        local: SocketAddr,
        remote: SocketAddr,
        from_app: mpsc::Receiver<QueuedDatagram>,
        to_app: mpsc::Sender<Vec<u8>>,
        wake: Arc<DirtyWake>,
    ) -> Self {
        Self {
            local,
            remote,
            from_app,
            to_app,
            wake,
        }
    }

    /// The application's address and port.
    pub fn local_addr(&self) -> SocketAddr {
        self.local
    }

    /// The overlay address and port the application sent to.
    pub fn remote_addr(&self) -> SocketAddr {
        self.remote
    }

    /// Waits for the next datagram the local application sent.
    ///
    /// Returns `None` when the flow is gone: the stack dropped it after the
    /// idle timeout, or it shut down.
    pub async fn recv(&mut self) -> Option<Vec<u8>> {
        self.from_app.recv().await.map(|(datagram, _)| datagram)
    }

    /// Takes the next datagram the local application sent, if one is waiting.
    pub fn try_recv(&mut self) -> Option<Vec<u8>> {
        self.from_app.try_recv().ok().map(|(datagram, _)| datagram)
    }

    /// Writes one payload back to the local application that owns this flow.
    ///
    /// Returns an error once the flow is gone. A full stack queue is not an
    /// error: the write waits for room.
    pub async fn send(&self, payload: Vec<u8>) -> Result<(), UdpClosed> {
        self.to_app.send(payload).await.map_err(|_| UdpClosed)?;
        self.wake.mark_udp(self.remote);
        Ok(())
    }
}

impl Drop for UdpFlow {
    fn drop(&mut self) {
        // Close the receiver before waking the stack so `to_network.is_closed()`
        // is already true if another thread polls immediately.
        self.from_app.close();
        self.wake.mark_udp(self.remote);
    }
}

impl std::fmt::Debug for UdpFlow {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("UdpFlow")
            .field("local", &self.local)
            .field("remote", &self.remote)
            .finish()
    }
}

/// The flow a payload was meant for is gone.
#[derive(Debug, thiserror::Error)]
#[error("UDP flow is closed")]
pub struct UdpClosed;

/// Moves bytes between one terminated TCP connection and its application-side
/// stream.
///
/// The stack owns the smoltcp socket and the bridge task owns the stream, so
/// both halves talk through bounded channels. A full channel is the
/// backpressure signal: it stops the stack from reading from or writing to the
/// socket, and smoltcp's own buffers then push back on the peer.
pub(crate) async fn bridge(
    stream: DuplexStream,
    mut to_app: mpsc::Receiver<Vec<u8>>,
    from_app: mpsc::Sender<Vec<u8>>,
    handle: SocketHandle,
    wake: Arc<DirtyWake>,
    buffer: usize,
) {
    let (mut reader, mut writer) = tokio::io::split(stream);
    // The directions run side by side: an application that stopped reading may
    // be waiting for its own bytes to leave.
    let outbound = async {
        let from_app = from_app;
        let mut buf = vec![0u8; buffer];
        while let Ok(n @ 1..) = reader.read(&mut buf).await {
            if from_app.send(buf[..n].to_vec()).await.is_err() {
                break;
            }
            wake.mark(handle);
        }
        // The application closed its write side; forward the half-close so the
        // peer sees a FIN.
        drop(from_app);
        wake.mark(handle);
    };
    let inbound = async {
        while let Some(data) = to_app.recv().await {
            if writer.write_all(&data).await.is_err() {
                break;
            }
            // The stack may have room for more socket data now.
            wake.mark(handle);
        }
        let _ = writer.shutdown().await;
        wake.mark(handle);
    };
    tokio::join!(outbound, inbound);
    wake.mark(handle);
}
