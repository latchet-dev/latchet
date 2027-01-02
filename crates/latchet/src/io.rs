//! Streams, datagram sockets and local service handles.
//!
//! Each type here owns the runtime object that does the work and exposes only
//! the calls an application needs, so the runtime can change underneath
//! without changing what a program compiled against this crate sees.

use std::fmt;
use std::net::SocketAddr;
use std::pin::Pin;
use std::task::{Context, Poll};

use latchet_core::node::Node as CoreNode;
use latchet_core::services as core_services;
use latchet_core::session as core_session;
use latchet_core::udp as core_udp;
use latchet_proto::policy::Proto;
use tokio::io::{AsyncRead, AsyncWrite, ReadBuf};

use crate::types::{Error, ErrorCode, NodeId, PeerInfo};

/// One TCP connection to or from another node.
///
/// It reads and writes like any other asynchronous stream. Closing the write
/// side (`AsyncWriteExt::shutdown`, or dropping the stream) only queues the
/// end of the data; [`TcpStream::wait_closed`] waits until the peer has
/// received everything.
pub struct TcpStream {
    inner: core_session::TcpStream,
    #[cfg(feature = "track-alloc")]
    transferred_bytes: usize,
}

impl TcpStream {
    pub(crate) fn from_core(inner: core_session::TcpStream) -> Self {
        Self {
            inner,
            #[cfg(feature = "track-alloc")]
            transferred_bytes: 0,
        }
    }

    /// The node on the other end.
    pub fn peer(&self) -> NodeId {
        NodeId::from_core(self.inner.peer())
    }

    /// The published port of the connection.
    pub fn port(&self) -> u16 {
        self.inner.port()
    }

    /// Waits until the peer has acknowledged everything written to the stream.
    ///
    /// Close the write side first. The call reports an error when the peer
    /// stopped reading before it had received everything.
    pub async fn wait_closed(&self) -> Result<(), Error> {
        self.inner.wait_closed().await.map_err(Error::from_session)
    }

    /// A handle that waits for the peer's acknowledgement after the stream
    /// itself was moved elsewhere, for example into a copy task.
    pub fn send_ack(&self) -> SendAck {
        SendAck {
            inner: self.inner.send_ack(),
        }
    }

    /// Makes a drop reset the stream unless its write side was closed before, for
    /// a stream that is copied from another connection.
    #[doc(hidden)]
    #[must_use]
    pub fn reset_unless_finished(mut self) -> Self {
        self.inner.set_reset_unless_finished();
        self
    }

    /// The error code the peer reported when it refused or reset the stream,
    /// when there is one.
    pub fn error_code(&self) -> Option<ErrorCode> {
        self.inner.error_code()
    }
}

impl fmt::Debug for TcpStream {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.inner, f)
    }
}

impl latchet_core::cut::Carried for TcpStream {
    fn undelivered(&mut self) -> latchet_core::cut::Undelivered {
        self.inner.undelivered()
    }
}

impl AsyncRead for TcpStream {
    fn poll_read(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        #[cfg(feature = "track-alloc")]
        let before = buffer.filled().len();
        let result = Pin::new(&mut self.inner).poll_read(context, buffer);
        #[cfg(feature = "track-alloc")]
        if matches!(result, Poll::Ready(Ok(()))) {
            let added = buffer.filled().len().saturating_sub(before);
            self.transferred_bytes = self.transferred_bytes.saturating_add(added);
        }
        result
    }
}

impl AsyncWrite for TcpStream {
    fn poll_write(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
        buffer: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        let result = Pin::new(&mut self.inner).poll_write(context, buffer);
        #[cfg(feature = "track-alloc")]
        if let Poll::Ready(Ok(written)) = result {
            self.transferred_bytes = self.transferred_bytes.saturating_add(written);
        }
        result
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_flush(context)
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        context: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Pin::new(&mut self.inner).poll_shutdown(context)
    }
}

#[cfg(feature = "track-alloc")]
impl Drop for TcpStream {
    fn drop(&mut self) {
        let _ = retain_for_lab_if_enabled(self.transferred_bytes);
    }
}

/// Environment variable activating the lab positive-control leak check under `track-alloc`.
#[cfg(feature = "track-alloc")]
const LAB_LEAK_BYTES_ENV: &str = "LATCHET_TRACK_ALLOC_LEAK_BYTES";
/// Minimum per-stream byte count so idle or 1-byte held connections do not trigger retention.
#[cfg(feature = "track-alloc")]
const LAB_LEAK_MIN_TRANSFER_BYTES: usize = 1024 * 1024;

#[cfg(feature = "track-alloc")]
fn retain_for_lab_if_enabled(transferred_bytes: usize) -> usize {
    if transferred_bytes < LAB_LEAK_MIN_TRANSFER_BYTES {
        return 0;
    }
    let Some(bytes) = std::env::var(LAB_LEAK_BYTES_ENV)
        .ok()
        .and_then(|value| value.trim().parse::<usize>().ok())
        .filter(|bytes| *bytes > 0)
    else {
        return 0;
    };
    let mut buffer = vec![0xA5u8; bytes];
    // Touch one byte per page so physical RSS and tracked heap both retain the allocation.
    for offset in (0..bytes).step_by(4096) {
        buffer[offset] = 0x5A;
    }
    std::hint::black_box(buffer.as_ptr());
    std::mem::forget(buffer);
    bytes
}

/// Waits for the acknowledgement of one stream's written data.
#[derive(Clone)]
pub struct SendAck {
    inner: core_session::SendAck,
}

impl SendAck {
    /// Waits until the peer has acknowledged everything written to the stream.
    pub async fn wait(&self) -> Result<(), Error> {
        self.inner.wait().await.map_err(Error::from_session)
    }

    /// Why the stream broke off, as [TcpStream::error_code] reports it.
    pub fn error_code(&self) -> Option<ErrorCode> {
        self.inner.error_code()
    }
}

impl fmt::Debug for SendAck {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("SendAck").finish_non_exhaustive()
    }
}

/// A TCP port published to the network.
///
/// Dropping the listener stops publishing the port and tells the network map, so
/// a listener that goes out of scope cannot leave a stale published port behind.
pub struct TcpListener {
    inner: core_session::TcpListener,
    node: CoreNode,
    port: u16,
}

impl TcpListener {
    pub(crate) fn from_core(inner: core_session::TcpListener, node: CoreNode, port: u16) -> Self {
        Self { inner, node, port }
    }

    /// The published port.
    pub fn port(&self) -> u16 {
        self.port
    }

    /// Wait for the next connection from the network.
    pub async fn accept(&mut self) -> Result<(TcpStream, PeerInfo), Error> {
        let (stream, peer) = self.inner.accept().await.map_err(Error::from_session)?;
        Ok((TcpStream::from_core(stream), PeerInfo::from_core(peer)))
    }
}

impl fmt::Debug for TcpListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("TcpListener")
            .field("port", &self.port)
            .finish_non_exhaustive()
    }
}

impl Drop for TcpListener {
    fn drop(&mut self) {
        self.node.withdraw_service(Proto::Tcp, self.port);
    }
}

/// One datagram received on a published UDP port.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct UdpDatagram {
    /// The payload.
    pub data: Vec<u8>,
    /// The node that sent it.
    pub peer: PeerInfo,
}

/// Refuses a payload the protocol cannot carry.
///
/// UDP allows loss, but a payload over the protocol limit can never arrive, so
/// it is a programming mistake and every SDK reports it the same way instead
/// of dropping it silently.
fn check_datagram(data: &[u8]) -> Result<(), Error> {
    let limit = crate::MAX_UDP_PAYLOAD;
    if data.len() <= limit {
        return Ok(());
    }
    Err(Error::new(
        ErrorCode::FrameTooLarge,
        format!(
            "The datagram is {} bytes, over the {limit} byte protocol limit.",
            data.len()
        ),
    )
    .with_hint(format!("Send at most {limit} bytes per datagram.")))
}

/// A UDP port published to the network.
///
/// Dropping the listener stops publishing the port.
pub struct UdpListener {
    inner: core_udp::UdpListener,
}

impl UdpListener {
    pub(crate) fn from_core(inner: core_udp::UdpListener) -> Self {
        Self { inner }
    }

    /// The published port.
    pub fn port(&self) -> u16 {
        self.inner.port()
    }

    /// Waits for the next datagram.
    ///
    /// Reports the `cancelled` code once the listener was closed.
    pub async fn recv_from(&self) -> Result<UdpDatagram, Error> {
        let datagram = self.inner.recv_from().await.map_err(Error::from_core)?;
        Ok(UdpDatagram {
            data: datagram.data,
            peer: PeerInfo::from_core(datagram.peer),
        })
    }

    /// Sends one datagram back to a peer that has sent to this port.
    ///
    /// A peer that has not sent to this port has no association and is
    /// reported as `not_found`. Datagrams are unreliable: one that is lost on
    /// the way is not reported. A payload over
    /// [`MAX_UDP_PAYLOAD`](crate::MAX_UDP_PAYLOAD) bytes is refused with
    /// `frame_too_large`.
    pub fn send_to(&self, peer: NodeId, data: &[u8]) -> Result<(), Error> {
        check_datagram(data)?;
        self.inner
            .send_to(peer.proto(), data)
            .map_err(Error::from_core)
    }

    /// Stops publishing the port and wakes a waiting receive.
    pub fn close(&self) {
        self.inner.close();
    }
}

impl fmt::Debug for UdpListener {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.inner, f)
    }
}

/// A UDP association this node opened to a published port.
pub struct UdpSocket {
    inner: core_udp::UdpSocket,
}

impl UdpSocket {
    pub(crate) fn from_core(inner: core_udp::UdpSocket) -> Self {
        Self { inner }
    }

    /// The node on the other end: the destination, or the router for a routed
    /// association.
    pub fn peer(&self) -> NodeId {
        NodeId::from_core(self.inner.peer())
    }

    /// A number that identifies this association on its connection, for logs.
    pub fn flow_id(&self) -> u64 {
        self.inner.flow_id()
    }

    /// Sends one datagram. A payload the path cannot carry is dropped, as UDP
    /// allows; a payload over [`MAX_UDP_PAYLOAD`](crate::MAX_UDP_PAYLOAD) bytes
    /// is refused with `frame_too_large`, and sending on a closed association
    /// is an error.
    pub fn send(&self, data: &[u8]) -> Result<(), Error> {
        check_datagram(data)?;
        self.inner.send(data).map_err(Error::from_core)
    }

    /// Waits for the next datagram. Returns `None` once the association ended.
    pub async fn recv(&self) -> Option<Vec<u8>> {
        self.inner.recv().await
    }

    /// Ends the association and wakes a waiting receive.
    pub fn close(&self) {
        self.inner.close();
    }
}

impl fmt::Debug for UdpSocket {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.inner, f)
    }
}

/// A published port that forwards to a local service.
///
/// Dropping the handle stops publishing the port.
pub struct ExposeHandle {
    inner: core_services::ExposeHandle,
}

impl ExposeHandle {
    pub(crate) fn from_core(inner: core_services::ExposeHandle) -> Self {
        Self { inner }
    }

    /// The published port.
    pub fn port(&self) -> u16 {
        self.inner.port()
    }

    /// The local service the port forwards to, as `host:port`.
    pub fn local(&self) -> String {
        self.inner.local().to_string()
    }

    /// Stops publishing the port.
    pub fn close(self) {}
}

impl fmt::Debug for ExposeHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.inner, f)
    }
}

/// A local listener that forwards into the network.
///
/// Dropping the handle stops accepting new local connections.
pub struct ForwardHandle {
    inner: core_services::ForwardHandle,
}

impl ForwardHandle {
    pub(crate) fn from_core(inner: core_services::ForwardHandle) -> Self {
        Self { inner }
    }

    /// The local address the forward listens on.
    pub fn local_addr(&self) -> SocketAddr {
        self.inner.local_addr()
    }

    /// Stops accepting new local connections.
    pub fn close(self) {}
}

impl fmt::Debug for ForwardHandle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.inner, f)
    }
}

/// The loopback proxy and its URLs.
///
/// The URLs carry a random token: treat them as credentials. Dropping the
/// value stops the proxy. `Display` writes the HTTP URL.
pub struct ProxyUrl {
    inner: core_services::ProxyUrl,
}

impl ProxyUrl {
    pub(crate) fn from_core(inner: core_services::ProxyUrl) -> Self {
        Self { inner }
    }

    /// The HTTP CONNECT proxy URL.
    pub fn http_url(&self) -> &str {
        self.inner.http_url()
    }

    /// The SOCKS5 proxy URL.
    pub fn socks5_url(&self) -> &str {
        self.inner.socks5_url()
    }

    /// The loopback port the proxy listens on.
    pub fn port(&self) -> u16 {
        self.inner.port()
    }

    /// Stops the proxy.
    pub fn close(self) {}
}

impl fmt::Display for ProxyUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Display::fmt(&self.inner, f)
    }
}

impl fmt::Debug for ProxyUrl {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        fmt::Debug::fmt(&self.inner, f)
    }
}

#[cfg(test)]
mod tests {
    use super::check_datagram;
    use crate::{ErrorCode, MAX_UDP_PAYLOAD};

    /// The Rust SDK used to drop an oversized datagram silently while the
    /// other SDKs reported it; all of them now report `frame_too_large`.
    #[test]
    fn an_oversized_datagram_is_refused_before_it_is_sent() {
        assert!(check_datagram(&vec![0u8; MAX_UDP_PAYLOAD]).is_ok());
        let error = check_datagram(&vec![0u8; MAX_UDP_PAYLOAD + 1])
            .expect_err("a payload over the limit must be refused");
        assert_eq!(error.code, ErrorCode::FrameTooLarge);
    }

    #[cfg(feature = "track-alloc")]
    #[test]
    fn lab_leak_switch_triggers_only_above_transfer_threshold() {
        use std::sync::Mutex;

        static ENV_LOCK: Mutex<()> = Mutex::new(());
        let _guard = ENV_LOCK.lock().expect("env lock");
        std::env::remove_var(super::LAB_LEAK_BYTES_ENV);
        assert_eq!(super::retain_for_lab_if_enabled(2_000_000), 0);

        std::env::set_var(super::LAB_LEAK_BYTES_ENV, "4096");
        // Small probe connections (such as 1-byte held connections) never retain memory.
        assert_eq!(super::retain_for_lab_if_enabled(2), 0);
        // Transfer streams retain the configured allocation when the lab switch is enabled.
        assert_eq!(super::retain_for_lab_if_enabled(2_000_000), 4096);
        std::env::remove_var(super::LAB_LEAK_BYTES_ENV);
    }
}
