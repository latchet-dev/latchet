//! The transport under the relay client's message layer.
//!
//! The relay protocol is identical over UDP and over TCP inside TLS; only the
//! framing differs. This module hides that difference from the state machine:
//! a link sends one encoded relay message, and a link either has an inbound
//! stream of its own (TCP) or receives inbound messages through the path
//! layer's action queue (UDP).
//!
//! The fallback exists because a middlebox can drop UDP without telling
//! anyone. It is never preferred: the relay client only builds a TCP link
//! after UDP has stayed silent through the whole handshake, and it returns to
//! UDP as soon as an unauthenticated HELLO is answered again.

use std::future::Future;
use std::io;
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use latchet_proto::limits::MAX_RELAY_TCP_MESSAGE;
use latchet_proto::relay::{encode_tcp_frame, RelayMessage, TcpFrameDecoder};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadHalf, WriteHalf};
use tokio::net::{TcpStream, UdpSocket};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;
use tracing::debug;

use crate::proxy::{ProxySettings, TargetAddr};
use crate::tls::{client_config_relay_fallback, NodeKey, SERVER_NAME};

/// Which transport carries a relay session.
///
/// The path layer reports this so that a session over the fallback shows up as
/// a TCP relayed path instead of the ordinary one.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum RelayTransport {
    /// The primary transport: one datagram per message.
    #[default]
    Udp,
    /// The fallback: TLS 1.3 over TCP with one length prefixed message at a time.
    Tcp,
}

/// How many inbound frames the TCP reader may queue for the state machine.
///
/// The queue is drained by the same task that drives the handshake and the
/// keepalives, so it only has to absorb a short scheduling delay. When it is
/// full the reader drops the frame and keeps the stream in sync: a lost
/// message is exactly the loss QUIC already expects from a relay.
pub(crate) const TCP_INBOUND_QUEUE: usize = 64;

/// Upper bound on retained capacity for a client TCP batch write buffer.
///
/// One batch holds at most `MAX_BATCH_MESSAGES` messages or `MAX_BATCH_BYTES`
/// of payload plus one trailing message that crossed the threshold, and two
/// framing bytes per message.
pub(crate) const MAX_TCP_BATCH_BUFFER_CAP: usize =
    super::MAX_BATCH_BYTES + MAX_RELAY_TCP_MESSAGE + super::MAX_BATCH_MESSAGES * 2;

/// One TLS connection to a relay.
pub(crate) struct TcpLink {
    writer: WriteHalf<TlsStream<TcpStream>>,
    write_buf: Vec<u8>,
    inbound: mpsc::Receiver<RelayMessage>,
    reader: JoinHandle<()>,
}

/// The two halves of a TCP link, for the session loop.
pub(crate) struct TcpParts {
    pub(crate) writer: WriteHalf<TlsStream<TcpStream>>,
    pub(crate) inbound: mpsc::Receiver<RelayMessage>,
    pub(crate) reader: JoinHandle<()>,
}

impl TcpLink {
    /// Connects to one relay TCP address and performs the TLS handshake.
    ///
    /// The relay key is pinned: any other certificate aborts the handshake.
    /// No client certificate is presented, because the relay identifies the
    /// node from the AUTH message, not from TLS. A relay that does not
    /// negotiate the fallback ALPN does not speak its frames, so the
    /// connection is dropped before anything is sent.
    ///
    /// When an outbound proxy is configured the TCP connection to the relay is
    /// tunnelled through it; the TLS handshake is unchanged, so the proxy sees
    /// only ciphertext.
    pub(crate) async fn connect(
        relay_key: NodeKey,
        addr: SocketAddr,
        timeout: Duration,
        shutdown: watch::Receiver<bool>,
        proxy: Option<&ProxySettings>,
    ) -> io::Result<Self> {
        let stream = match proxy {
            Some(proxy) => {
                let target = TargetAddr::from_socket_addr(addr).map_err(io::Error::other)?;
                proxy
                    .connect(&target, timeout)
                    .await
                    .map_err(io::Error::other)?
            }
            None => within(timeout, crate::egress::connect_tcp(addr)).await?,
        };
        Self::from_stream(relay_key, stream, timeout, shutdown).await
    }

    /// Connects to the first reachable relay TCP address using Happy Eyeballs
    /// and performs the pinned TLS handshake, returning the link and the exact
    /// candidate address from `addrs` that answered.
    ///
    /// When the TCP connection succeeds but the TLS handshake fails, the exact
    /// winning candidate address is still returned in the error tuple so the
    /// caller can remove it and try any remaining candidates even if the peer
    /// closed immediately after accept.
    pub(crate) async fn connect_any(
        relay_key: NodeKey,
        addrs: &[SocketAddr],
        timeout: Duration,
        shutdown: watch::Receiver<bool>,
    ) -> Result<(Self, SocketAddr), (Option<SocketAddr>, io::Error)> {
        let (stream, peer) = within(
            timeout,
            crate::egress::connect_tcp_addrs_with_peer(addrs.iter().copied()),
        )
        .await
        .map_err(|error| (None, error))?;
        match Self::from_stream(relay_key, stream, timeout, shutdown).await {
            Ok(link) => Ok((link, peer)),
            Err(error) => Err((Some(peer), error)),
        }
    }

    async fn from_stream(
        relay_key: NodeKey,
        stream: TcpStream,
        timeout: Duration,
        shutdown: watch::Receiver<bool>,
    ) -> io::Result<Self> {
        let config = client_config_relay_fallback(relay_key).map_err(|error| {
            io::Error::other(format!("the relay TLS configuration is unusable: {error}"))
        })?;
        let connector = TlsConnector::from(Arc::new(config));
        let server_name = ServerName::try_from(SERVER_NAME)
            .map_err(|_| io::Error::other("the relay server name is not a valid TLS name"))?;
        let tls = within(timeout, connector.connect(server_name, stream)).await?;
        if tls.get_ref().1.alpn_protocol() != Some(latchet_proto::naming::RELAY_ALPN) {
            return Err(io::Error::other(
                "the relay did not negotiate the relay fallback protocol",
            ));
        }
        let (read_half, write_half) = tokio::io::split(tls);
        let (sender, inbound) = mpsc::channel(TCP_INBOUND_QUEUE);
        let reader = tokio::spawn(read_frames(read_half, sender, shutdown));
        Ok(Self {
            writer: write_half,
            write_buf: Vec::new(),
            inbound,
            reader,
        })
    }

    /// Sends one relay message inside the length prefix framing.
    pub(crate) async fn send(&mut self, message: &RelayMessage) -> io::Result<()> {
        send_frame(&mut self.writer, message).await
    }

    /// Sends one already encoded relay message inside the length prefix.
    ///
    /// The session loop carries the encoded bytes so the UDP path can hand them
    /// to the kernel as they are; the fallback adds the framing without decoding
    /// and re-encoding them.
    pub(crate) async fn send_encoded(&mut self, message: &[u8]) -> io::Result<()> {
        send_encoded_frame(&mut self.writer, message).await
    }

    /// Sends several already encoded relay messages inside length-prefixed
    /// framing in one write call using a reusable scratch buffer.
    pub(crate) async fn send_batch_encoded(&mut self, messages: &[Vec<u8>]) -> io::Result<()> {
        send_encoded_frames(&mut self.writer, messages, &mut self.write_buf).await
    }

    /// The next message from the relay, or None when the connection is gone.
    pub(crate) async fn recv(&mut self) -> Option<RelayMessage> {
        self.inbound.recv().await
    }

    /// Splits the link so the session loop can read and write independently.
    pub(crate) fn into_parts(self) -> TcpParts {
        TcpParts {
            writer: self.writer,
            inbound: self.inbound,
            reader: self.reader,
        }
    }
}

/// Writes one framed relay message.
pub(crate) async fn send_frame(
    writer: &mut WriteHalf<TlsStream<TcpStream>>,
    message: &RelayMessage,
) -> io::Result<()> {
    let bytes = message
        .encode()
        .map_err(|_| io::Error::other("the relay message does not encode"))?;
    send_encoded_frame(writer, &bytes).await
}

/// Appends one length-prefixed TCP relay frame into a caller-owned buffer.
pub(crate) fn append_tcp_frame(out: &mut Vec<u8>, message: &[u8]) -> io::Result<()> {
    if message.is_empty() || message.len() > MAX_RELAY_TCP_MESSAGE {
        return Err(io::Error::other(
            "the relay message does not fit one TCP frame",
        ));
    }
    out.extend_from_slice(&(message.len() as u16).to_be_bytes());
    out.extend_from_slice(message);
    Ok(())
}

/// Writes a batch of already encoded relay messages as coalesced TCP frames
/// using a caller-owned reusable buffer.
pub(crate) async fn send_encoded_frames<W: AsyncWrite + Unpin>(
    writer: &mut W,
    messages: &[Vec<u8>],
    buffer: &mut Vec<u8>,
) -> io::Result<()> {
    if messages.is_empty() {
        return Ok(());
    }
    buffer.clear();
    let total_bytes: usize = messages.iter().map(|message| 2 + message.len()).sum();
    buffer.reserve(total_bytes);
    for message in messages {
        if let Err(error) = append_tcp_frame(buffer, message) {
            buffer.clear();
            if buffer.capacity() > MAX_TCP_BATCH_BUFFER_CAP {
                buffer.shrink_to(MAX_TCP_BATCH_BUFFER_CAP);
            }
            return Err(error);
        }
    }
    let result = writer.write_all(buffer).await;
    buffer.clear();
    if buffer.capacity() > MAX_TCP_BATCH_BUFFER_CAP {
        buffer.shrink_to(MAX_TCP_BATCH_BUFFER_CAP);
    }
    result
}

/// Writes one already encoded relay message inside the length prefix framing.
pub(crate) async fn send_encoded_frame(
    writer: &mut WriteHalf<TlsStream<TcpStream>>,
    message: &[u8],
) -> io::Result<()> {
    let frame = encode_tcp_frame(message)
        .map_err(|_| io::Error::other("the relay message does not fit one TCP frame"))?;
    writer.write_all(&frame).await
}

/// Runs the TCP reader: framed messages in, decoded messages out.
///
/// A frame length outside 1..1400 or a frame that is not a relay message ends
/// the connection: the stream is no longer trustworthy at that point, and the
/// client reconnects instead of guessing where the next frame starts.
async fn read_frames(
    mut reader: ReadHalf<TlsStream<TcpStream>>,
    sender: mpsc::Sender<RelayMessage>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut framer = TcpFrameDecoder::new();
    let mut buffer = [0u8; MAX_RELAY_TCP_MESSAGE];
    loop {
        loop {
            match framer.next_message() {
                Ok(Some(bytes)) => match RelayMessage::decode(&bytes) {
                    Ok(message) => {
                        if sender.try_send(message).is_err() {
                            debug!("the relay TCP inbound queue is full");
                        }
                    }
                    Err(_) => {
                        debug!("the relay TCP frame is not a relay message");
                        return;
                    }
                },
                Ok(None) => break,
                Err(_) => {
                    debug!("the relay TCP frame length is out of range");
                    return;
                }
            }
        }
        let read = tokio::select! {
            _ = shutdown.changed() => return,
            _ = sender.closed() => return,
            read = reader.read(&mut buffer) => read,
        };
        match read {
            Ok(0) => return,
            Ok(count) => {
                if framer.push(&buffer[..count]).is_err() {
                    debug!("the relay TCP frame buffer limit was exceeded");
                    return;
                }
            }
            Err(_) => return,
        }
    }
}

/// A relay transport, ready to carry relay messages.
pub(crate) enum Link {
    /// The shared UDP socket and the relay address it reaches.
    Udp {
        socket: Arc<UdpSocket>,
        addr: SocketAddr,
    },
    /// A TLS connection to the relay.
    Tcp(TcpLink),
}

impl Link {
    /// A UDP link to one relay address.
    pub(crate) fn udp(socket: Arc<UdpSocket>, addr: SocketAddr) -> Self {
        Self::Udp { socket, addr }
    }

    /// Which transport this link uses.
    pub(crate) fn transport(&self) -> RelayTransport {
        match self {
            Self::Udp { .. } => RelayTransport::Udp,
            Self::Tcp(_) => RelayTransport::Tcp,
        }
    }

    /// Sends one relay message.
    pub(crate) async fn send(&mut self, message: &RelayMessage) -> io::Result<()> {
        match self {
            Self::Udp { socket, addr } => {
                let bytes = message
                    .encode()
                    .map_err(|_| io::Error::other("the relay message does not encode"))?;
                socket.send_to(&bytes, *addr).await.map(|_| ())
            }
            Self::Tcp(link) => link.send(message).await,
        }
    }

    /// Sends one already encoded relay message.
    pub(crate) async fn send_encoded(&mut self, message: &[u8]) -> io::Result<()> {
        match self {
            Self::Udp { socket, addr } => socket.send_to(message, *addr).await.map(|_| ()),
            Self::Tcp(link) => link.send_encoded(message).await,
        }
    }

    /// Sends several already encoded relay messages with as few syscalls as
    /// the kernel allows.
    ///
    /// Every message still goes to the relay as its own SEND datagram, so the
    /// protocol is unchanged; one `sendmmsg` replaces one syscall per message
    /// when the transport is UDP and the kernel supports batching. A partial or
    /// failed batch falls back to one send per remaining message, which is the
    /// behaviour every platform had before.
    pub(crate) async fn send_batch_encoded(&mut self, messages: &[Vec<u8>]) -> io::Result<()> {
        if messages.is_empty() {
            return Ok(());
        }
        match self {
            Self::Udp { socket, addr } => {
                let datagrams: Vec<(&[u8], SocketAddr)> = messages
                    .iter()
                    .map(|message| (message.as_slice(), *addr))
                    .collect();
                let fd = latchet_sys::socket_of(socket.as_ref());
                let mut sent = 0usize;
                loop {
                    let rest = &datagrams[sent..];
                    if rest.is_empty() {
                        return Ok(());
                    }
                    match latchet_sys::send_batch(fd, rest) {
                        Ok(0) => break,
                        Ok(count) => sent += count,
                        Err(_) => break,
                    }
                }
                // Whatever the batch syscall did not take goes out one message at a
                // time; ordering holds because the tail is sent after the part that
                // already left.
                for (payload, address) in &datagrams[sent..] {
                    socket.send_to(payload, *address).await?;
                }
                Ok(())
            }
            Self::Tcp(link) => link.send_batch_encoded(messages).await,
        }
    }
}

/// Runs a future with a deadline, reporting a plain timeout error.
async fn within<T, F>(duration: Duration, future: F) -> io::Result<T>
where
    F: Future<Output = io::Result<T>>,
{
    match tokio::time::timeout(duration, future).await {
        Ok(result) => result,
        Err(_) => Err(io::Error::new(
            io::ErrorKind::TimedOut,
            "the relay did not answer in time",
        )),
    }
}
