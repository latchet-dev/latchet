//! Device free tests: IP packets go in and come out, no TUN device involved.
//!
//! A second smoltcp interface plays the local application: it dials the
//! overlay, writes and reads real TCP segments, and sends UDP datagrams. The
//! packets travel between the two stacks through in-memory queues that
//! implement the same packet interface a TUN device implements.

use std::io;
use std::net::Ipv4Addr;
use std::pin::Pin;
use std::task::{Context, Poll};
use std::time::{Duration, Instant};

use smoltcp::iface::{Config as IfaceConfig, Interface, SocketHandle, SocketSet, SocketStorage};
use smoltcp::phy::{ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::{tcp, udp};
use smoltcp::time::Instant as SmolInstant;
use smoltcp::wire::{
    HardwareAddress, Icmpv4Packet, Icmpv4Repr, IpAddress, IpCidr, IpListenEndpoint, IpProtocol,
    Ipv4Packet, Ipv4Repr,
};
use tokio::io::{AsyncRead, AsyncReadExt, AsyncWriteExt, ReadBuf};
use tokio::sync::mpsc;

use latchet_tun::{Config, Event, IpPacketIo, Stack};

const LOCAL_APP: Ipv4Addr = Ipv4Addr::new(10, 233, 0, 1);
const OVERLAY: Ipv4Addr = Ipv4Addr::new(10, 233, 0, 0);
const PREFIX_LEN: u8 = 24;
const REMOTE_IP: Ipv4Addr = Ipv4Addr::new(10, 233, 0, 5);
const TEST_TIMEOUT: Duration = Duration::from_secs(10);

/// The stack side of a packet interface: reads packets the peer sent, writes
/// packets the peer should receive.
struct StackSideIo {
    inbound: mpsc::UnboundedReceiver<Vec<u8>>,
    outbound: mpsc::UnboundedSender<Vec<u8>>,
}

impl AsyncRead for StackSideIo {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<io::Result<()>> {
        match self.inbound.poll_recv(cx) {
            Poll::Ready(Some(packet)) => {
                if buf.remaining() < packet.len() {
                    return Poll::Ready(Err(io::Error::new(
                        io::ErrorKind::InvalidData,
                        "packet does not fit the read buffer",
                    )));
                }
                buf.put_slice(&packet);
                Poll::Ready(Ok(()))
            }
            Poll::Ready(None) => Poll::Ready(Ok(())),
            Poll::Pending => Poll::Pending,
        }
    }
}

impl tokio::io::AsyncWrite for StackSideIo {
    fn poll_write(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<io::Result<usize>> {
        match self.outbound.send(buf.to_vec()) {
            Ok(()) => Poll::Ready(Ok(buf.len())),
            Err(_) => Poll::Ready(Err(io::Error::new(
                io::ErrorKind::BrokenPipe,
                "peer side is gone",
            ))),
        }
    }

    fn poll_flush(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(self: Pin<&mut Self>, _cx: &mut Context<'_>) -> Poll<io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl IpPacketIo for StackSideIo {}

/// One end of a packet interface pair.
fn stack_io_pair() -> (StackSideIo, PeerDevice) {
    let (to_stack_tx, to_stack_rx) = mpsc::unbounded_channel();
    let (from_stack_tx, from_stack_rx) = mpsc::unbounded_channel();
    let io = StackSideIo {
        inbound: to_stack_rx,
        outbound: from_stack_tx,
    };
    let device = PeerDevice {
        inbound: from_stack_rx,
        outbound: to_stack_tx,
        current: None,
        tx_buf: Vec::new(),
    };
    (io, device)
}

/// The peer side of the packet interface, used as the smoltcp device of the
/// simulated local application.
struct PeerDevice {
    inbound: mpsc::UnboundedReceiver<Vec<u8>>,
    outbound: mpsc::UnboundedSender<Vec<u8>>,
    current: Option<Vec<u8>>,
    tx_buf: Vec<u8>,
}

impl Device for PeerDevice {
    type RxToken<'a>
        = PeerRx<'a>
    where
        Self: 'a;
    type TxToken<'a>
        = PeerTx<'a>
    where
        Self: 'a;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        self.current = None;
        self.current = self.inbound.try_recv().ok();
        let Self {
            current,
            outbound,
            tx_buf,
            ..
        } = self;
        let data = current.as_deref()?;
        Some((PeerRx { data }, PeerTx { outbound, tx_buf }))
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        let Self {
            outbound, tx_buf, ..
        } = self;
        Some(PeerTx { outbound, tx_buf })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        peer_capabilities()
    }
}

struct PeerRx<'a> {
    data: &'a [u8],
}

impl RxToken for PeerRx<'_> {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(self.data)
    }
}

struct PeerTx<'a> {
    outbound: &'a mut mpsc::UnboundedSender<Vec<u8>>,
    tx_buf: &'a mut Vec<u8>,
}

impl TxToken for PeerTx<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        if self.tx_buf.len() < len {
            self.tx_buf.resize(len, 0);
        }
        let result = f(&mut self.tx_buf[..len]);
        let _ = self.outbound.send(self.tx_buf[..len].to_vec());
        result
    }
}

fn peer_capabilities() -> DeviceCapabilities {
    let mut capabilities = DeviceCapabilities::default();
    capabilities.medium = Medium::Ip;
    capabilities.max_transmission_unit = 1500;
    capabilities
}

struct ProbeDevice;

impl Device for ProbeDevice {
    type RxToken<'a>
        = PeerRx<'static>
    where
        Self: 'a;
    type TxToken<'a>
        = PeerTxStatic
    where
        Self: 'a;

    fn receive(
        &mut self,
        _timestamp: SmolInstant,
    ) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        None
    }

    fn transmit(&mut self, _timestamp: SmolInstant) -> Option<Self::TxToken<'_>> {
        Some(PeerTxStatic)
    }

    fn capabilities(&self) -> DeviceCapabilities {
        peer_capabilities()
    }
}

struct PeerTxStatic;

impl TxToken for PeerTxStatic {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buffer = vec![0u8; len];
        f(&mut buffer)
    }
}

/// A simulated local application: one smoltcp interface talking to the stack.
struct Peer {
    iface: Interface,
    sockets: SocketSet<'static>,
    device: PeerDevice,
    tcp: SocketHandle,
    udp: SocketHandle,
    udp_alt: SocketHandle,
    started: Instant,
}

impl Peer {
    fn new(device: PeerDevice) -> Self {
        let mut config = IfaceConfig::new(HardwareAddress::Ip);
        config.random_seed = 0x1122_3344;
        let mut probe = ProbeDevice;
        let mut iface = Interface::new(config, &mut probe, SmolInstant::from_millis(0));
        iface.update_ip_addrs(|addrs| {
            addrs
                .push(IpCidr::new(IpAddress::Ipv4(LOCAL_APP), PREFIX_LEN))
                .expect("address table");
        });
        let storage: Vec<SocketStorage<'static>> = std::iter::repeat_with(|| SocketStorage::EMPTY)
            .take(8)
            .collect();
        let mut sockets = SocketSet::new(storage);
        let tcp = sockets.add(tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; 16 * 1024]),
            tcp::SocketBuffer::new(vec![0u8; 16 * 1024]),
        ));
        let mut udp_socket = udp::Socket::new(
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0u8; 4096]),
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0u8; 4096]),
        );
        udp_socket
            .bind(IpListenEndpoint {
                addr: Some(IpAddress::Ipv4(LOCAL_APP)),
                port: 5000,
            })
            .expect("bind");
        let udp = sockets.add(udp_socket);
        let mut udp_alt_socket = udp::Socket::new(
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0u8; 4096]),
            udp::PacketBuffer::new(vec![udp::PacketMetadata::EMPTY; 4], vec![0u8; 4096]),
        );
        udp_alt_socket
            .bind(IpListenEndpoint {
                addr: Some(IpAddress::Ipv4(LOCAL_APP)),
                port: 5001,
            })
            .expect("bind");
        let udp_alt = sockets.add(udp_alt_socket);
        Self {
            iface,
            sockets,
            device,
            tcp,
            udp,
            udp_alt,
            started: Instant::now(),
        }
    }

    fn now_ms(&self) -> u64 {
        self.started.elapsed().as_millis() as u64
    }

    fn poll(&mut self) {
        let now = SmolInstant::from_millis(self.now_ms() as i64);
        self.iface.poll(now, &mut self.device, &mut self.sockets);
    }

    fn dial(&mut self, remote: (Ipv4Addr, u16), local_port: u16) {
        let context = self.iface.context();
        let socket = self.sockets.get_mut::<tcp::Socket>(self.tcp);
        socket
            .connect(context, (IpAddress::Ipv4(remote.0), remote.1), local_port)
            .expect("connect");
        self.poll();
    }

    fn tcp_state(&mut self) -> tcp::State {
        self.sockets.get_mut::<tcp::Socket>(self.tcp).state()
    }

    fn tcp_send(&mut self, data: &[u8]) {
        self.sockets
            .get_mut::<tcp::Socket>(self.tcp)
            .send_slice(data)
            .expect("peer send");
    }

    fn tcp_recv(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        let mut buffer = [0u8; 256];
        let socket = self.sockets.get_mut::<tcp::Socket>(self.tcp);
        while let Ok(n) = socket.recv_slice(&mut buffer) {
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buffer[..n]);
        }
        out
    }

    fn udp_send(&mut self, data: &[u8], remote: (Ipv4Addr, u16)) {
        self.sockets
            .get_mut::<udp::Socket>(self.udp)
            .send_slice(data, (IpAddress::Ipv4(remote.0), remote.1))
            .expect("udp send");
    }

    fn udp_recv(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        let mut buffer = [0u8; 256];
        let socket = self.sockets.get_mut::<udp::Socket>(self.udp);
        while let Ok((n, _meta)) = socket.recv_slice(&mut buffer) {
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buffer[..n]);
        }
        out
    }

    fn udp_alt_send(&mut self, data: &[u8], remote: (Ipv4Addr, u16)) {
        self.sockets
            .get_mut::<udp::Socket>(self.udp_alt)
            .send_slice(data, (IpAddress::Ipv4(remote.0), remote.1))
            .expect("udp alt send");
    }

    fn udp_alt_recv(&mut self) -> Vec<u8> {
        let mut out = Vec::new();
        let mut buffer = [0u8; 256];
        let socket = self.sockets.get_mut::<udp::Socket>(self.udp_alt);
        while let Ok((n, _meta)) = socket.recv_slice(&mut buffer) {
            if n == 0 {
                break;
            }
            out.extend_from_slice(&buffer[..n]);
        }
        out
    }
}

fn start_stack(io: StackSideIo) -> mpsc::Receiver<Event> {
    let (events_tx, events_rx) = mpsc::channel(16);
    let stack = Stack::new(Config::new(OVERLAY, PREFIX_LEN)).expect("stack");
    tokio::spawn(async move {
        if let Err(error) = latchet_tun::run(stack, io, events_tx).await {
            panic!("stack run failed: {error}");
        }
    });
    events_rx
}

#[tokio::test]
async fn tcp_roundtrip_without_tun_device() {
    let (io, device) = stack_io_pair();
    let mut events = start_stack(io);
    let mut peer = Peer::new(device);
    peer.dial((REMOTE_IP, 8000), 40_000);

    let mut flow = None;
    let deadline = Instant::now() + TEST_TIMEOUT;
    while Instant::now() < deadline {
        peer.poll();
        while let Ok(event) = events.try_recv() {
            if let Event::Tcp(candidate) = event {
                flow = Some(candidate);
            }
        }
        if flow.is_some() && peer.tcp_state() == tcp::State::Established {
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let mut flow = flow.expect("stack produced no TCP flow");

    // Application to peer: bytes written to the flow arrive as TCP segments.
    flow.write_all(b"hello").await.expect("write");
    let mut received_by_peer = Vec::new();
    let deadline = Instant::now() + TEST_TIMEOUT;
    while Instant::now() < deadline {
        peer.poll();
        received_by_peer.extend_from_slice(&peer.tcp_recv());
        if received_by_peer.len() >= 5 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert_eq!(received_by_peer, b"hello");

    // Peer to application: TCP segments arriving from the peer reach the flow.
    peer.tcp_send(b"world");
    let mut received_by_flow = Vec::new();
    let deadline = Instant::now() + TEST_TIMEOUT;
    while Instant::now() < deadline {
        peer.poll();
        let mut buffer = [0u8; 64];
        if let Ok(Ok(n)) =
            tokio::time::timeout(Duration::from_millis(2), flow.read(&mut buffer)).await
        {
            if n > 0 {
                received_by_flow.extend_from_slice(&buffer[..n]);
            }
        }
        if received_by_flow.len() >= 5 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert_eq!(received_by_flow, b"world");

    assert_eq!(flow.remote_addr(), (REMOTE_IP, 8000).into());
    assert_eq!(flow.local_addr().ip(), LOCAL_APP);
}

#[tokio::test]
async fn udp_roundtrip_without_tun_device() {
    let (io, device) = stack_io_pair();
    let mut events = start_stack(io);
    let mut peer = Peer::new(device);

    peer.udp_send(b"ping", (REMOTE_IP, 9000));

    let mut flow = None;
    let deadline = Instant::now() + TEST_TIMEOUT;
    while Instant::now() < deadline {
        peer.poll();
        while let Ok(event) = events.try_recv() {
            if let Event::Udp(candidate) = event {
                flow = Some(candidate);
            }
        }
        if flow.is_some() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let mut flow = flow.expect("stack produced no UDP flow");
    assert_eq!(flow.local_addr(), (LOCAL_APP, 5000).into());
    assert_eq!(flow.remote_addr(), (REMOTE_IP, 9000).into());

    let payload = tokio::time::timeout(TEST_TIMEOUT, flow.recv())
        .await
        .expect("datagram from the application")
        .expect("flow is still open");
    assert_eq!(payload, b"ping");

    flow.send(b"pong".to_vec()).await.expect("reply");

    let mut received = Vec::new();
    let deadline = Instant::now() + TEST_TIMEOUT;
    while Instant::now() < deadline {
        peer.poll();
        received.extend_from_slice(&peer.udp_recv());
        if !received.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert_eq!(received, b"pong");
}

#[tokio::test]
async fn icmp_echo_is_answered_locally() {
    let mut stack = Stack::new(Config::new(OVERLAY, PREFIX_LEN)).expect("stack");
    let request = echo_request(b"probe payload");
    let mut outbound = Vec::new();
    stack.ingest(&request, 0);
    stack.poll(0, &mut |packet| outbound.push(packet.to_vec()));
    assert_eq!(outbound.len(), 1, "expected one echo reply");

    let packet = Ipv4Packet::new_checked(&outbound[0][..]).expect("ipv4");
    assert_eq!(packet.src_addr(), REMOTE_IP);
    assert_eq!(packet.dst_addr(), LOCAL_APP);
    let icmp = Icmpv4Packet::new_checked(packet.payload()).expect("icmp");
    let repr = Icmpv4Repr::parse(&icmp, &ChecksumCapabilities::default()).expect("icmp repr");
    match repr {
        Icmpv4Repr::EchoReply { data, .. } => assert_eq!(data, b"probe payload"),
        other => panic!("expected echo reply, got {other:?}"),
    }
}

#[tokio::test]
async fn malformed_and_foreign_packets_are_dropped() {
    let mut stack = Stack::new(Config::new(OVERLAY, PREFIX_LEN)).expect("stack");
    let mut outbound = Vec::new();
    stack.ingest(&[], 0);
    stack.ingest(&[0x45; 10], 0);
    stack.ingest(&[0xff; 4096], 0);
    let mut foreign = echo_request(b"x");
    foreign[20..24].copy_from_slice(&[192, 168, 1, 1]);
    stack.ingest(&foreign, 0);
    stack.poll(0, &mut |packet| outbound.push(packet.to_vec()));
    assert!(outbound.is_empty(), "unexpected outbound packets");
}

/// Two local application endpoints talking to the same overlay endpoint are
/// two flows, and a reply to one never reaches the other.
#[tokio::test]
async fn udp_flows_are_separate_per_application_endpoint() {
    let (io, device) = stack_io_pair();
    let mut events = start_stack(io);
    let mut peer = Peer::new(device);

    peer.udp_send(b"one", (REMOTE_IP, 9000));
    peer.udp_alt_send(b"two", (REMOTE_IP, 9000));

    let mut flows = std::collections::HashMap::new();
    let deadline = Instant::now() + TEST_TIMEOUT;
    while Instant::now() < deadline && flows.len() < 2 {
        peer.poll();
        while let Ok(event) = events.try_recv() {
            if let Event::Udp(flow) = event {
                flows.insert(flow.local_addr().port(), flow);
            }
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert_eq!(flows.len(), 2, "expected one flow per local endpoint");

    let mut first = flows.remove(&5000).expect("flow for port 5000");
    let mut second = flows.remove(&5001).expect("flow for port 5001");
    assert_eq!(first.remote_addr(), (REMOTE_IP, 9000).into());
    assert_eq!(second.remote_addr(), (REMOTE_IP, 9000).into());

    let payload = tokio::time::timeout(TEST_TIMEOUT, first.recv())
        .await
        .expect("first datagram")
        .expect("first flow is open");
    assert_eq!(payload, b"one");
    let payload = tokio::time::timeout(TEST_TIMEOUT, second.recv())
        .await
        .expect("second datagram")
        .expect("second flow is open");
    assert_eq!(payload, b"two");

    first.send(b"reply-one".to_vec()).await.expect("reply");
    second.send(b"reply-two".to_vec()).await.expect("reply");
    let mut first_received = Vec::new();
    let mut second_received = Vec::new();
    let deadline = Instant::now() + TEST_TIMEOUT;
    while Instant::now() < deadline {
        peer.poll();
        first_received.extend_from_slice(&peer.udp_recv());
        second_received.extend_from_slice(&peer.udp_alt_recv());
        if !first_received.is_empty() && !second_received.is_empty() {
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert_eq!(first_received, b"reply-one");
    assert_eq!(second_received, b"reply-two");
}

/// A UDP reply written to `UdpFlow::send` wakes `run()` and leaves promptly
/// without waiting for another inbound packet or the one-second housekeeping
/// tick.
#[tokio::test]
async fn udp_reply_leaves_promptly_without_other_traffic() {
    let (to_stack_tx, to_stack_rx) = mpsc::unbounded_channel();
    let (from_stack_tx, mut from_stack_rx) = mpsc::unbounded_channel();
    let io = StackSideIo {
        inbound: to_stack_rx,
        outbound: from_stack_tx,
    };
    let mut events = start_stack(io);

    // Send one inbound UDP datagram to open the flow, then stop all inbound
    // traffic so only `UdpFlow::send` can wake the packet loop.
    to_stack_tx
        .send(udp_packet(LOCAL_APP, 5000, REMOTE_IP, 9000, b"ping"))
        .expect("send inbound datagram");

    let mut flow = match tokio::time::timeout(TEST_TIMEOUT, events.recv())
        .await
        .expect("event timeout")
        .expect("event channel open")
    {
        Event::Udp(flow) => flow,
        other => panic!("expected UDP flow event, got {other:?}"),
    };
    let payload = tokio::time::timeout(TEST_TIMEOUT, flow.recv())
        .await
        .expect("datagram timeout")
        .expect("flow open");
    assert_eq!(payload, b"ping");

    // Wait briefly so the packet loop is parked in `select!`, then send two
    // replies without any other traffic. Even if the first reply lands right
    // before a housekeeping tick, the second starts right after it and would
    // wait nearly a full second if `UdpFlow::send` did not wake `run()`.
    tokio::time::sleep(Duration::from_millis(20)).await;
    for expected in [b"pong-1".as_slice(), b"pong-2".as_slice()] {
        flow.send(expected.to_vec()).await.expect("send reply");
        let reply = tokio::time::timeout(Duration::from_millis(250), from_stack_rx.recv())
            .await
            .expect("UDP reply waited for housekeeping instead of waking run()")
            .expect("outbound channel open");
        let ip = Ipv4Packet::new_checked(&reply).expect("ipv4");
        assert_eq!(ip.src_addr(), REMOTE_IP);
        assert_eq!(ip.dst_addr(), LOCAL_APP);
        assert_eq!(ip.next_header(), IpProtocol::Udp);
        let udp = smoltcp::wire::UdpPacket::new_checked(ip.payload()).expect("udp");
        assert_eq!(udp.src_port(), 9000);
        assert_eq!(udp.dst_port(), 5000);
        assert_eq!(udp.payload(), expected);
    }

    drop(to_stack_tx);
}

/// A daemon that cannot open the network stream for a flow aborts it, and the
/// local application sees a reset instead of a clean end of stream.
#[tokio::test]
async fn aborting_a_tcp_flow_resets_the_connection() {
    let (io, device) = stack_io_pair();
    let mut events = start_stack(io);
    let mut peer = Peer::new(device);
    peer.dial((REMOTE_IP, 8000), 40_000);

    let mut flow = None;
    let deadline = Instant::now() + TEST_TIMEOUT;
    while Instant::now() < deadline {
        peer.poll();
        while let Ok(event) = events.try_recv() {
            if let Event::Tcp(candidate) = event {
                flow = Some(candidate);
            }
        }
        if flow.is_some() && peer.tcp_state() == tcp::State::Established {
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    let flow = flow.expect("stack produced no TCP flow");
    flow.abort();

    let deadline = Instant::now() + TEST_TIMEOUT;
    while Instant::now() < deadline {
        peer.poll();
        if peer.tcp_state() == tcp::State::Closed {
            break;
        }
        tokio::time::sleep(Duration::from_millis(1)).await;
    }
    assert_eq!(
        peer.tcp_state(),
        tcp::State::Closed,
        "an aborted flow must reset the connection"
    );
}

/// An idle UDP flow is dropped and the daemon's receive side ends.
#[tokio::test]
async fn an_idle_udp_flow_expires() {
    let mut config = Config::new(OVERLAY, PREFIX_LEN);
    config.udp_idle_timeout_ms = 100;
    let mut stack = Stack::new(config).expect("stack");
    let packet = udp_packet(LOCAL_APP, 5000, REMOTE_IP, 9000, b"hello");
    stack.ingest(&packet, 0);
    stack.poll(0, &mut |_packet| {});
    let mut flow = stack.take_udp_flow().expect("no UDP flow");
    assert_eq!(flow.try_recv(), Some(b"hello".to_vec()));

    // The idle timeout is checked by the housekeeping pass.
    stack.poll(2_000, &mut |_packet| {});
    assert!(
        tokio::time::timeout(TEST_TIMEOUT, flow.recv())
            .await
            .expect("recv must not hang after the flow expired")
            .is_none(),
        "the stack must close an idle flow"
    );
}

fn udp_packet(
    src: Ipv4Addr,
    src_port: u16,
    dst: Ipv4Addr,
    dst_port: u16,
    payload: &[u8],
) -> Vec<u8> {
    let header_len = 8 + payload.len();
    let ipv4 = Ipv4Repr {
        src_addr: src,
        dst_addr: dst,
        next_header: IpProtocol::Udp,
        payload_len: header_len,
        hop_limit: 64,
    };
    let mut packet = vec![0u8; ipv4.buffer_len() + header_len];
    let checksums = ChecksumCapabilities::default();
    {
        let mut ipv4_packet = Ipv4Packet::new_unchecked(&mut packet[..]);
        ipv4.emit(&mut ipv4_packet, &checksums);
        let mut udp = smoltcp::wire::UdpPacket::new_unchecked(ipv4_packet.payload_mut());
        udp.set_src_port(src_port);
        udp.set_dst_port(dst_port);
        udp.set_len(header_len as u16);
        udp.payload_mut().copy_from_slice(payload);
        udp.fill_checksum(&IpAddress::Ipv4(src), &IpAddress::Ipv4(dst));
    }
    packet
}
fn echo_request(payload: &[u8]) -> Vec<u8> {
    let icmp = Icmpv4Repr::EchoRequest {
        ident: 7,
        seq_no: 1,
        data: payload,
    };
    let ipv4 = Ipv4Repr {
        src_addr: LOCAL_APP,
        dst_addr: REMOTE_IP,
        next_header: IpProtocol::Icmp,
        payload_len: icmp.buffer_len(),
        hop_limit: 64,
    };
    let mut packet = vec![0u8; ipv4.buffer_len() + icmp.buffer_len()];
    let checksums = ChecksumCapabilities::default();
    {
        let mut ipv4_packet = Ipv4Packet::new_unchecked(&mut packet[..]);
        ipv4.emit(&mut ipv4_packet, &checksums);
        let mut icmp_packet = Icmpv4Packet::new_unchecked(ipv4_packet.payload_mut());
        icmp.emit(&mut icmp_packet, &checksums);
    }
    packet
}
