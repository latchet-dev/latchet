use super::*;
use std::sync::Mutex;

use tokio::sync::mpsc;

const NIC: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 7);
const APP_PORT: u16 = 41000;
const REMOTE: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 5);
const REMOTE_PORT: u16 = 5432;

fn app() -> SocketAddr {
    SocketAddr::from((NIC, APP_PORT))
}

fn remote() -> SocketAddr {
    SocketAddr::from((REMOTE, REMOTE_PORT))
}

#[derive(Default)]
struct MockHost {
    ping_ok: bool,
    routed_ping_ok: bool,
    routed_ping_reply: Option<Vec<u8>>,
    routed_ping_calls: Arc<std::sync::atomic::AtomicUsize>,
    routed_path: Option<RoutedIcmpPath>,
    exit_ping_ok: bool,
    routed_probe_hops: Vec<Ipv4Addr>,
    routed_probe_ttls: Arc<Mutex<Vec<u8>>>,
    route: Option<PeerRoute>,
    udp_to_network: Arc<Mutex<Option<mpsc::Receiver<Vec<u8>>>>>,
    udp_from_network: Arc<Mutex<Option<mpsc::Sender<Vec<u8>>>>>,
}

impl MockHost {
    fn take_to_network(&self) -> mpsc::Receiver<Vec<u8>> {
        self.udp_to_network
            .lock()
            .expect("lock")
            .take()
            .expect("no UDP association")
    }

    fn reply_sender(&self) -> mpsc::Sender<Vec<u8>> {
        self.udp_from_network
            .lock()
            .expect("lock")
            .clone()
            .expect("no UDP association")
    }
}

impl RewriteHost for MockHost {
    fn resolve(&self, address: IpAddr, _port: u16, _proto: Proto) -> Option<RewriteTarget> {
        Some(RewriteTarget::Address(address))
    }

    fn ping(&self, _address: IpAddr) -> Option<PeerFuture<()>> {
        self.ping_ok
            .then(|| Box::pin(async { Ok(()) }) as PeerFuture<()>)
    }

    fn ping_routed(
        &self,
        _destination: Ipv4Addr,
        _id: u16,
        _seq: u16,
        payload: Vec<u8>,
    ) -> Option<PeerFuture<Vec<u8>>> {
        if !self.routed_ping_ok {
            return None;
        }
        self.routed_ping_calls
            .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
        let reply = self.routed_ping_reply.clone().unwrap_or(payload);
        Some(Box::pin(async move { Ok(reply) }))
    }

    fn routed_icmp_path(&self, _destination: Ipv4Addr) -> Option<RoutedIcmpPath> {
        self.routed_path.clone()
    }

    fn ping_exit(&self, _destination: Ipv4Addr) -> Option<PeerFuture<()>> {
        self.exit_ping_ok
            .then(|| Box::pin(async { Ok(()) }) as PeerFuture<()>)
    }

    fn probe_routed(
        &self,
        _destination: Ipv4Addr,
        _id: u16,
        _seq: u16,
        ttl: u8,
        payload: Vec<u8>,
    ) -> Option<PeerFuture<RoutedProbeReply>> {
        self.routed_probe_ttls.lock().expect("lock").push(ttl);
        let idx = usize::from(ttl.saturating_sub(1));
        if let Some(&hop) = self.routed_probe_hops.get(idx) {
            return Some(Box::pin(async move {
                Ok(RoutedProbeReply::TimeExceeded { hop })
            }));
        }
        Some(Box::pin(async move {
            Ok(RoutedProbeReply::Reached { payload })
        }))
    }

    fn peer_route(&self, _address: IpAddr) -> Option<PeerRoute> {
        self.route.clone()
    }

    fn dial_tcp(&self, _target: RewriteTarget, _port: u16) -> PeerFuture<Box<dyn PeerStream>> {
        Box::pin(async {
            let (stream, _peer) = tokio::io::duplex(1024);
            Ok(Box::new(stream) as Box<dyn PeerStream>)
        })
    }

    fn open_udp(&self, _target: RewriteTarget, _port: u16) -> PeerFuture<UdpAssociation> {
        let (to_network, from_app) = mpsc::channel(FLOW_QUEUE);
        let (from_network, from_network_rx) = mpsc::channel(FLOW_QUEUE);
        *self.udp_to_network.lock().expect("lock") = Some(from_app);
        *self.udp_from_network.lock().expect("lock") = Some(from_network);
        Box::pin(async move {
            Ok(UdpAssociation {
                to_network,
                from_network: from_network_rx,
            })
        })
    }
}

fn engine(host: Arc<MockHost>, mut config: RewriteConfig) -> RewriteTerminator {
    // The unit tests run on a host where the overlay address is not
    // assigned, so the local listeners bind loopback; every packet written
    // back to the device still carries the NIC address.
    config.listen_address = Ipv4Addr::LOCALHOST;
    RewriteTerminator::new(config, host, tokio::runtime::Handle::current()).expect("rewrite config")
}

fn default_engine(host: Arc<MockHost>) -> RewriteTerminator {
    engine(host, RewriteConfig::new(NIC))
}

fn ipv4_tcp(
    from: SocketAddr,
    to: SocketAddr,
    flags: u8,
    seq: u32,
    ack: u32,
    payload: &[u8],
) -> Vec<u8> {
    let (IpAddr::V4(from_ip), IpAddr::V4(to_ip)) = (from.ip(), to.ip()) else {
        panic!("IPv4");
    };
    let total_len = IPV4_HEADER_LEN + TCP_HEADER_LEN + payload.len();
    let mut packet = vec![0u8; total_len];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    packet[8] = 64;
    packet[9] = IPPROTO_TCP;
    packet[12..16].copy_from_slice(&from_ip.octets());
    packet[16..20].copy_from_slice(&to_ip.octets());
    let segment = &mut packet[IPV4_HEADER_LEN..];
    segment[0..2].copy_from_slice(&from.port().to_be_bytes());
    segment[2..4].copy_from_slice(&to.port().to_be_bytes());
    segment[4..8].copy_from_slice(&seq.to_be_bytes());
    segment[8..12].copy_from_slice(&ack.to_be_bytes());
    segment[12] = 0x50;
    segment[13] = flags;
    segment[14..16].copy_from_slice(&65535u16.to_be_bytes());
    segment[TCP_HEADER_LEN..].copy_from_slice(payload);
    let checksum = transport_checksum(IPPROTO_TCP, from_ip, to_ip, &packet[IPV4_HEADER_LEN..]);
    packet[IPV4_HEADER_LEN + 16..IPV4_HEADER_LEN + 18].copy_from_slice(&checksum.to_be_bytes());
    let header = header_checksum(&packet[..IPV4_HEADER_LEN]);
    packet[10..12].copy_from_slice(&header.to_be_bytes());
    packet
}

fn ipv4_udp(from: SocketAddr, to: SocketAddr, payload: &[u8]) -> Vec<u8> {
    build_udp_packet(from, to, payload).expect("build UDP")
}

fn ipv4_echo(from: Ipv4Addr, to: Ipv4Addr, id: u16, sequence: u16, payload: &[u8]) -> Vec<u8> {
    let total_len = IPV4_HEADER_LEN + ICMP_HEADER_LEN + payload.len();
    let mut packet = vec![0u8; total_len];
    packet[0] = 0x45;
    packet[2..4].copy_from_slice(&(total_len as u16).to_be_bytes());
    packet[8] = 64;
    packet[9] = IPPROTO_ICMP;
    packet[12..16].copy_from_slice(&from.octets());
    packet[16..20].copy_from_slice(&to.octets());
    let icmp = &mut packet[IPV4_HEADER_LEN..];
    icmp[0] = 8;
    icmp[4..6].copy_from_slice(&id.to_be_bytes());
    icmp[6..8].copy_from_slice(&sequence.to_be_bytes());
    icmp[ICMP_HEADER_LEN..].copy_from_slice(payload);
    let value = checksum(icmp);
    icmp[2..4].copy_from_slice(&value.to_be_bytes());
    let header = header_checksum(&packet[..IPV4_HEADER_LEN]);
    packet[10..12].copy_from_slice(&header.to_be_bytes());
    packet
}

fn parse(packet: &[u8]) -> (Ipv4Header, Vec<u8>) {
    let header = Ipv4Header::parse(packet).expect("IPv4 header");
    let payload = packet[IPV4_HEADER_LEN..usize::from(header.total_len)].to_vec();
    (header, payload)
}

fn collect(engine: &mut RewriteTerminator, now_ms: u64) -> Vec<Vec<u8>> {
    let mut packets = Vec::new();
    engine.poll(now_ms, &mut |packet| packets.push(packet.to_vec()));
    packets
}

fn assert_valid_tcp(packet: &[u8]) {
    assert_eq!(checksum(&packet[..IPV4_HEADER_LEN]), 0, "IPv4 checksum");
    let (header, payload) = parse(packet);
    let mut pseudo = Vec::new();
    pseudo.extend_from_slice(&header.source.octets());
    pseudo.extend_from_slice(&header.destination.octets());
    pseudo.push(0);
    pseudo.push(IPPROTO_TCP);
    pseudo.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(&payload);
    assert_eq!(checksum(&pseudo), 0, "TCP checksum");
}

#[tokio::test]
async fn flow_identities_never_land_in_the_dns_block() {
    let host = Arc::new(MockHost::default());
    let mut engine = default_engine(Arc::clone(&host));
    let range = crate::mapping::FLOW_IDENTITY_CIDR;
    // Start a few addresses before the DNS block and walk across it and the
    // wrap-around.
    engine.next_identity = engine.config.flow_identity_slots() - 256 - 3;
    for _ in 0..600 {
        let address = engine.allocate_identity().expect("a free identity");
        assert!(range.contains(address), "{address}");
        assert!(crate::mapping::is_identity_assignable(address), "{address}");
    }
}

#[tokio::test]
async fn a_new_tcp_flow_is_rewritten_to_the_kernel_listener() {
    let host = Arc::new(MockHost::default());
    let mut engine = default_engine(Arc::clone(&host));
    let syn = ipv4_tcp(app(), remote(), TCP_SYN, 1000, 0, &[]);
    engine.ingest(&syn, 1_000);
    let packets = wait_for_echo(&mut engine).await;
    assert_eq!(packets.len(), 1, "the SYN is rewritten, not dropped");
    let (header, segment) = parse(&packets[0]);
    let tcp = TcpHeader::parse(&segment).expect("TCP header");
    assert_eq!(header.source, Ipv4Addr::new(100, 127, 192, 0));
    assert_eq!(header.destination, NIC);
    assert_eq!(tcp.source_port, APP_PORT);
    assert_ne!(tcp.destination_port, 0, "the listener port is chosen");
    assert_eq!(tcp.flags, TCP_SYN);
    assert_valid_tcp(&packets[0]);
    assert_eq!(engine.active_flows(), 1);
}

#[tokio::test]
async fn the_kernel_reply_is_relayed_to_the_application() {
    let host = Arc::new(MockHost::default());
    let mut engine = default_engine(Arc::clone(&host));
    engine.ingest(&ipv4_tcp(app(), remote(), TCP_SYN, 1000, 0, &[]), 1_000);
    let injected = wait_for_echo(&mut engine).await;
    let (injected_header, injected_segment) = parse(&injected[0]);
    let injected_tcp = TcpHeader::parse(&injected_segment).expect("TCP");
    let listener_port = injected_tcp.destination_port;
    let identity = injected_header.source;

    let syn_ack = ipv4_tcp(
        SocketAddr::from((NIC, listener_port)),
        SocketAddr::from((identity, APP_PORT)),
        TCP_SYN | TCP_ACK,
        5000,
        1001,
        &[],
    );
    engine.ingest(&syn_ack, 1_001);
    let packets = collect(&mut engine, 1_001);
    assert_eq!(packets.len(), 1);
    let (header, segment) = parse(&packets[0]);
    let tcp = TcpHeader::parse(&segment).expect("TCP");
    assert_eq!(header.source, REMOTE);
    assert_eq!(tcp.source_port, REMOTE_PORT);
    assert_eq!(header.destination, NIC);
    assert_eq!(tcp.destination_port, APP_PORT);
    assert_eq!(tcp.flags, TCP_SYN | TCP_ACK);
    assert_valid_tcp(&packets[0]);
}

#[tokio::test]
async fn a_packet_without_a_flow_is_reset() {
    let host = Arc::new(MockHost::default());
    let mut engine = default_engine(Arc::clone(&host));
    let ack = ipv4_tcp(app(), remote(), TCP_ACK, 2000, 3000, &[]);
    engine.ingest(&ack, 1_000);
    let packets = collect(&mut engine, 1_000);
    assert_eq!(packets.len(), 1);
    let (header, segment) = parse(&packets[0]);
    let tcp = TcpHeader::parse(&segment).expect("TCP");
    assert_eq!(header.source, REMOTE);
    assert_eq!(tcp.source_port, REMOTE_PORT);
    assert_eq!(tcp.flags, TCP_RST);
    assert_valid_tcp(&packets[0]);
}

#[tokio::test]
async fn a_rewritten_syn_carries_only_the_applications_data() {
    for data in [&b""[..], b"early"] {
        let mut engine = default_engine(Arc::new(MockHost::default()));
        engine.ingest(&ipv4_tcp(app(), remote(), TCP_SYN, 1000, 0, data), 1_000);
        tokio::task::yield_now().await;
        let packets = collect(&mut engine, 1_000);
        let (_, segment) = parse(&packets[0]);
        let tcp = TcpHeader::parse(&segment).expect("TCP");
        assert_eq!(tcp.payload(&segment), data);
        assert_valid_tcp(&packets[0]);
    }
}

#[tokio::test]
async fn a_reset_acknowledges_the_data_and_not_the_tcp_header() {
    let mut engine = default_engine(Arc::new(MockHost::default()));
    engine.ingest(&ipv4_tcp(app(), remote(), TCP_FIN, 2000, 0, b"abc"), 1_000);
    let packets = collect(&mut engine, 1_000);
    let (_, segment) = parse(&packets[0]);
    let tcp = TcpHeader::parse(&segment).expect("TCP");
    assert_eq!(tcp.flags, TCP_RST | TCP_ACK);
    assert_eq!(u32::from_be_bytes(tcp.ack), 2000 + 3 + 1);
}

#[tokio::test]
async fn udp_is_handled_directly_and_replies_are_rebuilt() {
    let host = Arc::new(MockHost::default());
    let mut engine = default_engine(Arc::clone(&host));
    let datagram = ipv4_udp(app(), remote(), b"hello");
    engine.ingest(&datagram, 1_000);
    tokio::task::yield_now().await;
    let mut to_network = host.take_to_network();
    assert_eq!(to_network.recv().await.expect("datagram"), b"hello");

    let reply = host.reply_sender();
    reply.send(b"world".to_vec()).await.expect("reply");
    tokio::task::yield_now().await;
    let packets = collect(&mut engine, 1_001);
    assert_eq!(packets.len(), 1);
    let (header, segment) = parse(&packets[0]);
    let udp = UdpHeader::parse(&segment).expect("UDP");
    assert_eq!(header.source, REMOTE);
    assert_eq!(udp.source_port, REMOTE_PORT);
    assert_eq!(header.destination, NIC);
    assert_eq!(udp.destination_port, APP_PORT);
    assert_eq!(udp.datagram(&segment), b"world");
    assert_eq!(checksum(&packets[0][..IPV4_HEADER_LEN]), 0);
}

async fn wait_for_echo(engine: &mut RewriteTerminator) -> Vec<Vec<u8>> {
    for _ in 0..100 {
        let packets = collect(engine, 1_000);
        if !packets.is_empty() {
            return packets;
        }
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    Vec::new()
}

#[tokio::test]
async fn an_echo_request_is_answered_after_the_session_ping() {
    let host = Arc::new(MockHost {
        ping_ok: true,
        ..MockHost::default()
    });
    let mut engine = default_engine(Arc::clone(&host));
    engine.ingest(&ipv4_echo(NIC, REMOTE, 7, 9, b"ping"), 1_000);
    let packets = wait_for_echo(&mut engine).await;
    assert_eq!(packets.len(), 1);
    let (header, payload) = parse(&packets[0]);
    assert_eq!(header.source, REMOTE);
    assert_eq!(header.destination, NIC);
    assert_eq!(payload[0], 0, "echo reply");
    assert_eq!(u16::from_be_bytes([payload[4], payload[5]]), 7);
    assert_eq!(u16::from_be_bytes([payload[6], payload[7]]), 9);
    assert_eq!(&payload[ICMP_HEADER_LEN..], b"ping");
    assert_eq!(checksum(&packets[0][..IPV4_HEADER_LEN]), 0);
}

#[tokio::test]
async fn an_echo_request_to_an_invisible_peer_is_not_answered() {
    let host = Arc::new(MockHost::default());
    let mut engine = default_engine(Arc::clone(&host));
    engine.ingest(&ipv4_echo(NIC, REMOTE, 7, 9, b"ping"), 1_000);
    assert!(wait_for_echo(&mut engine).await.is_empty());
}

#[tokio::test]
async fn echo_requests_above_the_limit_are_dropped() {
    let host = Arc::new(MockHost {
        ping_ok: true,
        ..MockHost::default()
    });
    let mut engine = default_engine(Arc::clone(&host));
    for sequence in 0..5u16 {
        engine.ingest(&ipv4_echo(NIC, REMOTE, sequence, sequence, b"x"), 1_000);
    }
    let packets = wait_for_echo(&mut engine).await;
    assert_eq!(packets.len(), 4, "four replies may be in flight per peer");
    let (_, _, dropped) = engine.counters();
    assert_eq!(dropped, 1);
}

fn relay_route() -> PeerRoute {
    PeerRoute {
        relay: Some(latchet_proto::netmap::RelayId::parse("relay-a").expect("relay id")),
        rtt_ms: Some(12),
    }
}

fn with_ttl(mut packet: Vec<u8>, ttl: u8) -> Vec<u8> {
    packet[8] = ttl;
    let checksum = header_checksum(&packet[..IPV4_HEADER_LEN]);
    packet[10..12].copy_from_slice(&checksum.to_be_bytes());
    packet
}

#[tokio::test]
async fn a_relay_hop_replies_with_time_exceeded_from_its_representative() {
    let host = Arc::new(MockHost {
        ping_ok: true,
        route: Some(relay_route()),
        ..MockHost::default()
    });
    let mut engine = default_engine(Arc::clone(&host));
    engine.ingest(&with_ttl(ipv4_echo(NIC, REMOTE, 7, 9, b"ping"), 1), 1_000);
    let packets = collect(&mut engine, 1_000);
    assert_eq!(packets.len(), 1, "the relay answers the first hop itself");
    let (header, payload) = parse(&packets[0]);
    assert_eq!(header.protocol, IPPROTO_ICMP);
    assert_eq!(header.ttl, 1);
    let expected = latchet_proto::naming::relay_representative_address("relay-a");
    assert_eq!(header.source, expected);
    assert_eq!(payload[0], 11, "time exceeded");
    assert_eq!(payload[1], 0);
    assert_eq!(checksum(&packets[0][..IPV4_HEADER_LEN]), 0);
    assert_eq!(
        &payload[ICMP_HEADER_LEN..ICMP_HEADER_LEN + IPV4_HEADER_LEN],
        &with_ttl(ipv4_echo(NIC, REMOTE, 7, 9, b"ping"), 1)[..IPV4_HEADER_LEN]
    );
}

#[tokio::test]
async fn a_udp_probe_at_the_peer_gets_port_unreachable_after_the_ping() {
    let host = Arc::new(MockHost {
        ping_ok: true,
        route: Some(relay_route()),
        ..MockHost::default()
    });
    let mut engine = default_engine(Arc::clone(&host));
    engine.ingest(&with_ttl(ipv4_udp(app(), remote(), b"probe"), 2), 1_000);
    let packets = wait_for_echo(&mut engine).await;
    assert_eq!(packets.len(), 1);
    let (header, payload) = parse(&packets[0]);
    assert_eq!(header.protocol, IPPROTO_ICMP);
    assert_eq!(header.source, REMOTE);
    assert_eq!(payload[0], 3, "destination unreachable");
    assert_eq!(payload[1], 3, "port unreachable");
    assert_eq!(checksum(&packets[0][..IPV4_HEADER_LEN]), 0);
}

#[tokio::test]
async fn a_tcp_probe_at_the_peer_gets_a_reset_after_the_ping() {
    let host = Arc::new(MockHost {
        ping_ok: true,
        route: Some(PeerRoute {
            relay: None,
            rtt_ms: Some(1),
        }),
        ..MockHost::default()
    });
    let mut engine = default_engine(Arc::clone(&host));
    let syn = with_ttl(ipv4_tcp(app(), remote(), TCP_SYN, 4_000, 0, b""), 1);
    engine.ingest(&syn, 1_000);
    let packets = wait_for_echo(&mut engine).await;
    assert_eq!(packets.len(), 1);
    let (header, payload) = parse(&packets[0]);
    assert_eq!(header.protocol, IPPROTO_TCP);
    assert_eq!(header.source, REMOTE);
    assert_eq!(header.destination, NIC);
    let tcp = TcpHeader::parse(&payload).expect("TCP reset");
    assert_eq!(tcp.flags & TCP_RST, TCP_RST);
    assert_eq!(checksum(&packets[0][..IPV4_HEADER_LEN]), 0);
}

#[tokio::test]
async fn malformed_packets_are_dropped_without_panicking() {
    let host = Arc::new(MockHost::default());
    let mut engine = default_engine(Arc::clone(&host));
    let mut fragment = ipv4_udp(app(), remote(), b"hello");
    fragment[6] = 0x20;
    let oversized = [
        0x45u8, 0, 0, 20, 0, 0, 0, 0, 64, 6, 0, 0, 1, 2, 3, 4, 5, 6, 7, 8,
    ];
    for packet in [&[][..], &[0x45u8][..], &oversized[..], &fragment[..]] {
        engine.ingest(packet, 1_000);
        assert!(collect(&mut engine, 1_000).is_empty());
    }
    let (_, _, dropped) = engine.counters();
    assert_eq!(dropped, 4);
}

#[tokio::test]
async fn the_flow_and_packet_limits_are_enforced() {
    let host = Arc::new(MockHost::default());
    let mut config = RewriteConfig::new(NIC);
    config.max_tcp_flows = 1;
    config.max_queued_packets = 1;
    let mut engine = engine(Arc::clone(&host), config);
    engine.ingest(&ipv4_tcp(app(), remote(), TCP_SYN, 1000, 0, &[]), 1_000);
    let other_app = SocketAddr::from((NIC, APP_PORT + 1));
    engine.ingest(&ipv4_tcp(other_app, remote(), TCP_SYN, 1000, 0, &[]), 1_000);
    let packets = collect(&mut engine, 1_000);
    assert!(packets.len() <= 1, "the queue limit bounds the output");
    assert_eq!(engine.active_flows(), 1);
}

#[tokio::test]
async fn poll_at_reports_the_next_expiry() {
    let host = Arc::new(MockHost::default());
    let mut config = RewriteConfig::new(NIC);
    config.udp_idle_ms = 5_000;
    let mut engine = engine(Arc::clone(&host), config);
    assert_eq!(engine.poll_at(1_000), None);
    engine.ingest(&ipv4_udp(app(), remote(), b"x"), 1_000);
    assert_eq!(engine.poll_at(1_000), Some(6_000));
}

#[tokio::test]
async fn the_message_queue_is_bounded() {
    let host = Arc::new(MockHost::default());
    let mut engine = default_engine(host);
    // A peer can make the network send datagrams back at line rate while the
    // caller polls slowly; the task-to-engine queue must not grow without a
    // bound, and what cannot be queued must be counted instead of lost
    // silently.
    for _ in 0..2 * MESSAGE_QUEUE {
        engine.push_message(Message::UdpReply {
            app: app(),
            remote: remote(),
            payload: vec![0u8; 64],
            _room: room(),
        });
    }
    assert!(
        engine.queued_messages() <= MESSAGE_QUEUE,
        "the flow message queue must stay bounded, got {}",
        engine.queued_messages()
    );
    assert!(
        engine.dropped_message_count() > 0,
        "messages that did not fit are counted as drops"
    );
    engine.poll(1_000, &mut |_| {});
    assert_eq!(engine.queued_messages(), 0);
}

#[tokio::test]
async fn a_flow_end_is_not_lost_when_the_message_queue_is_full() {
    #[derive(Default)]
    struct NoUdpHost;
    impl RewriteHost for NoUdpHost {
        fn resolve(&self, address: IpAddr, _port: u16, _proto: Proto) -> Option<RewriteTarget> {
            Some(RewriteTarget::Address(address))
        }
        fn dial_tcp(&self, _target: RewriteTarget, _port: u16) -> PeerFuture<Box<dyn PeerStream>> {
            Box::pin(std::future::pending())
        }
        fn open_udp(&self, _target: RewriteTarget, _port: u16) -> PeerFuture<UdpAssociation> {
            Box::pin(async { Err(io::Error::other("no UDP in this test")) })
        }
    }

    let mut engine = RewriteTerminator::new(
        RewriteConfig::new(NIC),
        Arc::new(NoUdpHost) as Arc<dyn RewriteHost>,
        tokio::runtime::Handle::current(),
    )
    .expect("rewrite config");
    engine.ingest(&ipv4_udp(app(), remote(), b"x"), 1_000);
    // The flow task has not run yet; fill the queue it will report to.
    for _ in 0..MESSAGE_QUEUE {
        assert!(engine.push_message(Message::UdpReply {
            app: SocketAddr::from((Ipv4Addr::new(100, 64, 9, 9), 1)),
            remote: remote(),
            payload: vec![0u8; 8],
            _room: room(),
        }));
    }
    assert_eq!(engine.udp.len(), 1);
    for _ in 0..100 {
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        engine.poll(1_000, &mut |_| {});
        if engine.udp.is_empty() {
            break;
        }
    }
    assert!(
        engine.udp.is_empty(),
        "the end of the flow must reach the engine once there is room"
    );
}

/// A TCP flow whose peer refused it while the message queue was full
/// still ends in the engine once there is room: its entry and fake
/// identity are released and the application gets its reset.
#[tokio::test]
async fn a_tcp_flow_end_is_not_lost_when_the_message_queue_is_full() {
    struct RefusingHost;
    impl RewriteHost for RefusingHost {
        fn resolve(&self, address: IpAddr, _port: u16, _proto: Proto) -> Option<RewriteTarget> {
            Some(RewriteTarget::Address(address))
        }
        fn dial_tcp(&self, _target: RewriteTarget, _port: u16) -> PeerFuture<Box<dyn PeerStream>> {
            Box::pin(async { Err(io::Error::from(io::ErrorKind::ConnectionRefused)) })
        }
        fn open_udp(&self, _target: RewriteTarget, _port: u16) -> PeerFuture<UdpAssociation> {
            Box::pin(async { Err(io::Error::other("no UDP in this test")) })
        }
    }

    let mut config = RewriteConfig::new(NIC);
    config.listen_address = Ipv4Addr::LOCALHOST;
    let mut engine = RewriteTerminator::new(
        config,
        Arc::new(RefusingHost) as Arc<dyn RewriteHost>,
        tokio::runtime::Handle::current(),
    )
    .expect("rewrite config");
    engine.ingest(&ipv4_tcp(app(), remote(), TCP_SYN, 1000, 0, &[]), 1_000);
    // The flow task has not run yet; fill the queue it will report to.
    for _ in 0..MESSAGE_QUEUE {
        assert!(engine.push_message(Message::UdpReply {
            app: SocketAddr::from((Ipv4Addr::new(100, 64, 9, 9), 1)),
            remote: remote(),
            payload: vec![0u8; 8],
            _room: room(),
        }));
    }
    assert_eq!(engine.tcp.len(), 1);
    assert_eq!(engine.tcp_by_identity.len(), 1);
    let mut reset = false;
    for _ in 0..100 {
        tokio::time::sleep(std::time::Duration::from_millis(5)).await;
        engine.poll(1_000, &mut |packet| {
            if Ipv4Header::parse(packet).is_some_and(|header| header.protocol == IPPROTO_TCP) {
                reset |= TcpHeader::parse(&packet[IPV4_HEADER_LEN..])
                    .is_some_and(|tcp| tcp.flags & TCP_RST != 0);
            }
        });
        if engine.tcp.is_empty() {
            break;
        }
    }
    assert!(
        engine.tcp.is_empty(),
        "the end of the flow must reach the engine once there is room"
    );
    assert!(engine.tcp_by_identity.is_empty());
    assert!(engine.used_identities.is_empty());
    assert!(reset, "the application is reset");
}

#[tokio::test]
async fn flows_that_share_a_source_port_on_different_addresses_stay_distinct() {
    let host = Arc::new(MockHost::default());
    let mut engine = default_engine(Arc::clone(&host));
    let other = Ipv4Addr::new(100, 64, 0, 9);
    engine.ingest(&ipv4_tcp(app(), remote(), TCP_SYN, 1000, 0, &[]), 1_000);
    engine.ingest(
        &ipv4_tcp(
            SocketAddr::from((other, APP_PORT)),
            remote(),
            TCP_SYN,
            1000,
            0,
            &[],
        ),
        1_000,
    );
    let mut packets = Vec::new();
    for _ in 0..100 {
        packets = collect(&mut engine, 1_000);
        if packets.len() >= 2 {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    assert_eq!(packets.len(), 2, "both SYNs reach the kernel");
    let (first_header, _first_segment) = parse(&packets[0]);
    let (second_header, second_segment) = parse(&packets[1]);
    assert_ne!(
        first_header.source, second_header.source,
        "each flow gets its own identity address"
    );
    // The kernel reply for the second flow must reach the second local
    // address, not the first one.
    let second_local = TcpHeader::parse(&second_segment).expect("TCP");
    let syn_ack = ipv4_tcp(
        SocketAddr::from((NIC, second_local.destination_port)),
        SocketAddr::from((second_header.source, APP_PORT)),
        TCP_SYN | TCP_ACK,
        5000,
        1001,
        &[],
    );
    engine.ingest(&syn_ack, 1_001);
    let relayed = collect(&mut engine, 1_001);
    assert_eq!(relayed.len(), 1);
    let (header, _) = parse(&relayed[0]);
    assert_eq!(header.destination, other);
}

#[tokio::test]
async fn only_the_flows_kernel_listener_can_speak_for_it() {
    let host = Arc::new(MockHost::default());
    let mut engine = default_engine(Arc::clone(&host));
    engine.ingest(&ipv4_tcp(app(), remote(), TCP_SYN, 1000, 0, &[]), 1_000);
    let mut packets = Vec::new();
    for _ in 0..100 {
        packets = collect(&mut engine, 1_000);
        if !packets.is_empty() {
            break;
        }
        tokio::time::sleep(std::time::Duration::from_millis(1)).await;
    }
    assert_eq!(packets.len(), 1);
    let (syn_header, syn_segment) = parse(&packets[0]);
    let listener = TcpHeader::parse(&syn_segment)
        .expect("TCP")
        .destination_port;
    let forged_from = |port: u16| {
        ipv4_tcp(
            SocketAddr::from((NIC, port)),
            SocketAddr::from((syn_header.source, APP_PORT)),
            TCP_ACK,
            5000,
            1001,
            b"forged",
        )
    };
    engine.ingest(&forged_from(listener.wrapping_add(1)), 1_001);
    assert!(
        collect(&mut engine, 1_001).is_empty(),
        "another local port must not inject into the flow"
    );
    engine.ingest(&forged_from(listener), 1_002);
    assert_eq!(collect(&mut engine, 1_002).len(), 1);
}

#[tokio::test]
async fn a_process_local_datagram_is_answered_without_a_flow() {
    #[derive(Default)]
    struct AnsweringHost {
        inner: MockHost,
    }

    impl RewriteHost for AnsweringHost {
        fn resolve(&self, address: IpAddr, port: u16, proto: Proto) -> Option<RewriteTarget> {
            self.inner.resolve(address, port, proto)
        }

        fn dial_tcp(&self, target: RewriteTarget, port: u16) -> PeerFuture<Box<dyn PeerStream>> {
            self.inner.dial_tcp(target, port)
        }

        fn open_udp(&self, target: RewriteTarget, port: u16) -> PeerFuture<UdpAssociation> {
            self.inner.open_udp(target, port)
        }

        fn serve_udp(&self, _destination: SocketAddr, payload: &[u8]) -> Option<Vec<u8>> {
            Some(payload.iter().rev().copied().collect())
        }
    }

    let host = Arc::new(AnsweringHost::default());
    let mut config = RewriteConfig::new(NIC);
    config.listen_address = Ipv4Addr::LOCALHOST;
    let mut engine = RewriteTerminator::new(config, host, tokio::runtime::Handle::current())
        .expect("rewrite config");
    let dns: Ipv4Addr = Ipv4Addr::new(100, 127, 255, 53);
    let (sources, _) = crate::source::tests::host(&[NIC.into()], &[]);
    engine.set_sources(sources);
    let neighbour = SocketAddr::from((NEIGHBOUR[0], APP_PORT));
    engine.ingest(
        &ipv4_udp(neighbour, SocketAddr::from((dns, 53)), b"query"),
        1_000,
    );
    assert!(collect(&mut engine, 1_000).is_empty(), "not of this host");
    engine.ingest(
        &ipv4_udp(app(), SocketAddr::from((dns, 53)), b"query"),
        1_000,
    );
    let packets = collect(&mut engine, 1_000);
    assert_eq!(packets.len(), 1);
    let (header, segment) = parse(&packets[0]);
    let udp = UdpHeader::parse(&segment).expect("UDP");
    assert_eq!(header.source, dns);
    assert_eq!(udp.source_port, 53);
    assert_eq!(header.destination, NIC);
    assert_eq!(udp.destination_port, APP_PORT);
    assert_eq!(udp.datagram(&segment), b"yreuq");
    assert_eq!(engine.active_flows(), 0);
}

#[tokio::test]
async fn a_connection_from_anyone_but_the_rewritten_flow_is_not_bridged() {
    #[derive(Default)]
    struct CountingHost {
        dials: std::sync::atomic::AtomicUsize,
    }
    impl RewriteHost for CountingHost {
        fn resolve(&self, address: IpAddr, _port: u16, _proto: Proto) -> Option<RewriteTarget> {
            Some(RewriteTarget::Address(address))
        }
        fn dial_tcp(&self, _target: RewriteTarget, _port: u16) -> PeerFuture<Box<dyn PeerStream>> {
            self.dials.fetch_add(1, Ordering::SeqCst);
            Box::pin(std::future::pending())
        }
        fn open_udp(&self, _target: RewriteTarget, _port: u16) -> PeerFuture<UdpAssociation> {
            Box::pin(async { Err(io::Error::other("no UDP in this test")) })
        }
    }

    let host = Arc::new(CountingHost::default());
    let mut config = RewriteConfig::new(NIC);
    config.listen_address = Ipv4Addr::LOCALHOST;
    let mut engine = RewriteTerminator::new(
        config,
        Arc::clone(&host) as Arc<dyn RewriteHost>,
        tokio::runtime::Handle::current(),
    )
    .expect("rewrite config");
    engine.ingest(&ipv4_tcp(app(), remote(), TCP_SYN, 1000, 0, &[]), 1_000);
    tokio::time::sleep(std::time::Duration::from_millis(200)).await;
    // The kernel handshake is withheld until the upstream dial succeeds, so
    // no SYN reaches the device while the dial is pending.
    assert_eq!(host.dials.load(Ordering::SeqCst), 1);
    assert!(collect(&mut engine, 1_000).is_empty());
}

#[tokio::test]
async fn a_refused_dial_resets_the_application_before_the_kernel_handshake() {
    struct RefusingHost;
    impl RewriteHost for RefusingHost {
        fn resolve(&self, address: IpAddr, _port: u16, _proto: Proto) -> Option<RewriteTarget> {
            Some(RewriteTarget::Address(address))
        }
        fn dial_tcp(&self, _target: RewriteTarget, _port: u16) -> PeerFuture<Box<dyn PeerStream>> {
            Box::pin(async { Err(io::Error::other("refused")) })
        }
        fn open_udp(&self, _target: RewriteTarget, _port: u16) -> PeerFuture<UdpAssociation> {
            Box::pin(async { Err(io::Error::other("no UDP in this test")) })
        }
    }
    let mut config = RewriteConfig::new(NIC);
    config.listen_address = Ipv4Addr::LOCALHOST;
    let mut engine = RewriteTerminator::new(
        config,
        Arc::new(RefusingHost),
        tokio::runtime::Handle::current(),
    )
    .expect("rewrite config");
    engine.ingest(&ipv4_tcp(app(), remote(), TCP_SYN, 1000, 0, &[]), 1_000);
    let packets = wait_for_echo(&mut engine).await;
    assert_eq!(packets.len(), 1, "the refusal reaches the application");
    let (header, segment) = parse(&packets[0]);
    assert_eq!(header.source, REMOTE);
    assert_eq!(header.destination, NIC);
    let tcp = TcpHeader::parse(&segment).expect("TCP");
    assert_eq!(tcp.flags & TCP_RST, TCP_RST);
    assert_eq!(engine.active_flows(), 0);
    assert_eq!(checksum(&packets[0][..IPV4_HEADER_LEN]), 0);
}

#[test]
fn only_refusals_reset_and_unreachable_dials_stay_silent() {
    use latchet_proto::errors::{ErrorCode, ErrorObject};
    let wrap = |code| io::Error::other(ErrorObject::from_code(code));
    for code in [
        ErrorCode::Timeout,
        ErrorCode::PeerUnreachable,
        ErrorCode::RelayUnavailable,
    ] {
        assert!(dial_should_stay_silent(&wrap(code)), "{code:?}");
    }
    for code in [
        ErrorCode::PolicyDenied,
        ErrorCode::PortNotPublished,
        ErrorCode::PermissionDenied,
    ] {
        assert!(!dial_should_stay_silent(&wrap(code)), "{code:?}");
    }
}

#[test]
fn invalid_configs_are_rejected() {
    let mut config = RewriteConfig::new(Ipv4Addr::UNSPECIFIED);
    assert_eq!(config.validate(), Err(RewriteConfigError::NicAddress));
    config = RewriteConfig::new(NIC);
    config.flow_identity_prefix = 25;
    assert_eq!(
        config.validate(),
        Err(RewriteConfigError::FlowIdentityPrefix)
    );
    config = RewriteConfig::new(NIC);
    config.mtu = 100;
    assert_eq!(config.validate(), Err(RewriteConfigError::Mtu));
    config = RewriteConfig::new(NIC);
    config.nic_address_v6 = Some("fd88:833a:6602::1".parse().unwrap());
    config.mtu = 1200;
    assert_eq!(config.validate(), Err(RewriteConfigError::Mtu));
}

const NIC6: Ipv6Addr = Ipv6Addr::new(
    0xfd88, 0x833a, 0x6602, 0x7b4e, 0x61b8, 0x69b4, 0x05cb, 0xa128,
);
const REMOTE6: Ipv6Addr = Ipv6Addr::new(
    0xfd88, 0x833a, 0x6602, 0xed53, 0x8f7b, 0xd3f9, 0x387f, 0x220e,
);

fn app6() -> SocketAddr {
    SocketAddr::from((NIC6, APP_PORT))
}

fn remote6() -> SocketAddr {
    SocketAddr::from((REMOTE6, REMOTE_PORT))
}

fn dual_engine(host: Arc<MockHost>) -> RewriteTerminator {
    let mut config = RewriteConfig::new(NIC);
    config.listen_address = Ipv4Addr::LOCALHOST;
    config.nic_address_v6 = Some(NIC6);
    config.listen_address_v6 = Some(Ipv6Addr::LOCALHOST);
    RewriteTerminator::new(config, host, tokio::runtime::Handle::current())
        .expect("dual-stack rewrite config")
}

fn ipv6_tcp(
    from: SocketAddr,
    to: SocketAddr,
    flags: u8,
    seq: u32,
    ack: u32,
    payload: &[u8],
) -> Vec<u8> {
    let (IpAddr::V6(from_ip), IpAddr::V6(to_ip)) = (from.ip(), to.ip()) else {
        panic!("IPv6");
    };
    let payload_len = TCP_HEADER_LEN + payload.len();
    let mut packet = vec![0u8; IPV6_HEADER_LEN + payload_len];
    write_ipv6_header(
        &mut packet,
        [0x60, 0, 0, 0],
        IPPROTO_TCP,
        64,
        payload_len as u16,
        from_ip,
        to_ip,
    );
    let segment = &mut packet[IPV6_HEADER_LEN..];
    segment[0..2].copy_from_slice(&from.port().to_be_bytes());
    segment[2..4].copy_from_slice(&to.port().to_be_bytes());
    segment[4..8].copy_from_slice(&seq.to_be_bytes());
    segment[8..12].copy_from_slice(&ack.to_be_bytes());
    segment[12] = 0x50;
    segment[13] = flags;
    segment[14..16].copy_from_slice(&65535u16.to_be_bytes());
    segment[TCP_HEADER_LEN..].copy_from_slice(payload);
    let csum = transport_checksum_v6(IPPROTO_TCP, from_ip, to_ip, segment);
    segment[16..18].copy_from_slice(&csum.to_be_bytes());
    packet
}

fn ipv6_echo(
    from: Ipv6Addr,
    to: Ipv6Addr,
    hop_limit: u8,
    id: u16,
    sequence: u16,
    payload: &[u8],
) -> Vec<u8> {
    let payload_len = ICMP_HEADER_LEN + payload.len();
    let mut packet = vec![0u8; IPV6_HEADER_LEN + payload_len];
    write_ipv6_header(
        &mut packet,
        [0x60, 0, 0, 0],
        IPPROTO_ICMPV6,
        hop_limit,
        payload_len as u16,
        from,
        to,
    );
    let icmp = &mut packet[IPV6_HEADER_LEN..];
    icmp[0] = ICMPV6_ECHO_REQUEST;
    icmp[4..6].copy_from_slice(&id.to_be_bytes());
    icmp[6..8].copy_from_slice(&sequence.to_be_bytes());
    icmp[ICMP_HEADER_LEN..].copy_from_slice(payload);
    let csum = transport_checksum_v6(IPPROTO_ICMPV6, from, to, icmp);
    icmp[2..4].copy_from_slice(&csum.to_be_bytes());
    packet
}

fn parse_v6(packet: &[u8]) -> (Ipv6Header, Vec<u8>) {
    let header = Ipv6Header::parse(packet).expect("IPv6 header");
    let payload =
        packet[IPV6_HEADER_LEN..IPV6_HEADER_LEN + usize::from(header.payload_len)].to_vec();
    (header, payload)
}

fn assert_valid_v6_checksum(packet: &[u8]) {
    let (header, payload) = parse_v6(packet);
    let mut pseudo = Vec::with_capacity(40 + payload.len());
    pseudo.extend_from_slice(&header.source.octets());
    pseudo.extend_from_slice(&header.destination.octets());
    pseudo.extend_from_slice(&(payload.len() as u32).to_be_bytes());
    pseudo.extend_from_slice(&[0, 0, 0, header.next_header]);
    pseudo.extend_from_slice(&payload);
    assert_eq!(checksum(&pseudo), 0, "IPv6 upper-layer checksum");
}

#[tokio::test]
async fn ipv6_tcp_flow_is_rewritten_and_kernel_reply_is_relayed() {
    let host = Arc::new(MockHost::default());
    let mut engine = dual_engine(Arc::clone(&host));
    engine.ingest(&ipv6_tcp(app6(), remote6(), TCP_SYN, 1000, 0, &[]), 1_000);
    let injected = wait_for_echo(&mut engine).await;
    assert_eq!(injected.len(), 1);
    assert_valid_v6_checksum(&injected[0]);
    let (header, segment) = parse_v6(&injected[0]);
    let tcp = TcpHeader::parse(&segment).expect("TCP");
    assert_eq!(header.destination, NIC6);
    assert_eq!(
        &header.source.octets()[..8],
        &crate::mapping::FLOW_IDENTITY_IPV6_NET.octets()[..8]
    );
    assert_eq!(tcp.source_port, APP_PORT);
    assert_ne!(tcp.destination_port, 0);

    let syn_ack = ipv6_tcp(
        SocketAddr::from((NIC6, tcp.destination_port)),
        SocketAddr::from((header.source, APP_PORT)),
        TCP_SYN | TCP_ACK,
        5000,
        1001,
        &[],
    );
    engine.ingest(&syn_ack, 1_001);
    let relayed = collect(&mut engine, 1_001);
    assert_eq!(relayed.len(), 1);
    assert_valid_v6_checksum(&relayed[0]);
    let (r_header, r_segment) = parse_v6(&relayed[0]);
    let r_tcp = TcpHeader::parse(&r_segment).expect("TCP");
    assert_eq!(r_header.source, REMOTE6);
    assert_eq!(r_header.destination, NIC6);
    assert_eq!(r_tcp.source_port, REMOTE_PORT);
    assert_eq!(r_tcp.destination_port, APP_PORT);
    assert_eq!(r_tcp.flags, TCP_SYN | TCP_ACK);
}

/// The IPv6 path checks the source port too: only the kernel listener of
/// a flow may speak for it.
#[tokio::test]
async fn only_the_flows_kernel_listener_can_speak_for_it_over_ipv6() {
    let host = Arc::new(MockHost::default());
    let mut engine = dual_engine(Arc::clone(&host));
    engine.ingest(&ipv6_tcp(app6(), remote6(), TCP_SYN, 1000, 0, &[]), 1_000);
    let injected = wait_for_echo(&mut engine).await;
    assert_eq!(injected.len(), 1);
    let (syn_header, syn_segment) = parse_v6(&injected[0]);
    let listener = TcpHeader::parse(&syn_segment)
        .expect("TCP")
        .destination_port;
    let forged_from = |port: u16| {
        ipv6_tcp(
            SocketAddr::from((NIC6, port)),
            SocketAddr::from((syn_header.source, APP_PORT)),
            TCP_ACK,
            5000,
            1001,
            b"forged",
        )
    };
    let dropped = engine.dropped;
    engine.ingest(&forged_from(listener.wrapping_add(1)), 1_001);
    assert!(
        collect(&mut engine, 1_001).is_empty(),
        "another local port must not inject into the flow"
    );
    assert_eq!(engine.dropped, dropped + 1);
    engine.ingest(&forged_from(listener), 1_002);
    assert_eq!(collect(&mut engine, 1_002).len(), 1);
}

#[tokio::test]
async fn ipv6_udp_and_icmpv6_echo_and_traceroute_work() {
    let host = Arc::new(MockHost {
        ping_ok: true,
        route: Some(relay_route()),
        ..MockHost::default()
    });
    let mut engine = dual_engine(Arc::clone(&host));

    // UDP roundtrip.
    let datagram = build_udp_packet(app6(), remote6(), b"v6hello").expect("udp6");
    engine.ingest(&datagram, 1_000);
    tokio::task::yield_now().await;
    let mut to_net = host.take_to_network();
    assert_eq!(to_net.recv().await.expect("payload"), b"v6hello");
    host.reply_sender()
        .send(b"v6world".to_vec())
        .await
        .expect("send");
    tokio::task::yield_now().await;
    let packets = collect(&mut engine, 1_001);
    assert_eq!(packets.len(), 1);
    assert_valid_v6_checksum(&packets[0]);
    let (uh, useg) = parse_v6(&packets[0]);
    assert_eq!(uh.source, REMOTE6);
    assert_eq!(uh.destination, NIC6);
    assert_eq!(UdpHeader::parse(&useg).unwrap().datagram(&useg), b"v6world");

    // ICMPv6 echo reply.
    engine.ingest(&ipv6_echo(NIC6, REMOTE6, 64, 11, 22, b"ping6"), 1_002);
    let packets = wait_for_echo(&mut engine).await;
    assert_eq!(packets.len(), 1);
    assert_valid_v6_checksum(&packets[0]);
    let (ih, ipayload) = parse_v6(&packets[0]);
    assert_eq!(ih.source, REMOTE6);
    assert_eq!(ih.destination, NIC6);
    assert_eq!(ipayload[0], ICMPV6_ECHO_REPLY);
    assert_eq!(&ipayload[ICMP_HEADER_LEN..], b"ping6");

    // Relay hop traceroute (hop_limit = 1) -> ICMPv6 Time Exceeded from relay representative IPv6.
    engine.ingest(&ipv6_echo(NIC6, REMOTE6, 1, 11, 23, b"hop1"), 1_003);
    let packets = collect(&mut engine, 1_003);
    assert_eq!(packets.len(), 1);
    assert_valid_v6_checksum(&packets[0]);
    let (th, tpayload) = parse_v6(&packets[0]);
    assert_eq!(
        th.source,
        crate::mapping::relay_representative_ipv6("relay-a")
    );
    assert_eq!(tpayload[0], ICMPV6_TIME_EXCEEDED);
    assert_eq!(tpayload[1], 0);

    // Peer hop UDP traceroute (hop_limit = 2) -> ICMPv6 Port Unreachable.
    let mut udp_probe = build_udp_packet(app6(), remote6(), b"probe6").expect("udp6");
    udp_probe[7] = 2;
    engine.ingest(&udp_probe, 1_004);
    let packets = wait_for_echo(&mut engine).await;
    assert_eq!(packets.len(), 1);
    assert_valid_v6_checksum(&packets[0]);
    let (ph, ppayload) = parse_v6(&packets[0]);
    assert_eq!(ph.source, REMOTE6);
    assert_eq!(ppayload[0], ICMPV6_DEST_UNREACHABLE);
    assert_eq!(ppayload[1], ICMPV6_CODE_PORT_UNREACHABLE);
}

#[tokio::test]
async fn routed_icmp_echo_preserves_id_seq_and_returned_payload() {
    let host = Arc::new(MockHost {
        ping_ok: false,
        routed_ping_ok: true,
        routed_ping_reply: Some(b"echoed-by-exit".to_vec()),
        ..MockHost::default()
    });
    let mut engine = default_engine(Arc::clone(&host));
    let public = Ipv4Addr::new(203, 0, 113, 9);
    engine.ingest(&ipv4_echo(NIC, public, 0x1234, 7, b"request"), 1_000);
    let packets = wait_for_echo(&mut engine).await;
    assert_eq!(packets.len(), 1);
    assert_eq!(
        host.routed_ping_calls
            .load(std::sync::atomic::Ordering::SeqCst),
        1
    );
    let header = Ipv4Header::parse(&packets[0]).expect("IPv4");
    assert_eq!(header.source, public);
    assert_eq!(header.destination, NIC);
    assert_eq!(header.protocol, IPPROTO_ICMP);
    let icmp = &packets[0][IPV4_HEADER_LEN..header.total_len as usize];
    assert_eq!(icmp[0], 0);
    assert_eq!(icmp[1], 0);
    assert_eq!(u16::from_be_bytes([icmp[4], icmp[5]]), 0x1234);
    assert_eq!(u16::from_be_bytes([icmp[6], icmp[7]]), 7);
    assert_eq!(&icmp[ICMP_HEADER_LEN..], b"echoed-by-exit");
    assert_eq!(checksum(icmp), 0);

    // When routed ping is not permitted, the engine stays silent.
    let silent_host = Arc::new(MockHost::default());
    let mut silent_engine = default_engine(silent_host);
    silent_engine.ingest(&ipv4_echo(NIC, public, 0x1234, 8, b"denied"), 2_000);
    tokio::task::yield_now().await;
    assert!(collect(&mut silent_engine, 2_010).is_empty());
}

#[test]
fn routed_icmp_path_computes_remaining_ttl_for_direct_and_relayed() {
    let direct = RoutedIcmpPath {
        router_ip: Some(Ipv4Addr::new(100, 64, 0, 9)),
        relay: None,
    };
    assert_eq!(direct.latchet_hops(), 1);
    assert_eq!(direct.remaining_ttl(0), None);
    assert_eq!(direct.remaining_ttl(1), None);
    assert_eq!(direct.remaining_ttl(2), Some(1));
    assert_eq!(direct.remaining_ttl(5), Some(4));

    let relayed = RoutedIcmpPath {
        router_ip: Some(Ipv4Addr::new(100, 64, 0, 9)),
        relay: Some(latchet_proto::netmap::RelayId::parse("relay-a").unwrap()),
    };
    assert_eq!(relayed.latchet_hops(), 2);
    assert_eq!(relayed.remaining_ttl(1), None);
    assert_eq!(relayed.remaining_ttl(2), None);
    assert_eq!(relayed.remaining_ttl(3), Some(1));
    assert_eq!(relayed.remaining_ttl(6), Some(4));
}

#[tokio::test]
async fn routed_traceroute_synthesizes_time_exceeded_and_all_three_target_replies() {
    let exit_ip = Ipv4Addr::new(100, 64, 0, 9);
    let hop1 = Ipv4Addr::new(198, 51, 100, 1);
    let hop2 = Ipv4Addr::new(198, 51, 100, 2);
    let public = Ipv4Addr::new(203, 0, 113, 9);
    let relay = latchet_proto::netmap::RelayId::parse("relay-a").unwrap();
    let host = Arc::new(MockHost {
        routed_path: Some(RoutedIcmpPath {
            router_ip: Some(exit_ip),
            relay: Some(relay.clone()),
        }),
        exit_ping_ok: true,
        routed_probe_hops: vec![hop1, hop2],
        ..MockHost::default()
    });
    let mut engine = default_engine(Arc::clone(&host));

    // TTL=1 (relayed): immediate Time Exceeded from relay representative address.
    let mut udp1 = build_udp_packet(
        SocketAddr::from((NIC, 40001)),
        SocketAddr::from((public, 33434)),
        b"probe",
    )
    .unwrap();
    udp1[8] = 1;
    engine.ingest(&udp1, 1_000);
    let out = collect(&mut engine, 1_000);
    assert_eq!(out.len(), 1);
    let h = Ipv4Header::parse(&out[0]).unwrap();
    assert_eq!(
        h.source,
        latchet_proto::naming::relay_representative_address(relay.as_str())
    );
    let icmp = &out[0][IPV4_HEADER_LEN..usize::from(h.total_len)];
    assert_eq!(icmp[0], 11);
    assert_eq!(icmp[1], 0);
    assert_eq!(checksum(icmp), 0);
    // Embedded original probe IPv4 header + 8 bytes of UDP header.
    let quoted = &icmp[ICMP_HEADER_LEN..];
    assert_eq!(quoted.len(), IPV4_HEADER_LEN + 8);
    assert_eq!(&quoted[16..20], &public.octets());
    assert_eq!(u16::from_be_bytes([quoted[20], quoted[21]]), 40001);
    assert_eq!(u16::from_be_bytes([quoted[22], quoted[23]]), 33434);

    // TTL=2 (relayed): Time Exceeded from the exit router's overlay IP after session ping.
    let mut udp2 = udp1.clone();
    udp2[8] = 2;
    engine.ingest(&udp2, 1_001);
    let out = wait_for_echo(&mut engine).await;
    assert_eq!(out.len(), 1);
    let h = Ipv4Header::parse(&out[0]).unwrap();
    assert_eq!(h.source, exit_ip);
    let icmp = &out[0][IPV4_HEADER_LEN..usize::from(h.total_len)];
    assert_eq!(icmp[0], 11);
    assert_eq!(checksum(icmp), 0);

    // TTL=3 (remaining_ttl=1): Time Exceeded from hop1 behind exit.
    let mut udp3 = udp1.clone();
    udp3[8] = 3;
    engine.ingest(&udp3, 1_002);
    let out = wait_for_echo(&mut engine).await;
    let h = Ipv4Header::parse(&out[0]).unwrap();
    assert_eq!(h.source, hop1);
    let icmp = &out[0][IPV4_HEADER_LEN..usize::from(h.total_len)];
    assert_eq!(icmp[0], 11);
    assert_eq!(icmp[1], 0);
    assert_eq!(checksum(icmp), 0);
    assert_eq!(
        &icmp[ICMP_HEADER_LEN + 16..ICMP_HEADER_LEN + 20],
        &public.octets()
    );

    // TTL=5 (remaining_ttl=3 > 2 hops): reaches target -> UDP gets Port Unreachable (3/3).
    let mut udp5 = udp1.clone();
    udp5[8] = 5;
    engine.ingest(&udp5, 1_003);
    let out = wait_for_echo(&mut engine).await;
    let h = Ipv4Header::parse(&out[0]).unwrap();
    assert_eq!(h.source, public);
    let icmp = &out[0][IPV4_HEADER_LEN..usize::from(h.total_len)];
    assert_eq!(icmp[0], 3);
    assert_eq!(icmp[1], 3);
    assert_eq!(checksum(icmp), 0);

    // ICMP target reply (TTL=5): Echo Reply preserving id, seq, payload.
    let mut icmp5 = ipv4_echo(NIC, public, 0x2222, 9, b"tr-icmp");
    icmp5[8] = 5;
    engine.ingest(&icmp5, 1_004);
    let out = wait_for_echo(&mut engine).await;
    let h = Ipv4Header::parse(&out[0]).unwrap();
    assert_eq!(h.source, public);
    let icmp = &out[0][IPV4_HEADER_LEN..usize::from(h.total_len)];
    assert_eq!(icmp[0], 0);
    assert_eq!(u16::from_be_bytes([icmp[4], icmp[5]]), 0x2222);
    assert_eq!(u16::from_be_bytes([icmp[6], icmp[7]]), 9);
    assert_eq!(&icmp[ICMP_HEADER_LEN..], b"tr-icmp");
    assert_eq!(checksum(icmp), 0);

    // TCP SYN target reply (TTL=5): TCP RST|ACK with ack = seq + 1.
    let mut tcp5 = ipv4_tcp(
        SocketAddr::from((NIC, 41234)),
        SocketAddr::from((public, 80)),
        TCP_SYN,
        7000,
        0,
        &[],
    );
    tcp5[8] = 5;
    engine.ingest(&tcp5, 1_005);
    let out = wait_for_echo(&mut engine).await;
    let h = Ipv4Header::parse(&out[0]).unwrap();
    assert_eq!(h.source, public);
    assert_eq!(h.protocol, IPPROTO_TCP);
    let seg = &out[0][IPV4_HEADER_LEN..usize::from(h.total_len)];
    let tcp = TcpHeader::parse(seg).unwrap();
    assert_eq!(tcp.source_port, 80);
    assert_eq!(tcp.destination_port, 41234);
    assert_eq!(tcp.flags, TCP_RST | TCP_ACK);
    assert_eq!(u32::from_be_bytes(tcp.ack), 7001);

    // Confirm exact remaining TTLs sent to the exit node (1 for TTL=3, 3 for each TTL=5).
    assert_eq!(*host.routed_probe_ttls.lock().unwrap(), vec![1, 3, 3, 3]);
}

#[tokio::test]
async fn gated_expiry_matches_exact_deadlines_for_idle_refreshed_and_done_flows() {
    let host = Arc::new(MockHost::default());
    let mut config = RewriteConfig::new(NIC);
    config.tcp_idle_ms = 5_000;
    config.udp_idle_ms = 3_000;
    config.done_grace_ms = 500;
    let mut engine = engine(Arc::clone(&host), config);

    // Idle UDP flow: created at t=1000, expires at t=4000 (not 3999).
    let udp_idle_app = SocketAddr::from((NIC, 41_000));
    engine.ingest(&ipv4_udp(udp_idle_app, remote(), b"idle"), 1_000);
    // Active UDP flow: created at t=1000, refreshed at t=2500 -> expires at t=5500.
    let udp_active_app = SocketAddr::from((NIC, 41_001));
    engine.ingest(&ipv4_udp(udp_active_app, remote(), b"first"), 1_000);
    assert_eq!(engine.active_flows(), 2);
    assert_eq!(engine.poll_at(1_000), Some(4_000));

    // Refresh the active UDP flow at t=2500.
    engine.ingest(&ipv4_udp(udp_active_app, remote(), b"refresh"), 2_500);
    let _ = collect(&mut engine, 3_999);
    assert_eq!(engine.active_flows(), 2, "neither flow expires at 3999");

    // At t=4000, idle UDP expires; refreshed UDP survives with new deadline 5500.
    let _ = collect(&mut engine, 4_000);
    assert_eq!(engine.active_flows(), 1);
    assert_eq!(engine.poll_at(4_000), Some(5_500));

    let _ = collect(&mut engine, 5_499);
    assert_eq!(engine.active_flows(), 1, "refreshed flow lives until 5500");
    let _ = collect(&mut engine, 5_500);
    assert_eq!(engine.active_flows(), 0);
    assert_eq!(engine.poll_at(5_500), None);

    // TCP flow: created at t=10_000 (idle deadline 15_000), then TcpDone at t=11_000
    // shortens deadline to 11_500.
    let tcp_app = SocketAddr::from((NIC, 41_002));
    engine.ingest(&ipv4_tcp(tcp_app, remote(), TCP_SYN, 100, 0, &[]), 10_000);
    assert_eq!(engine.active_flows(), 1);
    assert_eq!(engine.poll_at(10_000), Some(15_000));

    engine.push_message(Message::TcpDone {
        app: tcp_app,
        remote: remote(),
    });
    let _ = collect(&mut engine, 11_000);
    assert_eq!(engine.active_flows(), 1);
    assert_eq!(engine.poll_at(11_000), Some(11_500));

    let _ = collect(&mut engine, 11_499);
    assert_eq!(engine.active_flows(), 1, "done flow lives through grace");
    let _ = collect(&mut engine, 11_500);
    assert_eq!(engine.active_flows(), 0, "done flow expires at done+grace");
    assert_eq!(engine.poll_at(11_500), None);
}

#[tokio::test]
async fn an_ipv6_tcp_flow_expires_when_no_other_flow_exists() {
    let mut engine = dual_engine(Arc::new(MockHost::default()));
    let idle = engine.config.tcp_idle_ms;
    engine.ingest(&ipv6_tcp(app6(), remote6(), TCP_SYN, 1_000, 0, &[]), 1_000);
    assert_eq!(engine.active_flows(), 1);
    assert_eq!(engine.poll_at(1_000), Some(1_000 + idle));
    let _ = collect(&mut engine, 999 + idle);
    assert_eq!(engine.active_flows(), 1);
    let packets = collect(&mut engine, 1_000 + idle);
    assert_eq!(engine.active_flows(), 0);
    // It was still being opened, so the reset answers its SYN.
    let (header, segment) = parse_v6(&packets[0]);
    let tcp = TcpHeader::parse(&segment).expect("TCP");
    assert_eq!(header.destination, app6().ip());
    assert_eq!(tcp.flags, TCP_RST | TCP_ACK);
    assert_eq!(u32::from_be_bytes(tcp.ack), 1_001);
    assert_valid_v6_checksum(&packets[0]);
}

/// Opens a flow whose application got the SYN-ACK, 4 bytes and the end of the
/// other side, all from sequence number 5000 on.
async fn half_closed_flow(engine: &mut RewriteTerminator) {
    engine.ingest(&ipv4_tcp(app(), remote(), TCP_SYN, 1_000, 0, &[]), 1_000);
    let injected = wait_for_echo(engine).await;
    let (header, segment) = parse(&injected[0]);
    let listener = TcpHeader::parse(&segment).expect("TCP").destination_port;
    let kernel = SocketAddr::from((NIC, listener));
    let identity = SocketAddr::from((header.source, APP_PORT));
    for (flags, seq, payload) in [
        (TCP_SYN | TCP_ACK, 5_000, &b""[..]),
        (TCP_ACK, 5_001, b"data"),
        (TCP_FIN | TCP_ACK, 5_005, b""),
        // Sent again, which takes nothing back.
        (TCP_ACK, 5_001, b"data"),
    ] {
        let packet = ipv4_tcp(kernel, identity, flags, seq, 1_001, payload);
        engine.ingest(&packet, 1_001);
    }
    assert_eq!(collect(engine, 1_001).len(), 4);
}

/// The one packet must be a reset the application's kernel takes: it carries the
/// very sequence number that is expected next.
fn assert_reset(packets: &[Vec<u8>]) {
    assert_eq!(packets.len(), 1);
    let (header, segment) = parse(&packets[0]);
    let tcp = TcpHeader::parse(&segment).expect("TCP");
    assert_eq!((header.source, tcp.source_port), (REMOTE, REMOTE_PORT));
    assert_eq!((header.destination, tcp.destination_port), (NIC, APP_PORT));
    assert_eq!(tcp.flags, TCP_RST);
    assert_eq!(u32::from_be_bytes(tcp.seq), 5_006);
    assert_valid_tcp(&packets[0]);
}

#[tokio::test]
async fn an_idle_tcp_flow_is_reset_when_it_expires() {
    let mut engine = default_engine(Arc::new(MockHost::default()));
    let idle = engine.config.tcp_idle_ms;
    half_closed_flow(&mut engine).await;
    assert!(collect(&mut engine, 1_000 + idle).is_empty());
    assert_reset(&collect(&mut engine, 1_001 + idle));
    assert_eq!(engine.active_flows(), 0);
}

#[tokio::test]
async fn a_tcp_flow_is_reset_before_its_route_goes() {
    let mut engine = default_engine(Arc::new(MockHost::default()));
    half_closed_flow(&mut engine).await;
    engine.reset(|address| address != IpAddr::V4(REMOTE));
    assert!(collect(&mut engine, 1_002).is_empty());
    engine.reset(|address| address == IpAddr::V4(REMOTE));
    assert_reset(&collect(&mut engine, 1_002));
    assert_eq!(engine.active_flows(), 0);
    assert_eq!(engine.poll_at(1_002), None);
}

#[tokio::test]
async fn an_ipv6_udp_flow_expires_when_no_other_flow_exists() {
    let mut engine = dual_engine(Arc::new(MockHost::default()));
    let idle = engine.config.udp_idle_ms;
    let datagram = build_udp_packet(app6(), remote6(), b"idle").expect("udp6");
    engine.ingest(&datagram, 1_000);
    assert_eq!(engine.active_flows(), 1);
    assert_eq!(engine.poll_at(1_000), Some(1_000 + idle));
    let _ = collect(&mut engine, 999 + idle);
    assert_eq!(engine.active_flows(), 1);
    let _ = collect(&mut engine, 1_000 + idle);
    assert_eq!(engine.active_flows(), 0);
}

#[tokio::test]
async fn poll_at_stays_accurate_after_refresh_and_removal() {
    let host = Arc::new(MockHost::default());
    let mut config = RewriteConfig::new(NIC);
    config.udp_idle_ms = 5_000;
    let mut engine = engine(Arc::clone(&host), config);

    let app1 = SocketAddr::from((NIC, 42_000));
    let app2 = SocketAddr::from((NIC, 42_001));
    engine.ingest(&ipv4_udp(app1, remote(), b"a"), 1_000);
    assert_eq!(engine.poll_at(1_000), Some(6_000));

    // Refresh app1 at t=3000 (true deadline 8000). At t=6000 next_expiry_ms is stale,
    // so poll_at(6_000) falls back to scanning and reports the refreshed deadline 8000.
    engine.ingest(&ipv4_udp(app1, remote(), b"b"), 3_000);
    assert_eq!(engine.poll_at(6_000), Some(8_000));

    // Polling at t=6000 advances next_expiry_ms without expiring app1.
    let _ = collect(&mut engine, 6_000);
    assert_eq!(engine.active_flows(), 1);
    assert_eq!(engine.poll_at(6_000), Some(8_000));

    // Removing the sole flow via UdpDone clears next_expiry_ms immediately.
    engine.push_message(Message::UdpDone {
        app: app1,
        remote: remote(),
        id: 0,
    });
    let _ = collect(&mut engine, 6_100);
    assert_eq!(engine.active_flows(), 0);
    assert_eq!(engine.poll_at(6_100), None);

    // Two flows: removing the earlier one leaves the later one; once polled at the
    // conservative deadline, poll_at advances to the surviving flow's deadline.
    engine.ingest(&ipv4_udp(app1, remote(), b"c"), 10_000);
    engine.ingest(&ipv4_udp(app2, remote(), b"d"), 12_000);
    engine.push_message(Message::UdpDone {
        app: app1,
        remote: remote(),
        id: 1,
    });
    let _ = collect(&mut engine, 12_500);
    assert_eq!(engine.active_flows(), 1);
    assert_eq!(engine.poll_at(15_000), Some(17_000));
    let _ = collect(&mut engine, 15_000);
    assert_eq!(engine.active_flows(), 1);
    assert_eq!(engine.poll_at(15_000), Some(17_000));
}

#[tokio::test]
async fn ipv6_tcp_without_configured_nic_v6_is_reset() {
    let host = Arc::new(MockHost::default());
    let mut engine = default_engine(host);
    let syn = ipv6_tcp(app6(), remote6(), TCP_SYN, 1_000, 0, &[]);
    engine.ingest(&syn, 1_000);
    let packets = collect(&mut engine, 1_000);
    assert_eq!(packets.len(), 1);
    assert_valid_v6_checksum(&packets[0]);
    let (header, segment) = parse_v6(&packets[0]);
    let tcp = TcpHeader::parse(&segment).expect("TCP");
    assert_eq!(header.source, REMOTE6);
    assert_eq!(header.destination, NIC6);
    assert_eq!(tcp.source_port, REMOTE_PORT);
    assert_eq!(tcp.destination_port, APP_PORT);
    assert_eq!(tcp.flags, TCP_RST | TCP_ACK);
    assert_eq!(u32::from_be_bytes(tcp.ack), 1_001);
    assert_eq!(engine.active_flows(), 0);
}

#[tokio::test]
async fn unresolved_udp_emits_icmp_error_for_ipv4_and_drops_silently_for_ipv6() {
    struct UnresolvingHost;
    impl RewriteHost for UnresolvingHost {
        fn resolve(&self, _address: IpAddr, _port: u16, _proto: Proto) -> Option<RewriteTarget> {
            None
        }
        fn dial_tcp(&self, _target: RewriteTarget, _port: u16) -> PeerFuture<Box<dyn PeerStream>> {
            Box::pin(std::future::pending())
        }
        fn open_udp(&self, _target: RewriteTarget, _port: u16) -> PeerFuture<UdpAssociation> {
            Box::pin(std::future::pending())
        }
    }

    let mut config = RewriteConfig::new(NIC);
    config.listen_address = Ipv4Addr::LOCALHOST;
    config.nic_address_v6 = Some(NIC6);
    config.listen_address_v6 = Some(Ipv6Addr::LOCALHOST);
    let mut engine = RewriteTerminator::new(
        config,
        Arc::new(UnresolvingHost),
        tokio::runtime::Handle::current(),
    )
    .expect("dual-stack rewrite config");

    // IPv4 unresolved UDP emits ICMP Destination Unreachable (Port Unreachable).
    engine.ingest(&ipv4_udp(app(), remote(), b"nope"), 1_000);
    let packets = collect(&mut engine, 1_000);
    assert_eq!(packets.len(), 1);
    let (header, icmp) = parse(&packets[0]);
    assert_eq!(header.protocol, IPPROTO_ICMP);
    assert_eq!(header.source, REMOTE);
    assert_eq!(header.destination, NIC);
    assert_eq!(icmp[0], 3, "destination unreachable");
    assert_eq!(icmp[1], 3, "port unreachable");
    assert_eq!(checksum(&packets[0][..IPV4_HEADER_LEN]), 0);
    assert_eq!(checksum(&icmp), 0);
    assert_eq!(engine.counters().2, 1);

    // IPv6 unresolved UDP drops silently without emitting ICMPv6.
    let v6_udp = build_udp_packet(app6(), remote6(), b"nope6").expect("udp6");
    engine.ingest(&v6_udp, 1_001);
    assert!(collect(&mut engine, 1_001).is_empty());
    assert_eq!(engine.counters().2, 2);
    assert_eq!(engine.active_flows(), 0);
}

#[tokio::test]
async fn public_ipv6_packets_are_rejected_immediately_with_adm_prohibited() {
    struct UnresolvingHost;
    impl RewriteHost for UnresolvingHost {
        fn resolve(&self, _address: IpAddr, _port: u16, _proto: Proto) -> Option<RewriteTarget> {
            None
        }
        fn dial_tcp(&self, _target: RewriteTarget, _port: u16) -> PeerFuture<Box<dyn PeerStream>> {
            Box::pin(std::future::pending())
        }
        fn open_udp(&self, _target: RewriteTarget, _port: u16) -> PeerFuture<UdpAssociation> {
            Box::pin(std::future::pending())
        }
    }

    let mut config = RewriteConfig::new(NIC);
    config.listen_address = Ipv4Addr::LOCALHOST;
    config.nic_address_v6 = Some(NIC6);
    config.listen_address_v6 = Some(Ipv6Addr::LOCALHOST);
    let mut engine = RewriteTerminator::new(
        config,
        Arc::new(UnresolvingHost),
        tokio::runtime::Handle::current(),
    )
    .expect("dual-stack rewrite config");

    let public_ip6: Ipv6Addr = "2606:4700:4700::1111".parse().unwrap();
    let public_dst = SocketAddr::from((public_ip6, 443));

    // Public IPv6 TCP SYN -> ICMPv6 Destination Unreachable (Administratively Prohibited).
    let syn = ipv6_tcp(app6(), public_dst, TCP_SYN, 42, 0, &[]);
    engine.ingest(&syn, 1_000);
    let packets = collect(&mut engine, 1_000);
    assert_eq!(packets.len(), 1);
    let (hdr, icmp) = parse_v6(&packets[0]);
    assert_eq!(hdr.next_header, IPPROTO_ICMPV6);
    assert_eq!(hdr.source, NIC6);
    assert_eq!(hdr.destination, NIC6);
    assert_eq!(icmp[0], ICMPV6_DEST_UNREACHABLE);
    assert_eq!(icmp[1], ICMPV6_CODE_ADM_PROHIBITED);
    assert_eq!(engine.active_flows(), 0);

    // Public IPv6 UDP -> ICMPv6 Destination Unreachable (Administratively Prohibited).
    let udp = build_udp_packet(app6(), SocketAddr::from((public_ip6, 53)), b"q").expect("udp6");
    engine.ingest(&udp, 1_001);
    let packets = collect(&mut engine, 1_001);
    assert_eq!(packets.len(), 1);
    let (hdr, icmp) = parse_v6(&packets[0]);
    assert_eq!(hdr.next_header, IPPROTO_ICMPV6);
    assert_eq!(icmp[0], ICMPV6_DEST_UNREACHABLE);
    assert_eq!(icmp[1], ICMPV6_CODE_ADM_PROHIBITED);
    assert_eq!(engine.active_flows(), 0);

    // Public IPv6 ICMPv6 Echo Request -> ICMPv6 Administratively Prohibited.
    let echo = ipv6_echo(NIC6, public_ip6, 64, 1, 1, b"ping");
    engine.ingest(&echo, 1_002);
    let packets = collect(&mut engine, 1_002);
    assert_eq!(packets.len(), 1);
    let (_, icmp) = parse_v6(&packets[0]);
    assert_eq!(icmp[0], ICMPV6_DEST_UNREACHABLE);
    assert_eq!(icmp[1], ICMPV6_CODE_ADM_PROHIBITED);

    // Public IPv6 ICMPv6 error must never trigger an error reply (RFC 4443).
    let mut outbound_err = ipv6_echo(NIC6, public_ip6, 64, 1, 1, b"err");
    outbound_err[IPV6_HEADER_LEN] = ICMPV6_DEST_UNREACHABLE;
    engine.ingest(&outbound_err, 1_003);
    assert!(collect(&mut engine, 1_003).is_empty());
}

#[tokio::test]
async fn close_exit_flows_drops_only_default_route_flows() {
    struct MixedExitHost;
    impl RewriteHost for MixedExitHost {
        fn resolve(&self, address: IpAddr, _port: u16, _proto: Proto) -> Option<RewriteTarget> {
            match address {
                IpAddr::V4(v4) if v4 == Ipv4Addr::new(1, 1, 1, 1) => {
                    Some(RewriteTarget::ViaRouters {
                        routers: vec![latchet_proto::identity::NodeId::from_bytes([0x11; 32])],
                        target: v4.to_string(),
                        exit: true,
                    })
                }
                IpAddr::V4(v4) if v4 == Ipv4Addr::new(10, 20, 0, 5) => {
                    Some(RewriteTarget::ViaRouters {
                        routers: vec![latchet_proto::identity::NodeId::from_bytes([0x22; 32])],
                        target: v4.to_string(),
                        exit: false,
                    })
                }
                other => Some(RewriteTarget::Address(other)),
            }
        }
        fn dial_tcp(&self, _target: RewriteTarget, _port: u16) -> PeerFuture<Box<dyn PeerStream>> {
            Box::pin(std::future::pending())
        }
        fn open_udp(&self, _target: RewriteTarget, _port: u16) -> PeerFuture<UdpAssociation> {
            Box::pin(std::future::pending())
        }
    }

    let mut config = RewriteConfig::new(NIC);
    config.listen_address = Ipv4Addr::LOCALHOST;
    let mut engine = RewriteTerminator::new(
        config,
        Arc::new(MixedExitHost),
        tokio::runtime::Handle::current(),
    )
    .expect("rewrite config");

    // 1. Default-route TCP SYN (exit = true)
    let exit_syn = ipv4_tcp(
        SocketAddr::from((NIC, 41001)),
        SocketAddr::from((Ipv4Addr::new(1, 1, 1, 1), 443)),
        TCP_SYN,
        1,
        0,
        &[],
    );
    engine.ingest(&exit_syn, 1_000);

    // 2. Default-route UDP datagram (exit = true)
    let exit_udp = build_udp_packet(
        SocketAddr::from((NIC, 41002)),
        SocketAddr::from((Ipv4Addr::new(1, 1, 1, 1), 53)),
        b"dns",
    )
    .expect("exit udp");
    engine.ingest(&exit_udp, 1_000);

    // 3. Narrower subnet-route TCP SYN (exit = false)
    let subnet_syn = ipv4_tcp(
        SocketAddr::from((NIC, 41003)),
        SocketAddr::from((Ipv4Addr::new(10, 20, 0, 5), 5432)),
        TCP_SYN,
        2,
        0,
        &[],
    );
    engine.ingest(&subnet_syn, 1_000);

    // 4. Direct peer TCP SYN (exit = false)
    let direct_syn = ipv4_tcp(
        SocketAddr::from((NIC, 41004)),
        SocketAddr::from((REMOTE, REMOTE_PORT)),
        TCP_SYN,
        3,
        0,
        &[],
    );
    engine.ingest(&direct_syn, 1_000);

    assert_eq!(engine.active_flows(), 4);
    let closed = engine.close_exit_flows();
    assert_eq!(closed, 2, "only the 2 default-route flows should close");
    assert_eq!(
        engine.active_flows(),
        2,
        "subnet and direct peer flows must remain active"
    );
    // The opening exit TCP flow must receive a TCP RST|ACK answering its SYN,
    // while subnet and direct peer flows receive nothing.
    let resets = collect(&mut engine, 1_001);
    assert_eq!(resets.len(), 1);
    let (header, segment) = parse(&resets[0]);
    let tcp = TcpHeader::parse(&segment).expect("TCP");
    assert_eq!(
        (header.source, tcp.source_port),
        (Ipv4Addr::new(1, 1, 1, 1), 443)
    );
    assert_eq!((header.destination, tcp.destination_port), (NIC, 41001));
    assert_eq!(tcp.flags, TCP_RST | TCP_ACK);
    assert_eq!(u32::from_be_bytes(tcp.ack), 2);
    assert_valid_tcp(&resets[0]);
}

#[tokio::test]
async fn close_exit_flows_resets_established_exit_tcp_flow_before_route_goes() {
    struct ExitAndDirectHost;
    impl RewriteHost for ExitAndDirectHost {
        fn resolve(&self, address: IpAddr, _port: u16, _proto: Proto) -> Option<RewriteTarget> {
            if address == IpAddr::V4(REMOTE) {
                Some(RewriteTarget::ViaRouters {
                    routers: vec![latchet_proto::identity::NodeId::from_bytes([0x11; 32])],
                    target: REMOTE.to_string(),
                    exit: true,
                })
            } else {
                Some(RewriteTarget::Address(address))
            }
        }
        fn dial_tcp(&self, _target: RewriteTarget, _port: u16) -> PeerFuture<Box<dyn PeerStream>> {
            Box::pin(async {
                let (a, _b) = tokio::io::duplex(64);
                Ok(Box::new(a) as Box<dyn PeerStream>)
            })
        }
        fn open_udp(&self, _target: RewriteTarget, _port: u16) -> PeerFuture<UdpAssociation> {
            Box::pin(std::future::pending())
        }
    }

    let mut config = RewriteConfig::new(NIC);
    config.listen_address = Ipv4Addr::LOCALHOST;
    let mut engine = RewriteTerminator::new(
        config,
        Arc::new(ExitAndDirectHost),
        tokio::runtime::Handle::current(),
    )
    .expect("rewrite config");

    // Established/half-closed default-route TCP flow (seq 5000..5006).
    half_closed_flow(&mut engine).await;

    // A direct peer flow that must stay open when exit flows are closed.
    let direct_peer = Ipv4Addr::new(100, 64, 0, 99);
    engine.ingest(
        &ipv4_tcp(
            SocketAddr::from((NIC, 42001)),
            SocketAddr::from((direct_peer, 8080)),
            TCP_SYN,
            10,
            0,
            &[],
        ),
        1_002,
    );
    let _ = wait_for_echo(&mut engine).await;
    assert_eq!(engine.active_flows(), 2);

    assert_eq!(engine.close_exit_flows(), 1);
    assert_reset(&collect(&mut engine, 1_003));
    assert_eq!(
        engine.active_flows(),
        1,
        "direct peer flow must remain active"
    );
}

/// The host picks the network of a flow while the engine takes the packet in.
/// Later the name behind the address can belong to another network.
#[tokio::test]
async fn a_flow_goes_to_the_network_that_had_the_address_when_it_began() {
    struct CountingHost(std::sync::atomic::AtomicUsize);
    impl RewriteHost for CountingHost {
        fn resolve(&self, address: IpAddr, _port: u16, _proto: Proto) -> Option<RewriteTarget> {
            Some(RewriteTarget::Address(address))
        }
        fn dial_tcp(&self, _target: RewriteTarget, _port: u16) -> PeerFuture<Box<dyn PeerStream>> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(std::future::pending())
        }
        fn open_udp(&self, _target: RewriteTarget, _port: u16) -> PeerFuture<UdpAssociation> {
            self.0.fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            Box::pin(std::future::pending())
        }
    }
    let host = Arc::new(CountingHost(Default::default()));
    let mut config = RewriteConfig::new(NIC);
    config.listen_address = Ipv4Addr::LOCALHOST;
    let mut engine = RewriteTerminator::new(
        config,
        Arc::clone(&host) as Arc<dyn RewriteHost>,
        tokio::runtime::Handle::current(),
    )
    .expect("rewrite config");
    let picked = || host.0.load(std::sync::atomic::Ordering::SeqCst);
    engine.ingest(&ipv4_tcp(app(), remote(), TCP_SYN, 1000, 0, &[]), 1_000);
    assert_eq!(picked(), 1);
    engine.ingest(&ipv4_udp(app(), remote(), b"x"), 1_000);
    assert_eq!(picked(), 2);
}

/// An engine whose host has one address besides those of the device, and the
/// list of the others.
fn engine_with_sources(
    host: MockHost,
    others: &[IpAddr],
) -> (RewriteTerminator, crate::source::tests::Interfaces) {
    let mut engine = dual_engine(Arc::new(host));
    let (sources, interfaces) = crate::source::tests::host(&[NIC.into(), NIC6.into()], others);
    engine.set_sources(sources);
    (engine, interfaces)
}

/// What starts something new, from `source`: a connection, the middle of an
/// unknown one, a datagram and an echo request.
fn first_packets(source: IpAddr) -> Vec<Vec<u8>> {
    let from = SocketAddr::from((source, APP_PORT));
    match source {
        IpAddr::V4(source) => vec![
            ipv4_tcp(from, remote(), TCP_SYN, 1000, 0, &[]),
            ipv4_tcp(from, remote(), TCP_ACK, 2000, 3000, &[]),
            ipv4_udp(from, remote(), b"x"),
            ipv4_echo(source, REMOTE, 7, 9, b"ping"),
        ],
        IpAddr::V6(source) => vec![
            ipv6_tcp(from, remote6(), TCP_SYN, 1000, 0, &[]),
            ipv6_tcp(from, remote6(), TCP_ACK, 2000, 3000, &[]),
            build_udp_packet(from, remote6(), b"x").expect("udp6"),
            ipv6_echo(source, REMOTE6, 64, 7, 9, b"ping"),
        ],
    }
}

const LAN: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::new(192, 0, 2, 10)),
    IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x10)),
];
const NEIGHBOUR: [IpAddr; 2] = [
    IpAddr::V4(Ipv4Addr::new(192, 0, 2, 11)),
    IpAddr::V6(Ipv6Addr::new(0x2001, 0xdb8, 0, 0, 0, 0, 0, 0x11)),
];

#[tokio::test]
async fn only_the_addresses_of_the_host_start_anything() {
    let host = || MockHost {
        ping_ok: true,
        ..MockHost::default()
    };
    for source in NEIGHBOUR {
        let (mut engine, _) = engine_with_sources(host(), &LAN);
        crate::source::tests::listed().await;
        for (index, packet) in first_packets(source).iter().enumerate() {
            engine.ingest(packet, 1_000);
            assert!(!engine.has_pending_work(), "{source} {index}");
            assert!(collect(&mut engine, 1_000).is_empty(), "{source} {index}");
            assert_eq!(engine.dropped, index as u64 + 1);
        }
    }
    for source in LAN.into_iter().chain([NIC.into(), NIC6.into()]) {
        let (mut engine, _) = engine_with_sources(host(), &LAN);
        crate::source::tests::listed().await;
        for packet in first_packets(source) {
            engine.ingest(&packet, 1_000);
        }
        assert_eq!(engine.active_flows(), 2, "{source}");
        assert_eq!(engine.probe_slots.in_flight(), 1, "{source}");
        assert_eq!(engine.dropped, 0, "{source}");
    }
}

#[tokio::test]
async fn a_probe_from_another_machine_is_not_answered() {
    let relayed = MockHost {
        ping_ok: true,
        route: Some(relay_route()),
        ..MockHost::default()
    };
    let (mut engine, _) = engine_with_sources(relayed, &LAN);
    crate::source::tests::listed().await;
    for source in NEIGHBOUR {
        for hop_limit in [1, 2] {
            for mut packet in first_packets(source) {
                match source {
                    IpAddr::V4(_) => packet = with_ttl(packet, hop_limit),
                    IpAddr::V6(_) => packet[7] = hop_limit,
                }
                engine.ingest(&packet, 1_000);
            }
        }
    }
    assert!(!engine.has_pending_work());
    assert!(collect(&mut engine, 1_000).is_empty());

    let routed = MockHost {
        exit_ping_ok: true,
        routed_path: Some(RoutedIcmpPath {
            router_ip: Some(REMOTE),
            relay: Some(latchet_proto::netmap::RelayId::parse("relay-a").expect("relay id")),
        }),
        ..MockHost::default()
    };
    let ttls = Arc::clone(&routed.routed_probe_ttls);
    let (mut engine, _) = engine_with_sources(routed, &LAN);
    crate::source::tests::listed().await;
    for ttl in 1..=4 {
        for packet in first_packets(NEIGHBOUR[0]) {
            engine.ingest(&with_ttl(packet, ttl), 1_000);
        }
    }
    assert!(!engine.has_pending_work());
    assert!(collect(&mut engine, 1_000).is_empty());
    assert!(ttls.lock().expect("lock").is_empty());
}

/// A roaming host: the flows from the address it gave up go on, and those from
/// its new one are taken after the packet that showed it.
#[tokio::test]
async fn the_addresses_of_the_host_may_change() {
    for (old, new) in LAN.into_iter().zip(NEIGHBOUR) {
        let (mut engine, interfaces) = engine_with_sources(MockHost::default(), &[old]);
        crate::source::tests::listed().await;
        let datagram = |source| first_packets(source).swap_remove(2);
        engine.ingest(&datagram(old), 1_000);
        assert_eq!(engine.active_flows(), 1);
        *interfaces.lock().expect("interfaces") = vec![new];
        engine.ingest(&datagram(new), 1_000);
        assert_eq!((engine.active_flows(), engine.dropped), (1, 1));
        crate::source::tests::listed().await;
        engine.ingest(&datagram(new), 1_000);
        engine.ingest(&datagram(old), 1_000);
        assert_eq!((engine.active_flows(), engine.dropped), (2, 1));
    }
}

/// A reply's share of a budget nothing else draws on.
fn room() -> (OwnedSemaphorePermit, OwnedSemaphorePermit) {
    let one = || {
        Arc::new(Semaphore::new(1))
            .try_acquire_owned()
            .expect("permit")
    };
    (one(), one())
}

#[tokio::test]
async fn a_full_udp_table_drops_the_flow_idle_longest() {
    let mut config = RewriteConfig::new(NIC);
    config.max_udp_flows = 2;
    let mut engine = engine(Arc::new(MockHost::default()), config);
    let from = |port| SocketAddr::from((NIC, port));
    let keys = |engine: &RewriteTerminator| {
        let mut ports: Vec<u16> = engine.udp.keys().map(|(app, _)| app.port()).collect();
        ports.sort_unstable();
        ports
    };
    engine.ingest(&ipv4_udp(from(5_000), remote(), b"x"), 0);
    engine.ingest(&ipv4_udp(from(5_001), remote(), b"x"), 10);
    engine.ingest(&ipv4_udp(from(5_000), remote(), b"x"), 20);
    engine.ingest(&ipv4_udp(from(5_002), remote(), b"x"), 30);
    assert_eq!(keys(&engine), [5_000, 5_002]);

    // The end of the dropped flow arrives after its ports are in use again.
    engine.ingest(&ipv4_udp(from(5_001), remote(), b"x"), 40);
    assert_eq!(keys(&engine), [5_001, 5_002]);
    engine.push_message(Message::UdpDone {
        app: from(5_001),
        remote: remote(),
        id: 1,
    });
    collect(&mut engine, 50);
    assert_eq!(keys(&engine), [5_001, 5_002], "the successor stays");
}

#[tokio::test]
async fn a_full_tcp_table_takes_a_new_flow_for_a_long_idle_one_only() {
    let mut config = RewriteConfig::new(NIC);
    config.max_tcp_flows = 1;
    let mut engine = engine(Arc::new(MockHost::default()), config);
    let from = |port| SocketAddr::from((NIC, port));
    let syn = |port| ipv4_tcp(from(port), remote(), TCP_SYN, 1000, 0, &[]);
    engine.ingest(&syn(5_000), 0);
    for flow in engine.tcp.values_mut() {
        flow.connecting = false;
    }
    engine.ingest(&syn(5_001), 1_000);
    let refused = collect(&mut engine, 1_000);
    assert_eq!(parse(&refused[0]).1[13] & TCP_RST, TCP_RST);
    assert!(engine.tcp.contains_key(&(from(5_000), remote())));

    engine.ingest(&syn(5_001), TCP_EVICT_IDLE_MS);
    let reset = collect(&mut engine, TCP_EVICT_IDLE_MS);
    assert_eq!(reset.len(), 1, "the dropped application is told");
    assert_eq!(parse(&reset[0]).1[13] & TCP_RST, TCP_RST);
    assert!(engine.tcp.contains_key(&(from(5_001), remote())));
    assert_eq!(engine.active_flows(), 1);
}

/// Opens one flow and returns the rewritten SYN meant for the kernel.
async fn syn_for_the_kernel(engine: &mut RewriteTerminator) -> Vec<u8> {
    engine.ingest(&ipv4_tcp(app(), remote(), TCP_SYN, 1000, 0, &[]), 1_000);
    wait_for_echo(engine).await.remove(0)
}

struct DialedHost;
impl RewriteHost for DialedHost {
    fn resolve(&self, address: IpAddr, _port: u16, _proto: Proto) -> Option<RewriteTarget> {
        Some(RewriteTarget::Address(address))
    }
    fn dial_tcp(&self, _target: RewriteTarget, _port: u16) -> PeerFuture<Box<dyn PeerStream>> {
        Box::pin(async {
            let (near, far) = tokio::io::duplex(64);
            // The peer stays silent and open for as long as the test runs.
            std::mem::forget(far);
            Ok(Box::new(near) as Box<dyn PeerStream>)
        })
    }
    fn open_udp(&self, _target: RewriteTarget, _port: u16) -> PeerFuture<UdpAssociation> {
        Box::pin(async { Err(io::Error::other("no UDP in this test")) })
    }
}

fn dialed_engine(mut config: RewriteConfig) -> RewriteTerminator {
    config.listen_address = Ipv4Addr::LOCALHOST;
    RewriteTerminator::new(
        config,
        Arc::new(DialedHost),
        tokio::runtime::Handle::current(),
    )
    .expect("rewrite config")
}

#[tokio::test]
async fn the_kernel_connection_of_a_flow_is_kept_alive() {
    let mut config = RewriteConfig::new(NIC);
    // A loopback range, so that the test can play the kernel's side.
    config.flow_identity_base = Ipv4Addr::new(127, 91, 0, 0);
    let mut engine = dialed_engine(config);
    let syn = syn_for_the_kernel(&mut engine).await;
    let (header, segment) = parse(&syn);
    let port = TcpHeader::parse(&segment).expect("TCP").destination_port;
    let socket = tokio::net::TcpSocket::new_v4().expect("socket");
    // Only some systems take any address of the loopback range.
    if socket
        .bind(SocketAddr::from((header.source, APP_PORT)))
        .is_err()
    {
        return;
    }
    let _kernel = socket
        .connect(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
        .await
        .expect("the rewrite listener");
    let local = format!("0100007F:{port:04X}");
    let mut timer = String::new();
    for _ in 0..100 {
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        let Ok(table) = std::fs::read_to_string("/proc/net/tcp") else {
            return;
        };
        timer = table
            .lines()
            .map(|line| line.split_whitespace().collect::<Vec<_>>())
            .find(|row| row[1] == local && row[3] == "01")
            .map(|row| row[5].to_owned())
            .unwrap_or_default();
        if timer.starts_with("02:") {
            break;
        }
    }
    assert!(timer.starts_with("02:"), "no keepalive timer: {timer:?}");
}

#[tokio::test(start_paused = true)]
async fn a_connection_the_application_gave_up_on_is_dropped() {
    let mut engine = dialed_engine(RewriteConfig::new(NIC));
    syn_for_the_kernel(&mut engine).await;
    tokio::time::sleep(ACCEPT_TIMEOUT + std::time::Duration::from_secs(1)).await;
    collect(&mut engine, 2_000);
    collect(&mut engine, 20_000);
    assert_eq!(engine.active_flows(), 0);
}

#[tokio::test]
async fn probes_do_not_keep_a_silent_flow_in_a_full_table() {
    let mut config = RewriteConfig::new(NIC);
    config.max_tcp_flows = 1;
    let mut engine = dialed_engine(config);
    syn_for_the_kernel(&mut engine).await;
    let probe = ipv4_tcp(app(), remote(), TCP_ACK, 1000, 1, &[]);
    engine.ingest(&probe, 200_000);
    collect(&mut engine, 200_000);
    let other = SocketAddr::from((NIC, APP_PORT + 1));
    let syn = ipv4_tcp(other, remote(), TCP_SYN, 1000, 0, &[]);
    engine.ingest(&syn, 1_000 + TCP_EVICT_IDLE_MS);
    let out = collect(&mut engine, 1_000 + TCP_EVICT_IDLE_MS);
    let (_, segment) = parse(&out[0]);
    let reset = TcpHeader::parse(&segment).expect("TCP");
    assert_eq!(reset.destination_port, APP_PORT, "the silent one goes");
}

#[tokio::test]
async fn a_name_lookup_does_not_hold_its_place_for_long() {
    let mut engine = default_engine(Arc::new(MockHost::default()));
    let resolver = SocketAddr::from((REMOTE, 53));
    engine.ingest(&ipv4_udp(app(), resolver, b"x"), 1_000);
    assert_eq!(engine.poll_at(1_000), Some(16_000));
}

#[tokio::test]
async fn a_slow_reader_gets_the_end_of_a_finished_response() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    const ANSWER: usize = 48 * 1024;

    struct AnsweringHost;
    impl RewriteHost for AnsweringHost {
        fn resolve(&self, address: IpAddr, _port: u16, _proto: Proto) -> Option<RewriteTarget> {
            Some(RewriteTarget::Address(address))
        }
        fn dial_tcp(&self, _target: RewriteTarget, _port: u16) -> PeerFuture<Box<dyn PeerStream>> {
            Box::pin(async {
                let (near, mut far) = tokio::io::duplex(ANSWER);
                far.write_all(&vec![7; ANSWER]).await?;
                far.shutdown().await?;
                // Kept open for reading, so that the other direction ends orderly.
                tokio::spawn(async move {
                    let _ = far.read_to_end(&mut Vec::new()).await;
                });
                Ok(Box::new(near) as Box<dyn PeerStream>)
            })
        }
        fn open_udp(&self, _target: RewriteTarget, _port: u16) -> PeerFuture<UdpAssociation> {
            Box::pin(async { Err(io::Error::other("no UDP in this test")) })
        }
    }

    let mut config = RewriteConfig::new(NIC);
    config.listen_address = Ipv4Addr::LOCALHOST;
    config.flow_identity_base = Ipv4Addr::new(127, 92, 0, 0);
    let mut engine = RewriteTerminator::new(
        config,
        Arc::new(AnsweringHost),
        tokio::runtime::Handle::current(),
    )
    .expect("rewrite config");
    let syn = syn_for_the_kernel(&mut engine).await;
    let (header, segment) = parse(&syn);
    let port = TcpHeader::parse(&segment).expect("TCP").destination_port;
    let socket = tokio::net::TcpSocket::new_v4().expect("socket");
    let _ = socket.set_recv_buffer_size(4096);
    let _ = socket.set_reuseaddr(true);
    if socket
        .bind(SocketAddr::from((header.source, APP_PORT)))
        .is_err()
    {
        return;
    }
    let mut kernel = socket
        .connect(SocketAddr::from((Ipv4Addr::LOCALHOST, port)))
        .await
        .expect("the rewrite listener");
    // Half-closed and not reading, as a piped tool that is busy.
    kernel.shutdown().await.expect("shutdown");
    tokio::time::sleep(std::time::Duration::from_millis(500)).await;
    collect(&mut engine, 2_000);
    collect(&mut engine, 60_000);
    assert_eq!(engine.active_flows(), 1, "the flow is still needed");

    let mut answer = Vec::new();
    kernel.read_to_end(&mut answer).await.expect("read");
    assert_eq!(answer.len(), ANSWER);
    tokio::time::sleep(std::time::Duration::from_millis(1_500)).await;
    collect(&mut engine, 61_000);
    collect(&mut engine, 90_000);
    assert_eq!(engine.active_flows(), 0);
}
