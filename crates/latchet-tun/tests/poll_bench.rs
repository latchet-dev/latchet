//! Repeatable per-packet poll benchmark for `RewriteTerminator` and `Stack`.
//!
//! Opens 10 and 500 idle flows alongside one active flow and measures elapsed
//! time for 10,000 `poll` calls in release mode:
//!
//! ```text
//! cargo test --release -p latchet-tun --test poll_bench -- --nocapture
//! ```

use std::io;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Instant;

use latchet_proto::policy::Proto;
use latchet_tun::rewrite::PeerStream;
use latchet_tun::{
    Config, PeerFuture, RewriteConfig, RewriteHost, RewriteTarget, RewriteTerminator, Stack,
    TcpFlow, UdpAssociation,
};
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{
    IpAddress, IpProtocol, Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket, TcpRepr, TcpSeqNumber,
    UdpPacket, UdpRepr,
};
use tokio::sync::mpsc;

const NIC: Ipv4Addr = Ipv4Addr::new(100, 64, 0, 1);
const LOCAL_APP: Ipv4Addr = Ipv4Addr::new(10, 233, 0, 1);
const OVERLAY: Ipv4Addr = Ipv4Addr::new(10, 233, 0, 0);
const PREFIX_LEN: u8 = 24;
const REMOTE_IP: Ipv4Addr = Ipv4Addr::new(10, 233, 0, 5);
const REMOTE_PORT: u16 = 8000;
const WINDOW: u16 = 65535;

type HeldUdpChannels = (mpsc::Receiver<Vec<u8>>, mpsc::Sender<Vec<u8>>);

/// Host mock that keeps UDP associations open and idle for benchmarking.
#[derive(Default)]
struct BenchHost {
    held: Mutex<Vec<HeldUdpChannels>>,
}

impl RewriteHost for BenchHost {
    fn resolve(&self, address: IpAddr, _port: u16, _proto: Proto) -> Option<RewriteTarget> {
        Some(RewriteTarget::Address(address))
    }

    fn dial_tcp(&self, _target: RewriteTarget, _port: u16) -> PeerFuture<Box<dyn PeerStream>> {
        Box::pin(async { Err(io::Error::new(io::ErrorKind::ConnectionRefused, "unused")) })
    }

    fn open_udp(&self, _target: RewriteTarget, _port: u16) -> PeerFuture<UdpAssociation> {
        let (to_net_tx, to_net_rx) = mpsc::channel(4);
        let (from_net_tx, from_net_rx) = mpsc::channel(4);
        self.held.lock().unwrap().push((to_net_rx, from_net_tx));
        Box::pin(async move {
            Ok(UdpAssociation {
                to_network: to_net_tx,
                from_network: from_net_rx,
            })
        })
    }
}

fn udp_ipv4_packet(src: SocketAddr, dst: SocketAddr, payload: &[u8]) -> Vec<u8> {
    let (IpAddr::V4(src_ip), IpAddr::V4(dst_ip)) = (src.ip(), dst.ip()) else {
        panic!("expected IPv4 endpoints");
    };
    let udp_len = 8 + payload.len();
    let repr = Ipv4Repr {
        src_addr: src_ip,
        dst_addr: dst_ip,
        next_header: IpProtocol::Udp,
        payload_len: udp_len,
        hop_limit: 64,
    };
    let mut buffer = vec![0u8; repr.buffer_len() + udp_len];
    let checksums = ChecksumCapabilities::default();
    {
        let mut packet = Ipv4Packet::new_unchecked(&mut buffer[..]);
        repr.emit(&mut packet, &checksums);
        let udp_repr = UdpRepr {
            src_port: src.port(),
            dst_port: dst.port(),
        };
        let mut udp = UdpPacket::new_unchecked(packet.payload_mut());
        udp_repr.emit(
            &mut udp,
            &IpAddress::Ipv4(src_ip),
            &IpAddress::Ipv4(dst_ip),
            payload.len(),
            |buf| buf.copy_from_slice(payload),
            &checksums,
        );
    }
    buffer
}

fn tcp_ipv4_packet(
    src: SocketAddr,
    dst: SocketAddr,
    control: TcpControl,
    seq: u32,
    ack: Option<u32>,
    payload: &[u8],
) -> Vec<u8> {
    let (IpAddr::V4(src_ip), IpAddr::V4(dst_ip)) = (src.ip(), dst.ip()) else {
        panic!("expected IPv4 endpoints");
    };
    let tcp_repr = TcpRepr {
        src_port: src.port(),
        dst_port: dst.port(),
        control,
        seq_number: TcpSeqNumber(seq as i32),
        ack_number: ack.map(|n| TcpSeqNumber(n as i32)),
        window_len: WINDOW,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None, None, None],
        timestamp: None,
        payload,
    };
    let ipv4_repr = Ipv4Repr {
        src_addr: src_ip,
        dst_addr: dst_ip,
        next_header: IpProtocol::Tcp,
        payload_len: tcp_repr.buffer_len(),
        hop_limit: 64,
    };
    let mut buffer = vec![0u8; ipv4_repr.buffer_len() + tcp_repr.buffer_len()];
    let checksums = ChecksumCapabilities::default();
    {
        let mut ip = Ipv4Packet::new_unchecked(&mut buffer[..]);
        ipv4_repr.emit(&mut ip, &checksums);
        let mut tcp = TcpPacket::new_unchecked(ip.payload_mut());
        tcp_repr.emit(
            &mut tcp,
            &IpAddress::Ipv4(src_ip),
            &IpAddress::Ipv4(dst_ip),
            &checksums,
        );
    }
    buffer
}

fn parse_tcp(packet: &[u8]) -> Option<TcpRepr<'_>> {
    let ip = Ipv4Packet::new_checked(packet).ok()?;
    if ip.next_header() != IpProtocol::Tcp {
        return None;
    }
    let tcp = TcpPacket::new_checked(ip.payload()).ok()?;
    TcpRepr::parse(
        &tcp,
        &IpAddress::Ipv4(ip.src_addr()),
        &IpAddress::Ipv4(ip.dst_addr()),
        &ChecksumCapabilities::default(),
    )
    .ok()
}

fn poll_packets(stack: &mut Stack, now_ms: u64) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    stack.poll(now_ms, &mut |pkt| out.push(pkt.to_vec()));
    out
}

struct EstablishedFlow {
    _flow: TcpFlow,
    local: SocketAddr,
    remote: SocketAddr,
    client_next_seq: u32,
    peer_next_seq: u32,
}

fn establish(stack: &mut Stack, index: usize, now_ms: u64) -> EstablishedFlow {
    let local = SocketAddr::from((LOCAL_APP, 20_000 + index as u16));
    let remote = SocketAddr::from((REMOTE_IP, REMOTE_PORT));
    let client_seq = 1_000 + (index as u32) * 8;
    let syn = tcp_ipv4_packet(local, remote, TcpControl::Syn, client_seq, None, &[]);
    stack.ingest(&syn, now_ms);
    let replies = poll_packets(stack, now_ms);
    let syn_ack = replies
        .iter()
        .filter_map(|packet| parse_tcp(packet))
        .find(|repr| {
            repr.control == TcpControl::Syn
                && repr.dst_port == local.port()
                && repr.src_port == remote.port()
        })
        .expect("SYN-ACK");
    let peer_next_seq = syn_ack.seq_number.0 as u32 + 1;
    let ack = tcp_ipv4_packet(
        local,
        remote,
        TcpControl::None,
        client_seq + 1,
        Some(peer_next_seq),
        &[],
    );
    stack.ingest(&ack, now_ms);
    let _ = poll_packets(stack, now_ms);
    let flow = stack.take_tcp_flow().expect("established TcpFlow");
    EstablishedFlow {
        _flow: flow,
        local,
        remote,
        client_next_seq: client_seq + 1,
        peer_next_seq,
    }
}

async fn bench_rewrite(idle_flows: usize, iterations: usize) -> f64 {
    let host = Arc::new(BenchHost::default());
    let mut config = RewriteConfig::new(NIC);
    config.listen_address = Ipv4Addr::LOCALHOST;
    config.max_udp_flows = idle_flows + 16;
    config.udp_idle_ms = 600_000;
    let mut engine = RewriteTerminator::new(config, host, tokio::runtime::Handle::current())
        .expect("rewrite terminator");

    let remote = SocketAddr::from((REMOTE_IP, REMOTE_PORT));
    let active_app = SocketAddr::from((NIC, 19_999));
    let active_pkt = udp_ipv4_packet(active_app, remote, b"active");
    engine.ingest(&active_pkt, 1_000);

    for i in 0..idle_flows {
        let app = SocketAddr::from((NIC, 20_000 + i as u16));
        let pkt = udp_ipv4_packet(app, remote, b"idle");
        engine.ingest(&pkt, 1_000);
    }
    engine.poll(1_000, &mut |_| {});
    tokio::task::yield_now().await;
    assert_eq!(engine.active_flows(), idle_flows + 1);

    let start = Instant::now();
    for i in 0..iterations {
        let now_ms = 1_001 + (i as u64 % 500);
        engine.ingest(&active_pkt, now_ms);
        engine.poll(now_ms, &mut |_| {});
        let _ = engine.poll_at(now_ms);
    }
    let elapsed = start.elapsed();
    elapsed.as_secs_f64() * 1_000_000.0 / iterations as f64
}

fn bench_stack(idle_flows: usize, iterations: usize) -> f64 {
    let mut config = Config::new(OVERLAY, PREFIX_LEN);
    config.max_connections = config.max_connections.max(idle_flows + 16);
    let mut stack = Stack::new(config).expect("stack");

    let active = establish(&mut stack, 0, 0);
    let mut idle = Vec::with_capacity(idle_flows);
    for i in 0..idle_flows {
        idle.push(establish(&mut stack, i + 1, 0));
    }

    let active_ack = tcp_ipv4_packet(
        active.local,
        active.remote,
        TcpControl::None,
        active.client_next_seq,
        Some(active.peer_next_seq),
        &[],
    );

    let start = Instant::now();
    for i in 0..iterations {
        let now_ms = 1 + (i as u64 % 500);
        stack.ingest(&active_ack, now_ms);
        stack.poll(now_ms, &mut |_| {});
    }
    let elapsed = start.elapsed();
    drop(idle);
    drop(active);
    elapsed.as_secs_f64() * 1_000_000.0 / iterations as f64
}

#[tokio::test]
async fn poll_cost_with_idle_flows() {
    let (counts, iterations) = if cfg!(debug_assertions) {
        ([10usize, 50usize], 500usize)
    } else {
        ([10usize, 500usize], 10_000usize)
    };

    for &idle in &counts {
        let rewrite_us = bench_rewrite(idle, iterations).await;
        let stack_us = bench_stack(idle, iterations);
        println!(
            "idle={idle:3} iters={iterations}: RewriteTerminator::poll = {rewrite_us:.3} us/pkt, Stack::poll = {stack_us:.3} us/pkt"
        );
    }
}
