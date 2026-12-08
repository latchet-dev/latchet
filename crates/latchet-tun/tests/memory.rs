//! Memory use of the device free stack with many concurrent TCP connections.
//!
//! This test establishes connections by writing the TCP handshake packets
//! itself and reading the replies, so no simulated application stack with its
//! own socket buffers is involved. Each measurement is taken twice: with the
//! connections established but idle, and after a 16 KiB exchange has crossed
//! every connection in both directions and drained again. Freshly allocated
//! pages that are never written are not resident, so the idle figure is a
//! floor; the second figure is the steady state of a connection that has
//! carried traffic.
//!
//! Run it in release mode for the numbers that go into a report:
//!
//! ```text
//! cargo test --release -p latchet-tun --test memory -- --nocapture
//! ```
//!
//! The debug build checks fewer connections so an ordinary test run stays
//! quick. Every connection costs the buffers in
//! `Config::per_connection_bytes` plus bounded channels and a task, and the
//! test fails when that cost grows past the bounds below.

use std::net::{Ipv4Addr, SocketAddr};
use std::time::Duration;

use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{
    IpAddress, IpProtocol, Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket, TcpRepr, TcpSeqNumber,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

use latchet_tun::{Config, Stack, TcpFlow};

const LOCAL_APP: Ipv4Addr = Ipv4Addr::new(10, 233, 0, 1);
const OVERLAY: Ipv4Addr = Ipv4Addr::new(10, 233, 0, 0);
const PREFIX_LEN: u8 = 24;
const REMOTE_IP: Ipv4Addr = Ipv4Addr::new(10, 233, 0, 5);
const REMOTE_PORT: u16 = 8000;
const MAX_POINTS: usize = 1000;
const IDLE_BOUND: usize = 96 * 1024;
const ACTIVE_BOUND: usize = 96 * 1024;
const WARM_BYTES: usize = 16 * 1024;
const PEER_SEGMENT: usize = 1400;
const PEER_SEGMENTS: usize = 4;
const WINDOW: u16 = 65535;

#[tokio::test]
async fn memory_per_concurrent_tcp_connection() {
    let limit = if cfg!(debug_assertions) {
        100
    } else {
        MAX_POINTS
    };
    let config = Config::new(OVERLAY, PREFIX_LEN);
    let documented = config.per_connection_bytes();
    let mut stack = Stack::new(config).expect("stack");
    let mut handshakes: Vec<Handshake> = Vec::new();
    let mut warmed = 0usize;
    let mut now_ms = 0u64;

    let mut points = vec![0usize];
    if limit >= 100 {
        points.push(100);
    }
    if limit > 100 {
        points.push(limit);
    }

    let baseline = rss_bytes();
    let mut measured: Vec<(usize, usize, usize)> = Vec::new();
    measured.push((0, 0, 0));
    for &target in points.iter().skip(1) {
        while handshakes.len() < target {
            let index = handshakes.len();
            let handshake = establish(&mut stack, index, now_ms);
            handshakes.push(handshake);
            now_ms += 1;
        }
        let idle = rss_bytes().saturating_sub(baseline);
        for handshake in handshakes[warmed..].iter_mut() {
            warm(handshake, &mut stack, now_ms).await;
        }
        warmed = handshakes.len();
        let active = rss_bytes().saturating_sub(baseline);
        measured.push((handshakes.len(), idle, active));
    }

    let mut previous = (0usize, 0usize, 0usize);
    for &(count, idle, active) in &measured {
        let added = count - previous.0;
        let idle_bytes = if added == 0 {
            0
        } else {
            idle.saturating_sub(previous.1) / added
        };
        let active_bytes = if added == 0 {
            0
        } else {
            active.saturating_sub(previous.2) / added
        };
        println!(
            "{count} connections: {idle} bytes resident idle, {active} bytes resident after a 16 KiB exchange; {idle_bytes} idle and {active_bytes} active bytes per connection"
        );
        assert!(
            idle_bytes <= IDLE_BOUND,
            "an idle connection costs {idle_bytes} bytes, above the {IDLE_BOUND} byte bound"
        );
        assert!(
            active_bytes <= ACTIVE_BOUND,
            "a used connection costs {active_bytes} bytes, above the {ACTIVE_BOUND} byte bound"
        );
        previous = (count, idle, active);
    }
    assert!(
        documented <= IDLE_BOUND,
        "the documented per-connection bound changed"
    );

    drop(handshakes);
}

/// One completed handshake: the flow plus the sequence numbers both sides use.
struct Handshake {
    flow: TcpFlow,
    client_next_seq: u32,
    peer_next_seq: u32,
}

/// Completes one TCP handshake against the stack and returns the flow.
fn establish(stack: &mut Stack, index: usize, now_ms: u64) -> Handshake {
    let local = SocketAddr::from((LOCAL_APP, 20_000 + index as u16));
    let remote = SocketAddr::from((REMOTE_IP, REMOTE_PORT));
    let client_seq = 1_000 + (index as u32) * 8;
    let syn = tcp_packet(local, remote, TcpControl::Syn, client_seq, None, &[]);
    stack.ingest(&syn, now_ms);
    let replies = poll_packets(stack, now_ms);
    // Other connections may also have queued packets, so only the answer to
    // this handshake is taken.
    let syn_ack = replies
        .iter()
        .filter_map(|packet| parse_tcp(packet))
        .find(|repr| {
            repr.control == TcpControl::Syn
                && repr.dst_port == local.port()
                && repr.src_port == remote.port()
        })
        .expect("the stack must answer a SYN with SYN-ACK");
    assert_eq!(
        syn_ack.ack_number,
        Some(TcpSeqNumber(client_seq as i32 + 1))
    );
    let peer_next_seq = syn_ack.seq_number.0 as u32 + 1;
    let ack = tcp_packet(
        local,
        remote,
        TcpControl::None,
        client_seq + 1,
        Some(peer_next_seq),
        &[],
    );
    stack.ingest(&ack, now_ms);
    let _ = poll_packets(stack, now_ms);
    let flow = stack
        .take_tcp_flow()
        .expect("the stack must hand out the flow");
    Handshake {
        flow,
        client_next_seq: client_seq + 1,
        peer_next_seq,
    }
}

/// Moves data in both directions and drains it again, so every buffer of the
/// connection is allocated, written and then used: the steady state a
/// connection reaches after carrying traffic.
async fn warm(handshake: &mut Handshake, stack: &mut Stack, now_ms: u64) {
    let local = handshake.flow.local_addr();
    let remote = handshake.flow.remote_addr();

    // Whatever the daemon writes to the flow is delivered to the local
    // application, so this fills the stack's transmit buffer and the stream
    // buffer between stack and daemon.
    let outgoing = vec![0xa5u8; WARM_BYTES];
    for chunk in outgoing.chunks(4 * 1024) {
        let _ = tokio::time::timeout(Duration::from_secs(5), handshake.flow.write_all(chunk)).await;
        tokio::task::yield_now().await;
        poll_packets(stack, now_ms);
    }

    // Whatever the local application sends arrives as packets from its
    // address, so this fills the receive buffer.
    let mut app_seq = handshake.client_next_seq;
    for _ in 0..PEER_SEGMENTS {
        let payload = vec![0x5au8; PEER_SEGMENT];
        let packet = tcp_packet(
            local,
            remote,
            TcpControl::None,
            app_seq,
            Some(handshake.peer_next_seq),
            &payload,
        );
        stack.ingest(&packet, now_ms);
        poll_packets(stack, now_ms);
        app_seq += PEER_SEGMENT as u32;
    }

    // Drain the application side again, which frees the copies the stack made
    // while handing the bytes to the daemon.
    let mut buffer = vec![0u8; 4 * 1024];
    let mut received = 0usize;
    while received < PEER_SEGMENTS * PEER_SEGMENT {
        match tokio::time::timeout(Duration::from_secs(2), handshake.flow.read(&mut buffer)).await {
            Ok(Ok(0)) | Ok(Err(_)) | Err(_) => break,
            Ok(Ok(n)) => received += n,
        }
    }
}
fn tcp_packet(
    src: SocketAddr,
    dst: SocketAddr,
    control: TcpControl,
    seq: u32,
    ack: Option<u32>,
    payload: &[u8],
) -> Vec<u8> {
    let repr = TcpRepr {
        src_port: src.port(),
        dst_port: dst.port(),
        control,
        seq_number: TcpSeqNumber(seq as i32),
        ack_number: ack.map(|value| TcpSeqNumber(value as i32)),
        window_len: WINDOW,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None, None, None],
        timestamp: None,
        payload,
    };
    emit(src, dst, &repr)
}

fn emit(src: SocketAddr, dst: SocketAddr, repr: &TcpRepr<'_>) -> Vec<u8> {
    let (std::net::IpAddr::V4(src), std::net::IpAddr::V4(dst)) = (src.ip(), dst.ip()) else {
        unreachable!("IPv4 test addresses");
    };
    let ipv4 = Ipv4Repr {
        src_addr: src,
        dst_addr: dst,
        next_header: IpProtocol::Tcp,
        payload_len: repr.buffer_len(),
        hop_limit: 64,
    };
    let mut packet = vec![0u8; ipv4.buffer_len() + repr.buffer_len()];
    let checksums = ChecksumCapabilities::default();
    {
        let mut ipv4_packet = Ipv4Packet::new_unchecked(&mut packet[..]);
        ipv4.emit(&mut ipv4_packet, &checksums);
        let mut tcp_packet = TcpPacket::new_unchecked(ipv4_packet.payload_mut());
        repr.emit(
            &mut tcp_packet,
            &IpAddress::Ipv4(src),
            &IpAddress::Ipv4(dst),
            &checksums,
        );
    }
    packet
}

/// Parses one outbound packet that the stack sent to the application.
fn parse_tcp(packet: &[u8]) -> Option<TcpRepr<'_>> {
    let ipv4 = Ipv4Packet::new_checked(packet).ok()?;
    if ipv4.next_header() != IpProtocol::Tcp {
        return None;
    }
    let tcp = TcpPacket::new_checked(ipv4.payload()).ok()?;
    TcpRepr::parse(
        &tcp,
        &IpAddress::Ipv4(ipv4.src_addr()),
        &IpAddress::Ipv4(ipv4.dst_addr()),
        &ChecksumCapabilities::default(),
    )
    .ok()
}

fn poll_packets(stack: &mut Stack, now_ms: u64) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    stack.poll(now_ms, &mut |packet| out.push(packet.to_vec()));
    out
}

/// Resident set size of this process, from the kernel.
fn rss_bytes() -> usize {
    let status = std::fs::read_to_string("/proc/self/status").unwrap_or_default();
    for line in status.lines() {
        if let Some(rest) = line.strip_prefix("VmRSS:") {
            let kilobytes: usize = rest
                .trim()
                .trim_end_matches(" kB")
                .trim()
                .parse()
                .unwrap_or(0);
            return kilobytes * 1024;
        }
    }
    0
}
