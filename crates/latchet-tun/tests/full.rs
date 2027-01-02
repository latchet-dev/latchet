//! What a phone's stack costs with its tables and buffers full, and the rate of
//! one download next to many quiet connections. In memory, no network.
//!
//! ```text
//! cargo test --release -p latchet-tun --test full -- --ignored --nocapture --test-threads=1
//! ```

use std::net::Ipv4Addr;
use std::time::{Duration, Instant};

use latchet_tun::{Config, Stack, TcpFlow};
use smoltcp::phy::ChecksumCapabilities;
use smoltcp::wire::{
    IpAddress, IpProtocol, Ipv4Packet, Ipv4Repr, TcpControl, TcpPacket, TcpRepr, TcpSeqNumber,
    UdpPacket, UdpRepr,
};
use tokio::io::AsyncWriteExt;

const APP: Ipv4Addr = Ipv4Addr::new(10, 233, 0, 1);
const OVERLAY: Ipv4Addr = Ipv4Addr::new(10, 233, 0, 0);
const REMOTE: Ipv4Addr = Ipv4Addr::new(10, 233, 0, 5);

fn ip(src: Ipv4Addr, dst: Ipv4Addr, protocol: IpProtocol, len: usize) -> Vec<u8> {
    let repr = Ipv4Repr {
        src_addr: src,
        dst_addr: dst,
        next_header: protocol,
        payload_len: len,
        hop_limit: 64,
    };
    let mut packet = vec![0u8; repr.buffer_len() + len];
    repr.emit(
        &mut Ipv4Packet::new_unchecked(&mut packet[..]),
        &ChecksumCapabilities::default(),
    );
    packet
}

fn tcp(port: u16, control: TcpControl, seq: u32, ack: Option<u32>, payload: &[u8]) -> Vec<u8> {
    let repr = TcpRepr {
        src_port: port,
        dst_port: 80,
        control,
        seq_number: TcpSeqNumber(seq as i32),
        ack_number: ack.map(|a| TcpSeqNumber(a as i32)),
        window_len: 65535,
        window_scale: None,
        max_seg_size: None,
        sack_permitted: false,
        sack_ranges: [None; 3],
        timestamp: None,
        payload,
    };
    let mut packet = ip(APP, REMOTE, IpProtocol::Tcp, repr.buffer_len());
    repr.emit(
        &mut TcpPacket::new_unchecked(&mut packet[20..]),
        &IpAddress::Ipv4(APP),
        &IpAddress::Ipv4(REMOTE),
        &ChecksumCapabilities::default(),
    );
    packet
}

fn udp(port: u16, remote_port: u16, payload: &[u8]) -> Vec<u8> {
    let mut packet = ip(APP, REMOTE, IpProtocol::Udp, 8 + payload.len());
    UdpRepr {
        src_port: port,
        dst_port: remote_port,
    }
    .emit(
        &mut UdpPacket::new_unchecked(&mut packet[20..]),
        &IpAddress::Ipv4(APP),
        &IpAddress::Ipv4(REMOTE),
        payload.len(),
        |buffer| buffer.copy_from_slice(payload),
        &ChecksumCapabilities::default(),
    );
    packet
}

fn poll(stack: &mut Stack) -> Vec<Vec<u8>> {
    let mut out = Vec::new();
    stack.poll(latchet_tun::now_ms(), &mut |packet| {
        out.push(packet.to_vec())
    });
    out
}

struct Open {
    flow: TcpFlow,
    port: u16,
    seq: u32,
    ack: u32,
}

fn open(stack: &mut Stack, port: u16) -> Open {
    stack.ingest(
        &tcp(port, TcpControl::Syn, 1_000, None, &[]),
        latchet_tun::now_ms(),
    );
    let ack = poll(stack)
        .iter()
        .find_map(|packet| {
            let tcp = TcpPacket::new_checked(&packet[20..]).ok()?;
            (tcp.syn() && tcp.dst_port() == port).then(|| tcp.seq_number().0 as u32 + 1)
        })
        .expect("SYN-ACK");
    stack.ingest(
        &tcp(port, TcpControl::None, 1_001, Some(ack), &[]),
        latchet_tun::now_ms(),
    );
    poll(stack);
    Open {
        flow: stack.take_tcp_flow().expect("flow"),
        port,
        seq: 1_001,
        ack,
    }
}

fn rss() -> usize {
    let status = std::fs::read_to_string("/proc/self/status").expect("Linux");
    let line = status
        .lines()
        .find(|l| l.starts_with("VmRSS:"))
        .expect("rss");
    let kb: usize = line
        .split_whitespace()
        .nth(1)
        .and_then(|n| n.parse().ok())
        .expect("number");
    kb * 1024
}

fn phone_extension() -> Config {
    let mut config = Config::new(OVERLAY, 24);
    config.max_connections = 256;
    config.max_pending_handshakes = 128;
    config.max_udp_associations = 256;
    config.tcp_rx_bytes = 8 * 1024;
    config.tcp_tx_bytes = 8 * 1024;
    config.app_buffer_bytes = 4 * 1024;
    config.flow_channel_len = 1;
    config.udp_rx_bytes = 2 * 1024;
    config.udp_tx_bytes = 4 * 1024;
    config.udp_queue_bytes = 1024 * 1024;
    config
}

#[tokio::test]
#[ignore = "a measurement"]
async fn measure_full_tables() {
    let config = match std::env::var("TABLES").as_deref() {
        Ok("default") => Config::new(OVERLAY, 24),
        _ => phone_extension(),
    };
    let (connections, flows) = (
        config.max_connections.min(1024),
        config.max_udp_associations.min(1024),
    );
    let start = rss();
    let mut stack = Stack::new(config).expect("stack");
    println!("empty stack: {} bytes", rss().saturating_sub(start));

    let mut open_flows: Vec<Open> = (0..connections)
        .map(|n| open(&mut stack, 10_000 + n as u16))
        .collect();
    let idle = rss().saturating_sub(start);
    println!(
        "{connections} idle connections: {} bytes each",
        idle / connections
    );

    // Neither side reads: fill everything on the way down and on the way up.
    for open in &mut open_flows {
        for _ in 0..16 {
            let write = open.flow.write_all(&[0xa5; 4096]);
            if tokio::time::timeout(Duration::from_millis(0), write)
                .await
                .is_err()
            {
                tokio::task::yield_now().await;
            }
            tokio::task::yield_now().await;
            poll(&mut stack);
        }
        for _ in 0..40 {
            let packet = tcp(
                open.port,
                TcpControl::None,
                open.seq,
                Some(open.ack),
                &[0x5a; 1400],
            );
            stack.ingest(&packet, latchet_tun::now_ms());
            open.seq = poll(&mut stack)
                .last()
                .and_then(|p| {
                    TcpPacket::new_checked(&p[20..])
                        .ok()
                        .map(|t| t.ack_number().0 as u32)
                })
                .unwrap_or(open.seq);
            tokio::task::yield_now().await;
        }
    }
    let full = rss().saturating_sub(start);
    println!(
        "{connections} full connections: {} bytes each, {full} together",
        full / connections
    );

    // Distinct remotes, so each flow has its own socket; nobody reads them.
    let mut held = Vec::new();
    for n in 0..flows {
        let packet = udp(20_000 + n as u16, 1_000 + n as u16, &[7; 1350]);
        stack.ingest(&packet, latchet_tun::now_ms());
        poll(&mut stack);
        held.extend(stack.take_udp_flow());
    }
    let opened = rss().saturating_sub(start);
    println!(
        "{flows} UDP flows with one datagram: {} bytes each",
        (opened - full) / flows
    );
    for _ in 0..8 {
        for (n, flow) in held.iter().enumerate() {
            let packet = udp(20_000 + n as u16, 1_000 + n as u16, &[7; 1350]);
            stack.ingest(&packet, latchet_tun::now_ms());
            poll(&mut stack);
            let send = flow.send(vec![0; 1350]);
            let _ = tokio::time::timeout(Duration::from_millis(0), send).await;
        }
    }
    let total = rss().saturating_sub(start);
    println!("everything full: {total} bytes");
}

/// One download of 100 MB next to `quiet` open connections, with an
/// application that acknowledges at once.
async fn download(mut config: Config, quiet: usize) {
    config.max_connections = config.max_connections.max(quiet + 1);
    let mut stack = Stack::new(config).expect("stack");
    let _quiet: Vec<Open> = (0..quiet)
        .map(|n| open(&mut stack, 10_000 + n as u16))
        .collect();
    let mut one = open(&mut stack, 60_000);
    const TOTAL: usize = 100 * 1024 * 1024;
    let mut flow = one.flow;
    let writer = tokio::spawn(async move {
        let chunk = vec![1u8; 16 * 1024];
        for _ in 0..TOTAL / chunk.len() {
            flow.write_all(&chunk).await.expect("write");
        }
        flow
    });
    let mut received = 0;
    let start = Instant::now();
    while received < TOTAL {
        tokio::task::yield_now().await;
        for packet in poll(&mut stack) {
            let Ok(tcp_packet) = TcpPacket::new_checked(&packet[20..]) else {
                continue;
            };
            let len = tcp_packet.payload().len();
            if tcp_packet.dst_port() != one.port || len == 0 {
                continue;
            }
            if tcp_packet.seq_number().0 as u32 == one.ack {
                one.ack = one.ack.wrapping_add(len as u32);
                received += len;
            }
            let ack = tcp(one.port, TcpControl::None, one.seq, Some(one.ack), &[]);
            stack.ingest(&ack, latchet_tun::now_ms());
        }
    }
    println!(
        "{quiet} quiet connections: {:.0} Mbit/s",
        TOTAL as f64 * 8.0 / 1e6 / start.elapsed().as_secs_f64()
    );
    drop(writer);
}

#[tokio::test]
#[ignore = "a measurement"]
async fn measure_download_rate() {
    for quiet in [0, 255] {
        print!("phone extension, ");
        download(phone_extension(), quiet).await;
    }
    for quiet in [0, 255, 1023] {
        print!("default, ");
        download(Config::new(OVERLAY, 24), quiet).await;
    }
}
