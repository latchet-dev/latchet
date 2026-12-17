// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Latchet contributors

//! Empirical PPS CPU measurement for peer-relay host forwarding.
//!
//! Run with:
//! `cargo test --release -p latchet-relay-core --test pps_cpu_bench -- --ignored --nocapture`

use std::net::{Ipv4Addr, SocketAddr, UdpSocket};
use std::time::{Duration, Instant};

use latchet_proto::identity::{NetworkId, NodeId};
use latchet_proto::netmap::PeerRelayTicketPayload;
use latchet_proto::relay::{auth_signing_input, Auth, Hello, RelayMessage, Send as RelaySend};
use latchet_proto::sign::peer_relay_ticket_signing_input;
use latchet_relay_core::{EngineAction, ForwardEngine, ForwardLimits, SourceKey};
use ring::signature::{Ed25519KeyPair, KeyPair};

const NOW: u64 = 1_760_000_000;

fn read_cpu_secs() -> f64 {
    let Ok(stat) = std::fs::read_to_string("/proc/self/stat") else {
        return 0.0;
    };
    let Some(after_comm) = stat.rsplit_once(')') else {
        return 0.0;
    };
    let fields: Vec<&str> = after_comm.1.split_whitespace().collect();
    if fields.len() < 13 {
        return 0.0;
    }
    let utime: u64 = fields[11].parse().unwrap_or(0);
    let stime: u64 = fields[12].parse().unwrap_or(0);
    (utime + stime) as f64 / 100.0
}

fn kp(seed: u8) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(&[seed; 32]).unwrap()
}

fn nid(k: &Ed25519KeyPair) -> NodeId {
    NodeId::from_bytes(k.public_key().as_ref().try_into().unwrap())
}

fn sign(k: &Ed25519KeyPair, input: &[u8]) -> [u8; 64] {
    let mut out = [0u8; 64];
    out.copy_from_slice(k.sign(input).as_ref());
    out
}

fn auth_client(
    engine: &mut ForwardEngine<()>,
    server: &Ed25519KeyPair,
    client: &Ed25519KeyPair,
    net: NetworkId,
    relay_id: NodeId,
    key: SourceKey,
) {
    let mut hello = RelayMessage::Hello(Hello {
        nonce: [1; 16],
        node: nid(client),
    })
    .encode()
    .unwrap();
    let EngineAction::Reply(ch_bytes) = engine
        .handle_in_place(key, &mut hello, 10, NOW, || ())
        .action
    else {
        panic!("expected CHALLENGE");
    };
    let RelayMessage::Challenge(ch) = RelayMessage::decode(&ch_bytes).unwrap() else {
        panic!("expected Challenge");
    };
    let payload = PeerRelayTicketPayload::new(nid(client), net, relay_id, NOW + 1800)
        .encode()
        .unwrap();
    let ticket_sig = sign(server, &peer_relay_ticket_signing_input(&payload));
    let node_sig = sign(client, &auth_signing_input(&ch.cookie, relay_id, [2; 16]));
    let mut auth = RelayMessage::Auth(Auth {
        nonce: [2; 16],
        node: nid(client),
        cookie: ch.cookie,
        ticket_payload: payload,
        ticket_sig,
        node_sig,
    })
    .encode()
    .unwrap();
    let EngineAction::Reply(ok_bytes) = engine
        .handle_in_place(key, &mut auth, 20, NOW, || ())
        .action
    else {
        panic!("expected AUTH_OK");
    };
    assert!(matches!(
        RelayMessage::decode(&ok_bytes).unwrap(),
        RelayMessage::AuthOk(_)
    ));
}

#[test]
#[ignore]
fn bench_pps_cpu_cost() {
    let server = kp(0x51);
    let relay = kp(0x52);
    let client_a = kp(0x61);
    let client_b = kp(0x62);
    let net = NetworkId::from_bytes([0x31; 16]);
    let relay_id = nid(&relay);

    // Use very high limits to measure unconstrained engine + UDP syscall cost.
    let mut limits = ForwardLimits::peer_relay_default();
    limits.total_bytes_per_sec = 0;
    limits.session_bytes_per_sec = 100 * 1024 * 1024 * 1024;
    limits.session_bytes_burst = 1024 * 1024 * 1024;
    limits.session_packets_per_sec = u32::MAX;
    limits.session_packets_burst = u32::MAX;

    let sock_tx = UdpSocket::bind("127.0.0.1:0").unwrap();
    let sock_rx = UdpSocket::bind("127.0.0.1:0").unwrap();
    sock_tx.set_nonblocking(true).unwrap();
    sock_rx.set_nonblocking(true).unwrap();
    let rx_addr = sock_rx.local_addr().unwrap();

    let mut engine =
        ForwardEngine::<()>::new_peer_relay(vec![nid(&server)], net, relay_id, &[0x52; 32], limits)
            .unwrap();

    let key_a = SourceKey::Udp(SocketAddr::from((Ipv4Addr::LOCALHOST, 40001)));
    let key_b = SourceKey::Udp(rx_addr);
    auth_client(&mut engine, &server, &client_a, net, relay_id, key_a);
    auth_client(&mut engine, &server, &client_b, net, relay_id, key_b);

    for &(payload_size, label) in &[
        (1usize, "1B-flood"),
        (64, "64B-interactive"),
        (1280, "1280B-bulk"),
    ] {
        let template = RelayMessage::Send(RelaySend {
            nonce: [7; 16],
            dst: nid(&client_b),
            payload: vec![0x40; payload_size],
        })
        .encode()
        .unwrap();

        // 1. Pure ForwardEngine::handle_in_place CPU cost (no socket syscall)
        let iters = 500_000usize;
        let mut buf = [0u8; 2048];
        let len = template.len();
        let c0 = read_cpu_secs();
        let t0 = Instant::now();
        let mut forwarded = 0u64;
        for i in 0..iters {
            buf[..len].copy_from_slice(&template);
            let out =
                engine.handle_in_place(key_a, &mut buf[..len], 100 + (i as u64 / 1000), NOW, || ());
            if let EngineAction::ForwardSlice { .. } = out.action {
                forwarded += 1;
            }
        }
        let dt = t0.elapsed();
        let dcpu = read_cpu_secs() - c0;
        let pps = forwarded as f64 / dt.as_secs_f64();
        let ns_per_pkt = dt.as_nanos() as f64 / forwarded as f64;
        println!(
            "[PPS pure-engine {label}] forwarded={forwarded} wall={:.1}ms cpu={:.1}ms pps={:.0} ns/pkt={:.1} max_throughput={:.1}MiB/s",
            dt.as_secs_f64() * 1000.0,
            dcpu * 1000.0,
            pps,
            ns_per_pkt,
            (pps * payload_size as f64) / (1024.0 * 1024.0),
        );

        // 2. Engine + real non-blocking UDP send_to syscall cost (draining rx periodically)
        let iters_udp = 200_000usize;
        let mut drain_buf = [0u8; 2048];
        let c1 = read_cpu_secs();
        let t1 = Instant::now();
        let mut sent = 0u64;
        let mut would_block = 0u64;
        for i in 0..iters_udp {
            buf[..len].copy_from_slice(&template);
            let out = engine.handle_in_place(
                key_a,
                &mut buf[..len],
                1000 + (i as u64 / 1000),
                NOW,
                || (),
            );
            if let EngineAction::ForwardSlice { start, end, .. } = out.action {
                match sock_tx.send_to(&buf[start..end], rx_addr) {
                    Ok(_) => sent += 1,
                    Err(_) => would_block += 1,
                }
            }
            if i % 32 == 0 {
                while sock_rx.recv(&mut drain_buf).is_ok() {}
            }
        }
        while sock_rx.recv(&mut drain_buf).is_ok() {}
        let dt1 = t1.elapsed();
        let dcpu1 = read_cpu_secs() - c1;
        let pps1 = sent as f64 / dt1.as_secs_f64();
        let cpu_per_10k_pps_pct = (dcpu1 / (sent as f64 / 10_000.0)) * 100.0;
        println!(
            "[PPS engine+udp {label}] sent={sent} wb={would_block} wall={:.1}ms cpu={:.1}ms pps={:.0} cpu_per_10k_pps={:.2}% max_throughput={:.1}MiB/s",
            dt1.as_secs_f64() * 1000.0,
            dcpu1 * 1000.0,
            pps1,
            cpu_per_10k_pps_pct,
            (pps1 * payload_size as f64) / (1024.0 * 1024.0),
        );
        let _ = Duration::ZERO;
    }
}
