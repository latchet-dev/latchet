// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! Forwarding over real UDP sockets: opaque payloads, network separation,
//! PEER_GONE, the per-session limits and session expiry.

mod support;

use latchet_proto::identity::{NetworkId, NodeId};
use latchet_proto::relay::{
    AuthErr, AuthErrCode, AuthOk, KeepaliveAck, PeerGone, Recv, RelayMessage,
};
use latchet_relay::RelayLimits;
use support::{expect_peer_gone, expect_recv, network, Cluster, RECV_TIMEOUT};

const MARKER: &[u8] = b"latchet-plaintext-marker-9f3c1d";

async fn authenticated_pair(cluster: &Cluster) -> (support::TestNode, support::TestNode) {
    let sender = cluster.node(0x41, network()).await;
    let receiver = cluster.node(0x42, network()).await;
    sender
        .authenticate(cluster, 3600)
        .await
        .expect("sender auth");
    receiver
        .authenticate(cluster, 3600)
        .await
        .expect("receiver auth");
    (sender, receiver)
}

#[tokio::test]
async fn a_payload_is_forwarded_between_two_authenticated_nodes() {
    let cluster = Cluster::start().await;
    let (sender, receiver) = authenticated_pair(&cluster).await;
    sender
        .send_payload(cluster.udp(), receiver.id, b"first payload")
        .await;
    let recv = expect_recv(receiver.recv_message().await.expect("recv"));
    assert_eq!(recv.src, sender.id);
    assert_eq!(recv.payload, b"first payload");
    // The sender never receives its own payload back.
    sender.expect_silence().await;
}

#[tokio::test]
async fn the_relay_never_echoes_or_copies_payload_bytes_into_other_messages() {
    let cluster = Cluster::start().await;
    let (sender, receiver) = authenticated_pair(&cluster).await;
    for sequence in 0u8..3 {
        let mut payload = MARKER.to_vec();
        payload.push(sequence);
        sender
            .send_payload(cluster.udp(), receiver.id, &payload)
            .await;
    }
    // Everything the receiver gets is a RECV carrying the marker.
    let mut forwarded = 0;
    for _ in 0..3 {
        let (bytes, from) = receiver.recv_raw().await.expect("recv");
        assert_eq!(from, cluster.udp());
        assert!(
            bytes.windows(MARKER.len()).any(|window| window == MARKER),
            "the forwarded message lost the payload"
        );
        let recv = expect_recv(RelayMessage::decode(&bytes).expect("decode"));
        assert_eq!(recv.src, sender.id);
        forwarded += 1;
    }
    assert_eq!(forwarded, 3);
    // The sender receives nothing back: no payload, echo, error, or derived
    // relay message.
    if let Some((bytes, _from)) = sender.recv_raw().await {
        assert!(
            !bytes.windows(MARKER.len()).any(|window| window == MARKER),
            "the relay sent payload bytes back to the sender"
        );
        panic!(
            "the relay sent {} unexpected bytes to the sender",
            bytes.len()
        );
    }
}

#[tokio::test]
async fn an_unknown_destination_produces_one_peer_gone_per_second() {
    let cluster = Cluster::start().await;
    let sender = cluster.node(0x43, network()).await;
    sender.authenticate(&cluster, 3600).await.expect("auth");
    let missing = NodeId::from_bytes([0xee; 32]);
    let nonce = [0x91; 16];
    let send = latchet_proto::relay::Send::encode_parts(nonce, &missing, b"nobody home")
        .expect("SEND encodes");
    sender.send_raw(cluster.udp(), &send).await;
    assert!(
        matches!(sender.recv_message().await, Some(RelayMessage::PeerGone(gone))
        if (gone.nonce, gone.dst) == (nonce, missing))
    );
    // The same pair is not answered twice within a second.
    sender
        .send_payload(cluster.udp(), missing, b"nobody home")
        .await;
    sender.expect_silence().await;
    cluster.clock.advance(1);
    sender
        .send_payload(cluster.udp(), missing, b"nobody home")
        .await;
    assert!(matches!(
        sender.recv_message().await,
        Some(RelayMessage::PeerGone(_))
    ));
}

#[tokio::test]
async fn peer_gone_is_limited_per_source_address() {
    let cluster = Cluster::start().await;
    let sender = cluster.node(0x44, network()).await;
    sender.authenticate(&cluster, 3600).await.expect("auth");
    let mut answered = 0;
    for byte in 0u8..30 {
        let missing = NodeId::from_bytes([byte; 32]);
        sender
            .send_payload(cluster.udp(), missing, b"nobody home")
            .await;
        if matches!(sender.recv_message().await, Some(RelayMessage::PeerGone(_))) {
            answered += 1;
        }
    }
    assert_eq!(answered, 10);
}

#[tokio::test]
async fn traffic_never_crosses_into_another_network() {
    let cluster = Cluster::start().await;
    let sender = cluster.node(0x45, NetworkId::from_bytes([0x31; 16])).await;
    let other = cluster.node(0x46, NetworkId::from_bytes([0x32; 16])).await;
    sender
        .authenticate(&cluster, 3600)
        .await
        .expect("sender auth");
    other
        .authenticate(&cluster, 3600)
        .await
        .expect("other auth");
    sender
        .send_payload(cluster.udp(), other.id, b"different network")
        .await;
    assert_eq!(
        expect_peer_gone(sender.recv_message().await.expect("peer gone")),
        other.id
    );
    other.expect_silence().await;
}

#[tokio::test]
async fn a_node_key_can_receive_in_two_networks_at_once() {
    let cluster = Cluster::start().await;
    let net_a = network();
    let net_b = NetworkId::from_bytes([0x32; 16]);
    let receiver_a = cluster.node(0x46, net_a).await;
    let receiver_b = cluster.node(0x46, net_b).await;
    let sender_a = cluster.node(0x47, net_a).await;
    let sender_b = cluster.node(0x47, net_b).await;
    for node in [&receiver_a, &receiver_b, &sender_a, &sender_b] {
        node.authenticate(&cluster, 3600).await.unwrap();
    }

    sender_a
        .send_payload(cluster.udp(), receiver_a.id, b"network a")
        .await;
    sender_b
        .send_payload(cluster.udp(), receiver_b.id, b"network b")
        .await;
    assert_eq!(
        expect_recv(receiver_a.recv_message().await.unwrap()).payload,
        b"network a"
    );
    assert_eq!(
        expect_recv(receiver_b.recv_message().await.unwrap()).payload,
        b"network b"
    );
}

/// Limits with a small packet budget the test can actually observe.
///
/// The shipped burst is far more datagrams than a loopback socket buffers, so a
/// test that fills the shipped bucket measures socket drops instead of the
/// limiter. The shipped values are pinned by the relay configuration tests.
fn observable_limits() -> RelayLimits {
    RelayLimits {
        session_packets_per_sec: 500,
        session_packets_burst: 100,
        ..RelayLimits::default()
    }
}

#[tokio::test]
async fn forwarding_is_rate_limited_and_the_session_stays_authenticated() {
    let limits = observable_limits();
    let cluster = Cluster::start_with(limits).await;
    let (sender, receiver) = authenticated_pair(&cluster).await;
    for sequence in 0..(limits.session_packets_burst * 2) {
        let payload = format!("packet-{sequence}").into_bytes();
        sender
            .send_payload(cluster.udp(), receiver.id, &payload)
            .await;
    }
    let mut forwarded = 0;
    while receiver.recv_raw().await.is_some() {
        forwarded += 1;
    }
    assert_eq!(forwarded, limits.session_packets_burst);

    // The session is still authenticated: a keepalive is answered once the
    // bucket has refilled, without a new AUTH.
    cluster.clock.advance(1);
    sender.keepalive(cluster.udp()).await;
    assert!(matches!(
        sender.recv_message().await,
        Some(RelayMessage::KeepaliveAck(_))
    ));
    sender
        .send_payload(cluster.udp(), receiver.id, b"after the burst")
        .await;
    let recv = expect_recv(receiver.recv_message().await.expect("recv"));
    assert_eq!(recv.payload, b"after the burst");
}

#[tokio::test]
async fn control_messages_share_the_session_packet_budget() {
    let limits = observable_limits();
    let cluster = Cluster::start_with(limits).await;
    let sender = cluster.node(0x4a, network()).await;
    sender.authenticate(&cluster, 3600).await.expect("auth");
    for _ in 0..limits.session_packets_burst {
        sender.keepalive(cluster.udp()).await;
    }
    let mut answered = 0;
    while sender.recv_message().await.is_some() {
        answered += 1;
    }
    // Every message costs one packet token, so control traffic cannot be used
    // to make the relay answer faster than the forwarding budget allows.
    assert_eq!(answered, limits.session_packets_burst);
    cluster.clock.advance(1);
    sender.keepalive(cluster.udp()).await;
    assert!(matches!(
        sender.recv_message().await,
        Some(RelayMessage::KeepaliveAck(_))
    ));
}

#[tokio::test]
async fn a_session_expires_after_the_idle_timeout_without_a_message() {
    let cluster = Cluster::start().await;
    let (sender, receiver) = authenticated_pair(&cluster).await;
    // A keepalive after 50 seconds keeps both sessions for another 60.
    cluster.clock.advance(50);
    for node in [&sender, &receiver] {
        node.keepalive(cluster.udp()).await;
        assert!(matches!(
            node.recv_message().await,
            Some(RelayMessage::KeepaliveAck(_))
        ));
    }
    cluster.clock.advance(59);
    sender
        .send_payload(cluster.udp(), receiver.id, b"still here")
        .await;
    assert_eq!(
        expect_recv(receiver.recv_message().await.expect("recv")).payload,
        b"still here"
    );

    // 61 seconds of silence drop the session: the SEND is no longer
    // accepted and nothing is delivered or answered.
    cluster.clock.advance(61);
    sender
        .send_payload(cluster.udp(), receiver.id, b"too late")
        .await;
    sender.expect_silence().await;
    receiver.expect_silence().await;

    // The receiver's session expired in the same window; a new authentication
    // of both works and forwarding resumes.
    sender
        .authenticate(&cluster, 3600)
        .await
        .expect("sender re-auth");
    receiver
        .authenticate(&cluster, 3600)
        .await
        .expect("receiver re-auth");
    sender
        .send_payload(cluster.udp(), receiver.id, b"back again")
        .await;
    assert_eq!(
        expect_recv(receiver.recv_message().await.expect("recv")).payload,
        b"back again"
    );
}

#[tokio::test]
async fn a_reauthenticated_node_roams_to_its_new_address() {
    let cluster = Cluster::start().await;
    let (sender, receiver) = authenticated_pair(&cluster).await;
    // The sender authenticates again from a second socket: the old session is
    // replaced and forwarding follows the new address.
    let roaming = cluster.node(0x41, network()).await;
    roaming
        .authenticate(&cluster, 3600)
        .await
        .expect("roaming auth");
    roaming
        .send_payload(cluster.udp(), receiver.id, b"from the new address")
        .await;
    assert_eq!(
        expect_recv(receiver.recv_message().await.expect("recv")).payload,
        b"from the new address"
    );
    // The previous address is no longer a session.
    sender
        .send_payload(cluster.udp(), receiver.id, b"from the old address")
        .await;
    sender.expect_silence().await;
    receiver.expect_silence().await;
}

#[tokio::test]
async fn messages_in_the_wrong_direction_are_dropped() {
    let cluster = Cluster::start().await;
    let sender = cluster.node(0x47, network()).await;
    sender.authenticate(&cluster, 3600).await.expect("auth");
    let wrong_direction = [
        RelayMessage::AuthOk(AuthOk {
            nonce: [0x66; 16],
            signature: [0x77; 64],
            keepalive_secs: 5,
            observed_addr: latchet_proto::ip::EndpointAddr::new(std::net::Ipv4Addr::LOCALHOST, 1),
        }),
        RelayMessage::AuthErr(AuthErr {
            nonce: [0x66; 16],
            code: AuthErrCode::Internal,
        }),
        RelayMessage::Recv(Recv {
            src: NodeId::from_bytes([0x48; 32]),
            payload: vec![1, 2, 3],
        }),
        RelayMessage::PeerGone(PeerGone {
            nonce: [0x66; 16],
            dst: NodeId::from_bytes([0x49; 32]),
        }),
        RelayMessage::KeepaliveAck(KeepaliveAck {
            nonce: [0x66; 16],
            observed_addr: latchet_proto::ip::EndpointAddr::new(std::net::Ipv4Addr::LOCALHOST, 1),
        }),
    ];
    for message in wrong_direction {
        sender.send_message(cluster.udp(), &message).await;
        sender.expect_silence().await;
    }
}

#[tokio::test]
async fn a_few_thousand_packets_are_forwarded_without_error() {
    let limits = RelayLimits {
        session_packets_per_sec: 1_000_000,
        session_packets_burst: 1_000_000,
        session_bytes_per_sec: 1_000_000_000,
        session_bytes_burst: 1_000_000_000,
        ..RelayLimits::default()
    };
    let cluster = Cluster::start_with(limits).await;
    let (sender, receiver) = authenticated_pair(&cluster).await;

    const TOTAL: u32 = 3000;
    const WINDOW: u32 = 25;
    // Send in windows so that the loopback buffers stay drained; the point is
    // the forwarding path, not the kernel's socket queue.
    let mut sequence = 0u32;
    while sequence < TOTAL {
        for offset in 0..WINDOW {
            let index = sequence + offset;
            let mut payload = vec![0u8; 64];
            payload[..4].copy_from_slice(&index.to_be_bytes());
            sender
                .send_payload(cluster.udp(), receiver.id, &payload)
                .await;
        }
        for offset in 0..WINDOW {
            let expected = sequence + offset;
            let recv = expect_recv(
                receiver
                    .recv_message()
                    .await
                    .unwrap_or_else(|| panic!("missing packet {expected}")),
            );
            assert_eq!(recv.src, sender.id);
            assert_eq!(recv.payload.len(), 64);
            assert_eq!(
                u32::from_be_bytes(recv.payload[..4].try_into().expect("four bytes")),
                expected
            );
        }
        sequence += WINDOW;
    }
    // Nothing extra arrives afterwards.
    receiver.expect_silence().await;
    assert_eq!(
        RECV_TIMEOUT,
        std::time::Duration::from_millis(500),
        "the receive timeout is the documented one"
    );
}

#[tokio::test]
async fn a_session_dies_at_its_ticket_expiry_even_with_keepalives() {
    let cluster = Cluster::start().await;
    let sender = cluster.node(0x43, network()).await;
    let receiver = cluster.node(0x44, network()).await;
    sender
        .authenticate(&cluster, 3600)
        .await
        .expect("sender auth");
    receiver
        .authenticate(&cluster, 10)
        .await
        .expect("receiver auth");
    sender
        .send_payload(cluster.udp(), receiver.id, b"before the expiry")
        .await;
    let recv = expect_recv(
        receiver
            .recv_message()
            .await
            .expect("forwarded before expiry"),
    );
    assert_eq!(recv.payload, b"before the expiry");
    // The transport is alive and the relay answers its keepalive; that must not
    // extend the ticket. A removed node's session ends at the ticket's exp.
    receiver.keepalive(cluster.udp()).await;
    let _ = receiver.recv_message().await;
    cluster.clock.advance(11);
    sender
        .send_payload(cluster.udp(), receiver.id, b"after the expiry")
        .await;
    receiver.expect_silence().await;
}

#[tokio::test]
async fn re_authenticating_on_the_same_address_keeps_the_session_limits() {
    // One token per second with a 1200 byte burst makes the second payload of
    // the same size fail deterministically, however long the test takes.
    let limits = RelayLimits {
        session_bytes_burst: 1350,
        session_bytes_per_sec: 1,
        ..RelayLimits::default()
    };
    let cluster = Cluster::start_with(limits).await;
    let sender = cluster.node(0x45, network()).await;
    let receiver = cluster.node(0x46, network()).await;
    receiver
        .authenticate(&cluster, 3600)
        .await
        .expect("receiver auth");
    sender
        .authenticate(&cluster, 3600)
        .await
        .expect("sender auth");
    let payload = vec![7u8; 1350];
    sender
        .send_payload(cluster.udp(), receiver.id, &payload)
        .await;
    assert_eq!(
        expect_recv(receiver.recv_message().await.expect("first payload")).payload,
        payload
    );
    sender
        .send_payload(cluster.udp(), receiver.id, &payload)
        .await;
    receiver.expect_silence().await;
    // The same node on the same address only extends the session; repeating
    // AUTH must not hand it a fresh rate-limit bucket.
    sender.authenticate(&cluster, 3600).await.expect("re-auth");
    sender
        .send_payload(cluster.udp(), receiver.id, &payload)
        .await;
    receiver.expect_silence().await;
}

/// The test runtime has one thread, shared by the forwarding tasks and the
/// timer below.
#[tokio::test]
async fn a_flood_does_not_keep_other_tasks_from_running() {
    let cluster = Cluster::start().await;
    let relay = cluster.udp();
    let until = std::time::Instant::now() + std::time::Duration::from_secs(6);
    let floods: Vec<_> = (0..16)
        .map(|_| {
            std::thread::spawn(move || {
                let socket = std::net::UdpSocket::bind("127.0.0.1:0").expect("flood socket");
                while std::time::Instant::now() < until {
                    let _ = socket.send_to(&[0xff; 32], relay);
                }
            })
        })
        .collect();
    let started = std::time::Instant::now();
    for _ in 0..10 {
        tokio::time::sleep(std::time::Duration::from_millis(50)).await;
    }
    let elapsed = started.elapsed();
    for flood in floods {
        flood.join().expect("flood thread");
    }
    assert!(
        elapsed < std::time::Duration::from_secs(4),
        "timers waited {elapsed:?} behind the flood"
    );
}
