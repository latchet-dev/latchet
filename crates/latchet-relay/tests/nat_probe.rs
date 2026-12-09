// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! Delayed NAT probe echoes over real UDP sockets.

mod support;

use std::net::SocketAddr;
use std::time::Duration;

use latchet_proto::ip::EndpointAddr;
use latchet_proto::relay::{NatProbe, RelayMessage, NAT_PROBE_ECHO_LEN, NAT_PROBE_LEN};
use support::{network, Cluster, TestNode};

fn endpoint(address: SocketAddr) -> EndpointAddr {
    EndpointAddr::from_socket_addr(address).expect("endpoint")
}

fn probe(nonce: u8, delay_secs: u16, target: SocketAddr) -> RelayMessage {
    RelayMessage::NatProbe(NatProbe {
        nonce: [nonce; 16],
        delay_secs,
        target: endpoint(target),
    })
}

/// Moves the relay clock past a delay and gives the housekeeping task, which
/// runs every half second, time to send what is due.
async fn pass(cluster: &Cluster, seconds: u64) {
    cluster.clock.advance(seconds);
    tokio::time::sleep(Duration::from_millis(700)).await;
}

#[tokio::test]
async fn an_authenticated_node_gets_one_echo_on_its_spare_socket_after_the_delay() {
    let cluster = Cluster::start().await;
    let node = cluster.node(0x11, network()).await;
    node.authenticate(&cluster, 3600).await.expect("auth");
    let spare = TestNode::new(0x11, network()).await;

    let request = probe(0x42, 5, spare.address());
    assert_eq!(request.encode().unwrap().len(), NAT_PROBE_LEN);
    node.send_message(cluster.udp(), &request).await;
    // Nothing comes before the delay, on either socket.
    tokio::time::sleep(Duration::from_millis(700)).await;
    pass(&cluster, 4).await;
    spare.expect_silence().await;

    pass(&cluster, 1).await;
    let (bytes, from) = spare.recv_raw().await.expect("echo");
    assert_eq!(from, cluster.udp());
    assert_eq!(bytes.len(), NAT_PROBE_ECHO_LEN);
    match RelayMessage::decode(&bytes).expect("decode") {
        RelayMessage::NatProbeEcho(echo) => {
            assert_eq!(echo.nonce, [0x42; 16]);
            assert_eq!(echo.session_idle_secs, 60);
        }
        other => panic!("expected an echo, got {other:?}"),
    }
    // It is sent once.
    pass(&cluster, 5).await;
    spare.expect_silence().await;
    node.expect_silence().await;
}

#[tokio::test]
async fn a_probe_is_ignored_before_authentication() {
    let cluster = Cluster::start().await;
    let node = cluster.node(0x12, network()).await;
    let spare = TestNode::new(0x12, network()).await;
    node.send_message(cluster.udp(), &probe(1, 1, spare.address()))
        .await;
    pass(&cluster, 2).await;
    spare.expect_silence().await;
    node.expect_silence().await;
}

#[tokio::test]
async fn an_echo_is_not_sent_to_another_ip_address_or_for_an_expired_session() {
    let cluster = Cluster::start().await;
    let node = cluster.node(0x13, network()).await;
    node.authenticate(&cluster, 3600).await.expect("auth");
    let spare = TestNode::new(0x13, network()).await;

    // Same port, another address: refused, the relay is no reflector.
    let elsewhere = SocketAddr::from(([127, 0, 0, 2], spare.address().port()));
    node.send_message(cluster.udp(), &probe(2, 1, elsewhere))
        .await;
    pass(&cluster, 2).await;
    spare.expect_silence().await;

    // A session that expires before the echo is due takes the echo with it.
    node.send_message(cluster.udp(), &probe(3, 120, spare.address()))
        .await;
    tokio::time::sleep(Duration::from_millis(100)).await;
    pass(&cluster, 61).await;
    pass(&cluster, 60).await;
    spare.expect_silence().await;
}
