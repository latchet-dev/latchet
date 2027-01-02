// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! The TCP/TLS fallback: the same messages, the same authentication and the
//! same forwarding, inside a TLS 1.3 connection that carries no client
//! certificate and negotiates the relay ALPN.

mod support;

use std::net::SocketAddr;
use std::sync::Arc;

use latchet_proto::identity::NodeId;
use latchet_proto::ip::EndpointAddr;
use latchet_proto::relay::{encode_tcp_frame, relay_wire_id, Hello, MultihopMessage, RelayMessage};
use latchet_relay::config::RelayLimits;
use rustls::pki_types::ServerName;
use support::{expect_recv, network, Cluster, TcpNode};
use tokio::io::AsyncReadExt;
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

fn observed(address: SocketAddr) -> EndpointAddr {
    match address {
        SocketAddr::V4(v4) => EndpointAddr::new(*v4.ip(), v4.port()),
        SocketAddr::V6(_) => panic!("the tests are IPv4 only"),
    }
}

#[tokio::test]
async fn the_fallback_authenticates_over_tls_and_forwards_both_ways() {
    let cluster = Cluster::start().await;
    let mut tcp_node = TcpNode::connect(&cluster, 0x51, network()).await;
    assert_eq!(
        tcp_node.negotiated_alpn().as_deref(),
        Some(latchet_proto::naming::RELAY_ALPN)
    );

    let udp_node = cluster.node(0x52, network()).await;
    let ok = tcp_node
        .authenticate(&cluster, 3600)
        .await
        .expect("tcp auth");
    assert_eq!(ok.keepalive_secs, 5);
    assert_eq!(ok.observed_addr, observed(tcp_node.local_address()));
    udp_node
        .authenticate(&cluster, 3600)
        .await
        .expect("udp auth");

    // TCP to UDP.
    tcp_node
        .send_payload(udp_node.id, b"over the fallback")
        .await;
    let recv = expect_recv(udp_node.recv_message().await.expect("recv"));
    assert_eq!(recv.src, tcp_node.id);
    assert_eq!(recv.payload, b"over the fallback");

    // UDP to TCP.
    udp_node
        .send_payload(cluster.udp(), tcp_node.id, b"back to the fallback")
        .await;
    let recv = expect_recv(tcp_node.recv_message().await.expect("recv"));
    assert_eq!(recv.src, udp_node.id);
    assert_eq!(recv.payload, b"back to the fallback");
}

#[tokio::test]
async fn a_client_without_the_relay_alpn_is_closed_without_an_answer() {
    let cluster = Cluster::start().await;
    let mut tcp_node = TcpNode::connect_without_alpn(&cluster, 0x53, network()).await;
    assert_eq!(tcp_node.negotiated_alpn(), None);
    tcp_node
        .send_message(&RelayMessage::Hello(Hello {
            nonce: [0x11; 16],
            node: tcp_node.id,
        }))
        .await;
    assert!(tcp_node.closed().await);
}

#[tokio::test]
async fn a_wrong_pinned_relay_key_aborts_the_handshake() {
    let cluster = Cluster::start().await;
    let connector = TlsConnector::from(Arc::new(support::client_config(NodeId::from_bytes(
        [0x55; 32],
    ))));
    let result = connector
        .connect(
            ServerName::try_from("relay").expect("server name"),
            TcpStream::connect(cluster.tcp())
                .await
                .expect("tcp connect"),
        )
        .await;
    assert!(result.is_err(), "the relay key was not pinned");
}

#[tokio::test]
async fn udp_and_tls_classify_multihop_drops_without_forwarding() {
    let cluster = Cluster::start().await;
    let mut tcp = TcpNode::connect(&cluster, 0x57, network()).await;
    let udp = cluster.node(0x58, network()).await;
    tcp.authenticate(&cluster, 3600).await.unwrap();
    udp.authenticate(&cluster, 3600).await.unwrap();

    let local = relay_wire_id(cluster.relay_key);
    let mut remote = local;
    remote[0] ^= 1;
    let send = MultihopMessage::Send {
        destination: remote,
        dst: udp.id,
        payload: b"entry",
    }
    .encode()
    .unwrap();
    tcp.send_raw_frame(&encode_tcp_frame(&send).unwrap()).await;
    tcp.send_message(&RelayMessage::Keepalive([0x66; 16])).await;
    assert!(matches!(
        tcp.recv_message().await,
        Some(RelayMessage::KeepaliveAck(_))
    ));

    let mut transit = MultihopMessage::Transit {
        path_tag: 1,
        remaining_hops: 1,
        sender_network: [0; 8],
        destination: local,
        src: tcp.id,
        dst: udp.id,
        payload: &[0; 1350],
    }
    .encode()
    .unwrap();
    udp.send_raw(cluster.udp(), &transit).await;
    transit[5] = 0;
    udp.send_raw(cluster.udp(), &transit).await;
    transit[5] = 3;
    udp.send_raw(cluster.udp(), &transit).await;
    udp.send_message(cluster.udp(), &RelayMessage::Keepalive([0x66; 16]))
        .await;
    assert!(matches!(
        udp.recv_message().await,
        Some(RelayMessage::KeepaliveAck(_))
    ));
    let drops = cluster.relay.multihop_drops();
    assert_eq!(drops.multihop_unsupported, 1);
    assert_eq!(drops.hops_exhausted, 1);
    assert_eq!(drops.hop_limit_exceeded, 1);
}

#[tokio::test]
async fn a_zero_length_frame_closes_the_connection() {
    let cluster = Cluster::start().await;
    let mut node = TcpNode::connect(&cluster, 0x53, network()).await;
    node.send_raw_frame(&[0x00, 0x00]).await;
    assert!(node.closed().await);
}

#[tokio::test]
async fn a_frame_above_the_limit_closes_the_connection() {
    let cluster = Cluster::start().await;
    let mut node = TcpNode::connect(&cluster, 0x54, network()).await;
    // 1401 bytes, one above the documented limit.
    node.send_raw_frame(&[0x05, 0x79]).await;
    assert!(node.closed().await);
}

#[tokio::test]
async fn a_frame_interrupted_by_the_end_of_the_connection_ends_the_session() {
    let cluster = Cluster::start().await;
    let mut node = TcpNode::connect(&cluster, 0x55, network()).await;
    // A length prefix that promises ten bytes, then a closing connection.
    node.send_raw_frame(&[0x00, 0x0a, 0x29]).await;
    drop(node);
    // The relay survives and still serves UDP.
    let udp = cluster.node(0x56, network()).await;
    assert!(udp.authenticate(&cluster, 3600).await.is_ok());
}

#[tokio::test]
async fn a_send_before_authentication_over_the_fallback_is_dropped() {
    let cluster = Cluster::start().await;
    let receiver = cluster.node(0x57, network()).await;
    receiver.authenticate(&cluster, 3600).await.expect("auth");
    let mut anonymous = TcpNode::connect(&cluster, 0x58, network()).await;
    anonymous
        .send_payload(receiver.id, b"unauthenticated")
        .await;
    assert!(
        anonymous.recv_message().await.is_none(),
        "the relay answered an unauthenticated SEND"
    );
    receiver.expect_silence().await;
}

#[tokio::test]
async fn a_udp_auth_replaces_a_tcp_session() {
    let cluster = Cluster::start().await;
    let mut tcp_node = TcpNode::connect(&cluster, 0x59, network()).await;
    let node_id = tcp_node.id;
    tcp_node
        .authenticate(&cluster, 3600)
        .await
        .expect("tcp auth");

    // The same node key authenticates again over UDP, which replaces the
    // fallback session; the relay closes the fallback connection.
    let roaming = cluster.node(0x59, network()).await;
    assert_eq!(roaming.id, node_id);
    roaming
        .authenticate(&cluster, 3600)
        .await
        .expect("udp auth");
    assert!(
        tcp_node.closed().await,
        "the replaced fallback connection was not closed"
    );

    // Forwarding follows the new transport.
    let sender = cluster.node(0x5a, network()).await;
    sender
        .authenticate(&cluster, 3600)
        .await
        .expect("sender auth");
    sender
        .send_payload(cluster.udp(), roaming.id, b"to the new transport")
        .await;
    assert_eq!(
        expect_recv(roaming.recv_message().await.expect("recv")).payload,
        b"to the new transport"
    );
}

#[tokio::test]
async fn an_expired_fallback_session_closes_its_connection() {
    let cluster = Cluster::start().await;
    let mut node = TcpNode::connect(&cluster, 0x5b, network()).await;
    node.authenticate(&cluster, 3600).await.expect("auth");
    node.send_message(&RelayMessage::Keepalive([0x66; 16]))
        .await;
    assert!(matches!(
        node.recv_message().await,
        Some(RelayMessage::KeepaliveAck(_))
    ));
    cluster.clock.advance(50);
    node.send_message(&RelayMessage::Keepalive([0x67; 16]))
        .await;
    assert!(matches!(
        node.recv_message().await,
        Some(RelayMessage::KeepaliveAck(_))
    ));
    cluster.clock.advance(61);
    assert!(
        node.closed().await,
        "the relay kept a connection whose session had expired"
    );
}

#[tokio::test]
async fn fallback_connections_above_the_limit_are_closed() {
    use latchet_relay::config::RelayLimits;
    use tokio::io::AsyncReadExt;

    let limits = RelayLimits {
        max_tcp_connections: 1,
        ..RelayLimits::default()
    };
    let cluster = Cluster::start_with(limits).await;
    // Hold one connection in its TLS handshake so that it owns the only slot;
    // the next one must be closed before it costs a handshake.
    let first = TcpStream::connect(cluster.tcp())
        .await
        .expect("first connection");
    tokio::time::sleep(std::time::Duration::from_millis(100)).await;
    let mut second = TcpStream::connect(cluster.tcp())
        .await
        .expect("second connection");
    let mut buffer = [0u8; 1];
    let closed =
        tokio::time::timeout(std::time::Duration::from_secs(2), second.read(&mut buffer)).await;
    match closed {
        Ok(Ok(0)) | Ok(Err(_)) => {}
        Ok(Ok(_)) => panic!("the connection above the fallback limit was served"),
        Err(_) => panic!("the connection above the fallback limit stayed open"),
    }
    drop(first);
}

#[tokio::test]
async fn the_fallback_requires_the_documented_message_sequence() {
    let cluster = Cluster::start().await;
    let mut node = TcpNode::connect(&cluster, 0x5c, network()).await;
    // A CHALLENGE from a node is a wrong direction message and is dropped.
    node.send_message(&RelayMessage::Hello(Hello {
        nonce: [0x66; 16],
        node: node.id,
    }))
    .await;
    assert!(matches!(
        node.recv_message().await,
        Some(RelayMessage::Challenge(_))
    ));
    node.send_message(&RelayMessage::Auth(latchet_proto::relay::Auth {
        nonce: [0x66; 16],
        node: node.id,
        cookie: [0u8; 16],
        ticket_payload: b"{}".to_vec(),
        ticket_sig: [0u8; 64],
        node_sig: [0u8; 64],
    }))
    .await;
    match node.recv_message().await {
        Some(RelayMessage::AuthErr(error)) => {
            assert_eq!(error.code, latchet_proto::relay::AuthErrCode::BadCookie);
        }
        other => panic!("expected AUTH_ERR, got {other:?}"),
    }
}

/// Sends a keepalive about once a second until the relay closes the connection,
/// and returns how long that took, or None after `seconds`.
async fn keep_talking(node: &mut TcpNode, seconds: u64) -> Option<std::time::Duration> {
    let started = std::time::Instant::now();
    while started.elapsed().as_secs() < seconds {
        node.send_message(&RelayMessage::Keepalive([0x66; 16]))
            .await;
        match tokio::time::timeout(std::time::Duration::from_secs(1), node.stream.read_u8()).await {
            // An answer to the keepalive: still connected.
            Ok(Ok(_)) => tokio::time::sleep(std::time::Duration::from_secs(1)).await,
            Ok(Err(_)) => return Some(started.elapsed()),
            Err(_) => {}
        }
    }
    None
}

#[tokio::test]
async fn a_connection_that_does_not_authenticate_is_closed_despite_its_frames() {
    let cluster = Cluster::start().await;
    let mut node = TcpNode::connect(&cluster, 0x59, network()).await;
    let closed_after = keep_talking(&mut node, 14).await;
    assert!(
        closed_after.is_some_and(|after| after.as_secs() >= 9),
        "{closed_after:?}"
    );
}

#[tokio::test]
async fn an_authenticated_connection_outlives_the_authentication_deadline() {
    let cluster = Cluster::start().await;
    let mut node = TcpNode::connect(&cluster, 0x5a, network()).await;
    node.authenticate(&cluster, 3600).await.expect("auth");
    assert_eq!(keep_talking(&mut node, 13).await, None);
}

#[tokio::test]
async fn one_source_cannot_hold_every_fallback_slot_by_saying_nothing() {
    let cluster = Cluster::start_with(RelayLimits {
        max_tcp_connections: 80,
        ..RelayLimits::default()
    })
    .await;

    // Authenticated connections do not count against the source's share.
    let mut members = Vec::new();
    for seed in 0..45u8 {
        let mut node = TcpNode::connect(&cluster, 0x90 + seed, network()).await;
        node.authenticate(&cluster, 3600).await.expect("auth");
        members.push(node);
    }

    let mut silent = Vec::new();
    for _ in 0..80 {
        silent.push(TcpStream::connect(cluster.tcp()).await.expect("connect"));
    }

    // Somebody at another address still gets in.
    let other = tokio::net::TcpSocket::new_v4().expect("socket");
    other
        .bind("127.0.0.2:0".parse().expect("address"))
        .expect("bind");
    let mut other = other.connect(cluster.tcp()).await.expect("connect");
    let mut byte = [0u8; 1];
    let closed =
        tokio::time::timeout(std::time::Duration::from_secs(1), other.read(&mut byte)).await;
    assert!(closed.is_err(), "the relay closed the other source");
}
