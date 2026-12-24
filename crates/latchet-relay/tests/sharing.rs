// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! Forwarding between two networks because one node is shared, over real
//! sockets: who may send to whom, what everyone else sees, and who pays.

mod support;

use latchet_proto::identity::{NetworkId, NodeId};
use latchet_proto::netmap::RelayTicketPayload;
use latchet_proto::relay::{AuthErrCode, RelayMessage};
use latchet_relay::RelayLimits;
use support::{expect_peer_gone, expect_recv, network, Cluster, TcpNode, TestNode};

/// The network that receives the share; the sharer's is `network()`.
fn receiver_net() -> NetworkId {
    NetworkId::from_bytes([0x52; 16])
}

fn third_net() -> NetworkId {
    NetworkId::from_bytes([0x53; 16])
}

async fn authenticate(
    cluster: &Cluster,
    node: &TestNode,
    valid_secs: u64,
    shared_into: Vec<NetworkId>,
) -> Result<(), AuthErrCode> {
    let exp = cluster.clock.unix_secs() + valid_secs;
    let ticket = RelayTicketPayload::new(node.id, node.net, exp).shared_into(shared_into);
    node.authenticate_with_ticket(cluster, ticket.encode().unwrap())
        .await
        .map(|_| ())
}

async fn delivers(cluster: &Cluster, from: &TestNode, to: &TestNode, payload: &[u8]) {
    from.send_payload(cluster.udp(), to.id, payload).await;
    let recv = expect_recv(to.recv_message().await.expect("the payload arrives"));
    assert_eq!((recv.src, recv.payload.as_slice()), (from.id, payload));
}

/// The sender gets the same answer as for a node that is not connected.
async fn refused(cluster: &Cluster, from: &TestNode, to: &TestNode) {
    cluster.clock.advance(1);
    from.send_payload(cluster.udp(), to.id, b"no").await;
    let there = from.recv_raw().await.expect("an answer");
    let absent = NodeId::from_bytes([0xee; 32]);
    from.send_payload(cluster.udp(), absent, b"no").await;
    let gone = from.recv_raw().await.expect("an answer");
    assert_eq!(there.0.len(), gone.0.len());
    assert_eq!(
        expect_peer_gone(RelayMessage::decode(&there.0).unwrap()),
        to.id
    );
    assert_eq!(
        expect_peer_gone(RelayMessage::decode(&gone.0).unwrap()),
        absent
    );
    to.expect_silence().await;
}

#[tokio::test]
async fn a_share_opens_both_directions_for_two_networks_and_no_third() {
    let cluster = Cluster::start().await;
    let shared = cluster.node(0x41, network()).await;
    let colleague = cluster.node(0x42, network()).await;
    let receiver = cluster.node(0x43, receiver_net()).await;
    let stranger = cluster.node(0x44, third_net()).await;
    authenticate(&cluster, &shared, 3600, vec![receiver_net()])
        .await
        .unwrap();
    for node in [&colleague, &receiver, &stranger] {
        node.authenticate(&cluster, 3600).await.unwrap();
    }
    delivers(&cluster, &receiver, &shared, b"request").await;
    delivers(&cluster, &shared, &receiver, b"answer").await;
    delivers(&cluster, &colleague, &shared, b"own network").await;
    delivers(&cluster, &shared, &colleague, b"own network").await;

    refused(&cluster, &stranger, &shared).await;
    refused(&cluster, &shared, &stranger).await;
    // The share is the shared node's alone.
    refused(&cluster, &receiver, &colleague).await;
    refused(&cluster, &colleague, &receiver).await;
}

#[tokio::test]
async fn an_older_ticket_neither_ends_nor_revives_a_share() {
    let cluster = Cluster::start().await;
    let shared = cluster.node(0x41, network()).await;
    let receiver = cluster.node(0x43, receiver_net()).await;
    receiver.authenticate(&cluster, 7200).await.unwrap();
    // A node without shares holds the ticket every release issues.
    shared.authenticate(&cluster, 1000).await.unwrap();
    refused(&cluster, &receiver, &shared).await;

    authenticate(&cluster, &shared, 2000, vec![receiver_net()])
        .await
        .unwrap();
    delivers(&cluster, &receiver, &shared, b"accepted").await;
    // The first ticket again: valid, but older than the one with the share.
    shared.authenticate(&cluster, 900).await.unwrap();
    delivers(&cluster, &receiver, &shared, b"still shared").await;

    // The share ends with a newer ticket; replaying the older one, also from
    // another address, does not bring it back.
    authenticate(&cluster, &shared, 3000, vec![]).await.unwrap();
    refused(&cluster, &receiver, &shared).await;
    authenticate(&cluster, &shared, 1900, vec![receiver_net()])
        .await
        .unwrap();
    refused(&cluster, &receiver, &shared).await;
    let moved = cluster.node(0x41, network()).await;
    authenticate(&cluster, &moved, 1900, vec![receiver_net()])
        .await
        .unwrap();
    refused(&cluster, &receiver, &moved).await;
}

#[tokio::test]
async fn a_malformed_claim_is_an_invalid_ticket() {
    let cluster = Cluster::start().await;
    let node = cluster.node(0x41, network()).await;
    let exp = cluster.clock.unix_secs() + 3600;
    let mut ticket = RelayTicketPayload::new(node.id, network(), exp);
    let many = (0..9)
        .map(|byte| NetworkId::from_bytes([byte; 16]))
        .collect();
    for claim in [vec![], vec![network()], vec![receiver_net(); 2], many] {
        ticket.xn = Some(claim);
        let result = node
            .authenticate_with_ticket(&cluster, serde_json::to_vec(&ticket).unwrap())
            .await;
        assert_eq!(result.unwrap_err(), AuthErrCode::TicketInvalid);
    }
}

#[tokio::test]
async fn a_share_works_over_the_tcp_transport() {
    let cluster = Cluster::start().await;
    let mut shared = TcpNode::connect(&cluster, 0x41, network()).await;
    let exp = cluster.clock.unix_secs() + 3600;
    let ticket =
        RelayTicketPayload::new(shared.id, network(), exp).shared_into(vec![receiver_net()]);
    shared
        .authenticate_with_payload(&cluster, ticket.encode().unwrap())
        .await
        .unwrap();
    let receiver = cluster.node(0x43, receiver_net()).await;
    receiver.authenticate(&cluster, 3600).await.unwrap();
    receiver
        .send_payload(cluster.udp(), shared.id, b"over tcp")
        .await;
    let recv = expect_recv(shared.recv_message().await.expect("recv"));
    assert_eq!(
        (recv.src, recv.payload),
        (receiver.id, b"over tcp".to_vec())
    );
    shared.send_payload(receiver.id, b"back").await;
    let recv = expect_recv(receiver.recv_message().await.expect("recv"));
    assert_eq!((recv.src, recv.payload), (shared.id, b"back".to_vec()));
}

#[tokio::test]
async fn traffic_counts_against_the_network_that_sent_it() {
    let limits = RelayLimits {
        network_bytes_per_sec: 1,
        network_bytes_burst: 2_000,
        ..RelayLimits::default()
    };
    let cluster = Cluster::start_with(limits).await;
    let shared = cluster.node(0x41, network()).await;
    let receiver = cluster.node(0x43, receiver_net()).await;
    authenticate(&cluster, &shared, 3600, vec![receiver_net()])
        .await
        .unwrap();
    receiver.authenticate(&cluster, 3600).await.unwrap();
    delivers(&cluster, &shared, &receiver, &[1; 1000]).await;
    delivers(&cluster, &shared, &receiver, &[2; 1000]).await;
    // The sharer's budget is spent; the receiver's is untouched.
    shared
        .send_payload(cluster.udp(), receiver.id, &[3; 1000])
        .await;
    receiver.expect_silence().await;
    delivers(&cluster, &receiver, &shared, &[4; 1000]).await;
}
