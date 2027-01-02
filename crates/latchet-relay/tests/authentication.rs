// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! Authentication over real UDP sockets: the full sequence, every rejection
//! rule and the pre-authentication limits.

mod support;

use std::net::SocketAddr;

use latchet_proto::identity::NodeId;
use latchet_proto::ip::EndpointAddr;
use latchet_proto::relay::{
    AuthErrCode, Challenge, Hello, RelayMessage, AUTH_MAX_LEN, AUTH_MIN_LEN, CHALLENGE_LEN,
    HELLO_LEN,
};
use latchet_proto::sign::relay_ticket_signing_input;
use latchet_relay::RelayLimits;
use support::{
    expect_auth_err, network, Cluster, TestNode, RECV_TIMEOUT, RELAY_SEED, SERVER_SEED,
    START_UNIX_SECS,
};

fn observed(node: &TestNode) -> EndpointAddr {
    let address = node.address();
    EndpointAddr::new(
        match address {
            SocketAddr::V4(v4) => *v4.ip(),
            SocketAddr::V6(_) => panic!("the tests are IPv4 only"),
        },
        address.port(),
    )
}

#[tokio::test]
async fn the_full_hello_challenge_auth_sequence_succeeds() {
    let cluster = Cluster::start().await;
    let node = cluster.node(0x11, network()).await;

    let hello = RelayMessage::Hello(Hello {
        nonce: [0x66; 16],
        node: node.id,
    })
    .encode()
    .expect("hello");
    assert_eq!(hello.len(), HELLO_LEN);
    node.send_raw(cluster.udp(), &hello).await;
    let (challenge_bytes, from) = node.recv_raw().await.expect("challenge");
    assert_eq!(from, cluster.udp());
    assert_eq!(challenge_bytes.len(), CHALLENGE_LEN);
    // The pre-authentication invariant: the reply is not larger than the ask.
    assert!(challenge_bytes.len() <= hello.len());
    let challenge = match RelayMessage::decode(&challenge_bytes).expect("decode") {
        RelayMessage::Challenge(challenge) => challenge,
        other => panic!("expected a challenge, got {other:?}"),
    };
    assert_eq!(challenge.nonce, [0x66; 16]);
    assert_eq!(challenge.observed_addr, observed(&node));

    let exp = cluster.clock.unix_secs() + 3600;
    let auth = node.auth(
        &cluster.server,
        cluster.relay_key,
        &challenge.cookie,
        network(),
        exp,
    );
    assert!(
        (AUTH_MIN_LEN..=AUTH_MAX_LEN).contains(&auth.len()),
        "AUTH length {} is outside the documented range",
        auth.len()
    );
    node.send_raw(cluster.udp(), &auth).await;
    let (answer, _) = node.recv_raw().await.expect("auth answer");
    assert!(answer.len() <= auth.len());
    match RelayMessage::decode(&answer).expect("decode") {
        RelayMessage::AuthOk(ok) => {
            assert_eq!(ok.keepalive_secs, 5);
            assert_eq!(ok.nonce, [0x66; 16]);
            assert_eq!(ok.observed_addr, observed(&node));
            let input = latchet_proto::relay::auth_ok_signing_input(
                ok.nonce,
                node.id,
                cluster.relay_key,
                ok.observed_addr,
                ok.keepalive_secs,
            );
            ring::signature::UnparsedPublicKey::new(
                &ring::signature::ED25519,
                cluster.relay_key.as_bytes(),
            )
            .verify(&input, &ok.signature)
            .expect("relay authenticated its reply");
        }
        other => panic!("expected AUTH_OK, got {other:?}"),
    }

    // The session answers a keepalive, and only then.
    node.keepalive(cluster.udp()).await;
    match node.recv_message().await.expect("keepalive answer") {
        RelayMessage::KeepaliveAck(ack) => {
            assert_eq!(ack.nonce, [0x66; 16]);
            assert_eq!(ack.observed_addr, observed(&node));
        }
        other => panic!("expected KEEPALIVE_ACK, got {other:?}"),
    }
}

#[tokio::test]
async fn tls_rejects_a_validly_signed_ticket_with_invalid_claims() {
    let cluster = Cluster::start().await;
    let mut node = support::TcpNode::connect(&cluster, 0x21, network()).await;
    let mut claims = latchet_proto::netmap::RelayTicketPayload::new(
        node.id,
        network(),
        cluster.clock.unix_secs() + 3600,
    );
    claims.mh = Some(false);
    claims.cp = Some(1);
    assert_eq!(
        node.authenticate_with_payload(&cluster, serde_json::to_vec(&claims).unwrap())
            .await,
        Err(AuthErrCode::TicketInvalid),
    );
}

#[tokio::test]
async fn a_ticket_signed_by_another_key_is_refused() {
    let cluster = Cluster::start().await;
    let node = cluster.node(0x12, network()).await;
    let challenge = node.challenge(cluster.udp()).await;
    let payload = serde_json::to_vec(&latchet_proto::netmap::RelayTicketPayload::new(
        node.id,
        network(),
        cluster.clock.unix_secs() + 3600,
    ))
    .expect("payload");
    let impostor = support::keypair(&[0x77; 32]);
    let signature = impostor.sign(&relay_ticket_signing_input(&payload));
    let mut ticket_sig = [0u8; 64];
    ticket_sig.copy_from_slice(signature.as_ref());
    let auth = node.auth_with(&challenge.cookie, payload, ticket_sig, cluster.relay_key);
    node.send_raw(cluster.udp(), &auth).await;
    let answer = node.recv_message().await.expect("auth answer");
    assert_eq!(expect_auth_err(answer), AuthErrCode::TicketInvalid);
}

#[tokio::test]
async fn an_expired_ticket_is_refused() {
    let cluster = Cluster::start().await;
    let node = cluster.node(0x13, network()).await;
    let challenge = node.challenge(cluster.udp()).await;
    let exp = cluster.clock.unix_secs();
    let auth = node.auth(
        &cluster.server,
        cluster.relay_key,
        &challenge.cookie,
        network(),
        exp,
    );
    node.send_raw(cluster.udp(), &auth).await;
    let answer = node.recv_message().await.expect("auth answer");
    assert_eq!(expect_auth_err(answer), AuthErrCode::TicketExpired);
}

#[tokio::test]
async fn a_ticket_for_another_node_is_refused() {
    let cluster = Cluster::start().await;
    let node = cluster.node(0x14, network()).await;
    let other = cluster.node(0x15, network()).await;
    let challenge = node.challenge(cluster.udp()).await;
    let (payload, ticket_sig) =
        cluster.ticket(other.id, network(), cluster.clock.unix_secs() + 3600);
    let auth = node.auth_with(&challenge.cookie, payload, ticket_sig, cluster.relay_key);
    node.send_raw(cluster.udp(), &auth).await;
    let answer = node.recv_message().await.expect("auth answer");
    assert_eq!(expect_auth_err(answer), AuthErrCode::NodeMismatch);
}

#[tokio::test]
async fn a_forged_cookie_is_refused() {
    let cluster = Cluster::start().await;
    let node = cluster.node(0x16, network()).await;
    let (payload, ticket_sig) =
        cluster.ticket(node.id, network(), cluster.clock.unix_secs() + 3600);
    let auth = node.auth_with(&[0u8; 16], payload, ticket_sig, cluster.relay_key);
    node.send_raw(cluster.udp(), &auth).await;
    let answer = node.recv_message().await.expect("auth answer");
    assert_eq!(expect_auth_err(answer), AuthErrCode::BadCookie);
}

#[tokio::test]
async fn a_node_signature_by_another_key_is_refused() {
    let cluster = Cluster::start().await;
    let node = cluster.node(0x23, network()).await;
    let challenge = node.challenge(cluster.udp()).await;
    let payload = serde_json::to_vec(&latchet_proto::netmap::RelayTicketPayload::new(
        node.id,
        network(),
        cluster.clock.unix_secs() + 3600,
    ))
    .expect("payload");
    let ticket = cluster.server.sign(&relay_ticket_signing_input(&payload));
    let mut ticket_sig = [0u8; 64];
    ticket_sig.copy_from_slice(ticket.as_ref());
    // The ticket is genuine, but the signature over the challenge comes from a
    // key that is not the node's, so the sender does not hold the node key.
    let impostor = support::keypair(&[0x7a; 32]);
    let signature = impostor.sign(&latchet_proto::relay::auth_signing_input(
        &challenge.cookie,
        cluster.relay_key,
        [0x66; 16],
    ));
    let mut node_sig = [0u8; 64];
    node_sig.copy_from_slice(signature.as_ref());
    let auth = latchet_proto::relay::RelayMessage::Auth(latchet_proto::relay::Auth {
        nonce: [0x66; 16],
        node: node.id,
        cookie: challenge.cookie,
        ticket_payload: payload,
        ticket_sig,
        node_sig,
    })
    .encode()
    .expect("auth");
    node.send_raw(cluster.udp(), &auth).await;
    let answer = node.recv_message().await.expect("auth answer");
    assert_eq!(
        expect_auth_err(answer),
        AuthErrCode::NodeSigInvalid,
        "a node signature by another key must be refused"
    );
}

#[tokio::test]
async fn a_replayed_auth_from_another_address_is_refused() {
    let cluster = Cluster::start().await;
    let node = cluster.node(0x17, network()).await;
    let server = support::keypair(&SERVER_SEED);
    let challenge = node.challenge(cluster.udp()).await;
    let auth = node.auth(
        &server,
        cluster.relay_key,
        &challenge.cookie,
        network(),
        cluster.clock.unix_secs() + 3600,
    );
    // A second socket with a different source port replays the captured AUTH.
    let replay = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("socket");
    replay.send_to(&auth, cluster.udp()).await.expect("replay");
    let mut buffer = [0u8; 1400];
    let (len, _) = tokio::time::timeout(RECV_TIMEOUT, replay.recv_from(&mut buffer))
        .await
        .expect("answer")
        .expect("recv");
    match RelayMessage::decode(&buffer[..len]).expect("decode") {
        RelayMessage::AuthErr(error) => assert_eq!(error.code, AuthErrCode::BadCookie),
        other => panic!("expected AUTH_ERR, got {other:?}"),
    }
    // The captured message is still usable from the address it was made for.
    node.send_raw(cluster.udp(), &auth).await;
    assert!(matches!(
        node.recv_message().await,
        Some(RelayMessage::AuthOk(_))
    ));
}

#[tokio::test]
async fn a_replayed_auth_after_the_time_slice_is_refused() {
    let cluster = Cluster::start().await;
    let node = cluster.node(0x18, network()).await;
    let challenge = node.challenge(cluster.udp()).await;
    let auth = node.auth(
        &cluster.server,
        cluster.relay_key,
        &challenge.cookie,
        network(),
        cluster.clock.unix_secs() + 3600,
    );
    // Two slices later the cookie no longer matches.
    cluster.clock.advance(61);
    node.send_raw(cluster.udp(), &auth).await;
    let answer = node.recv_message().await.expect("auth answer");
    assert_eq!(expect_auth_err(answer), AuthErrCode::BadCookie);

    // A fresh challenge still works, so only the old cookie died.
    assert!(node.authenticate(&cluster, 3600).await.is_ok());
}

#[tokio::test]
async fn replies_before_authentication_are_never_larger_than_the_request() {
    let cluster = Cluster::start().await;
    let node = cluster.node(0x19, network()).await;

    let hello = RelayMessage::Hello(Hello {
        nonce: [0x66; 16],
        node: node.id,
    })
    .encode()
    .expect("hello");
    node.send_raw(cluster.udp(), &hello).await;
    let (challenge, _) = node.recv_raw().await.expect("challenge");
    assert!(challenge.len() <= hello.len());

    let challenge = match RelayMessage::decode(&challenge).expect("decode") {
        RelayMessage::Challenge(challenge) => challenge,
        other => panic!("{other:?}"),
    };
    // Every AUTH failure mode answers 18 bytes, whatever the AUTH size is.
    let wrong_cookie = node.auth_with(
        &[0xff; 16],
        cluster
            .ticket(node.id, network(), cluster.clock.unix_secs() + 60)
            .0,
        cluster
            .ticket(node.id, network(), cluster.clock.unix_secs() + 60)
            .1,
        cluster.relay_key,
    );
    assert!(wrong_cookie.len() >= AUTH_MIN_LEN);
    node.send_raw(cluster.udp(), &wrong_cookie).await;
    let (answer, _) = node.recv_raw().await.expect("auth error");
    assert!(answer.len() <= wrong_cookie.len());
    assert_eq!(answer.len(), 18);
    assert!(
        matches!(RelayMessage::decode(&answer), Ok(RelayMessage::AuthErr(err)) if err.nonce == [0x66; 16])
    );
    assert_eq!(
        expect_auth_err(RelayMessage::decode(&answer).expect("decode")),
        AuthErrCode::BadCookie
    );
    let _ = challenge.cookie;
}

#[tokio::test]
async fn malformed_and_wrong_direction_messages_are_dropped_silently() {
    let cluster = Cluster::start().await;
    let node = cluster.node(0x1a, network()).await;

    let hello = RelayMessage::Hello(Hello {
        nonce: [0x66; 16],
        node: node.id,
    })
    .encode()
    .expect("hello");
    let mut truncated = hello.clone();
    truncated.truncate(HELLO_LEN - 1);
    let mut trailing = hello.clone();
    trailing.push(0);
    let mut nonzero_padding = hello;
    *nonzero_padding.last_mut().unwrap() = 1;
    let cases: Vec<Vec<u8>> = vec![
        Vec::new(),
        truncated,
        trailing,
        nonzero_padding,
        vec![0x22; 33],
        vec![0x2b; 1],
        vec![0x24; 10],
        vec![0x27; 34],
        vec![0x00; 1401],
        RelayMessage::Keepalive([0x66; 16])
            .encode()
            .expect("keepalive"),
        RelayMessage::Challenge(Challenge {
            nonce: [0x66; 16],
            cookie: [0; 16],
            observed_addr: EndpointAddr::new(std::net::Ipv4Addr::LOCALHOST, 1),
        })
        .encode()
        .expect("challenge"),
    ];
    for case in cases {
        node.send_raw(cluster.udp(), &case).await;
        node.expect_silence().await;
    }

    // The relay is still alive after all of that.
    assert!(node.authenticate(&cluster, 3600).await.is_ok());
}

#[tokio::test]
async fn a_send_from_an_unauthenticated_address_is_dropped() {
    let cluster = Cluster::start().await;
    let sender = cluster.node(0x1b, network()).await;
    let receiver = cluster.node(0x1c, network()).await;
    receiver
        .authenticate(&cluster, 3600)
        .await
        .expect("receiver auth");
    let intruder = cluster.node(0x1d, network()).await;
    intruder
        .send_payload(cluster.udp(), receiver.id, b"should not arrive")
        .await;
    intruder.expect_silence().await;
    receiver.expect_silence().await;
    // The authenticated sender is unaffected.
    sender
        .authenticate(&cluster, 3600)
        .await
        .expect("sender auth");
}

#[tokio::test]
async fn failed_auth_messages_are_limited_per_minute() {
    let cluster = Cluster::start().await;
    let node = cluster.node(0x1f, network()).await;
    let (payload, _ticket_sig) =
        cluster.ticket(node.id, network(), cluster.clock.unix_secs() + 3600);
    // The failure counts only once the cookie proves the source is real, so the
    // loop answers the challenge first and then sends a bad ticket from that
    // source.
    let challenge = node.challenge(cluster.udp()).await;
    let mut failures = 0;
    for _ in 0..20 {
        let auth = node.auth_with(
            &challenge.cookie,
            payload.clone(),
            [0u8; 64],
            cluster.relay_key,
        );
        node.send_raw(cluster.udp(), &auth).await;
        if node.recv_raw().await.is_some() {
            failures += 1;
        }
    }
    assert_eq!(failures, 10);
    // Even a fully valid AUTH is dropped while the minute is not over.
    let challenge = node.challenge(cluster.udp()).await;
    let valid = node.auth(
        &cluster.server,
        cluster.relay_key,
        &challenge.cookie,
        network(),
        cluster.clock.unix_secs() + 3600,
    );
    node.send_raw(cluster.udp(), &valid).await;
    node.expect_silence().await;
    // Once the window rolls the node can authenticate again.
    cluster.clock.advance(61);
    assert!(node.authenticate(&cluster, 3600).await.is_ok());
}

#[tokio::test]
async fn a_spoofed_auth_does_not_lock_out_a_real_client() {
    let cluster = Cluster::start().await;
    let node = cluster.node(0x1e, network()).await;
    let (payload, ticket_sig) =
        cluster.ticket(node.id, network(), cluster.clock.unix_secs() + 3600);
    // A message that cannot answer the cookie may carry a spoofed source; it
    // must not spend the address's failure budget.
    for _ in 0..20 {
        let auth = node.auth_with(&[0u8; 16], payload.clone(), ticket_sig, cluster.relay_key);
        node.send_raw(cluster.udp(), &auth).await;
        let _ = node.recv_raw().await;
    }
    node.authenticate(&cluster, 3600)
        .await
        .expect("the real client must still authenticate");
}

#[tokio::test]
async fn a_session_limit_produces_a_rate_limited_answer() {
    let limits = RelayLimits {
        max_sessions: 1,
        ..RelayLimits::default()
    };
    let cluster = Cluster::start_with(limits).await;
    let first = cluster.node(0x20, network()).await;
    let second = cluster.node(0x21, network()).await;
    first.authenticate(&cluster, 3600).await.expect("first");
    assert_eq!(
        second.authenticate(&cluster, 3600).await.err(),
        Some(AuthErrCode::RateLimited)
    );
}

#[tokio::test]
async fn the_relay_publishes_its_own_key_and_not_the_server_key() {
    let cluster = Cluster::start().await;
    let identity = latchet_core::tls::Identity::from_seed(&RELAY_SEED).expect("identity");
    assert_eq!(cluster.relay_key, NodeId::from_bytes(identity.node_key()));
    assert_ne!(cluster.relay_key, cluster.server_key);
    let node = cluster.node(0x22, network()).await;
    let ok = node.authenticate(&cluster, 3600).await.expect("auth");
    assert_eq!(ok.keepalive_secs, 5);
    // The clock starts where the fixture says, so cookie slices are predictable.
    assert_eq!(cluster.clock.unix_secs(), START_UNIX_SECS);
}

#[tokio::test]
async fn unproven_hellos_do_not_starve_a_real_client() {
    // A spoofed datagram carries the client's address but cannot answer the
    // challenge. Before the cookie check the relay must not charge the
    // per-source buckets, or a spoofer could silence the real client.
    let limits = RelayLimits {
        preauth_packets_per_sec: 1,
        preauth_packets_burst: 1,
        ..RelayLimits::default()
    };
    let cluster = Cluster::start_with(limits).await;
    let node = cluster.node(0x47, network()).await;
    for _ in 0..8 {
        let hello = RelayMessage::Hello(Hello {
            nonce: [0x66; 16],
            node: node.id,
        });
        node.send_message(cluster.udp(), &hello).await;
        let _ = node.recv_raw().await;
    }
    // A real HELLO from the same address must still be answered, and the
    // per-source pre-auth bucket must remain uncharged so AUTH succeeds.
    let challenge = node.challenge(cluster.udp()).await;
    let _ = challenge;
    node.authenticate(&cluster, 3600)
        .await
        .expect("the real client must still authenticate");
}

#[tokio::test]
async fn unproven_auths_do_not_starve_a_real_client() {
    let limits = RelayLimits {
        preauth_packets_per_sec: 1,
        preauth_packets_burst: 1,
        ..RelayLimits::default()
    };
    let cluster = Cluster::start_with(limits).await;
    let node = cluster.node(0x48, network()).await;
    let (payload, ticket_sig) =
        cluster.ticket(node.id, network(), cluster.clock.unix_secs() + 3600);
    for _ in 0..8 {
        let auth = node.auth_with(&[0u8; 16], payload.clone(), ticket_sig, cluster.relay_key);
        node.send_raw(cluster.udp(), &auth).await;
        let _ = node.recv_raw().await;
    }
    // The legitimate AUTH must not be dropped because the spoofer spent the
    // address's datagram budget.
    node.authenticate(&cluster, 3600)
        .await
        .expect("the real client must still authenticate");
}

/// Sends one `AUTH` `times` times and counts the accepted ones.
async fn accepted_auths(cluster: &Cluster, node: &TestNode, auth: &[u8], times: u32) -> u32 {
    for _ in 0..times {
        node.send_raw(cluster.udp(), auth).await;
    }
    let mut accepted = 0;
    while let Some(message) = node.recv_message().await {
        if matches!(message, RelayMessage::AuthOk(_)) {
            accepted += 1;
        }
    }
    accepted
}

#[tokio::test]
async fn a_session_may_only_re_authenticate_at_a_limited_rate() {
    let cluster = Cluster::start().await;
    let node = cluster.node(0x71, network()).await;
    let challenge = node.challenge(cluster.udp()).await;
    let exp = cluster.clock.unix_secs() + 3600;
    let auth = node.auth(
        &cluster.server,
        cluster.relay_key,
        &challenge.cookie,
        network(),
        exp,
    );
    assert_eq!(accepted_auths(&cluster, &node, &auth, 1).await, 1);
    assert_eq!(accepted_auths(&cluster, &node, &auth, 20).await, 5);
    cluster.clock.advance(1);
    assert_eq!(accepted_auths(&cluster, &node, &auth, 20).await, 1);
}

#[tokio::test]
async fn re_authenticating_from_a_new_port_keeps_the_spent_budget() {
    let limits = RelayLimits {
        session_packets_burst: 3,
        session_packets_per_sec: 1,
        ..RelayLimits::default()
    };
    let cluster = Cluster::start_with(limits).await;
    let first = cluster.node(0x72, network()).await;
    first.authenticate(&cluster, 3600).await.expect("auth");
    for _ in 0..4 {
        first.keepalive(cluster.udp()).await;
    }
    let mut acked = 0;
    while first.recv_message().await.is_some() {
        acked += 1;
    }
    assert_eq!(acked, 3);

    // The same key from another source port.
    let second = cluster.node(0x72, network()).await;
    second.authenticate(&cluster, 3600).await.expect("auth");
    second.keepalive(cluster.udp()).await;
    second.expect_silence().await;
}
