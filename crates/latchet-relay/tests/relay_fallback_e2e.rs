// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! The node side of the relay protocol against the real relay: the TCP/TLS
//! fallback, the switch back to UDP, the pinned relay key and framing errors.
//!
//! The node side lives in the Apache-2.0 crate and the relay in this AGPL-3.0
//! crate, so the only place where both can be built together without making the
//! Apache crate depend on the AGPL one is here, in the relay crate's tests.
//! Everything is real: real UDP sockets, real TLS 1.3 with a pinned key, real
//! tickets signed by a server key, and the real relay server.

mod support;

use std::io::IoSliceMut;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::Duration;

use latchet_core::path::relay_client::{
    encode_send, Action, ClientConfig, FallbackConfig, RelayTransport, State,
};
use latchet_core::server_key::ServerKeyTrust;
use latchet_core::tls::Identity;
use latchet_core::transport::udp::{Config as SocketConfig, PeerKey, PeerSocket, Sender};
use latchet_proto::identity::{NetworkId, NodeId};
use latchet_proto::netmap::{RelayTicket, RelayTicketPayload};
use latchet_proto::relay::RelayMessage;
use latchet_proto::sign::relay_ticket_signing_input;
use latchet_relay::config::RelayConfig;
use latchet_relay::Relay;
use quinn::udp::RecvMeta;
use quinn::AsyncUdpSocket;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, UdpSocket};
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;
use tokio_rustls::TlsAcceptor;

use support::{
    expect_recv, keypair, network, node_id, Cluster, TestClock, RELAY_SEED, SERVER_SEED,
    START_UNIX_SECS,
};

/// Seed of the node the relay client task belongs to.
const CLIENT_SEED: u8 = 0x71;
/// Seed of the far side node the client forwards to.
const PEER_SEED: u8 = 0x72;

/// A sender the client never uses: the tests hand outbound datagrams in
/// directly, exactly like the path layer would.
#[derive(Debug)]
struct NullSender;

impl Sender for NullSender {
    fn send(&self, _peer: PeerKey, _datagram: &[u8]) {}
}

/// Deps shortened so the fallback and the switch back happen in a test's
/// patience window instead of sixty seconds.
fn fast_fallback() -> FallbackConfig {
    FallbackConfig {
        udp_handshake_timeout: Duration::from_millis(200),
        handshake_backoff: Duration::from_millis(100),
        tcp_connect_timeout: Duration::from_secs(2),
        retry_udp_after: Duration::from_millis(300),
    }
}

/// The relay client under test, wired the way the path layer wires it.
struct Client {
    node_id: NodeId,
    socket: Arc<PeerSocket>,
    actions: mpsc::Sender<Action>,
    state: watch::Receiver<State>,
    shutdown: watch::Sender<bool>,
    ticket: watch::Sender<Option<RelayTicket>>,
    tasks: Vec<JoinHandle<()>>,
}

impl Client {
    /// Starts a client whose UDP addresses are the given ones and whose TCP
    /// fallback points at the relay.
    async fn start(
        cluster: &Cluster,
        udp_addrs: Vec<SocketAddr>,
        tcp_addrs: Vec<SocketAddr>,
        relay_key: NodeId,
        fallback: FallbackConfig,
    ) -> Self {
        let keys = keypair(&[CLIENT_SEED; 32]);
        let node = node_id(&keys);
        let udp = Arc::new(UdpSocket::bind("127.0.0.1:0").await.expect("client socket"));
        let local_addr = udp.local_addr().expect("local address");
        let socket = PeerSocket::new(
            local_addr,
            Arc::new(NullSender),
            SocketConfig {
                max_peers: 16,
                inbound_queue: 32,
                max_datagram: 2048,
            },
        );
        let (actions_tx, actions_rx) = mpsc::channel(256);
        let (state_tx, state_rx) = watch::channel(State::Idle);
        let (shutdown_tx, shutdown_rx) = watch::channel(false);

        let (payload, signature) =
            cluster.ticket(node, network(), cluster.clock.unix_secs() + 3600);
        let (ticket_tx, ticket_rx) =
            watch::channel(Some(RelayTicket::from_raw(&payload, &signature)));

        let config = ClientConfig {
            id: "r1".parse().expect("relay id"),
            relay_key: *relay_key.as_bytes(),
            addrs: udp_addrs,
            tcp_addrs,
            local: *node.as_bytes(),
            seed: [CLIENT_SEED; 32],
            server_keys: ServerKeyTrust::new(cluster.server_key, None),
            udp: Arc::clone(&udp),
            ticket: ticket_rx,
            socket: Arc::clone(&socket),
            actions: actions_rx,
            activity: Arc::new(AtomicU64::new(0)),
            state: state_tx,
            shutdown: shutdown_rx.clone(),
            fallback,
            proxy: None,
            keepalive_secs: Arc::new(AtomicU64::new(0)),
            path_layer: None,
        };

        let client = tokio::spawn(latchet_core::path::relay_client::run(config));
        // The path layer routes inbound relay messages into the action queue;
        // the tests do the same from the shared socket.
        let pump = tokio::spawn(pump_udp(udp, actions_tx.clone(), shutdown_rx));
        Self {
            node_id: node,
            socket,
            actions: actions_tx,
            state: state_rx,
            shutdown: shutdown_tx,
            ticket: ticket_tx,
            tasks: vec![client, pump],
        }
    }

    /// Waits until the client reports a session on the given transport.
    async fn wait_ready(&mut self, transport: RelayTransport, timeout: Duration) -> bool {
        let deadline = tokio::time::Instant::now() + timeout;
        loop {
            if let State::Ready {
                transport: current, ..
            } = *self.state.borrow()
            {
                // A session on the other transport is not what was asked for;
                // keep waiting for the switch instead of failing early.
                if current == transport {
                    return true;
                }
            }
            let remaining = deadline.saturating_duration_since(tokio::time::Instant::now());
            if remaining.is_zero() {
                return false;
            }
            if tokio::time::timeout(remaining, self.state.changed())
                .await
                .is_err()
            {
                return false;
            }
        }
    }

    /// Sends one datagram to a peer, as the path layer would.
    async fn send_to(&self, dst: NodeId, payload: &[u8]) {
        self.actions
            .send(Action::Send {
                message: encode_send(dst.as_bytes(), payload).expect("encode a SEND"),
            })
            .await
            .expect("client action queue");
    }

    /// Reads one datagram the client delivered to the QUIC engine.
    async fn recv_delivered(&self, timeout: Duration) -> Option<Vec<u8>> {
        let mut buffer = [0u8; 2048];
        let mut meta = [RecvMeta::default()];
        let mut slices = [IoSliceMut::new(&mut buffer)];
        let result = tokio::time::timeout(
            timeout,
            std::future::poll_fn(|context| self.socket.poll_recv(context, &mut slices, &mut meta)),
        )
        .await
        .ok()?
        .ok()?;
        if result == 0 {
            return None;
        }
        Some(buffer[..meta[0].len].to_vec())
    }
}

impl Drop for Client {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
        for task in &self.tasks {
            task.abort();
        }
    }
}

/// Feeds inbound relay messages from the shared socket into the action queue.
async fn pump_udp(
    socket: Arc<UdpSocket>,
    actions: mpsc::Sender<Action>,
    mut shutdown: watch::Receiver<bool>,
) {
    let mut buffer = [0u8; 2048];
    loop {
        tokio::select! {
            _ = shutdown.changed() => {
                if *shutdown.borrow() {
                    return;
                }
            }
            received = socket.recv_from(&mut buffer) => {
                let Ok((len, _from)) = received else {
                    continue;
                };
                if let Ok(message) = RelayMessage::decode(&buffer[..len]) {
                    let _ = actions.try_send(Action::Inbound(message));
                }
            }
        }
    }
}

/// Reserves an unused local UDP port: bind it, take the port, release it.
async fn unused_udp_address() -> SocketAddr {
    let socket = UdpSocket::bind("127.0.0.1:0").await.expect("reserve");
    socket.local_addr().expect("address")
}

/// A second relay with the same identity, bound on a chosen address.
async fn relay_like(cluster: &Cluster, udp: SocketAddr) -> Cluster {
    let identity = Arc::new(Identity::from_seed(&RELAY_SEED).expect("relay identity"));
    let relay_key = NodeId::from_bytes(identity.node_key());
    let clock = TestClock::new(START_UNIX_SECS);
    let config = RelayConfig::new(identity, vec![cluster.server_key], udp)
        .with_tcp_listen(Some("127.0.0.1:0".parse().expect("address")))
        .with_clock(clock.clone());
    let relay = Relay::bind(config).await.expect("second relay binds");
    Cluster {
        relay,
        server: keypair(&SERVER_SEED),
        server_key: cluster.server_key,
        relay_key,
        clock,
    }
}

#[tokio::test]
async fn the_tcp_fallback_authenticates_and_forwards_both_ways() {
    let cluster = Cluster::start().await;
    let peer = cluster.node(PEER_SEED, network()).await;
    peer.authenticate(&cluster, 3600).await.expect("peer auth");

    // The relay answers on TCP only as far as this client can tell.
    let dead_udp = unused_udp_address().await;
    let mut client = Client::start(
        &cluster,
        vec![dead_udp],
        vec![cluster.tcp()],
        cluster.relay_key,
        fast_fallback(),
    )
    .await;
    assert!(
        client
            .wait_ready(RelayTransport::Tcp, Duration::from_secs(10))
            .await,
        "the client did not fall back to TCP/TLS"
    );

    // Client to peer.
    client.send_to(peer.id, b"over the fallback").await;
    let recv = expect_recv(peer.recv_message().await.expect("peer receives"));
    assert_eq!(recv.src, client.node_id);
    assert_eq!(recv.payload, b"over the fallback");

    // Peer to client: the client has to deliver it to the QUIC engine, which
    // means the peer must look registered there.
    let peer_key: PeerKey = *peer.id.as_bytes();
    client
        .socket
        .register_peer(peer_key)
        .expect("register peer");
    peer.send_payload(cluster.udp(), client.node_id, b"back to the client")
        .await;
    assert_eq!(
        client
            .recv_delivered(Duration::from_secs(5))
            .await
            .as_deref(),
        Some(&b"back to the client"[..]),
        "the client did not deliver the forwarded datagram"
    );
}

/// A map that shares the node into another network, or ends that, brings a new
/// ticket while the session is up. The relay has to learn of it at once, not at
/// the next renewal.
#[tokio::test]
async fn a_ticket_with_other_networks_is_shown_to_the_relay_at_once() {
    let other = NetworkId::from_bytes([0x52; 16]);
    for transport in [RelayTransport::Udp, RelayTransport::Tcp] {
        let cluster = Cluster::start().await;
        let receiver = cluster.node(PEER_SEED, other).await;
        receiver
            .authenticate(&cluster, 3600)
            .await
            .expect("receiver auth");
        let udp = match transport {
            RelayTransport::Udp => cluster.udp(),
            RelayTransport::Tcp => unused_udp_address().await,
        };
        let mut client = Client::start(
            &cluster,
            vec![udp],
            vec![cluster.tcp()],
            cluster.relay_key,
            fast_fallback(),
        )
        .await;
        assert!(client.wait_ready(transport, Duration::from_secs(10)).await);
        client.send_to(receiver.id, b"before").await;
        receiver.expect_silence().await;

        let show_ticket = |shared_into: Vec<NetworkId>| {
            let expires = cluster.clock.unix_secs() + 3600;
            let ticket = RelayTicketPayload::new(client.node_id, network(), expires)
                .shared_into(shared_into)
                .encode()
                .expect("ticket");
            let signature = cluster.server.sign(&relay_ticket_signing_input(&ticket));
            let signature = signature.as_ref().try_into().expect("signature");
            client
                .ticket
                .send_replace(Some(RelayTicket::from_raw(&ticket, signature)));
        };
        show_ticket(vec![other]);

        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            client.send_to(receiver.id, b"after").await;
            let wait = Duration::from_millis(100);
            if let Ok(Some(message)) = tokio::time::timeout(wait, receiver.recv_message()).await {
                assert_eq!(expect_recv(message).payload, b"after");
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the relay did not learn of the share over {transport:?}"
            );
        }

        // The end of the share closes the way through the relay as fast.
        show_ticket(vec![]);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        loop {
            client.send_to(receiver.id, b"after the end").await;
            let wait = Duration::from_millis(300);
            let message = tokio::time::timeout(wait, receiver.recv_message()).await;
            if !matches!(message, Ok(Some(_))) {
                break;
            }
            assert!(
                tokio::time::Instant::now() < deadline,
                "the relay did not learn of the end of the share over {transport:?}"
            );
            // Slow enough that the relay's rate limit is not what ends this.
            tokio::time::sleep(Duration::from_millis(100)).await;
        }
        assert!(client.wait_ready(transport, Duration::from_secs(1)).await);
    }
}

#[tokio::test]
async fn the_client_moves_back_to_udp_when_the_relay_answers_again() {
    let fallback_relay = Cluster::start().await;
    // Reserve the UDP address the client will first find silent.
    let reserved = unused_udp_address().await;
    let mut client = Client::start(
        &fallback_relay,
        vec![reserved],
        vec![fallback_relay.tcp()],
        fallback_relay.relay_key,
        fast_fallback(),
    )
    .await;
    assert!(
        client
            .wait_ready(RelayTransport::Tcp, Duration::from_secs(10))
            .await,
        "the client did not fall back to TCP/TLS"
    );

    // A relay with the same identity now listens on the reserved UDP address:
    // UDP answers again, so the client must move back without a new network map.
    let udp_relay = relay_like(&fallback_relay, reserved).await;
    assert!(
        client
            .wait_ready(RelayTransport::Udp, Duration::from_secs(10))
            .await,
        "the client did not move back to UDP"
    );

    // Data flows over the new transport.
    let peer = udp_relay.node(PEER_SEED, network()).await;
    peer.authenticate(&udp_relay, 3600)
        .await
        .expect("peer auth");
    client.send_to(peer.id, b"after the switch").await;
    let recv = expect_recv(peer.recv_message().await.expect("peer receives"));
    assert_eq!(recv.src, client.node_id);
    assert_eq!(recv.payload, b"after the switch");
}

#[tokio::test]
async fn a_wrong_pinned_relay_key_is_refused() {
    let cluster = Cluster::start().await;
    let dead_udp = unused_udp_address().await;
    let wrong_key = node_id(&keypair(&[0x66; 32]));
    let client = Client::start(
        &cluster,
        vec![dead_udp],
        vec![cluster.tcp()],
        wrong_key,
        fast_fallback(),
    )
    .await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    while tokio::time::Instant::now() < deadline {
        let state = *client.state.borrow();
        assert!(
            !matches!(state, State::Ready { .. }),
            "the client authenticated against a relay it did not pin: {state:?}"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

#[tokio::test]
async fn framing_errors_close_the_fallback_connection() {
    let relay_key = NodeId::from_bytes(
        Identity::from_seed(&RELAY_SEED)
            .expect("identity")
            .node_key(),
    );
    // A TLS listener that speaks just enough of the relay protocol to answer
    // HELLO and then break the framing.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let address = listener.local_addr().expect("address");
    let identity = Arc::new(Identity::from_seed(&RELAY_SEED).expect("identity"));
    let acceptor = TlsAcceptor::from(Arc::new(
        latchet_core::tls::server_config_relay_fallback(&identity).expect("tls config"),
    ));
    let connections = Arc::new(AtomicUsize::new(0));
    let accepted = Arc::clone(&connections);
    let server = tokio::spawn(async move {
        loop {
            let Ok((stream, _peer)) = listener.accept().await else {
                return;
            };
            accepted.fetch_add(1, Ordering::SeqCst);
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(mut tls) = acceptor.accept(stream).await else {
                    return;
                };
                // Read the HELLO frame, then answer with a frame whose length is
                // zero: the client must treat the stream as broken and reconnect.
                let mut length = [0u8; 2];
                if tls.read_exact(&mut length).await.is_err() {
                    return;
                }
                let declared = usize::from(u16::from_be_bytes(length));
                let mut message = vec![0u8; declared];
                if tls.read_exact(&mut message).await.is_err() {
                    return;
                }
                let _ = tls.write_all(&[0x00, 0x00]).await;
                let mut sink = [0u8; 16];
                let _ = tls.read(&mut sink).await;
            });
        }
    });

    let dead_udp = unused_udp_address().await;
    let cluster = Cluster::start().await;
    let client = Client::start(
        &cluster,
        vec![dead_udp],
        vec![address],
        relay_key,
        fast_fallback(),
    )
    .await;
    // Each broken connection must be replaced by a new one, and the client must
    // never consider itself authenticated.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        assert!(!matches!(*client.state.borrow(), State::Ready { .. }));
        if connections.load(Ordering::SeqCst) >= 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        connections.load(Ordering::SeqCst) >= 3,
        "the client did not reconnect after the framing error ({} connections)",
        connections.load(Ordering::SeqCst)
    );
    server.abort();
}

#[tokio::test]
async fn a_silent_relay_does_not_leave_the_client_hanging() {
    // A TCP listener that accepts and never completes the TLS handshake: the
    // connect and handshake timeouts must bound the attempt and let the client
    // try again.
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("listener");
    let address = listener.local_addr().expect("address");
    let connections = Arc::new(AtomicUsize::new(0));
    let accepted = Arc::clone(&connections);
    let server = tokio::spawn(async move {
        let mut held = Vec::new();
        while let Ok((stream, _peer)) = listener.accept().await {
            accepted.fetch_add(1, Ordering::SeqCst);
            held.push(stream);
        }
    });
    let cluster = Cluster::start().await;
    let dead_udp = unused_udp_address().await;
    let client = Client::start(
        &cluster,
        vec![dead_udp],
        vec![address],
        cluster.relay_key,
        FallbackConfig {
            tcp_connect_timeout: Duration::from_millis(150),
            ..fast_fallback()
        },
    )
    .await;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        assert!(!matches!(*client.state.borrow(), State::Ready { .. }));
        if connections.load(Ordering::SeqCst) >= 3 {
            break;
        }
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(
        connections.load(Ordering::SeqCst) >= 3,
        "the client did not retry after a stalled TLS handshake ({} connections)",
        connections.load(Ordering::SeqCst)
    );
    server.abort();
}
