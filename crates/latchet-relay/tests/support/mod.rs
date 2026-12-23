// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! Shared support for the relay integration tests.
//!
//! The tests drive a real relay over real loopback sockets. There is no mock
//! relay and no fake transport: a test node is a UDP socket (or a TLS
//! connection) with an ed25519 key, tickets are signed with a real key, and the
//! AUTH messages carry real signatures. Only the clock is synthetic, so the
//! cookie slices and the session expiry can be exercised without sleeping.
#![allow(dead_code)]

use std::io;
use std::net::SocketAddr;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;
use std::time::Duration;

use latchet_core::tls::Identity;
use latchet_proto::identity::{NetworkId, NodeId};
use latchet_proto::limits::MAX_RELAY_DATAGRAM;
use latchet_proto::netmap::RelayTicketPayload;
use latchet_proto::relay::{
    auth_signing_input, encode_tcp_frame, Auth, AuthErr, AuthErrCode, AuthOk, Challenge, Hello,
    Recv, RelayMessage, Send,
};
use latchet_proto::sign::relay_ticket_signing_input;
use latchet_relay::clock::Clock;
use latchet_relay::config::{RelayConfig, RelayLimits};
use latchet_relay::Relay;
use ring::signature::{Ed25519KeyPair, KeyPair};
use rustls::pki_types::ServerName;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpStream, UdpSocket};
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

/// Seed of the test server key that signs tickets.
pub const SERVER_SEED: [u8; 32] = [0x51; 32];
/// Seed of the test relay key.
pub const RELAY_SEED: [u8; 32] = [0x9a; 32];
/// The moment the synthetic clock starts at.
pub const START_UNIX_SECS: u64 = 1_760_000_000;
/// How long a test waits for a datagram before deciding none arrived.
pub const RECV_TIMEOUT: Duration = Duration::from_millis(500);

/// A key pair from a fixed seed.
pub fn keypair(seed: &[u8; 32]) -> Ed25519KeyPair {
    Ed25519KeyPair::from_seed_unchecked(seed).expect("key pair")
}

/// The NodeId of a key pair.
pub fn node_id(pair: &Ed25519KeyPair) -> NodeId {
    NodeId::from_bytes(pair.public_key().as_ref().try_into().expect("32 bytes"))
}

/// The network id used by most tests.
pub fn network() -> NetworkId {
    NetworkId::from_bytes([0x31; 16])
}

/// A clock the test drives by hand.
#[derive(Debug, Default)]
pub struct TestClock {
    unix: AtomicU64,
    millis: AtomicU64,
}

impl TestClock {
    /// A clock at the given UNIX second.
    pub fn new(unix_secs: u64) -> Arc<Self> {
        Arc::new(Self {
            unix: AtomicU64::new(unix_secs),
            millis: AtomicU64::new(0),
        })
    }

    /// Moves the clock forward.
    pub fn advance(&self, seconds: u64) {
        self.unix.fetch_add(seconds, Ordering::Relaxed);
        self.millis
            .fetch_add(seconds.saturating_mul(1000), Ordering::Relaxed);
    }

    /// The current UNIX second.
    pub fn unix_secs(&self) -> u64 {
        self.unix.load(Ordering::Relaxed)
    }
}

impl Clock for TestClock {
    fn unix_secs(&self) -> u64 {
        self.unix.load(Ordering::Relaxed)
    }

    fn now_millis(&self) -> u64 {
        self.millis.load(Ordering::Relaxed)
    }
}

/// A running relay with the test server key.
pub struct Cluster {
    pub relay: Relay,
    pub server: Ed25519KeyPair,
    pub server_key: NodeId,
    pub relay_key: NodeId,
    pub clock: Arc<TestClock>,
}

impl Cluster {
    /// Starts a relay on loopback with the protocol defaults.
    pub async fn start() -> Self {
        Self::start_with(RelayLimits::default()).await
    }

    /// Starts a relay on loopback with explicit limits.
    pub async fn start_with(limits: RelayLimits) -> Self {
        let clock = TestClock::new(START_UNIX_SECS);
        let identity = Arc::new(Identity::from_seed(&RELAY_SEED).expect("relay identity"));
        let relay_key = NodeId::from_bytes(identity.node_key());
        let server = keypair(&SERVER_SEED);
        let server_key = node_id(&server);
        let udp = SocketAddr::from(([127, 0, 0, 1], 0));
        let tcp = SocketAddr::from(([127, 0, 0, 1], 0));
        let config = RelayConfig::new(identity, vec![server_key], udp)
            .with_tcp_listen(Some(tcp))
            .with_limits(limits)
            .with_clock(clock.clone());
        let relay = Relay::bind(config).await.expect("relay binds");
        Self {
            relay,
            server,
            server_key,
            relay_key,
            clock,
        }
    }

    /// The relay's UDP address.
    pub fn udp(&self) -> SocketAddr {
        self.relay.local_addr()
    }

    /// The relay's TCP/TLS address.
    pub fn tcp(&self) -> SocketAddr {
        self.relay.tcp_local_addr().expect("tcp listener")
    }

    /// A node that is not authenticated yet.
    pub async fn node(&self, seed_byte: u8, net: NetworkId) -> TestNode {
        TestNode::new(seed_byte, net).await
    }

    /// A relay ticket for a node, signed by the test server key.
    pub fn ticket(&self, node: NodeId, net: NetworkId, exp: u64) -> (Vec<u8>, [u8; 64]) {
        let payload =
            serde_json::to_vec(&RelayTicketPayload::new(node, net, exp)).expect("payload");
        let signature = self.server.sign(&relay_ticket_signing_input(&payload));
        let mut ticket_sig = [0u8; 64];
        ticket_sig.copy_from_slice(signature.as_ref());
        (payload, ticket_sig)
    }
}

/// One node of the test network, speaking UDP.
pub struct TestNode {
    pub socket: UdpSocket,
    pub key: Ed25519KeyPair,
    pub id: NodeId,
    pub net: NetworkId,
}

impl TestNode {
    /// Binds a loopback socket and makes a key.
    pub async fn new(seed_byte: u8, net: NetworkId) -> Self {
        let key = keypair(&[seed_byte; 32]);
        let id = node_id(&key);
        let socket = UdpSocket::bind(SocketAddr::from(([127, 0, 0, 1], 0)))
            .await
            .expect("node socket");
        Self {
            socket,
            key,
            id,
            net,
        }
    }

    /// The local address the relay sees.
    pub fn address(&self) -> SocketAddr {
        self.socket.local_addr().expect("local address")
    }

    /// Sends raw bytes to an address.
    pub async fn send_raw(&self, to: SocketAddr, bytes: &[u8]) {
        self.socket.send_to(bytes, to).await.expect("send");
    }

    /// Receives one datagram, or None when nothing arrived in time.
    pub async fn recv_raw(&self) -> Option<(Vec<u8>, SocketAddr)> {
        let mut buffer = [0u8; MAX_RELAY_DATAGRAM + 1];
        match tokio::time::timeout(RECV_TIMEOUT, self.socket.recv_from(&mut buffer)).await {
            Ok(Ok((len, from))) => Some((buffer[..len].to_vec(), from)),
            Ok(Err(error)) => panic!("receive failed: {error}"),
            Err(_) => None,
        }
    }

    /// Receives one relay message.
    pub async fn recv_message(&self) -> Option<RelayMessage> {
        let (bytes, _) = self.recv_raw().await?;
        Some(RelayMessage::decode(&bytes).expect("relay message"))
    }

    /// Sends one relay message.
    pub async fn send_message(&self, to: SocketAddr, message: &RelayMessage) {
        self.send_raw(to, &message.encode().expect("encode")).await;
    }

    /// Asks the relay for a challenge.
    pub async fn challenge(&self, relay: SocketAddr) -> Challenge {
        self.send_message(
            relay,
            &RelayMessage::Hello(Hello {
                nonce: [0x66; 16],
                node: self.id,
            }),
        )
        .await;
        match self.recv_message().await {
            Some(RelayMessage::Challenge(challenge)) => challenge,
            other => panic!("expected a challenge, got {other:?}"),
        }
    }

    /// Builds an AUTH message with the test server ticket.
    pub fn auth(
        &self,
        server: &Ed25519KeyPair,
        relay_key: NodeId,
        cookie: &[u8; 16],
        net: NetworkId,
        exp: u64,
    ) -> Vec<u8> {
        let payload =
            serde_json::to_vec(&RelayTicketPayload::new(self.id, net, exp)).expect("payload");
        let ticket = server.sign(&relay_ticket_signing_input(&payload));
        let mut ticket_sig = [0u8; 64];
        ticket_sig.copy_from_slice(ticket.as_ref());
        self.auth_with(cookie, payload, ticket_sig, relay_key)
    }

    /// Builds an AUTH message from explicit ticket bytes and signatures.
    pub fn auth_with(
        &self,
        cookie: &[u8; 16],
        ticket_payload: Vec<u8>,
        ticket_sig: [u8; 64],
        relay_key: NodeId,
    ) -> Vec<u8> {
        let signature = self
            .key
            .sign(&auth_signing_input(cookie, relay_key, [0x66; 16]));
        let mut node_sig = [0u8; 64];
        node_sig.copy_from_slice(signature.as_ref());
        RelayMessage::Auth(Auth {
            nonce: [0x66; 16],
            node: self.id,
            cookie: *cookie,
            ticket_payload,
            ticket_sig,
            node_sig,
        })
        .encode()
        .expect("auth encodes")
    }

    /// Runs the whole HELLO / CHALLENGE / AUTH sequence.
    pub async fn authenticate(
        &self,
        cluster: &Cluster,
        exp_offset: u64,
    ) -> Result<AuthOk, AuthErrCode> {
        let challenge = self.challenge(cluster.udp()).await;
        let exp = cluster.clock.unix_secs() + exp_offset;
        let message = self.auth(
            &cluster.server,
            cluster.relay_key,
            &challenge.cookie,
            self.net,
            exp,
        );
        self.send_raw(cluster.udp(), &message).await;
        match self.recv_message().await {
            Some(RelayMessage::AuthOk(ok)) => Ok(ok),
            Some(RelayMessage::AuthErr(error)) => Err(error.code),
            other => panic!("expected an auth answer, got {other:?}"),
        }
    }

    /// Authenticates with explicit ticket claims.
    pub async fn authenticate_with_ticket(
        &self,
        cluster: &Cluster,
        payload: Vec<u8>,
    ) -> Result<AuthOk, AuthErrCode> {
        let challenge = self.challenge(cluster.udp()).await;
        let signature = cluster.server.sign(&relay_ticket_signing_input(&payload));
        let mut ticket_sig = [0u8; 64];
        ticket_sig.copy_from_slice(signature.as_ref());
        let message = self.auth_with(&challenge.cookie, payload, ticket_sig, cluster.relay_key);
        self.send_raw(cluster.udp(), &message).await;
        match self.recv_message().await {
            Some(RelayMessage::AuthOk(ok)) => Ok(ok),
            Some(RelayMessage::AuthErr(error)) => Err(error.code),
            other => panic!("expected an auth answer, got {other:?}"),
        }
    }

    /// Sends an opaque payload to another node.
    pub async fn send_payload(&self, relay: SocketAddr, dst: NodeId, payload: &[u8]) {
        self.send_message(
            relay,
            &RelayMessage::Send(Send {
                nonce: [0x66; 16],
                dst,
                payload: payload.to_vec(),
            }),
        )
        .await;
    }

    /// Sends a keepalive.
    pub async fn keepalive(&self, relay: SocketAddr) {
        self.send_message(relay, &RelayMessage::Keepalive([0x66; 16]))
            .await;
    }

    /// Asserts that nothing arrives within the receive timeout.
    pub async fn expect_silence(&self) {
        if let Some((bytes, from)) = self.recv_raw().await {
            panic!(
                "expected no datagram, got {} bytes from {from}: {:?}",
                bytes.len(),
                RelayMessage::decode(&bytes)
            );
        }
    }
}

/// The decoded payload of a RECV message, if the message is one.
pub fn expect_recv(message: RelayMessage) -> Recv {
    match message {
        RelayMessage::Recv(recv) => recv,
        other => panic!("expected a RECV message, got {other:?}"),
    }
}

/// The decoded payload of a PEER_GONE message, if the message is one.
pub fn expect_peer_gone(message: RelayMessage) -> NodeId {
    match message {
        RelayMessage::PeerGone(gone) => gone.dst,
        other => panic!("expected a PEER_GONE message, got {other:?}"),
    }
}

/// The decoded AUTH_ERR code, if the message is one.
pub fn expect_auth_err(message: RelayMessage) -> AuthErrCode {
    match message {
        RelayMessage::AuthErr(AuthErr { code, .. }) => code,
        other => panic!("expected an AUTH_ERR message, got {other:?}"),
    }
}

/// A node of the test network, speaking the TCP/TLS fallback.
pub struct TcpNode {
    pub stream: TlsStream<TcpStream>,
    pub key: Ed25519KeyPair,
    pub id: NodeId,
    pub net: NetworkId,
}

impl TcpNode {
    /// Opens the TLS fallback and pins the relay key.
    pub async fn connect(cluster: &Cluster, seed_byte: u8, net: NetworkId) -> Self {
        Self::connect_with(cluster, seed_byte, net, client_config(cluster.relay_key)).await
    }

    /// Opens the TLS fallback without offering any ALPN, which the relay
    /// refuses to serve.
    pub async fn connect_without_alpn(cluster: &Cluster, seed_byte: u8, net: NetworkId) -> Self {
        let mut config = client_config(cluster.relay_key);
        config.alpn_protocols.clear();
        Self::connect_with(cluster, seed_byte, net, config).await
    }

    async fn connect_with(
        cluster: &Cluster,
        seed_byte: u8,
        net: NetworkId,
        config: rustls::ClientConfig,
    ) -> Self {
        let key = keypair(&[seed_byte; 32]);
        let id = node_id(&key);
        let connector = TlsConnector::from(Arc::new(config));
        let stream = connector
            .connect(
                ServerName::try_from("relay").expect("server name"),
                TcpStream::connect(cluster.tcp())
                    .await
                    .expect("tcp connect"),
            )
            .await
            .expect("tls handshake");
        Self {
            stream,
            key,
            id,
            net,
        }
    }

    /// Writes one framed relay message.
    pub async fn send_message(&mut self, message: &RelayMessage) {
        let bytes = message.encode().expect("encode");
        let frame = encode_tcp_frame(&bytes).expect("frame");
        self.stream.write_all(&frame).await.expect("write frame");
    }

    /// Reads one framed relay message, or None when the connection ended or
    /// nothing arrived in time.
    pub async fn recv_message(&mut self) -> Option<RelayMessage> {
        tokio::time::timeout(RECV_TIMEOUT * 4, self.read_message())
            .await
            .ok()
            .flatten()
    }

    async fn read_message(&mut self) -> Option<RelayMessage> {
        let mut length = [0u8; 2];
        match self.stream.read_exact(&mut length).await {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return None,
            Err(error) => panic!("read failed: {error}"),
        }
        let declared = usize::from(u16::from_be_bytes(length));
        assert!(declared > 0, "a zero length frame is a protocol error");
        let mut message = vec![0u8; declared];
        match self.stream.read_exact(&mut message).await {
            Ok(_) => {}
            Err(error) if error.kind() == io::ErrorKind::UnexpectedEof => return None,
            Err(error) => panic!("read failed: {error}"),
        }
        Some(RelayMessage::decode(&message).expect("relay message"))
    }

    /// The local address of the TLS connection, which is the source address the
    /// relay sees for this session.
    pub fn local_address(&self) -> SocketAddr {
        self.stream.get_ref().0.local_addr().expect("local address")
    }

    /// The ALPN the handshake negotiated, if any.
    pub fn negotiated_alpn(&self) -> Option<Vec<u8>> {
        self.stream
            .get_ref()
            .1
            .alpn_protocol()
            .map(|protocol| protocol.to_vec())
    }

    /// Sends raw frame bytes, for the framing violation tests.
    pub async fn send_raw_frame(&mut self, bytes: &[u8]) {
        self.stream.write_all(bytes).await.expect("write raw frame");
    }

    /// True when the connection is closed by the relay.
    pub async fn closed(&mut self) -> bool {
        let mut buffer = [0u8; 1];
        match tokio::time::timeout(RECV_TIMEOUT * 2, self.stream.read(&mut buffer)).await {
            Ok(Ok(0)) | Ok(Err(_)) => true,
            Ok(Ok(_)) => false,
            Err(_) => false,
        }
    }

    /// Runs the whole HELLO / CHALLENGE / AUTH sequence.
    pub async fn authenticate(
        &mut self,
        cluster: &Cluster,
        exp_offset: u64,
    ) -> Result<AuthOk, AuthErrCode> {
        let payload = serde_json::to_vec(&RelayTicketPayload::new(
            self.id,
            self.net,
            cluster.clock.unix_secs() + exp_offset,
        ))
        .expect("payload");
        self.authenticate_with_payload(cluster, payload).await
    }

    /// Signs and sends supplied payload bytes over the TLS fallback.
    pub async fn authenticate_with_payload(
        &mut self,
        cluster: &Cluster,
        payload: Vec<u8>,
    ) -> Result<AuthOk, AuthErrCode> {
        self.send_message(&RelayMessage::Hello(Hello {
            nonce: [0x66; 16],
            node: self.id,
        }))
        .await;
        let challenge = match self.recv_message().await {
            Some(RelayMessage::Challenge(challenge)) => challenge,
            other => panic!("expected a challenge, got {other:?}"),
        };
        let ticket = cluster.server.sign(&relay_ticket_signing_input(&payload));
        let mut ticket_sig = [0u8; 64];
        ticket_sig.copy_from_slice(ticket.as_ref());
        let signature = self.key.sign(&auth_signing_input(
            &challenge.cookie,
            cluster.relay_key,
            [0x66; 16],
        ));
        let mut node_sig = [0u8; 64];
        node_sig.copy_from_slice(signature.as_ref());
        self.send_message(&RelayMessage::Auth(Auth {
            nonce: [0x66; 16],
            node: self.id,
            cookie: challenge.cookie,
            ticket_payload: payload,
            ticket_sig,
            node_sig,
        }))
        .await;
        match self.recv_message().await {
            Some(RelayMessage::AuthOk(ok)) => Ok(ok),
            Some(RelayMessage::AuthErr(error)) => Err(error.code),
            other => panic!("expected an auth answer, got {other:?}"),
        }
    }

    /// Sends an opaque payload to another node.
    pub async fn send_payload(&mut self, dst: NodeId, payload: &[u8]) {
        self.send_message(&RelayMessage::Send(Send {
            nonce: [0x66; 16],
            dst,
            payload: payload.to_vec(),
        }))
        .await;
    }
}

/// A client configuration that pins the relay key, presents no certificate and
/// negotiates the relay ALPN, exactly as the fallback transport does.
pub fn client_config(relay_key: NodeId) -> rustls::ClientConfig {
    latchet_core::tls::client_config_relay_fallback(*relay_key.as_bytes())
        .expect("relay fallback client config")
}
