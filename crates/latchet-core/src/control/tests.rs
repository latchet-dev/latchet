use super::*;
use crate::server_key::NextServerKey;
use latchet_proto::control::Response;
use latchet_proto::identity::NetworkId;
use latchet_proto::netmap::{Network, RelayTicket, RelayTicketPayload, SelfNode};
use ring::signature::KeyPair;

const NETWORK_ID: &str = "u7Ql2mYb9Xe4Tz1pRc3aBw";
const SERVER_SEED: [u8; 32] = [7u8; 32];

fn server_keypair() -> ring::signature::Ed25519KeyPair {
    ring::signature::Ed25519KeyPair::from_seed_unchecked(&SERVER_SEED).expect("key")
}

fn server_key() -> NodeId {
    let key = server_keypair();
    NodeId::from_slice(key.public_key().as_ref()).expect("node id")
}

fn node_id(byte: u8) -> NodeId {
    NodeId::from_slice(&[byte; 32]).expect("node id")
}

fn signed_ticket(node: NodeId, exp: u64) -> RelayTicket {
    let payload = serde_json::to_vec(&RelayTicketPayload::new(
        node,
        NetworkId::parse(NETWORK_ID).expect("network id"),
        exp,
    ))
    .expect("ticket json");
    let key = server_keypair();
    let signature = key.sign(&latchet_proto::sign::relay_ticket_signing_input(&payload));
    let mut bytes = [0u8; 64];
    bytes.copy_from_slice(signature.as_ref());
    RelayTicket::from_raw(&payload, &bytes)
}

fn sample_map(self_id: NodeId) -> Netmap {
    Netmap {
        version: 1,
        network: Network {
            id: NetworkId::parse(NETWORK_ID).expect("network id"),
            suffix: "latchet.internal".to_owned(),
        },
        self_node: SelfNode {
            key: self_id,
            name: NodeName::parse("api").expect("name"),
            tags: Vec::new(),
            expires_at: None,
            routes_out: None,
            routes_in: None,
            ip6: latchet_proto::names::node_ip6(
                &NetworkId::parse(NETWORK_ID).expect("network id"),
                &self_id,
            ),
        },
        peers: Vec::new(),
        relays: Vec::new(),
        relay_ticket: signed_ticket(self_id, 1_760_003_600),
        endpoints: Vec::new(),
        server_time: 1_760_000_000,
        server_key_next: None,
        lock_policy: None,
        names: None,
        multihop_offers: None,
    }
}

#[test]
fn backoff_follows_the_documented_sequence() {
    // Attempts 0 and 1 are the first reconnect and carry no nominal delay:
    // their delay is the uniform spread, applied by `jittered_delay`.
    assert_eq!(backoff_delay(0), Duration::ZERO);
    assert_eq!(backoff_delay(1), Duration::ZERO);
    let seconds: Vec<u64> = (2..=10)
        .map(|attempt| backoff_delay(attempt).as_secs())
        .collect();
    assert_eq!(seconds, vec![1, 2, 4, 8, 16, 32, 60, 60, 60]);
}

#[test]
fn the_first_reconnect_is_spread_over_five_seconds() {
    // A server restart drops every node at once; the first attempt must not
    // be a fixed one second that re-creates the burst.
    assert_eq!(jittered_delay(1, 0), Duration::ZERO);
    assert_eq!(
        jittered_delay(1, 500),
        Duration::from_millis(FIRST_RECONNECT_SPREAD_MS / 2)
    );
    assert_eq!(
        jittered_delay(1, 1000),
        Duration::from_millis(FIRST_RECONNECT_SPREAD_MS)
    );
    assert_eq!(jittered_delay(0, 1000), jittered_delay(1, 1000));
    // Every sample lands inside the window, and the low samples are far
    // from the old fixed one second.
    for sample in 0..=1000 {
        let delay = jittered_delay(1, sample).as_millis() as u64;
        assert!(
            delay <= FIRST_RECONNECT_SPREAD_MS,
            "sample {sample}: {delay}"
        );
    }
    assert!(jittered_delay(1, 0) < Duration::from_millis(500));
}

#[test]
fn jitter_stays_within_twenty_percent_and_caps_at_a_minute() {
    for attempt in 2..=12 {
        let base = backoff_delay(attempt).as_millis() as u64;
        let low = base * 80 / 100;
        let high = (base * 120 / 100).min(MAX_BACKOFF_SECS * 1000);
        assert_eq!(jittered_delay(attempt, 0).as_millis() as u64, low);
        assert_eq!(jittered_delay(attempt, 1000).as_millis() as u64, high);
        let mut previous = 0;
        for sample in 0..=1000 {
            let delay = jittered_delay(attempt, sample).as_millis() as u64;
            assert!(
                delay >= low && delay <= high,
                "attempt {attempt} sample {sample} gave {delay}"
            );
            assert!(
                delay >= previous,
                "jitter must not shorten with a larger sample"
            );
            previous = delay;
        }
        assert!(
            jittered_delay(attempt, 1000) <= Duration::from_secs(MAX_BACKOFF_SECS),
            "attempt {attempt} exceeded the documented cap"
        );
    }
    // The exponential reaches the cap and stays there.
    assert_eq!(backoff_delay(12), Duration::from_secs(MAX_BACKOFF_SECS));
}

#[test]
fn permanent_errors_match_the_specification() {
    for code in [
        ErrorCode::JoinSecretInvalid,
        ErrorCode::JoinSecretExpired,
        ErrorCode::JoinSecretRevoked,
        ErrorCode::JoinSecretExhausted,
        ErrorCode::InvalidJoinToken,
        ErrorCode::NodeRemoved,
        ErrorCode::NodeExpired,
        ErrorCode::NodeLimit,
        ErrorCode::VersionUnsupported,
        ErrorCode::NameTaken,
        ErrorCode::NodeKeyInUse,
    ] {
        assert!(is_permanent(code), "{code} must be permanent");
    }
    for code in [
        ErrorCode::Internal,
        ErrorCode::RateLimited,
        ErrorCode::ResourceLimit,
        ErrorCode::ControlUnavailable,
        ErrorCode::Timeout,
        ErrorCode::Unauthorized,
    ] {
        assert!(!is_permanent(code), "{code} must be retried");
    }
}

#[test]
fn a_map_with_a_valid_ticket_is_accepted() {
    let self_id = node_id(0x11);
    let map = sample_map(self_id);
    verify_netmap(&map, self_id, &ServerKeyTrust::new(server_key(), None)).expect("valid map");
}

#[test]
fn a_map_with_a_tampered_ticket_is_rejected() {
    let self_id = node_id(0x11);
    let mut map = sample_map(self_id);
    let payload = map.relay_ticket.payload_bytes().expect("payload");
    let mut signature = map.relay_ticket.signature().expect("signature");
    signature[0] ^= 1;
    map.relay_ticket = RelayTicket::from_raw(&payload, &signature);
    let error = verify_netmap(&map, self_id, &ServerKeyTrust::new(server_key(), None))
        .expect_err("tampered ticket");
    assert_eq!(error.code, ErrorCode::NetmapInvalid);
}

#[test]
fn a_map_addressed_to_another_node_is_rejected() {
    let self_id = node_id(0x11);
    let map = sample_map(self_id);
    let error = verify_netmap(
        &map,
        node_id(0x22),
        &ServerKeyTrust::new(server_key(), None),
    )
    .expect_err("foreign map");
    assert_eq!(error.code, ErrorCode::NetmapInvalid);
}

#[test]
fn a_map_signed_by_another_key_is_rejected() {
    let self_id = node_id(0x11);
    let map = sample_map(self_id);
    let error = verify_netmap(&map, self_id, &ServerKeyTrust::new(node_id(0x99), None))
        .expect_err("wrong server key");
    assert_eq!(error.code, ErrorCode::NetmapInvalid);
}

#[tokio::test]
async fn frame_reader_decodes_responses() {
    let (mut peer, local) = tokio::io::duplex(4096);
    let mut reader = FrameReader::new(local);
    let payload = Response::ok(9).encode().expect("response");
    let frame = encode_frame(&payload).expect("frame");
    peer.write_all(&frame).await.expect("write");
    match reader.next_message().await.expect("message") {
        ServerFrame::ResponseOk { id, result } => {
            assert_eq!(id, 9);
            assert!(result.get().trim_start().starts_with('{'));
        }
        other => panic!("unexpected message: {other:?}"),
    }
}

#[tokio::test]
async fn frame_reader_rejects_garbage_and_reports_a_closed_connection() {
    let (mut peer, local) = tokio::io::duplex(4096);
    let mut reader = FrameReader::new(local);
    let payload = br#"{"neither":"response nor event"}"#;
    let frame = encode_frame(payload).expect("frame");
    peer.write_all(&frame).await.expect("write");
    match reader.next_message().await {
        Err(ConnectionError::Protocol) => {}
        other => panic!("unexpected result: {other:?}"),
    }

    let (peer, local) = tokio::io::duplex(4096);
    let mut reader = FrameReader::new(local);
    drop(peer);
    match reader.next_message().await {
        Err(ConnectionError::Closed) => {}
        other => panic!("unexpected result: {other:?}"),
    }
}

#[tokio::test]
async fn frame_reader_surfaces_netmap_invalid_for_forged_ip6_map() {
    let (mut peer, local) = tokio::io::duplex(16384);
    let mut reader = FrameReader::new(local);
    let node = NodeId::from_bytes([0x11; 32]);
    let mut map = sample_map(node);
    let mut forged = latchet_proto::names::node_ip6(&map.network.id, &node).octets();
    forged[15] ^= 0xff;
    map.self_node.ip6 = std::net::Ipv6Addr::from(forged);
    let payload = PushEvent::Netmap(Box::new(map)).encode().expect("encode");
    let frame = encode_frame(&payload).expect("frame");
    peer.write_all(&frame).await.expect("write");
    match reader
        .next_message()
        .await
        .expect("classified netmap error")
    {
        ServerFrame::Event(PushEvent::MapError { error }) => {
            assert_eq!(error.code, ErrorCode::NetmapInvalid);
            assert!(
                error.message.contains("IPv6 overlay address"),
                "unexpected message: {}",
                error.message
            );
        }
        other => panic!("expected MapError(NetmapInvalid), got {other:?}"),
    }
}

#[tokio::test]
async fn responses_for_unknown_ids_are_ignored() {
    let mut pending: HashMap<u64, Pending> = HashMap::new();
    let (reply, mut wait) = oneshot::channel();
    pending.insert(
        5,
        Pending {
            reply: Reply::Request(reply),
            deadline: Instant::now() + REQUEST_TIMEOUT,
        },
    );
    let ok = |id| ServerFrame::ResponseOk {
        id,
        result: RawValue::from_string("{}".to_owned()).expect("empty object"),
    };
    assert!(!resolve(&mut pending, ok(6)));
    assert!(pending.contains_key(&5));
    assert!(!resolve(&mut pending, ok(5)));
    assert_eq!(wait.try_recv().expect("answer").expect("ok").get(), "{}");
}

#[tokio::test]
async fn a_logout_response_stops_the_connection() {
    let mut pending: HashMap<u64, Pending> = HashMap::new();
    let (reply, wait) = oneshot::channel();
    pending.insert(
        3,
        Pending {
            reply: Reply::Logout(reply),
            deadline: Instant::now() + REQUEST_TIMEOUT,
        },
    );
    assert!(resolve(
        &mut pending,
        ServerFrame::ResponseOk {
            id: 3,
            result: RawValue::from_string("{}".to_owned()).expect("empty object"),
        }
    ));
    assert_eq!(wait.await.expect("answer"), Ok(()));
}

#[tokio::test]
async fn a_failed_connection_fails_every_pending_request() {
    let mut pending: HashMap<u64, Pending> = HashMap::new();
    let (request, request_wait) = oneshot::channel();
    let (logout, logout_wait) = oneshot::channel();
    pending.insert(
        1,
        Pending {
            reply: Reply::Request(request),
            deadline: Instant::now() + REQUEST_TIMEOUT,
        },
    );
    pending.insert(
        2,
        Pending {
            reply: Reply::Logout(logout),
            deadline: Instant::now() + REQUEST_TIMEOUT,
        },
    );
    fail_pending(&mut pending, &ConnectionError::RequestTimeout);
    assert!(pending.is_empty());
    assert_eq!(
        request_wait.await.expect("answer").expect_err("error").code,
        ErrorCode::Timeout
    );
    assert_eq!(
        logout_wait.await.expect("answer").expect_err("error").code,
        ErrorCode::Timeout
    );
}

// --- tests against an in-process TLS server -------------------------

use std::io;
use std::net::SocketAddr;
use std::sync::Mutex;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;

use latchet_proto::control::{encode_frame, FrameDecoder, Method, PushEvent, Request};
use latchet_proto::netmap::Service;

/// A TLS server that speaks the control channel just well enough to test
/// the client, without the real control plane.
#[derive(Debug)]
struct AcceptAny;

impl crate::tls::PeerFilter for AcceptAny {
    fn allows(&self, _key: &crate::tls::NodeKey) -> bool {
        true
    }
}

#[derive(Debug, Default)]
struct Behaviour {
    register_error: Option<ErrorCode>,
    pause_error: Option<ErrorCode>,
    push_netmap: bool,
    /// Optional custom initial netmap pushed on WatchNetmap (self_node key,
    /// ip6, and relay_ticket are stamped for the connecting peer).
    netmap: Option<Netmap>,
    /// Push a map with this many peers, and then changes to it without end.
    push_changes_to: usize,
    close_immediately: bool,
    close_after_register: bool,
    /// Read requests but never answer them, so a test can stall the client.
    withhold_responses: bool,
    /// Negotiate no control ALPN, as a server that does not speak this
    /// protocol would.
    no_alpn: bool,
    /// Send a partial netmap_part followed by an access_request_update
    /// push to verify the client resyncs and flushes the update immediately.
    interrupt_netmap_part_with_access_update: bool,
    /// A notice the register result carries.
    register_notice: Option<String>,
    /// A control endpoint list the register result carries.
    register_endpoints: Option<Vec<String>>,
    received: Mutex<Vec<Method>>,
    register_ephemeral: Mutex<Option<bool>>,
    /// Whether each registration carried a lock proof.
    register_locked: Mutex<Vec<bool>>,
}

async fn spawn_server(behaviour: Arc<Behaviour>) -> SocketAddr {
    spawn_server_seeded(behaviour, &SERVER_SEED).await
}

/// A server with its own key, so a test can present the wrong key on one
/// address and the pinned one on another.
async fn spawn_server_seeded(behaviour: Arc<Behaviour>, seed: &[u8; 32]) -> SocketAddr {
    let identity = Identity::from_seed(seed).expect("server identity");
    let mut config = crate::tls::server_config_control(&identity, Arc::new(AcceptAny))
        .expect("server tls config");
    if behaviour.no_alpn {
        config.alpn_protocols.clear();
    }
    let acceptor = TlsAcceptor::from(Arc::new(config));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("address");
    tokio::spawn(async move {
        loop {
            let Ok((stream, _peer)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            let behaviour = Arc::clone(&behaviour);
            tokio::spawn(async move {
                let _ = serve_test_connection(acceptor, stream, behaviour).await;
            });
        }
    });
    address
}

async fn serve_test_connection(
    acceptor: TlsAcceptor,
    stream: TcpStream,
    behaviour: Arc<Behaviour>,
) -> io::Result<()> {
    let tls = acceptor
        .accept(stream)
        .await
        .map_err(|error| io::Error::other(error.to_string()))?;
    if behaviour.close_immediately {
        return Ok(());
    }
    let peer_key = tls
        .get_ref()
        .1
        .peer_certificates()
        .and_then(|list| list.first())
        .and_then(|certificate| crate::tls::peer_key_from_certificate(certificate.as_ref()).ok())
        .map(NodeId::from_bytes)
        .ok_or_else(|| io::Error::other("no client certificate"))?;
    let (read_half, mut write_half) = tokio::io::split(tls);
    let mut reader = TestFrameReader::new(read_half);
    loop {
        let Some(payload) = reader.next_payload().await? else {
            return Ok(());
        };
        let request = match Request::decode(&payload) {
            Ok(request) => request,
            Err(_) => return Ok(()),
        };
        behaviour
            .received
            .lock()
            .expect("record mutex")
            .push(request.method);
        match request.method {
            Method::Register => {
                let params: RegisterParams =
                    serde_json::from_value(request.params).map_err(io::Error::other)?;
                *behaviour.register_ephemeral.lock().expect("register mutex") = params.ephemeral;
                behaviour
                    .register_locked
                    .lock()
                    .expect("register mutex")
                    .push(params.lock.is_some());
                if let Some(code) = behaviour.register_error {
                    respond(
                        &mut write_half,
                        Response::err(request.id, ErrorObject::from_code(code)),
                    )
                    .await?;
                    return Ok(());
                }
                let result = RegisterResult {
                    name: NodeName::parse("api").expect("name"),
                    tags: Vec::new(),
                    network: latchet_proto::netmap::Network {
                        id: NetworkId::parse(NETWORK_ID).expect("network id"),
                        suffix: "latchet.internal".to_owned(),
                    },
                    expires_at: None,
                    notice: behaviour.register_notice.clone(),
                    control_endpoints: behaviour.register_endpoints.clone(),
                    network_name: None,
                    latest_version: None,
                };
                respond(
                    &mut write_half,
                    Response::ok_with(request.id, &result).expect("response"),
                )
                .await?;
            }
            Method::WatchNetmap => {
                respond(&mut write_half, Response::ok(request.id)).await?;
                if behaviour.interrupt_netmap_part_with_access_update {
                    push_event(
                        &mut write_half,
                        PushEvent::Part(Box::new(latchet_proto::netmap::NetmapPart::new(
                            2,
                            0,
                            2,
                            b"{\"partial\":true}",
                        ))),
                    )
                    .await?;
                    push_event(
                        &mut write_half,
                        PushEvent::AccessRequestUpdate(Box::new(
                            latchet_proto::control::AccessRequestUpdate {
                                id: "ar_01j9x7k2m4p8q3r6s5t1v0w2yz".to_owned(),
                                target: "db".to_owned(),
                                proto: latchet_proto::policy::Proto::Tcp,
                                port: 5432,
                                status: latchet_proto::control::AccessRequestStatus::Denied,
                                note: Some("Use db-ro".to_owned()),
                                created_at: 1000,
                                expires_at: 2000,
                                decided_at: Some(1050),
                            },
                        )),
                    )
                    .await?;
                } else if behaviour.push_changes_to > 0 {
                    let mut map = large_map(peer_key, behaviour.push_changes_to);
                    push_event(&mut write_half, PushEvent::Netmap(Box::new(map.clone()))).await?;
                    loop {
                        let delta = latchet_proto::netmap::NetmapDelta {
                            base: map.version,
                            version: map.version + 1,
                            upsert: Vec::new(),
                            remove: Vec::new(),
                        };
                        map.version += 1;
                        push_event(&mut write_half, PushEvent::Delta(Box::new(delta))).await?;
                    }
                } else if let Some(mut map) = behaviour.netmap.clone() {
                    map.self_node.key = peer_key;
                    map.self_node.ip6 = latchet_proto::names::node_ip6(&map.network.id, &peer_key);
                    map.relay_ticket = signed_ticket(peer_key, 1_760_003_600);
                    push_event(&mut write_half, PushEvent::Netmap(Box::new(map))).await?;
                } else if behaviour.push_netmap {
                    push_event(
                        &mut write_half,
                        PushEvent::Netmap(Box::new(sample_map(peer_key))),
                    )
                    .await?;
                }
                if behaviour.close_after_register {
                    return Ok(());
                }
            }
            Method::Logout => {
                respond(&mut write_half, Response::ok(request.id)).await?;
                return Ok(());
            }
            Method::Pause => {
                if let Some(code) = behaviour.pause_error {
                    respond(
                        &mut write_half,
                        Response::err(request.id, ErrorObject::from_code(code)),
                    )
                    .await?;
                } else {
                    respond(&mut write_half, Response::ok(request.id)).await?;
                }
                return Ok(());
            }
            _ => {
                if !behaviour.withhold_responses {
                    respond(&mut write_half, Response::ok(request.id)).await?;
                }
            }
        }
    }
}

async fn respond<W: AsyncWrite + Unpin>(writer: &mut W, response: Response) -> io::Result<()> {
    let payload = response
        .encode()
        .map_err(|error| io::Error::other(error.to_string()))?;
    let frame = encode_frame(&payload).map_err(|error| io::Error::other(error.to_string()))?;
    writer.write_all(&frame).await?;
    writer.flush().await
}

async fn push_event<W: AsyncWrite + Unpin>(writer: &mut W, event: PushEvent) -> io::Result<()> {
    let payload = event
        .encode()
        .map_err(|error| io::Error::other(error.to_string()))?;
    let frame = encode_frame(&payload).map_err(|error| io::Error::other(error.to_string()))?;
    writer.write_all(&frame).await?;
    writer.flush().await
}

struct TestFrameReader<R> {
    read: R,
    decoder: FrameDecoder,
}

impl<R: AsyncRead + Unpin> TestFrameReader<R> {
    fn new(read: R) -> Self {
        Self {
            read,
            decoder: FrameDecoder::new(),
        }
    }

    async fn next_payload(&mut self) -> io::Result<Option<Vec<u8>>> {
        loop {
            match self.decoder.next_frame() {
                Ok(Some(payload)) => return Ok(Some(payload)),
                Ok(None) => {}
                Err(_) => return Ok(None),
            }
            let mut buffer = [0u8; 8192];
            let read = self.read.read(&mut buffer).await?;
            if read == 0 {
                return Ok(None);
            }
            self.decoder
                .push(&buffer[..read])
                .map_err(|_| io::Error::new(io::ErrorKind::InvalidData, "bad frame"))?;
        }
    }
}

fn test_config(address: SocketAddr) -> ControlConfig {
    ControlConfig {
        endpoint: ControlEndpoint::parse(&format!("127.0.0.1:{}", address.port()))
            .expect("endpoint"),
        additional_endpoints: Vec::new(),
        server_keys: ServerKeyTrust::new(server_key(), None),
        identity: Arc::new(Identity::generate().expect("identity")),
        join_secret: Some(
            JoinSecret::parse("Yk3pQ7rT1mZ9xW2vB4nC6dE8fG0hJ5kL7mN1oP3qR5s").expect("secret"),
        ),
        requested_name: Some(NodeName::parse("api").expect("name")),
        ephemeral: false,
        hostname: "test-host".to_owned(),
        os: "linux".to_owned(),
        arch: "x86_64".to_owned(),
        version: "0.1.0".to_owned(),
        proxy: None,
        lock_proof: None,
        preferred_endpoint: None,
        backup_sticky_duration: BACKUP_STICKY_DURATION,
        primary_probe_interval: PRIMARY_PROBE_INTERVAL,
    }
}

async fn next_event(receiver: &mut mpsc::Receiver<ControlEvent>) -> ControlEvent {
    tokio::time::timeout(Duration::from_secs(10), receiver.recv())
        .await
        .expect("an event within ten seconds")
        .expect("the event channel stays open")
}

/// Starts a real `Node` against a local test control server.
pub(crate) async fn start_test_node(
    location: crate::state::StateLocation,
    lock_material: Option<latchet_proto::identity::LockMaterial>,
    initial_netmap: Option<Netmap>,
) -> crate::node::Node {
    let behaviour = Arc::new(Behaviour {
        push_netmap: initial_netmap.is_none(),
        netmap: initial_netmap,
        ..Behaviour::default()
    });
    let address = spawn_server(Arc::clone(&behaviour)).await;
    let config = test_config(address);
    let mut token = JoinToken::new(config.endpoint, server_key(), config.join_secret.unwrap());
    if let Some(material) = lock_material {
        token = token.with_lock_material(material);
    }
    tokio::time::timeout(
        Duration::from_secs(10),
        crate::node::Node::start(
            crate::node::NodeConfig::new(location)
                .with_token(token)
                .with_name(NodeName::parse("api").expect("name")),
        ),
    )
    .await
    .expect("registration deadline")
    .expect("node joins")
}

#[tokio::test]
async fn the_registered_endpoint_is_reported_before_the_identity_with_the_notice_and_list() {
    let behaviour = Arc::new(Behaviour {
        register_notice: Some(String::from("Version 0.1 stops working on 2027-06-01.")),
        register_endpoints: Some(vec![
            String::from("a.example:7300"),
            String::from("b.example:7300"),
        ]),
        ..Behaviour::default()
    });
    let live = spawn_server(Arc::clone(&behaviour)).await;
    let (events, mut received) = mpsc::channel(8);
    let (handle, task) = ControlClient::new(test_config(live)).start(events);
    let task = tokio::spawn(task);
    let mut endpoint = None;
    let mut result = None;
    for _ in 0..8 {
        match next_event(&mut received).await {
            ControlEvent::Endpoint(found) => endpoint = Some(found),
            ControlEvent::Identity(found) => {
                result = Some(found);
                break;
            }
            _ => {}
        }
    }
    let result = result.expect("the registration result");
    assert_eq!(
        endpoint.expect("the endpoint comes first").to_string(),
        format!("127.0.0.1:{}", live.port())
    );
    assert_eq!(
        result.display_notice().as_deref(),
        Some("Version 0.1 stops working on 2027-06-01.")
    );
    assert_eq!(result.control_endpoint_list().expect("list").len(), 2);
    handle.shutdown();
    let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
}

#[tokio::test]
async fn node_declares_memory_only_identity_and_logs_out_when_requested() {
    use crate::node::{Node, NodeConfig};
    use crate::state::StateLocation;

    for (memory, explicit_logout) in [(true, false), (false, false), (false, true)] {
        let behaviour = Arc::new(Behaviour {
            push_netmap: true,
            ..Behaviour::default()
        });
        let address = spawn_server(Arc::clone(&behaviour)).await;
        let config = test_config(address);
        let token = JoinToken::new(config.endpoint, server_key(), config.join_secret.unwrap());
        let directory = std::env::temp_dir()
            .join(format!("latchet-lifecycle-{}-{address}", std::process::id()).replace(':', "-"));
        let location = if memory {
            StateLocation::memory()
        } else {
            StateLocation::directory(directory.clone())
        };
        let node = tokio::time::timeout(
            Duration::from_secs(10),
            Node::start(NodeConfig::new(location).with_token(token)),
        )
        .await
        .expect("registration deadline")
        .expect("node joins");
        assert_eq!(
            *behaviour.register_ephemeral.lock().unwrap(),
            memory.then_some(true)
        );
        if explicit_logout {
            node.logout().await.expect("explicit logout");
        } else {
            node.shutdown().await.expect("clean shutdown");
        }
        assert_eq!(
            behaviour.received.lock().unwrap().contains(&Method::Logout),
            memory || explicit_logout
        );
        if !memory {
            assert_eq!(
                crate::state::load(&StateLocation::directory(&directory))
                    .expect("load registration")
                    .is_some(),
                !explicit_logout,
            );
            assert_eq!(
                directory.join(crate::state::NODE_KEY_FILE).exists(),
                !explicit_logout,
            );
            std::fs::remove_dir_all(directory).expect("remove test state");
        }
    }
}

#[tokio::test]
async fn the_client_registers_receives_a_map_and_can_set_services() {
    let behaviour = Arc::new(Behaviour {
        push_netmap: true,
        ..Behaviour::default()
    });
    let address = spawn_server(Arc::clone(&behaviour)).await;
    let (events, mut received) = mpsc::channel(8);
    let (handle, task) = ControlClient::new(test_config(address)).start(events);
    let task = tokio::spawn(task);

    let mut identity = false;
    let mut applied_map = None;
    for _ in 0..8 {
        match next_event(&mut received).await {
            ControlEvent::Identity(_) => identity = true,
            ControlEvent::Netmap(map) => {
                applied_map = Some(Arc::unwrap_or_clone(map));
                break;
            }
            ControlEvent::NetmapRejected(error) => panic!("the map was rejected: {error}"),
            ControlEvent::ServerKeyPinned(key) => {
                panic!("no rotation announcement was sent, pinned {key}")
            }
            ControlEvent::State(_)
            | ControlEvent::KeyExchange(_)
            | ControlEvent::Endpoint(_)
            | ControlEvent::AccessRequestUpdate(_)
            | ControlEvent::PeerRelays(_)
            | ControlEvent::PeerRelayPunch(_) => {}
        }
    }
    assert!(identity, "the register result must be reported");
    let map = applied_map.expect("the pushed map must be applied");
    assert_eq!(map.self_node.name.as_str(), "api");

    handle
        .set_services(
            vec![Service {
                proto: latchet_proto::policy::Proto::Tcp,
                port: 80,
                available: None,
            }],
            Default::default(),
        )
        .await
        .expect("set_services");
    {
        let received = behaviour.received.lock().expect("record mutex");
        assert!(
            received.contains(&Method::SetServices),
            "the server must receive set_services"
        );
        let position = |method| received.iter().position(|seen| *seen == method);
        assert!(
            position(Method::AcceptSharedPeers).expect("the declaration")
                < position(Method::WatchNetmap).expect("the subscription"),
            "the first map already depends on the declaration"
        );
    }

    handle.shutdown();
    let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
}

#[test]
fn a_token_config_carries_the_token_endpoints_in_order() {
    let token = JoinToken::new(
        ControlEndpoint::parse("control.example.net:7300").expect("endpoint"),
        server_key(),
        JoinSecret::parse("Yk3pQ7rT1mZ9xW2vB4nC6dE8fG0hJ5kL7mN1oP3qR5s").expect("secret"),
    )
    .with_additional_endpoints(vec![
        ControlEndpoint::parse("198.51.100.7:7300").expect("endpoint"),
        ControlEndpoint::parse("backup.example.net:7300").expect("endpoint"),
    ]);
    let identity = Arc::new(Identity::generate().expect("identity"));
    let client = ControlClient::new(ControlConfig::from_token(&token, identity.clone()));
    assert_eq!(
        client
            .endpoints()
            .iter()
            .map(|endpoint| endpoint.to_string())
            .collect::<Vec<_>>(),
        vec![
            "control.example.net:7300",
            "198.51.100.7:7300",
            "backup.example.net:7300"
        ]
    );
    // A node that reconnects from its saved state has no token, so it has
    // one endpoint: the one recorded in the state file.
    let saved = ControlConfig::from_saved(
        ControlEndpoint::parse("control.example.net:7300").expect("endpoint"),
        Vec::new(),
        server_key(),
        identity,
    );
    assert!(saved.additional_endpoints.is_empty());
}

#[test]
fn the_endpoint_order_starts_with_the_address_that_worked() {
    assert_eq!(CONNECT_TIMEOUT, Duration::from_secs(5));
    let ep1 = ControlEndpoint::parse("198.51.100.2:7300").expect("endpoint");
    let ep2 = ControlEndpoint::parse("198.51.100.3:7300").expect("endpoint");
    let config = test_config("127.0.0.1:7300".parse().expect("address"))
        .with_additional_endpoints(vec![ep1.clone(), ep2.clone()])
        .with_backup_sticky_duration(Duration::from_secs(60));
    let mut client = ControlClient::new(config);
    // Before anything worked the token's order is the order.
    assert_eq!(client.attempt_order(), vec![0, 1, 2]);
    // A remembered backup goes first while inside its sticky window.
    client.sticky = Some((ep2.clone(), Instant::now()));
    assert_eq!(client.attempt_order(), vec![2, 0, 1]);
    client.sticky = Some((ep1.clone(), Instant::now()));
    assert_eq!(client.attempt_order(), vec![1, 0, 2]);
    // An unknown endpoint falls back to canonical order and clears sticky.
    client.sticky = Some((
        ControlEndpoint::parse("198.51.100.99:7300").expect("endpoint"),
        Instant::now(),
    ));
    assert_eq!(client.attempt_order(), vec![0, 1, 2]);
    assert!(client.sticky.is_none());
    // An expired sticky entry returns to canonical order (primary first).
    client.config.backup_sticky_duration = Duration::ZERO;
    client.sticky = Some((ep1, Instant::now()));
    assert_eq!(client.attempt_order(), vec![0, 1, 2]);
    assert!(client.sticky.is_none());
}

#[tokio::test]
async fn client_switches_back_to_primary_when_periodic_probe_succeeds() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let backup_behaviour = Arc::new(Behaviour::default());
    let backup = spawn_server(Arc::clone(&backup_behaviour)).await;

    let primary_up = Arc::new(AtomicBool::new(false));
    let primary_behaviour = Arc::new(Behaviour::default());
    let primary_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let primary = primary_listener.local_addr().expect("addr");
    {
        let primary_up = Arc::clone(&primary_up);
        let primary_behaviour = Arc::clone(&primary_behaviour);
        tokio::spawn(async move {
            let server = Identity::from_seed(&SERVER_SEED).expect("server identity");
            let acceptor = TlsAcceptor::from(Arc::new(
                tls::server_config_control(&server, Arc::new(AcceptAny)).expect("server tls"),
            ));
            while let Ok((stream, _)) = primary_listener.accept().await {
                if !primary_up.load(Ordering::Acquire) {
                    // Drop immediately to simulate TCP reset / unreachable primary.
                    drop(stream);
                    continue;
                }
                let acceptor = acceptor.clone();
                let behaviour = Arc::clone(&primary_behaviour);
                tokio::spawn(async move {
                    let _ = serve_test_connection(acceptor, stream, behaviour).await;
                });
            }
        });
    }

    let primary_ep =
        ControlEndpoint::parse(&format!("127.0.0.1:{}", primary.port())).expect("primary");
    let backup_ep =
        ControlEndpoint::parse(&format!("127.0.0.1:{}", backup.port())).expect("backup");
    let mut config = test_config(primary);
    config.endpoint = primary_ep.clone();
    config.additional_endpoints = vec![backup_ep.clone()];
    config.primary_probe_interval = Duration::from_millis(100);
    config.backup_sticky_duration = Duration::from_secs(60);

    let (events, mut received) = mpsc::channel(16);
    let (handle, task) = ControlClient::new(config).start(events);
    let task = tokio::spawn(task);

    // First registration must fail over to backup while primary drops connections.
    let mut first_ep = None;
    for _ in 0..8 {
        if let ControlEvent::Endpoint(ep) = next_event(&mut received).await {
            first_ep = Some(ep);
            break;
        }
    }
    assert_eq!(
        first_ep,
        Some(backup_ep),
        "client must fail over to backup when primary resets connections"
    );

    // Let at least one probe fail while primary is still down: the backup
    // session must stay healthy (no disconnect/reconnect churn).
    tokio::time::sleep(Duration::from_millis(250)).await;
    assert!(
        primary_behaviour.received.lock().expect("mutex").is_empty(),
        "primary has not answered yet"
    );

    // Now bring primary back online; periodic probe should switch back.
    primary_up.store(true, Ordering::Release);
    let mut switched_ep = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(500), received.recv()).await {
            Ok(Some(ControlEvent::Endpoint(ep))) if ep == primary_ep => {
                switched_ep = Some(ep);
                break;
            }
            Ok(Some(_)) => continue,
            Ok(None) => break,
            Err(_) => continue,
        }
    }
    assert_eq!(
        switched_ep,
        Some(primary_ep),
        "client must switch back to primary once periodic probe succeeds"
    );
    assert!(
        primary_behaviour
            .received
            .lock()
            .expect("mutex")
            .contains(&Method::Register),
        "primary must receive registration after switchback"
    );

    handle.shutdown();
    let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
}

#[tokio::test]
async fn server_control_endpoints_update_running_client_for_later_failover() {
    use std::sync::atomic::{AtomicBool, Ordering};

    let backup_behaviour = Arc::new(Behaviour::default());
    let backup = spawn_server(Arc::clone(&backup_behaviour)).await;
    let backup_ep =
        ControlEndpoint::parse(&format!("127.0.0.1:{}", backup.port())).expect("backup");

    let primary_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let primary = primary_listener.local_addr().expect("addr");
    let primary_ep =
        ControlEndpoint::parse(&format!("127.0.0.1:{}", primary.port())).expect("primary");
    let primary_alive = Arc::new(AtomicBool::new(true));
    let primary_behaviour = Arc::new(Behaviour {
        // Advertise [primary, backup] on register, then drop the connection
        // so the running client must reconnect and fail over to backup
        // without restarting.
        register_endpoints: Some(vec![primary_ep.to_string(), backup_ep.to_string()]),
        close_after_register: true,
        ..Behaviour::default()
    });
    {
        let primary_alive = Arc::clone(&primary_alive);
        let primary_behaviour = Arc::clone(&primary_behaviour);
        tokio::spawn(async move {
            let server = Identity::from_seed(&SERVER_SEED).expect("server identity");
            let acceptor = TlsAcceptor::from(Arc::new(
                tls::server_config_control(&server, Arc::new(AcceptAny)).expect("server tls"),
            ));
            while let Ok((stream, _)) = primary_listener.accept().await {
                if !primary_alive.swap(false, Ordering::AcqRel) {
                    drop(stream);
                    continue;
                }
                let acceptor = acceptor.clone();
                let behaviour = Arc::clone(&primary_behaviour);
                tokio::spawn(async move {
                    let _ = serve_test_connection(acceptor, stream, behaviour).await;
                });
            }
        });
    }

    // Start with ONLY the primary endpoint (no backups in token/state).
    let mut config = test_config(primary);
    config.endpoint = primary_ep.clone();
    config.additional_endpoints = Vec::new();
    let (events, mut received) = mpsc::channel(16);
    let (handle, task) = ControlClient::new(config).start(events);
    let task = tokio::spawn(task);

    let mut saw_primary = false;
    let mut saw_backup = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while tokio::time::Instant::now() < deadline {
        match tokio::time::timeout(Duration::from_millis(500), received.recv()).await {
            Ok(Some(ControlEvent::Endpoint(ep))) => {
                if ep == primary_ep {
                    saw_primary = true;
                } else if ep == backup_ep {
                    saw_backup = true;
                    break;
                }
            }
            Ok(Some(_)) => continue,
            Ok(None) => break,
            Err(_) => continue,
        }
    }
    assert!(saw_primary, "initial registration must land on primary");
    assert!(
            saw_backup,
            "running client must learn backup from register control_endpoints and fail over without restart"
        );
    handle.shutdown();
    let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
}

#[tokio::test]
async fn backup_reconnect_does_not_reset_sticky_ttl_and_returns_to_primary_on_expiry() {
    use std::sync::atomic::{AtomicBool, Ordering};

    // Backup closes every session right after register so the client
    // reconnects repeatedly while sticky. Primary stays offline initially,
    // then comes back online before the sticky TTL expires; if reconnects
    // reset the sticky timestamp, the client would never retry primary.
    let backup_behaviour = Arc::new(Behaviour {
        close_after_register: true,
        ..Behaviour::default()
    });
    let backup = spawn_server(Arc::clone(&backup_behaviour)).await;
    let backup_ep =
        ControlEndpoint::parse(&format!("127.0.0.1:{}", backup.port())).expect("backup");

    let primary_up = Arc::new(AtomicBool::new(false));
    let primary_behaviour = Arc::new(Behaviour::default());
    let primary_listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let primary = primary_listener.local_addr().expect("addr");
    let primary_ep =
        ControlEndpoint::parse(&format!("127.0.0.1:{}", primary.port())).expect("primary");
    {
        let primary_up = Arc::clone(&primary_up);
        let primary_behaviour = Arc::clone(&primary_behaviour);
        tokio::spawn(async move {
            let server = Identity::from_seed(&SERVER_SEED).expect("server identity");
            let acceptor = TlsAcceptor::from(Arc::new(
                tls::server_config_control(&server, Arc::new(AcceptAny)).expect("server tls"),
            ));
            while let Ok((stream, _)) = primary_listener.accept().await {
                if !primary_up.load(Ordering::Acquire) {
                    drop(stream);
                    continue;
                }
                let acceptor = acceptor.clone();
                let behaviour = Arc::clone(&primary_behaviour);
                tokio::spawn(async move {
                    let _ = serve_test_connection(acceptor, stream, behaviour).await;
                });
            }
        });
    }

    let mut config = test_config(primary);
    config.endpoint = primary_ep.clone();
    config.additional_endpoints = vec![backup_ep.clone()];
    // Disable background probing via a long interval so only sticky TTL
    // expiration can return the client to primary on reconnect.
    config.primary_probe_interval = Duration::from_secs(3600);
    config.backup_sticky_duration = Duration::from_millis(600);

    let (events, mut received) = mpsc::channel(32);
    let (handle, task) = ControlClient::new(config).start(events);
    let task = tokio::spawn(task);

    // Wait for initial failover to backup.
    let mut saw_backup = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Some(ControlEvent::Endpoint(ep))) =
            tokio::time::timeout(Duration::from_millis(500), received.recv()).await
        {
            if ep == backup_ep {
                saw_backup = true;
                break;
            }
        }
    }
    assert!(saw_backup, "initial registration must fail over to backup");

    // Primary recovers; once the 600ms sticky window expires, a reconnect
    // must try primary first and land on primary even though backup keeps
    // accepting and dropping connections.
    primary_up.store(true, Ordering::Release);
    let mut returned_to_primary = false;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(12);
    while tokio::time::Instant::now() < deadline {
        if let Ok(Some(ControlEvent::Endpoint(ep))) =
            tokio::time::timeout(Duration::from_millis(500), received.recv()).await
        {
            if ep == primary_ep {
                returned_to_primary = true;
                break;
            }
        }
    }
    assert!(
        returned_to_primary,
        "sticky window must expire across backup reconnects and retry primary"
    );
    handle.shutdown();
    let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
}

#[tokio::test]
async fn the_client_tries_the_next_endpoint_when_the_first_is_unreachable() {
    let behaviour = Arc::new(Behaviour::default());
    let live = spawn_server(Arc::clone(&behaviour)).await;
    // A port that was bound and released: nothing answers there.
    let dead = {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        listener.local_addr().expect("address")
    };
    let mut config = test_config(live);
    config.endpoint =
        ControlEndpoint::parse(&format!("127.0.0.1:{}", dead.port())).expect("endpoint");
    config.additional_endpoints =
        vec![ControlEndpoint::parse(&format!("127.0.0.1:{}", live.port())).expect("endpoint")];
    let (events, mut received) = mpsc::channel(8);
    let (handle, task) = ControlClient::new(config).start(events);
    let task = tokio::spawn(task);
    // The registration result only arrives when the second address answered.
    let mut identity = false;
    for _ in 0..8 {
        if let ControlEvent::Identity(_) = next_event(&mut received).await {
            identity = true;
            break;
        }
    }
    assert!(identity, "the second address must carry the registration");
    handle.shutdown();
    let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
}

#[tokio::test]
async fn an_address_with_another_server_key_is_skipped() {
    // The first address answers with a different key. The pinned key is the
    // second server's, so the client must reject the first one instead of
    // trusting whichever address answered first.
    let other_seed = [9u8; 32];
    let wrong = Arc::new(Behaviour::default());
    let right = Arc::new(Behaviour::default());
    let wrong_address = spawn_server_seeded(Arc::clone(&wrong), &other_seed).await;
    let right_address = spawn_server(Arc::clone(&right)).await;
    let mut config = test_config(right_address);
    config.endpoint =
        ControlEndpoint::parse(&format!("127.0.0.1:{}", wrong_address.port())).expect("endpoint");
    config.additional_endpoints =
        vec![
            ControlEndpoint::parse(&format!("127.0.0.1:{}", right_address.port()))
                .expect("endpoint"),
        ];
    let (events, mut received) = mpsc::channel(8);
    let (handle, task) = ControlClient::new(config).start(events);
    let task = tokio::spawn(task);
    let mut identity = false;
    for _ in 0..8 {
        if let ControlEvent::Identity(_) = next_event(&mut received).await {
            identity = true;
            break;
        }
    }
    assert!(
        identity,
        "the pinned key must be found on the second address"
    );
    handle.shutdown();
    let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
    // The wrong server never saw a registration: its key was rejected
    // during the handshake.
    assert!(
        wrong.received.lock().expect("mutex").is_empty(),
        "a server with another key must not receive the registration"
    );
    assert!(
        right
            .received
            .lock()
            .expect("mutex")
            .contains(&Method::Register),
        "the pinned server must receive the registration"
    );
}

/// Another network can claim the name of a backup server this node never
/// reached, and answer there while the primary one is down.
#[tokio::test]
async fn in_several_networks_another_key_does_not_end_a_joined_node() {
    let other = spawn_server_seeded(Arc::new(Behaviour::default()), &[9u8; 32]).await;
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut config = test_config(closed.local_addr().unwrap());
    drop(closed);
    config.join_secret = None;
    config
        .additional_endpoints
        .push(ControlEndpoint::parse(&other.to_string()).unwrap());
    crate::egress::set_several_networks();
    let (events, mut received) = mpsc::channel(8);
    let (handle, task) = ControlClient::new(config).start(events);
    let task = tokio::spawn(task);
    let mut retries = 0;
    while retries < 2 {
        match next_event(&mut received).await {
            ControlEvent::State(ControlState::Reconnecting { code, .. }) => {
                // It still says why.
                assert_eq!(code, Some(ErrorCode::ServerKeyChanged));
                retries += 1;
            }
            ControlEvent::State(ControlState::Failed(error)) => panic!("it ended: {error}"),
            _ => {}
        }
    }
    handle.shutdown();
    let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
}

#[tokio::test]
async fn a_changed_server_key_is_a_permanent_failure() {
    // The server presents the key of seed 9; the join key pins the key of
    // seed 7, so the node cannot trust the connection.
    let behaviour = Arc::new(Behaviour::default());
    let address = spawn_server_seeded(Arc::clone(&behaviour), &[9u8; 32]).await;
    let (events, mut received) = mpsc::channel(8);
    let (handle, task) = ControlClient::new(test_config(address)).start(events);
    let task = tokio::spawn(task);
    let mut failed = None;
    for _ in 0..12 {
        match next_event(&mut received).await {
            ControlEvent::State(ControlState::Failed(error)) => {
                failed = Some(error);
                break;
            }
            ControlEvent::State(_)
            | ControlEvent::KeyExchange(_)
            | ControlEvent::Endpoint(_)
            | ControlEvent::AccessRequestUpdate(_)
            | ControlEvent::PeerRelays(_)
            | ControlEvent::PeerRelayPunch(_) => {}
            other => panic!("unexpected event: {other:?}"),
        }
    }
    let error = failed.expect("the client must report the changed key");
    assert_eq!(error.code, ErrorCode::ServerKeyChanged);
    assert!(error.hint.contains("join key"), "{}", error.hint);
    // The task stopped: retrying cannot recover an old pinned key.
    match tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("the task stops")
    {
        Ok(ControlEnd::Failed(reported)) => {
            assert_eq!(reported.code, ErrorCode::ServerKeyChanged)
        }
        other => panic!("unexpected end: {other:?}"),
    }
    let _ = handle;
}

/// The lookup of a control server can go through the exit node of another
/// network. A wrong answer must neither count as a new server key nor keep the
/// node from the address that is known to work.
#[tokio::test]
async fn a_wrong_answer_to_the_lookup_does_not_end_the_connection() {
    let behaviour = Arc::new(Behaviour::default());
    let wrong = spawn_server_seeded(Arc::clone(&behaviour), &[9u8; 32]).await;
    let right = spawn_server_seeded(Arc::clone(&behaviour), &[7u8; 32]).await;
    let config = test_config(right);
    let endpoint = config.endpoint.clone();
    let params = ControlClient::new(config).transport_params();
    let connect_when = |proven, parts, answered, lookup| {
        let addresses = crate::egress::ControlAddresses {
            proven,
            answered,
            parts,
        };
        connect_parts(&params, &endpoint, addresses, lookup)
    };
    let connect = |proven, parts, lookup| connect_when(proven, parts, true, lookup);
    let known = Some(right);
    assert!(
        connect(known, vec![vec![wrong], vec![right]], Lookup::Doubtful)
            .await
            .is_ok()
    );
    // The right one is in the same answer, where the wrong one can be faster.
    assert!(connect(None, vec![vec![wrong, right]], Lookup::Doubtful)
        .await
        .is_ok());
    assert!(matches!(
        connect(None, vec![vec![wrong]], Lookup::Shared).await,
        Err(ConnectionError::ServerKeyChanged)
    ));
    assert!(matches!(
        connect(None, vec![vec![wrong]], Lookup::Doubtful).await,
        Err(ConnectionError::Io(_))
    ));
    // The server that had the key has another one now.
    assert!(matches!(
        connect(Some(wrong), vec![vec![wrong]], Lookup::Shared).await,
        Err(ConnectionError::ServerKeyChanged)
    ));
    // Without a lookup, somebody else may have the old address by now.
    assert!(matches!(
        connect_when(Some(wrong), vec![vec![wrong]], false, Lookup::Own).await,
        Err(ConnectionError::Io(_))
    ));
    // The right one only does not answer now.
    let silent = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let gone = silent.local_addr().unwrap();
    drop(silent);
    assert!(matches!(
        connect(Some(gone), vec![vec![wrong], vec![gone]], Lookup::Shared).await,
        Err(ConnectionError::Io(_))
    ));
    // Nobody else is there who could have answered.
    assert!(matches!(
        connect(Some(gone), vec![vec![wrong], vec![gone]], Lookup::Own).await,
        Err(ConnectionError::ServerKeyChanged)
    ));
    // Somebody else has an earlier address of a server that is down now.
    assert!(matches!(
        connect(None, vec![vec![gone], vec![wrong]], Lookup::Own).await,
        Err(ConnectionError::Io(_))
    ));
}

/// A Wi-Fi that inspects connections answers with another key for a while.
#[tokio::test]
async fn another_key_does_not_end_a_joined_node() {
    let address = spawn_server_seeded(Arc::new(Behaviour::default()), &[9u8; 32]).await;
    let mut config = test_config(address);
    config.join_secret = None;
    let (events, mut received) = mpsc::channel(8);
    let (handle, task) = ControlClient::new(config).start(events);
    let task = tokio::spawn(task);
    loop {
        match next_event(&mut received).await {
            ControlEvent::State(ControlState::Reconnecting { code, .. }) => {
                assert_eq!(code, Some(ErrorCode::ServerKeyChanged));
                break;
            }
            ControlEvent::State(ControlState::Failed(error)) => panic!("it ended: {error}"),
            _ => {}
        }
    }
    handle.shutdown();
    let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
}

#[tokio::test]
async fn the_backoff_grows_while_a_registered_node_cannot_connect() {
    let closed = std::net::TcpListener::bind("127.0.0.1:0").unwrap();
    let mut config = test_config(closed.local_addr().unwrap());
    drop(closed);
    config.join_secret = None;
    let mut client = ControlClient::new(config);
    client.registered_once = true;
    let (events, mut received) = mpsc::channel(8);
    let (handle, task) = client.start(events);
    let task = tokio::spawn(task);
    let mut attempts = Vec::new();
    while attempts.len() < 2 {
        if let ControlEvent::State(ControlState::Reconnecting { attempt, .. }) =
            next_event(&mut received).await
        {
            attempts.push(attempt);
        }
    }
    assert_eq!(attempts, [1, 2]);
    handle.shutdown();
    let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
}

#[tokio::test]
async fn a_rate_limited_join_sends_the_lock_proof_again() {
    let behaviour = Arc::new(Behaviour {
        register_error: Some(ErrorCode::RateLimited),
        ..Behaviour::default()
    });
    let address = spawn_server(Arc::clone(&behaviour)).await;
    let config = test_config(address).with_lock_proof(Some(RegisterLock::new(b"g", b"m")));
    let (events, mut received) = mpsc::channel(8);
    let (handle, task) = ControlClient::new(config).start(events);
    let task = tokio::spawn(task);
    let mut retries = 0;
    while retries < 2 {
        if let ControlEvent::State(ControlState::Reconnecting { .. }) =
            next_event(&mut received).await
        {
            retries += 1;
        }
    }
    handle.shutdown();
    let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
    assert_eq!(
        behaviour.register_locked.lock().expect("mutex")[..2],
        [true, true]
    );
}

#[tokio::test]
async fn logout_of_a_stopped_node_follows_the_announced_next_key() {
    let address = spawn_server_seeded(Arc::new(Behaviour::default()), &[9u8; 32]).await;
    let directory = std::env::temp_dir().join(format!("latchet-logout-{}", address.port()));
    let location = crate::state::StateLocation::directory(&directory);
    let state = crate::state::NodeState {
        version: crate::state::STATE_VERSION,
        node_id: NodeId::from_bytes([1; 32]),
        name: NodeName::parse("api").expect("name"),
        control: address.to_string(),
        control_fallbacks: Vec::new(),
        control_primary: None,
        control_reached: None,
        control_address: None,
        server_key: server_key(),
        former_server_keys: Vec::new(),
        network: Network {
            id: NetworkId::parse(NETWORK_ID).expect("network id"),
            suffix: "latchet.internal".to_owned(),
        },
        lock_required: false,
    };
    crate::state::save(&location, &state).expect("save");
    let next = Identity::from_seed(&[9u8; 32])
        .expect("identity")
        .node_key();
    crate::state::save_server_key_next(
        &location,
        &crate::state::ServerKeyNextRecord {
            key: NodeId::from_bytes(next),
            at: crate::server_key::unix_now() - 10,
        },
    )
    .expect("save");
    let outcome = logout_saved_through(&location, None).await;
    let _ = std::fs::remove_dir_all(&directory);
    assert_eq!(
        outcome.map_err(|error| error.code),
        Ok(SavedLogout::LoggedOut)
    );
}

#[tokio::test]
async fn the_client_pins_the_announced_next_key() {
    // The server presents the key of seed 9; the node still pins the key of
    // seed 7 but was told that seed 9 takes over ten seconds ago.
    let behaviour = Arc::new(Behaviour::default());
    let address = spawn_server_seeded(Arc::clone(&behaviour), &[9u8; 32]).await;
    let next = NodeId::from_bytes(
        Identity::from_seed(&[9u8; 32])
            .expect("identity")
            .node_key(),
    );
    let mut config = test_config(address);
    config.server_keys = ServerKeyTrust::new(
        server_key(),
        Some(NextServerKey {
            key: next,
            at: crate::server_key::unix_now() - 10,
        }),
    );
    let trust = Arc::clone(&config.server_keys);
    let (events, mut received) = mpsc::channel(8);
    let (handle, task) = ControlClient::new(config).start(events);
    let task = tokio::spawn(task);
    let mut pinned = None;
    let mut identity = false;
    for _ in 0..8 {
        match next_event(&mut received).await {
            ControlEvent::ServerKeyPinned(key) => pinned = Some(key),
            ControlEvent::Identity(_) => {
                identity = true;
                break;
            }
            ControlEvent::State(_)
            | ControlEvent::KeyExchange(_)
            | ControlEvent::Endpoint(_)
            | ControlEvent::AccessRequestUpdate(_)
            | ControlEvent::PeerRelays(_)
            | ControlEvent::PeerRelayPunch(_) => {}
            other => panic!("unexpected event: {other:?}"),
        }
    }
    assert_eq!(pinned, Some(next), "the pinned key must be reported");
    assert!(identity, "the connection must still register");
    // The trust state dropped the old key: the node never accepts it again.
    assert_eq!(trust.pinned(), next);
    assert_eq!(trust.next(), None);
    assert_eq!(trust.accepted(crate::server_key::unix_now()), vec![next]);
    handle.shutdown();
    let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
}

#[tokio::test]
async fn the_client_reconnects_with_the_documented_backoff() {
    let behaviour = Arc::new(Behaviour {
        close_immediately: true,
        ..Behaviour::default()
    });
    let address = spawn_server(Arc::clone(&behaviour)).await;
    let (events, mut received) = mpsc::channel(8);
    let (handle, task) = ControlClient::new(test_config(address)).start(events);
    let task = tokio::spawn(task);

    let mut delay_ms = None;
    for _ in 0..8 {
        if let ControlEvent::State(ControlState::Reconnecting {
            attempt,
            delay_ms: delay,
            code,
        }) = next_event(&mut received).await
        {
            assert_eq!(
                attempt, 1,
                "a failed registration starts the backoff at one"
            );
            assert_eq!(code, Some(ErrorCode::ControlUnavailable));
            delay_ms = Some(delay);
            break;
        }
    }
    let delay = delay_ms.expect("a reconnect must be reported");
    assert!(
        delay <= FIRST_RECONNECT_SPREAD_MS,
        "the first reconnect must be spread over the five second window, got {delay} ms"
    );
    handle.shutdown();
    match tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("the task stops")
    {
        Ok(ControlEnd::Stopped) => {}
        Ok(other) => panic!("unexpected end: {other:?}"),
        Err(error) => panic!("the task failed: {error}"),
    }
}

#[tokio::test]
async fn a_permanent_registration_error_stops_the_client() {
    let behaviour = Arc::new(Behaviour {
        register_error: Some(ErrorCode::JoinSecretInvalid),
        ..Behaviour::default()
    });
    let address = spawn_server(Arc::clone(&behaviour)).await;
    let (events, mut received) = mpsc::channel(8);
    let (_handle, task) = ControlClient::new(test_config(address)).start(events);
    let task = tokio::spawn(task);

    let mut failure = None;
    for _ in 0..8 {
        if let ControlEvent::State(ControlState::Failed(error)) = next_event(&mut received).await {
            failure = Some(error);
            break;
        }
    }
    assert_eq!(
        failure.expect("a permanent failure must be reported").code,
        ErrorCode::JoinSecretInvalid
    );
    match tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("the task stops")
        .expect("the task is not cancelled")
    {
        ControlEnd::Failed(error) => assert_eq!(error.code, ErrorCode::JoinSecretInvalid),
        other => panic!("unexpected end: {other:?}"),
    }
}

#[tokio::test]
async fn a_join_refused_for_lack_of_room_reports_that_reason() {
    let behaviour = Arc::new(Behaviour {
        register_error: Some(ErrorCode::ResourceLimit),
        ..Behaviour::default()
    });
    let address = spawn_server(Arc::clone(&behaviour)).await;
    let (events, _received) = mpsc::channel(8);
    let config = test_config(address);
    assert!(config.join_secret.is_some());
    let (_handle, task) = ControlClient::new(config).start(events);
    match tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("the client stops")
    {
        ControlEnd::Failed(error) => assert_eq!(error.code, ErrorCode::ResourceLimit),
        other => panic!("unexpected end: {other:?}"),
    }
}

#[tokio::test]
async fn a_logout_stops_the_client_after_the_answer() {
    let behaviour = Arc::new(Behaviour::default());
    let address = spawn_server(Arc::clone(&behaviour)).await;
    let (events, mut received) = mpsc::channel(8);
    let (handle, task) = ControlClient::new(test_config(address)).start(events);
    let task = tokio::spawn(task);

    loop {
        if let ControlEvent::State(ControlState::Registered { .. }) =
            next_event(&mut received).await
        {
            break;
        }
    }
    handle.logout().await.expect("logout");
    match tokio::time::timeout(Duration::from_secs(5), task)
        .await
        .expect("the task stops")
    {
        Ok(ControlEnd::Stopped) => {}
        Ok(other) => panic!("unexpected end: {other:?}"),
        Err(error) => panic!("the task failed: {error}"),
    }
}

fn large_map(self_id: NodeId, peers: usize) -> Netmap {
    let mut map = sample_map(self_id);
    let network = map.network.id;
    map.peers = (0..peers)
        .map(|number| {
            let mut key = [9u8; 32];
            key[..8].copy_from_slice(&(number as u64).to_be_bytes());
            let key = NodeId::from_bytes(key);
            latchet_proto::netmap::Peer {
                key,
                name: NodeName::parse(&format!("peer-{number:06}")).expect("name"),
                ip6: latchet_proto::names::node_ip6(&network, &key),
                tags: Vec::new(),
                online: true,
                paused: false,
                endpoints: Vec::new(),
                home_relay: None,
                services: Vec::new(),
                allow_in: latchet_proto::policy::AllowList::empty(),
                allow_out: latchet_proto::policy::AllowList::empty(),
                lock: None,
                offers: Default::default(),
                shared: false,
            }
        })
        .collect();
    map
}

/// A server can send changes faster than they are merged. The other networks of
/// the process run on the same threads, and must get most of the time, and only
/// one of all those maps may wait to be taken.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_that_never_stops_sending_leaves_time_for_others() {
    let behaviour = Arc::new(Behaviour {
        push_changes_to: 3000,
        ..Behaviour::default()
    });
    let address = spawn_server(behaviour).await;
    let client = tokio::task::spawn_blocking(move || {
        let runtime = tokio::runtime::Builder::new_current_thread()
            .enable_all()
            .build()
            .expect("runtime");
        runtime.block_on(async {
            let (events, mut received) = mpsc::channel(64);
            let (_handle, task) = ControlClient::new(test_config(address)).start(events);
            let task = tokio::spawn(task);
            while !matches!(next_event(&mut received).await, ControlEvent::Netmap(_)) {}
            let start = std::time::Instant::now();
            let mut turns = 0;
            while start.elapsed() < Duration::from_secs(3) {
                tokio::time::sleep(Duration::from_millis(10)).await;
                turns += 1;
            }
            let mut maps = Vec::new();
            while let Ok(event) = received.try_recv() {
                if let ControlEvent::Netmap(map) = event {
                    maps.push(map.version);
                }
            }
            // On a busy machine the first change can take longer than that, but it comes.
            let mut changed = !maps.is_empty();
            while !changed {
                let event = tokio::time::timeout(Duration::from_secs(30), received.recv());
                let event = event
                    .await
                    .expect("a change arrives")
                    .expect("the client runs");
                changed = matches!(event, ControlEvent::Netmap(_));
            }
            task.abort();
            (turns, maps)
        })
    });
    let (turns, maps) = client.await.expect("the client ran");
    assert!(turns > 100, "{turns} turns in three seconds");
    assert!(maps.len() <= 1, "{maps:?}");
}

#[tokio::test]
async fn a_full_event_channel_does_not_stall_the_client() {
    // Regression: the connection loop used to await event delivery, so an
    // application that stopped reading its channel also stopped answering
    // pings and could not be shut down.
    let behaviour = Arc::new(Behaviour {
        push_netmap: true,
        ..Behaviour::default()
    });
    let address = spawn_server(Arc::clone(&behaviour)).await;
    let (events, _unread) = mpsc::channel(1);
    let (handle, task) = ControlClient::new(test_config(address)).start(events);
    let task = tokio::spawn(task);

    let mut registered = false;
    for _ in 0..200 {
        if behaviour
            .received
            .lock()
            .expect("record mutex")
            .contains(&Method::Register)
        {
            registered = true;
            break;
        }
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
    assert!(
        registered,
        "the client must register before the channel fills"
    );
    // Give the client time to run into the full channel.
    tokio::time::sleep(Duration::from_millis(100)).await;

    handle.shutdown();
    match tokio::time::timeout(Duration::from_secs(2), task)
        .await
        .expect("the client must stop even with a full event channel")
    {
        Ok(ControlEnd::Stopped) => {}
        Ok(other) => panic!("unexpected end: {other:?}"),
        Err(error) => panic!("the task failed: {error}"),
    }
}

#[tokio::test]
async fn the_in_flight_request_limit_is_enforced() {
    // The specification caps in-flight requests per connection. A peer that
    // withholds answers must not be able to make the client queue requests
    // or grow its pending map without bound: the excess is refused locally.
    let behaviour = Arc::new(Behaviour {
        withhold_responses: true,
        ..Behaviour::default()
    });
    let address = spawn_server(Arc::clone(&behaviour)).await;
    let (events, mut received) = mpsc::channel(8);
    let (handle, task) = ControlClient::new(test_config(address)).start(events);
    let task = tokio::spawn(task);
    loop {
        if let ControlEvent::State(ControlState::Registered { .. }) =
            next_event(&mut received).await
        {
            break;
        }
    }

    const EXTRA: usize = 8;
    let mut requests = tokio::task::JoinSet::new();
    for _ in 0..MAX_INFLIGHT_REQUESTS + EXTRA {
        let handle = handle.clone();
        requests.spawn(async move {
            handle
                .set_services(
                    vec![Service {
                        proto: latchet_proto::policy::Proto::Tcp,
                        port: 80,
                        available: None,
                    }],
                    Default::default(),
                )
                .await
        });
    }

    // Every request above the limit must come back at once with a local
    // rate limit error; the ones within the limit stay in flight.
    let mut refused = 0;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(10);
    while refused < EXTRA {
        let joined = tokio::time::timeout_at(deadline, requests.join_next())
            .await
            .expect("a request above the limit must be refused without waiting for the server");
        match joined {
            Some(Ok(Err(error))) => {
                assert_eq!(error.code, ErrorCode::RateLimited);
                refused += 1;
            }
            Some(Ok(Ok(()))) => panic!("a withheld request must not be answered"),
            Some(Err(error)) => panic!("the request task failed: {error}"),
            None => panic!("too few requests were refused"),
        }
    }
    assert_eq!(
        requests.len(),
        MAX_INFLIGHT_REQUESTS,
        "the requests within the limit stay in flight instead of being queued"
    );

    // Nothing above the limit reached the wire, and the server saw exactly
    // the number of requests the pending map is allowed to hold.
    let count_sent = || {
        behaviour
            .received
            .lock()
            .expect("record mutex")
            .iter()
            .filter(|method| **method == Method::SetServices)
            .count()
    };
    let mut seen = count_sent();
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while seen < MAX_INFLIGHT_REQUESTS && tokio::time::Instant::now() < deadline {
        tokio::time::sleep(Duration::from_millis(10)).await;
        seen = count_sent();
    }
    assert_eq!(
        seen, MAX_INFLIGHT_REQUESTS,
        "only the in-flight limit may reach the wire"
    );

    handle.shutdown();
    let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
}

#[tokio::test]
async fn pause_notifies_server_holds_quiet_and_resumes_immediately() {
    let behaviour = Arc::new(Behaviour::default());
    let address = spawn_server(Arc::clone(&behaviour)).await;
    let (events, mut received) = mpsc::channel(16);
    let (handle, task) = ControlClient::new(test_config(address)).start(events);
    let task = tokio::spawn(task);

    loop {
        if let ControlEvent::State(ControlState::Registered { .. }) =
            next_event(&mut received).await
        {
            break;
        }
    }
    handle.set_paused(true);
    loop {
        if matches!(
            next_event(&mut received).await,
            ControlEvent::State(ControlState::Paused)
        ) {
            break;
        }
    }
    assert!(behaviour
        .received
        .lock()
        .expect("record mutex")
        .contains(&Method::Pause));

    let seen_during_pause = behaviour.received.lock().expect("record mutex").len();
    tokio::time::sleep(Duration::from_millis(200)).await;
    assert_eq!(
        behaviour.received.lock().expect("record mutex").len(),
        seen_during_pause,
        "silent mode must not reconnect or emit pings while paused"
    );

    let resume_started = tokio::time::Instant::now();
    handle.set_paused(false);
    loop {
        if let ControlEvent::State(ControlState::Registered { .. }) =
            next_event(&mut received).await
        {
            break;
        }
    }
    assert!(
        resume_started.elapsed() < Duration::from_secs(1),
        "resume must skip the 5s reconnect spread"
    );

    handle.shutdown();
    let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
}

#[tokio::test]
async fn a_control_plane_without_the_control_alpn_is_a_permanent_version_error() {
    let behaviour = Arc::new(Behaviour {
        no_alpn: true,
        ..Behaviour::default()
    });
    let address = spawn_server(Arc::clone(&behaviour)).await;
    let (events, mut received) = mpsc::channel(16);
    let (handle, task) = ControlClient::new(test_config(address)).start(events);
    let task = tokio::spawn(task);
    loop {
        if let ControlEvent::State(ControlState::Failed(error)) = next_event(&mut received).await {
            assert_eq!(error.code, ErrorCode::VersionUnsupported);
            assert!(
                error.hint.starts_with("The control plane needs Latchet "),
                "{}",
                error.hint
            );
            break;
        }
    }
    assert!(behaviour.received.lock().unwrap().is_empty());
    handle.shutdown();
    let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
}

#[tokio::test]
async fn pause_enters_silent_mode_even_when_the_server_answers_with_an_error() {
    let behaviour = Arc::new(Behaviour {
        pause_error: Some(ErrorCode::Internal),
        ..Behaviour::default()
    });
    let address = spawn_server(Arc::clone(&behaviour)).await;
    let (events, mut received) = mpsc::channel(16);
    let (handle, task) = ControlClient::new(test_config(address)).start(events);
    let task = tokio::spawn(task);

    loop {
        if let ControlEvent::State(ControlState::Registered { .. }) =
            next_event(&mut received).await
        {
            break;
        }
    }
    handle.set_paused(true);
    loop {
        match next_event(&mut received).await {
            ControlEvent::State(ControlState::Paused) => break,
            ControlEvent::State(ControlState::Failed(error)) => {
                panic!("a failed pause request must not fail silent mode: {error}")
            }
            _ => {}
        }
    }
    handle.set_paused(false);
    loop {
        if let ControlEvent::State(ControlState::Registered { .. }) =
            next_event(&mut received).await
        {
            break;
        }
    }

    handle.shutdown();
    let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
}

#[tokio::test]
async fn access_request_update_interrupting_netmap_part_triggers_resync_and_flushes() {
    let behaviour = Arc::new(Behaviour {
        interrupt_netmap_part_with_access_update: true,
        ..Behaviour::default()
    });
    let address = spawn_server(Arc::clone(&behaviour)).await;
    let (events, mut received) = mpsc::channel(16);
    let (handle, task) = ControlClient::new(test_config(address)).start(events);
    let task = tokio::spawn(task);

    let update = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if let ControlEvent::AccessRequestUpdate(update) = next_event(&mut received).await {
                return update;
            }
        }
    })
    .await
    .expect("access_request_update should flush immediately");
    assert_eq!(update.id, "ar_01j9x7k2m4p8q3r6s5t1v0w2yz");
    assert_eq!(
        update.status,
        latchet_proto::control::AccessRequestStatus::Denied
    );

    // Wait briefly for the server task to record the resync request triggered by
    // the interrupted netmap_part sequence.
    let saw_resync = tokio::time::timeout(Duration::from_secs(2), async {
        loop {
            if behaviour
                .received
                .lock()
                .expect("record mutex")
                .contains(&Method::NetmapResync)
            {
                return true;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .unwrap_or(false);
    assert!(
        saw_resync,
        "interrupting a netmap_part sequence with access_request_update must trigger netmap_resync"
    );

    handle.shutdown();
    let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
}

/// An answer that also has the known address must not take away its own turn.
#[cfg(feature = "daemon")]
#[tokio::test]
async fn the_proven_address_of_a_control_server_has_its_own_turn() {
    let here = std::net::IpAddr::from([127, 0, 0, 1]);
    let node = NodeId::from_bytes([91; 32]);
    crate::egress::prove_control(node, "localhost", here);
    let found = crate::egress::control_addresses(Some(node), "localhost", 9)
        .await
        .unwrap();
    assert_eq!(found.proven, Some((here, 9).into()));
    assert_eq!(found.parts.len(), 2);
    assert_eq!(found.parts[1], [(here, 9).into()]);
}
