//! The device link against a real rustls client, without a control plane: a
//! stand-in for its control channel is used where a test needs running nodes.

mod fake_control;

use std::net::{IpAddr, SocketAddr};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::time::{Duration, Instant};

use fake_control::FakeControl;
use latchet_core::lan::{IpNet, Sources};
use latchet_gateway::cert::{generate_key, subject_public_key, LinkIdentity};
use latchet_gateway::code::claim_code;
use latchet_gateway::gateway::{link_identity, Gateway};
use latchet_gateway::limits::{MAX_HANDSHAKES, MAX_HANDSHAKES_PER_ADDRESS, MAX_RECORD_PLAINTEXT};
use latchet_gateway::listen;
use latchet_gateway::local::{self, Answer, ApprovedDevice, Command, Devices};
use latchet_gateway::outbound::Forward;
use latchet_gateway::store::{device_id, lan_key, Record, Status, Store};
use latchet_gateway::sys;
use latchet_gateway::tls::{server_config, Admission, ALPN};
use latchet_proto::errors::ErrorCode;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::client::Resumption;
use rustls::crypto::ring as provider;
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName, UnixTime};
use rustls::{ClientConfig, DigitallySignedStruct, HandshakeKind, SignatureScheme};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpSocket, TcpStream};
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

/// The device's side of the pin: the gateway's exact key, a real signature.
#[derive(Debug)]
struct Pin(Vec<u8>);

impl ServerCertVerifier for Pin {
    fn verify_server_cert(
        &self,
        end_entity: &CertificateDer<'_>,
        _: &[CertificateDer<'_>],
        _: &ServerName<'_>,
        _: &[u8],
        _: UnixTime,
    ) -> Result<ServerCertVerified, rustls::Error> {
        if subject_public_key(end_entity) != Ok(self.0.as_slice()) {
            return Err(rustls::Error::General("another gateway".into()));
        }
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _: &[u8],
        _: &CertificateDer<'_>,
        _: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        Err(rustls::Error::General("TLS 1.2".into()))
    }

    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &provider::default_provider().signature_verification_algorithms,
        )
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        vec![SignatureScheme::ECDSA_NISTP256_SHA256]
    }
}

fn identity() -> LinkIdentity {
    LinkIdentity::from_pkcs8(&generate_key().unwrap()).unwrap()
}

fn config(gateway: &[u8], client: Option<(Vec<u8>, Vec<u8>)>, alpn: Option<&[u8]>) -> ClientConfig {
    let builder = ClientConfig::builder_with_provider(Arc::new(provider::default_provider()))
        .with_protocol_versions(&[&rustls::version::TLS13])
        .unwrap()
        .dangerous()
        .with_custom_certificate_verifier(Arc::new(Pin(gateway.to_vec())));
    let mut config = match client {
        Some((certificate, pkcs8)) => builder
            .with_client_auth_cert(
                vec![CertificateDer::from(certificate)],
                PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(pkcs8)),
            )
            .unwrap(),
        None => builder.with_no_client_auth(),
    };
    config.alpn_protocols = alpn.map(<[u8]>::to_vec).into_iter().collect();
    config
}

struct Fixture {
    dir: PathBuf,
    address: SocketAddr,
    spki: Vec<u8>,
    devices: Vec<LinkIdentity>,
}

fn temporary(name: &str) -> PathBuf {
    // Short, so the socket path stays within the platform's limit.
    let dir = std::env::temp_dir().join(format!("mcu-{name}-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&dir);
    dir
}

/// Writes an approved device as a finished approval leaves it.
fn approve_on_disk(dir: &Path, spki: &[u8], name: &str, ports: &[u16]) {
    let store = Store::open(dir).unwrap();
    let id = device_id(spki);
    let record = Record {
        key: hex::encode(spki),
        name: name.to_owned(),
        tags: vec!["device".to_owned()],
        ports: ports.to_vec(),
        status: Status::Active,
        key_id: None,
        address: None,
        lan: None,
        forwards: Vec::new(),
        hardware: None,
    };
    store.save(&id, &record).unwrap();
    sys::create_private_dir(&store.node_dir(&id)).unwrap();
    std::fs::write(store.node_dir(&id).join("state.json"), "{}").unwrap();
}

/// A gateway that serves devices and local commands; no node is started.
async fn gateway(name: &str, approved: usize) -> Fixture {
    let dir = temporary(name);
    sys::create_private_dir(&dir).unwrap();
    let devices: Vec<_> = (0..approved).map(|_| identity()).collect();
    for (index, device) in devices.iter().enumerate() {
        approve_on_disk(&dir, &device.spki, &format!("sensor-{index}"), &[80]);
    }
    serve(dir, devices).await.1
}

/// Serves a state directory that is already prepared.
async fn serve(dir: PathBuf, devices: Vec<LinkIdentity>) -> (Arc<Gateway>, Fixture) {
    let gateway = Gateway::open(&dir).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    let sources = listen::resolve_sources(address, &[]).unwrap();
    let socket = sys::bind_local(&local::socket_path(&dir)).unwrap();
    tokio::spawn(local::serve(gateway.clone(), socket));
    tokio::spawn(gateway.clone().serve_devices(listener, sources));
    let spki = link_identity(&dir, false).unwrap().unwrap().spki;
    let fixture = Fixture {
        dir,
        address,
        spki,
        devices,
    };
    (gateway, fixture)
}

async fn connect(
    address: SocketAddr,
    config: ClientConfig,
) -> std::io::Result<TlsStream<TcpStream>> {
    let tcp = TcpStream::connect(address).await?;
    TlsConnector::from(Arc::new(config))
        .connect(ServerName::try_from("gateway").unwrap(), tcp)
        .await
}

impl Fixture {
    fn config(&self, device: &LinkIdentity) -> ClientConfig {
        config(
            &self.spki,
            Some((device.certificate.clone(), device.pkcs8.to_vec())),
            Some(ALPN),
        )
    }

    async fn session(&self, device: &LinkIdentity) -> std::io::Result<TlsStream<TcpStream>> {
        connect(self.address, self.config(device)).await
    }

    async fn devices(&self) -> Devices {
        match local::call(&self.dir, &Command::Devices).await {
            Ok(Answer::Devices(devices)) => devices,
            other => panic!("{other:?}"),
        }
    }

    async fn open_claims(&self) {
        local::call(&self.dir, &Command::ClaimOpen { seconds: 600 })
            .await
            .unwrap();
    }
}

impl Drop for Fixture {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

/// Everything the gateway sends until it ends the session. A TLS 1.3 client
/// finishes its handshake before the server has judged the client, so a refused
/// handshake shows up here.
async fn answer(
    session: std::io::Result<TlsStream<TcpStream>>,
    request: &[u8],
) -> std::io::Result<Vec<u8>> {
    let mut session = session?;
    session.write_all(request).await?;
    let mut answer = Vec::new();
    tokio::time::timeout(Duration::from_secs(20), session.read_to_end(&mut answer))
        .await
        .expect("the gateway ends the session")?;
    Ok(answer)
}

/// The refusal arrives as a TLS alert; a reset would have lost it.
fn assert_alert(answer: std::io::Result<Vec<u8>>) {
    let error = answer.expect_err("refused");
    assert!(error.to_string().contains("alert"), "{error:?}");
}

const CLAIM: &[u8] = &[1, 3];
const ACCEPT_80: &[u8] = &[1, 2, 0, 80];
const ACCEPT_81: &[u8] = &[1, 2, 0, 81];
const DIAL_DB: &[u8] = &[1, 1, 0, 80, 2, b'd', b'b'];

#[tokio::test]
async fn an_approved_device_gets_the_protocol_answers() {
    let fixture = gateway("answers", 1).await;
    let device = &fixture.devices[0];
    let session = fixture.session(device).await.unwrap();
    let (_, tls) = session.get_ref();
    assert_eq!(tls.alpn_protocol(), Some(ALPN));
    assert_eq!(
        format!("{:?}", tls.negotiated_cipher_suite().unwrap().suite()),
        "TLS13_AES_128_GCM_SHA256"
    );
    assert_eq!(
        format!("{:?}", tls.negotiated_key_exchange_group().unwrap().name()),
        "X25519"
    );
    assert_eq!(answer(Ok(session), CLAIM).await.unwrap(), [0x00]);
    // A second claim inside the interval gets no answer.
    let again = answer(fixture.session(device).await, CLAIM).await.unwrap();
    assert_eq!(again, [0u8; 0]);
    // No child node is running, so a dial finds nothing to reach.
    let dial = answer(fixture.session(device).await, DIAL_DB)
        .await
        .unwrap();
    assert_eq!(dial, [0x03]);
    let unpublished = answer(fixture.session(device).await, ACCEPT_81)
        .await
        .unwrap();
    assert_eq!(unpublished, [0x02]);
    let version = answer(fixture.session(device).await, &[2, 3])
        .await
        .unwrap();
    assert_eq!(version, [0u8; 0]);
}

#[tokio::test]
async fn wrong_alpn_missing_certificate_and_wrong_key_type_are_refused() {
    let fixture = gateway("refused", 1).await;
    fixture.open_claims().await;
    let device = &fixture.devices[0];
    let client = Some((device.certificate.clone(), device.pkcs8.to_vec()));
    for alpn in [None, Some(&b"h2"[..])] {
        let session = connect(fixture.address, config(&fixture.spki, client.clone(), alpn)).await;
        let got = answer(session, CLAIM).await.unwrap_or_default();
        assert_eq!(got, [0u8; 0], "{alpn:?}");
    }
    let anonymous = connect(fixture.address, config(&fixture.spki, None, Some(ALPN))).await;
    assert_alert(answer(anonymous, CLAIM).await);

    // A valid certificate of the wrong kind of key, claim mode open.
    let rng = ring::rand::SystemRandom::new();
    let pkcs8 = ring::signature::Ed25519KeyPair::generate_pkcs8(&rng).unwrap();
    let certificate = ed25519_certificate(pkcs8.as_ref());
    let wrong = config(
        &fixture.spki,
        Some((certificate, pkcs8.as_ref().to_vec())),
        Some(ALPN),
    );
    assert_alert(answer(connect(fixture.address, wrong).await, CLAIM).await);
    assert!(fixture.devices().await.pending.is_empty());
}

/// Presents one key's certificate and signs with another's private key.
#[derive(Debug)]
struct Mismatched(Arc<rustls::sign::CertifiedKey>);

impl rustls::client::ResolvesClientCert for Mismatched {
    fn resolve(
        &self,
        _: &[&[u8]],
        _: &[SignatureScheme],
    ) -> Option<Arc<rustls::sign::CertifiedKey>> {
        Some(self.0.clone())
    }

    fn has_certs(&self) -> bool {
        true
    }
}

#[tokio::test]
async fn a_certificate_without_its_private_key_is_refused() {
    let fixture = gateway("stolen", 1).await;
    fixture.open_claims().await;
    let thief = identity();
    let key = provider::sign::any_ecdsa_type(&PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(
        thief.pkcs8.to_vec(),
    )))
    .unwrap();
    let mut stolen = fixture.config(&fixture.devices[0]);
    stolen.client_auth_cert_resolver =
        Arc::new(Mismatched(Arc::new(rustls::sign::CertifiedKey::new(
            vec![CertificateDer::from(fixture.devices[0].certificate.clone())],
            key,
        ))));
    let got = answer(connect(fixture.address, stolen).await, CLAIM).await;
    assert!(got.is_err(), "{got:?}");
}

/// A self-signed Ed25519 certificate, in the shape the node builds its own.
fn ed25519_certificate(pkcs8: &[u8]) -> Vec<u8> {
    let identity = latchet_core::tls::Identity::from_pkcs8(pkcs8).unwrap();
    identity.certificate().to_vec()
}

#[tokio::test]
async fn tls_1_2_is_refused() {
    let fixture = gateway("tls12", 0).await;
    // A TLS 1.2 ClientHello: no supported_versions extension.
    let mut hello = vec![3, 3];
    hello.extend([7; 32]);
    hello.push(0);
    hello.extend([0, 2, 0xc0, 0x2b]); // ECDHE-ECDSA-AES128-GCM-SHA256
    hello.extend([1, 0]);
    let extensions: &[u8] = &[
        0, 10, 0, 4, 0, 2, 0, 29, // x25519
        0, 13, 0, 4, 0, 2, 4, 3, // ecdsa_secp256r1_sha256
    ];
    hello.extend((extensions.len() as u16).to_be_bytes());
    hello.extend(extensions);
    let mut record = vec![22, 3, 1];
    record.extend((hello.len() as u16 + 4).to_be_bytes());
    record.extend([1, 0]);
    record.extend((hello.len() as u16).to_be_bytes());
    record.extend(hello);

    // More than the gateway reads before it refuses: closing with these unread
    // would reset the connection.
    record.resize(record.len() + 32 * 1024, 0);
    let mut tcp = TcpStream::connect(fixture.address).await.unwrap();
    tcp.write_all(&record).await.unwrap();
    let mut reply = Vec::new();
    tcp.read_to_end(&mut reply).await.unwrap();
    // A fatal protocol_version alert and nothing else.
    assert_eq!(reply, [21, 3, 3, 0, 2, 2, 70]);
}

/// Common device stacks list the renegotiation marker 0x00ff among their
/// cipher suites even when they offer only TLS 1.3.
#[tokio::test]
async fn the_renegotiation_marker_is_ignored() {
    let fixture = gateway("scsv", 0).await;
    let mut key_share = [0u8; 32];
    key_share[0] = 9;
    let mut extensions = vec![
        0, 43, 0, 3, 2, 3, 4, // supported_versions: TLS 1.3
        0, 10, 0, 4, 0, 2, 0, 29, // x25519
        0, 13, 0, 4, 0, 2, 4, 3, // ecdsa_secp256r1_sha256
        0, 51, 0, 38, 0, 36, 0, 29, 0, 32, // key_share
    ];
    extensions.extend(key_share);
    extensions.extend([0, 16, 0, 16, 0, 14, 13]);
    extensions.extend(ALPN);
    let mut hello = vec![3, 3];
    hello.extend([7; 32]);
    hello.push(0);
    hello.extend([0, 4, 0x13, 0x01, 0x00, 0xff]);
    hello.extend([1, 0]);
    hello.extend((extensions.len() as u16).to_be_bytes());
    hello.extend(extensions);
    let mut record = vec![22, 3, 1];
    record.extend((hello.len() as u16 + 4).to_be_bytes());
    record.extend([1, 0]);
    record.extend((hello.len() as u16).to_be_bytes());
    record.extend(hello);

    let mut tcp = TcpStream::connect(fixture.address).await.unwrap();
    tcp.write_all(&record).await.unwrap();
    let mut reply = [0u8; 6];
    tcp.read_exact(&mut reply).await.unwrap();
    // A handshake record that starts with ServerHello, not an alert.
    assert_eq!((reply[0], reply[5]), (22, 2), "{reply:?}");
}

#[tokio::test]
async fn a_session_is_never_resumed() {
    let fixture = gateway("resume", 1).await;
    let mut config = fixture.config(&fixture.devices[0]);
    config.resumption = Resumption::in_memory_sessions(8);
    config.enable_early_data = true;
    let config = Arc::new(config);
    for _ in 0..2 {
        let tcp = TcpStream::connect(fixture.address).await.unwrap();
        let mut session = TlsConnector::from(config.clone())
            .connect(ServerName::try_from("gateway").unwrap(), tcp)
            .await
            .unwrap();
        assert_eq!(
            session.get_ref().1.handshake_kind(),
            Some(HandshakeKind::Full)
        );
        session.write_all(ACCEPT_81).await.unwrap();
        let mut reply = Vec::new();
        session.read_to_end(&mut reply).await.unwrap();
        assert_eq!(reply, [0x02]);
        assert_eq!(session.get_ref().1.tls13_tickets_received(), 0);
    }
}

#[tokio::test]
async fn an_unknown_key_needs_claim_mode_and_gets_only_a_claim() {
    let fixture = gateway("unknown", 0).await;
    let stranger = identity();
    assert_alert(answer(fixture.session(&stranger).await, CLAIM).await);
    assert!(fixture.devices().await.pending.is_empty());

    fixture.open_claims().await;
    for request in [DIAL_DB, ACCEPT_80] {
        let got = answer(fixture.session(&stranger).await, request)
            .await
            .unwrap();
        assert_eq!(got, [0u8; 0]);
    }
    let got = answer(fixture.session(&stranger).await, CLAIM)
        .await
        .unwrap();
    assert_eq!(got, [0x01]);
    let listed = fixture.devices().await;
    assert_eq!(listed.pending.len(), 1);
    assert_eq!(
        listed.pending[0].code,
        claim_code(&stranger.spki, &fixture.spki)
    );

    // Closed between the handshake and the request: checked again.
    let session = fixture.session(&identity()).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    local::call(&fixture.dir, &Command::ClaimClose)
        .await
        .unwrap();
    assert_eq!(answer(Ok(session), CLAIM).await.unwrap(), [0u8; 0]);
    assert_eq!(fixture.devices().await.pending.len(), 1);
}

/// A device that restarts still holds the sessions of its last run.
#[tokio::test]
async fn a_third_session_ends_the_oldest_one() {
    let fixture = gateway("third", 1).await;
    let device = &fixture.devices[0];
    let mut held = Vec::new();
    for _ in 0..2 {
        let mut session = fixture.session(device).await.unwrap();
        session.write_all(ACCEPT_80).await.unwrap();
        held.push(session);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    let third = answer(fixture.session(device).await, ACCEPT_81).await;
    assert_eq!(third.unwrap(), [0x02]);
    // Cut off, not finished: no close_notify.
    let mut reply = Vec::new();
    let oldest = held[0].read_to_end(&mut reply);
    let oldest = tokio::time::timeout(Duration::from_secs(2), oldest).await;
    assert!(oldest.expect("the oldest session ends").is_err());
    let mut byte = [0; 1];
    let other = tokio::time::timeout(Duration::from_millis(500), held[1].read(&mut byte));
    assert!(other.await.is_err(), "the newer session stays");
}

#[tokio::test]
async fn a_slow_request_is_cut_off() {
    let fixture = gateway("slow", 1).await;
    let mut session = fixture.session(&fixture.devices[0]).await.unwrap();
    let started = Instant::now();
    session.write_all(&[1, 1, 0, 80]).await.unwrap();
    let mut reply = Vec::new();
    session.read_to_end(&mut reply).await.unwrap();
    assert!(reply.is_empty());
    let elapsed = started.elapsed();
    assert!(
        (Duration::from_secs(9)..Duration::from_secs(13)).contains(&elapsed),
        "{elapsed:?}"
    );
}

/// True once the gateway has ended a connection that never said anything.
async fn is_ended(connection: &mut TcpStream) -> bool {
    let mut byte = [0; 1];
    let read = connection.read(&mut byte);
    tokio::time::timeout(Duration::from_secs(2), read)
        .await
        .is_ok_and(|read| read.unwrap_or(0) == 0)
}

#[tokio::test]
async fn an_address_at_its_handshake_cap_replaces_its_own_oldest() {
    let fixture = gateway("cap", 1).await;
    let mut stalled = Vec::new();
    for _ in 0..MAX_HANDSHAKES_PER_ADDRESS {
        stalled.push(TcpStream::connect(fixture.address).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(200)).await;
    let got = answer(fixture.session(&fixture.devices[0]).await, ACCEPT_81).await;
    assert_eq!(got.unwrap(), [0x02]);
    assert!(is_ended(&mut stalled[0]).await);
    assert!(!is_ended(&mut stalled[1]).await);
    // The others are dropped at the handshake timeout.
    let started = Instant::now();
    let mut byte = [0; 1];
    assert_eq!(stalled[2].read(&mut byte).await.unwrap_or(0), 0);
    assert!(started.elapsed() < Duration::from_secs(13));
}

#[tokio::test]
async fn an_approved_device_connects_while_many_addresses_stall() {
    let fixture = gateway("many", 1).await;
    let device = &fixture.devices[0];
    // The gateway learns where the device connects from.
    let first = answer(fixture.session(device).await, ACCEPT_81).await;
    assert_eq!(first.unwrap(), [0x02]);
    // Kept on disk for the next start.
    let record = fixture.dir.join("devices").join(device_id(&device.spki));
    let record = std::fs::read_to_string(record.join("device.json")).unwrap();
    assert!(record.contains(r#""address":"127.0.0.1""#), "{record}");

    let addresses = MAX_HANDSHAKES / MAX_HANDSHAKES_PER_ADDRESS + 16;
    let mut silent = tokio::task::JoinSet::new();
    for index in 0..addresses * MAX_HANDSHAKES_PER_ADDRESS {
        let last = 1 + (index / MAX_HANDSHAKES_PER_ADDRESS) as u8;
        let from = SocketAddr::new(IpAddr::from([127, 0, 1, last]), 0);
        let to = fixture.address;
        silent.spawn(async move {
            loop {
                let socket = TcpSocket::new_v4().unwrap();
                socket.bind(from).unwrap();
                if let Ok(mut stream) = socket.connect(to).await {
                    let mut byte = [0; 1];
                    let _ = stream.read(&mut byte).await;
                }
                tokio::time::sleep(Duration::from_millis(20)).await;
            }
        });
    }
    tokio::time::sleep(Duration::from_millis(500)).await;
    // A slow device: its handshake starts a second after it connects, and
    // many newer connections arrive meanwhile.
    for round in 0..5 {
        let tcp = TcpStream::connect(fixture.address).await.unwrap();
        tokio::time::sleep(Duration::from_secs(1)).await;
        let session = TlsConnector::from(Arc::new(fixture.config(device)))
            .connect(ServerName::try_from("gateway").unwrap(), tcp)
            .await;
        let got = answer(session, ACCEPT_81).await;
        assert_eq!(got.ok().as_deref(), Some(&[0x02][..]), "round {round}");
    }
}

struct Everyone;

impl Admission for Everyone {
    fn admits(&self, _: &[u8]) -> bool {
        true
    }
}

#[test]
fn the_gateway_sends_small_records() {
    let (gateway, device) = (identity(), identity());
    let server = server_config(&gateway, Arc::new(Everyone)).unwrap();
    let mut server = rustls::ServerConnection::new(Arc::new(server)).unwrap();
    let client = config(
        &gateway.spki,
        Some((device.certificate.clone(), device.pkcs8.to_vec())),
        Some(ALPN),
    );
    let mut client =
        rustls::ClientConnection::new(Arc::new(client), ServerName::try_from("gateway").unwrap())
            .unwrap();
    let mut sent = Vec::new();
    for _ in 0..4 {
        let mut wire = Vec::new();
        while client.wants_write() {
            client.write_tls(&mut wire).unwrap();
        }
        let mut input = wire.as_slice();
        while !input.is_empty() {
            server.read_tls(&mut input).unwrap();
            server.process_new_packets().unwrap();
        }
        let mut wire = Vec::new();
        while server.wants_write() {
            server.write_tls(&mut wire).unwrap();
        }
        sent.extend_from_slice(&wire);
        let mut input = wire.as_slice();
        while !input.is_empty() {
            client.read_tls(&mut input).unwrap();
            client.process_new_packets().unwrap();
        }
    }
    assert!(!server.is_handshaking());
    std::io::Write::write_all(&mut server.writer(), &[7; 10_000]).unwrap();
    while server.wants_write() {
        server.write_tls(&mut sent).unwrap();
    }
    let mut records = Vec::new();
    let mut rest = sent.as_slice();
    while rest.len() >= 5 {
        let length = usize::from(u16::from_be_bytes([rest[3], rest[4]]));
        records.push(length);
        rest = &rest[5 + length..];
    }
    // Content type byte and tag come on top of the plaintext.
    let full = MAX_RECORD_PLAINTEXT + 1 + 16;
    assert_eq!(records.iter().max(), Some(&full), "{records:?}");
}

#[tokio::test]
async fn forgetting_a_device_ends_its_sessions_and_deletes_its_files() {
    let fixture = gateway("forget", 1).await;
    let device = &fixture.devices[0];
    let mut waiting = fixture.session(device).await.unwrap();
    waiting.write_all(ACCEPT_80).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let forgotten = local::call(
        &fixture.dir,
        &Command::Forget {
            name: "sensor-0".to_owned(),
        },
    )
    .await
    .unwrap();
    assert_eq!(
        serde_json::to_value(forgotten).unwrap(),
        serde_json::json!({
            "forgotten": "sensor-0",
            "remove_node_command": "latchet-server admin node remove sensor-0",
        })
    );
    let mut reply = Vec::new();
    let _ = waiting.read_to_end(&mut reply).await;
    assert!(reply.is_empty());
    assert!(!fixture
        .dir
        .join("devices")
        .join(device_id(&device.spki))
        .exists());
    assert!(answer(fixture.session(device).await, CLAIM).await.is_err());
}

#[tokio::test]
async fn a_forget_that_failed_can_be_run_again() {
    let fixture = gateway("stuck", 1).await;
    let device = &fixture.devices[0];
    let id = device_id(&device.spki);
    // A file where the removal puts the directory makes the removal fail.
    let blocker = fixture.dir.join("devices").join(format!("{id}.removing"));
    std::fs::write(&blocker, b"in the way").unwrap();
    let command = Command::Forget {
        name: "sensor-0".to_owned(),
    };
    let failed = local::call(&fixture.dir, &command).await.unwrap_err();
    assert_eq!(failed.code, "io_error");
    // Not served meanwhile.
    assert!(answer(fixture.session(device).await, CLAIM).await.is_err());

    std::fs::remove_file(&blocker).unwrap();
    forget(&fixture, "sensor-0").await;
    assert!(!fixture.dir.join("devices").join(&id).exists());
}

async fn wait_for(fixture: &Fixture, what: &str, wanted: impl Fn(&ApprovedDevice) -> bool) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let approved = fixture.devices().await.approved;
        if approved.first().is_some_and(&wanted) {
            return;
        }
        assert!(Instant::now() < deadline, "no {what}: {approved:?}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Nothing connects for longer than the first waits between two attempts.
async fn wait_for_gateway(fixture: &Fixture, wanted: Option<&str>) {
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        let error = fixture.devices().await.gateway_error;
        if error.as_deref() == wanted {
            return;
        }
        assert!(Instant::now() < deadline, "{wanted:?}: {error:?}");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test]
async fn the_gateway_node_is_built_again_after_a_failure() {
    let control = FakeControl::start().await;
    let dir = temporary("parent");
    sys::create_private_dir(&dir).unwrap();
    let parent = control.member(&dir.join("parent"), "gateway");
    let (running, fixture) = serve(dir, Vec::new()).await;
    running.start_parent(None).await.unwrap();
    let deadline = Instant::now() + Duration::from_secs(30);
    while control.live(parent) == 0 {
        assert!(Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    control.refuse(Some(ErrorCode::VersionUnsupported));
    control.drop_connections();
    wait_for_gateway(&fixture, Some("version_unsupported")).await;
    control.refuse(None);
    wait_for_gateway(&fixture, None).await;
    while control.live(parent) == 0 {
        assert!(Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Something else answered for the server.
    control.change_key(true);
    control.drop_connections();
    wait_for_gateway(&fixture, Some("server_key_changed")).await;
    control.change_key(false);
    wait_for_gateway(&fixture, None).await;
    running.shutdown().await;
}

#[tokio::test]
async fn a_forgotten_child_leaves_no_tasks() {
    let control = FakeControl::start().await;
    let dir = temporary("tasks");
    sys::create_private_dir(&dir).unwrap();
    let device = identity();
    approve_on_disk(&dir, &device.spki, "sensor", &[80, 81]);
    let store = Store::open(&dir).unwrap();
    control.member(&store.node_dir(&device_id(&device.spki)), "sensor");
    let (running, fixture) = serve(dir, vec![device]).await;
    // Answered once, so the tasks of serving commands exist already.
    fixture.devices().await;
    let tasks = || {
        tokio::runtime::Handle::current()
            .metrics()
            .num_alive_tasks()
    };
    tokio::time::sleep(Duration::from_millis(200)).await;
    let before = tasks();
    running.start_children();
    wait_for(&fixture, "ready device", |d| d.state == "ready").await;
    // Both ports are published shortly after.
    tokio::time::sleep(Duration::from_millis(500)).await;
    forget(&fixture, "sensor").await;
    let deadline = Instant::now() + Duration::from_secs(20);
    while tasks() > before {
        assert!(Instant::now() < deadline, "{} > {before}", tasks());
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

#[tokio::test]
async fn forget_does_not_wait_for_a_node_that_is_being_built() {
    let control = FakeControl::start().await;
    control.hold();
    let dir = temporary("hung");
    sys::create_private_dir(&dir).unwrap();
    let device = identity();
    approve_on_disk(&dir, &device.spki, "sensor", &[80]);
    let store = Store::open(&dir).unwrap();
    control.member(&store.node_dir(&device_id(&device.spki)), "sensor");
    let (running, fixture) = serve(dir, vec![device]).await;
    running.start_children();
    let deadline = Instant::now() + Duration::from_secs(10);
    while control.attempts() == 0 {
        assert!(Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    let started = Instant::now();
    forget(&fixture, "sensor").await;
    assert!(started.elapsed() < Duration::from_secs(1), "{started:?}");
}

fn forgotten(answer: Result<Answer, local::Failure>) -> String {
    match answer {
        Ok(Answer::Forgotten {
            remove_node_command,
            ..
        }) => remove_node_command,
        other => panic!("{other:?}"),
    }
}

async fn forget(fixture: &Fixture, name: &str) -> String {
    let command = Command::Forget {
        name: name.to_owned(),
    };
    forgotten(local::call(&fixture.dir, &command).await)
}

#[tokio::test]
async fn a_key_approved_while_its_session_was_open_is_not_listed_again() {
    let control = FakeControl::start().await;
    let dir = temporary("again");
    sys::create_private_dir(&dir).unwrap();
    control.member(&dir.join("parent"), "gateway");
    let device = identity();
    let store = Store::open(&dir).unwrap();
    // A child that has joined already, so the approval needs no join key.
    let child = control.member(&store.node_dir(&device_id(&device.spki)), "late");
    let (running, fixture) = serve(dir, Vec::new()).await;
    running.start_parent(None).await.unwrap();
    fixture.open_claims().await;

    let early = fixture.session(&device).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    let claimed = answer(fixture.session(&device).await, CLAIM).await;
    assert_eq!(claimed.unwrap(), [0x01]);
    let approve = Command::Approve {
        code: claim_code(&device.spki, &fixture.spki),
        name: "late".to_owned(),
        tags: vec!["device".to_owned()],
        ports: vec![80],
    };
    let deadline = Instant::now() + Duration::from_secs(30);
    loop {
        match local::call(&fixture.dir, &approve).await {
            Ok(_) => break,
            Err(failure) => assert_eq!(failure.code, "gateway_not_ready"),
        }
        assert!(Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    wait_for(&fixture, "ready device", |d| d.state == "ready").await;

    // The session that was open before the approval learns of it.
    assert_eq!(answer(Ok(early), CLAIM).await.unwrap(), [0x00]);
    assert!(fixture.devices().await.pending.is_empty());
    assert!(local::call(&fixture.dir, &approve).await.is_err());

    let mut waiting = fixture.session(&device).await.unwrap();
    waiting.write_all(ACCEPT_80).await.unwrap();
    tokio::time::sleep(Duration::from_millis(200)).await;
    forget(&fixture, "late").await;
    let mut reply = Vec::new();
    let ended = tokio::time::timeout(Duration::from_secs(5), waiting.read_to_end(&mut reply));
    let _ = ended.await.expect("the session ends");
    assert!(reply.is_empty());
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(control.live(child), 0, "the child node is gone");
}

#[tokio::test]
async fn a_child_node_that_stops_is_shown_and_built_again() {
    let control = FakeControl::start().await;
    let dir = temporary("child");
    sys::create_private_dir(&dir).unwrap();
    let device = identity();
    approve_on_disk(&dir, &device.spki, "sensor", &[80]);
    let store = Store::open(&dir).unwrap();
    // The server knows the child under another name than the record.
    let child = control.member(&store.node_dir(&device_id(&device.spki)), "sensor-2");
    let (running, fixture) = serve(dir, vec![device]).await;
    running.start_children();

    wait_for(&fixture, "ready device", |d| d.state == "ready").await;
    wait_for(&fixture, "assigned name", |d| d.name == "sensor-2").await;
    // The name is shown before it is written.
    let deadline = Instant::now() + Duration::from_secs(30);
    let saved = || {
        let records = Store::open(&fixture.dir).unwrap().recover().unwrap();
        records.devices[0].name.clone()
    };
    while saved() != "sensor-2" {
        assert!(Instant::now() < deadline, "saved as {}", saved());
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    control.refuse(Some(ErrorCode::VersionUnsupported));
    control.drop_connections();
    wait_for(&fixture, "failed device", |d| {
        d.state == "failed" && d.error.as_deref() == Some("version_unsupported")
    })
    .await;
    control.refuse(None);
    wait_for(&fixture, "device ready again", |d| {
        d.state == "ready" && d.error.is_none()
    })
    .await;
    assert_eq!(control.live(child), 1);

    control.change_key(true);
    control.drop_connections();
    wait_for(&fixture, "changed key", |d| {
        d.state == "failed" && d.error.as_deref() == Some("server_key_changed")
    })
    .await;
    control.change_key(false);
    wait_for(&fixture, "ready with the pinned key", |d| {
        d.state == "ready" && d.error.is_none()
    })
    .await;

    assert_eq!(
        forget(&fixture, "sensor-2").await,
        "latchet-server admin node remove sensor-2"
    );
}

#[tokio::test]
async fn a_machine_that_cannot_be_reached_from_here_is_not_added_or_served() {
    let control = FakeControl::start().await;
    let dir = temporary("lan");
    sys::create_private_dir(&dir).unwrap();
    control.member(&dir.join("parent"), "gateway");
    // Added while the host was in another network.
    let away: IpAddr = "192.0.2.7".parse().unwrap();
    let store = Store::open(&dir).unwrap();
    let id = device_id(&lan_key("printer"));
    let record = Record {
        key: hex::encode(lan_key("printer")),
        name: "printer".to_owned(),
        tags: vec!["device".to_owned()],
        ports: vec![9100],
        status: Status::Active,
        key_id: None,
        address: None,
        lan: Some(away),
        forwards: Vec::new(),
        hardware: None,
    };
    store.save(&id, &record).unwrap();
    control.member(&store.node_dir(&id), "printer");
    let (running, fixture) = serve(dir, Vec::new()).await;
    running.start_parent(None).await.unwrap();
    running.start_children();
    wait_for(&fixture, "refused machine", |d| {
        d.state == "failed"
            && d.error.as_deref() == Some("address_not_local")
            && d.address == Some(away)
            && d.fingerprint.is_none()
            && d.code.is_none()
    })
    .await;

    let add = |address: &str, name: &str, ports: &[u16]| Command::Add {
        address: address.parse().unwrap(),
        name: name.to_owned(),
        tags: vec!["device".to_owned()],
        ports: ports.to_vec(),
        forwards: Vec::new(),
    };
    let deadline = Instant::now() + Duration::from_secs(30);
    let answer = loop {
        let answer = local::call(&fixture.dir, &add("192.0.2.8", "nvr", &[80])).await;
        match answer {
            Err(failure) if failure.code == "gateway_not_ready" => {}
            answer => break answer,
        }
        assert!(Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(100)).await;
    };
    assert_eq!(answer.unwrap_err().code, "address_not_local");
    for (command, code) in [
        (add("127.0.0.1", "nvr", &[80]), "address_not_allowed"),
        (add("169.254.169.254", "nvr", &[80]), "address_not_allowed"),
        (add("192.0.2.8", "nvr", &[]), "invalid_argument"),
        (add("192.0.2.8", "nvr", &[80, 80]), "invalid_argument"),
        (add("192.0.2.8", "Not a name", &[80]), "invalid_argument"),
    ] {
        let failure = local::call(&fixture.dir, &command).await.unwrap_err();
        assert_eq!(failure.code, code, "{command:?}");
        assert!(!failure.hint.is_empty());
    }
    let change = |name: &str, address: &str| Command::Change {
        name: name.to_owned(),
        address: Some(address.parse().unwrap()),
        ports: None,
        forwards: None,
    };
    for (command, code) in [
        (change("nvr", "192.0.2.8"), "address_not_local"),
        (change("printer", "127.0.0.1"), "address_not_allowed"),
    ] {
        let failure = local::call(&fixture.dir, &command).await.unwrap_err();
        assert_eq!(failure.code, code, "{command:?}");
    }
    let ports = |name: &str| Command::Change {
        name: name.to_owned(),
        address: None,
        ports: Some(vec![631]),
        forwards: None,
    };
    let unknown = local::call(&fixture.dir, &ports("nvr")).await;
    assert_eq!(unknown.unwrap_err().code, "not_found");
    local::call(&fixture.dir, &ports("printer")).await.unwrap();
    let kept = Store::open(&fixture.dir).unwrap().recover().unwrap();
    assert_eq!(kept.devices[0].ports, [631]);
    assert_eq!(kept.devices[0].lan, Some(away));
    assert_eq!(fixture.devices().await.approved.len(), 1);

    // Clearing the last published port on a publish-only machine is refused.
    for command in [
        Command::Change {
            name: "printer".to_owned(),
            address: None,
            ports: Some(Vec::new()),
            forwards: None,
        },
        Command::Change {
            name: "printer".to_owned(),
            address: None,
            ports: Some(Vec::new()),
            forwards: Some(Vec::new()),
        },
    ] {
        let failure = local::call(&fixture.dir, &command).await.unwrap_err();
        assert_eq!(failure.code, "invalid_argument", "{command:?}");
        assert!(
            failure.hint.contains("latchet-gateway forget"),
            "{}",
            failure.hint
        );
    }
    let kept = Store::open(&fixture.dir).unwrap().recover().unwrap();
    assert_eq!(kept.devices[0].ports, [631]);

    running.without_device_link();
    let claims = local::call(&fixture.dir, &Command::ClaimOpen { seconds: 60 }).await;
    assert_eq!(claims.unwrap_err().code, "not_listening");
    forget(&fixture, "printer").await;
    assert!(fixture.devices().await.approved.is_empty());
    running.shutdown().await;
}

#[tokio::test]
async fn change_clears_published_ports_on_dual_role_machine_and_rejects_empty() {
    let control = FakeControl::start().await;
    let dir = temporary("lan-no-publish");
    sys::create_private_dir(&dir).unwrap();
    control.member(&dir.join("parent"), "gateway");
    let away: IpAddr = "192.0.2.9".parse().unwrap();
    let forward: Forward = "tcp:15432=db:5432".parse().unwrap();
    let store = Store::open(&dir).unwrap();
    let id = device_id(&lan_key("recorder"));
    let record = Record {
        key: hex::encode(lan_key("recorder")),
        name: "recorder".to_owned(),
        tags: vec!["device".to_owned()],
        ports: vec![80, 443],
        status: Status::Active,
        key_id: None,
        address: None,
        lan: Some(away),
        forwards: vec![forward.clone()],
        hardware: None,
    };
    store.save(&id, &record).unwrap();
    control.member(&store.node_dir(&id), "recorder");
    let (running, fixture) = serve(dir, Vec::new()).await;
    running.start_parent(None).await.unwrap();
    running.start_children();

    // Clearing both ports and forwards at once is refused.
    let both_empty = local::call(
        &fixture.dir,
        &Command::Change {
            name: "recorder".to_owned(),
            address: None,
            ports: Some(Vec::new()),
            forwards: Some(Vec::new()),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(both_empty.code, "invalid_argument");
    assert!(
        both_empty.hint.contains("latchet-gateway forget"),
        "{}",
        both_empty.hint
    );

    // Clearing published ports on a dual-role machine succeeds and keeps forwards.
    let answer = local::call(
        &fixture.dir,
        &Command::Change {
            name: "recorder".to_owned(),
            address: None,
            ports: Some(Vec::new()),
            forwards: None,
        },
    )
    .await
    .unwrap();
    let Answer::Changed { changed } = answer else {
        panic!("expected Changed answer");
    };
    assert!(changed.publish.is_empty());
    assert_eq!(changed.forwards, vec![forward.clone()]);
    let kept = Store::open(&fixture.dir).unwrap().recover().unwrap();
    assert!(kept.devices[0].ports.is_empty());
    assert_eq!(kept.devices[0].forwards, vec![forward.clone()]);

    // Now that the machine is forward-only, clearing its forwards is refused.
    let clear_forwards = local::call(
        &fixture.dir,
        &Command::Change {
            name: "recorder".to_owned(),
            address: None,
            ports: None,
            forwards: Some(Vec::new()),
        },
    )
    .await
    .unwrap_err();
    assert_eq!(clear_forwards.code, "invalid_argument");
    assert!(
        clear_forwards.hint.contains("latchet-gateway forget"),
        "{}",
        clear_forwards.hint
    );
    let kept = Store::open(&fixture.dir).unwrap().recover().unwrap();
    assert_eq!(kept.devices[0].forwards, vec![forward]);

    running.shutdown().await;
}

#[tokio::test]
async fn forget_names_the_node_as_its_own_state_does() {
    let control = FakeControl::start().await;
    let dir = temporary("named");
    sys::create_private_dir(&dir).unwrap();
    let device = identity();
    approve_on_disk(&dir, &device.spki, "sensor", &[80]);
    let store = Store::open(&dir).unwrap();
    let child = control.member(&store.node_dir(&device_id(&device.spki)), "sensor-2");
    // No child node is started, as after a crash and before the next start.
    let (_, fixture) = serve(dir, vec![device]).await;
    let command = Command::Forget {
        name: "sensor".to_owned(),
    };
    let Ok(Answer::Forgotten {
        remove_node_command,
        node_key,
        ..
    }) = local::call(&fixture.dir, &command).await
    else {
        panic!("not forgotten");
    };
    assert_eq!(
        remove_node_command,
        "latchet-server admin node remove sensor-2"
    );
    assert_eq!(node_key, Some(child.short()));
}

#[tokio::test]
async fn a_device_renamed_on_the_server_is_listed_under_its_new_name() {
    let control = FakeControl::start().await;
    let dir = temporary("renamed");
    sys::create_private_dir(&dir).unwrap();
    control.member(&dir.join("parent"), "gateway");
    let device = identity();
    approve_on_disk(&dir, &device.spki, "cam", &[80]);
    let store = Store::open(&dir).unwrap();
    let child = control.member(&store.node_dir(&device_id(&device.spki)), "cam");
    let (running, fixture) = serve(dir, vec![device]).await;
    running.start_parent(None).await.unwrap();
    running.start_children();
    let deadline = Instant::now() + Duration::from_secs(30);
    while control.live(child) == 0 {
        assert!(Instant::now() < deadline);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    control.rename(child, "front");
    control.drop_connections();
    wait_for(&fixture, "new name", |d| d.name == "front").await;
    running.shutdown().await;
}

#[tokio::test]
async fn disallowed_sources_are_dropped_before_handshake_slots() {
    let dir = temporary("sources");
    sys::create_private_dir(&dir).unwrap();
    let device = identity();
    approve_on_disk(&dir, &device.spki, "sensor-0", &[80]);
    let gateway = Gateway::open(&dir).unwrap();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    // Only allow 127.0.0.1/32; 127.0.1.x must be dropped before entering Handshakes.
    let allowed: IpNet = "127.0.0.1/32".parse().unwrap();
    let sources = Sources::new(address, vec![allowed]);
    tokio::spawn(gateway.clone().serve_devices(listener, sources));
    let spki = link_identity(&dir, false).unwrap().unwrap().spki;

    // Open a full set of silent connections from the allowed IP so any
    // additional handshake slot consumed would evict one of them.
    let mut allowed_stalled = Vec::new();
    for _ in 0..MAX_HANDSHAKES_PER_ADDRESS {
        let socket = TcpSocket::new_v4().unwrap();
        socket
            .bind(SocketAddr::new(IpAddr::from([127, 0, 0, 1]), 0))
            .unwrap();
        allowed_stalled.push(socket.connect(address).await.unwrap());
    }
    tokio::time::sleep(Duration::from_millis(100)).await;

    // Flood from disallowed loopback addresses; each must be closed immediately
    // and must not evict any allowed handshake slot.
    for last in 1..=16u8 {
        let socket = TcpSocket::new_v4().unwrap();
        socket
            .bind(SocketAddr::new(IpAddr::from([127, 0, 1, last]), 0))
            .unwrap();
        let mut refused = socket.connect(address).await.unwrap();
        assert!(
            is_ended(&mut refused).await,
            "disallowed source 127.0.1.{last} should be closed immediately"
        );
    }
    // None of the allowed stalled handshakes were evicted.
    assert!(!is_ended(&mut allowed_stalled[0]).await);

    // An allowed device still completes its handshake and gets its answer.
    let client_cfg = config(
        &spki,
        Some((device.certificate.clone(), device.pkcs8.to_vec())),
        Some(ALPN),
    );
    let reply = answer(connect(address, client_cfg).await, ACCEPT_81)
        .await
        .unwrap();
    assert_eq!(reply, [0x02]);
    let _ = std::fs::remove_dir_all(&dir);
}
