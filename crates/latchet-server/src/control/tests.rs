// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! Control channel integration with the community server's state.

use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use latchet_core::tls::{client_config_control, Identity, NodeKey, SERVER_NAME};
use latchet_proto::control::{
    encode_frame, FrameDecoder, Method, PushEvent, RegisterParams, Request, Response,
};
use latchet_proto::identity::{JoinToken, NodeId};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use latchet_control::{Config, ControlServer};

enum Message {
    Response(Response),
    Event(PushEvent),
    Closed,
}

struct Client {
    tls: TlsStream<TcpStream>,
    decoder: FrameDecoder,
}

impl Client {
    async fn connect(addr: SocketAddr, server_key: NodeKey) -> Self {
        Self::connect_with(addr, server_key, Identity::generate().unwrap()).await
    }

    async fn connect_with(addr: SocketAddr, server_key: NodeKey, identity: Identity) -> Self {
        let config = client_config_control(&identity, server_key).unwrap();
        let connector = TlsConnector::from(Arc::new(config));
        let stream = TcpStream::connect(addr).await.unwrap();
        let name = rustls::pki_types::ServerName::try_from(SERVER_NAME).unwrap();
        let tls = connector.connect(name, stream).await.unwrap();
        Self {
            tls,
            decoder: FrameDecoder::new(),
        }
    }

    async fn send_raw(&mut self, payload: &[u8]) {
        let frame = encode_frame(payload).unwrap();
        self.tls.write_all(&frame).await.unwrap();
        self.tls.flush().await.unwrap();
    }

    async fn send(&mut self, id: u64, method: Method, params: serde_json::Value) {
        let request = Request { id, method, params };
        let payload = request.encode().unwrap();
        self.send_raw(&payload).await;
    }

    async fn next(&mut self) -> Message {
        let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
        loop {
            if let Some(payload) = self.decoder.next_frame().unwrap() {
                let value: serde_json::Value = serde_json::from_slice(&payload).unwrap();
                if value.get("event").is_some() {
                    return Message::Event(PushEvent::decode(&payload).unwrap());
                }
                return Message::Response(Response::decode(&payload).unwrap());
            }
            let mut buffer = [0u8; 4096];
            let read = match tokio::time::timeout_at(deadline, self.tls.read(&mut buffer)).await {
                Ok(Ok(read)) => read,
                // A closed or reset stream is what a client sees when the
                // server ends the connection; both mean "closed" here.
                Ok(Err(_)) => return Message::Closed,
                Err(_) => panic!("timed out waiting for a server message"),
            };
            if read == 0 {
                return Message::Closed;
            }
            self.decoder.push(&buffer[..read]).unwrap();
        }
    }

    fn register_params() -> RegisterParams {
        RegisterParams {
            join_secret: None,
            name: None,
            hostname: "test-host".to_owned(),
            os: "linux".to_owned(),
            arch: "x86_64".to_owned(),
            version: "0.1.0".to_owned(),
            ephemeral: None,
            protocol: latchet_proto::naming::PROTOCOL_VERSION,
            lock: None,
        }
    }

    #[cfg(feature = "lab-counters")]
    async fn register(&mut self) {
        let params = serde_json::to_value(Self::register_params()).unwrap();
        self.send(1, Method::Register, params).await;
        match self.next().await {
            Message::Response(Response::Ok { id, .. }) => assert_eq!(id, 1),
            other => panic!("register failed: {}", describe(other)),
        }
    }
}

fn describe(message: Message) -> String {
    match message {
        Message::Response(response) => format!("{response:?}"),
        Message::Event(event) => format!("{event:?}"),
        Message::Closed => "closed".to_owned(),
    }
}

fn ping_params() -> serde_json::Value {
    serde_json::json!({})
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_newer_generation_reaches_an_idle_watched_connection() {
    // Regression for the latcheted-map bug: the session used to skip the push
    // when the cached snapshot version was not newer, which also skipped
    // taking the snapshot, so no retry was armed and a node that joined after
    // the map was built was never pushed to a connection that was idle.
    let directory = std::env::temp_dir().join(format!(
        "latchet-control-stale-map-{}-{}",
        std::process::id(),
        crate::state::unix_now()
    ));
    let _ = std::fs::remove_dir_all(&directory);
    let options = crate::state::InitOptions::new(
        directory.clone(),
        "127.0.0.1:7300".to_owned(),
        "127.0.0.1".to_owned(),
    );
    let report = crate::state::Server::init(&options).expect("init");
    let server = crate::state::Server::open(&directory).expect("open");
    let persistence = server.start_persistence();
    let draft = serde_json::json!({
        "rules": [{"src": ["*"], "dst": ["*"], "ports": ["*"]}],
        "tests": [],
        "endpoints": [],
    })
    .to_string();
    let proposal = server.propose(draft.as_bytes()).expect("propose");
    server
        .apply_proposal(
            proposal.id,
            &proposal.policy_sha256,
            crate::state::unix_now(),
            0,
        )
        .expect("apply");
    let secret = JoinToken::parse(&report.token)
        .expect("token")
        .secret()
        .clone();

    let key = crate::keys::ServerKey::generate().expect("server key");
    let server_key = *key.node_id().as_bytes();
    let keys = Arc::new(crate::keys::ServerKeys::single(key));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("local address");
    let (shutdown, shutdown_rx) = watch::channel(false);
    let control = Arc::new(ControlServer::new(
        move || keys.identity(crate::state::unix_now()),
        Arc::clone(&server),
        Config::default(),
    ));
    let task = tokio::spawn(async move {
        let _ = control.serve(listener, shutdown_rx).await;
    });

    let mut client = Client::connect(address, server_key).await;
    let mut params = Client::register_params();
    params.join_secret = Some(secret.clone());
    client
        .send(1, Method::Register, serde_json::to_value(&params).unwrap())
        .await;
    assert!(matches!(
        client.next().await,
        Message::Response(Response::Ok { .. })
    ));
    client.send(2, Method::WatchNetmap, ping_params()).await;
    assert!(matches!(
        client.next().await,
        Message::Response(Response::Ok { .. })
    ));
    let first_version = match client.next().await {
        Message::Event(PushEvent::Netmap(map)) => map.version,
        other => panic!("expected the first map, got {}", describe(other)),
    };

    // A second node joins while the connection is idle. That bumps the map
    // generation but leaves the cached snapshot as it is; the connection must
    // still end up with a map that contains the node.
    let mut second = Client::register_params();
    second.join_secret = Some(secret);
    server
        .register(
            [2u8; 32],
            second,
            "127.0.0.1:1000".parse().expect("address"),
        )
        .expect("second node registers");
    let second_id = NodeId::from_bytes([2u8; 32]);

    let mut seen = None;
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while tokio::time::Instant::now() < deadline {
        let _ = server.reap();
        match tokio::time::timeout(Duration::from_millis(300), client.next()).await {
            Ok(Message::Event(PushEvent::Netmap(map)))
                if map.version > first_version && map.peers.iter().any(|p| p.key == second_id) =>
            {
                seen = Some(map.version);
                break;
            }
            // The connection holds the first map, so the change may arrive as
            // the delta that adds the node.
            Ok(Message::Event(PushEvent::Delta(delta)))
                if delta.version > first_version
                    && delta.upsert.iter().any(|p| p.key == second_id) =>
            {
                seen = Some(delta.version);
                break;
            }
            _ => {}
        }
    }
    assert!(
        seen.is_some(),
        "an idle watched connection must receive the map with the new node"
    );
    server.stop_registrations();
    persistence.abort();
    let _ = shutdown.send(true);
    task.abort();
    let _ = std::fs::remove_dir_all(&directory);
}

#[cfg(feature = "lab-counters")]
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn lab_counters_measure_handshakes_registrations_reconnects_and_pushes() {
    let directory =
        std::env::temp_dir().join(format!("latchet-control-lab-{}", std::process::id()));
    let options = crate::state::InitOptions::new(
        directory.clone(),
        "127.0.0.1:7300".to_owned(),
        "127.0.0.1".to_owned(),
    );
    let report = crate::state::Server::init(&options).expect("init");
    let server = crate::state::Server::open(&directory).expect("open");
    let persistence = server.start_persistence();
    let token = JoinToken::parse(&report.token).expect("token");
    let key = crate::keys::ServerKey::generate().expect("server key");
    let server_key = *key.node_id().as_bytes();
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("local address");
    let (shutdown, shutdown_rx) = watch::channel(false);
    let keys = crate::keys::ServerKeys::single(key);
    let control = Arc::new(ControlServer::new(
        move || keys.identity(crate::state::unix_now()),
        Arc::clone(&server),
        Config::default(),
    ));
    let task = tokio::spawn(async move { control.serve(listener, shutdown_rx).await });

    let seed = [21u8; 32];
    let mut first =
        Client::connect_with(address, server_key, Identity::from_seed(&seed).unwrap()).await;
    let mut params = Client::register_params();
    params.join_secret = Some(token.secret().clone());
    first
        .send(1, Method::Register, serde_json::to_value(&params).unwrap())
        .await;
    assert!(matches!(
        first.next().await,
        Message::Response(Response::Ok { .. })
    ));
    first.send(2, Method::WatchNetmap, ping_params()).await;
    assert!(matches!(
        first.next().await,
        Message::Response(Response::Ok { .. })
    ));
    assert!(matches!(
        first.next().await,
        Message::Event(PushEvent::Netmap(_))
    ));
    // The ping confirms the push finished flushing before stats are read.
    first.send(3, Method::Ping, ping_params()).await;
    assert!(matches!(
        first.next().await,
        Message::Response(Response::Ok { id: 3, .. })
    ));
    drop(first);

    let mut reconnect =
        Client::connect_with(address, server_key, Identity::from_seed(&seed).unwrap()).await;
    reconnect.register().await;
    let stats = server.stats_summary();
    let counters = &stats["lab_counters"];
    assert_eq!(counters["tls_handshakes"], 2);
    assert_eq!(counters["registrations"], 1);
    assert_eq!(counters["reconnects"], 1);
    assert_eq!(counters["pushes_written"], 1);
    assert!(counters["push_bytes_written"].as_u64().unwrap() > 0);

    drop(reconnect);
    server.stop_registrations();
    persistence.abort();
    shutdown.send(true).unwrap();
    task.await.unwrap().unwrap();
    std::fs::remove_dir_all(directory).unwrap();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_single_port_listener_bounds_one_source_before_tls() {
    let directory =
        std::env::temp_dir().join(format!("latchet-single-port-share-{}", std::process::id()));
    let options = crate::state::InitOptions::new(
        directory.clone(),
        "127.0.0.1:7300".to_owned(),
        "127.0.0.1".to_owned(),
    );
    crate::state::Server::init(&options).expect("init");
    let server = crate::state::Server::open(&directory).expect("open");
    let keys = crate::keys::ServerKeys::single(crate::keys::ServerKey::generate().expect("key"));
    let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
    let address = listener.local_addr().expect("local address");
    let (shutdown, shutdown_rx) = watch::channel(false);
    let control = Arc::new(ControlServer::new(
        move || keys.identity(crate::state::unix_now()),
        server,
        Config {
            max_unregistered: 64,
            ..Config::default()
        },
    ));
    let task = tokio::spawn(crate::single_port::serve(
        listener,
        control,
        None,
        shutdown_rx,
    ));

    // None of these sends a client hello.
    let mut held = Vec::new();
    for _ in 0..32 {
        held.push(TcpStream::connect(address).await.expect("connect"));
    }
    let mut extra = TcpStream::connect(address).await.expect("connect");
    let mut buffer = [0u8; 1];
    let answer = tokio::time::timeout(Duration::from_secs(2), extra.read(&mut buffer)).await;
    assert!(
        matches!(answer, Ok(Ok(0) | Err(_))),
        "the source exceeded its share: {answer:?}"
    );

    let _ = shutdown.send(true);
    task.abort();
    let _ = std::fs::remove_dir_all(&directory);
}
