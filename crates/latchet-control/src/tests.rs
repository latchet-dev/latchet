// SPDX-License-Identifier: Apache-2.0
// Copyright 2026 Latchet contributors

//! Control channel tests: real TLS, real framing, an in-memory handler.

use std::collections::{HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use latchet_core::tls::{client_config_control, Identity, NodeKey, SERVER_NAME};
use latchet_proto::control::{
    encode_frame, AccessRequestRecord, AccessRequestStatus, AccessRequestUpdate, EmptyResult,
    FrameDecoder, ListAccessRequestsResult, Method, MintChildKeyParams, MintChildKeyResult,
    PushEvent, RegisterParams, RegisterResult, ReportEventsParams, Request, RequestAccessParams,
    RequestAccessResult, Response, SetEndpointsParams, SetServicesParams,
};
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::{NetworkId, NodeId, NodeName, Tag};
use latchet_proto::netmap::{Netmap, Network, RelayTicket, SelfNode};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio::sync::watch;
use tokio_rustls::client::TlsStream;
use tokio_rustls::TlsConnector;

use super::{Config, ControlServer, Handler, NetmapKind, NetmapPush, NetmapRequest};

const SUFFIX: &str = "latchet.internal";

#[derive(Default)]
struct TestState {
    registered: HashSet<NodeKey>,
    logouts: Vec<NodeKey>,
    /// Every node that reached the handler's register.
    registrations: Vec<NodeKey>,
    /// For every push request the handler received.
    netmap_requests: Vec<NetmapRequest>,
    /// For every ended connection, whether its registration had been counted.
    disconnects: Vec<(NodeKey, bool)>,
    /// Every change in the number of connections waiting for their first
    /// register, as the deltas the handler was told about.
    pending_registration_changes: Vec<i32>,
}

#[derive(Clone, Default)]
struct TestHandler {
    state: Arc<Mutex<TestState>>,
    version: Arc<Mutex<u64>>,
    notifications: Arc<Mutex<HashMap<NetworkId, watch::Sender<u64>>>>,
    other_network: Arc<Mutex<HashSet<NodeKey>>>,
    removed: Arc<Mutex<HashMap<NodeKey, ErrorCode>>>,
    netmap_calls: Arc<Mutex<HashMap<NetworkId, usize>>>,
    wakeups: Arc<AtomicUsize>,
    /// Pings the session reported through `on_ping`.
    pings: Arc<AtomicUsize>,
    /// Makes netmap_for report that the map does not fit a control frame.
    map_error: Arc<Mutex<bool>>,
    /// Splits every push into this many part frames (1 keeps one frame).
    parts: Arc<Mutex<u32>>,
    stale_once: Arc<Mutex<bool>>,
    /// How many of the next maps fail to build.
    failing_builds: Arc<Mutex<u32>>,
    map_build_gate: Arc<Mutex<Option<Arc<tokio::sync::Semaphore>>>>,
    /// Keys the handler still reports as current but whose next register it
    /// refuses, as when a lock grant lapsed between the two checks.
    refuse_register: Arc<Mutex<HashSet<NodeKey>>>,
    /// Calls of `is_current_node`, which on a real server are store lookups.
    current_checks: Arc<AtomicUsize>,
    /// Calls of `register`, refused ones included.
    register_calls: Arc<AtomicUsize>,
    /// When set, `is_current_node` waits here before answering, so a test can
    /// hold a whole burst of concurrent lookups in flight at once.
    current_node_gate: Arc<Mutex<Option<Arc<tokio::sync::Notify>>>>,
    /// When true, `request_access` and `list_access_requests` behave as a new server.
    /// When false (default), they return `unknown_method` like a 0.2.x server.
    access_requests_enabled: Arc<Mutex<bool>>,
    /// Per-node push senders for `access_request_update` events.
    access_update_senders:
        Arc<Mutex<HashMap<NodeKey, tokio::sync::mpsc::Sender<AccessRequestUpdate>>>>,
    /// When true, `accept_shared_peers` is known, as in the hosted service.
    sharing_enabled: Arc<Mutex<bool>>,
    /// Every call of `set_shared_peers`.
    shared_calls: Arc<Mutex<Vec<(NodeKey, bool)>>>,
    /// Makes the next `set_shared_peers` fail, as a busy store would.
    shared_fails_once: Arc<Mutex<bool>>,
    /// Nodes with versions of their own.
    leads: Arc<Mutex<HashMap<NodeKey, watch::Sender<u64>>>>,
}

impl TestHandler {
    fn bump(&self) {
        let mut version = self.version.lock().unwrap();
        *version += 1;
        if let Some(notify) = self.notifications.lock().unwrap().get(&network_a()) {
            notify.send_replace(*version);
        }
    }

    fn network_for(&self, key: NodeKey) -> NetworkId {
        if self.other_network.lock().unwrap().contains(&key) {
            network_b()
        } else {
            network_a()
        }
    }
}

impl Handler for TestHandler {
    fn on_ping(&self, _key: NodeKey) {
        self.pings.fetch_add(1, Ordering::Relaxed);
    }

    async fn request_access(
        &self,
        _key: NodeKey,
        params: RequestAccessParams,
    ) -> Result<RequestAccessResult, ErrorObject> {
        if !*self.access_requests_enabled.lock().unwrap() {
            return Err(ErrorObject::from_code(ErrorCode::UnknownMethod));
        }
        params.validate()?;
        Ok(RequestAccessResult {
            id: "ar_test_1".into(),
            status: AccessRequestStatus::Pending,
            deduplicated: false,
            created_at: 1000,
            expires_at: 2000,
        })
    }

    async fn list_access_requests(
        &self,
        _key: NodeKey,
    ) -> Result<ListAccessRequestsResult, ErrorObject> {
        if !*self.access_requests_enabled.lock().unwrap() {
            return Err(ErrorObject::from_code(ErrorCode::UnknownMethod));
        }
        Ok(ListAccessRequestsResult {
            requests: vec![AccessRequestRecord {
                id: "ar_test_1".into(),
                target: "db".into(),
                proto: latchet_proto::policy::Proto::Tcp,
                port: 5432,
                reason: "run check".into(),
                status: AccessRequestStatus::Pending,
                note: None,
                created_at: 1000,
                expires_at: 2000,
                decided_at: None,
            }],
        })
    }

    fn subscribe_access_requests(
        &self,
        _network: &NetworkId,
        key: NodeKey,
    ) -> Option<tokio::sync::mpsc::Receiver<AccessRequestUpdate>> {
        if !*self.access_requests_enabled.lock().unwrap() {
            return None;
        }
        let (tx, rx) = tokio::sync::mpsc::channel(8);
        self.access_update_senders.lock().unwrap().insert(key, tx);
        Some(rx)
    }

    async fn set_shared_peers(&self, key: NodeKey, accepts: bool) -> Result<(), ErrorObject> {
        self.shared_calls.lock().unwrap().push((key, accepts));
        if std::mem::take(&mut *self.shared_fails_once.lock().unwrap()) {
            return Err(ErrorObject::from_code(ErrorCode::Internal));
        }
        if *self.sharing_enabled.lock().unwrap() {
            Ok(())
        } else {
            Err(ErrorObject::from_code(ErrorCode::UnknownMethod))
        }
    }

    fn subscribe_node(&self, _network: &NetworkId, key: NodeKey) -> Option<watch::Receiver<u64>> {
        self.leads
            .lock()
            .unwrap()
            .get(&key)
            .map(watch::Sender::subscribe)
    }

    async fn is_current_node(&self, key: NodeKey) -> bool {
        self.current_checks.fetch_add(1, Ordering::Relaxed);
        let gate = self.current_node_gate.lock().unwrap().clone();
        if let Some(gate) = gate {
            gate.notified().await;
        }
        self.state.lock().unwrap().registered.contains(&key)
            && !self.removed.lock().unwrap().contains_key(&key)
    }

    async fn register(
        &self,
        key: NodeKey,
        params: RegisterParams,
        _peer: SocketAddr,
    ) -> Result<RegisterResult, ErrorObject> {
        self.register_calls.fetch_add(1, Ordering::Relaxed);
        params.validate()?;
        if let Some(code) = self.removed.lock().unwrap().get(&key) {
            return Err(ErrorObject::from_code(*code));
        }
        if self.refuse_register.lock().unwrap().contains(&key) {
            return Err(ErrorObject::from_code(ErrorCode::Unauthorized));
        }
        {
            let mut state = self.state.lock().unwrap();
            state.registered.insert(key);
            state.registrations.push(key);
        }
        let network = self.network_for(key);
        if network == network_a() {
            self.bump();
        }
        Ok(RegisterResult {
            name: NodeName::parse("node-a").unwrap(),
            tags: vec![],
            network: latchet_proto::netmap::Network {
                id: network,
                suffix: SUFFIX.to_owned(),
            },
            expires_at: None,
            notice: None,
            control_endpoints: None,
            network_name: None,
            latest_version: None,
        })
    }

    async fn set_endpoints(
        &self,
        _key: NodeKey,
        _params: SetEndpointsParams,
    ) -> Result<(), ErrorObject> {
        Ok(())
    }

    async fn set_services(
        &self,
        _key: NodeKey,
        _params: SetServicesParams,
    ) -> Result<(), ErrorObject> {
        Ok(())
    }

    async fn report_events(
        &self,
        _key: NodeKey,
        _params: ReportEventsParams,
    ) -> Result<(), ErrorObject> {
        Ok(())
    }

    async fn logout(&self, key: NodeKey) -> Result<(), ErrorObject> {
        self.state.lock().unwrap().logouts.push(key);
        Ok(())
    }

    async fn mint_child_key(
        &self,
        _key: NodeKey,
        _params: MintChildKeyParams,
    ) -> Result<MintChildKeyResult, ErrorObject> {
        Err(ErrorObject::from_code(ErrorCode::DelegationDenied))
    }

    fn subscribe(&self, network: &NetworkId) -> watch::Receiver<u64> {
        self.notifications.lock().unwrap()[network].subscribe()
    }

    async fn netmap_for(
        &self,
        network: &NetworkId,
        key: NodeKey,
        request: NetmapRequest,
    ) -> Result<Option<NetmapPush>, ErrorObject> {
        *self
            .netmap_calls
            .lock()
            .unwrap()
            .entry(*network)
            .or_default() += 1;
        if let Some(code) = self.removed.lock().unwrap().get(&key) {
            return Err(ErrorObject::from_code(*code));
        }
        if !self.notifications.lock().unwrap().contains_key(network) {
            return Err(ErrorObject::new(
                ErrorCode::NodeRemoved,
                "The network was deleted.",
            ));
        }
        if !self.state.lock().unwrap().registered.contains(&key) {
            return Err(ErrorObject::from_code(ErrorCode::Unauthorized));
        }
        self.state
            .lock()
            .unwrap()
            .netmap_requests
            .push(request.clone());
        if *self.map_error.lock().unwrap() {
            return Err(ErrorObject::new(
                ErrorCode::NetmapTooLarge,
                "The network map for this node is larger than the control frame limit.",
            )
            .with_hint("Reduce the number of nodes, services or ingress entries."));
        }
        {
            let mut failing = self.failing_builds.lock().unwrap();
            if *failing > 0 {
                *failing -= 1;
                return Err(ErrorObject::from_code(ErrorCode::Internal));
            }
        }
        let gate = self.map_build_gate.lock().unwrap().clone();
        if let Some(gate) = gate {
            gate.acquire().await.unwrap().forget();
        }
        let version = if *network == network_a() {
            *self.version.lock().unwrap()
        } else {
            1
        };
        let lead = self
            .leads
            .lock()
            .unwrap()
            .get(&key)
            .map_or(0, |lead| *lead.borrow());
        let version = version + lead;
        let mut map = make_netmap_in(version, key, *network);
        if std::mem::take(&mut *self.stale_once.lock().unwrap()) {
            map.version -= 1;
        }
        let version = map.version;
        if !request.first_map && !request.force_full && version <= request.last_version {
            return Ok(None);
        }
        let payload = PushEvent::Netmap(Box::new(map))
            .encode()
            .expect("encode the netmap event");
        let count = *self.parts.lock().unwrap();
        if count > 1 {
            let chunk = payload.len().div_ceil(count as usize).max(1);
            let slices: Vec<&[u8]> = payload.chunks(chunk).collect();
            let total = slices.len() as u8;
            let frames = slices
                .iter()
                .enumerate()
                .map(|(index, bytes)| {
                    let part =
                        latchet_proto::netmap::NetmapPart::new(version, index as u8, total, bytes);
                    let event = PushEvent::Part(Box::new(part))
                        .encode()
                        .expect("encode a part");
                    encode_frame(&event).expect("frame a part")
                })
                .collect();
            return Ok(Some(NetmapPush {
                version,
                kind: NetmapKind::Full,
                frames,
                bytes: payload.len(),
            }));
        }
        Ok(Some(NetmapPush {
            version,
            kind: NetmapKind::Full,
            frames: vec![encode_frame(&payload).expect("frame the netmap event")],
            bytes: payload.len(),
        }))
    }

    async fn disconnected(&self, key: NodeKey, counted: bool) {
        self.state.lock().unwrap().disconnects.push((key, counted));
    }

    fn netmap_build_estimate(&self) -> Duration {
        self.wakeups.fetch_add(1, Ordering::Relaxed);
        Duration::from_millis(20)
    }

    fn pending_registration(&self, delta: i32) {
        self.state
            .lock()
            .unwrap()
            .pending_registration_changes
            .push(delta);
    }
}

fn network_a() -> NetworkId {
    NetworkId::from_slice(&[7; 16]).unwrap()
}

fn network_b() -> NetworkId {
    NetworkId::from_slice(&[8; 16]).unwrap()
}

fn make_netmap(version: u64, key: NodeKey) -> Netmap {
    make_netmap_in(version, key, network_a())
}

fn make_netmap_in(version: u64, key: NodeKey, network: NetworkId) -> Netmap {
    Netmap {
        version,
        network: Network {
            id: network,
            suffix: SUFFIX.to_owned(),
        },
        self_node: SelfNode {
            key: NodeId::from_slice(&key).unwrap(),
            name: NodeName::parse("node-a").unwrap(),
            tags: vec![Tag::parse("svc").unwrap()],
            expires_at: None,
            routes_out: None,
            routes_in: None,
            ip6: latchet_proto::names::node_ip6(&network, &NodeId::from_slice(&key).unwrap()),
        },
        peers: vec![],
        relays: vec![],
        relay_ticket: {
            let payload = latchet_proto::netmap::RelayTicketPayload::new(
                NodeId::from_slice(&key).unwrap(),
                network,
                1_760_003_600,
            );
            let bytes = serde_json::to_vec(&payload).unwrap();
            RelayTicket::from_raw(&bytes, &[0u8; 64])
        },
        endpoints: vec![],
        server_time: 1_760_000_000,
        server_key_next: None,
        lock_policy: None,
        names: None,
        multihop_offers: None,
    }
}

struct TestServer {
    control: Arc<ControlServer<TestHandler>>,
    addr: SocketAddr,
    handler: TestHandler,
    version: watch::Sender<u64>,
    shutdown: watch::Sender<bool>,
    server_key: NodeKey,
    task: tokio::task::JoinHandle<()>,
}

impl TestServer {
    async fn start(config: Config) -> Self {
        let identity = Arc::new(Identity::generate().unwrap());
        let server_key = identity.node_key();
        let version = watch::channel(0u64).0;
        let handler = TestHandler {
            notifications: Arc::new(Mutex::new(HashMap::from([
                (network_a(), version.clone()),
                (network_b(), watch::channel(1).0),
            ]))),
            ..TestHandler::default()
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (shutdown, shutdown_rx) = watch::channel(false);
        let server = Arc::new(ControlServer::new(
            move || Arc::clone(&identity),
            Arc::new(handler.clone()),
            config,
        ));
        let control = Arc::clone(&server);
        let task = tokio::spawn(async move {
            let _ = server.serve(listener, shutdown_rx).await;
        });
        Self {
            control,
            addr,
            handler,
            version,
            shutdown,
            server_key,
            task,
        }
    }

    /// Starts a server whose handler reports every map as too large.
    async fn start_map_error() -> Self {
        let identity = Arc::new(Identity::generate().unwrap());
        let server_key = identity.node_key();
        let version = watch::channel(0u64).0;
        let handler = TestHandler {
            notifications: Arc::new(Mutex::new(HashMap::from([
                (network_a(), version.clone()),
                (network_b(), watch::channel(1).0),
            ]))),
            map_error: Arc::new(Mutex::new(true)),
            ..TestHandler::default()
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (shutdown, shutdown_rx) = watch::channel(false);
        let server = Arc::new(ControlServer::new(
            move || Arc::clone(&identity),
            Arc::new(handler.clone()),
            Config::default(),
        ));
        let control = Arc::clone(&server);
        let task = tokio::spawn(async move {
            let _ = server.serve(listener, shutdown_rx).await;
        });
        Self {
            control,
            addr,
            handler,
            version,
            shutdown,
            server_key,
            task,
        }
    }

    /// Starts a server whose handler splits every push into `count` part frames.
    async fn start_parts(count: u32) -> Self {
        let identity = Arc::new(Identity::generate().unwrap());
        let server_key = identity.node_key();
        let version = watch::channel(0u64).0;
        let handler = TestHandler {
            notifications: Arc::new(Mutex::new(HashMap::from([
                (network_a(), version.clone()),
                (network_b(), watch::channel(1).0),
            ]))),
            parts: Arc::new(Mutex::new(count)),
            ..TestHandler::default()
        };
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let (shutdown, shutdown_rx) = watch::channel(false);
        let server = Arc::new(ControlServer::new(
            move || Arc::clone(&identity),
            Arc::new(handler.clone()),
            Config::default(),
        ));
        let control = Arc::clone(&server);
        let task = tokio::spawn(async move {
            let _ = server.serve(listener, shutdown_rx).await;
        });
        Self {
            control,
            addr,
            handler,
            version,
            shutdown,
            server_key,
            task,
        }
    }

    async fn connect(&self) -> Client {
        Client::connect(self.addr, self.server_key).await
    }

    /// Connects with the control ALPN, or without any ALPN.
    async fn connect_version(&self, alpn: bool) -> Client {
        Client::connect_version(
            self.addr,
            self.server_key,
            Identity::generate().unwrap(),
            alpn,
        )
        .await
    }
}

impl Drop for TestServer {
    fn drop(&mut self) {
        let _ = self.shutdown.send(true);
        self.task.abort();
    }
}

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

    /// Connects with a caller supplied identity, so a test can hold two
    /// connections that present the same node key.
    async fn connect_with(addr: SocketAddr, server_key: NodeKey, identity: Identity) -> Self {
        Self::connect_version(addr, server_key, identity, true).await
    }

    /// Connects with the control-channel ALPN, or with no ALPN at all to
    /// check that the server refuses such a client.
    async fn connect_version(
        addr: SocketAddr,
        server_key: NodeKey,
        identity: Identity,
        alpn: bool,
    ) -> Self {
        let mut config = client_config_control(&identity, server_key).unwrap();
        if !alpn {
            config.alpn_protocols.clear();
        }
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

    async fn send_json(&mut self, value: &serde_json::Value) {
        let payload = serde_json::to_vec(value).unwrap();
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

    async fn watch(&mut self) -> u64 {
        self.send(2, Method::WatchNetmap, ping_params()).await;
        assert!(matches!(
            self.next().await,
            Message::Response(Response::Ok { id: 2, .. })
        ));
        self.next_map().await
    }

    async fn next_map(&mut self) -> u64 {
        match self.next().await {
            Message::Event(PushEvent::Netmap(map)) => map.version,
            other => panic!("expected a map, got {}", describe(other)),
        }
    }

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

#[tokio::test]
async fn a_client_without_the_control_alpn_is_closed_before_register() {
    let server = TestServer::start(Config::default()).await;
    let mut client = server.connect_version(false).await;
    let params = serde_json::to_value(Client::register_params()).unwrap();
    client.send(1, Method::Register, params).await;
    assert!(matches!(client.next().await, Message::Closed));
    assert!(server
        .handler
        .state
        .lock()
        .unwrap()
        .registrations
        .is_empty());
}

#[tokio::test]
async fn a_register_of_another_protocol_version_says_which_side_to_upgrade() {
    let server = TestServer::start(Config::default()).await;
    let mut client = server.connect().await;
    // A newer node sends its own protocol number and a member this version
    // does not know; it still learns which side to upgrade.
    let mut params = serde_json::to_value(Client::register_params()).unwrap();
    params["protocol"] = 3.into();
    params["version"] = "0.9.0".into();
    params["new_member"] = true.into();
    client.send(1, Method::Register, params).await;
    match client.next().await {
        Message::Response(Response::Err { id, error }) => {
            assert_eq!(id, 1);
            assert_eq!(error.code, ErrorCode::VersionUnsupported);
            assert!(
                error
                    .hint
                    .starts_with("The control plane needs Latchet 0.9.0 to work with this node. "),
                "{}",
                error.hint
            );
        }
        other => panic!("expected version_unsupported, got {}", describe(other)),
    }
    assert!(matches!(client.next().await, Message::Closed));
    assert!(server
        .handler
        .state
        .lock()
        .unwrap()
        .registrations
        .is_empty());
}

#[tokio::test]
async fn a_network_change_wakes_only_its_own_sessions() {
    let server = TestServer::start(Config::default()).await;
    let mut a = [server.connect().await, server.connect().await];
    let mut b = Vec::new();
    for _ in 0..2 {
        let identity = Identity::generate().unwrap();
        server
            .handler
            .other_network
            .lock()
            .unwrap()
            .insert(identity.node_key());
        b.push(Client::connect_with(server.addr, server.server_key, identity).await);
    }
    for client in a.iter_mut().chain(&mut b) {
        client.register().await;
    }
    for client in a.iter_mut().chain(&mut b) {
        client.watch().await;
    }
    let before = server.handler.netmap_calls.lock().unwrap().clone();
    let wakeups = server.handler.wakeups.load(Ordering::Relaxed);
    server.handler.bump();
    let version = *server.version.borrow();
    for client in &mut a {
        assert_eq!(client.next_map().await, version);
    }
    for client in &mut b {
        // Wait through the push coalescing window. A spurious wake that does
        // not produce a map still shows up in the handler counters.
        assert!(
            tokio::time::timeout(Duration::from_millis(100), client.next())
                .await
                .is_err()
        );
    }
    let after = server.handler.netmap_calls.lock().unwrap();
    assert_eq!(after[&network_a()], before[&network_a()] + 2);
    assert_eq!(after[&network_b()], before[&network_b()]);
    assert_eq!(server.handler.wakeups.load(Ordering::Relaxed), wakeups + 2);
}

#[tokio::test]
async fn removed_and_expired_sessions_close_after_one_wake() {
    let server = TestServer::start(Config::default()).await;
    let mut victims = Vec::new();
    for code in [ErrorCode::NodeRemoved, ErrorCode::NodeExpired] {
        let identity = Identity::generate().unwrap();
        let key = identity.node_key();
        victims.push((
            Client::connect_with(server.addr, server.server_key, identity).await,
            key,
            code,
        ));
    }
    let mut survivor = server.connect().await;
    for (client, ..) in &mut victims {
        client.register().await;
    }
    survivor.register().await;
    for (client, ..) in &mut victims {
        client.watch().await;
    }
    survivor.watch().await;
    for (_, key, code) in &victims {
        server.handler.removed.lock().unwrap().insert(*key, *code);
    }
    server.handler.bump();
    for (client, _, code) in &mut victims {
        assert!(
            matches!(client.next().await, Message::Event(PushEvent::MapError { error }) if error.code == *code)
        );
        assert!(matches!(client.next().await, Message::Closed));
    }
    assert_eq!(survivor.next_map().await, *server.version.borrow());
    survivor.send(3, Method::Ping, ping_params()).await;
    assert!(matches!(
        survivor.next().await,
        Message::Response(Response::Ok { id: 3, .. })
    ));
}

#[tokio::test]
async fn closed_network_watch_checks_removal_once_without_a_version_change() {
    let server = TestServer::start(Config::default()).await;
    let identity = Identity::generate().unwrap();
    server
        .handler
        .other_network
        .lock()
        .unwrap()
        .insert(identity.node_key());
    let mut client = Client::connect_version(server.addr, server.server_key, identity, true).await;
    client.register().await;
    client.watch().await;
    server
        .handler
        .notifications
        .lock()
        .unwrap()
        .remove(&network_b());
    assert!(
        matches!(client.next().await, Message::Event(PushEvent::MapError { error }) if error.code == ErrorCode::NodeRemoved && error.message.contains("network was deleted"))
    );
    assert!(matches!(client.next().await, Message::Closed));
    assert_eq!(server.handler.netmap_calls.lock().unwrap()[&network_b()], 2);
}

#[tokio::test]
async fn register_then_ping() {
    let server = TestServer::start(Config::default()).await;
    let mut client = server.connect().await;
    client.register().await;
    client.send(2, Method::Ping, ping_params()).await;
    match client.next().await {
        Message::Response(Response::Ok { id, .. }) => assert_eq!(id, 2),
        other => panic!("expected ok ping, got {}", describe(other)),
    }
}

#[tokio::test]
async fn ping_before_register_is_unauthorized_and_closes() {
    let server = TestServer::start(Config::default()).await;
    let mut client = server.connect().await;
    client.send(1, Method::Ping, ping_params()).await;
    match client.next().await {
        Message::Response(Response::Err { error, .. }) => {
            assert_eq!(error.code, ErrorCode::Unauthorized);
        }
        other => panic!("expected unauthorized, got {}", describe(other)),
    }
    assert!(matches!(client.next().await, Message::Closed));
}

#[tokio::test]
async fn answered_pings_reach_the_handler_and_refused_ones_do_not() {
    let server = TestServer::start(Config::default()).await;
    let mut early = server.connect().await;
    early.send(1, Method::Ping, ping_params()).await;
    assert!(matches!(
        early.next().await,
        Message::Response(Response::Err { .. })
    ));
    assert_eq!(server.handler.pings.load(Ordering::Relaxed), 0);

    let mut client = server.connect().await;
    client.register().await;
    let mut answered = 0;
    let mut limited = false;
    for id in 10..200 {
        client.send(id, Method::Ping, ping_params()).await;
        match client.next().await {
            Message::Response(Response::Ok { .. }) => answered += 1,
            Message::Response(Response::Err { error, .. }) => {
                assert_eq!(error.code, ErrorCode::RateLimited);
                limited = true;
                break;
            }
            other => panic!("expected a ping answer, got {}", describe(other)),
        }
    }
    assert!(limited, "the ping bucket should refuse a burst this long");
    assert!(answered >= 3);
    assert_eq!(server.handler.pings.load(Ordering::Relaxed), answered);
}

#[tokio::test]
async fn no_admin_capability_exists_on_the_control_channel() {
    let server = TestServer::start(Config::default()).await;
    let mut client = server.connect().await;
    client.register().await;
    for (id, method) in [
        (10, "policy_apply"),
        (11, "policy_propose"),
        (12, "key_create"),
        (13, "node_remove"),
        (14, "endpoint_create"),
    ] {
        client
            .send_json(&serde_json::json!({"id": id, "method": method, "params": {}}))
            .await;
        match client.next().await {
            Message::Response(Response::Err { error, .. }) => {
                assert_eq!(
                    error.code,
                    ErrorCode::UnknownMethod,
                    "{method} must not exist"
                );
            }
            other => panic!("{method} must not be callable, got {}", describe(other)),
        }
    }
    client.send(20, Method::Ping, ping_params()).await;
    assert!(matches!(
        client.next().await,
        Message::Response(Response::Ok { .. })
    ));
}

#[tokio::test]
async fn unknown_method_stays_open() {
    let server = TestServer::start(Config::default()).await;
    let mut client = server.connect().await;
    client.register().await;
    client
        .send_json(&serde_json::json!({"id": 7, "method": "bogus", "params": {}}))
        .await;
    match client.next().await {
        Message::Response(Response::Err { error, .. }) => {
            assert_eq!(error.code, ErrorCode::UnknownMethod);
        }
        other => panic!("expected unknown_method, got {}", describe(other)),
    }
    client.send(8, Method::Ping, ping_params()).await;
    assert!(matches!(
        client.next().await,
        Message::Response(Response::Ok { .. })
    ));
}

#[tokio::test]
async fn watch_netmap_pushes_immediately() {
    let server = TestServer::start(Config::default()).await;
    let mut client = server.connect().await;
    client.register().await;
    client.send(2, Method::WatchNetmap, ping_params()).await;
    assert!(matches!(
        client.next().await,
        Message::Response(Response::Ok { .. })
    ));
    match client.next().await {
        Message::Event(PushEvent::Netmap(map)) => {
            assert_eq!(map.self_node.name.as_str(), "node-a");
        }
        other => panic!("expected netmap, got {}", describe(other)),
    }
}

/// A node asks for standby routers before it watches; the request reaches the
/// map builder for every map of that connection, and only of that connection.
#[tokio::test]
async fn accept_route_standby_applies_to_the_maps_of_its_connection() {
    let server = TestServer::start(Config::default()).await;
    let mut client = server.connect().await;
    client.register().await;
    client
        .send(5, Method::AcceptRouteStandby, ping_params())
        .await;
    assert!(matches!(
        client.next().await,
        Message::Response(Response::Ok { id: 5, .. })
    ));
    client.watch().await;
    assert!(server
        .handler
        .state
        .lock()
        .unwrap()
        .netmap_requests
        .iter()
        .any(|request| request.route_standby));

    // Parameters are strict, like every other method's.
    client
        .send(6, Method::AcceptRouteStandby, serde_json::json!({"x": 1}))
        .await;
    assert!(matches!(
        client.next().await,
        Message::Response(Response::Err { id: 6, .. })
    ));

    drop(client);
    let mut other = server.connect().await;
    server.handler.state.lock().unwrap().netmap_requests.clear();
    other.register().await;
    other.watch().await;
    assert!(server
        .handler
        .state
        .lock()
        .unwrap()
        .netmap_requests
        .iter()
        .all(|request| !request.route_standby));
}

#[tokio::test]
async fn accept_shared_peers_is_unknown_to_a_server_without_sharing() {
    let server = TestServer::start(Config::default()).await;
    let mut client = server.connect().await;
    client.register().await;
    client
        .send(5, Method::AcceptSharedPeers, ping_params())
        .await;
    match client.next().await {
        Message::Response(Response::Err { id: 5, error }) => {
            assert_eq!(error.code, ErrorCode::UnknownMethod);
        }
        other => panic!("expected unknown_method, got {}", describe(other)),
    }
    // The node goes on as if it had not asked.
    client.watch().await;
    let state = server.handler.state.lock().unwrap();
    assert!(state
        .netmap_requests
        .iter()
        .all(|request| !request.shared_peers));
}

#[tokio::test]
async fn accept_shared_peers_applies_to_the_maps_of_its_connection() {
    let server = TestServer::start(Config::default()).await;
    *server.handler.sharing_enabled.lock().unwrap() = true;
    let mut old = server.connect().await;
    let mut new = server.connect().await;
    old.register().await;
    new.register().await;
    // A register alone says nothing about what the node understands.
    assert!(server.handler.shared_calls.lock().unwrap().is_empty());

    new.send(5, Method::AcceptSharedPeers, serde_json::json!({"x": 1}))
        .await;
    match new.next().await {
        Message::Response(Response::Err { id: 5, error }) => {
            assert_eq!(error.code, ErrorCode::InvalidParams);
        }
        other => panic!("expected invalid_params, got {}", describe(other)),
    }
    new.send(6, Method::AcceptSharedPeers, ping_params()).await;
    assert!(matches!(
        new.next().await,
        Message::Response(Response::Ok { id: 6, .. })
    ));
    new.watch().await;
    let requests = |server: &TestServer| {
        std::mem::take(&mut server.handler.state.lock().unwrap().netmap_requests)
    };
    assert!(requests(&server)
        .iter()
        .any(|request| request.first_map && request.shared_peers));

    old.watch().await;
    assert!(requests(&server)
        .iter()
        .any(|request| request.first_map && !request.shared_peers));

    // One call each: the declaration, and the watch of the node without it.
    let calls: Vec<bool> = server
        .handler
        .shared_calls
        .lock()
        .unwrap()
        .iter()
        .map(|(_, accepts)| *accepts)
        .collect();
    assert_eq!(calls, [true, false]);
    drop((old, new));
    tokio::time::sleep(Duration::from_millis(100)).await;
    assert_eq!(server.handler.shared_calls.lock().unwrap().len(), 2);
}

#[tokio::test]
async fn a_declaration_that_was_not_recorded_is_not_a_downgrade() {
    let server = TestServer::start(Config::default()).await;
    *server.handler.sharing_enabled.lock().unwrap() = true;
    *server.handler.shared_fails_once.lock().unwrap() = true;
    let mut client = server.connect().await;
    client.register().await;
    client
        .send(5, Method::AcceptSharedPeers, ping_params())
        .await;
    match client.next().await {
        Message::Response(Response::Err { id: 5, error }) => {
            assert_eq!(error.code, ErrorCode::Internal);
        }
        other => panic!("expected internal, got {}", describe(other)),
    }
    client.watch().await;
    let calls: Vec<bool> = server
        .handler
        .shared_calls
        .lock()
        .unwrap()
        .iter()
        .map(|(_, accepts)| *accepts)
        .collect();
    assert_eq!(calls, [true, true]);
    let state = server.handler.state.lock().unwrap();
    assert!(state
        .netmap_requests
        .iter()
        .any(|request| request.first_map && request.shared_peers));
}

#[tokio::test]
async fn a_raised_lead_is_not_held_back_by_a_change_of_the_network() {
    let server = TestServer::start(Config::default()).await;
    *server.handler.sharing_enabled.lock().unwrap() = true;
    // Enough connections for a long window between the maps of a network.
    for number in 0..600u32 {
        let mut key = [9u8; 32];
        key[..4].copy_from_slice(&number.to_be_bytes());
        server
            .control
            .connections
            .lock()
            .unwrap()
            .insert(key, Vec::new());
    }
    let identity = Identity::generate().unwrap();
    let lead = watch::channel(1u64).0;
    server
        .handler
        .leads
        .lock()
        .unwrap()
        .insert(identity.node_key(), lead.clone());
    let mut client = Client::connect_with(server.addr, server.server_key, identity).await;
    client.register().await;
    client
        .send(5, Method::AcceptSharedPeers, ping_params())
        .await;
    let _ = client.next().await;
    let first = client.watch().await;
    tokio::time::sleep(Duration::from_millis(300)).await;

    // Both are seen in one go; the wake of the network is handled first.
    let start = std::time::Instant::now();
    server.handler.bump();
    lead.send_replace(2);
    assert_eq!(client.next_map().await, first + 2);
    let waited = start.elapsed();
    assert!(waited < Duration::from_secs(1), "waited {waited:?}");
}

#[tokio::test]
async fn a_raised_lead_wakes_one_node_with_a_higher_version() {
    let server = TestServer::start(Config::default()).await;
    *server.handler.sharing_enabled.lock().unwrap() = true;
    let identity = Identity::generate().unwrap();
    let key = identity.node_key();
    let mut shared = Client::connect_with(server.addr, server.server_key, identity).await;
    let mut other = server.connect().await;
    shared.register().await;
    other.register().await;
    // The share begins after the node registered; it is found at the
    // declaration.
    let lead = watch::channel(3u64).0;
    server
        .handler
        .leads
        .lock()
        .unwrap()
        .insert(key, lead.clone());
    shared
        .send(5, Method::AcceptSharedPeers, ping_params())
        .await;
    assert!(matches!(
        shared.next().await,
        Message::Response(Response::Ok { id: 5, .. })
    ));
    let first = shared.watch().await;
    let network = other.watch().await;
    assert_eq!(first, network + 3);

    lead.send_replace(4);
    assert_eq!(shared.next_map().await, first + 1);
    assert!(
        tokio::time::timeout(Duration::from_millis(200), other.next())
            .await
            .is_err(),
        "the rest of the network was woken"
    );

    // A change of the network still reaches both, each in its own numbering.
    server.handler.bump();
    assert_eq!(shared.next_map().await, first + 2);
    assert_eq!(other.next_map().await, network + 1);

    // A lead that goes away does not take the versions back.
    server.handler.leads.lock().unwrap().clear();
    drop(lead);
    shared.send(6, Method::Ping, ping_params()).await;
    assert!(matches!(
        shared.next().await,
        Message::Response(Response::Ok { id: 6, .. })
    ));
}

#[tokio::test]
async fn ping_is_answered_while_the_first_map_is_still_building() {
    let server = TestServer::start(Config::default()).await;
    let gate = Arc::new(tokio::sync::Semaphore::new(0));
    *server.handler.map_build_gate.lock().unwrap() = Some(Arc::clone(&gate));
    let mut client = server.connect().await;
    client.register().await;
    client.send(2, Method::WatchNetmap, ping_params()).await;
    assert!(matches!(
        client.next().await,
        Message::Response(Response::Ok { id: 2, .. })
    ));
    client.send(3, Method::Ping, ping_params()).await;
    assert!(matches!(
        client.next().await,
        Message::Response(Response::Ok { id: 3, .. })
    ));
    gate.add_permits(1);
    assert!(matches!(
        client.next().await,
        Message::Event(PushEvent::Netmap(_))
    ));
}

#[tokio::test]
async fn a_map_that_does_not_fit_is_pushed_as_map_error() {
    let server = TestServer::start_map_error().await;
    let mut client = server.connect().await;
    client.register().await;
    client.send(2, Method::WatchNetmap, ping_params()).await;
    assert!(matches!(
        client.next().await,
        Message::Response(Response::Ok { .. })
    ));
    match client.next().await {
        Message::Event(PushEvent::MapError { error }) => {
            assert_eq!(error.code, ErrorCode::NetmapTooLarge);
            assert!(error.hint.contains("Reduce the number"));
        }
        other => panic!("expected map_error, got {}", describe(other)),
    }
    assert!(matches!(client.next().await, Message::Closed));
}

#[tokio::test]
async fn netmap_is_pushed_when_the_version_changes() {
    let server = TestServer::start(Config::default()).await;
    let mut client = server.connect().await;
    client.register().await;
    client.send(2, Method::WatchNetmap, ping_params()).await;
    assert!(matches!(
        client.next().await,
        Message::Response(Response::Ok { .. })
    ));
    assert!(matches!(
        client.next().await,
        Message::Event(PushEvent::Netmap(_))
    ));
    let before = *server.version.borrow();
    server.handler.bump();
    match client.next().await {
        Message::Event(PushEvent::Netmap(map)) => assert!(map.version > before),
        other => panic!("expected newer netmap, got {}", describe(other)),
    }
}

#[tokio::test]
async fn malformed_frame_length_closes_the_connection() {
    let server = TestServer::start(Config::default()).await;
    let mut client = server.connect().await;
    client.register().await;
    // A declared length of one byte is below the minimum frame size.
    client.tls.write_all(&1u32.to_be_bytes()).await.unwrap();
    client.tls.write_all(&[0x7b]).await.unwrap();
    client.tls.flush().await.unwrap();
    assert!(matches!(client.next().await, Message::Closed));
}

#[tokio::test]
async fn idle_connections_are_closed() {
    let config = Config {
        idle_timeout: Duration::from_millis(150),
        ..Config::default()
    };
    let server = TestServer::start(config).await;
    let mut client = server.connect().await;
    client.register().await;
    assert!(matches!(client.next().await, Message::Closed));
}

#[tokio::test]
async fn logout_is_answered_then_closes() {
    let server = TestServer::start(Config::default()).await;
    let mut client = server.connect().await;
    client.register().await;
    client.send(2, Method::Logout, ping_params()).await;
    assert!(matches!(
        client.next().await,
        Message::Response(Response::Ok { .. })
    ));
    assert!(matches!(client.next().await, Message::Closed));
    assert_eq!(server.handler.state.lock().unwrap().logouts.len(), 1);
}

#[tokio::test]
async fn pause_returns_unknown_method_for_default_handler_without_closing() {
    let server = TestServer::start(Config::default()).await;
    let mut client = server.connect().await;
    client.register().await;
    client.send(2, Method::Pause, ping_params()).await;
    match client.next().await {
        Message::Response(Response::Err { error, .. }) => {
            assert_eq!(error.code, ErrorCode::UnknownMethod);
        }
        other => panic!("expected unknown_method, got {}", describe(other)),
    }
    // Bad params on pause are still rejected strictly.
    client
        .send(3, Method::Pause, serde_json::json!({"extra": 1}))
        .await;
    match client.next().await {
        Message::Response(Response::Err { error, .. }) => {
            assert_eq!(error.code, ErrorCode::InvalidParams);
        }
        other => panic!("expected invalid_params, got {}", describe(other)),
    }
}

#[tokio::test]
async fn netmap_event_round_trips() {
    let key = [3u8; 32];
    let map = make_netmap(1, key);
    let event = PushEvent::Netmap(Box::new(map));
    let payload = event.encode().unwrap();
    match PushEvent::decode(&payload) {
        Ok(_) => {}
        Err(error) => panic!(
            "netmap event did not decode: {error:?} payload={}",
            String::from_utf8_lossy(&payload)
        ),
    }
}

#[tokio::test]
async fn report_events_is_rate_limited() {
    let server = TestServer::start(Config::default()).await;
    let mut client = server.connect().await;
    client.register().await;
    let params = serde_json::json!({"events": [{
        "peer": "0101010101010101010101010101010101010101010101010101010101010101",
        "proto": "tcp",
        "port": 8000,
        "result": "denied",
        "ts": 1_760_000_000u64
    }]});
    client.send(2, Method::ReportEvents, params.clone()).await;
    assert!(matches!(
        client.next().await,
        Message::Response(Response::Ok { .. })
    ));
    client.send(3, Method::ReportEvents, params).await;
    match client.next().await {
        Message::Response(Response::Err { error, .. }) => {
            assert_eq!(error.code, ErrorCode::RateLimited);
        }
        other => panic!("expected rate_limited, got {}", describe(other)),
    }
}

#[tokio::test]
async fn empty_result_round_trips() {
    let value = serde_json::to_value(EmptyResult {}).unwrap();
    assert!(value.is_object());
}

/// Waits until the pending-registration count the handler was told about
/// reaches `want`: the accept path and the test client are separate tasks.
async fn wait_for_pending(server: &TestServer, want: i64) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(3);
    loop {
        let current: i64 = server
            .handler
            .state
            .lock()
            .unwrap()
            .pending_registration_changes
            .iter()
            .map(|delta| i64::from(*delta))
            .sum();
        if current == want {
            return;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "the pending-registration count stayed at {current}, wanted {want}"
        );
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

#[tokio::test]
async fn a_connection_waiting_for_register_is_counted_until_it_registers() {
    let server = TestServer::start(Config::default()).await;
    let mut client = server.connect().await;
    wait_for_pending(&server, 1).await;
    client.register().await;
    wait_for_pending(&server, 0).await;
}

#[tokio::test]
async fn a_connection_that_never_registers_is_counted_until_it_closes() {
    let server = TestServer::start(Config::default()).await;
    let socket = TcpStream::connect(server.addr).await.unwrap();
    wait_for_pending(&server, 1).await;
    drop(socket);
    wait_for_pending(&server, 0).await;
}

#[tokio::test]
async fn connections_above_the_unregistered_limit_are_dropped() {
    let config = Config {
        max_unregistered: 1,
        ..Config::default()
    };
    let server = TestServer::start(config).await;
    // The first connection stays in its TLS handshake, so it holds the only
    // permit and the second one must be refused before it costs a handshake.
    let first = TcpStream::connect(server.addr).await.unwrap();
    tokio::time::sleep(Duration::from_millis(100)).await;
    let mut second = TcpStream::connect(server.addr).await.unwrap();
    let mut buffer = [0u8; 1];
    match tokio::time::timeout(Duration::from_secs(2), second.read(&mut buffer)).await {
        Ok(Ok(0)) | Ok(Err(_)) => {}
        Ok(Ok(_)) => panic!("the refused connection was served instead of closed"),
        Err(_) => panic!("the refused connection stayed open"),
    }
    drop(first);
}

#[tokio::test]
async fn registered_connections_do_not_use_up_the_unregistered_limit() {
    let config = Config {
        max_unregistered: 1,
        ..Config::default()
    };
    let server = TestServer::start(config).await;
    let mut first = Client::connect_with(
        server.addr,
        server.server_key,
        Identity::from_seed(&[31u8; 32]).unwrap(),
    )
    .await;
    first.register().await;
    // The first node stays connected and registered; its slot is free again,
    // so another node can still join.
    let mut second = Client::connect_with(
        server.addr,
        server.server_key,
        Identity::from_seed(&[32u8; 32]).unwrap(),
    )
    .await;
    second.register().await;
    first.send(2, Method::Ping, ping_params()).await;
    assert!(matches!(
        first.next().await,
        Message::Response(Response::Ok { id: 2, .. })
    ));
}

#[tokio::test]
async fn a_node_cannot_hold_more_connections_than_the_limit() {
    let config = Config {
        max_connections_per_node: 1,
        ..Config::default()
    };
    let server = TestServer::start(config).await;
    let seed = [21u8; 32];
    let mut first = Client::connect_with(
        server.addr,
        server.server_key,
        Identity::from_seed(&seed).unwrap(),
    )
    .await;
    first.register().await;
    // The same node key may not register a second connection while the first
    // one is held: the answer says so and the connection is closed.
    let mut second = Client::connect_with(
        server.addr,
        server.server_key,
        Identity::from_seed(&seed).unwrap(),
    )
    .await;
    second
        .send(
            1,
            Method::Register,
            serde_json::to_value(Client::register_params()).unwrap(),
        )
        .await;
    match second.next().await {
        Message::Response(Response::Err { error, .. }) => {
            assert_eq!(error.code, ErrorCode::RateLimited);
        }
        other => panic!("expected rate_limited, got {}", describe(other)),
    }
    assert!(matches!(second.next().await, Message::Closed));
    // The refused attempt did not consume the node's slot: the first
    // connection still works.
    first.send(2, Method::Ping, ping_params()).await;
    assert!(matches!(
        first.next().await,
        Message::Response(Response::Ok { id: 2, .. })
    ));
    // Once the first connection is gone the same key registers again.
    drop(first);
    tokio::time::sleep(Duration::from_millis(500)).await;
    let mut third = Client::connect_with(
        server.addr,
        server.server_key,
        Identity::from_seed(&seed).unwrap(),
    )
    .await;
    third.register().await;
}

#[tokio::test]
async fn registration_attempts_are_limited_per_source_address() {
    let config = Config {
        registration_attempts_per_minute: 1,
        ..Config::default()
    };
    let server = TestServer::start(config).await;
    let mut first = server.connect().await;
    first.register().await;
    let mut second = server.connect().await;
    second
        .send(
            1,
            Method::Register,
            serde_json::to_value(Client::register_params()).unwrap(),
        )
        .await;
    // The refused node is told why, so it can say so instead of retrying in
    // silence until its start-up deadline.
    match second.next().await {
        Message::Response(Response::Err { id, error }) => {
            assert_eq!(id, 1);
            assert_eq!(error.code, ErrorCode::RateLimited);
        }
        other => panic!("expected rate_limited, got {}", describe(other)),
    }
    assert!(matches!(second.next().await, Message::Closed));
    assert_eq!(server.handler.state.lock().unwrap().registered.len(), 1);
}
/// Registers `seed`'s key on a fresh connection and waits until the server
/// has closed it again, so the next attempt is not refused for holding too
/// many connections.
async fn register_and_close(server: &TestServer, seed: [u8; 32]) {
    let mut client = Client::connect_with(
        server.addr,
        server.server_key,
        Identity::from_seed(&seed).unwrap(),
    )
    .await;
    client.register().await;
    let ended = server.handler.state.lock().unwrap().disconnects.len();
    drop(client);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while server.handler.state.lock().unwrap().disconnects.len() == ended {
        assert!(
            tokio::time::Instant::now() < deadline,
            "connection never ended"
        );
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
}

/// Sends a register for `seed`'s key and returns the error it was answered with.
async fn register_refused(server: &TestServer, seed: [u8; 32], join_secret: bool) -> ErrorCode {
    let mut client = Client::connect_with(
        server.addr,
        server.server_key,
        Identity::from_seed(&seed).unwrap(),
    )
    .await;
    let mut params = serde_json::to_value(Client::register_params()).unwrap();
    if join_secret {
        params["join_secret"] = serde_json::Value::String("secret".to_owned());
    }
    client.send(1, Method::Register, params).await;
    let code = match client.next().await {
        Message::Response(Response::Err { error, .. }) => error.code,
        other => panic!("expected a refused register, got {}", describe(other)),
    };
    assert!(matches!(client.next().await, Message::Closed));
    code
}

#[tokio::test]
async fn a_current_node_reconnects_past_the_address_budget() {
    let config = Config {
        registration_attempts_per_minute: 1,
        ..Config::default()
    };
    let server = TestServer::start(config).await;
    // The first register is a join and takes the address's whole budget.
    register_and_close(&server, [41u8; 32]).await;
    // The same node, now current, comes back again and again.
    for _ in 0..5 {
        register_and_close(&server, [41u8; 32]).await;
    }
    // A new key from the same address is still held to the budget.
    assert_eq!(
        register_refused(&server, [42u8; 32], false).await,
        ErrorCode::RateLimited
    );
    // So is a current node that presents a join key: that is a join.
    assert_eq!(
        register_refused(&server, [41u8; 32], true).await,
        ErrorCode::RateLimited
    );
}

#[tokio::test]
async fn a_removed_node_is_charged_like_a_new_one() {
    let config = Config {
        registration_attempts_per_minute: 2,
        ..Config::default()
    };
    let server = TestServer::start(config).await;
    let seed = [43u8; 32];
    register_and_close(&server, seed).await;
    let key = Identity::from_seed(&seed).unwrap().node_key();
    server
        .handler
        .removed
        .lock()
        .unwrap()
        .insert(key, ErrorCode::NodeExpired);
    // The server's answer, not the saved identity, decides: the removed node
    // is refused and the refusal takes the rest of the budget.
    assert_eq!(
        register_refused(&server, seed, false).await,
        ErrorCode::NodeExpired
    );
    assert_eq!(
        register_refused(&server, seed, false).await,
        ErrorCode::RateLimited
    );
    assert_eq!(
        server
            .handler
            .state
            .lock()
            .unwrap()
            .registrations
            .iter()
            .filter(|registered| **registered == key)
            .count(),
        1
    );
}

#[tokio::test]
async fn a_refused_reconnect_is_charged_after_the_fact() {
    let config = Config {
        registration_attempts_per_minute: 3,
        ..Config::default()
    };
    let server = TestServer::start(config).await;
    let seed = [44u8; 32];
    register_and_close(&server, seed).await;
    let key = Identity::from_seed(&seed).unwrap().node_key();
    server.handler.refuse_register.lock().unwrap().insert(key);
    // Still current when the listener asks, refused by the register itself.
    assert_eq!(
        register_refused(&server, seed, false).await,
        ErrorCode::Unauthorized
    );
    let checks = server.handler.current_checks.load(Ordering::Relaxed);
    let calls = server.handler.register_calls.load(Ordering::Relaxed);
    // The refused key has lost its free reconnects: its retry is charged
    // like a new node's (the budget's third attempt) without asking the
    // handler whether it is current.
    assert_eq!(
        register_refused(&server, seed, false).await,
        ErrorCode::Unauthorized
    );
    assert_eq!(
        server.handler.current_checks.load(Ordering::Relaxed),
        checks
    );
    assert_eq!(
        server.handler.register_calls.load(Ordering::Relaxed),
        calls + 1
    );
    // With the budget used up, the same key is refused before the handler.
    assert_eq!(
        register_refused(&server, seed, false).await,
        ErrorCode::RateLimited
    );
    assert_eq!(
        server.handler.current_checks.load(Ordering::Relaxed),
        checks
    );
    assert_eq!(
        server.handler.register_calls.load(Ordering::Relaxed),
        calls + 1
    );
    // And so is a new key from the address.
    assert_eq!(
        register_refused(&server, [45u8; 32], false).await,
        ErrorCode::RateLimited
    );
}

#[tokio::test]
async fn a_refused_reconnect_cannot_retry_past_a_spent_budget() {
    let config = Config {
        registration_attempts_per_minute: 2,
        ..Config::default()
    };
    let server = TestServer::start(config).await;
    let seed = [47u8; 32];
    register_and_close(&server, seed).await;
    let key = Identity::from_seed(&seed).unwrap().node_key();
    server.handler.refuse_register.lock().unwrap().insert(key);
    assert_eq!(
        register_refused(&server, seed, false).await,
        ErrorCode::Unauthorized
    );
    // The refusal took the budget's second attempt, so the same key's next
    // attempts are answered rate_limited and never reach the handler, though
    // the handler still calls the key current.
    let calls = server.handler.register_calls.load(Ordering::Relaxed);
    for _ in 0..5 {
        assert_eq!(
            register_refused(&server, seed, false).await,
            ErrorCode::RateLimited
        );
    }
    assert_eq!(server.handler.register_calls.load(Ordering::Relaxed), calls);
}

#[tokio::test]
async fn unknown_keys_from_one_address_cause_a_bounded_number_of_lookups() {
    let config = Config {
        registration_attempts_per_minute: 1,
        ..Config::default()
    };
    let server = TestServer::start(config).await;
    // A join key is a join: the handler is not asked about it.
    let mut joining = server.connect().await;
    let mut params = serde_json::to_value(Client::register_params()).unwrap();
    params["join_secret"] = serde_json::Value::String("secret".to_owned());
    joining.send(1, Method::Register, params).await;
    joining.next().await;
    drop(joining);
    assert_eq!(server.handler.current_checks.load(Ordering::Relaxed), 0);
    let calls = server.handler.register_calls.load(Ordering::Relaxed);
    // The address is over its budget. Keys the handler does not know are
    // looked up until the address has used its misses, then no longer.
    let misses = crate::limits::CURRENT_MISSES_PER_MINUTE;
    for round in 0..misses + 10 {
        let mut seed = [0u8; 32];
        seed[..4].copy_from_slice(&(round + 1000).to_be_bytes());
        assert_eq!(
            register_refused(&server, seed, false).await,
            ErrorCode::RateLimited
        );
    }
    assert_eq!(
        server.handler.current_checks.load(Ordering::Relaxed),
        misses as usize
    );
    assert_eq!(server.handler.register_calls.load(Ordering::Relaxed), calls);
}

/// The same bound holds when the attempts arrive together instead of one
/// after another: the address's miss budget is reserved before a lookup
/// starts, not only counted once it resolves, so a burst cannot all pass the
/// check before any of them finishes.
#[tokio::test]
async fn a_concurrent_burst_from_one_address_is_bounded() {
    let config = Config {
        registration_attempts_per_minute: 1,
        ..Config::default()
    };
    let server = TestServer::start(config).await;
    // Spend the address's join budget first: every attempt below is then
    // refused however `is_current_node` answers, so only the number of
    // lookups in flight at once is under test.
    register_and_close(&server, [90u8; 32]).await;

    let gate = Arc::new(tokio::sync::Notify::new());
    *server.handler.current_node_gate.lock().unwrap() = Some(Arc::clone(&gate));

    let misses = crate::limits::CURRENT_MISSES_PER_MINUTE;
    let burst = misses + 10;
    let mut tasks = Vec::with_capacity(burst as usize);
    for round in 0..burst {
        let addr = server.addr;
        let server_key = server.server_key;
        let mut seed = [0u8; 32];
        seed[..4].copy_from_slice(&(round + 4000).to_be_bytes());
        tasks.push(tokio::spawn(async move {
            let mut client =
                Client::connect_with(addr, server_key, Identity::from_seed(&seed).unwrap()).await;
            let params = serde_json::to_value(Client::register_params()).unwrap();
            client.send(1, Method::Register, params).await;
            client.next().await;
        }));
    }
    // Let every task reach either the gate or an immediate refusal.
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    while server.handler.current_checks.load(Ordering::Relaxed) < misses as usize
        && tokio::time::Instant::now() < deadline
    {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    tokio::time::sleep(Duration::from_millis(50)).await;
    let checks = server.handler.current_checks.load(Ordering::Relaxed);
    assert!(
        checks <= misses as usize,
        "expected at most {misses} concurrent lookups, got {checks}"
    );
    gate.notify_waiters();
    for task in tasks {
        let _ = task.await;
    }
}

#[tokio::test]
async fn free_reconnects_of_one_node_are_bounded() {
    let config = Config {
        registration_attempts_per_minute: 1,
        ..Config::default()
    };
    let server = TestServer::start(config).await;
    let seed = [46u8; 32];
    register_and_close(&server, seed).await;
    for _ in 0..crate::limits::NODE_RECONNECTS_PER_MINUTE {
        register_and_close(&server, seed).await;
    }
    // Past its free reconnects the node is charged to the address, whose
    // budget its join already used, and the handler is not asked again.
    let checks = server.handler.current_checks.load(Ordering::Relaxed);
    assert_eq!(
        register_refused(&server, seed, false).await,
        ErrorCode::RateLimited
    );
    assert_eq!(
        server.handler.current_checks.load(Ordering::Relaxed),
        checks
    );
}

#[tokio::test]
async fn a_registered_connection_is_counted_and_a_refused_one_is_not() {
    // The handler counts live control connections; the flag it receives on the
    // disconnect callback must say whether the connection was counted, or a
    // hand-over would take the node offline on the old connection.
    let server = TestServer::start(Config::default()).await;

    // A connection whose registration succeeded is counted.
    let mut registered = server.connect().await;
    registered.register().await;
    drop(registered);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let recorded = server.handler.state.lock().unwrap().disconnects.clone();
        if recorded.iter().any(|(_, counted)| *counted) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "a registered connection must be reported as counted: {recorded:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    // A connection refused before registering is not counted.
    let mut refused = server.connect().await;
    refused.send(1, Method::Ping, ping_params()).await;
    assert!(matches!(refused.next().await, Message::Response(_)));
    assert!(matches!(refused.next().await, Message::Closed));
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let recorded = server.handler.state.lock().unwrap().disconnects.clone();
        if recorded.iter().any(|(_, counted)| !*counted) {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "a connection refused before registration must not be counted: {recorded:?}"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_burst_of_map_changes_is_pushed_once() {
    // A policy apply or several nodes joining in the same moment must not cost
    // one full map write per change on every watched connection.
    let config = Config {
        netmap_push_delay: Duration::from_millis(80),
        ..Config::default()
    };
    let server = TestServer::start(config).await;
    let mut client = server.connect().await;
    client.register().await;
    client.send(2, Method::WatchNetmap, ping_params()).await;
    assert!(matches!(
        client.next().await,
        Message::Response(Response::Ok { .. })
    ));
    let first = match client.next().await {
        Message::Event(PushEvent::Netmap(map)) => map.version,
        other => panic!("expected netmap, got {}", describe(other)),
    };

    // Bump on a multithreaded runtime with a short pause: the connection task
    // runs between two changes, so without coalescing each change would be its
    // own push.
    let burst = 6;
    for _ in 0..burst {
        server.handler.bump();
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    match client.next().await {
        Message::Event(PushEvent::Netmap(map)) => assert_eq!(map.version, first + burst),
        other => panic!("expected the newest map, got {}", describe(other)),
    }
    // The whole burst was already coalesced; nothing else may arrive.
    assert!(
        tokio::time::timeout(Duration::from_millis(300), client.next())
            .await
            .is_err(),
        "a burst of changes produced more than one push"
    );
}

#[tokio::test]
async fn a_stale_push_does_not_consume_the_latest_map_notification() {
    let server = TestServer::start(Config::default()).await;
    let mut client = server.connect().await;
    client.register().await;
    client.send(2, Method::WatchNetmap, ping_params()).await;
    assert!(matches!(
        client.next().await,
        Message::Response(Response::Ok { .. })
    ));
    let first = match client.next().await {
        Message::Event(PushEvent::Netmap(map)) => map.version,
        other => panic!("expected the first map, got {}", describe(other)),
    };

    // The cached snapshot is newer than the client's map, but it has not
    // incorporated the change that woke the watch. No subsequent change will
    // wake it again.
    *server.handler.stale_once.lock().unwrap() = true;
    *server.handler.version.lock().unwrap() = first + 1;
    server.handler.bump();
    match client.next().await {
        Message::Event(PushEvent::Netmap(map)) => assert_eq!(map.version, first + 2),
        other => panic!("expected the announced map, got {}", describe(other)),
    }
}

#[test]
fn failed_builds_are_retried_less_and_less_often() {
    let delay = |first_byte, failures| {
        crate::session::build_retry_delay(&[first_byte; 32], failures).as_millis()
    };
    assert_eq!(
        [0, 1, 5, 6, u32::MAX].map(|n| delay(0, n)),
        [1000, 2000, 32000, 60000, 60000]
    );
    assert_eq!(delay(128, 0), 1250);
    assert!(delay(255, 9) < 90000);
}

#[tokio::test]
async fn a_map_that_could_not_be_built_is_built_again() {
    let server = TestServer::start(Config::default()).await;
    let mut client = server.connect().await;
    client.register().await;
    client.send(2, Method::WatchNetmap, ping_params()).await;
    assert!(matches!(
        client.next().await,
        Message::Response(Response::Ok { .. })
    ));
    let first = client.next_map().await;

    // The failure used up the only notification of this change, and no later
    // change comes to the rescue.
    *server.handler.failing_builds.lock().unwrap() = 1;
    server.handler.bump();
    let started = std::time::Instant::now();
    assert_eq!(client.next_map().await, first + 1);
    assert!(
        started.elapsed() >= Duration::from_secs(1),
        "not in a tight loop"
    );
}

#[tokio::test]
async fn netmap_resync_repeats_the_map_and_is_rate_limited() {
    let server = TestServer::start(Config::default()).await;
    let mut client = server.connect().await;
    client.register().await;
    client.send(2, Method::WatchNetmap, ping_params()).await;
    assert!(matches!(
        client.next().await,
        Message::Response(Response::Ok { .. })
    ));
    let first_version = match client.next().await {
        Message::Event(PushEvent::Netmap(map)) => map.version,
        other => panic!("expected netmap, got {}", describe(other)),
    };
    // A resync is answered, and then the map is pushed again even though its
    // version is not newer: that is how a node whose merged view is unusable
    // returns to a known state.
    client.send(3, Method::NetmapResync, ping_params()).await;
    assert!(matches!(
        client.next().await,
        Message::Response(Response::Ok { .. })
    ));
    match client.next().await {
        Message::Event(PushEvent::Netmap(map)) => assert_eq!(map.version, first_version),
        other => panic!("expected the repeated netmap, got {}", describe(other)),
    }
    // A second resync in the same second is refused instead of amplified.
    client.send(4, Method::NetmapResync, ping_params()).await;
    match client.next().await {
        Message::Response(Response::Err { error, .. }) => {
            assert_eq!(error.code, ErrorCode::RateLimited);
        }
        other => panic!("expected rate_limited, got {}", describe(other)),
    }
}

#[tokio::test]
async fn the_push_request_carries_the_resync_flag() {
    let server = TestServer::start(Config::default()).await;
    let mut client = server.connect().await;
    let params = RegisterParams {
        ..Client::register_params()
    };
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
    assert!(matches!(
        client.next().await,
        Message::Event(PushEvent::Netmap(_))
    ));
    {
        let state = server.handler.state.lock().unwrap();
        let request = state.netmap_requests.last().expect("a push request");
        assert!(request.first_map);
        assert!(!request.force_full);
    }
    client.send(3, Method::NetmapResync, ping_params()).await;
    assert!(matches!(
        client.next().await,
        Message::Response(Response::Ok { .. })
    ));
    assert!(matches!(
        client.next().await,
        Message::Event(PushEvent::Netmap(_))
    ));
    {
        let state = server.handler.state.lock().unwrap();
        assert!(
            state
                .netmap_requests
                .last()
                .expect("a push request")
                .force_full,
            "a resync must ask the handler for a whole map"
        );
    }
}

#[tokio::test]
async fn a_sharded_push_writes_consecutive_part_frames() {
    let server = TestServer::start_parts(2).await;
    let mut client = server.connect().await;
    client.register().await;
    client.send(2, Method::WatchNetmap, ping_params()).await;
    assert!(matches!(
        client.next().await,
        Message::Response(Response::Ok { .. })
    ));
    let mut seen = Vec::new();
    for _ in 0..2 {
        match client.next().await {
            Message::Event(PushEvent::Part(part)) => seen.push(*part),
            other => panic!("expected a part, got {}", describe(other)),
        }
    }
    assert_eq!(seen[0].index, 0);
    assert_eq!(seen[1].index, 1);
    assert!(seen.iter().all(|part| part.count == 2));
    assert!(seen.iter().all(|part| part.version == seen[0].version));
    // The connection stays usable after a sharded push.
    client.send(3, Method::Ping, ping_params()).await;
    assert!(matches!(
        client.next().await,
        Message::Response(Response::Ok { .. })
    ));
}

#[test]
fn the_push_window_shares_a_build_round_among_the_build_workers() {
    // Four workers building 3 ms maps for 2,000 connections take 1.5 s a
    // round, so the window sits at its four second ceiling. Sharing the round
    // among 44 CPUs instead made it 2 s, and a fast build then doubled the
    // pushes after a join burst.
    let config = Config::default();
    let window = config.netmap_push_delay_for(2000, Duration::from_millis(3), 4);
    assert_eq!(window, Duration::from_secs(4));
    let per_cpu = config.netmap_push_delay_for(2000, Duration::from_millis(3), 44);
    assert_eq!(per_cpu, Duration::from_secs(2));
    // A small network keeps the short window.
    assert_eq!(
        config.netmap_push_delay_for(3, Duration::from_millis(3), 4),
        config.netmap_push_delay
    );
}

/// A machine that comes back after an outage, from another address or under
/// another name, finds the session it left behind still open.
#[tokio::test]
async fn a_reconnect_after_a_silent_session_gets_no_duplicate_notice() {
    let server = TestServer::start(Config::default()).await;
    let seed = [0x6eu8; 32];
    let register = || serde_json::to_value(Client::register_params()).unwrap();
    let mut first = Client::connect_with(
        server.addr,
        server.server_key,
        Identity::from_seed(&seed).unwrap(),
    )
    .await;
    first.send(1, Method::Register, register()).await;
    first.next().await;
    for sessions in server.control.connections.lock().unwrap().values_mut() {
        for session in sessions {
            session.hostname = String::from("before-the-outage");
            session.last_activity = std::time::Instant::now()
                .checked_sub(Duration::from_secs(60))
                .unwrap();
        }
    }
    let mut second = Client::connect_with(
        server.addr,
        server.server_key,
        Identity::from_seed(&seed).unwrap(),
    )
    .await;
    second.send(1, Method::Register, register()).await;
    match second.next().await {
        Message::Response(Response::Ok { result, .. }) => {
            assert!(result.get("notice").is_none(), "{result}");
        }
        other => panic!("expected register Ok, got {}", describe(other)),
    }
}

#[tokio::test]
async fn duplicate_key_concurrent_sessions_warn_without_revoking_and_third_connection_hints_duplicate(
) {
    let server = TestServer::start(Config::default()).await;
    let seed = [0x6du8; 32];

    // First session registers cleanly with no notice.
    let mut first = Client::connect_with(
        server.addr,
        server.server_key,
        Identity::from_seed(&seed).unwrap(),
    )
    .await;
    first
        .send(
            1,
            Method::Register,
            serde_json::to_value(Client::register_params()).unwrap(),
        )
        .await;
    let first_reply = match first.next().await {
        Message::Response(Response::Ok { result, .. }) => result,
        other => panic!("expected first register Ok, got {}", describe(other)),
    };
    assert!(
        first_reply.get("notice").is_none(),
        "first session must not receive a duplicate-key notice: {first_reply}"
    );

    // Second concurrent session with the exact same key registers while the first
    // is still live: it must receive a duplicate-key notice without revoking the
    // first session.
    let mut second = Client::connect_with(
        server.addr,
        server.server_key,
        Identity::from_seed(&seed).unwrap(),
    )
    .await;
    second
        .send(
            1,
            Method::Register,
            serde_json::to_value(Client::register_params()).unwrap(),
        )
        .await;
    let second_reply = match second.next().await {
        Message::Response(Response::Ok { result, .. }) => result,
        other => panic!("expected second register Ok, got {}", describe(other)),
    };
    let notice = second_reply
        .get("notice")
        .and_then(|v| v.as_str())
        .unwrap_or("");
    assert!(
        notice.to_ascii_lowercase().contains("duplicate node key"),
        "second concurrent session with same key must get duplicate-key notice, got: {second_reply}"
    );

    // First session must stay alive and working (never auto-revoked).
    first.send(2, Method::Ping, ping_params()).await;
    assert!(
        matches!(first.next().await, Message::Response(Response::Ok { .. })),
        "first session must remain alive and never be auto-revoked"
    );

    // Third concurrent connection exceeds max_connections_per_node (=2) and must
    // return RateLimited with a duplicate-key hint rather than an opaque error.
    let mut third = Client::connect_with(
        server.addr,
        server.server_key,
        Identity::from_seed(&seed).unwrap(),
    )
    .await;
    third
        .send(
            1,
            Method::Register,
            serde_json::to_value(Client::register_params()).unwrap(),
        )
        .await;
    match third.next().await {
        Message::Response(Response::Err { error, .. }) => {
            assert_eq!(error.code, ErrorCode::RateLimited);
            assert!(
                error.message.to_ascii_lowercase().contains("duplicate")
                    || error.hint.to_ascii_lowercase().contains("node.key"),
                "third connection refusal should mention duplicate node key: {error:?}"
            );
        }
        other => panic!(
            "expected RateLimited for 3rd connection, got {}",
            describe(other)
        ),
    }

    // After both live sessions close cleanly, a subsequent reconnect gets no notice.
    drop(first);
    drop(second);
    let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
    loop {
        let disconnects = server
            .handler
            .state
            .lock()
            .unwrap()
            .disconnects
            .iter()
            .filter(|(_, counted)| *counted)
            .count();
        if disconnects >= 2 {
            break;
        }
        assert!(
            tokio::time::Instant::now() < deadline,
            "expected disconnects to settle"
        );
        tokio::time::sleep(Duration::from_millis(20)).await;
    }

    let mut clean = Client::connect_with(
        server.addr,
        server.server_key,
        Identity::from_seed(&seed).unwrap(),
    )
    .await;
    clean
        .send(
            1,
            Method::Register,
            serde_json::to_value(Client::register_params()).unwrap(),
        )
        .await;
    let clean_reply = match clean.next().await {
        Message::Response(Response::Ok { result, .. }) => result,
        other => panic!("expected clean reconnect Ok, got {}", describe(other)),
    };
    assert!(
        clean_reply.get("notice").is_none(),
        "clean reconnect after previous sessions closed must not carry duplicate notice: {clean_reply}"
    );
}

#[tokio::test]
async fn new_node_against_02x_server_gets_unknown_method_and_keeps_connection_open() {
    let server = TestServer::start(Config::default()).await;
    let mut client = Client::connect(server.addr, server.server_key).await;
    client.register().await;

    // 0.2.x server (access_requests_enabled == false) returns unknown_method and keeps session open.
    client
        .send(
            2,
            Method::RequestAccess,
            serde_json::json!({"target": "db", "proto": "tcp", "port": 5432, "reason": "check"}),
        )
        .await;
    match client.next().await {
        Message::Response(Response::Err { id: 2, error }) => {
            assert_eq!(error.code, ErrorCode::UnknownMethod);
        }
        other => panic!("expected unknown_method, got {}", describe(other)),
    }

    client
        .send(3, Method::ListAccessRequests, serde_json::json!({}))
        .await;
    match client.next().await {
        Message::Response(Response::Err { id: 3, error }) => {
            assert_eq!(error.code, ErrorCode::UnknownMethod);
        }
        other => panic!("expected unknown_method, got {}", describe(other)),
    }

    // Connection stays alive after unknown_method.
    client.send(4, Method::Ping, ping_params()).await;
    assert!(matches!(
        client.next().await,
        Message::Response(Response::Ok { id: 4, .. })
    ));
}

#[tokio::test]
async fn access_request_update_waits_for_watch_netmap_and_list_is_rate_limited() {
    let server = TestServer::start(Config::default()).await;
    *server.handler.access_requests_enabled.lock().unwrap() = true;
    let id_node = Identity::generate().unwrap();
    let node_key = id_node.node_key();
    let mut client = Client::connect_with(server.addr, server.server_key, id_node).await;
    client.register().await;

    // Enqueue a decision push BEFORE watch_netmap: server MUST NOT deliver it yet
    // (protects 0.2.x nodes waiting in request_once(WatchNetmap)).
    let update = AccessRequestUpdate {
        id: "ar_01j9x7k2m4p8q3r6s5t1v0w2yz".into(),
        target: "db".into(),
        proto: latchet_proto::policy::Proto::Tcp,
        port: 5432,
        status: AccessRequestStatus::Denied,
        note: Some("Use db-ro instead".into()),
        created_at: 1000,
        expires_at: 2000,
        decided_at: Some(1050),
    };
    let tx = server
        .handler
        .access_update_senders
        .lock()
        .unwrap()
        .get(&node_key)
        .expect("subscriber registered")
        .clone();
    tx.send(update.clone()).await.unwrap();

    // Ping must answer without receiving an unsolicited access_request_update first.
    client.send(2, Method::Ping, ping_params()).await;
    assert!(matches!(
        client.next().await,
        Message::Response(Response::Ok { id: 2, .. })
    ));

    // Request access succeeds and validates params.
    client
        .send(
            3,
            Method::RequestAccess,
            serde_json::json!({"target": "db", "proto": "tcp", "port": 5432, "reason": "run check"}),
        )
        .await;
    match client.next().await {
        Message::Response(Response::Ok { id: 3, result }) => {
            let parsed: RequestAccessResult = serde_json::from_value(result).unwrap();
            assert!(parsed.validate().is_ok());
            assert_eq!(parsed.id, "ar_test_1");
        }
        other => panic!("expected request_access Ok, got {}", describe(other)),
    }

    // List access requests succeeds once, then immediate second call is rate-limited (1/s).
    client
        .send(4, Method::ListAccessRequests, serde_json::json!({}))
        .await;
    match client.next().await {
        Message::Response(Response::Ok { id: 4, result }) => {
            let parsed: ListAccessRequestsResult = serde_json::from_value(result).unwrap();
            assert!(parsed.validate().is_ok());
            assert_eq!(parsed.requests.len(), 1);
        }
        other => panic!("expected list_access_requests Ok, got {}", describe(other)),
    }
    client
        .send(5, Method::ListAccessRequests, serde_json::json!({}))
        .await;
    match client.next().await {
        Message::Response(Response::Err { id: 5, error }) => {
            assert_eq!(error.code, ErrorCode::RateLimited);
        }
        other => panic!(
            "expected rate_limited on second list, got {}",
            describe(other)
        ),
    }

    // Now send watch_netmap: response arrives first, then the queued access_request_update and netmap.
    client
        .send(6, Method::WatchNetmap, serde_json::json!({}))
        .await;
    assert!(matches!(
        client.next().await,
        Message::Response(Response::Ok { id: 6, .. })
    ));
    let mut saw_update = false;
    let mut saw_netmap = false;
    for _ in 0..2 {
        match client.next().await {
            Message::Event(PushEvent::AccessRequestUpdate(got)) => {
                assert_eq!(*got, update);
                saw_update = true;
            }
            Message::Event(PushEvent::Netmap(_)) => {
                saw_netmap = true;
            }
            other => panic!("unexpected frame after watch_netmap: {}", describe(other)),
        }
    }
    assert!(saw_update && saw_netmap);
}

#[tokio::test]
async fn set_peer_relay_returns_unknown_method_on_default_handler_without_closing() {
    let server = TestServer::start(Config::default()).await;
    let mut client = Client::connect(server.addr, server.server_key).await;
    client.register().await;
    client
        .send(
            2,
            Method::SetPeerRelay,
            serde_json::json!({ "capable": true, "offer_host": true }),
        )
        .await;
    match client.next().await {
        Message::Response(Response::Err { id: 2, error }) => {
            assert_eq!(error.code, ErrorCode::UnknownMethod);
        }
        other => panic!("expected UnknownMethod, got {}", describe(other)),
    }
    // Connection remains open for normal 0.2.x traffic.
    client.send(3, Method::Ping, ping_params()).await;
    assert!(matches!(
        client.next().await,
        Message::Response(Response::Ok { id: 3, .. })
    ));
}

#[tokio::test]
async fn an_unregistered_connection_may_not_announce_a_large_frame() {
    let server = TestServer::start(Config::default()).await;
    let mut client = server.connect().await;
    // Only the length prefix: the refusal must not wait for the body.
    client
        .tls
        .write_all(&100_000u32.to_be_bytes())
        .await
        .unwrap();
    client.tls.flush().await.unwrap();
    assert!(matches!(client.next().await, Message::Closed));
}

#[tokio::test]
async fn the_largest_register_fits_and_later_frames_may_be_larger() {
    use latchet_proto::limits;

    // Every string at its limit, every byte of it written as a JSON escape.
    fn escaped(text: &str) -> String {
        let body: String = text.bytes().map(|b| format!("\\u{b:04x}")).collect();
        format!("\"{body}\"")
    }
    let signed_grant = limits::MAX_TAGS_PER_NODE * (limits::MAX_TAG_LEN + 1) + 256;
    let lock = format!(
        "{{\"grant\":{},\"member\":{}}}",
        escaped(&"A".repeat((signed_grant + limits::MAX_NODE_NAME_LEN) * 4 / 3)),
        escaped(&"A".repeat((limits::MAX_NODE_NAME_LEN + 256) * 4 / 3)),
    );
    let payload = format!(
        "{{\"id\":1,\"method\":\"register\",\"params\":{{\"join_secret\":{},\"name\":{},\
         \"hostname\":{},\"os\":{},\"arch\":{},\"version\":{},\"ephemeral\":false,\
         \"protocol\":{},\"lock\":{lock}}}}}",
        escaped(&"A".repeat(limits::MAX_JOIN_SECRET_LEN)),
        escaped(&"a".repeat(limits::MAX_NODE_NAME_LEN)),
        escaped(&"h".repeat(limits::MAX_HOSTNAME_LEN)),
        escaped("linux"),
        escaped("x86_64"),
        escaped(&"1".repeat(limits::MAX_CLIENT_VERSION_LEN)),
        latchet_proto::naming::PROTOCOL_VERSION,
    );
    let server = TestServer::start(Config::default()).await;
    let mut client = server.connect().await;
    client.send_raw(payload.as_bytes()).await;
    match client.next().await {
        Message::Response(Response::Ok { id: 1, .. }) => {}
        other => panic!("register failed: {}", describe(other)),
    }
    let event = serde_json::json!({
        "peer": "0101010101010101010101010101010101010101010101010101010101010101",
        "proto": "tcp", "port": 8000, "result": "denied", "ts": 1_760_000_000u64
    });
    let events = serde_json::json!({ "events": vec![event; limits::MAX_EVENTS_PER_BATCH] });
    client.send(2, Method::ReportEvents, events).await;
    assert!(matches!(
        client.next().await,
        Message::Response(Response::Ok { id: 2, .. })
    ));
}

#[test]
fn one_ipv6_subnet_shares_one_registration_budget() {
    let identity = Arc::new(Identity::generate().unwrap());
    let server = ControlServer::new(
        move || Arc::clone(&identity),
        Arc::new(TestHandler::default()),
        Config {
            registration_attempts_per_minute: 1,
            ..Config::default()
        },
    );
    let admitted = |text: &str| {
        server
            .check_registration_rate(text.parse().expect("address"))
            .is_ok()
    };
    assert!(admitted("2001:db8:1:2::1"));
    assert!(!admitted("2001:db8:1:2:ffff::9"));
    assert!(admitted("2001:db8:1:3::1"));
    assert!(admitted("198.51.100.1"));
    assert!(!admitted("::ffff:198.51.100.1"));
}

/// Repeats one request and returns how many were accepted before the first
/// `rate_limited`, giving up at `attempts`.
async fn accepted_before_rate_limit(
    client: &mut Client,
    method: Method,
    params: &serde_json::Value,
    attempts: u64,
) -> u64 {
    for n in 0..attempts {
        client.send(100 + n, method, params.clone()).await;
        match client.next().await {
            Message::Response(Response::Ok { .. }) => {}
            Message::Response(Response::Err { error, .. }) => {
                assert_eq!(error.code, ErrorCode::RateLimited);
                return n;
            }
            other => panic!("unexpected {}", describe(other)),
        }
    }
    attempts
}

#[tokio::test]
async fn set_endpoints_is_rate_limited_after_a_burst() {
    let server = TestServer::start(Config::default()).await;
    let mut client = server.connect().await;
    client.register().await;
    let params = serde_json::json!({"candidates": [], "home_relay": null});
    let accepted = accepted_before_rate_limit(&mut client, Method::SetEndpoints, &params, 20).await;
    assert!((10..20).contains(&accepted), "{accepted}");
    tokio::time::sleep(Duration::from_millis(1100)).await;
    assert!(accepted_before_rate_limit(&mut client, Method::SetEndpoints, &params, 1).await == 1);
}

#[tokio::test]
async fn set_services_allows_publishing_every_port_twice_before_it_limits() {
    let server = TestServer::start(Config::default()).await;
    let mut client = server.connect().await;
    client.register().await;
    // A node that publishes its ports one by one sends at most two lists for
    // each of the most ports it may publish.
    let burst = 2 * latchet_proto::limits::MAX_SERVICES_PER_NODE as u64;
    let params = serde_json::json!({"services": [{"proto": "tcp", "port": 80}]});
    let accepted =
        accepted_before_rate_limit(&mut client, Method::SetServices, &params, burst + 100).await;
    assert!((burst..burst + 100).contains(&accepted), "{accepted}");
}

/// True when the server ends the socket within a second.
async fn refused(socket: &mut TcpStream) -> bool {
    let mut buffer = [0u8; 1];
    matches!(
        tokio::time::timeout(Duration::from_secs(1), socket.read(&mut buffer)).await,
        Ok(Ok(0) | Err(_))
    )
}

#[tokio::test]
async fn one_source_address_holds_only_its_share_once_places_are_scarce() {
    let config = Config {
        max_unregistered: 64,
        ..Config::default()
    };
    let server = TestServer::start(config).await;
    let mut held = Vec::new();
    for _ in 0..32 {
        held.push(TcpStream::connect(server.addr).await.unwrap());
    }
    wait_for_pending(&server, 32).await;
    let mut extra = TcpStream::connect(server.addr).await.unwrap();
    assert!(refused(&mut extra).await, "the source exceeded its share");
    // A slot that is given back can be taken again.
    held.pop();
    wait_for_pending(&server, 31).await;
    let mut next = TcpStream::connect(server.addr).await.unwrap();
    assert!(!refused(&mut next).await);
}

#[tokio::test]
async fn a_site_behind_one_address_may_use_the_free_half_of_the_places() {
    let server = TestServer::start(Config::default()).await;
    let mut held = Vec::new();
    for _ in 0..128 {
        held.push(TcpStream::connect(server.addr).await.unwrap());
    }
    wait_for_pending(&server, 128).await;
    let mut extra = TcpStream::connect(server.addr).await.unwrap();
    assert!(refused(&mut extra).await, "no room is left for the others");
}

#[tokio::test]
async fn mint_child_key_is_rate_limited_after_a_burst() {
    let server = TestServer::start(Config::default()).await;
    let mut client = server.connect().await;
    client.register().await;
    let params = serde_json::json!({"tags": ["agent"], "ttl": 60});
    // As many as one node may ever hold live, at once.
    let burst = u64::from(latchet_proto::limits::MAX_DELEGATED_CHILDREN);
    for n in 0..burst + 100 {
        client
            .send(100 + n, Method::MintChildKey, params.clone())
            .await;
        match client.next().await {
            Message::Response(Response::Err { error, .. })
                if error.code == ErrorCode::DelegationDenied => {}
            Message::Response(Response::Err { error, .. }) => {
                assert_eq!(error.code, ErrorCode::RateLimited);
                assert!(n >= burst, "limited after {n}");
                return;
            }
            other => panic!("unexpected {}", describe(other)),
        }
    }
    panic!("never limited");
}

#[tokio::test]
async fn revoke_child_key_is_rate_limited_after_a_burst() {
    let server = TestServer::start(Config::default()).await;
    let mut client = server.connect().await;
    client.register().await;
    let params = serde_json::json!({"key_id": "k1"});
    let burst = u64::from(latchet_proto::limits::MAX_DELEGATED_CHILDREN);
    for n in 0..burst + 100 {
        client
            .send(100 + n, Method::RevokeChildKey, params.clone())
            .await;
        match client.next().await {
            Message::Response(Response::Err { error, .. })
                if error.code == ErrorCode::UnknownMethod => {}
            Message::Response(Response::Err { error, .. }) => {
                assert_eq!(error.code, ErrorCode::RateLimited);
                assert!(n >= burst, "limited after {n}");
                return;
            }
            other => panic!("unexpected {}", describe(other)),
        }
    }
    panic!("never limited");
}

#[tokio::test]
async fn mint_child_key_rate_limit_persists_across_reconnects() {
    let server = TestServer::start(Config::default()).await;
    let seed = [71u8; 32];
    let other_seed = [72u8; 32];
    let params = serde_json::json!({"tags": ["agent"], "ttl": 60});
    let burst = u64::from(latchet_proto::limits::MAX_DELEGATED_CHILDREN);

    {
        let mut client = Client::connect_with(
            server.addr,
            server.server_key,
            Identity::from_seed(&seed).unwrap(),
        )
        .await;
        client.register().await;
        let mut limited = false;
        for n in 0..burst + 100 {
            client
                .send(100 + n, Method::MintChildKey, params.clone())
                .await;
            match client.next().await {
                Message::Response(Response::Err { error, .. })
                    if error.code == ErrorCode::DelegationDenied => {}
                Message::Response(Response::Err { error, .. })
                    if error.code == ErrorCode::RateLimited =>
                {
                    assert!(n >= burst, "limited after {n}");
                    limited = true;
                    break;
                }
                other => panic!("unexpected {}", describe(other)),
            }
        }
        assert!(limited, "first connection never hit rate limit");
        let ended = server.handler.state.lock().unwrap().disconnects.len();
        drop(client);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while server.handler.state.lock().unwrap().disconnects.len() == ended {
            assert!(
                tokio::time::Instant::now() < deadline,
                "connection never ended"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    // Reconnecting with the same NodeKey must NOT reset the rate limiter.
    let mut reconnected = Client::connect_with(
        server.addr,
        server.server_key,
        Identity::from_seed(&seed).unwrap(),
    )
    .await;
    reconnected.register().await;
    reconnected
        .send(1000, Method::MintChildKey, params.clone())
        .await;
    match reconnected.next().await {
        Message::Response(Response::Err { error, .. }) => {
            assert_eq!(error.code, ErrorCode::RateLimited);
        }
        other => panic!(
            "expected RateLimited after reconnect, got {}",
            describe(other)
        ),
    }

    // A different NodeKey keeps its own independent budget.
    let mut other = Client::connect_with(
        server.addr,
        server.server_key,
        Identity::from_seed(&other_seed).unwrap(),
    )
    .await;
    other.register().await;
    other.send(1001, Method::MintChildKey, params).await;
    match other.next().await {
        Message::Response(Response::Err { error, .. }) => {
            assert_eq!(error.code, ErrorCode::DelegationDenied);
        }
        other => panic!("unexpected {}", describe(other)),
    }
}

#[tokio::test]
async fn revoke_child_key_rate_limit_persists_across_reconnects() {
    let server = TestServer::start(Config::default()).await;
    let seed = [73u8; 32];
    let other_seed = [74u8; 32];
    let params = serde_json::json!({"key_id": "k1"});
    let burst = u64::from(latchet_proto::limits::MAX_DELEGATED_CHILDREN);

    {
        let mut client = Client::connect_with(
            server.addr,
            server.server_key,
            Identity::from_seed(&seed).unwrap(),
        )
        .await;
        client.register().await;
        let mut limited = false;
        for n in 0..burst + 100 {
            client
                .send(100 + n, Method::RevokeChildKey, params.clone())
                .await;
            match client.next().await {
                Message::Response(Response::Err { error, .. })
                    if error.code == ErrorCode::UnknownMethod => {}
                Message::Response(Response::Err { error, .. })
                    if error.code == ErrorCode::RateLimited =>
                {
                    assert!(n >= burst, "limited after {n}");
                    limited = true;
                    break;
                }
                other => panic!("unexpected {}", describe(other)),
            }
        }
        assert!(limited, "first connection never hit rate limit");
        let ended = server.handler.state.lock().unwrap().disconnects.len();
        drop(client);
        let deadline = tokio::time::Instant::now() + Duration::from_secs(5);
        while server.handler.state.lock().unwrap().disconnects.len() == ended {
            assert!(
                tokio::time::Instant::now() < deadline,
                "connection never ended"
            );
            tokio::time::sleep(Duration::from_millis(5)).await;
        }
    }

    // Reconnecting with the same NodeKey must NOT reset the rate limiter.
    let mut reconnected = Client::connect_with(
        server.addr,
        server.server_key,
        Identity::from_seed(&seed).unwrap(),
    )
    .await;
    reconnected.register().await;
    reconnected
        .send(1000, Method::RevokeChildKey, params.clone())
        .await;
    match reconnected.next().await {
        Message::Response(Response::Err { error, .. }) => {
            assert_eq!(error.code, ErrorCode::RateLimited);
        }
        other => panic!(
            "expected RateLimited after reconnect, got {}",
            describe(other)
        ),
    }

    // A different NodeKey keeps its own independent budget.
    let mut other = Client::connect_with(
        server.addr,
        server.server_key,
        Identity::from_seed(&other_seed).unwrap(),
    )
    .await;
    other.register().await;
    other.send(1001, Method::RevokeChildKey, params).await;
    match other.next().await {
        Message::Response(Response::Err { error, .. }) => {
            assert_eq!(error.code, ErrorCode::UnknownMethod);
        }
        other => panic!("unexpected {}", describe(other)),
    }
}

/// More current nodes behind one address than lookups run at once all get back
/// in, whatever the join budget of the address says.
#[tokio::test]
async fn a_site_of_current_nodes_reconnects_at_once() {
    let config = Config {
        registration_attempts_per_minute: 0,
        ..Config::default()
    };
    let server = TestServer::start(config).await;
    let gate = Arc::new(tokio::sync::Notify::new());
    *server.handler.current_node_gate.lock().unwrap() = Some(Arc::clone(&gate));
    let nodes = crate::limits::CURRENT_MISSES_PER_MINUTE + 2;
    let mut tasks = Vec::new();
    for round in 0..nodes {
        let mut seed = [7u8; 32];
        seed[..4].copy_from_slice(&round.to_be_bytes());
        let identity = Identity::from_seed(&seed).unwrap();
        let key = identity.node_key();
        server.handler.state.lock().unwrap().registered.insert(key);
        let (addr, server_key) = (server.addr, server.server_key);
        tasks.push(tokio::spawn(async move {
            let mut client = Client::connect_with(addr, server_key, identity).await;
            let params = serde_json::to_value(Client::register_params()).unwrap();
            client.send(1, Method::Register, params).await;
            matches!(client.next().await, Message::Response(Response::Ok { .. }))
        }));
    }
    let open = async {
        loop {
            tokio::time::sleep(Duration::from_millis(20)).await;
            gate.notify_waiters();
        }
    };
    let all = async {
        for task in tasks {
            assert!(task.await.unwrap(), "a current node was refused");
        }
    };
    tokio::select! {
        () = all => {}
        () = open => {}
        () = tokio::time::sleep(Duration::from_secs(10)) => panic!("registers did not finish"),
    }
}

#[tokio::test]
async fn a_silent_connection_makes_room_for_the_node_that_left_it() {
    let server = TestServer::start(Config::default()).await;
    let seed = [91u8; 32];
    let connect = || {
        Client::connect_with(
            server.addr,
            server.server_key,
            Identity::from_seed(&seed).unwrap(),
        )
    };
    let mut first = connect().await;
    first.register().await;
    let mut second = connect().await;
    second.register().await;
    for sessions in server.control.connections.lock().unwrap().values_mut() {
        sessions[0].last_activity -= Duration::from_secs(60);
    }
    let mut third = connect().await;
    third.register().await;
}
