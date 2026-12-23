// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! A node shared between two networks, end to end.
//!
//! The open-source server has one network, so these tests run a small control
//! plane with two of them on the real control listener. It builds its maps with
//! the shared library the hosted service uses, and the nodes, their sessions
//! and the relays are the real ones. The receiving node gets exactly what a
//! release without sharing would get.

use std::collections::{BTreeMap, HashMap, HashSet};
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use latchet_control::netmap::{
    foreign_name, network_label, push_map, push_with_shared, ActiveShare, ForeignNode,
    MapCredentials, MapInputs, NetmapContext, NodeRecord, NodeSource, ReceiverRelays,
    ReceiverState, SharedNode, SharedView,
};
use latchet_control::{Config, ControlServer, Handler, NetmapPush, NetmapRequest};
use latchet_core::node::{Node, NodeConfig};
use latchet_core::session::{PeerInfo, TcpStream};
use latchet_core::state::StateLocation;
use latchet_core::tls::{Identity, NodeKey};
use latchet_policy::{compile, CompiledPolicy, NodeInfo};
use latchet_proto::control::{
    MintChildKeyParams, MintChildKeyResult, RegisterParams, RegisterResult, ReportEventsParams,
    SetEndpointsParams, SetServicesParams,
};
use latchet_proto::errors::{ErrorCode, ErrorObject};
use latchet_proto::identity::{
    ControlEndpoint, JoinSecret, JoinToken, NetworkId, NodeId, NodeName,
};
use latchet_proto::netmap::{
    Endpoint, Network, Offers, Relay, RelayId, RelayTicket, RelayTicketPayload, Service,
};
use latchet_proto::policy::{AllowList, PolicyDocument};
use latchet_proto::sign::relay_ticket_signing_input;
use latchet_relay::config::RelayConfig;
use ring::signature::Ed25519KeyPair;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpListener;
use tokio::sync::watch;

const CONTROL_SEED: [u8; 32] = [0x71; 32];
/// The network that owns the shared node, and the one it is shared with.
const X: usize = 0;
const Y: usize = 1;
const SUFFIXES: [&str; 2] = ["acme.latchet.test", "lab.latchet.test"];

fn network_id(net: usize) -> NetworkId {
    NetworkId::from_bytes([0x40 + net as u8; 16])
}

fn unix_now() -> u64 {
    latchet_server::state::unix_now()
}

#[derive(Clone)]
struct Member {
    net: usize,
    id: NodeId,
    name: NodeName,
    endpoints: Vec<Endpoint>,
    home_relay: Option<RelayId>,
    services: Vec<Service>,
    offers: Offers,
}

impl NodeSource for Member {
    fn netmap_node(&self) -> NodeRecord<'_> {
        NodeRecord {
            id: self.id,
            name: &self.name,
            tags: &[],
            expires_at: None,
            endpoints: &self.endpoints,
            home_relay: self.home_relay.as_ref(),
            services: &self.services,
            online: true,
            paused: false,
            offers: &self.offers,
        }
    }
}

enum Row {
    Own(Member),
    Foreign(ForeignNode),
}

impl NodeSource for Row {
    fn netmap_node(&self) -> NodeRecord<'_> {
        match self {
            Row::Own(node) => node.netmap_node(),
            Row::Foreign(node) => node.netmap_node(),
        }
    }
}

struct State {
    members: Vec<Member>,
    relays: [Vec<Relay>; 2],
    /// The shared node of `X` and the ports `Y` may use.
    share: Option<(NodeId, AllowList)>,
    /// Nodes that declared that they understand foreign peers.
    accepts: HashSet<NodeId>,
    /// Every call that said a node does not understand them.
    withdrawn: Vec<NodeId>,
    ticket_secs: u64,
    /// False hides node addresses, so every session starts on a relay.
    addresses: bool,
    /// Ignores what nodes report, so that a reconnect changes no version.
    frozen: bool,
}

struct Control {
    state: Mutex<State>,
    versions: [watch::Sender<u64>; 2],
    leads: Mutex<HashMap<NodeId, watch::Sender<u64>>>,
    ticket_key: Ed25519KeyPair,
}

/// One network's node table and policy, as a snapshot would hold them.
struct Side {
    network: Network,
    relays: Vec<Relay>,
    rows: Vec<Row>,
    index: HashMap<NodeId, usize>,
    compiled: CompiledPolicy,
    version: u64,
}

impl Side {
    fn context(&self) -> NetmapContext<'_, Row> {
        NetmapContext::new(
            &self.rows,
            &self.index,
            MapInputs {
                relays: &self.relays,
                network: &self.network,
                compiled: &self.compiled,
                version: self.version,
                now: unix_now(),
                lock: None,
                names: &[],
            },
        )
    }
}

impl Control {
    fn new(relays: [Vec<Relay>; 2]) -> Self {
        Self {
            state: Mutex::new(State {
                members: Vec::new(),
                relays,
                share: None,
                accepts: HashSet::new(),
                withdrawn: Vec::new(),
                ticket_secs: 3600,
                addresses: true,
                frozen: false,
            }),
            versions: [watch::channel(1).0, watch::channel(1).0],
            leads: Mutex::new(HashMap::new()),
            ticket_key: Ed25519KeyPair::from_seed_unchecked(&CONTROL_SEED).unwrap(),
        }
    }

    fn lead(&self, node: NodeId) -> watch::Sender<u64> {
        self.leads
            .lock()
            .unwrap()
            .entry(node)
            .or_insert_with(|| watch::channel(0).0)
            .clone()
    }

    fn bump(&self, net: usize) {
        self.versions[net].send_modify(|version| *version += 1);
    }

    /// Changes the share and tells both sides: every node of `Y`, and in `X`
    /// only the shared node.
    fn share(&self, node: NodeId, ports: &[&str]) {
        self.state.lock().unwrap().share =
            (!ports.is_empty()).then(|| (node, serde_json::from_value(json!(ports)).unwrap()));
        self.bump(Y);
        self.lead(node).send_modify(|lead| *lead += 1);
    }

    fn change(&self, key: NodeKey, change: impl FnOnce(&mut Member)) {
        let mut state = self.state.lock().unwrap();
        if state.frozen {
            return;
        }
        let shared = state.share.as_ref().map(|(node, _)| *node);
        let member = state
            .members
            .iter_mut()
            .find(|member| *member.id.as_bytes() == key)
            .unwrap();
        change(member);
        let (net, id) = (member.net, member.id);
        drop(state);
        self.bump(net);
        // A change on one side of a share reaches the other.
        match shared {
            Some(node) if net == Y => self.lead(node).send_modify(|lead| *lead += 1),
            Some(node) if node == id => self.bump(Y),
            _ => {}
        }
    }

    /// `stored` is what the share keeps for the receiving network.
    fn side(&self, state: &State, net: usize, stored: &ReceiverState) -> Side {
        let mut rows: Vec<Row> = Vec::new();
        let mut infos = Vec::new();
        for member in state.members.iter().filter(|member| member.net == net) {
            let mut member = member.clone();
            if !state.addresses {
                member.endpoints.clear();
            }
            infos.push(NodeInfo::new(member.id, member.name.clone(), Vec::new()));
            rows.push(Row::Own(member));
        }
        let mut rules =
            vec![json!({"src": ["*"], "dst": ["*"], "ports": ["tcp:1-65535", "udp:1-65535"]})];
        if net == Y {
            if let Some((node, scope)) = active_share(state) {
                let label = network_label(SUFFIXES[X]);
                let name = foreign_name(&node.name, label, |_| false);
                rules.push(json!({
                    "src": ["*"], "dst": [format!("shared:{name}")],
                    "ports": ["tcp:1-65535", "udp:1-65535"]
                }));
                infos.push(NodeInfo::foreign(node.id, name.clone(), scope.clone()));
                let mut record = node.clone();
                if !state.addresses {
                    record.endpoints.clear();
                }
                if stored.active {
                    rows.push(Row::Foreign(ForeignNode::new(
                        record.netmap_node(),
                        name,
                        scope,
                        stored.home_relay.clone(),
                    )));
                }
            }
        }
        let policy: PolicyDocument = serde_json::from_value(
            json!({"rules": rules, "tests": [], "endpoints": [], "routes": []}),
        )
        .unwrap();
        Side {
            network: Network {
                id: network_id(net),
                suffix: SUFFIXES[net].to_owned(),
            },
            relays: state.relays[net].clone(),
            index: rows
                .iter()
                .enumerate()
                .map(|(position, row)| (row.netmap_node().id, position))
                .collect(),
            rows,
            compiled: compile(&policy, &infos, unix_now()).unwrap(),
            version: *self.versions[net].borrow(),
        }
    }

    fn map(
        &self,
        net: usize,
        node: NodeId,
        request: &NetmapRequest,
    ) -> Result<Option<NetmapPush>, ErrorObject> {
        let state = self.state.lock().unwrap();
        let lead = *self.lead(node).borrow();
        // The hosted service stores the state with the share; here it is
        // computed again each time.
        let view = self.view(&state);
        let stored = view.receivers.first().cloned().unwrap_or_default();
        let side = self.side(&state, net, &stored);
        let version = side.version + lead;
        if !request.first_map && !request.force_full && version <= request.last_version {
            return Ok(None);
        }
        let mut ticket =
            RelayTicketPayload::new(node, side.network.id, unix_now() + state.ticket_secs);
        let shared = request.shared_peers
            && active_share(&state).is_some_and(|(member, _)| member.id == node);
        if shared && stored.active {
            ticket = ticket.shared_into(vec![network_id(Y)]);
        }
        let ticket = ticket.encode().unwrap();
        let signature = self.ticket_key.sign(&relay_ticket_signing_input(&ticket));
        let credentials = MapCredentials {
            relay_ticket: RelayTicket::from_raw(&ticket, signature.as_ref().try_into().unwrap()),
            server_key_next: None,
            route_standby: request.route_standby,
        };
        let mut own = side.context().build(node, credentials)?;
        if shared {
            return Ok(Some(push_with_shared(own, &view, version)?.push));
        }
        own.version = version;
        push_map(&own).map(Some)
    }

    /// What the share adds to the map of the shared node.
    fn view(&self, state: &State) -> SharedView {
        let Some((node, _)) = active_share(state) else {
            return SharedView::default();
        };
        let own = self.side(state, X, &ReceiverState::default());
        let other = self.side(state, Y, &ReceiverState::default());
        SharedView::new(
            &SharedNode {
                network: &own.network.id,
                relays: &own.relays,
                home_relay: node.home_relay.as_ref(),
                own_peers: own.rows.len() - 1,
            },
            |name| own.rows.iter().any(|row| row.netmap_node().name == name),
            vec![ActiveShare {
                label: network_label(SUFFIXES[Y]),
                relays: receiver(&other.relays),
                sources: other.context().shared_sources(node.id, |id| {
                    let position = state.members.iter().position(|member| member.id == id);
                    position.unwrap() as u64
                }),
            }],
        )
    }
}

fn receiver(relays: &[Relay]) -> ReceiverRelays<'_> {
    ReceiverRelays {
        relays,
        dedicated: &|_| false,
        supports: &|_| true,
    }
}

/// The shared node and its scope, once the node can be shared.
fn active_share(state: &State) -> Option<(&Member, &AllowList)> {
    let (node, scope) = state.share.as_ref()?;
    let member = state.members.iter().find(|member| member.id == *node)?;
    state.accepts.contains(node).then_some((member, scope))
}

impl Handler for Control {
    async fn is_current_node(&self, key: NodeKey) -> bool {
        let state = self.state.lock().unwrap();
        state
            .members
            .iter()
            .any(|member| *member.id.as_bytes() == key)
    }

    async fn register(
        &self,
        key: NodeKey,
        params: RegisterParams,
        _peer: SocketAddr,
    ) -> Result<RegisterResult, ErrorObject> {
        let id = NodeId::from_bytes(key);
        let mut state = self.state.lock().unwrap();
        let known = state.members.iter().find(|member| member.id == id).cloned();
        let member = match known {
            // A reconnect changes nothing here, versions included.
            Some(member) => member,
            None => {
                let secret = params
                    .join_secret
                    .ok_or_else(|| ErrorObject::from_code(ErrorCode::JoinSecretRequired))?;
                let net = (0..2)
                    .find(|net| secret == join_secret(*net))
                    .ok_or_else(|| ErrorObject::from_code(ErrorCode::Unauthorized))?;
                let member = Member {
                    net,
                    id,
                    name: params.name.unwrap(),
                    endpoints: Vec::new(),
                    home_relay: None,
                    services: Vec::new(),
                    offers: Offers::default(),
                };
                state.members.push(member.clone());
                drop(state);
                self.bump(net);
                member
            }
        };
        Ok(RegisterResult {
            name: member.name,
            tags: Vec::new(),
            network: Network {
                id: network_id(member.net),
                suffix: SUFFIXES[member.net].to_owned(),
            },
            expires_at: None,
            notice: None,
            control_endpoints: None,
            network_name: None,
        })
    }

    async fn set_endpoints(
        &self,
        key: NodeKey,
        params: SetEndpointsParams,
    ) -> Result<(), ErrorObject> {
        self.change(key, |member| {
            member.endpoints = params.candidates;
            member.home_relay = params.home_relay;
        });
        Ok(())
    }

    async fn set_services(
        &self,
        key: NodeKey,
        params: SetServicesParams,
    ) -> Result<(), ErrorObject> {
        self.change(key, |member| member.services = params.services);
        Ok(())
    }

    async fn report_events(
        &self,
        _key: NodeKey,
        _params: ReportEventsParams,
    ) -> Result<(), ErrorObject> {
        Ok(())
    }

    async fn logout(&self, _key: NodeKey) -> Result<(), ErrorObject> {
        Ok(())
    }

    async fn mint_child_key(
        &self,
        _key: NodeKey,
        _params: MintChildKeyParams,
    ) -> Result<MintChildKeyResult, ErrorObject> {
        Err(ErrorObject::from_code(ErrorCode::DelegationDenied))
    }

    async fn set_shared_peers(&self, key: NodeKey, accepts: bool) -> Result<(), ErrorObject> {
        let id = NodeId::from_bytes(key);
        let mut state = self.state.lock().unwrap();
        if accepts {
            state.accepts.insert(id);
        } else {
            state.accepts.remove(&id);
            state.withdrawn.push(id);
        }
        Ok(())
    }

    fn subscribe_node(&self, _network: &NetworkId, key: NodeKey) -> Option<watch::Receiver<u64>> {
        Some(self.lead(NodeId::from_bytes(key)).subscribe())
    }

    fn subscribe(&self, network: &NetworkId) -> watch::Receiver<u64> {
        self.versions[usize::from(*network == network_id(Y))].subscribe()
    }

    async fn netmap_for(
        &self,
        network: &NetworkId,
        key: NodeKey,
        request: NetmapRequest,
    ) -> Result<Option<NetmapPush>, ErrorObject> {
        self.map(
            usize::from(*network == network_id(Y)),
            NodeId::from_bytes(key),
            &request,
        )
    }

    async fn disconnected(&self, _key: NodeKey, _counted: bool) {}
}

fn join_secret(net: usize) -> JoinSecret {
    // Unpadded base64url of 32 bytes; the first character tells them apart.
    JoinSecret::parse(&format!("{}{}", ["X", "Y"][net], "A".repeat(42))).unwrap()
}

/// Two networks on one control plane, with real relays.
struct Cluster {
    control: Arc<Control>,
    address: SocketAddr,
    serving: Option<tokio::runtime::Runtime>,
    relays: Vec<latchet_relay::Relay>,
}

fn control_identity() -> Arc<Identity> {
    Arc::new(Identity::from_seed(&CONTROL_SEED).unwrap())
}

impl Cluster {
    /// `separate` gives each network a relay of its own.
    async fn start(separate: bool) -> Self {
        let mut relays = Vec::new();
        let mut entries: Vec<Relay> = Vec::new();
        for number in 0..=usize::from(separate) {
            let identity = Arc::new(Identity::generate().unwrap());
            let key = NodeId::from_bytes(identity.node_key());
            let trusted = vec![NodeId::from_bytes(control_identity().node_key())];
            let config = RelayConfig::new(identity, trusted, ([127, 0, 0, 1], 0).into());
            let relay = latchet_relay::Relay::bind(config).await.unwrap();
            entries.push(
                serde_json::from_value(json!({
                    "id": format!("relay{number}"), "key": key,
                    "udp": [relay.local_addr().to_string()], "tcp": [], "region": "test"
                }))
                .unwrap(),
            );
            relays.push(relay);
        }
        let of = |net: usize| vec![entries[net.min(entries.len() - 1)].clone()];
        let mut cluster = Self {
            control: Arc::new(Control::new([of(X), of(Y)])),
            address: ([127, 0, 0, 1], 0).into(),
            serving: None,
            relays,
        };
        cluster.serve().await;
        cluster
    }

    async fn serve(&mut self) {
        let listener = loop {
            match TcpListener::bind(self.address).await {
                Ok(listener) => break listener,
                // The runtime before this one is still closing its socket.
                Err(_) => tokio::time::sleep(Duration::from_millis(20)).await,
            }
        };
        self.address = listener.local_addr().unwrap();
        let server = Arc::new(ControlServer::new(
            control_identity,
            Arc::clone(&self.control),
            Config::default(),
        ));
        // A runtime of its own: a server that stops accepting keeps the
        // sessions it has, and an outage has to end those as well.
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(1)
            .enable_all()
            .build()
            .unwrap();
        let listener = listener.into_std().unwrap();
        runtime.spawn(async move {
            let listener = tokio::net::TcpListener::from_std(listener).unwrap();
            let (_running, shutdown) = watch::channel(false);
            let _ = server.serve(listener, shutdown).await;
        });
        self.serving = Some(runtime);
    }

    fn stop_control(&mut self) {
        self.serving.take().unwrap().shutdown_background();
    }

    async fn node(&self, net: usize, name: &str) -> Node {
        let mut config = NodeConfig::new(StateLocation::Memory);
        config.token = Some(JoinToken::new(
            ControlEndpoint::parse(&self.address.to_string()).unwrap(),
            NodeId::from_bytes(control_identity().node_key()),
            join_secret(net),
        ));
        config.name = Some(NodeName::parse(name).unwrap());
        Node::start(config).await.unwrap()
    }

    async fn stop(mut self, nodes: Vec<Node>) {
        for node in nodes {
            let _ = node.shutdown().await;
        }
        if self.serving.is_some() {
            self.stop_control();
        }
        drop(self.relays);
    }
}

/// Waits for a condition the maps or the paths bring about.
async fn until(what: &str, seconds: u64, mut check: impl FnMut() -> bool) {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(seconds);
    while !check() {
        assert!(
            tokio::time::Instant::now() < deadline,
            "{what} did not happen within {seconds} seconds"
        );
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
}

/// Who opened a stream, by name.
type Seen = Arc<Mutex<BTreeMap<String, Visit>>>;

struct Visit {
    peer: PeerInfo,
    open: usize,
}

/// Echoes every TCP stream and UDP datagram on a port, and records who came
/// and how many streams they still have.
async fn echo(node: &Node, port: u16) -> Seen {
    let seen = Seen::default();
    let mut tcp = node.listen_tcp(port).await.unwrap();
    let udp = node.bind_udp(port).await.unwrap();
    let record = Arc::clone(&seen);
    tokio::spawn(async move {
        while let Ok((mut stream, peer)) = tcp.accept().await {
            let name = peer.name.as_str().to_owned();
            let visit = Visit { peer, open: 0 };
            let mut visits = record.lock().unwrap();
            visits.entry(name.clone()).or_insert(visit).open += 1;
            drop(visits);
            let record = Arc::clone(&record);
            tokio::spawn(async move {
                let mut buffer = [0u8; 64];
                while let Ok(read @ 1..) = stream.read(&mut buffer).await {
                    if stream.write_all(&buffer[..read]).await.is_err() {
                        break;
                    }
                }
                record.lock().unwrap().get_mut(&name).unwrap().open -= 1;
            });
        }
    });
    tokio::spawn(async move {
        while let Ok(datagram) = udp.recv_from().await {
            let _ = udp.send_to(datagram.peer.key, &datagram.data);
        }
    });
    seen
}

async fn exchange(stream: &mut TcpStream) -> std::io::Result<()> {
    stream.write_all(b"ping").await?;
    let mut buffer = [0u8; 4];
    tokio::time::timeout(Duration::from_secs(5), stream.read_exact(&mut buffer)).await??;
    assert_eq!(&buffer, b"ping");
    Ok(())
}

/// Dials until it works: the map, the ticket and the relay follow a change of
/// the share a moment later.
async fn dial(from: &Node, to: NodeId, port: u16, seconds: u64) -> TcpStream {
    let deadline = tokio::time::Instant::now() + Duration::from_secs(seconds);
    loop {
        let error = match from.dial_tcp(to, port).await {
            Ok(mut stream) => match exchange(&mut stream).await {
                Ok(()) => return stream,
                Err(error) => error.to_string(),
            },
            Err(error) => error.to_string(),
        };
        assert!(
            tokio::time::Instant::now() < deadline,
            "no connection within {seconds} seconds: {error}"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
}

/// Waits until a stream is ended by the other side, and returns how long it took.
async fn ended(stream: &mut TcpStream) -> Duration {
    let started = tokio::time::Instant::now();
    let mut buffer = [0u8; 16];
    tokio::time::timeout(Duration::from_secs(30), async {
        while let Ok(1..) = stream.read(&mut buffer).await {}
    })
    .await
    .expect("the stream was not ended");
    started.elapsed()
}

fn names(node: &Node) -> Vec<(String, bool)> {
    node.peers()
        .into_iter()
        .map(|peer| (peer.name.as_str().to_owned(), peer.shared))
        .collect()
}

fn entry(name: &str, shared: bool) -> (String, bool) {
    (name.to_owned(), shared)
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_shared_node_is_reachable_on_its_shared_ports_only() {
    let cluster = Cluster::start(false).await;
    let db = cluster.node(X, "db").await;
    let web = cluster.node(X, "web").await;
    let app = cluster.node(Y, "app").await;
    let seen = echo(&db, 5432).await;
    echo(&db, 22).await;
    echo(&app, 80).await;
    // The relay sessions exist before the share does, so `db` has to tell the
    // relay about the second network.
    let mut own = dial(&web, db.node_id(), 5432, 10).await;
    assert_eq!(names(&db), [entry("web", false)]);

    cluster
        .control
        .share(db.node_id(), &["tcp:5432", "udp:5432"]);
    let _stream = dial(&app, db.node_id(), 5432, 10).await;
    assert_eq!(names(&db), [entry("app-lab", true), entry("web", false)]);
    assert_eq!(names(&app), [entry("db-acme", false)]);
    assert_eq!(names(&web), [entry("db", false)]);
    let peer = seen.lock().unwrap()["app-lab"].peer.clone();
    assert!(peer.shared && peer.tags.is_empty());
    assert_eq!(peer.key, app.node_id());
    assert!(!seen.lock().unwrap()["web"].peer.shared);

    // Everything outside the scope stays closed, in both directions.
    assert!(app.dial_tcp(db.node_id(), 22).await.is_err());
    assert!(db.dial_tcp(app.node_id(), 80).await.is_err());
    assert!(app.dial_tcp(web.node_id(), 5432).await.is_err());
    assert!(web.dial_tcp(app.node_id(), 80).await.is_err());
    exchange(&mut own).await.unwrap();
    assert!(cluster.control.state.lock().unwrap().withdrawn.is_empty());
    cluster.stop(vec![db, web, app]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn narrowing_and_ending_a_share_cut_open_connections() {
    let cluster = Cluster::start(false).await;
    let db = cluster.node(X, "db").await;
    let web = cluster.node(X, "web").await;
    let app = cluster.node(Y, "app").await;
    let seen = echo(&db, 5432).await;
    echo(&db, 8080).await;
    cluster
        .control
        .share(db.node_id(), &["tcp:5432", "tcp:8080", "udp:5432"]);
    let mut own = dial(&web, db.node_id(), 5432, 10).await;
    let mut first = dial(&app, db.node_id(), 5432, 10).await;
    let mut second = dial(&app, db.node_id(), 8080, 10).await;
    let udp = app.dial_udp(db.node_id(), 5432).await.unwrap();
    udp.send(b"hello").unwrap();
    let answer = tokio::time::timeout(Duration::from_secs(5), udp.recv()).await;
    assert_eq!(answer.unwrap().as_deref(), Some(&b"hello"[..]));

    // The receiving node is not told, so only the shared node can enforce it.
    let version = *cluster.control.versions[Y].borrow();
    {
        let mut state = cluster.control.state.lock().unwrap();
        state.share = Some((
            db.node_id(),
            serde_json::from_value(json!(["tcp:5432", "udp:5432"])).unwrap(),
        ));
    }
    let lead = cluster.control.lead(db.node_id());
    lead.send_modify(|lead| *lead += 1);
    assert!(ended(&mut second).await < Duration::from_secs(5));
    exchange(&mut first).await.unwrap();

    cluster.control.state.lock().unwrap().share = None;
    lead.send_modify(|lead| *lead += 1);
    until("the end of the stream on the shared node", 5, || {
        seen.lock().unwrap()["app-lab"].open == 0
    })
    .await;
    assert!(exchange(&mut first).await.is_err());
    assert_eq!(*cluster.control.versions[Y].borrow(), version);
    // The shared node no longer has a path to say goodbye on; the receiver's
    // own map ends its side.
    cluster.control.bump(Y);
    assert!(ended(&mut first).await < Duration::from_secs(5));
    let closed = tokio::time::timeout(Duration::from_secs(5), udp.recv()).await;
    assert_eq!(closed.expect("the UDP association stayed open"), None);
    assert_eq!(names(&db), [entry("web", false)]);
    exchange(&mut own).await.unwrap();
    assert!(app.dial_tcp(db.node_id(), 5432).await.is_err());
    cluster.stop(vec![db, web, app]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_reconnect_of_the_shared_node_does_not_disturb_the_receiver() {
    let mut cluster = Cluster::start(false).await;
    let db = cluster.node(X, "db").await;
    let app = cluster.node(Y, "app").await;
    echo(&db, 5432).await;
    cluster.control.share(db.node_id(), &["tcp:5432"]);
    let mut stream = dial(&app, db.node_id(), 5432, 10).await;

    let registered = |node: &Node| {
        matches!(
            node.status().state,
            latchet_core::node::ConnectionState::Registered
        )
    };
    cluster.stop_control();
    until("the outage", 20, || !registered(&db) && !registered(&app)).await;
    cluster.serve().await;
    until("the reconnect", 30, || registered(&db) && registered(&app)).await;
    // Long enough for a map that would take the peer away.
    for _ in 0..20 {
        assert_eq!(names(&app), [entry("db-acme", false)]);
        assert_eq!(names(&db), [entry("app-lab", true)]);
        tokio::time::sleep(Duration::from_millis(100)).await;
    }
    exchange(&mut stream).await.unwrap();
    assert!(cluster.control.state.lock().unwrap().withdrawn.is_empty());
    cluster.stop(vec![db, app]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn foreign_peers_are_dropped_when_the_ticket_expires_without_a_new_map() {
    let mut cluster = Cluster::start(false).await;
    let db = cluster.node(X, "db").await;
    let web = cluster.node(X, "web").await;
    let app = cluster.node(Y, "app").await;
    let seen = echo(&db, 5432).await;
    let _own = dial(&web, db.node_id(), 5432, 10).await;
    cluster.control.state.lock().unwrap().ticket_secs = 12;
    cluster.control.share(db.node_id(), &["tcp:5432"]);
    let _stream = dial(&app, db.node_id(), 5432, 10).await;
    cluster.control.state.lock().unwrap().frozen = true;
    cluster.stop_control();
    let version = db.map_version();
    let open = |name: &str| seen.lock().unwrap()[name].open;
    assert_eq!((open("app-lab"), open("web")), (1, 1));

    until("the end of the foreign stream", 20, || open("app-lab") == 0).await;
    assert_eq!(open("web"), 1);
    // The node's own network stays, and so does the applied version.
    assert_eq!(names(&db), [entry("web", false)]);
    assert_eq!(db.map_version(), version);
    // The receiver still has its map and is refused all the same.
    assert_eq!(names(&app), [entry("db-acme", false)]);
    assert!(app.dial_tcp(db.node_id(), 5432).await.is_err());

    // The same version brings them back, because nothing changed meanwhile.
    cluster.control.state.lock().unwrap().ticket_secs = 3600;
    cluster.serve().await;
    until("the return of the foreign peer", 40, || {
        names(&db) == [entry("app-lab", true), entry("web", false)]
    })
    .await;
    assert_eq!(db.map_version(), version);
    let _stream = dial(&app, db.node_id(), 5432, 20).await;
    cluster.stop(vec![db, web, app]).await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn networks_without_a_common_relay_meet_on_the_receivers_relay() {
    let cluster = Cluster::start(true).await;
    // Without addresses in the maps the first packets can only use a relay.
    cluster.control.state.lock().unwrap().addresses = false;
    let db = cluster.node(X, "db").await;
    let app = cluster.node(Y, "app").await;
    echo(&db, 5432).await;
    cluster.control.share(db.node_id(), &["tcp:5432"]);
    let _stream = dial(&app, db.node_id(), 5432, 15).await;

    let map = db.netmap().unwrap();
    let relays: Vec<(&str, bool)> = map
        .relays
        .iter()
        .map(|relay| (relay.id.as_str(), relay.shared))
        .collect();
    assert_eq!(relays, [("relay0", false), ("relay1", true)]);
    assert_eq!(app.netmap().unwrap().relays.len(), 1);
    // The added relay answers as fast as the node's own, and is still never
    // chosen as its home.
    for _ in 0..30 {
        let home = {
            let state = cluster.control.state.lock().unwrap();
            let member = state.members.iter().find(|member| member.net == X);
            member.unwrap().home_relay.clone()
        };
        assert_eq!(home.unwrap().as_str(), "relay0");
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    // Ending the share takes the relay away as well.
    cluster.control.share(db.node_id(), &[]);
    until("the end of the share", 5, || {
        let map = db.netmap().unwrap();
        map.relays.len() == 1 && map.peers.is_empty()
    })
    .await;
    until("the receiver's map", 5, || app.peers().is_empty()).await;
    cluster.stop(vec![db, app]).await;
}
