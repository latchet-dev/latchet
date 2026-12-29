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

mod two_networks;

use std::collections::BTreeMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use latchet_core::node::{ConnectionState, Node, NodeConfig};
use latchet_core::session::{PeerInfo, TcpStream};
use latchet_core::state::StateLocation;
use latchet_core::tls::Identity;
use latchet_proto::errors::ErrorCode;
use latchet_proto::identity::{ControlEndpoint, JoinToken, NodeId, NodeName};
use latchet_proto::netmap::Relay;
use latchet_relay::config::RelayConfig;
use serde_json::json;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use two_networks::{control_identity, join_secret, network_id, Control, X, Y};

/// Two networks on one control plane, with real relays.
struct Cluster {
    control: Arc<Control>,
    address: SocketAddr,
    serving: Option<tokio::runtime::Runtime>,
    relays: Vec<latchet_relay::Relay>,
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
        let (runtime, address) = two_networks::serve(Arc::clone(&self.control), self.address).await;
        self.address = address;
        self.serving = Some(runtime);
    }

    fn stop_control(&mut self) {
        self.serving.take().unwrap().shutdown_background();
    }

    async fn node(&self, net: usize, name: &str) -> Node {
        Node::start(self.config(net, name)).await.unwrap()
    }

    fn config(&self, net: usize, name: &str) -> NodeConfig {
        let mut config = NodeConfig::new(StateLocation::Memory);
        config.token = Some(JoinToken::new(
            ControlEndpoint::parse(&self.address.to_string()).unwrap(),
            NodeId::from_bytes(control_identity().node_key()),
            join_secret(net),
        ));
        config.name = Some(NodeName::parse(name).unwrap());
        config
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
    // An address that a node reports meanwhile would tell it too.
    cluster.control.state.lock().unwrap().frozen = true;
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

/// A device keeps what belongs to a network under its id, so a server that
/// takes the id of another network would get what is kept for that one.
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn a_node_does_not_follow_its_server_into_another_network() {
    let mut cluster = Cluster::start(false).await;
    let known = cluster.config(X, "known").with_network(network_id(Y));
    let refused = Node::start(known).await.expect_err("another network");
    assert_eq!(refused.code, ErrorCode::NetmapInvalid);

    let node = cluster.node(X, "db").await;
    cluster.stop_control();
    for member in &mut cluster.control.state.lock().unwrap().members {
        member.net = Y;
    }
    cluster.serve().await;
    until("the refusal", 60, || {
        matches!(node.status().state, ConnectionState::Failed(_))
    })
    .await;
    assert_eq!(node.network().unwrap().id, network_id(X));
    cluster.stop(vec![node]).await;
}
