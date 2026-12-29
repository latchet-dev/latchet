// SPDX-License-Identifier: AGPL-3.0-only
// Copyright 2026 Latchet contributors
//
// This file is part of the Latchet control plane. It is licensed under the GNU
// Affero General Public License version 3; see LICENSE-AGPL.

//! End-to-end tests of the real control listener, the real state and the real
//! node control client: a node joins, is renamed on a conflict, publishes
//! services, reconnects with its stored identity, and sees the policy through
//! its network map. Nothing here substitutes for a component that does not do
//! the work: the client speaks mTLS to the listener and the policy flows
//! through the admin socket.

use std::sync::Arc;
use std::time::Duration;

use latchet_core::control::{
    ControlClient, ControlConfig, ControlEnd, ControlEvent, ControlHandle,
};
use latchet_core::tls::Identity;
use latchet_proto::control::RegisterResult;
use latchet_proto::identity::{JoinToken, NodeName, Tag};
use latchet_proto::netmap::{Netmap, Service};
use latchet_proto::policy::Proto;
use latchet_server::admin;
use latchet_server::control::{Config, ControlServer};
use latchet_server::state::{InitOptions, Server};
use serde_json::json;
use tokio::net::TcpListener;
use tokio::sync::{mpsc, watch};
use tokio::task::JoinHandle;

/// A running control plane with its admin socket.
struct Harness {
    directory: std::path::PathBuf,
    server: Arc<Server>,
    address: std::net::SocketAddr,
    server_key: latchet_proto::identity::NodeId,
    token: Option<String>,
    relay: Option<latchet_server::embedded::EmbeddedRelay>,
    shutdown: watch::Sender<bool>,
    tasks: Vec<JoinHandle<()>>,
    persistence: JoinHandle<()>,
}

impl Harness {
    /// Creates a network in a new directory and starts serving it.
    async fn start(name: &str) -> Self {
        Self::start_with(name, false).await
    }

    /// Creates a network with the relay embedded in the server process.
    async fn start_with_relay(name: &str) -> Self {
        Self::start_with(name, true).await
    }

    async fn start_with(name: &str, relay: bool) -> Self {
        let directory = Self::directory(name);
        // Bind first so the join key carries the port the listener really uses.
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = listener.local_addr().expect("address");
        let mut options = InitOptions::new(
            directory.clone(),
            address.to_string(),
            "127.0.0.1".to_owned(),
        );
        if relay {
            options.relay = Some("127.0.0.1:0".to_owned());
        }
        let report = Server::init(&options).expect("init");
        let mut harness = Self::attach(directory, listener).await;
        harness.token = Some(report.token);
        if relay {
            let relay = latchet_server::embedded::EmbeddedRelay::bind(
                &harness.server.config(),
                harness.server.data_dir(),
                vec![harness
                    .server
                    .keys()
                    .node_id(latchet_server::state::unix_now())],
            )
            .await
            .expect("bind the embedded relay");
            harness
                .server
                .register_embedded_relay(relay.entry().clone())
                .expect("register the embedded relay");
            harness.relay = Some(relay);
        }
        harness
    }

    fn directory(name: &str) -> std::path::PathBuf {
        let directory = std::env::temp_dir().join(format!(
            "latchet-e2e-{name}-{}-{}",
            std::process::id(),
            latchet_server::state::unix_now()
        ));
        let _ = std::fs::remove_dir_all(&directory);
        directory
    }

    /// Reopens an existing data directory, as a server restart would.
    async fn reopen(directory: &std::path::Path) -> Self {
        let listener = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        Self::attach(directory.to_path_buf(), listener).await
    }

    async fn attach(directory: std::path::PathBuf, listener: TcpListener) -> Self {
        let address = listener.local_addr().expect("address");
        let server = Server::open(&directory).expect("open");
        let persistence = server.start_persistence();
        let server_key = server.keys().node_id(latchet_server::state::unix_now());
        let (shutdown, shutdown_rx) = watch::channel(false);
        let keys = server.keys_handle();
        let control = Arc::new(ControlServer::new(
            move || keys.identity(latchet_server::state::unix_now()),
            Arc::clone(&server),
            Config::default(),
        ));
        // The tasks report their own failures; the harness only waits for them.
        let control_shutdown = shutdown_rx.clone();
        let control_task: JoinHandle<()> = tokio::spawn(async move {
            let _ = control.serve(listener, control_shutdown).await;
        });
        let admin_server = Arc::clone(&server);
        let admin_shutdown = shutdown_rx.clone();
        let admin_task: JoinHandle<()> = tokio::spawn(async move {
            let _ = admin::serve(admin_server, admin_shutdown).await;
        });
        // The production server reaps on a one-second timer: that timer is what
        // rebuilds a rate-limited map snapshot and raises the generation again.
        // The harness starts the control server directly, so it must drive the
        // same timer, or an idle watched connection can wait forever for a map.
        let reaper_server = Arc::clone(&server);
        let mut reaper_shutdown = shutdown_rx;
        let reaper_task: JoinHandle<()> = tokio::spawn(async move {
            let mut tick = tokio::time::interval(Duration::from_millis(100));
            loop {
                tokio::select! {
                    _ = tick.tick() => {
                        let _ = reaper_server.reap();
                    }
                    _ = reaper_shutdown.changed() => break,
                }
            }
        });
        // The socket file exists a moment before the server listens on it, so wait
        // for a connection, not for the file.
        let socket = admin::socket_path(&directory);
        let mut listening = false;
        for _ in 0..500 {
            listening = std::os::unix::net::UnixStream::connect(&socket).is_ok();
            if listening {
                break;
            }
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
        assert!(listening, "the admin socket must accept connections");
        Self {
            directory,
            server,
            address,
            server_key,
            token: None,
            relay: None,
            shutdown,
            tasks: vec![control_task, admin_task, reaper_task],
            persistence,
        }
    }

    fn admin(&self, command: &str, params: serde_json::Value) -> serde_json::Value {
        admin::request_blocking(&self.directory, command, params).expect("admin command")
    }

    /// The join key of a harness created by init.
    fn token(&self) -> &str {
        self.token
            .as_deref()
            .expect("this harness was created from a fresh network")
    }

    fn config(&self, token: &str, identity: Arc<Identity>) -> ControlConfig {
        let token = JoinToken::parse(token).expect("join key");
        ControlConfig::from_token(&token, identity)
    }

    /// The configuration a restarted node uses: the stored server endpoint and
    /// key, its own identity, and no join key to send again.
    fn reconnect_config(&self, identity: Arc<Identity>) -> ControlConfig {
        let mut config = ControlConfig::from_saved(
            latchet_proto::identity::ControlEndpoint::parse(&self.address.to_string())
                .expect("endpoint"),
            Vec::new(),
            self.server_key,
            identity,
        );
        config.hostname = "test-host".to_owned();
        config.os = "linux".to_owned();
        config.arch = "x86_64".to_owned();
        config.version = "0.1.0".to_owned();
        config
    }

    async fn stop(mut self) {
        self.stop_serving().await;
        let _ = std::fs::remove_dir_all(&self.directory);
    }

    /// Stops serving but keeps the data directory, for a restart test.
    async fn shutdown_keep_data(mut self) -> std::path::PathBuf {
        self.stop_serving().await;
        self.directory.clone()
    }

    async fn stop_serving(&mut self) {
        self.server.stop_registrations();
        self.persistence.abort();
        let _ = self.shutdown.send(true);
        if let Some(relay) = self.relay.take() {
            relay.shutdown_handle().shutdown();
            let _ = tokio::time::timeout(Duration::from_secs(5), relay.shutdown()).await;
        }
        for task in self.tasks.drain(..) {
            let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
        }
        // The binary flushes the batched state on a graceful shutdown; a
        // harness that only dropped its tasks would lose the writes the
        // background persistence step had not made yet, and a restart test
        // would then read an older document than the one it observed.
        let _ = self.server.save();
    }
}

/// One connected node under test.
struct Node {
    handle: ControlHandle,
    events: mpsc::Receiver<ControlEvent>,
    task: JoinHandle<ControlEnd>,
}

impl Node {
    async fn start(config: ControlConfig) -> (Self, RegisterResult) {
        let (events_tx, mut events) = mpsc::channel(16);
        let (handle, task) = ControlClient::new(config).start(events_tx);
        let task = tokio::spawn(task);
        let mut result = None;
        for _ in 0..10 {
            match next_event(&mut events).await {
                ControlEvent::Identity(identity) => result = Some(identity),
                ControlEvent::State(latchet_core::control::ControlState::Registered { .. })
                    if result.is_some() =>
                {
                    break;
                }
                ControlEvent::NetmapRejected(error) => panic!("rejected map: {error}"),
                _ => {}
            }
        }
        let result = result.expect("the register result");
        (
            Self {
                handle,
                events,
                task,
            },
            result,
        )
    }

    async fn netmap(&mut self) -> Netmap {
        for _ in 0..20 {
            if let ControlEvent::Netmap(map) = next_event(&mut self.events).await {
                return Arc::unwrap_or_clone(map);
            }
        }
        panic!("no network map arrived");
    }

    async fn shutdown(self) {
        // Dropping the handle closes the command channel as well, so the client
        // stops even if the shutdown message itself could not be queued.
        self.handle.shutdown();
        drop(self.handle);
        let _ = tokio::time::timeout(Duration::from_secs(5), self.task).await;
    }
}

async fn next_event(events: &mut mpsc::Receiver<ControlEvent>) -> ControlEvent {
    tokio::time::timeout(Duration::from_secs(10), events.recv())
        .await
        .expect("an event within ten seconds")
        .expect("the event channel stays open")
}

fn node_identity() -> Arc<Identity> {
    Arc::new(Identity::generate().expect("identity"))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_registers_publishes_services_and_receives_its_map() {
    let harness = Harness::start("join").await;
    let (node, result) = Node::start(harness.config(harness.token(), node_identity())).await;
    assert!(!result.name.as_str().is_empty());
    assert!(!result.network.suffix.is_empty());
    let mut node = node;
    node.handle
        .set_services(
            vec![Service {
                proto: Proto::Tcp,
                port: 8000,
                available: None,
            }],
            Default::default(),
        )
        .await
        .expect("set_services");
    let map = node.netmap().await;
    assert_eq!(map.self_node.name, result.name);
    assert_eq!(
        map.self_node.ip6,
        latchet_proto::names::node_ip6(&result.network.id, &map.self_node.key)
    );
    assert!(map.peers.is_empty());
    let listed = harness.admin("node.list", json!({}));
    let nodes = listed["nodes"].as_array().expect("nodes");
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0]["online"], true);
    assert_eq!(nodes[0]["services"][0]["port"], 8000);
    node.shutdown().await;
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delegating_node_mints_a_child_that_disappears_with_it() {
    let harness = Harness::start("delegation").await;
    let created = harness.admin(
        "key.create",
        json!({
            "tags": ["orchestrator"],
            // The parent's own lifetime caps the child's: the child never
            // outlives the orchestrator even though its token asked for longer.
            "ttl_secs": 120,
            "reusable": true,
            "delegable": {"tags": ["agent", "sandbox"], "max_ttl": 600, "max_children": 2},
        }),
    );
    let parent_token = created["token"].as_str().expect("token").to_owned();
    let (parent, parent_result) = Node::start(harness.config(&parent_token, node_identity())).await;

    // Mint a child token through the real control channel.
    let minted = parent
        .handle
        .mint_child_key(vec![Tag::parse("agent").expect("tag")], 300, 1, false)
        .await
        .expect("mint a child token");
    assert!(minted.token.starts_with("latchet1."));
    assert_eq!(minted.expires_at, parent_result.expires_at);

    // The child joins with it, is ephemeral and expires with the parent.
    let (child, child_result) = Node::start(harness.config(&minted.token, node_identity())).await;
    assert!(child_result.expires_at.is_some());
    assert_eq!(child_result.expires_at, parent_result.expires_at);

    // A node without a delegable key cannot mint, and a child cannot delegate.
    let error = child
        .handle
        .mint_child_key(vec![Tag::parse("agent").expect("tag")], 60, 1, false)
        .await
        .expect_err("a child may not delegate");
    assert_eq!(
        error.code,
        latchet_proto::errors::ErrorCode::DelegationDenied
    );

    // The administration output shows the relation.
    let listed = harness.admin("node.list", json!({}));
    let rows = listed["nodes"].as_array().expect("nodes");
    let parent_row = rows
        .iter()
        .find(|row| row["name"] == parent_result.name.as_str())
        .expect("the parent row");
    let child_row = rows
        .iter()
        .find(|row| row["name"] == child_result.name.as_str())
        .expect("the child row");
    assert!(parent_row["delegable"].is_object());
    assert_eq!(child_row["parent"], parent_result.name.as_str());
    assert_eq!(
        parent_row["children"].as_array().expect("children"),
        &vec![json!(child_result.name.as_str())]
    );

    // Removing the parent removes the child at once, inside the five second
    // rule the specification gives peers to drop a removed node.
    harness.admin("node.remove", json!({"name": parent_result.name.as_str()}));
    let deadline = std::time::Instant::now() + Duration::from_secs(5);
    loop {
        let listed = harness.admin("node.list", json!({}));
        let rows = listed["nodes"].as_array().cloned().unwrap_or_default();
        let child_gone = !rows
            .iter()
            .any(|row| row["name"] == child_result.name.as_str());
        if child_gone {
            break;
        }
        assert!(
            std::time::Instant::now() < deadline,
            "the child was still listed five seconds after the parent was removed"
        );
        tokio::time::sleep(Duration::from_millis(100)).await;
    }

    child.shutdown().await;
    parent.shutdown().await;
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_delegating_node_can_revoke_its_child_key_over_control() {
    let harness = Harness::start("revoke-child-key-e2e").await;
    let created = harness.admin(
        "key.create",
        json!({
            "tags": ["orchestrator"],
            "reusable": true,
            "delegable": {"tags": ["agent"], "max_ttl": 600, "max_children": 1},
        }),
    );
    let parent_token = created["token"].as_str().expect("token").to_owned();
    let (parent, _) = Node::start(harness.config(&parent_token, node_identity())).await;
    let (other, _) = Node::start(harness.config(harness.token(), node_identity())).await;

    let minted = parent
        .handle
        .mint_child_key(vec![Tag::parse("agent").expect("tag")], 300, 1, false)
        .await
        .expect("mint child key");
    let key_id = minted.key_id.clone().expect("key_id");
    assert!(key_id.starts_with('k'), "{key_id}");

    // Another node cannot revoke this parent's child key.
    let err = other
        .handle
        .revoke_child_key(key_id.clone())
        .await
        .expect_err("non-parent must not revoke");
    assert_eq!(err.code, latchet_proto::errors::ErrorCode::NotFound);

    // Slot is full while the unused child key is live.
    let full = parent
        .handle
        .mint_child_key(vec![Tag::parse("agent").expect("tag")], 300, 1, false)
        .await
        .expect_err("slot full");
    assert_eq!(full.code, latchet_proto::errors::ErrorCode::DelegationLimit);

    // Parent revokes its child key (idempotent on repeat) and frees the slot.
    parent
        .handle
        .revoke_child_key(key_id.clone())
        .await
        .expect("revoke child key");
    parent
        .handle
        .revoke_child_key(key_id)
        .await
        .expect("idempotent revoke");

    // Replacement key mints cleanly now that the slot is free.
    let replacement = parent
        .handle
        .mint_child_key(vec![Tag::parse("agent").expect("tag")], 300, 1, false)
        .await
        .expect("mint replacement");
    assert_ne!(replacement.key_id, minted.key_id);

    other.shutdown().await;
    parent.shutdown().await;
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_second_node_asking_for_a_taken_name_gets_a_suffix() {
    let harness = Harness::start("name-conflict").await;
    let first = harness.config(harness.token(), node_identity());
    // Both nodes ask for the same name; the second must be renamed. Names are
    // requested in the register parameters, so a shared helper sets them.
    let mut first_config = first;
    first_config.requested_name = Some(NodeName::parse("api").expect("name"));
    let (first_node, first_result) = Node::start(first_config).await;
    let mut second_config = harness.config(harness.token(), node_identity());
    second_config.requested_name = Some(NodeName::parse("api").expect("name"));
    let (second_node, second_result) = Node::start(second_config).await;
    assert_eq!(first_result.name.as_str(), "api");
    assert_eq!(second_result.name.as_str(), "api-2");
    // The two nodes see each other because the starter policy allows everything.
    let mut second_node = second_node;
    let map = second_node.netmap().await;
    assert_eq!(map.peers.len(), 1);
    assert_eq!(map.peers[0].name, first_result.name);
    first_node.shutdown().await;
    second_node.shutdown().await;
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_reconnecting_node_keeps_its_identity_without_a_secret() {
    let harness = Harness::start("reconnect").await;
    let identity = node_identity();
    let (first, first_result) =
        Node::start(harness.config(harness.token(), Arc::clone(&identity))).await;
    first.shutdown().await;
    // The server marks the node offline when its connection closes; the
    // listener notices the close asynchronously.
    let mut online_after_disconnect = true;
    // A loaded machine may need a moment before the listener notices the close.
    for _ in 0..250 {
        let listed = harness.admin("node.list", json!({}));
        online_after_disconnect = listed["nodes"][0]["online"].as_bool().unwrap_or(true);
        if !online_after_disconnect {
            break;
        }
        tokio::time::sleep(Duration::from_millis(20)).await;
    }
    assert!(!online_after_disconnect, "the node must be marked offline");

    // A restarted node presents its stored identity and no join key.
    let (second, second_result) = Node::start(harness.reconnect_config(identity)).await;
    assert_eq!(second_result.name, first_result.name);
    let mut second = second;
    let map = second.netmap().await;
    assert_eq!(map.self_node.name, first_result.name);
    let listed = harness.admin("node.list", json!({}));
    assert_eq!(listed["nodes"].as_array().expect("nodes").len(), 1);
    second.shutdown().await;
    harness.stop().await;
}

/// The connection is replaced when the way to the server changes. What a node
/// publishes at that moment must not fail for it, whether the request goes with
/// the old connection or finds none.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_port_is_published_although_its_connection_is_replaced() {
    let harness = Harness::start("replaced-connection").await;
    let secret = JoinToken::parse(harness.token()).expect("token");
    for with_request in [true, false] {
        // Forwards one connection until told to cut it; the node then goes to the
        // address the server gave it.
        let between = TcpListener::bind("127.0.0.1:0").await.expect("bind");
        let address = between.local_addr().expect("address").to_string();
        let token = JoinToken::new(
            latchet_proto::identity::ControlEndpoint::parse(&address).expect("endpoint"),
            harness.server_key,
            secret.secret().clone(),
        );
        let (cut, cutting) = tokio::sync::oneshot::channel::<()>();
        let server = harness.address;
        let forwarding = tokio::spawn(async move {
            let (mut near, _) = between.accept().await.expect("the node connects");
            let mut far = tokio::net::TcpStream::connect(server)
                .await
                .expect("server");
            tokio::select! {
                _ = tokio::io::copy_bidirectional(&mut near, &mut far) => return,
                _ = cutting => {}
            }
            if with_request {
                let _ = near.readable().await;
            }
        });
        let mut config =
            latchet_core::node::NodeConfig::new(latchet_core::state::StateLocation::Memory);
        config.token = Some(token);
        let node = latchet_core::node::Node::start(config).await.expect("node");
        cut.send(()).expect("the connection is there");
        let offline = || node.status().state != latchet_core::node::ConnectionState::Registered;
        for _ in 0..5000 {
            if with_request || offline() {
                break;
            }
            tokio::time::sleep(Duration::from_millis(1)).await;
        }
        assert!(with_request || offline(), "the connection ends");
        let _listener = tokio::time::timeout(Duration::from_secs(10), node.listen_tcp(8080))
            .await
            .expect("in time")
            .expect("published on the next connection");
        let _ = node.shutdown().await;
        forwarding.await.expect("forwarding");
    }
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_applied_policy_changes_the_maps_and_minimises_them() {
    let harness = Harness::start("policy").await;
    // One join key per role, so the tags come from the server.
    let agent_key = harness.admin("key.create", json!({ "tags": ["agent"], "reusable": true }));
    let db_key = harness.admin("key.create", json!({ "tags": ["db"], "reusable": true }));
    let agent_token = agent_key["token"].as_str().expect("token").to_owned();
    let db_token = db_key["token"].as_str().expect("token").to_owned();

    let (agent, agent_result) = Node::start(harness.config(&agent_token, node_identity())).await;
    let (database, db_result) = Node::start(harness.config(&db_token, node_identity())).await;
    let (other, other_result) = Node::start(harness.config(harness.token(), node_identity())).await;
    assert_eq!(agent_result.tags.len(), 1);
    assert_eq!(db_result.tags.len(), 1);
    assert!(other_result.tags.is_empty());

    // Before the change the starter policy lets everyone see everyone. Maps
    // are pushed as each node registers, so wait for the complete one.
    let mut agent = agent;
    let mut starter = None;
    for _ in 0..20 {
        let candidate = agent.netmap().await;
        if candidate.peers.len() == 2 {
            starter = Some(candidate);
            break;
        }
    }
    assert!(
        starter.is_some(),
        "all three nodes must be visible before the change"
    );

    let proposal = harness.admin(
        "policy.propose",
        json!({
            "policy": serde_json::json!({
                "rules": [
                    { "src": ["tag:agent"], "dst": ["tag:db"], "ports": ["tcp:5432"] }
                ],
                "tests": [
                    { "src": "tag:agent", "dst": "tag:db", "port": "tcp:5432", "expect": "allow" },
                    { "src": "tag:agent", "dst": "tag:db", "port": "tcp:22", "expect": "deny" }
                ],
                "endpoints": []
            })
            .to_string(),
        }),
    );
    let id = proposal["id"].as_u64().expect("proposal id");
    assert_eq!(
        proposal["widening"], false,
        "removing reachability is narrowing"
    );
    let diff = harness.admin("policy.diff", json!({ "id": id }));
    let sha = diff["policy_sha256"].as_str().expect("sha").to_owned();
    // Applying needs the explicit confirmation; without it the policy stays.
    let refused = harness.directory.clone();
    let missing = admin::request_blocking(
        &refused,
        "policy.apply",
        json!({ "id": id, "policy_sha256": sha }),
    );
    assert_eq!(
        missing.expect_err("confirmation required").code,
        latchet_proto::errors::ErrorCode::ConfirmationRequired
    );
    harness.admin(
        "policy.apply",
        json!({ "id": id, "policy_sha256": sha, "yes_i_reviewed": id }),
    );

    // The agent now sees only the database, with the compiled allow list.
    let mut map = None;
    for _ in 0..20 {
        let candidate = agent.netmap().await;
        if candidate.peers.len() == 1 {
            map = Some(candidate);
            break;
        }
    }
    let map = map.expect("the minimised map");
    assert_eq!(map.peers[0].name, db_result.name);
    assert_eq!(
        map.peers[0].allow_out.as_slice(),
        &[latchet_proto::policy::PortSpec::tcp(5432)]
    );
    assert!(map.peers[0].allow_in.is_empty());
    assert!(!map.peers.iter().any(|peer| peer.name == other_result.name));

    // The database sees the agent as a peer that may reach it on 5432. Maps
    // queued from before the change are still delivered first, so wait for the
    // one that carries the new policy.
    let mut database = database;
    let mut db_map = None;
    for _ in 0..20 {
        let candidate = database.netmap().await;
        if candidate.peers.len() == 1
            && candidate.peers[0].allow_in.as_slice()
                == [latchet_proto::policy::PortSpec::tcp(5432)]
        {
            db_map = Some(candidate);
            break;
        }
    }
    let db_map = db_map.expect("the database map under the new policy");
    assert_eq!(db_map.peers[0].name, agent_result.name);

    // The unrelated node is invisible in both directions once the new policy
    // has been applied to its map.
    let mut other = other;
    let mut other_map = None;
    for _ in 0..20 {
        let candidate = other.netmap().await;
        if candidate.peers.is_empty() {
            other_map = Some(candidate);
            break;
        }
    }
    assert!(other_map.is_some(), "the unrelated node must see no peers");

    agent.shutdown().await;
    database.shutdown().await;
    other.shutdown().await;
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn removal_push_reports_a_terminal_error_without_reconnecting() {
    let harness = Harness::start("remove-active").await;
    let (mut node, result) = Node::start(harness.config(harness.token(), node_identity())).await;
    node.netmap().await;
    harness.admin("node.remove", json!({ "name": result.name.as_str() }));
    loop {
        match next_event(&mut node.events).await {
            ControlEvent::State(latchet_core::control::ControlState::Failed(error)) => {
                assert_eq!(error.code, latchet_proto::errors::ErrorCode::NodeRemoved);
                break;
            }
            ControlEvent::State(latchet_core::control::ControlState::Reconnecting { .. }) => {
                panic!("the removed node attempted to reconnect");
            }
            ControlEvent::NetmapRejected(error) => panic!("reported as map rejection: {error}"),
            _ => {}
        }
    }
    let end = tokio::time::timeout(Duration::from_secs(5), node.task)
        .await
        .unwrap()
        .unwrap();
    assert!(
        matches!(end, ControlEnd::MembershipEnded(error) if error.code == latchet_proto::errors::ErrorCode::NodeRemoved)
    );
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_removed_node_has_to_join_again_with_a_secret() {
    let harness = Harness::start("removed").await;
    let identity = node_identity();
    let (node, result) = Node::start(harness.config(harness.token(), Arc::clone(&identity))).await;
    node.shutdown().await;
    harness.admin("node.remove", json!({ "name": result.name.as_str() }));
    // The same identity without a secret is refused with node_removed, and the
    // client reports it as a permanent failure instead of retrying.
    let (events_tx, mut events) = mpsc::channel(8);
    let (_handle, task) = ControlClient::new(harness.reconnect_config(identity)).start(events_tx);
    let task = tokio::spawn(task);
    let mut failure = None;
    for _ in 0..10 {
        if let ControlEvent::State(latchet_core::control::ControlState::Failed(error)) =
            next_event(&mut events).await
        {
            failure = Some(error);
            break;
        }
    }
    assert_eq!(
        failure.expect("a permanent failure").code,
        latchet_proto::errors::ErrorCode::NodeRemoved
    );
    let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_whose_first_join_the_server_dropped_joins_on_a_later_attempt() {
    let mut harness = Harness::start("dropped-join").await;
    // Without its writer the server gives up on the registration, as it does
    // when a burst of joins keeps the writer busy.
    harness.persistence.abort();
    let token = JoinToken::parse(harness.token()).expect("token");
    let config = latchet_core::node::NodeConfig::new(latchet_core::state::StateLocation::Memory)
        .with_token(token);
    let join = tokio::spawn(latchet_core::node::Node::start(config));
    tokio::time::sleep(Duration::from_millis(5500)).await;
    harness.persistence = harness.server.start_persistence();
    let node = join.await.expect("task").expect("the node joins");
    node.shutdown().await.expect("shutdown");
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registered_node_sending_a_join_secret_is_rejected() {
    // The specification forbids a join key on a reconnect, and the server
    // must say so instead of silently accepting it.
    let harness = Harness::start("secret-on-reconnect").await;
    let identity = node_identity();
    let (node, _result) = Node::start(harness.config(harness.token(), Arc::clone(&identity))).await;
    node.shutdown().await;
    let (events_tx, mut events) = mpsc::channel(8);
    let (_handle, task) =
        ControlClient::new(harness.config(harness.token(), Arc::clone(&identity))).start(events_tx);
    let task = tokio::spawn(task);
    let mut retried = false;
    for _ in 0..10 {
        if let ControlEvent::State(latchet_core::control::ControlState::Reconnecting { .. }) =
            next_event(&mut events).await
        {
            retried = true;
            break;
        }
    }
    assert!(
        retried,
        "a rejected reconnect must be retried as a transient error"
    );
    let _ = tokio::time::timeout(Duration::from_secs(5), task).await;
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn the_state_survives_a_server_restart() {
    let harness = Harness::start("restart").await;
    let token = harness.token.clone().expect("token");
    let identity = node_identity();
    let (node, first) = Node::start(harness.config(&token, Arc::clone(&identity))).await;
    node.shutdown().await;
    let policy_before = harness.admin("policy.show", json!({}));
    let directory = harness.shutdown_keep_data().await;

    // A restarted server reloads the same nodes, the same network and the same
    // effective policy, and every node starts offline.
    let restarted = Harness::reopen(&directory).await;
    let listed = restarted.admin("node.list", json!({}));
    let nodes = listed["nodes"].as_array().expect("nodes");
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0]["name"], first.name.as_str());
    assert_eq!(nodes[0]["online"], false);
    let policy_after = restarted.admin("policy.show", json!({}));
    assert_eq!(policy_after["sha256"], policy_before["sha256"]);
    assert_eq!(policy_after["document"], policy_before["document"]);

    // The node reconnects with its stored identity and keeps its address.
    let (reconnected, second) = Node::start(restarted.reconnect_config(identity)).await;
    assert_eq!(second.name, first.name);
    let listed = restarted.admin("node.list", json!({}));
    assert_eq!(listed["nodes"][0]["online"], true);
    let mut reconnected = reconnected;
    let map = reconnected.netmap().await;
    assert_eq!(map.self_node.name, first.name);
    reconnected.shutdown().await;
    let directory = restarted.shutdown_keep_data().await;
    let _ = std::fs::remove_dir_all(&directory);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_node_sees_the_embedded_relay_in_its_netmap() {
    use latchet_proto::relay::{Hello, RelayMessage};

    let harness = Harness::start_with_relay("embedded-relay").await;
    let relay = harness.relay.as_ref().expect("the embedded relay");
    let relay_key = relay.key();
    let entry = relay.entry().clone();
    // The startup lines are what the lab parses instead of registering the
    // relay by hand.
    let lines = relay.startup_lines();
    assert_eq!(
        lines[0],
        format!(
            "{}{}",
            latchet_server::embedded::RELAY_KEY_LINE,
            relay_key.to_hex()
        )
    );
    assert!(lines[1].starts_with(latchet_server::embedded::RELAY_UDP_LINE));
    assert!(lines[2].starts_with(latchet_server::embedded::RELAY_TCP_LINE));
    let printed_udp: std::net::SocketAddr = lines[1]
        .strip_prefix(latchet_server::embedded::RELAY_UDP_LINE)
        .expect("udp line")
        .parse()
        .expect("the udp line carries an address");
    assert_eq!(
        printed_udp,
        std::net::SocketAddr::from((entry.udp[0].ip(), entry.udp[0].port()))
    );

    let (node, result) = Node::start(harness.config(harness.token(), node_identity())).await;
    let mut node = node;
    let map = node.netmap().await;
    assert_eq!(
        map.relays.len(),
        1,
        "the map carries exactly the embedded relay"
    );
    let mapped = &map.relays[0];
    assert_eq!(
        mapped.id.as_str(),
        latchet_server::embedded::EMBEDDED_RELAY_ID
    );
    assert_eq!(
        mapped.key, relay_key,
        "the map carries the relay public key"
    );
    assert_eq!(mapped.udp, entry.udp);
    assert_eq!(mapped.tcp, entry.tcp);
    assert_eq!(mapped.region, "default");
    assert_eq!(mapped.udp[0].ip(), std::net::Ipv4Addr::LOCALHOST);
    assert!(mapped.udp[0].port() > 0);
    assert!(map.peers.is_empty(), "the node is alone in this network");
    let _ = result;

    // The relay really listens on the advertised UDP address: a HELLO is
    // answered with a CHALLENGE carrying the address the relay saw.
    let hello = RelayMessage::Hello(Hello {
        nonce: [0x66; 16],
        node: latchet_proto::identity::NodeId::from_slice(&[9u8; 32]).expect("node id"),
    })
    .encode()
    .expect("hello");
    let socket = tokio::net::UdpSocket::bind("127.0.0.1:0")
        .await
        .expect("probe socket");
    socket
        .send_to(&hello, mapped.udp[0].to_string())
        .await
        .expect("send hello");
    let mut buffer = [0u8; 512];
    let (read, _from) = tokio::time::timeout(Duration::from_secs(5), socket.recv_from(&mut buffer))
        .await
        .expect("the relay must answer")
        .expect("receive");
    match RelayMessage::decode(&buffer[..read]).expect("relay message") {
        RelayMessage::Challenge(challenge) => {
            assert!(challenge.observed_addr.port() > 0);
        }
        other => panic!("unexpected relay answer: {other:?}"),
    }

    node.shutdown().await;
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn an_embedded_relay_refuses_a_busy_address() {
    let directory = Harness::directory("busy-relay");
    // init does not bind the control address, so a concrete port keeps the join
    // token valid; only the relay address is under test here.
    let options = InitOptions::new(
        directory.clone(),
        "127.0.0.1:7399".to_owned(),
        "127.0.0.1".to_owned(),
    );
    Server::init(&options).expect("init");
    let server = Server::open(&directory).expect("open");
    let server_key = server.keys().node_id(latchet_server::state::unix_now());
    let mut config = server.config();

    // A UDP listener already owns the port: binding the relay must fail rather
    // than leave the control plane running without its configured relay.
    let occupied = std::net::UdpSocket::bind("127.0.0.1:0").expect("occupy a udp port");
    let occupied_address = occupied.local_addr().expect("address");
    config.relay = Some(occupied_address.to_string());
    let error =
        latchet_server::embedded::EmbeddedRelay::bind(&config, &directory, vec![server_key])
            .await
            .expect_err("a busy relay address must be refused");
    assert_eq!(error.code, latchet_proto::errors::ErrorCode::IoError);
    assert!(
        error.message.contains("embedded relay could not bind"),
        "the error must name the relay bind: {}",
        error.message
    );
    assert!(error.hint.contains("--relay"));

    // The TCP fallback can be the busy side even when UDP is free.
    let occupied_tcp = std::net::TcpListener::bind("127.0.0.1:0").expect("occupy a tcp port");
    let tcp_address = occupied_tcp.local_addr().expect("address");
    config.relay = Some(tcp_address.to_string());
    let error =
        latchet_server::embedded::EmbeddedRelay::bind(&config, &directory, vec![server_key])
            .await
            .expect_err("a busy tcp fallback address must be refused");
    assert_eq!(error.code, latchet_proto::errors::ErrorCode::IoError);

    let _ = std::fs::remove_dir_all(&directory);
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_server_without_an_embedded_relay_registers_none() {
    let harness = Harness::start("no-relay").await;
    assert!(harness.relay.is_none());
    let (node, _result) = Node::start(harness.config(harness.token(), node_identity())).await;
    let mut node = node;
    let map = node.netmap().await;
    assert!(
        map.relays.is_empty(),
        "a server without an embedded relay must not put one in the map"
    );
    let listed = harness.admin("relay.list", json!({}));
    assert_eq!(listed["relays"].as_array().expect("relays").len(), 0);
    node.shutdown().await;
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_registered_node_reconnects_to_the_restored_second_address() {
    let primary_dir = Harness::directory("cold-standby-primary");
    let standby_dir = Harness::directory("cold-standby-standby");
    let listener = TcpListener::bind("127.0.0.1:0")
        .await
        .expect("bind primary");
    let address = listener.local_addr().expect("primary address");
    let standby_addr = std::net::SocketAddr::from(([127, 0, 0, 2], address.port()));
    let mut options = InitOptions::new(
        primary_dir.clone(),
        address.to_string(),
        "127.0.0.1".to_owned(),
    );
    options.advertise_extra = vec!["127.0.0.2".to_owned()];
    Server::init(&options).expect("init");

    drop(listener);
    // Stopping the in-process listener leaves its accepted connections alive.
    // Use the binary so exiting the primary closes those sockets too.
    struct Primary(std::process::Child);
    impl Drop for Primary {
        fn drop(&mut self) {
            let _ = self.0.kill();
            let _ = self.0.wait();
        }
    }
    let primary = Primary(
        std::process::Command::new(env!("CARGO_BIN_EXE_latchet-server"))
            .arg("--data")
            .arg(&primary_dir)
            .arg("run")
            .stdout(std::process::Stdio::null())
            .spawn()
            .expect("start primary"),
    );
    let socket = admin::socket_path(&primary_dir);
    tokio::time::timeout(Duration::from_secs(5), async {
        // The file appears at bind, a moment before the server listens on it.
        while tokio::net::UnixStream::connect(&socket).await.is_err() {
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    })
    .await
    .expect("the primary admin socket");
    let join = admin::request_blocking(&primary_dir, "key.create", json!({ "reusable": false }))
        .expect("create a one-use key");
    let token = JoinToken::parse(join["token"].as_str().expect("token")).expect("join key");
    let identity = node_identity();
    let (mut node, joined) = Node::start(ControlConfig::from_token(&token, identity.clone())).await;
    assert_eq!(
        node.netmap().await.self_node.key,
        latchet_proto::identity::NodeId::from_bytes(identity.node_key())
    );
    let backup = primary_dir.join("backup.json");
    admin::request_blocking(&primary_dir, "backup", json!({"out": backup}))
        .expect("backup with the node registered");
    latchet_server::backup::restore(&backup, &standby_dir, false).expect("restore");
    drop(primary);
    std::fs::remove_dir_all(&primary_dir).expect("remove stopped primary data");

    let listener = TcpListener::bind(standby_addr).await.expect("bind standby");
    let standby = Harness::attach(standby_dir, listener).await;
    // The only second registration can come from the standby and the original
    // join key has already been spent.
    let refreshed = tokio::time::timeout(Duration::from_secs(15), async {
        while let Some(event) = node.events.recv().await {
            if let ControlEvent::Identity(identity) = event {
                return identity;
            }
        }
        panic!("control client ended before reconnecting");
    })
    .await
    .expect("identity from the standby");
    assert_eq!(refreshed.name, joined.name);
    let listed = standby.admin("node.list", json!({}));
    let nodes = listed["nodes"].as_array().expect("nodes");
    assert_eq!(nodes.len(), 1);
    assert_eq!(
        nodes[0]["key"],
        latchet_proto::identity::NodeId::from_bytes(identity.node_key()).to_hex()
    );
    assert_eq!(nodes[0]["online"], true);
    node.shutdown().await;
    standby.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn replace_name_key_replaces_existing_node_and_notifies_old_session() {
    let harness = Harness::start("replace-name").await;

    // First node joins as "workstation".
    let k1 = harness.admin("key.create", json!({ "reusable": false }));
    let t1 = JoinToken::parse(k1["token"].as_str().expect("token")).expect("join token");
    let mut c1 = ControlConfig::from_token(&t1, node_identity());
    c1.requested_name = Some(NodeName::parse("workstation").expect("name"));
    let (mut old_node, old_joined) = Node::start(c1).await;
    assert_eq!(old_joined.name.as_str(), "workstation");
    let _ = old_node.netmap().await;

    // An ordinary key (no replace_name) must still get a -2 suffix and never kick old_node.
    let k_plain = harness.admin("key.create", json!({ "reusable": false }));
    let t_plain = JoinToken::parse(k_plain["token"].as_str().expect("token")).expect("join token");
    let mut c_plain = ControlConfig::from_token(&t_plain, node_identity());
    c_plain.requested_name = Some(NodeName::parse("workstation").expect("name"));
    let (plain_node, plain_joined) = Node::start(c_plain).await;
    assert_eq!(plain_joined.name.as_str(), "workstation-2");
    plain_node.shutdown().await;

    // A reusable replace_name key is refused.
    let bad = admin::request_blocking(
        &harness.directory,
        "key.create",
        json!({ "reusable": true, "replace_name": "workstation" }),
    );
    assert!(bad.is_err(), "reusable replace_name key must be refused");

    // A single-use replace_name key replaces the existing "workstation" cleanly
    // and notifies the running old session with a replacement message.
    let k_rep = harness.admin(
        "key.create",
        json!({ "reusable": false, "replace_name": "workstation" }),
    );
    let t_rep = JoinToken::parse(k_rep["token"].as_str().expect("token")).expect("join token");
    let mut c_rep = ControlConfig::from_token(&t_rep, node_identity());
    c_rep.requested_name = Some(NodeName::parse("workstation").expect("name"));
    let (new_node, new_joined) = Node::start(c_rep).await;
    assert_eq!(new_joined.name.as_str(), "workstation");

    let end = tokio::time::timeout(Duration::from_secs(5), old_node.task)
        .await
        .expect("old node ends promptly")
        .expect("task join");
    match end {
        ControlEnd::MembershipEnded(err) => {
            assert_eq!(err.code, latchet_proto::errors::ErrorCode::NodeRemoved);
            assert!(
                err.message.to_ascii_lowercase().contains("replaced"),
                "expected replacement message, got: {err:?}"
            );
        }
        other => panic!("expected MembershipEnded(NodeRemoved), got {other:?}"),
    }

    // Active tagged nodes and delegating nodes must NOT be silently replaced
    // even by a single-use replace_name key; they fall back to `-2`.
    let k_tagged = harness.admin("key.create", json!({ "reusable": false, "tags": ["prod"] }));
    let t_tagged =
        JoinToken::parse(k_tagged["token"].as_str().expect("token")).expect("join token");
    let mut c_tagged = ControlConfig::from_token(&t_tagged, node_identity());
    c_tagged.requested_name = Some(NodeName::parse("prod-gw").expect("name"));
    let (tagged_node, tagged_joined) = Node::start(c_tagged).await;
    assert_eq!(tagged_joined.name.as_str(), "prod-gw");

    let k_rep_tagged = harness.admin(
        "key.create",
        json!({ "reusable": false, "replace_name": "prod-gw" }),
    );
    let t_rep_tagged =
        JoinToken::parse(k_rep_tagged["token"].as_str().expect("token")).expect("join token");
    let mut c_rep_tagged = ControlConfig::from_token(&t_rep_tagged, node_identity());
    c_rep_tagged.requested_name = Some(NodeName::parse("prod-gw").expect("name"));
    let (fallback_tagged, fallback_tagged_joined) = Node::start(c_rep_tagged).await;
    assert_eq!(
        fallback_tagged_joined.name.as_str(),
        "prod-gw-2",
        "tagged active node must not be silently replaced"
    );

    let k_del = harness.admin(
        "key.create",
        json!({ "reusable": false, "delegable": { "max_children": 2, "max_ttl": 300, "tags": ["child"] } }),
    );
    let t_del = JoinToken::parse(k_del["token"].as_str().expect("token")).expect("join token");
    let mut c_del = ControlConfig::from_token(&t_del, node_identity());
    c_del.requested_name = Some(NodeName::parse("parent-box").expect("name"));
    let (del_node, del_joined) = Node::start(c_del).await;
    assert_eq!(del_joined.name.as_str(), "parent-box");

    let k_rep_del = harness.admin(
        "key.create",
        json!({ "reusable": false, "replace_name": "parent-box" }),
    );
    let t_rep_del =
        JoinToken::parse(k_rep_del["token"].as_str().expect("token")).expect("join token");
    let mut c_rep_del = ControlConfig::from_token(&t_rep_del, node_identity());
    c_rep_del.requested_name = Some(NodeName::parse("parent-box").expect("name"));
    let (fallback_del, fallback_del_joined) = Node::start(c_rep_del).await;
    assert_eq!(
        fallback_del_joined.name.as_str(),
        "parent-box-2",
        "delegating active node must not be silently replaced"
    );

    fallback_del.shutdown().await;
    del_node.shutdown().await;
    fallback_tagged.shutdown().await;
    tagged_node.shutdown().await;
    new_node.shutdown().await;
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn duplicate_key_two_active_clients_surface_notice_without_revoking() {
    let harness = Harness::start("dup-key").await;
    let k1 = harness.admin("key.create", json!({ "reusable": false }));
    let t1 = JoinToken::parse(k1["token"].as_str().expect("token")).expect("join token");
    let shared_seed = [0x44u8; 32];
    let id1 = Arc::new(Identity::from_seed(&shared_seed).expect("identity 1"));
    let mut c1 = ControlConfig::from_token(&t1, id1);
    c1.requested_name = Some(NodeName::parse("dup-box").expect("name"));
    let (node1, joined1) = Node::start(c1).await;
    assert_eq!(joined1.name.as_str(), "dup-box");
    assert!(
        joined1.display_notice().is_none(),
        "first live client should have no duplicate notice"
    );

    // Second live client starts with the EXACT same node key (copied state dir).
    let id2 = Arc::new(Identity::from_seed(&shared_seed).expect("identity 2"));
    let mut c2 = ControlConfig::from_token(&t1, id2);
    c2.join_secret = None;
    let (node2, joined2) = Node::start(c2).await;
    let notice = joined2
        .display_notice()
        .expect("second concurrent client with same key must get duplicate-key notice");
    assert!(
        notice.to_ascii_lowercase().contains("duplicate node key"),
        "expected duplicate-key notice, got: {notice}"
    );

    // Presenting the live key again WITH a fresh join key is refused with
    // InvalidParams (transient reconnect state on the client) without consuming
    // the join key or revoking node1.
    let k2 = harness.admin("key.create", json!({ "reusable": false }));
    let t2 = JoinToken::parse(k2["token"].as_str().expect("token")).expect("join token");
    let id3 = Arc::new(Identity::from_seed(&shared_seed).expect("identity 3"));
    let c3 = ControlConfig::from_token(&t2, id3);
    let (events_tx, mut events_rx) = mpsc::channel(32);
    let (handle3, task3) = ControlClient::new(c3).start(events_tx);
    let task3 = tokio::spawn(task3);
    let mut saw_invalid_params = false;
    for _ in 0..10 {
        if let ControlEvent::State(latchet_core::control::ControlState::Reconnecting {
            code: Some(latchet_proto::errors::ErrorCode::InvalidParams),
            ..
        }) = next_event(&mut events_rx).await
        {
            saw_invalid_params = true;
            break;
        }
    }
    assert!(
        saw_invalid_params,
        "live key with fresh join secret must be refused with InvalidParams"
    );
    handle3.shutdown();
    drop(handle3);
    let _ = tokio::time::timeout(Duration::from_secs(5), task3).await;

    // Verify node1 was NEVER revoked and is still online.
    let listed = harness.admin("node.list", json!({}));
    let nodes = listed["nodes"].as_array().expect("nodes array");
    assert_eq!(nodes.len(), 1);
    assert_eq!(nodes[0]["name"].as_str(), Some("dup-box"));
    assert_eq!(nodes[0]["online"].as_bool(), Some(true));

    // Verify k2 was NOT burned (a different fresh node can still join with it).
    let (fresh_node, fresh_joined) =
        Node::start(ControlConfig::from_token(&t2, node_identity())).await;
    assert!(!fresh_joined.name.as_str().is_empty());
    fresh_node.shutdown().await;

    node2.shutdown().await;
    node1.shutdown().await;
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn same_key_ephemeral_replacement_reclaims_name_and_evicts_old_session() {
    let harness = Harness::start("ephemeral-replace").await;

    let k_op_a = harness.admin(
        "key.create",
        json!({ "reusable": true, "ephemeral": true, "tags": ["k8s-svc"] }),
    );
    let t_op_a = JoinToken::parse(k_op_a["token"].as_str().expect("token")).expect("join token");
    let k_op_b = harness.admin(
        "key.create",
        json!({ "reusable": true, "ephemeral": true, "tags": ["k8s-svc"] }),
    );
    let t_op_b = JoinToken::parse(k_op_b["token"].as_str().expect("token")).expect("join token");

    let old_id = node_identity();
    let old_key_hex = latchet_proto::identity::NodeId::from_slice(&old_id.node_key())
        .expect("old key")
        .to_string();
    let mut c_old = ControlConfig::from_token(&t_op_a, old_id);
    c_old.requested_name = Some(NodeName::parse("hello-web-default").expect("name"));
    c_old.hostname = "k8s-svc:lab/default/hello-web".to_owned();
    let (mut old_node, old_joined) = Node::start(c_old).await;
    assert_eq!(old_joined.name.as_str(), "hello-web-default");
    let _ = old_node.netmap().await;

    // A different operator key MUST NOT replace hello-web-default.
    let mut c_other_key = ControlConfig::from_token(&t_op_b, node_identity());
    c_other_key.requested_name = Some(NodeName::parse("hello-web-default").expect("name"));
    c_other_key.hostname = "k8s-svc:lab/default/hello-web".to_owned();
    let (other_key_node, other_key_joined) = Node::start(c_other_key).await;
    assert_eq!(other_key_joined.name.as_str(), "hello-web-default-2");
    other_key_node.shutdown().await;

    // Same operator key with a different Service hostname MUST NOT replace hello-web-default.
    let mut c_other_svc = ControlConfig::from_token(&t_op_a, node_identity());
    c_other_svc.requested_name = Some(NodeName::parse("hello-web-default").expect("name"));
    c_other_svc.hostname = "k8s-svc:lab/staging/hello-web".to_owned();
    let (other_svc_node, other_svc_joined) = Node::start(c_other_svc).await;
    assert_eq!(other_svc_joined.name.as_str(), "hello-web-default-3");
    other_svc_node.shutdown().await;

    // Same operator key + same Service hostname replaces old_node cleanly,
    // keeps hello-web-default, and evicts the old session with Replaced.
    let new_id = node_identity();
    let new_key_hex = latchet_proto::identity::NodeId::from_slice(&new_id.node_key())
        .expect("new key")
        .to_string();
    let mut c_new = ControlConfig::from_token(&t_op_a, new_id);
    c_new.requested_name = Some(NodeName::parse("hello-web-default").expect("name"));
    c_new.hostname = "k8s-svc:lab/default/hello-web".to_owned();
    let (new_node, new_joined) = Node::start(c_new).await;
    assert_eq!(new_joined.name.as_str(), "hello-web-default");

    let end = tokio::time::timeout(Duration::from_secs(5), old_node.task)
        .await
        .expect("old ephemeral node ends promptly")
        .expect("task join");
    match end {
        ControlEnd::MembershipEnded(err) => {
            assert_eq!(err.code, latchet_proto::errors::ErrorCode::NodeRemoved);
            assert!(
                err.message.to_ascii_lowercase().contains("replaced"),
                "expected replacement message, got: {err:?}"
            );
        }
        other => panic!("expected MembershipEnded(NodeRemoved), got {other:?}"),
    }

    let listed = harness.admin("node.list", json!({}));
    let nodes = listed["nodes"].as_array().expect("nodes array");
    assert!(
        !nodes
            .iter()
            .any(|node| node["key"].as_str() == Some(old_key_hex.as_str())),
        "old replaced ephemeral node must not remain in node.list"
    );
    let web_nodes: Vec<_> = nodes
        .iter()
        .filter(|node| node["name"].as_str() == Some("hello-web-default"))
        .collect();
    assert_eq!(web_nodes.len(), 1);
    assert_eq!(web_nodes[0]["key"].as_str(), Some(new_key_hex.as_str()));
    assert_eq!(web_nodes[0]["online"].as_bool(), Some(true));

    new_node.shutdown().await;
    harness.stop().await;
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn admin_suffix_set_propagates_to_already_online_node_status_and_state() {
    use latchet_core::node::{Node as CoreNode, NodeConfig, Target};
    use latchet_core::state::{self, StateLocation};

    let harness = Harness::start("suffix").await;
    let state_dir = harness.directory.join("node-state");
    std::fs::create_dir_all(&state_dir).expect("node state dir");

    let k1 = harness.admin("key.create", json!({ "reusable": false }));
    let token = JoinToken::parse(k1["token"].as_str().expect("token")).expect("join token");

    let cfg = NodeConfig::new(StateLocation::directory(state_dir.clone()))
        .with_token(token)
        .with_name(NodeName::parse("alpha").expect("name"));
    let node = CoreNode::start(cfg).await.expect("node start");

    assert_eq!(
        node.status().network.expect("initial network").suffix,
        latchet_proto::naming::DOMAIN_SUFFIX
    );
    assert_eq!(
        node.network().expect("initial network").suffix,
        latchet_proto::naming::DOMAIN_SUFFIX
    );
    let before_version = node.map_version();

    let updated = harness.admin("suffix.set", json!({ "suffix": "int.example.com" }));
    assert_eq!(updated["suffix"], "int.example.com");

    tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if node.map_version() > before_version {
                break;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("online node receives updated netmap after suffix.set");

    assert_eq!(
        node.status()
            .network
            .expect("updated status network")
            .suffix,
        "int.example.com",
        "status().network.suffix must update live without restarting the node"
    );
    assert_eq!(
        node.network().expect("updated node network").suffix,
        "int.example.com",
        "node.network().suffix must update live without restarting the node"
    );
    let saved = state::load(&StateLocation::directory(state_dir))
        .expect("load saved state")
        .expect("saved state exists");
    assert_eq!(saved.network.suffix, "int.example.com");

    // Also join a second node and verify the already-online node resolves peer.<new-suffix>.
    let k2 = harness.admin("key.create", json!({ "reusable": false }));
    let t2 = JoinToken::parse(k2["token"].as_str().expect("token2")).expect("join token2");
    let cfg2 = NodeConfig::new(StateLocation::Memory)
        .with_token(t2)
        .with_name(NodeName::parse("beta").expect("name"));
    let node2 = CoreNode::start(cfg2).await.expect("node2 start");
    assert_eq!(
        node2.status().network.expect("node2 network").suffix,
        "int.example.com"
    );

    let beta_id = node2.node_id();
    let resolved = tokio::time::timeout(Duration::from_secs(10), async {
        loop {
            if let Ok(id) = node.resolve(&Target::Name("beta.int.example.com".to_owned())) {
                return id;
            }
            tokio::time::sleep(Duration::from_millis(25)).await;
        }
    })
    .await
    .expect("online node resolves peer under new suffix");
    assert_eq!(resolved, beta_id);

    node2.shutdown().await.expect("node2 shutdown");
    node.shutdown().await.expect("node shutdown");
    harness.stop().await;
}
