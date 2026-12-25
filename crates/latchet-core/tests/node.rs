//! Tests for the parts of the node runtime that do not need a control plane.
//!
//! Everything that involves a server, a relay or two nodes over a network lives
//! in the network lab; these tests only use local files and in-memory protocol
//! values, so they run on every machine and inside the Windows cross build.

use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::Arc;

use latchet_core::node::{Node, NodeConfig, Target};
use latchet_core::state::{self, NodeState, StateLocation, NODE_KEY_FILE, STATE_FILE};
use latchet_proto::control::RegisterResult;
use latchet_proto::errors::ErrorCode;
use latchet_proto::identity::{
    ControlEndpoint, JoinSecret, JoinToken, NetworkId, NodeId, NodeName,
};
use latchet_proto::netmap::{Netmap, Network, Peer, RelayTicket, SelfNode};
use latchet_proto::policy::AllowList;

static COUNTER: AtomicU64 = AtomicU64::new(0);

/// A directory that removes itself, chosen over a dependency because the
/// dependency policy has no temporary directory crate.
struct TempDir {
    path: PathBuf,
}

impl TempDir {
    fn new(label: &str) -> Self {
        let unique = COUNTER.fetch_add(1, Ordering::Relaxed);
        let mut path = std::env::temp_dir();
        path.push(format!(
            "latchet-node-test-{label}-{}-{unique}",
            std::process::id()
        ));
        std::fs::create_dir_all(&path).expect("create the temporary directory");
        Self { path }
    }

    fn path(&self) -> &Path {
        &self.path
    }
}

impl Drop for TempDir {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.path);
    }
}

fn node_id(byte: u8) -> NodeId {
    NodeId::from_bytes([byte; 32])
}

fn network() -> Network {
    Network {
        id: NetworkId::parse("u7Ql2mYb9Xe4Tz1pRc3aBw").expect("network id"),
        suffix: "latchet.internal".to_owned(),
    }
}

fn registration(name: &str) -> RegisterResult {
    RegisterResult {
        name: NodeName::parse(name).expect("node name"),
        tags: Vec::new(),
        network: network(),
        expires_at: None,
        notice: None,
        control_endpoints: None,
        network_name: None,
        latest_version: None,
    }
}

fn endpoint() -> ControlEndpoint {
    ControlEndpoint::parse("203.0.113.10:7300").expect("control endpoint")
}

fn token(secret: &str) -> JoinToken {
    JoinToken::new(
        endpoint(),
        node_id(7),
        JoinSecret::parse(secret).expect("join key"),
    )
}

fn sample_state() -> NodeState {
    NodeState::from_registration(node_id(1), node_id(7), &registration("api"), &[endpoint()])
}

#[test]
fn state_directory_round_trip_keeps_the_key_and_the_identity() {
    let dir = TempDir::new("round-trip");
    let location = StateLocation::directory(dir.path());

    let first = state::load_or_create_identity(&location).expect("create identity");
    let key_path = dir.path().join(NODE_KEY_FILE);
    assert!(key_path.exists(), "the node key must be written");
    if let Some(mode) = latchet_core::sys::file_mode(&key_path).expect("read key mode") {
        assert_eq!(
            mode, 0o600,
            "the node key must not be readable by other users"
        );
    }

    // A second load from the same directory must reuse the key.
    let second = state::load_or_create_identity(&location).expect("load identity");
    assert_eq!(first.node_key(), second.node_key());

    let saved = sample_state();
    state::save(&location, &saved).expect("save state");
    let loaded = state::load(&location)
        .expect("load state")
        .expect("state must exist");
    assert_eq!(loaded, saved);
    assert_eq!(loaded.endpoint().expect("endpoint"), endpoint());

    let state_path = dir.path().join(STATE_FILE);
    if let Some(mode) = latchet_core::sys::file_mode(&state_path).expect("read state mode") {
        assert_eq!(
            mode, 0o600,
            "the state file must not be readable by other users"
        );
    }
}

#[test]
fn state_file_holds_no_secret() {
    let dir = TempDir::new("no-secret");
    let location = StateLocation::directory(dir.path());
    let test_secret = hex::encode([0x51; 16]);
    let secret = test_secret.as_str();
    let join = token(secret);
    state::load_or_create_identity(&location).expect("create identity");

    let mut saved = sample_state();
    saved.control = join.endpoint().to_string();
    saved.server_key = join.server_key();
    state::save(&location, &saved).expect("save state");

    let text = std::fs::read_to_string(dir.path().join(STATE_FILE)).expect("read state file");
    assert!(text.contains("api"), "the state names the node");
    assert!(
        text.contains("latchet.internal"),
        "the state names the network"
    );
    assert!(
        !text.contains(secret) && !text.contains("latchet1."),
        "the state file must not contain the join key or token"
    );
    assert!(
        !text.contains(&join.secret().as_str().to_owned()),
        "the state file must not contain the join key"
    );
}

#[tokio::test]
async fn an_invalid_locked_grant_leaves_no_identity() {
    use latchet_proto::identity::LockMaterial;
    use latchet_proto::lock::{Grant, SIGNATURE_LEN};

    let dir = TempDir::new("invalid-locked-grant");
    let token = token(&latchet_proto::b64::encode(&[1; 32])).with_lock_material(LockMaterial {
        network_key: node_id(8),
        grant: Grant {
            id: [1; 16],
            tags: Vec::new(),
            ephemeral: false,
            admit_until: None,
            max_members: 1,
            grant_pub: node_id(9),
            policy_version: 1,
            name: None,
        },
        grant_signature: [0; SIGNATURE_LEN],
        admission_key: Vec::new(),
    });
    let result =
        Node::start(NodeConfig::new(StateLocation::directory(dir.path())).with_token(token)).await;
    assert_eq!(
        result.expect_err("invalid grant").code,
        ErrorCode::JoinSecretInvalid
    );
    assert!(!dir.path().join(NODE_KEY_FILE).exists());
    assert!(!dir.path().join(STATE_FILE).exists());
}

#[tokio::test]
async fn a_locked_identity_refuses_to_start_without_its_lock_file() {
    let dir = TempDir::new("missing-lock");
    let location = StateLocation::directory(dir.path());
    let key = state::load_or_create_identity(&location).unwrap();
    let mut saved = sample_state();
    saved.node_id = NodeId::from_bytes(key.node_key());
    saved.lock_required = true;
    state::save(&location, &saved).unwrap();

    let error = Node::start(NodeConfig::new(location))
        .await
        .expect_err("startup must fail");
    assert_eq!(error.code, ErrorCode::StateCorrupt);
    assert!(error.message.contains("lock file is missing"));
}

#[test]
fn a_damaged_state_file_is_reported_instead_of_reused() {
    let dir = TempDir::new("damaged");
    let location = StateLocation::directory(dir.path());
    std::fs::write(dir.path().join(STATE_FILE), b"{\"version\":").expect("write");
    let error = state::load(&location).expect_err("a damaged file must be rejected");
    assert_eq!(error.code, ErrorCode::StateCorrupt);
}

#[test]
fn a_state_file_from_a_newer_schema_is_rejected() {
    let dir = TempDir::new("schema");
    let location = StateLocation::directory(dir.path());
    let mut saved = sample_state();
    saved.version = 99;
    state::save(&location, &saved).expect("save state");
    let error = state::load(&location).expect_err("an unknown schema must be rejected");
    assert_eq!(error.code, ErrorCode::StateCorrupt);
}

#[test]
fn ephemeral_mode_writes_nothing() {
    let dir = TempDir::new("ephemeral");
    let memory = StateLocation::memory();

    let first = state::load_or_create_identity(&memory).expect("create identity");
    let second = state::load_or_create_identity(&memory).expect("create identity");
    assert_ne!(
        first.node_key(),
        second.node_key(),
        "an ephemeral node gets a fresh key every time"
    );

    assert!(state::load(&memory).expect("load").is_none());
    state::save(&memory, &sample_state()).expect("save is a no-op");
    assert!(state::load(&memory).expect("load").is_none());

    let entries: Vec<_> = std::fs::read_dir(dir.path())
        .expect("read directory")
        .collect();
    assert!(
        entries.is_empty(),
        "an ephemeral node must not create files in a directory it was not given"
    );
    assert!(!dir.path().join(NODE_KEY_FILE).exists());
}

#[test]
fn state_belongs_to_exactly_one_key() {
    let identity = state::load_or_create_identity(&StateLocation::memory()).expect("identity");
    let mut saved = sample_state();
    saved.node_id = NodeId::from_bytes(identity.node_key());
    assert!(saved.belongs_to(&identity));
    saved.node_id = node_id(9);
    assert!(!saved.belongs_to(&identity));
}

#[tokio::test]
async fn start_without_a_token_and_without_saved_state_needs_join_secret() {
    let dir = TempDir::new("no-token");
    let config = NodeConfig::new(StateLocation::directory(dir.path()));
    let error = Node::start(config)
        .await
        .expect_err("a node cannot join without a token or a saved identity");
    assert_eq!(error.code, ErrorCode::JoinSecretRequired);
}

/// The packet path runs on the caller's runtime unless the operator asks for
/// the dedicated thread; the dedicated thread is opt-in everywhere.
#[test]
fn the_node_config_defaults_to_the_caller_runtime() {
    let config = NodeConfig::new(StateLocation::memory());
    assert!(!config.data_plane_thread);
}

#[tokio::test]
async fn start_refuses_a_state_directory_that_belongs_to_another_key() {
    let dir = TempDir::new("wrong-key");
    let location = StateLocation::directory(dir.path());
    state::load_or_create_identity(&location).expect("create identity");
    let mut saved = sample_state();
    saved.node_id = node_id(42);
    state::save(&location, &saved).expect("save state");

    let error = Node::start(NodeConfig::new(location))
        .await
        .expect_err("the saved identity belongs to another key");
    assert_eq!(error.code, ErrorCode::StateCorrupt);
}

#[tokio::test]
async fn a_start_with_no_identity_and_no_join_token_writes_nothing() {
    let dir = TempDir::new("no-token");
    let error =
        Node::start(NodeConfig::new(StateLocation::directory(dir.path())).with_router(true))
            .await
            .expect_err("nothing to join with");
    assert_eq!(error.code, ErrorCode::JoinSecretRequired);
    // A service manager retrying this start must not leave a key behind: the
    // directory would then look like a node that exists.
    let left: Vec<_> = std::fs::read_dir(dir.path())
        .expect("state directory")
        .map(|entry| entry.expect("entry").file_name())
        .collect();
    assert!(left.is_empty(), "left behind: {left:?}");
}

#[tokio::test]
async fn start_reports_a_state_file_from_another_release_as_old_not_damaged() {
    let dir = TempDir::new("old-release");
    let location = StateLocation::directory(dir.path());
    state::load_or_create_identity(&location).expect("create identity");
    // A format older than the first one this release reads.
    let mut document: serde_json::Value =
        serde_json::to_value(sample_state()).expect("encode state");
    document["version"] = 0.into();
    std::fs::write(
        dir.path().join(STATE_FILE),
        serde_json::to_vec(&document).expect("encode"),
    )
    .expect("write");
    let error = Node::start(NodeConfig::new(location))
        .await
        .expect_err("an older state file");
    assert_eq!(error.code, ErrorCode::StateOld);
    assert!(error.message.contains("written by an older Latchet"));
}

fn sample_netmap() -> Netmap {
    Netmap {
        version: 3,
        network: Arc::new(Network {
            id: NetworkId::parse("u7Ql2mYb9Xe4Tz1pRc3aBw").expect("network id"),
            suffix: "latchet.internal".to_owned(),
        }),
        self_node: Arc::new(SelfNode {
            key: node_id(1),
            name: NodeName::parse("self").expect("name"),
            tags: Vec::new(),
            expires_at: None,
            routes_out: None,
            routes_in: None,
            ip6: latchet_proto::names::node_ip6(
                &NetworkId::parse("u7Ql2mYb9Xe4Tz1pRc3aBw").expect("network id"),
                &node_id(1),
            ),
        }),
        peers: vec![Arc::new(Peer {
            ip6: latchet_proto::names::node_ip6(
                &NetworkId::parse("u7Ql2mYb9Xe4Tz1pRc3aBw").expect("network id"),
                &node_id(2),
            ),
            key: node_id(2),
            name: NodeName::parse("db").expect("name"),
            tags: Vec::new(),
            online: true,
            paused: false,
            endpoints: Vec::new(),
            home_relay: None,
            services: Vec::new(),
            allow_in: AllowList::empty(),
            allow_out: AllowList::empty(),
            lock: None,
            offers: Default::default(),
            shared: false,
        })],
        relays: Arc::new(Vec::new()),
        relay_ticket: Arc::new(RelayTicket {
            payload: "AA".to_owned(),
            sig: "AA".to_owned(),
        }),
        endpoints: Arc::new(Vec::new()),
        server_time: 1_760_000_000,
        server_key_next: None,
        lock_policy: None,
        names: None,
        multihop_offers: None,
    }
}

#[test]
fn a_target_resolves_by_name_suffix_and_node_id() {
    let netmap = sample_netmap();
    let expected = node_id(2);

    assert_eq!(
        Target::from("db").resolve(&netmap).expect("by name"),
        expected
    );
    assert_eq!(
        Target::from("db.latchet.internal")
            .resolve(&netmap)
            .expect("by name with suffix"),
        expected
    );
    assert_eq!(
        Target::from(node_id(2).to_hex()[..].to_owned()).resolve(&netmap),
        Ok(expected),
        "a 64 character hexadecimal NodeId is a key target"
    );
    assert!(
        Target::from("100.64.0.7").resolve(&netmap).is_err(),
        "an address is not a target"
    );
    assert_eq!(Target::from(node_id(2)).resolve(&netmap), Ok(expected));
}

#[test]
fn an_unknown_target_is_reported_as_not_found() {
    let netmap = sample_netmap();
    for text in ["nope", "nope.latchet.internal"] {
        let error = Target::from(text)
            .resolve(&netmap)
            .expect_err("must not resolve");
        assert_eq!(error.code, ErrorCode::NotFound, "{text}");
    }
    let error = Target::from(node_id(3).to_hex()[..].to_owned())
        .resolve(&netmap)
        .expect_err("an unknown key must not resolve");
    assert_eq!(error.code, ErrorCode::NotFound);
}

#[test]
fn a_target_that_is_not_a_name_or_key_is_invalid_name() {
    let netmap = sample_netmap();
    let error = Target::from("Not_A_Name")
        .resolve(&netmap)
        .expect_err("must not resolve");
    assert_eq!(error.code, ErrorCode::InvalidName);
    let error = Target::from("db.other.example")
        .resolve(&netmap)
        .expect_err("a foreign suffix does not resolve");
    assert_eq!(error.code, ErrorCode::InvalidName);
    let error = Target::from("100.64.0.7")
        .resolve(&netmap)
        .expect_err("an address is not a target");
    assert_eq!(error.code, ErrorCode::InvalidName);
}

#[test]
fn a_join_token_round_trips_and_keeps_the_secret_out_of_debug() {
    let test_secret = hex::encode([0x51; 16]);
    let secret = test_secret.as_str();
    let join = token(secret);
    let text = join.encode();
    let parsed = JoinToken::parse(&text).expect("parse token");
    assert_eq!(parsed.endpoint(), join.endpoint());
    assert_eq!(parsed.server_key(), join.server_key());
    assert_eq!(parsed.secret().as_str(), join.secret().as_str());
    assert!(
        !format!("{join:?}").contains(secret),
        "Debug must not leak the secret"
    );
    assert!(
        !join.to_string().contains(secret),
        "Display must not leak the secret"
    );
}
