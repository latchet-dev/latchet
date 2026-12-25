//! Concurrent dials to one unreachable peer.
//!
//! The transport below is a stand-in that never completes a handshake (or fails
//! each attempt quickly), which is what an offline peer looks like to the
//! session layer. It counts the connection attempts, so the tests can tell one
//! shared attempt round from one round per caller.

use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};

use latchet_core::session::{PeerTransport, SessionLayer, TransportFuture, DIAL_TIMEOUT};
use latchet_core::transport::{PeerConn, TransportError};
use latchet_proto::errors::ErrorCode;
use latchet_proto::identity::{NetworkId, NodeId, NodeName};
use latchet_proto::netmap::{Netmap, Network, PathInfo, Peer, RelayTicket, SelfNode, Service};
use latchet_proto::policy::{AllowList, PortSpec, Proto};
use tokio::sync::watch;

const NETWORK_ID: &str = "u7Ql2mYb9Xe4Tz1pRc3aBw";
const PORT: u16 = 8000;
const CALLERS: usize = 32;
/// Scheduling slack on top of the dial deadline.
const SLACK: Duration = Duration::from_secs(2);

#[derive(Debug)]
enum Offline {
    /// The handshake never completes, like a peer that is switched off.
    Silent,
    /// Every attempt fails shortly after it starts.
    Refusing,
}

#[derive(Debug)]
struct OfflineTransport {
    mode: Offline,
    attempts: AtomicUsize,
}

impl OfflineTransport {
    fn new(mode: Offline) -> Arc<Self> {
        Arc::new(Self {
            mode,
            attempts: AtomicUsize::new(0),
        })
    }

    fn attempts(&self) -> usize {
        self.attempts.load(Ordering::SeqCst)
    }
}

impl PeerTransport for OfflineTransport {
    fn connect(&self, _peer: [u8; 32]) -> TransportFuture<'_, Result<PeerConn, TransportError>> {
        self.attempts.fetch_add(1, Ordering::SeqCst);
        Box::pin(async move {
            match self.mode {
                Offline::Silent => std::future::pending().await,
                Offline::Refusing => {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    Err(TransportError::UnknownPeer)
                }
            }
        })
    }

    fn accept(&self) -> TransportFuture<'_, Result<PeerConn, TransportError>> {
        Box::pin(std::future::pending())
    }

    fn path_info(&self, _peer: [u8; 32]) -> Option<PathInfo> {
        None
    }

    fn update_netmap(&self, _netmap: &Netmap) {}

    fn close(&self) {}

    fn wait_idle(&self) -> TransportFuture<'_, ()> {
        Box::pin(async {})
    }
}

fn map(self_key: [u8; 32], peer_key: [u8; 32]) -> Netmap {
    let ticket = format!(
        r#"{{"node":"{}","net":"{NETWORK_ID}","exp":1760003600}}"#,
        NodeId::from_bytes(self_key).to_hex()
    );
    Netmap {
        version: 1,
        network: Arc::new(Network {
            id: NetworkId::parse(NETWORK_ID).expect("network id"),
            suffix: "latchet.internal".to_owned(),
        }),
        self_node: Arc::new(SelfNode {
            key: NodeId::from_bytes(self_key),
            name: NodeName::parse("client").expect("name"),
            tags: Vec::new(),
            expires_at: None,
            routes_out: None,
            routes_in: None,
            ip6: latchet_proto::names::node_ip6(
                &NetworkId::parse(NETWORK_ID).expect("network id"),
                &NodeId::from_bytes(self_key),
            ),
        }),
        peers: vec![Arc::new(Peer {
            ip6: latchet_proto::names::node_ip6(
                &NetworkId::parse(NETWORK_ID).expect("network id"),
                &NodeId::from_bytes(peer_key),
            ),
            key: NodeId::from_bytes(peer_key),
            name: NodeName::parse("offline").expect("peer name"),
            tags: Vec::new(),
            online: true,
            paused: false,
            endpoints: Vec::new(),
            home_relay: None,
            services: vec![Service::new(Proto::Tcp, PORT)],
            allow_in: AllowList::canonicalise(Vec::new()),
            allow_out: AllowList::canonicalise(vec![PortSpec::tcp(PORT)]),
            lock: None,
            offers: Default::default(),
            shared: false,
        })],
        relays: Arc::new(Vec::new()),
        relay_ticket: Arc::new(RelayTicket::from_raw(ticket.as_bytes(), &[0x44; 64])),
        endpoints: Arc::new(Vec::new()),
        server_time: 1_760_000_000,
        server_key_next: None,
        lock_policy: None,
        names: None,
        multihop_offers: None,
    }
}

struct Setup {
    layer: Arc<SessionLayer>,
    transport: Arc<OfflineTransport>,
    peer: NodeId,
    _map: watch::Sender<Arc<Netmap>>,
}

fn setup(mode: Offline) -> Setup {
    let (self_key, peer_key) = ([1u8; 32], [2u8; 32]);
    let netmap = map(self_key, peer_key);
    netmap.validate().expect("map validates");
    let transport = OfflineTransport::new(mode);
    let (tx, rx) = watch::channel(Arc::new(netmap));
    let layer = SessionLayer::with_transport(self_key, transport.clone(), rx).expect("layer");
    Setup {
        layer,
        transport,
        peer: NodeId::from_bytes(peer_key),
        _map: tx,
    }
}

/// One caller's dial: how long it waited from its own call, when it returned
/// relative to the first call, and its error.
struct Outcome {
    waited: Duration,
    at: Duration,
    code: ErrorCode,
}

/// Starts `count` dials at once.
async fn dial_all(setup: &Setup, count: usize) -> Vec<Outcome> {
    let start = Instant::now();
    let tasks: Vec<_> = (0..count)
        .map(|_| {
            let layer = setup.layer.clone();
            let peer = setup.peer;
            tokio::spawn(async move {
                let called = Instant::now();
                let result = layer.dial_tcp(peer, PORT).await;
                (called, Instant::now(), result.map(|_| ()))
            })
        })
        .collect();
    let mut outcomes = Vec::new();
    for task in tasks {
        let (called, returned, result) = task.await.expect("dial task");
        let error = result.expect_err("an offline peer cannot be dialled");
        outcomes.push(Outcome {
            waited: returned - called,
            at: returned - start,
            code: error.code(),
        });
    }
    outcomes
}

fn report(label: &str, transport: &OfflineTransport, outcomes: &[Outcome]) {
    let last = outcomes.iter().map(|o| o.at).max().unwrap_or_default();
    println!(
        "{label}: {} callers, {} connection attempts, last caller returned after {:.2} s",
        outcomes.len(),
        transport.attempts(),
        last.as_secs_f64()
    );
}

/// No caller waits longer than its own dial deadline, counted from its call.
fn assert_within_own_deadline(outcomes: &[Outcome]) {
    for outcome in outcomes {
        assert!(
            outcome.waited <= DIAL_TIMEOUT + SLACK,
            "a caller waited {:?}, more than its own dial deadline",
            outcome.waited
        );
        assert!(
            outcome.at <= DIAL_TIMEOUT + SLACK,
            "returned after {:?}",
            outcome.at
        );
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_dials_to_a_silent_peer_share_one_attempt_round() {
    let setup = setup(Offline::Silent);
    let outcomes = dial_all(&setup, CALLERS).await;
    report("silent peer", &setup.transport, &outcomes);
    assert_within_own_deadline(&outcomes);
    // One handshake that never completes: one attempt for all callers.
    assert_eq!(setup.transport.attempts(), 1);
    for outcome in &outcomes {
        assert_eq!(outcome.code, ErrorCode::Timeout);
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn concurrent_dials_to_a_refusing_peer_share_the_failure() {
    let setup = setup(Offline::Refusing);
    let outcomes = dial_all(&setup, CALLERS).await;
    report("refusing peer", &setup.transport, &outcomes);
    assert_within_own_deadline(&outcomes);
    // One round retries with the dial backoff (1, 2, 4 s ... within ten
    // seconds); a round per caller would multiply that by the callers.
    let attempts = setup.transport.attempts();
    assert!(
        (1..=6).contains(&attempts),
        "{attempts} attempts for one shared round"
    );
    let first = outcomes[0].code;
    for outcome in &outcomes {
        assert_eq!(outcome.code, first, "every caller sees the round's failure");
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn a_late_caller_shares_the_running_round_and_the_next_dial_starts_a_new_one() {
    let setup = setup(Offline::Silent);
    let start = Instant::now();
    let early = {
        let layer = setup.layer.clone();
        let peer = setup.peer;
        tokio::spawn(async move { layer.dial_tcp(peer, PORT).await.map(|_| ()) })
    };
    tokio::time::sleep(Duration::from_secs(4)).await;
    let late_called = Instant::now();
    let late = setup.layer.dial_tcp(setup.peer, PORT).await.map(|_| ());
    let late_returned = Instant::now();
    assert_eq!(
        late.expect_err("offline").code(),
        ErrorCode::Timeout,
        "the late caller gets the shared result"
    );
    early.await.expect("early task").expect_err("offline");
    assert_eq!(
        setup.transport.attempts(),
        1,
        "the late caller joined the round"
    );
    // It returned when the round ended, not a full deadline after its call.
    assert!(
        late_returned - start <= DIAL_TIMEOUT + SLACK,
        "the late caller returned {:?} after the round started",
        late_returned - start
    );
    assert!(late_returned - late_called < DIAL_TIMEOUT);

    // No failure is remembered: the next dial tries the peer again.
    let next = {
        let layer = setup.layer.clone();
        let peer = setup.peer;
        tokio::spawn(async move { layer.dial_tcp(peer, PORT).await.map(|_| ()) })
    };
    tokio::time::sleep(Duration::from_millis(500)).await;
    assert_eq!(
        setup.transport.attempts(),
        2,
        "a new round after the failure"
    );
    next.abort();
}
