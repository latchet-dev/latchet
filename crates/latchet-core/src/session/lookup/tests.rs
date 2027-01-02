//! Lookups between two real nodes over an in-memory network. The resolver of
//! the exit node has fixed names, see `system_lookup`.

use latchet_proto::policy::{AllowList, PortSpec};
use latchet_proto::routes::{RouteIn, RouteTarget};

use super::super::enforce_tests::{locked_session_pair, pair_netmaps};
use super::*;

const WAIT: Duration = Duration::from_secs(4);

struct Pair {
    client: Arc<SessionLayer>,
    exit: Arc<SessionLayer>,
    client_map: watch::Sender<Arc<Netmap>>,
    exit_map: watch::Sender<Arc<Netmap>>,
    exit_id: NodeId,
    client_id: NodeId,
    network: Vec<JoinHandle<()>>,
}

/// A node and its exit node. The exit route allows web traffic only.
async fn pair() -> Pair {
    let client = Arc::new(Identity::generate().expect("identity"));
    let exit = Arc::new(Identity::generate().expect("identity"));
    let (client_id, exit_id) = (
        NodeId::from_bytes(client.node_key()),
        NodeId::from_bytes(exit.node_key()),
    );
    let (client_map, exit_map) = pair_netmaps(&client, &exit, 1, 80, 53);
    let mut client_map = Netmap::clone(&client_map);
    let mut exit_map = Netmap::clone(&exit_map);
    let ports = || AllowList::canonicalise(vec![PortSpec::tcp(443)]);
    let everything = || vec![RouteTarget::parse("0.0.0.0/0").expect("target")];
    client_map.self_node.routes_out = Some(vec![RouteOut {
        name: String::from("exit"),
        via: exit_id,
        targets: everything(),
        ports: ports(),
        standby: Vec::new(),
    }]);
    exit_map.self_node.routes_in = Some(vec![RouteIn {
        name: String::from("exit"),
        src: vec![client_id],
        targets: everything(),
        ports: ports(),
    }]);
    let (client, exit, client_map, exit_map, network) = locked_session_pair(
        client,
        exit,
        Arc::new(client_map),
        Arc::new(exit_map),
        None,
        None,
    )
    .await;
    exit.inner.router_enabled.store(true, Ordering::Release);
    Pair {
        client,
        exit,
        client_map,
        exit_map,
        exit_id,
        client_id,
        network,
    }
}

impl Pair {
    async fn try_ask(&self, name: &str) -> Result<LookupReply, SessionError> {
        let name = LookupName::parse(name).expect("name");
        let asked = self.client.exit_lookup(self.exit_id, name, WAIT).await;
        asked.map(|(reply, _)| reply)
    }

    async fn ask(&self, name: &str) -> LookupReply {
        self.try_ask(name).await.expect("an answer")
    }

    async fn change_exit_map(&self, change: impl FnOnce(&mut Netmap)) {
        let mut map = Netmap::clone(&self.exit_map.borrow());
        map.version += 1;
        change(&mut map);
        let version = map.version;
        self.exit_map.send_replace(Arc::new(map));
        let applied = async {
            while self.exit.applied_version() < version {
                tokio::time::sleep(Duration::from_millis(5)).await;
            }
        };
        tokio::time::timeout(WAIT, applied)
            .await
            .expect("a valid map is applied");
    }
}

fn refused(status: StreamStatus) -> LookupReply {
    LookupReply::Refused { status }
}

fn found(address: [u8; 4]) -> LookupReply {
    LookupReply::Found(vec![address.into()])
}

#[tokio::test(flavor = "multi_thread")]
async fn an_exit_node_answers_with_public_addresses_only() {
    let pair = pair().await;
    assert_eq!(pair.ask("public.example").await, found([192, 0, 2, 7]));
    assert_eq!(pair.ask("mixed.example").await, found([192, 0, 2, 7]));
    // A proxy on the exit node hands these out, and the traffic goes there.
    assert_eq!(pair.ask("fake-ip.example").await, found([198, 18, 0, 9]));
    // All of these look the same, so nobody learns what exists.
    for name in [
        "private.example",
        "missing.example",
        "db.corp.internal",
        "nas",
    ] {
        assert_eq!(pair.ask(name).await, LookupReply::NoSuchName, "{name}");
    }
    let broken = pair.ask("broken.example").await;
    assert_eq!(broken, refused(StreamStatus::TargetUnreachable));
}

#[tokio::test(flavor = "multi_thread")]
async fn only_a_node_with_an_approved_exit_route_may_ask() {
    let pair = pair().await;
    let client = pair.client_id;
    pair.exit
        .inner
        .router_enabled
        .store(false, Ordering::Release);
    assert_eq!(
        pair.ask("public.example").await,
        refused(StreamStatus::PortNotPublished)
    );
    pair.exit
        .inner
        .router_enabled
        .store(true, Ordering::Release);

    // A route to something else is not permission to use the exit node.
    pair.change_exit_map(|map| {
        let route = &mut map.self_node.routes_in.as_mut().expect("routes")[0];
        route.targets = vec![RouteTarget::parse("192.0.2.0/24").expect("target")];
    })
    .await;
    assert_eq!(
        pair.ask("public.example").await,
        refused(StreamStatus::PolicyDenied)
    );

    // Neither is the exit route of somebody else.
    pair.change_exit_map(|map| {
        let route = &mut map.self_node.routes_in.as_mut().expect("routes")[0];
        route.targets = vec![RouteTarget::parse("0.0.0.0/0").expect("target")];
        route.src = vec![NodeId::from_bytes([9; 32])];
    })
    .await;
    assert_eq!(
        pair.ask("public.example").await,
        refused(StreamStatus::PolicyDenied)
    );

    pair.change_exit_map(|map| {
        map.self_node.routes_in.as_mut().expect("routes")[0].src = vec![client];
    })
    .await;
    assert_eq!(pair.ask("public.example").await, found([192, 0, 2, 7]));

    // The owner of the exit node offers a few ranges, not everything.
    let _ = pair.exit.inner.router_ranges.set(Arc::from([]));
    assert_eq!(
        pair.ask("public.example").await,
        refused(StreamStatus::PolicyDenied)
    );
}

#[tokio::test(flavor = "multi_thread")]
async fn a_private_address_crosses_only_with_a_subnet_route_to_it() {
    let pair = pair().await;
    let client = pair.client_id;
    let route_for = |src: NodeId, target: &str| {
        let target = RouteTarget::parse(target).expect("target");
        move |map: &mut Netmap| {
            let routes = map.self_node.routes_in.as_mut().expect("routes");
            routes.truncate(1);
            let mut subnet = routes[0].clone();
            subnet.name = String::from("lan");
            subnet.src = vec![src];
            subnet.targets = vec![target];
            routes.push(subnet);
        }
    };
    pair.change_exit_map(route_for(client, "10.0.1.0/24")).await;
    assert_eq!(pair.ask("private.example").await, LookupReply::NoSuchName);
    let other = NodeId::from_bytes([9; 32]);
    pair.change_exit_map(route_for(other, "10.0.0.0/24")).await;
    assert_eq!(pair.ask("private.example").await, LookupReply::NoSuchName);
    pair.change_exit_map(route_for(client, "10.0.0.0/24")).await;
    assert_eq!(pair.ask("private.example").await, found([10, 0, 0, 2]));
}

#[tokio::test(flavor = "multi_thread")]
async fn a_permission_withdrawn_during_a_lookup_counts() {
    let pair = pair().await;
    let (answer, ()) = tokio::join!(pair.ask("slow.example"), async {
        tokio::time::sleep(Duration::from_millis(300)).await;
        pair.change_exit_map(|map| map.self_node.routes_in = None)
            .await;
    });
    assert_eq!(answer, refused(StreamStatus::PolicyDenied));
}

#[tokio::test(flavor = "multi_thread")]
async fn this_node_asks_only_an_exit_node_of_its_own_routes() {
    let pair = pair().await;
    let mut map = Netmap::clone(&pair.client_map.borrow());
    map.version += 1;
    let version = map.version;
    map.self_node.routes_out = None;
    pair.client_map.send_replace(Arc::new(map));
    while pair.client.applied_version() < version {
        tokio::time::sleep(Duration::from_millis(5)).await;
    }
    assert_eq!(pair.client.exit_router(None), None);
    let asked = pair.try_ask("public.example").await;
    assert!(matches!(asked, Err(SessionError::Denied)), "{asked:?}");
}

#[tokio::test(flavor = "multi_thread")]
async fn a_silent_resolver_gets_an_answer_and_keeps_its_place() {
    let pair = pair().await;
    let started = Instant::now();
    assert_eq!(
        pair.ask("silent.example").await,
        refused(StreamStatus::TargetUnreachable)
    );
    assert!(started.elapsed() < WAIT, "the exit node answers in time");
    let all = &pair.exit.inner.lookups.running;
    let most = latchet_proto::limits::MAX_LOOKUPS;
    assert_eq!(all.available_permits(), most - 1, "the thread still waits");
    // The exit node itself is fine, and so is the traffic through it.
    assert!(!pair.client.router_failed(pair.exit_id));
    assert_eq!(pair.ask("public.example").await, found([192, 0, 2, 7]));
}

/// A browser that restores its session asks for hundreds of names at once.
#[tokio::test(flavor = "multi_thread")]
async fn a_burst_of_lookups_waits_for_places_instead_of_being_refused() {
    use latchet_proto::limits::{MAX_LOOKUPS_PER_SOURCE, MAX_PENDING_LOOKUPS_PER_SOURCE};
    let pair = pair().await;
    pair.ask("public.example").await;
    let mut asked = tokio::task::JoinSet::new();
    for number in 0..MAX_PENDING_LOOKUPS_PER_SOURCE {
        let (client, exit) = (Arc::clone(&pair.client), pair.exit_id);
        // More of the slow ones than run at once, so some have to wait.
        let name = match number < MAX_LOOKUPS_PER_SOURCE + 8 {
            true => "slow.example",
            false => "public.example",
        };
        asked.spawn(async move {
            let name = LookupName::parse(name).expect("name");
            client.exit_lookup(exit, name, WAIT).await
        });
    }
    for answered in asked.join_all().await {
        assert_eq!(answered.expect("an answer").0, found([192, 0, 2, 7]));
    }
}

#[tokio::test(flavor = "multi_thread")]
async fn a_lookup_without_a_place_waits_and_still_gets_an_answer() {
    use latchet_proto::limits::MAX_LOOKUPS;
    let pair = pair().await;
    let lookups = &pair.exit.inner.lookups;
    let too_many = refused(StreamStatus::TargetUnreachable);

    // Every place is taken: the lookup waits, and gets an answer in time.
    let running = Arc::clone(&lookups.running);
    let held = running.acquire_many_owned(MAX_LOOKUPS as u32).await;
    let started = Instant::now();
    assert_eq!(pair.ask("public.example").await, too_many);
    assert!(started.elapsed() < WAIT, "the exit node answers in time");
    drop(held);
    assert_eq!(pair.ask("public.example").await, found([192, 0, 2, 7]));

    // One that a place frees for while it waits is looked up.
    let running = Arc::clone(&lookups.running);
    let held = running.acquire_many_owned(MAX_LOOKUPS as u32).await;
    let (reply, ()) = tokio::join!(pair.ask("public.example"), async {
        tokio::time::sleep(Duration::from_millis(200)).await;
        drop(held);
    });
    assert_eq!(reply, found([192, 0, 2, 7]));
    let free = lookups.running.available_permits();
    assert_eq!(free, MAX_LOOKUPS, "every place is given back");
}

/// What a node of an older version does with a stream type it does not know.
#[tokio::test(flavor = "multi_thread")]
async fn an_exit_node_that_resets_the_stream_does_not_offer_lookups() {
    let pair = pair().await;
    pair.client.ping(pair.exit_id).await.expect("connected");
    let (conn, _) = {
        let key = *pair.client_id.as_bytes();
        pair.exit.inner.live_connection(&key).expect("connection")
    };
    // The exit's own accept loop no longer runs, so this one takes its place.
    let key = *pair.client_id.as_bytes();
    lock(&pair.exit.inner.connections)
        .live
        .get(&key)
        .expect("entry")
        .task
        .abort();
    let old = tokio::spawn(async move {
        while let Ok((mut send, mut recv)) = conn.accept_bi().await {
            let mut kind = [0u8; 1];
            recv.read_exact(&mut kind).await.expect("a header");
            let _ = send.reset(VarInt::from_u32(STREAM_ERROR_UNKNOWN_STREAM_TYPE));
        }
    });
    let name = LookupName::parse("public.example").expect("name");
    let asked = pair.client.exit_lookup(pair.exit_id, name, WAIT).await;
    let (reply, answered_on) = asked.expect("an answer");
    assert_eq!(reply, refused(StreamStatus::Unsupported));
    assert!(!answered_on.is_over(), "the connection stays");
    assert!(!pair.client.router_failed(pair.exit_id));
    pair.client
        .inner
        .forget_connection(*pair.exit_id.as_bytes(), None);
    assert!(answered_on.is_over(), "a new one is asked again");
    old.abort();
}

/// Another exit node that carries the same route, and does not exist.
fn with_standby(pair: &Pair) -> NodeId {
    let mut map = Netmap::clone(&pair.client_map.borrow());
    map.version += 1;
    let mut standby = map.peers[0].clone();
    standby.key = NodeId::from_bytes([8; 32]);
    standby.name = NodeName::parse("gamma").expect("name");
    standby.ip6 = latchet_proto::names::node_ip6(&map.network.id, &standby.key);
    standby.offers = latchet_proto::netmap::Offers::with_router(true);
    map.peers[0].offers = latchet_proto::netmap::Offers::with_router(true);
    let key = standby.key;
    map.peers.push(standby);
    map.self_node.routes_out.as_mut().expect("routes")[0].standby = vec![key];
    pair.client.update_netmap(&map).expect("map");
    key
}

#[tokio::test(flavor = "multi_thread")]
async fn an_exit_node_that_vanishes_is_found_out_by_the_lookups_alone() {
    let pair = pair().await;
    let standby = with_standby(&pair);
    assert_eq!(pair.client.exit_router(None), Some(pair.exit_id));
    pair.ask("public.example").await;
    // A dead name server is no reason to send the traffic elsewhere.
    pair.ask("broken.example").await;
    assert_eq!(pair.client.exit_router(None), Some(pair.exit_id));

    for task in &pair.network {
        task.abort();
    }
    let name = LookupName::parse("public.example").expect("name");
    let asked = pair
        .client
        .exit_lookup(pair.exit_id, name, Duration::from_millis(300))
        .await;
    assert!(matches!(asked, Err(SessionError::Timeout)), "{asked:?}");
    let moved = async {
        while pair.client.exit_router(None) != Some(standby) {
            tokio::time::sleep(Duration::from_millis(20)).await;
        }
    };
    tokio::time::timeout(Duration::from_secs(5), moved)
        .await
        .expect("the other exit node is used");
    // The chosen one is used whatever happens to it.
    assert_eq!(
        pair.client.exit_router(Some(pair.exit_id)),
        Some(pair.exit_id)
    );
}
