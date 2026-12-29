use super::tests::{valid_map, IdleTransport};
use super::*;

async fn test_peer_conn() -> (PeerConn, Vec<JoinHandle<()>>) {
    use crate::tls::OnlyKey;
    use crate::transport::udp::{Config as UdpConfig, PeerKey, Sender as UdpSender};

    #[derive(Debug)]
    struct ChannelSender {
        tx: mpsc::UnboundedSender<Vec<u8>>,
    }

    impl UdpSender for ChannelSender {
        fn send(&self, _peer: PeerKey, datagram: &[u8]) {
            let _ = self.tx.send(datagram.to_vec());
        }
    }

    let a_id = Arc::new(Identity::generate().expect("identity a"));
    let b_id = Arc::new(Identity::generate().expect("identity b"));
    let a_key = a_id.node_key();
    let b_key = b_id.node_key();

    let (a_to_b_tx, mut a_to_b_rx) = mpsc::unbounded_channel();
    let (b_to_a_tx, mut b_to_a_rx) = mpsc::unbounded_channel();

    let a_sock = PeerSocket::new(
        std::net::SocketAddr::from(([127, 0, 0, 1], 40_001)),
        Arc::new(ChannelSender { tx: a_to_b_tx }),
        UdpConfig::default(),
    );
    let b_sock = PeerSocket::new(
        std::net::SocketAddr::from(([127, 0, 0, 1], 40_002)),
        Arc::new(ChannelSender { tx: b_to_a_tx }),
        UdpConfig::default(),
    );
    a_sock.register_peer(b_key).expect("register b");
    b_sock.register_peer(a_key).expect("register a");

    let b_sock_fwd = b_sock.clone();
    let fwd_a_to_b = tokio::spawn(async move {
        while let Some(buf) = a_to_b_rx.recv().await {
            b_sock_fwd.deliver(a_key, &buf);
        }
    });
    let a_sock_fwd = a_sock.clone();
    let fwd_b_to_a = tokio::spawn(async move {
        while let Some(buf) = b_to_a_rx.recv().await {
            a_sock_fwd.deliver(b_key, &buf);
        }
    });

    let a_transport = Transport::new(
        a_id,
        a_sock,
        Arc::new(OnlyKey::new(b_key)) as Arc<dyn PeerFilter>,
    )
    .expect("transport a");
    let b_transport = Transport::new(
        b_id,
        b_sock,
        Arc::new(OnlyKey::new(a_key)) as Arc<dyn PeerFilter>,
    )
    .expect("transport b");

    let (dial_res, accept_res) = tokio::join!(a_transport.connect(b_key), b_transport.accept());
    let conn = dial_res.expect("connect");
    let _peer_conn = accept_res.expect("accept");
    (conn, vec![fwd_a_to_b, fwd_b_to_a])
}

fn make_enforce_peer(
    index: u32,
    paused: bool,
    allow_in: &[u16],
    allow_out: &[u16],
) -> latchet_proto::netmap::Peer {
    let mut key = [0u8; 32];
    key[..4].copy_from_slice(&(index + 2).to_be_bytes());
    let peer_id = NodeId::from_bytes(key);
    let net_id = latchet_proto::identity::NetworkId::from_bytes([9; 16]);
    latchet_proto::netmap::Peer {
        key: peer_id,
        name: NodeName::parse(&format!("peer-{index:05}")).expect("name"),
        ip6: latchet_proto::names::node_ip6(&net_id, &peer_id),
        tags: Vec::new(),
        online: !paused,
        paused,
        endpoints: Vec::new(),
        home_relay: None,
        services: allow_out
            .iter()
            .map(|&port| Service::new(Proto::Tcp, port))
            .collect(),
        allow_in: latchet_proto::policy::AllowList::canonicalise(
            allow_in
                .iter()
                .map(|&port| latchet_proto::policy::PortSpec::tcp(port))
                .collect(),
        ),
        allow_out: latchet_proto::policy::AllowList::canonicalise(
            allow_out
                .iter()
                .map(|&port| latchet_proto::policy::PortSpec::tcp(port))
                .collect(),
        ),
        lock: None,
        offers: Default::default(),
        shared: false,
    }
}

fn make_conn_entry(conn: &PeerConn) -> (ConnEntry, Arc<ConnectionState>) {
    let state = Arc::new(ConnectionState::new());
    let entry = ConnEntry {
        conn: conn.clone(),
        receive_window: None,
        send_window: None,
        held: 0,
        direction: Direction::Dialed,
        state: state.clone(),
        task: tokio::spawn(std::future::pending()),
        keepalive: tokio::spawn(std::future::pending()),
    };
    (entry, state)
}

#[tokio::test]
async fn enforce_handles_departed_paused_and_policy_revocations_together() {
    let (base_conn, fwd_tasks) = test_peer_conn().await;

    let departed_a = make_enforce_peer(1, false, &[8001], &[8001]);
    let departed_b = make_enforce_peer(2, false, &[8002], &[8002]);
    let paused_a = make_enforce_peer(3, false, &[8003], &[8003]);
    let paused_b = make_enforce_peer(4, false, &[8004], &[8004]);
    let revoked_in = make_enforce_peer(5, false, &[8080], &[8080]);
    let revoked_out = make_enforce_peer(6, false, &[8081], &[8081]);
    let kept = make_enforce_peer(7, false, &[8082], &[8083]);
    let mut router_peer = make_enforce_peer(8, false, &[], &[]);
    router_peer.offers = latchet_proto::netmap::Offers::with_router(true);

    let mut map_v1 = Netmap::clone(&valid_map(1));
    map_v1.peers = vec![
        departed_a.clone(),
        departed_b.clone(),
        paused_a.clone(),
        paused_b.clone(),
        revoked_in.clone(),
        revoked_out.clone(),
        kept.clone(),
        router_peer.clone(),
    ];
    map_v1.self_node.routes_out = Some(vec![
        RouteOut {
            name: "kept-route".to_owned(),
            via: router_peer.key,
            targets: vec![latchet_proto::routes::RouteTarget::parse("10.0.0.0/24").expect("cidr")],
            ports: latchet_proto::policy::AllowList::canonicalise(vec![
                latchet_proto::policy::PortSpec::tcp(443),
            ]),
            standby: Vec::new(),
        },
        RouteOut {
            name: "revoked-route".to_owned(),
            via: router_peer.key,
            targets: vec![latchet_proto::routes::RouteTarget::parse("10.1.0.0/24").expect("cidr")],
            ports: latchet_proto::policy::AllowList::canonicalise(vec![
                latchet_proto::policy::PortSpec::tcp(8443),
            ]),
            standby: Vec::new(),
        },
    ]);

    let (_tx, rx) = watch::channel(Arc::new(map_v1));
    let layer = SessionLayer::with_transport([1; 32], Arc::new(IdleTransport), rx).expect("layer");

    // Populate connections and streams.
    let (dep_a_entry, dep_a_state) = make_conn_entry(&base_conn);
    let (dep_b_entry, dep_b_state) = make_conn_entry(&base_conn);
    let (paused_a_entry, paused_a_state) = make_conn_entry(&base_conn);
    let (paused_b_entry, paused_b_state) = make_conn_entry(&base_conn);
    let (rev_in_entry, rev_in_state) = make_conn_entry(&base_conn);
    let (rev_out_entry, rev_out_state) = make_conn_entry(&base_conn);
    let (kept_entry, kept_state) = make_conn_entry(&base_conn);
    let (router_entry, router_state) = make_conn_entry(&base_conn);

    {
        let mut connections = lock(&layer.inner.connections);
        connections.insert(*departed_a.key.as_bytes(), dep_a_entry);
        connections.insert(*departed_b.key.as_bytes(), dep_b_entry);
        connections.insert(*paused_a.key.as_bytes(), paused_a_entry);
        connections.insert(*paused_b.key.as_bytes(), paused_b_entry);
        connections.insert(*revoked_in.key.as_bytes(), rev_in_entry);
        connections.insert(*revoked_out.key.as_bytes(), rev_out_entry);
        connections.insert(*kept.key.as_bytes(), kept_entry);
        connections.insert(*router_peer.key.as_bytes(), router_entry);
    }

    let dep_a_stream = layer.inner.streams.register(
        *departed_a.key.as_bytes(),
        Proto::Tcp,
        8001,
        Direction::Dialed,
        dep_a_state.clone(),
    );
    // Simulate a stream belonging to a different ConnectionState (e.g. a
    // peer that reconnected with a new connection during grace).
    let dep_a_other_state = Arc::new(ConnectionState::new());
    let dep_a_reconnected_stream = layer.inner.streams.register(
        *departed_a.key.as_bytes(),
        Proto::Tcp,
        8001,
        Direction::Dialed,
        dep_a_other_state,
    );
    let dep_b_stream = layer.inner.streams.register(
        *departed_b.key.as_bytes(),
        Proto::Tcp,
        8002,
        Direction::Accepted,
        dep_b_state.clone(),
    );
    let rev_in_stream = layer.inner.streams.register(
        *revoked_in.key.as_bytes(),
        Proto::Tcp,
        8080,
        Direction::Accepted,
        rev_in_state.clone(),
    );
    let rev_out_stream = layer.inner.streams.register(
        *revoked_out.key.as_bytes(),
        Proto::Tcp,
        8081,
        Direction::Dialed,
        rev_out_state.clone(),
    );
    let kept_in_stream = layer.inner.streams.register(
        *kept.key.as_bytes(),
        Proto::Tcp,
        8082,
        Direction::Accepted,
        kept_state.clone(),
    );
    let kept_out_stream = layer.inner.streams.register(
        *kept.key.as_bytes(),
        Proto::Tcp,
        8083,
        Direction::Dialed,
        kept_state.clone(),
    );
    let kept_via_stream = layer.inner.streams.register_via(
        *router_peer.key.as_bytes(),
        Proto::Tcp,
        443,
        Direction::Dialed,
        ViaTarget::Ip(Ipv4Addr::new(10, 0, 0, 5)),
        router_state.clone(),
    );
    let revoked_via_stream = layer.inner.streams.register_via(
        *router_peer.key.as_bytes(),
        Proto::Tcp,
        8443,
        Direction::Dialed,
        ViaTarget::Ip(Ipv4Addr::new(10, 1, 0, 5)),
        router_state.clone(),
    );

    // Build v2: departed_a and departed_b leave; paused_a and paused_b pause;
    // revoked_in loses allow_in; revoked_out loses allow_out; revoked-route leaves.
    let mut map_v2 = Netmap::clone(&valid_map(2));
    map_v2.peers = vec![
        make_enforce_peer(3, true, &[8003], &[8003]),
        make_enforce_peer(4, true, &[8004], &[8004]),
        make_enforce_peer(5, false, &[], &[8080]),
        make_enforce_peer(6, false, &[8081], &[]),
        make_enforce_peer(7, false, &[8082], &[8083]),
        router_peer.clone(),
    ];
    map_v2.self_node.routes_out = Some(vec![RouteOut {
        name: "kept-route".to_owned(),
        via: router_peer.key,
        targets: vec![latchet_proto::routes::RouteTarget::parse("10.0.0.0/24").expect("cidr")],
        ports: latchet_proto::policy::AllowList::canonicalise(vec![
            latchet_proto::policy::PortSpec::tcp(443),
        ]),
        standby: Vec::new(),
    }]);

    layer.inner.enforce(&map_v2);

    // Departed and paused connections are removed immediately; remaining stay.
    {
        let connections = lock(&layer.inner.connections);
        assert!(!connections.contains_key(departed_a.key.as_bytes()));
        assert!(!connections.contains_key(departed_b.key.as_bytes()));
        assert!(!connections.contains_key(paused_a.key.as_bytes()));
        assert!(!connections.contains_key(paused_b.key.as_bytes()));
        assert!(connections.contains_key(revoked_in.key.as_bytes()));
        assert!(connections.contains_key(revoked_out.key.as_bytes()));
        assert!(connections.contains_key(kept.key.as_bytes()));
        assert!(connections.contains_key(router_peer.key.as_bytes()));
    }

    // Departed and paused connection states are marked closed immediately.
    assert!(dep_a_state.closed.load(Ordering::Acquire));
    assert!(dep_b_state.closed.load(Ordering::Acquire));
    assert!(paused_a_state.closed.load(Ordering::Acquire));
    assert!(paused_b_state.closed.load(Ordering::Acquire));
    assert!(!kept_state.closed.load(Ordering::Acquire));

    // Policy revocations take effect immediately.
    assert_eq!(rev_in_stream.failure(), Some(StreamFailure::PolicyDenied));
    assert_eq!(rev_out_stream.failure(), Some(StreamFailure::PolicyDenied));
    assert_eq!(
        revoked_via_stream.failure(),
        Some(StreamFailure::PolicyDenied)
    );

    // Allowed streams remain open.
    assert_eq!(kept_in_stream.failure(), None);
    assert_eq!(kept_out_stream.failure(), None);
    assert_eq!(kept_via_stream.failure(), None);

    // Departed peer streams are still draining during DEPARTED_PEER_GRACE.
    assert_eq!(dep_a_stream.failure(), None);
    assert_eq!(dep_b_stream.failure(), None);
    assert_eq!(dep_a_reconnected_stream.failure(), None);

    // After DEPARTED_PEER_GRACE, departed connection streams are revoked,
    // while the stream on a different ConnectionState is untouched.
    tokio::time::sleep(DEPARTED_PEER_GRACE + Duration::from_millis(200)).await;
    assert_eq!(dep_a_stream.failure(), Some(StreamFailure::Unreachable));
    assert_eq!(dep_b_stream.failure(), Some(StreamFailure::Unreachable));
    assert_eq!(dep_a_reconnected_stream.failure(), None);
    assert_eq!(kept_in_stream.failure(), None);
    assert_eq!(kept_out_stream.failure(), None);
    assert_eq!(kept_via_stream.failure(), None);

    for task in fwd_tasks {
        task.abort();
    }
}

#[tokio::test]
async fn enforce_handles_large_peer_connection_and_stream_tables() {
    let (base_conn, fwd_tasks) = test_peer_conn().await;

    let peer_count: u32 = 2_000;
    let conn_count: u32 = 400;
    let departed_count: u32 = 300;
    let paused_count: u32 = 50;
    let revoked_count: u32 = 25;

    let mut map_v1 = Netmap::clone(&valid_map(1));
    map_v1.peers = (0..peer_count)
        .map(|i| make_enforce_peer(i, false, &[8080], &[8080]))
        .collect();

    let mut map_v2 = Netmap::clone(&valid_map(2));
    map_v2.peers = (departed_count..peer_count)
        .map(|i| {
            let paused = i < departed_count + paused_count;
            let revoked = i >= departed_count + paused_count
                && i < departed_count + paused_count + revoked_count;
            let ports: &[u16] = if revoked { &[] } else { &[8080] };
            make_enforce_peer(i, paused, ports, ports)
        })
        .collect();

    let (_tx, rx) = watch::channel(Arc::new(map_v1.clone()));
    let layer = SessionLayer::with_transport([1; 32], Arc::new(IdleTransport), rx).expect("layer");

    let mut streams = Vec::with_capacity(conn_count as usize * 2);
    {
        let mut connections = lock(&layer.inner.connections);
        for i in 0..conn_count {
            let key = *map_v1.peers[i as usize].key.as_bytes();
            let (entry, state) = make_conn_entry(&base_conn);
            connections.insert(key, entry);
            streams.push(layer.inner.streams.register(
                key,
                Proto::Tcp,
                8080,
                Direction::Accepted,
                state.clone(),
            ));
            streams.push(layer.inner.streams.register(
                key,
                Proto::Tcp,
                8080,
                Direction::Dialed,
                state,
            ));
        }
    }
    let initial_capacity = lock(&layer.inner.connections).capacity();
    assert!(initial_capacity >= conn_count as usize);

    layer.inner.enforce(&map_v2);

    {
        let connections = lock(&layer.inner.connections);
        assert_eq!(
            connections.len(),
            (conn_count - departed_count - paused_count) as usize
        );
        assert!(connections.capacity() < initial_capacity);
    }
    let revoked_streams = streams
        .iter()
        .filter(|s| s.failure() == Some(StreamFailure::PolicyDenied))
        .count();
    assert_eq!(revoked_streams, revoked_count as usize * 2);

    for task in fwd_tasks {
        task.abort();
    }
}

fn make_peer_key(index: u32) -> NodeKey {
    let mut key = [0u8; 32];
    key[..4].copy_from_slice(&(index + 1).to_be_bytes());
    key
}

fn make_conn_entry_for_peer(conn: &PeerConn, peer: NodeKey) -> (ConnEntry, Arc<ConnectionState>) {
    let (udp_flush, _flushes) = mpsc::channel(1);
    let state = Arc::new(ConnectionState::with_udp_reporter(
        Some(NodeId::from_bytes(peer)),
        Arc::default(),
        udp_flush,
    ));
    let entry = ConnEntry {
        conn: conn.clone(),
        receive_window: None,
        send_window: None,
        held: 0,
        direction: Direction::Dialed,
        state: state.clone(),
        task: tokio::spawn(std::future::pending()),
        keepalive: tokio::spawn(std::future::pending()),
    };
    (entry, state)
}

fn assert_receiver_index_consistent(connections: &Connections) {
    assert_eq!(
        connections.receiver_index.len(),
        connections.receivers.len(),
        "receiver_index length must match receivers length"
    );
    for (idx, receiver) in connections.receivers.iter().enumerate() {
        assert_eq!(
            connections.receiver_index.get(&receiver.peer),
            Some(&idx),
            "receiver_index must point to exact slot in receivers"
        );
    }
}

#[tokio::test]
async fn window_sharing_matches_reference_across_opens_idle_reconnect_and_mass_departure() {
    let (base_conn, fwd_tasks) = test_peer_conn().await;
    let mut connections = Connections::default();
    let mut states = Vec::new();
    let keys: Vec<NodeKey> = (0..9).map(make_peer_key).collect();

    // Stream opens across power-of-two boundaries (1, 2, 3, 5, 9).
    for (i, &key) in keys.iter().enumerate() {
        let (entry, state) = make_conn_entry_for_peer(&base_conn, key);
        state.active_streams.store(1, Ordering::SeqCst);
        state.wide.store(true, Ordering::SeqCst);
        connections.insert(key, entry);
        connections.widen_peer(key, &state);
        // Duplicate widen attempt must be a no-op.
        connections.widen_peer(key, &state);
        states.push(state);

        assert_receiver_index_consistent(&connections);
        let count = i + 1;
        assert_eq!(connections.live_senders, count);
        let expected_send = Some(crate::transport::shared_window(count, 0));
        for (j, &k) in keys[..count].iter().enumerate() {
            let entry = connections.get(&k).expect("live entry");
            assert_eq!(
                entry.receive_window,
                Some(crate::transport::shared_window(j + 1, 0)),
                "receive_window mismatch for peer {j} at count {count}"
            );
            assert_eq!(
                entry.send_window, expected_send,
                "send_window mismatch for peer {j} at count {count}"
            );
        }
    }

    // Idle transitions: 5 peers lose their streams; periodic share_windows withdraws them
    // while keeping their receive windows and widening the remaining 4 active senders.
    for state in &states[4..9] {
        state.active_streams.store(0, Ordering::SeqCst);
    }
    connections.share_windows();
    assert_receiver_index_consistent(&connections);
    assert_eq!(connections.live_senders, 4);
    for (j, &k) in keys.iter().enumerate() {
        let entry = connections.get(&k).expect("live entry");
        assert_eq!(
            entry.receive_window,
            Some(crate::transport::shared_window(j + 1, 0))
        );
        if j < 4 {
            assert!(entry.state.wide.load(Ordering::SeqCst));
            assert_eq!(
                entry.send_window,
                Some(crate::transport::shared_window(4, 0))
            );
        } else {
            assert!(!entry.state.wide.load(Ordering::SeqCst));
            assert_eq!(entry.send_window, None);
        }
    }

    // Re-widening an idled peer on its existing connection crosses 4 -> 5 boundary.
    states[4].active_streams.store(1, Ordering::SeqCst);
    states[4].wide.store(true, Ordering::SeqCst);
    connections.widen_peer(keys[4], &states[4]);
    assert_receiver_index_consistent(&connections);
    assert_eq!(connections.live_senders, 5);
    for (j, &k) in keys[..5].iter().enumerate() {
        let entry = connections.get(&k).expect("live entry");
        assert_eq!(
            entry.receive_window,
            Some(crate::transport::shared_window(j + 1, 0))
        );
        assert_eq!(
            entry.send_window,
            Some(crate::transport::shared_window(5, 0))
        );
    }

    // Reconnection with held ended state: peer 0 ends while holding an active stream,
    // then reconnects and widens. Its windows must be halved by entry.held == 1.
    let old_peer0_entry = connections.end(&keys[0]).expect("removed peer 0");
    assert_receiver_index_consistent(&connections);
    assert_eq!(connections.live_senders, 4);
    assert_eq!(connections.ended_only_senders, 1);
    assert_eq!(connections.receivers[0].peer, keys[0]);
    assert_eq!(connections.receivers[0].ended.len(), 1);

    let (new_p0_entry, new_p0_state) = make_conn_entry_for_peer(&base_conn, keys[0]);
    new_p0_state.active_streams.store(1, Ordering::SeqCst);
    new_p0_state.wide.store(true, Ordering::SeqCst);
    connections.insert(keys[0], new_p0_entry);
    connections.widen_peer(keys[0], &new_p0_state);
    assert_receiver_index_consistent(&connections);
    assert_eq!(connections.live_senders, 5);
    assert_eq!(connections.ended_only_senders, 0);
    {
        let entry = connections.get(&keys[0]).expect("reconnected peer 0");
        assert_eq!(entry.held, 1);
        assert_eq!(
            entry.receive_window,
            Some(crate::transport::shared_window(1, 1))
        );
        assert_eq!(
            entry.send_window,
            Some(crate::transport::shared_window(5, 1))
        );
    }

    // Dropping the old stream releases the held penalty on the next share_windows pass.
    old_peer0_entry
        .state
        .active_streams
        .store(0, Ordering::SeqCst);
    drop(old_peer0_entry);
    connections.share_windows();
    assert_receiver_index_consistent(&connections);
    {
        let entry = connections.get(&keys[0]).expect("reconnected peer 0");
        assert_eq!(entry.held, 0);
        assert_eq!(
            entry.receive_window,
            Some(crate::transport::shared_window(1, 0))
        );
        assert_eq!(
            entry.send_window,
            Some(crate::transport::shared_window(5, 0))
        );
    }

    // Mass departure via end_deferred + single settle shifts surviving peers up
    // and widens their receive windows identically to individual end() calls.
    new_p0_state.active_streams.store(0, Ordering::SeqCst);
    for state in &states[1..5] {
        state.active_streams.store(0, Ordering::SeqCst);
    }
    let mut needs_settle = false;
    for &key in &keys[..5] {
        let (entry, had_rx) = connections.end_deferred(&key).expect("departed");
        needs_settle |= had_rx;
        entry.task.abort();
        entry.keepalive.abort();
    }
    assert!(needs_settle);
    connections.settle();
    assert_receiver_index_consistent(&connections);
    assert_eq!(connections.receivers.len(), 4);
    for (new_slot, &key) in keys[5..9].iter().enumerate() {
        assert_eq!(connections.receivers[new_slot].peer, key);
        let entry = connections.get(&key).expect("surviving peer");
        assert_eq!(
            entry.receive_window,
            Some(crate::transport::shared_window(new_slot + 1, 0))
        );
    }

    for entry in connections.drain_live() {
        entry.task.abort();
        entry.keepalive.abort();
    }
    assert_receiver_index_consistent(&connections);
    for task in fwd_tasks {
        task.abort();
    }
}

#[tokio::test]
async fn receiver_index_stays_in_sync_across_insertions_duplicates_and_compactions() {
    let (base_conn, fwd_tasks) = test_peer_conn().await;
    let mut connections = Connections::default();
    let keys: Vec<NodeKey> = (0..64).map(make_peer_key).collect();
    let mut states = Vec::with_capacity(keys.len());

    for &key in &keys {
        let (entry, state) = make_conn_entry_for_peer(&base_conn, key);
        state.active_streams.store(1, Ordering::SeqCst);
        state.wide.store(true, Ordering::SeqCst);
        connections.insert(key, entry);
        connections.widen_peer(key, &state);
        // Duplicate widen attempt should leave index and receivers untouched.
        connections.widen_peer(key, &state);
        states.push(state);
    }
    assert_receiver_index_consistent(&connections);
    assert_eq!(connections.receivers.len(), 64);

    // Compact out all even-indexed peers in one batch.
    for (i, &key) in keys.iter().enumerate() {
        if i % 2 == 0 {
            states[i].active_streams.store(0, Ordering::SeqCst);
            let (entry, _) = connections.end_deferred(&key).expect("even peer");
            entry.task.abort();
            entry.keepalive.abort();
        }
    }
    connections.settle();
    assert_receiver_index_consistent(&connections);
    assert_eq!(connections.receivers.len(), 32);
    for (slot, &key) in keys
        .iter()
        .enumerate()
        .filter(|(i, _)| i % 2 == 1)
        .map(|(_, k)| k)
        .enumerate()
    {
        assert_eq!(connections.receivers[slot].peer, key);
        assert_eq!(connections.receiver_index.get(&key), Some(&slot));
    }

    // Re-insert a previously removed peer; it must append at the tail.
    let (entry, state) = make_conn_entry_for_peer(&base_conn, keys[0]);
    state.active_streams.store(1, Ordering::SeqCst);
    state.wide.store(true, Ordering::SeqCst);
    connections.insert(keys[0], entry);
    connections.widen_peer(keys[0], &state);
    assert_receiver_index_consistent(&connections);
    assert_eq!(connections.receivers.len(), 33);
    assert_eq!(connections.receiver_index.get(&keys[0]), Some(&32));

    // Drain all remaining live connections.
    for entry in connections.drain_live() {
        entry.task.abort();
        entry.keepalive.abort();
    }
    assert_receiver_index_consistent(&connections);
    assert!(connections.receivers.is_empty());
    assert_eq!(connections.live_senders, 0);
    assert_eq!(connections.ended_only_senders, 0);

    for task in fwd_tasks {
        task.abort();
    }
}

#[tokio::test]
async fn share_windows_if_due_throttles_to_half_keepalive_interval_without_background_task() {
    let (base_conn, fwd_tasks) = test_peer_conn().await;
    let (_tx, rx) = watch::channel(valid_map(1));
    let layer = SessionLayer::with_transport([1; 32], Arc::new(IdleTransport), rx).expect("layer");

    // Only watcher, acceptor, and forwarder are spawned; no permanent
    // background rebalancer timer task runs when idle or in Silent mode.
    assert_eq!(lock(&layer.inner.tasks).len(), 3);

    let peer = make_peer_key(1);
    let (entry, state) = make_conn_entry_for_peer(&base_conn, peer);
    state.active_streams.store(1, Ordering::SeqCst);
    state.wide.store(true, Ordering::SeqCst);
    {
        let mut connections = lock(&layer.inner.connections);
        connections.insert(peer, entry);
        connections.widen_peer(peer, &state);
        assert!(connections.get(&peer).expect("peer").send_window.is_some());
    }

    // Stream finishes; first share_windows_if_due runs immediately and withdraws wide.
    state.active_streams.store(0, Ordering::SeqCst);
    let t0 = Instant::now();
    {
        let mut connections = lock(&layer.inner.connections);
        assert!(connections.share_windows_if_due_at(t0));
        let entry = connections.get(&peer).expect("peer still live");
        assert!(!entry.state.wide.load(Ordering::SeqCst));
        assert_eq!(entry.send_window, None);
        assert!(entry.receive_window.is_some());
        // Subsequent calls within half a keepalive interval return at once.
        assert!(!connections.share_windows_if_due_at(t0));
        assert!(!connections
            .share_windows_if_due_at(t0 + KEEPALIVE_INTERVAL / 2 - Duration::from_millis(1)));
        // Once half a keepalive interval has elapsed, a new pass runs.
        assert!(connections.share_windows_if_due_at(t0 + KEEPALIVE_INTERVAL / 2));
        assert!(!connections.share_windows_if_due_at(t0 + KEEPALIVE_INTERVAL / 2));
    }

    layer.close();
    assert!(lock(&layer.inner.tasks).is_empty());

    for task in fwd_tasks {
        task.abort();
    }
}

#[tokio::test]
async fn share_windows_and_widen_peer_keep_sender_count_exact_under_concurrent_race() {
    let (base_conn, fwd_tasks) = test_peer_conn().await;
    let peer = make_peer_key(1);
    let (entry, state) = make_conn_entry_for_peer(&base_conn, peer);

    let connections = Arc::new(Mutex::new(Connections::default()));
    {
        let mut guard = lock(&connections);
        guard.insert(peer, entry);
    }

    let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let worker_conns = Arc::clone(&connections);
    let worker_state = Arc::clone(&state);
    let worker_stop = Arc::clone(&stop);

    // Concurrently open/close streams and widen while the main thread runs
    // share_windows, exercising the withdraw-vs-re-widen race.
    let worker = std::thread::spawn(move || {
        while !worker_stop.load(Ordering::Relaxed) {
            worker_state.active_streams.store(1, Ordering::SeqCst);
            if !worker_state.wide.swap(true, Ordering::SeqCst) {
                let mut guard = lock(&worker_conns);
                guard.widen_peer(peer, &worker_state);
                let actual_live = guard
                    .live
                    .values()
                    .filter(|e| e.send_window.is_some())
                    .count();
                assert_eq!(guard.live_senders, actual_live);
            }
            worker_state.active_streams.store(0, Ordering::SeqCst);
        }
    });

    for _ in 0..50_000 {
        let mut guard = lock(&connections);
        guard.share_windows();
        let actual_live = guard
            .live
            .values()
            .filter(|e| e.send_window.is_some())
            .count();
        assert_eq!(guard.live_senders, actual_live);
    }

    stop.store(true, Ordering::Relaxed);
    worker.join().expect("worker thread");

    for entry in lock(&connections).drain_live() {
        entry.task.abort();
        entry.keepalive.abort();
    }
    for task in fwd_tasks {
        task.abort();
    }
}

#[tokio::test]
async fn window_rebalancing_handles_4096_peers_across_burst_keepalive_and_enforce() {
    const PEER_COUNT: usize = 4_096;
    const DEPART_COUNT: usize = 2_048;

    let (base_conn, fwd_tasks) = test_peer_conn().await;
    let keys: Vec<NodeKey> = (0..PEER_COUNT as u32).map(make_peer_key).collect();

    let mut connections = Connections::default();
    let mut states = Vec::with_capacity(PEER_COUNT);

    // 1. Burst of 4,096 connections widening via the O(1) fast path.
    let burst_start = Instant::now();
    for &key in &keys {
        let (entry, state) = make_conn_entry_for_peer(&base_conn, key);
        state.active_streams.store(1, Ordering::SeqCst);
        state.wide.store(true, Ordering::SeqCst);
        connections.insert(key, entry);
        connections.widen_peer(key, &state);
        states.push(state);
    }
    let burst_elapsed = burst_start.elapsed();

    assert_receiver_index_consistent(&connections);
    assert_eq!(connections.receivers.len(), PEER_COUNT);
    assert_eq!(connections.live_senders, PEER_COUNT);
    let expected_send = Some(crate::transport::shared_window(PEER_COUNT, 0));
    for (idx, &key) in keys.iter().enumerate() {
        let entry = connections.get(&key).expect("live peer");
        assert_eq!(
            entry.receive_window,
            Some(crate::transport::shared_window(idx + 1, 0))
        );
        assert_eq!(entry.send_window, expected_send);
    }

    // 2. All 4,096 keepalives firing within one interval run only a single
    //    share_windows pass (O(C + R)).
    let keepalive_start = Instant::now();
    let mut passes = 0usize;
    for _ in 0..PEER_COUNT {
        if connections.share_windows_if_due() {
            passes += 1;
        }
    }
    let keepalive_elapsed = keepalive_start.elapsed();

    assert_eq!(
        passes, 1,
        "4,096 keepalives within one interval must run only one share_windows pass"
    );
    assert_receiver_index_consistent(&connections);
    assert_eq!(connections.live_senders, PEER_COUNT);

    // 3. Batch enforce teardown removes half the peers and settles once.
    for state in &states[..DEPART_COUNT] {
        state.active_streams.store(0, Ordering::SeqCst);
    }
    let teardown_start = Instant::now();
    let mut needs_settle = false;
    let mut removed = Vec::with_capacity(DEPART_COUNT);
    for &key in &keys[..DEPART_COUNT] {
        let (entry, had_rx) = connections.end_deferred(&key).expect("departed");
        needs_settle |= had_rx;
        removed.push(entry);
    }
    if needs_settle {
        connections.settle();
    }
    let teardown_elapsed = teardown_start.elapsed();

    assert_receiver_index_consistent(&connections);
    assert_eq!(connections.receivers.len(), PEER_COUNT - DEPART_COUNT);
    assert_eq!(connections.live_senders, PEER_COUNT - DEPART_COUNT);
    for (new_slot, &key) in keys[DEPART_COUNT..].iter().enumerate() {
        let entry = connections.get(&key).expect("surviving peer");
        assert_eq!(
            entry.receive_window,
            Some(crate::transport::shared_window(new_slot + 1, 0))
        );
    }

    eprintln!(
        "4096-peer timings: burst={burst_elapsed:?} keepalive={keepalive_elapsed:?} teardown={teardown_elapsed:?}"
    );

    for entry in removed {
        entry.task.abort();
        entry.keepalive.abort();
    }
    for entry in connections.drain_live() {
        entry.task.abort();
        entry.keepalive.abort();
    }
    for task in fwd_tasks {
        task.abort();
    }
}

/// Two real `SessionLayer` instances wired over an in-memory UDP fabric with
/// optional Network Lock `SessionAdmission` gates.
async fn locked_session_pair(
    a_id: Arc<Identity>,
    b_id: Arc<Identity>,
    a_map: Arc<Netmap>,
    b_map: Arc<Netmap>,
    a_admission: Option<Arc<SessionAdmission>>,
    b_admission: Option<Arc<SessionAdmission>>,
) -> (
    Arc<SessionLayer>,
    Arc<SessionLayer>,
    watch::Sender<Arc<Netmap>>,
    watch::Sender<Arc<Netmap>>,
    Vec<JoinHandle<()>>,
) {
    use crate::transport::udp::{Config as UdpConfig, PeerKey, Sender as UdpSender};

    #[derive(Debug)]
    struct ChannelSender {
        tx: mpsc::UnboundedSender<Vec<u8>>,
    }

    impl UdpSender for ChannelSender {
        fn send(&self, _peer: PeerKey, datagram: &[u8]) {
            let _ = self.tx.send(datagram.to_vec());
        }
    }

    let a_key = a_id.node_key();
    let b_key = b_id.node_key();

    let (a_to_b_tx, mut a_to_b_rx) = mpsc::unbounded_channel();
    let (b_to_a_tx, mut b_to_a_rx) = mpsc::unbounded_channel();

    let a_sock = PeerSocket::new(
        std::net::SocketAddr::from(([127, 0, 0, 1], 41_001)),
        Arc::new(ChannelSender { tx: a_to_b_tx }),
        UdpConfig::default(),
    );
    let b_sock = PeerSocket::new(
        std::net::SocketAddr::from(([127, 0, 0, 1], 41_002)),
        Arc::new(ChannelSender { tx: b_to_a_tx }),
        UdpConfig::default(),
    );
    a_sock.register_peer(b_key).expect("register b");
    b_sock.register_peer(a_key).expect("register a");

    let b_sock_fwd = b_sock.clone();
    let fwd_a_to_b = tokio::spawn(async move {
        while let Some(buf) = a_to_b_rx.recv().await {
            b_sock_fwd.deliver(a_key, &buf);
        }
    });
    let a_sock_fwd = a_sock.clone();
    let fwd_b_to_a = tokio::spawn(async move {
        while let Some(buf) = b_to_a_rx.recv().await {
            a_sock_fwd.deliver(b_key, &buf);
        }
    });

    let (a_tx, a_rx) = watch::channel(a_map);
    let (b_tx, b_rx) = watch::channel(b_map);

    let a_layer = SessionLayer::new_on_with_admission(a_id, a_sock, a_rx, None, a_admission, None)
        .expect("session a");
    let b_layer = SessionLayer::new_on_with_admission(b_id, b_sock, b_rx, None, b_admission, None)
        .expect("session b");

    (a_layer, b_layer, a_tx, b_tx, vec![fwd_a_to_b, fwd_b_to_a])
}

fn pair_netmaps(
    a_id: &Identity,
    b_id: &Identity,
    version: u64,
    tcp_port: u16,
    udp_port: u16,
) -> (Arc<Netmap>, Arc<Netmap>) {
    use latchet_proto::policy::{AllowList, PortSpec};

    let a_node = NodeId::from_bytes(a_id.node_key());
    let b_node = NodeId::from_bytes(b_id.node_key());
    let ports = AllowList::canonicalise(vec![PortSpec::tcp(tcp_port), PortSpec::udp(udp_port)]);
    let services = vec![
        Service::new(Proto::Tcp, tcp_port),
        Service::new(Proto::Udp, udp_port),
    ];

    let make = |self_key: NodeId, self_name: &str, peer_key: NodeId, peer_name: &str| {
        let mut map = Netmap::clone(&valid_map(version));
        let net_id = map.network.id;
        map.self_node.key = self_key;
        map.self_node.name = NodeName::parse(self_name).unwrap();
        map.self_node.ip6 = latchet_proto::names::node_ip6(&net_id, &self_key);
        map.peers = vec![Peer {
            key: peer_key,
            name: NodeName::parse(peer_name).unwrap(),
            ip6: latchet_proto::names::node_ip6(&net_id, &peer_key),
            tags: Vec::new(),
            online: true,
            paused: false,
            endpoints: Vec::new(),
            home_relay: None,
            services: services.clone(),
            allow_in: ports.clone(),
            allow_out: ports.clone(),
            lock: None,
            offers: Default::default(),
            shared: false,
        }];
        Arc::new(map)
    };
    (
        make(a_node, "alpha", b_node, "beta"),
        make(b_node, "beta", a_node, "alpha"),
    )
}

fn install_test_deadlines(
    admission: &SessionAdmission,
    version: u64,
    policy_not_after: Option<u64>,
    own_not_after: Option<u64>,
    peer_not_after: BTreeMap<NodeId, u64>,
) {
    let mut state = write(&admission.0);
    state.paused = false;
    state.verified = Some(VerifiedSessionMap {
        version,
        own_not_after,
        policy_not_after,
        peer_not_after,
    });
}

#[tokio::test]
async fn locked_live_session_refuses_new_streams_after_deadline_while_open_streams_finish() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let a_id = Arc::new(Identity::generate().unwrap());
    let b_id = Arc::new(Identity::generate().unwrap());
    let b_node = NodeId::from_bytes(b_id.node_key());
    let a_node = NodeId::from_bytes(a_id.node_key());
    let (a_map, b_map) = pair_netmaps(&a_id, &b_id, 1, 8080, 9090);

    let deadline = unix_now() + 2;
    let a_adm = Arc::new(SessionAdmission::default());
    install_test_deadlines(&a_adm, 1, None, None, BTreeMap::from([(b_node, deadline)]));
    let b_adm = Arc::new(SessionAdmission::default());
    install_test_deadlines(
        &b_adm,
        1,
        None,
        None,
        BTreeMap::from([(a_node, deadline + 60)]),
    );

    let (a, b, _a_tx, _b_tx, fwd) = locked_session_pair(
        a_id,
        b_id,
        a_map,
        b_map,
        Some(a_adm.clone()),
        Some(b_adm.clone()),
    )
    .await;

    let mut b_tcp = b.listen_tcp(8080).unwrap();
    let mut b_udp = b.listen_udp(9090).unwrap();
    let mut a_tcp = a.listen_tcp(8080).unwrap();
    let mut a_udp = a.listen_udp(9090).unwrap();

    // Establish a live QUIC connection with an open TCP stream and UDP association.
    let (dial_res, accept_res) = tokio::join!(a.dial_tcp(b_node, 8080), b_tcp.accept());
    let mut client = dial_res.expect("initial tcp dial");
    let mut server = accept_res.expect("initial tcp accept").0;
    client.write_all(b"hi").await.unwrap();
    let mut buf = [0u8; 2];
    server.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"hi");

    let (udp_dial, udp_accept) = tokio::join!(a.associate_udp(b_node, 9090), b_udp.accept());
    let udp_c = udp_dial.expect("initial udp dial");
    let udp_s = udp_accept.expect("initial udp accept").0;
    udp_c.send(b"d1").unwrap();
    assert_eq!(udp_s.recv().await.unwrap(), b"d1");

    // Wait until `deadline` passes without sending any netmap update.
    while unix_now() < deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }

    // 1. Outbound TCP and UDP dials on the existing live QUIC connection fail immediately.
    assert!(matches!(
        a.dial_tcp(b_node, 8080).await,
        Err(SessionError::GrantExpired(expired)) if expired == b_node
    ));
    assert!(matches!(
        a.associate_udp(b_node, 9090).await,
        Err(SessionError::GrantExpired(expired)) if expired == b_node
    ));

    // 2. The QUIC connection itself stays live; inbound TCP and UDP streams opened
    //    by peer `b` on that existing connection must be reset by `a`'s handle_stream
    //    and never delivered to `a`'s listeners.
    assert!(
        a.inner.live_connection(b_node.as_bytes()).is_some(),
        "live connection must stay open after deadline"
    );
    let b_dial_tcp = tokio::time::timeout(Duration::from_millis(500), b.dial_tcp(a_node, 8080))
        .await
        .expect("b tcp dial finishes");
    assert!(b_dial_tcp.is_err(), "expired inbound TCP stream must fail");
    assert!(
        tokio::time::timeout(Duration::from_millis(100), a_tcp.accept())
            .await
            .is_err(),
        "expired inbound TCP stream must not be delivered"
    );

    let b_dial_udp =
        tokio::time::timeout(Duration::from_millis(500), b.associate_udp(a_node, 9090))
            .await
            .expect("b udp dial finishes");
    assert!(b_dial_udp.is_err(), "expired inbound UDP stream must fail");
    assert!(
        tokio::time::timeout(Duration::from_millis(100), a_udp.accept())
            .await
            .is_err(),
        "expired inbound UDP stream must not be delivered"
    );

    // 3. PING on the existing connection still succeeds.
    b.ping(a_node)
        .await
        .expect("peer ping on existing connection still succeeds after deadline");

    // 4. Already-open TCP stream and UDP association continue running to their end.
    client.write_all(b"go").await.unwrap();
    server.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"go");
    server.write_all(b"ok").await.unwrap();
    client.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ok");

    udp_s.send(b"d2").unwrap();
    assert_eq!(udp_c.recv().await.unwrap(), b"d2");
    udp_c.send(b"d3").unwrap();
    assert_eq!(udp_s.recv().await.unwrap(), b"d3");

    a.close();
    b.close();
    for task in fwd {
        task.abort();
    }
}

#[tokio::test]
async fn stream_checks_ignore_version_mismatch_and_pause_while_new_sessions_enforce_them() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let a_id = Arc::new(Identity::generate().unwrap());
    let b_id = Arc::new(Identity::generate().unwrap());
    let b_node = NodeId::from_bytes(b_id.node_key());
    let a_node = NodeId::from_bytes(a_id.node_key());
    let (a_map, b_map) = pair_netmaps(&a_id, &b_id, 1, 8080, 9090);

    let policy_deadline = unix_now() + 3;
    let a_adm = Arc::new(SessionAdmission::default());
    install_test_deadlines(&a_adm, 1, Some(policy_deadline), None, BTreeMap::new());

    let (a, b, _a_tx, _b_tx, fwd) =
        locked_session_pair(a_id, b_id, a_map, b_map, Some(a_adm.clone()), None).await;

    let mut b_tcp = b.listen_tcp(8080).unwrap();
    let mut b_udp = b.listen_udp(9090).unwrap();
    let mut a_tcp = a.listen_tcp(8080).unwrap();

    // Establish live QUIC connection and an open UDP association.
    let (udp_dial, udp_accept) = tokio::join!(a.associate_udp(b_node, 9090), b_udp.accept());
    let udp_c = udp_dial.expect("initial udp dial");
    let udp_s = udp_accept.expect("initial udp accept").0;

    // 1. Simulate map update in flight: verified version (2) is ahead of applied version (1).
    //    New connections must be refused (LockPaused), but new streams on the existing
    //    connection must succeed in both directions.
    install_test_deadlines(&a_adm, 2, Some(policy_deadline), None, BTreeMap::new());
    assert!(matches!(
        a.inner
            .netmap
            .check_new_session(b_node.as_bytes(), unix_now()),
        Err(SessionError::LockPaused)
    ));
    let (out_dial, out_accept) = tokio::join!(a.dial_tcp(b_node, 8080), b_tcp.accept());
    let mut out_c = out_dial.expect("outbound stream during version mismatch");
    let mut out_s = out_accept.expect("outbound stream accepted").0;
    out_c.write_all(b"v2").await.unwrap();
    let mut buf = [0u8; 2];
    out_s.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"v2");

    let (in_dial, in_accept) = tokio::join!(b.dial_tcp(a_node, 8080), a_tcp.accept());
    let mut in_c = in_dial.expect("inbound stream during version mismatch");
    let mut in_s = in_accept.expect("inbound stream accepted").0;
    in_c.write_all(b"in").await.unwrap();
    in_s.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"in");

    // 2. Simulate a rejected map calling pause() while the verified deadline has not passed.
    //    New connections remain refused, while existing connections still allow new streams,
    //    open UDP associations keep receiving, and peer PING succeeds.
    a_adm.pause();
    assert!(matches!(
        a.inner
            .netmap
            .check_new_session(b_node.as_bytes(), unix_now()),
        Err(SessionError::LockPaused)
    ));
    let (p_dial, p_accept) = tokio::join!(a.dial_tcp(b_node, 8080), b_tcp.accept());
    let mut p_c = p_dial.expect("outbound stream while paused before deadline");
    let mut p_s = p_accept.expect("paused stream accepted").0;
    p_c.write_all(b"pa").await.unwrap();
    p_s.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"pa");

    udp_s.send(b"u1").unwrap();
    assert_eq!(udp_c.recv().await.unwrap(), b"u1");
    b.ping(a_node)
        .await
        .expect("peer ping succeeds while paused");

    // 3. Once the last verified deadline passes while still paused, new streams are refused
    //    while already-open streams continue.
    while unix_now() < policy_deadline {
        tokio::time::sleep(Duration::from_millis(50)).await;
    }
    assert!(matches!(
        a.dial_tcp(b_node, 8080).await,
        Err(SessionError::PolicyExpired)
    ));
    let expired_in = tokio::time::timeout(Duration::from_millis(500), b.dial_tcp(a_node, 8080))
        .await
        .expect("expired inbound dial finishes");
    assert!(
        expired_in.is_err(),
        "inbound stream after deadline while paused must fail"
    );
    p_c.write_all(b"ok").await.unwrap();
    p_s.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ok");

    a.close();
    b.close();
    for task in fwd {
        task.abort();
    }
}

#[tokio::test]
async fn u64_max_deadlines_do_not_panic_or_expire() {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let a_id = Arc::new(Identity::generate().unwrap());
    let b_id = Arc::new(Identity::generate().unwrap());
    let b_node = NodeId::from_bytes(b_id.node_key());
    let a_node = NodeId::from_bytes(a_id.node_key());
    let (a_map, b_map) = pair_netmaps(&a_id, &b_id, 1, 8080, 9090);

    let a_adm = Arc::new(SessionAdmission::default());
    install_test_deadlines(
        &a_adm,
        1,
        Some(u64::MAX),
        Some(u64::MAX),
        BTreeMap::from([(b_node, u64::MAX)]),
    );

    let (a, b, _a_tx, _b_tx, fwd) =
        locked_session_pair(a_id, b_id, a_map, b_map, Some(a_adm.clone()), None).await;

    let mut b_tcp = b.listen_tcp(8080).unwrap();
    let mut a_tcp = a.listen_tcp(8080).unwrap();

    let (dial_res, accept_res) = tokio::join!(a.dial_tcp(b_node, 8080), b_tcp.accept());
    let mut c = dial_res.expect("outbound dial with u64::MAX deadlines");
    let mut s = accept_res.expect("outbound accept").0;
    c.write_all(b"mx").await.unwrap();
    let mut buf = [0u8; 2];
    s.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"mx");

    let (in_dial, in_accept) = tokio::join!(b.dial_tcp(a_node, 8080), a_tcp.accept());
    let mut ic = in_dial.expect("inbound dial with u64::MAX deadlines");
    let mut is = in_accept.expect("inbound accept").0;
    ic.write_all(b"ok").await.unwrap();
    is.read_exact(&mut buf).await.unwrap();
    assert_eq!(&buf, b"ok");

    a.close();
    b.close();
    for task in fwd {
        task.abort();
    }
}
