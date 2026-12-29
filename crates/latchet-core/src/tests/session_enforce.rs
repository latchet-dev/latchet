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
